# Copyright 2026 Visa, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest
from tree_sitter import Node, Query

from vvaharness.context_graph_sdk.errors import ModelValidationError
from vvaharness.context_graph_sdk.extractors import analysis_components, extract_repository
from vvaharness.context_graph_sdk.extractors.runtime import (
    MAX_EXTRACTION_PROCESSES,
    MAX_QUERY_MATCHES_PER_FILE,
    WorkItem,
)

from .fixtures import BY_LANGUAGE


def write_fixture_repo(root: Path) -> list[tuple[str, str]]:
    files: list[tuple[str, str]] = []
    for language, (relative, text) in BY_LANGUAGE.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        files.append((relative, language))
    return files


def test_analysis_components_pin_parser_and_grammars() -> None:
    components = dict(analysis_components())
    assert components == {
        "tree-sitter": "0.25.2",
        "tree-sitter-go": "0.25.0",
        "tree-sitter-python": "0.25.0",
        "tree-sitter-javascript": "0.25.0",
        "tree-sitter-typescript": "0.23.2",
        "tree-sitter-java": "0.23.5",
        "tree-sitter-c-sharp": "0.23.5",
        "tree-sitter-scala": "0.26.2",
        "tree-sitter-c": "0.24.2",
        "tree-sitter-cpp": "0.23.4",
        "tree-sitter-rust": "0.24.2",
        "tree-sitter-ruby": "0.23.1",
        "tree-sitter-php": "0.24.1",
        "tree-sitter-swift": "0.7.3",
        "tree-sitter-dart": "0.1.0",
        "tree-sitter-solidity": "1.2.13",
        "tree-sitter-language-pack": "1.15.8",
    }


def test_solidity_raw_pointer_bridge_loads_without_warning() -> None:
    import warnings

    from vvaharness.context_graph_sdk.extractors.runtime import load_language

    load_language.cache_clear()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", DeprecationWarning)
            language = load_language("solidity")
        assert language.abi_version >= 13
    finally:
        load_language.cache_clear()


def test_kotlin_uses_language_pack_provider() -> None:
    from vvaharness.context_graph_sdk.extractors.runtime import SUPPORTED_LANGUAGES, load_language

    spec = SUPPORTED_LANGUAGES["kotlin"]
    assert spec.distribution == "tree-sitter-language-pack"
    language = load_language("kotlin")
    kinds = {
        language.node_kind_for_id(i)
        for i in range(language.node_kind_count)
        if language.node_kind_is_named(i)
    }
    # The bundled queries require fwcd-generation node kinds that the
    # standalone 1.x provider renamed.
    assert {"type_identifier", "simple_identifier", "import_header"} <= kinds


def test_extract_repository_is_deterministic_and_bounded(tmp_path: Path) -> None:
    files = write_fixture_repo(tmp_path)
    sequential = extract_repository(str(tmp_path), files, max_workers=1)
    concurrent = extract_repository(str(tmp_path), files, max_workers=8)
    assert sequential == concurrent
    assert [path for path, _ in sequential.files] == sorted(path for path, _ in files)
    assert sequential.diagnostics == ()


def test_parser_failures_are_isolated_per_file(tmp_path: Path) -> None:
    files = write_fixture_repo(tmp_path)
    missing = ("gone/missing.go", "go")
    oversized_path = tmp_path / "big.go"
    oversized_path.write_bytes(b"package big\n" + b"//" + b"x" * (10 * 1024 * 1024))
    all_files = [*files, missing, ("big.go", "go"), ("Makefile", "make")]
    result = extract_repository(str(tmp_path), all_files)
    extracted_paths = [path for path, _ in result.files]
    assert sorted(path for path, _ in files) == [
        path for path in extracted_paths if path not in ("big.go",)
    ]
    reasons = {diagnostic.file_path: diagnostic.reason for diagnostic in result.diagnostics}
    assert "gone/missing.go" in reasons
    assert "size bound" in reasons["big.go"]
    # Unsupported languages are skipped silently rather than failing.
    assert "Makefile" not in reasons and "Makefile" not in extracted_paths


def test_query_match_overflow_fails_loudly(monkeypatch: pytest.MonkeyPatch) -> None:
    from vvaharness.context_graph_sdk.extractors.runtime import parse_and_match

    class Matches:
        def __len__(self) -> int:
            return MAX_QUERY_MATCHES_PER_FILE + 1

    class Cursor:
        def __init__(self, query: Query) -> None:
            del query

        def matches(self, root: Node) -> Matches:
            del root
            return Matches()

    monkeypatch.setattr("vvaharness.context_graph_sdk.extractors.runtime.QueryCursor", Cursor)
    with pytest.raises(ModelValidationError, match="query match count"):
        parse_and_match("go", b"package demo")


def test_process_cap_validation_fails_loudly(tmp_path: Path) -> None:
    from vvaharness.context_graph_sdk.extractors.runtime import run_bounded

    with pytest.raises(ModelValidationError, match="max_workers"):
        run_bounded(
            str(tmp_path),
            [WorkItem("a.go", "go")],
            max_workers=MAX_EXTRACTION_PROCESSES + 1,
        )


def test_syntax_errors_do_not_abort_extraction(tmp_path: Path) -> None:
    (tmp_path / "broken.go").write_text("func broken syntax {{{")
    (tmp_path / "fine.go").write_text("package ok\n\nfunc Ready() {}\n")
    result = extract_repository(str(tmp_path), [("broken.go", "go"), ("fine.go", "go")])
    names = {symbol.name for symbol in result.symbols}
    assert "Ready" in names
    assert result.diagnostics == ()  # error nodes still yield partial trees


def test_result_larger_than_pipe_buffer_is_drained_while_worker_runs(tmp_path: Path) -> None:
    source = "package large\n" + "\n".join(
        f"func Public{i}() {{ /* {'x' * 1_000} */ }}" for i in range(100)
    )
    (tmp_path / "large.go").write_text(source)
    result = extract_repository(str(tmp_path), [("large.go", "go")], file_timeout_seconds=30)
    assert len(result.symbols) == 100
    assert result.diagnostics == ()


def _assert_recorded_workers_stopped(root: Path) -> None:
    for marker in root.glob("hung-*.pid"):
        with pytest.raises(ProcessLookupError):
            os.kill(int(marker.read_text()), 0)


def _expose_test_modules(monkeypatch: pytest.MonkeyPatch) -> None:
    project_root = Path(__file__).resolve().parents[3]
    current = os.environ.get("PYTHONPATH")
    monkeypatch.setenv(
        "PYTHONPATH",
        str(project_root) if not current else f"{project_root}{os.pathsep}{current}",
    )


def test_concurrent_file_deadlines_do_not_accumulate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vvaharness.context_graph_sdk.extractors import runtime

    _expose_test_modules(monkeypatch)
    items = [WorkItem(f"{index}.go", "go") for index in range(4)]
    started = time.monotonic()
    successes, failures = runtime.run_bounded(
        str(tmp_path),
        items,
        max_workers=4,
        file_timeout_seconds=0.2,
        worker_module="tests.context_graph.extractors.hung_worker_entry",
    )
    elapsed = time.monotonic() - started
    assert successes == []
    assert [item.relative_path for item, _ in failures] == [f"{index}.go" for index in range(4)]
    assert all("per-file time bound" in reason for _, reason in failures)
    assert elapsed < 2.0
    _assert_recorded_workers_stopped(tmp_path)


def test_worker_pool_reuses_processes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from vvaharness.context_graph_sdk.extractors import runtime

    _expose_test_modules(monkeypatch)
    items = [WorkItem(f"{index}.go", "go") for index in range(12)]
    progress: list[tuple[int, int]] = []
    successes, failures = runtime.run_bounded(
        str(tmp_path),
        items,
        max_workers=2,
        worker_module="tests.context_graph.extractors.pid_worker_entry",
        on_progress=lambda completed, total: progress.append((completed, total)),
    )
    assert failures == []
    assert progress[0] == (0, 12) and progress[-1] == (12, 12)
    assert [completed for completed, _ in progress] == sorted(
        completed for completed, _ in progress
    )
    process_ids = {value for _, value in successes}
    assert 1 <= len(process_ids) <= 2
    for process_id in process_ids:
        assert isinstance(process_id, int)
        with pytest.raises(ProcessLookupError):
            os.kill(process_id, 0)


def test_worker_progress_callback_is_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vvaharness.context_graph_sdk.extractors import runtime

    _expose_test_modules(monkeypatch)
    items = [WorkItem(f"{index}.go", "go") for index in range(401)]
    progress: list[tuple[int, int]] = []
    successes, failures = runtime.run_bounded(
        str(tmp_path),
        items,
        max_workers=2,
        worker_module="tests.context_graph.extractors.pid_worker_entry",
        on_progress=lambda completed, total: progress.append((completed, total)),
    )
    assert len(successes) == 401 and failures == []
    assert progress[0] == (0, 401) and progress[-1] == (401, 401)
    assert len(progress) <= 202


def test_worker_crash_reports_real_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vvaharness.context_graph_sdk.extractors import runtime

    _expose_test_modules(monkeypatch)
    successes, failures = runtime.run_bounded(
        str(tmp_path),
        [WorkItem("crash.go", "go")],
        max_workers=1,
        worker_module="tests.context_graph.extractors.crash_worker_entry",
    )
    assert successes == []
    assert failures == [(WorkItem("crash.go", "go"), "extraction worker exited with code 23")]


def test_timed_out_saturated_pool_terminates_every_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vvaharness.context_graph_sdk.extractors import runtime

    _expose_test_modules(monkeypatch)
    items = [WorkItem("a.go", "go"), WorkItem("b.go", "go")]
    successes, failures = runtime.run_bounded(
        str(tmp_path),
        items,
        max_workers=1,
        file_timeout_seconds=0.1,
        worker_module="tests.context_graph.extractors.hung_worker_entry",
    )
    assert successes == []
    assert [item.relative_path for item, _ in failures] == ["a.go", "b.go"]
    assert all("time bound" in reason for _, reason in failures)
    _assert_recorded_workers_stopped(tmp_path)
