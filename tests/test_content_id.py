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

"""The content id against a real built graph: the function field comes from the graph's own query."""
from __future__ import annotations

import pytest

from vvaharness.codegraph.build import build_graph
from vvaharness.models import DroppedFinding, Finding
from vvaharness.models.vocab import VulnClass
from vvaharness.orchestrator import content_id as content_id_module
from vvaharness.orchestrator.content_id import (
    GRAPH_FAILED_COUNTER,
    NO_FUNCTION_COUNTER,
    NO_LINE_COUNTER,
    content_id_for,
    content_material,
    stamp_content_ids,
)
from vvaharness.orchestrator.identity import weakness_group
from vvaharness.pipeline.stages.s5.enrich import FileCache
from vvaharness.report.redact import redact_tree
from vvaharness.util.counters import COUNTERS

_APP = (
    "import os\n"
    "\n"
    "\n"
    "class Alpha:\n"
    "    def run(self, cmd):\n"
    "        return os.system(cmd)\n"
    "\n"
    "\n"
    "class Beta:\n"
    "    def run(self, cmd):\n"
    "        return os.system(cmd)\n"
    "\n"
    "\n"
    "def handler(cmd):\n"
    "    os.system(cmd)\n"
    "    os.system(cmd)\n"
    "    return 0\n"
)
_HANDLER_FIRST = 15
_OTHER = "def other(cmd):\n    os.system(cmd)\n\n\n"


def _repo(tmp_path_factory, name: str, app: str):
    """A one-file repository and its graph."""
    repo = tmp_path_factory.mktemp(name)
    (repo / "app.py").write_text(app, encoding="utf-8")
    handle = build_graph(str(repo), name, tmp_path_factory.mktemp(f"{name}-ws"))
    return repo, handle


@pytest.fixture(scope="module")
def repos(tmp_path_factory):
    """The app as written, shifted ten lines, with another function above the handler, and at a second path."""
    variants = {
        "base": _APP,
        "shifted": "# note\n" * 10 + _APP,
        "other": _APP.replace("def handler", _OTHER + "def handler"),
        "copy": _APP,
    }
    built = {key: _repo(tmp_path_factory, f"content-id-{key}", app) for key, app in variants.items()}
    yield built
    for _repo_dir, handle in built.values():
        handle.close()


def _finding(line: int, cwe: str = "CWE-78", file: str = "app.py") -> Finding:
    return Finding(title="command injection", file=file, line_start=line,
                   vuln_class=VulnClass.INJECTION, cwe=cwe)


def _ids(repos, key: str, *lines: int) -> list[str]:
    repo, handle = repos[key]
    findings = [_finding(line) for line in lines]
    stamp_content_ids(findings, FileCache(repo).lines, handle, str(repo))
    return [f.content_id for f in findings]


def test_ten_inserted_lines_keep_the_id(repos):
    assert _ids(repos, "base", _HANDLER_FIRST) == _ids(repos, "shifted", _HANDLER_FIRST + 10)


def test_identical_statements_in_one_function_get_two_ids(repos):
    first, second = _ids(repos, "base", _HANDLER_FIRST, _HANDLER_FIRST + 1)
    assert first and second and first != second


def test_identical_statement_in_another_function_keeps_the_id(repos):
    moved = _HANDLER_FIRST + _OTHER.count("\n")
    assert _ids(repos, "base", _HANDLER_FIRST) == _ids(repos, "other", moved)


def test_methods_of_one_name_in_two_classes_get_two_ids(repos):
    alpha, beta = _ids(repos, "base", 6, 11)
    assert alpha != beta


def test_whitespace_keeps_the_id_and_a_token_changes_it(tmp_path):
    ids = []
    for name, line in (("plain", "x = run(a)\n"), ("spaced", "\t x   =  run(a)  \n"),
                       ("token", "x = run(b)\n")):
        repo = tmp_path / name
        repo.mkdir()
        (repo / "app.py").write_text(line, encoding="utf-8")
        finding = _finding(1)
        stamp_content_ids([finding], FileCache(repo).lines, None, str(repo))
        ids.append(finding.content_id)
    plain, spaced, token = ids
    assert plain == spaced != token


def test_no_graph_leaves_the_function_empty_and_counts_it(repos):
    repo, _handle = repos["base"]
    before = COUNTERS.get(NO_FUNCTION_COUNTER)
    (with_graph,) = _ids(repos, "base", _HANDLER_FIRST)
    finding = _finding(_HANDLER_FIRST)
    stamp_content_ids([finding], FileCache(repo).lines, None, str(repo))
    assert finding.content_id and finding.place_id
    assert finding.content_id != with_graph
    assert COUNTERS.get(NO_FUNCTION_COUNTER) == before + 1


def test_one_repository_at_two_paths_gives_one_id(repos):
    assert _ids(repos, "base", _HANDLER_FIRST) == _ids(repos, "copy", _HANDLER_FIRST)


def test_golden_material_and_id():
    assert content_material("app.py", "CWE-78", "fn", "os.system(cmd)", 2) == (
        "app.py\nCWE-78\nfn\nos.system(cmd)\n2")
    cid = content_id_for("app.py", "CWE-78", "fn", "os.system(cmd)", 2)
    assert cid == "vvac1_6241f20289f057fa009a1a72f261ce8d"
    assert redact_tree({"content_id": cid, "place_id": cid}) == {"content_id": cid, "place_id": cid}


def test_a_second_call_changes_nothing(repos):
    repo, handle = repos["base"]
    finding = _finding(_HANDLER_FIRST)
    stamp_content_ids([finding], FileCache(repo).lines, handle, str(repo))
    first = (finding.content_id, finding.place_id)
    stamp_content_ids([finding], FileCache(repo).lines, None, str(repo))
    assert (finding.content_id, finding.place_id) == first
    row = DroppedFinding.of(finding, "DUPLICATE")
    assert (row.content_id, row.place_id) == first


class _FlakyGraph:
    """The real graph, whose first *failures* queries time out."""

    def __init__(self, graph, failures: int) -> None:
        self._graph, self._failures, self.calls = graph, failures, 0

    def cypher(self, *args, **kwargs):
        self.calls += 1
        if self.calls <= self._failures:
            raise TimeoutError("query timed out")
        return self._graph.cypher(*args, **kwargs)


class _FlakyHandle:
    def __init__(self, handle, failures: int) -> None:
        self.graph = _FlakyGraph(handle.graph, failures)


class _NoRows:
    rows = ()


class _FilesFailGraph:
    """A graph whose queries on *failing* files time out and whose other queries find nothing."""

    def __init__(self, failing) -> None:
        self._failing, self.files = failing, []

    def cypher(self, _query, params, **_kwargs):
        self.files.append(params["file"])
        if self._failing is None or params["file"] in self._failing:
            raise TimeoutError("query timed out")
        return _NoRows()


class _FilesFailHandle:
    def __init__(self, failing=None) -> None:
        self.graph = _FilesFailGraph(failing)


def _files_repo(tmp_path, *names: str):
    for name in names:
        (tmp_path / name).write_text("os.system(cmd)\nos.system(cmd)\n", encoding="utf-8")
    return tmp_path


def test_one_failed_lookup_leaves_every_finding_its_function(repos):
    repo, handle = repos["base"]
    lines = (6, 11, _HANDLER_FIRST)
    flaky = _FlakyHandle(handle, failures=1)
    findings = [_finding(line) for line in lines]
    stamp_content_ids(findings, FileCache(repo).lines, flaky, str(repo))
    assert [f.content_id for f in findings] == _ids(repos, "base", *lines)
    assert flaky.graph.calls == len(lines) + 1


def test_a_file_that_fails_twice_is_not_asked_again(tmp_path):
    repo = _files_repo(tmp_path, "a.py", "b.py")
    failing = _FilesFailHandle({"a.py"})
    findings = [_finding(1, file="a.py"), _finding(2, file="a.py"), _finding(1, file="b.py")]
    stamp_content_ids(findings, FileCache(repo).lines, failing, str(repo))
    assert failing.graph.files == ["a.py", "a.py", "b.py"]
    assert all(f.content_id for f in findings)


def test_three_failed_files_in_a_row_stop_the_lookups(tmp_path):
    repo = _files_repo(tmp_path, "a.py", "b.py", "c.py", "d.py")
    failing = _FilesFailHandle()
    findings = [_finding(1, file=name) for name in ("a.py", "b.py", "c.py", "d.py")]
    stamp_content_ids(findings, FileCache(repo).lines, failing, str(repo))
    assert failing.graph.files == ["a.py", "a.py", "b.py", "b.py", "c.py", "c.py"]
    assert all(f.content_id for f in findings)


def test_ten_failed_files_in_total_stop_the_lookups(tmp_path):
    """Failed and answered files alternate, so no three fail in a row."""
    names = [f"f{i:02}.py" for i in range(22)]
    repo = _files_repo(tmp_path, *names)
    failing = _FilesFailHandle(set(names[::2]))
    stamp_content_ids([_finding(1, file=name) for name in names], FileCache(repo).lines, failing,
                      str(repo))
    assert failing.graph.files[-1] == "f18.py"


def test_an_answered_lookup_restarts_the_count_of_failed_files(tmp_path):
    names = ("a.py", "b.py", "c.py", "d.py", "e.py", "f.py")
    repo = _files_repo(tmp_path, *names)
    failing = _FilesFailHandle({"a.py", "b.py", "d.py", "e.py"})
    stamp_content_ids([_finding(1, file=name) for name in names], FileCache(repo).lines, failing, str(repo))
    assert failing.graph.files[-1] == "f.py"


def test_a_failed_lookup_is_counted_apart_from_a_scan_with_no_graph(tmp_path):
    repo = _files_repo(tmp_path, "a.py")
    blind, failed = COUNTERS.get(NO_FUNCTION_COUNTER), COUNTERS.get(GRAPH_FAILED_COUNTER)
    stamp_content_ids([_finding(1, file="a.py"), _finding(2, file="a.py")], FileCache(repo).lines, _FilesFailHandle(),
                      str(repo))
    assert COUNTERS.get(NO_FUNCTION_COUNTER) == blind + 2
    assert COUNTERS.get(GRAPH_FAILED_COUNTER) == failed + 2
    stamp_content_ids([_finding(1, file="a.py")], FileCache(repo).lines, None, str(repo))
    assert COUNTERS.get(NO_FUNCTION_COUNTER) == blind + 3
    assert COUNTERS.get(GRAPH_FAILED_COUNTER) == failed + 2


def test_an_unreadable_file_gets_no_id_and_is_counted(tmp_path, capsys, monkeypatch):
    """A missing file, and a line past the end of a file, leave the finding without an id: the
    scan counts each one and warns once."""
    monkeypatch.setattr(content_id_module, "_WARNED", set())
    (tmp_path / "short.py").write_text("x = 1\n", encoding="utf-8")
    before = COUNTERS.get(NO_LINE_COUNTER)
    findings = [_finding(1), _finding(40, file="short.py"), _finding(41, file="short.py")]
    stamp_content_ids(findings, FileCache(tmp_path).lines, None, str(tmp_path))
    assert [(f.content_id, f.place_id) for f in findings] == [("", "")] * 3
    assert COUNTERS.get(NO_LINE_COUNTER) == before + 3
    stamp_content_ids([_finding(42, file="short.py")], FileCache(tmp_path).lines, None,
                      str(tmp_path))
    assert capsys.readouterr().err.count(NO_LINE_COUNTER) == 1


def _secret_ids(tmp_path, name: str, text: str, *lines: int) -> list[str]:
    repo = tmp_path / name
    repo.mkdir()
    (repo / "app.py").write_text(text, encoding="utf-8")
    findings = [_finding(line, cwe="CWE-798") for line in lines]
    stamp_content_ids(findings, FileCache(repo).lines, None, str(repo))
    return [f.content_id for f in findings]


def test_a_secret_on_the_line_does_not_enter_the_id(tmp_path):
    (old,) = _secret_ids(tmp_path, "old", 'PASSWORD = "hunter2"\n', 1)
    (rotated,) = _secret_ids(tmp_path, "rotated", 'PASSWORD = "correct-horse"\n', 1)
    assert old == rotated
    assert old == content_id_for("app.py", weakness_group("CWE-798"), "",
                                 'PASSWORD = "[REDACTED-SECRET]"', 1)
    first, second = _secret_ids(tmp_path, "two", 'PASSWORD = "hunter2"\nPASSWORD = "correct-horse"\n',
                                1, 2)
    assert first != second
    (after_digits,) = _secret_ids(tmp_path, "digits", "4111 1111\n1111 1111\n", 2)
    (after_code,) = _secret_ids(tmp_path, "code", "z = 0\n1111 1111\n", 2)
    assert after_digits == after_code
