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

"""User-facing end-to-end scenarios exercising only the public SDK surface.

Complements the workspace suites (scanner plugin, publication rollback, and
correlation symmetry/continuation live in tests/workspace/) with the
documented lifecycle behaviors: multi-project isolation, close/reopen and
project reacquire, structured operations and worker timeout/restart after a
real analysis, and deterministic repeated analyses.
"""

from __future__ import annotations

import dataclasses
import logging
import textwrap
from pathlib import Path

import pytest

from vvaharness.context_graph_sdk import (
    QueryLimits,
    QueryTimeoutError,
    SnapshotLifecycleError,
    Workspace,
    WorkspaceClosedError,
)
from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory
from vvaharness.context_graph_sdk.code_graph import CodeGraph


def write_repo(root: Path, files: dict[str, str]) -> Path:
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content))
    return root


def rows(graph: CodeGraph, query: str) -> list[dict[str, object]]:
    return [dict(row.to_dict()) for row in graph.cypher(query).rows]


def polyglot_repo(root: Path) -> Path:
    return write_repo(
        root,
        {
            "go.mod": "module example.com/engine\n",
            "engine/engine.go": (
                "package engine\n\nfunc Ignite() int {\n\treturn measure()\n}\n\n"
                "func measure() int {\n\treturn 1\n}\n"
            ),
            "tools/units.py": ("def convert(value):\n    return value * 2\n"),
        },
    )


def web_repo(root: Path) -> Path:
    return write_repo(
        root,
        {
            "package.json": '{"name": "shop", "dependencies": {"express": "^4"}}\n',
            "src/app.js": ("function start() {\n  return 1;\n}\nstart();\n"),
            "lib/cart.rb": "class Cart\n  def total\n    0\n  end\nend\n",
        },
    )


def pipeline_repo(root: Path) -> Path:
    return write_repo(
        root,
        {
            "flow/load.py": (
                "def orchestrate():\n"
                "    load()\n"
                "    save()\n\n\n"
                "def load():\n"
                "    return analyze()\n\n\n"
                "def analyze():\n"
                "    return 1\n\n\n"
                "def save():\n"
                "    return 2\n"
            ),
            "report/render.py": (
                "def publish():\n"
                "    return draw()\n\n\n"
                "def draw():\n"
                "    return trace()\n\n\n"
                "def trace():\n"
                "    return 3\n"
            ),
        },
    )


def test_multi_language_projects_isolation_close_reopen_and_reacquire(tmp_path: Path) -> None:
    engine_repo = polyglot_repo(tmp_path / "engine")
    shop_repo = web_repo(tmp_path / "shop")
    workspace_path = tmp_path / "ws"

    workspace = Workspace(workspace_path, ArcadeDBBackendFactory())
    try:
        engine = workspace.analyze(engine_repo, "engine")
        shop = workspace.analyze(shop_repo, "shop")

        engine_symbols = rows(
            engine,
            "MATCH (:File)-[:DEFINES]->(s) WHERE s.startLine IS NOT NULL"
            " RETURN s.name AS name, s.language AS lang ORDER BY lang, name",
        )
        assert {(row["name"], row["lang"]) for row in engine_symbols} == {
            ("Ignite", "go"),
            ("measure", "go"),
            ("convert", "python"),
        }
        shop_symbols = rows(
            shop,
            "MATCH (:File)-[:DEFINES]->(s) WHERE s.startLine IS NOT NULL"
            " RETURN s.name AS name, s.language AS lang ORDER BY lang, name",
        )
        assert {(row["name"], row["lang"]) for row in shop_symbols} == {
            ("start", "javascript"),
            ("Cart", "ruby"),
            ("total", "ruby"),
        }

        # Physical isolation: neither project database sees the other.
        assert rows(engine, "MATCH (d:Dependency {name:'express'}) RETURN d") == []
        assert rows(shop, "MATCH (m:Module {name:'example.com/engine'}) RETURN m") == []
        assert "Class" in shop.schema().labels
        assert "Class" not in engine.schema().labels
    finally:
        workspace.close()

    with pytest.raises(WorkspaceClosedError):
        engine.cypher("RETURN 1")
    with pytest.raises(WorkspaceClosedError):
        workspace.project("engine")

    # Reopen the same workspace directory and reacquire by stable ID only.
    with Workspace(workspace_path, ArcadeDBBackendFactory()) as reopened:
        reacquired = reopened.project("engine")
        assert rows(reacquired, "MATCH (m:Module) RETURN m.name AS name") == [
            {"name": "example.com/engine"}
        ]
        assert reopened.project("shop").context("Cart").symbol.name == "Cart"
        with pytest.raises(SnapshotLifecycleError, match="no accepted snapshot"):
            reopened.project("unknown")


def test_context_impact_and_cypher_timeout_restart_after_analyze(tmp_path: Path) -> None:
    repo = pipeline_repo(tmp_path / "flow")
    with Workspace(tmp_path / "ws", ArcadeDBBackendFactory()) as workspace:
        graph = workspace.analyze(repo, "flow")

        context = graph.context("load")
        assert context.symbol.file_path == "flow/load.py"
        assert [entity.name for entity in context.callers] == ["orchestrate"]
        assert [entity.name for entity in context.callees] == ["analyze"]
        assert [entity.name for entity in context.processes] == ["flow.orchestrate-flow"]

        downstream = graph.impact("orchestrate", "downstream")
        assert {entity.name for entity in downstream.affected} == {
            "load",
            "analyze",
            "save",
        }
        upstream = graph.impact("trace", "upstream")
        assert {entity.name for entity in upstream.affected} == {"draw", "publish"}

        node_count = rows(graph, "MATCH (n) RETURN count(n) AS n")
        with pytest.raises(QueryTimeoutError):
            graph.cypher(
                "UNWIND range(1,5000) AS a UNWIND range(1,5000) AS b RETURN count(a*b) AS n",
                limits=QueryLimits(0.1, 1024 * 1024 * 1024, 1, 4096),
            )
        # The replacement worker serves the next query; the immutable
        # snapshot is unchanged.
        assert rows(graph, "MATCH (n) RETURN count(n) AS n") == node_count
        assert graph.context("load") == context


def read_only_fingerprint(workspace_path: Path, project_id: str) -> str:
    fingerprints = sorted(
        (workspace_path / "projects" / project_id).glob("*/.context-graph-sdk-fingerprint")
    )
    assert len(fingerprints) == 1  # retired snapshots are garbage-collected
    return fingerprints[0].read_text().strip()


def process_ranks(graph: CodeGraph) -> list[tuple[str, object]]:
    ranked = rows(graph, "MATCH (p:Process) RETURN p.name AS name, p.importance AS score")
    assert ranked  # the fixture produces ranked processes
    return sorted(
        ((str(row["name"]), row["score"]) for row in ranked),
        key=lambda item: (-float(str(item[1])), item[0]),
    )


def test_repeated_analyses_produce_identical_fingerprints_and_ranks(tmp_path: Path) -> None:
    repo = pipeline_repo(tmp_path / "flow")
    observed: list[tuple[str, list[tuple[str, object]]]] = []
    for index in range(3):
        workspace_path = tmp_path / f"ws-{index}"
        with Workspace(workspace_path, ArcadeDBBackendFactory()) as workspace:
            graph = workspace.analyze(repo, "flow")
            ranks = process_ranks(graph)
        observed.append((read_only_fingerprint(workspace_path, "flow"), ranks))

    fingerprints = {fingerprint for fingerprint, _ in observed}
    assert len(fingerprints) == 1
    assert observed[0][1] == observed[1][1] == observed[2][1]


def test_files_that_fail_extraction_are_reported_not_silently_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A per-file extraction failure becomes a diagnostic. The graph still builds, but the
    file has no symbols, so the build has to say so: coverage must not shrink in silence."""
    from vvaharness.context_graph_sdk import api
    from vvaharness.context_graph_sdk.extractors.records import FileDiagnostic

    repo = write_repo(
        tmp_path / "repo",
        {"ok.py": "def fine():\n    return 1\n", "broken.py": "def lost():\n    return 2\n"},
    )
    real_ingestion = api.run_builtin_ingestion

    def ingestion_with_one_failure(walk, **kwargs):
        result = real_ingestion(walk, **kwargs)
        failed = dataclasses.replace(
            result.extraction, diagnostics=(FileDiagnostic("broken.py", "parser unavailable"),)
        )
        return dataclasses.replace(result, extraction=failed)

    monkeypatch.setattr(api, "run_builtin_ingestion", ingestion_with_one_failure)
    with (
        caplog.at_level(logging.WARNING, logger="vvaharness.context_graph_sdk"),
        Workspace(tmp_path / "ws", ArcadeDBBackendFactory()) as workspace,
    ):
        workspace.analyze(repo, "repo")

    warnings = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("1 file" in m and "python=1" in m and "broken.py" in m for m in warnings), warnings


def test_a_failed_file_name_cannot_forge_a_log_line(caplog: pytest.LogCaptureFixture) -> None:
    """File names and parser messages come from the scanned repository; the warning shows their
    control characters escaped, so a crafted name stays inside its one line."""
    from vvaharness.context_graph_sdk import api
    from vvaharness.context_graph_sdk.extractors.records import FileDiagnostic

    crafted = FileDiagnostic("a.py\nWARN forged line \x1b[31m.py", "bad token \x1b[0m\nmore")
    with caplog.at_level(logging.DEBUG, logger="vvaharness.context_graph_sdk"):
        api._report_extraction_failures((crafted,), {crafted.file_path: "python"})

    messages = [r.getMessage() for r in caplog.records]
    assert messages and all("\n" not in m and "\x1b" not in m for m in messages), messages
    assert any("WARN forged line" in m and "\\n" in m for m in messages), messages
