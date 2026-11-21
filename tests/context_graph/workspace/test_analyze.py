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

# pyright: reportPrivateUsage=false

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from vvaharness.context_graph_sdk import (
    AnalysisPhase,
    AnalysisProgress,
    DiscoveryError,
    GraphEdge,
    GraphMutation,
    GraphNode,
    ModelValidationError,
    PluginError,
    ProjectId,
    Workspace,
    freeze_properties,
)
from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory
from vvaharness.context_graph_sdk.code_graph import CodeGraph
from vvaharness.context_graph_sdk.pipeline import PluginContext, PluginDiagnostic
from vvaharness.context_graph_sdk.plugins import PluginMetadata, PluginPhase


def write_repo(root: Path, files: dict[str, str]) -> Path:
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content))
    return root


def go_repo(root: Path) -> Path:
    return write_repo(
        root,
        {
            "go.mod": "module example.com/alpha\n\nrequire github.com/pkg/errors v0.9.1\n",
            "src/main.go": (
                "package main\n\n"
                "// Greet returns a greeting — signal ✓.\n"
                "func Greet(name string) string {\n\treturn name\n}\n\n"
                "type Server struct{ Name string }\n\n"
                'func (s *Server) start() {\n\ts.Name = Greet("x")\n}\n'
            ),
            "README.md": "# Alpha — signal ✓\n",
            "Makefile": "build:\n\tgo build ./...\n",
            ".gitignore": "generated/\n",
            "generated/skip.go": "package skip\n",
        },
    )


def node_repo(root: Path) -> Path:
    return write_repo(
        root,
        {
            "package.json": (
                '{"name": "beta", "dependencies": {"react": "^18"},'
                ' "devDependencies": {"react": "^19"}}\n'
            ),
            "index.js": "console.log(1)\n",
        },
    )


class ScannerPlugin:
    metadata = PluginMetadata(PluginPhase.POST_DERIVATION, 10, "scanner", "1")

    def enrich(self, context: PluginContext) -> GraphMutation:
        finding_line = 4
        candidates: list[tuple[int, str, GraphNode]] = []
        for node in context.graph.nodes:
            properties = node.properties.to_dict()
            start_line = properties.get("startLine")
            end_line = properties.get("endLine")
            if (
                properties.get("filePath") == "src/main.go"
                and isinstance(start_line, int)
                and isinstance(end_line, int)
                and start_line <= finding_line <= end_line
            ):
                candidates.append((end_line - start_line, node.id, node))
        target = min(candidates)[2]
        finding = GraphNode(
            context.project.project_id,
            "scanner:finding:1",
            ("Finding", "Security"),
            freeze_properties({"severity": "high", "line": finding_line}),
        )
        edge = GraphEdge(
            context.project.project_id,
            target.id,
            "FLAGGED_BY",
            finding.id,
            properties=freeze_properties({"provider": "scanner"}),
        )
        context.reporter.diagnostic(
            PluginDiagnostic(
                "scanner.finding",
                "fixture finding",
                str(target.properties["filePath"]),
                finding_line,
            )
        )
        return GraphMutation(context.project.project_id, (finding,), (edge,))


class FailingPlugin:
    metadata = PluginMetadata(PluginPhase.POST_DERIVATION, 10, "failing", "1")

    def enrich(self, context: PluginContext) -> GraphMutation:
        raise RuntimeError(f"failed for {context.project.project_id}")


def rows(graph: CodeGraph, query: str) -> list[dict[str, object]]:
    return [dict(row.to_dict()) for row in graph.cypher(query).rows]


def test_analyze_reports_structured_progress(tmp_path: Path) -> None:
    events: list[AnalysisProgress] = []
    with Workspace(tmp_path / "ws", ArcadeDBBackendFactory()) as workspace:
        workspace.analyze(go_repo(tmp_path / "repo"), "progress", progress=events.append)

    phases = list(dict.fromkeys(event.phase for event in events))
    assert phases == list(AnalysisPhase)
    assert events[-1].finished and events[-1].message == "Analysis complete"
    assert [event.step for event in events] == sorted(event.step for event in events)
    extraction = [event for event in events if event.phase is AnalysisPhase.EXTRACTION]
    assert extraction[0].completed is None
    assert (extraction[-1].completed, extraction[-1].total) == (1, 1)


def test_analyze_indexes_only_the_listed_files(tmp_path: Path) -> None:
    repo = go_repo(tmp_path / "repo")
    (repo / "src" / "skipped.go").write_text("package main\n\nfunc Skipped() {}\n")
    with Workspace(tmp_path / "ws", ArcadeDBBackendFactory()) as workspace:
        graph = workspace.analyze(repo, "listed", files=["go.mod", "src/main.go"])
        paths = sorted(
            row["path"] for row in rows(graph, "MATCH (f:File) RETURN f.filePath AS path")
        )
    assert paths == ["go.mod", "src/main.go"]


def test_progress_callback_failure_does_not_abort_analysis(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    def fail(_: AnalysisProgress) -> None:
        raise RuntimeError("renderer failed")

    caplog.set_level("DEBUG", logger="vvaharness.context_graph_sdk.api")
    with Workspace(tmp_path / "ws", ArcadeDBBackendFactory()) as workspace:
        graph = workspace.analyze(go_repo(tmp_path / "repo"), "progress", progress=fail)
        assert graph.project_id == ProjectId("progress")
    assert "analysis progress callback failed" in caplog.text


def test_invalid_repository_emits_no_progress(tmp_path: Path) -> None:
    events: list[AnalysisProgress] = []
    with (
        Workspace(tmp_path / "ws", ArcadeDBBackendFactory()) as workspace,
        pytest.raises(DiscoveryError, match="not a directory"),
    ):
        workspace.analyze(tmp_path / "missing", "progress", progress=events.append)
    assert events == []


def test_analyze_two_projects_query_and_reanalyze(tmp_path: Path) -> None:
    alpha_repo = go_repo(tmp_path / "alpha")
    beta_repo = node_repo(tmp_path / "beta")
    with Workspace(tmp_path / "ws", ArcadeDBBackendFactory()) as workspace:
        alpha = workspace.analyze(alpha_repo, "alpha")
        beta = workspace.analyze(beta_repo, "beta")

        files = rows(alpha, "MATCH (f:File) RETURN f.filePath AS p ORDER BY p")
        assert [row["p"] for row in files] == [
            "Makefile",
            "README.md",
            "go.mod",
            "src/main.go",
        ]
        assert rows(alpha, "MATCH (m:Module) RETURN m.name AS name") == [
            {"name": "example.com/alpha"}
        ]
        assert rows(
            alpha,
            "MATCH (f:File)-[:DEPENDS_ON]->(d:Dependency) RETURN f.filePath AS f, d.name AS d",
        ) == [{"f": "go.mod", "d": "github.com/pkg/errors"}]
        assert rows(alpha, "MATCH (p:Process) RETURN p.entryPoint AS e") == [{"e": "make build"}]
        assert rows(
            alpha,
            "MATCH (folder:Folder)-[:CONTAINS]->(f:File) RETURN folder.name AS a, f.name AS b",
        ) == [{"a": "src", "b": "main.go"}]
        top_level = rows(
            alpha,
            "MATCH (:Project)-[:CONTAINS]->(n) RETURN n.name AS name ORDER BY name",
        )
        assert [row["name"] for row in top_level] == [
            "Makefile",
            "README.md",
            "go.mod",
            "src",
        ]
        readme = rows(alpha, "MATCH (f:File {filePath:'README.md'}) RETURN f.content AS c")
        assert readme == [{"c": "# Alpha — signal ✓\n"}]

        # A same-name multi-section dependency still analyzes and collapses
        # to one node holding the production record.
        assert rows(
            beta, "MATCH (d:Dependency {name:'react'}) RETURN d.version AS v, d.devDep AS dev"
        ) == [{"v": "^18", "dev": None}]

        # Physical isolation: each project database only sees its own graph.
        assert rows(beta, "MATCH (m:Module) RETURN m.name AS name") == [{"name": "beta"}]
        assert rows(beta, "MATCH (f:File {filePath:'go.mod'}) RETURN f") == []
        assert rows(alpha, "MATCH (d:Dependency {name:'react'}) RETURN d") == []

        # Reanalysis publishes a new snapshot; the project view resolves it
        # and the other project is untouched.
        first_snapshot = workspace._catalog.accepted_snapshot(ProjectId("alpha"))
        assert first_snapshot is not None
        (alpha_repo / "src" / "extra.go").write_text("package main\n")
        workspace.analyze(alpha_repo, "alpha")
        second_snapshot = workspace._catalog.accepted_snapshot(ProjectId("alpha"))
        assert second_snapshot is not None
        assert second_snapshot.snapshot_id != first_snapshot.snapshot_id
        assert not Path(first_snapshot.locator.database_path).exists()
        updated = [
            row["p"] for row in rows(alpha, "MATCH (f:File) RETURN f.filePath AS p ORDER BY p")
        ]
        assert "src/extra.go" in updated
        assert rows(beta, "MATCH (m:Module) RETURN m.name AS name") == [{"name": "beta"}]

        reacquired = workspace.project("alpha")
        assert rows(reacquired, "MATCH (n:Project) RETURN n.name AS name") == [{"name": "alpha"}]

        # Symbol extraction: nodes, file containment, owner edges, docs.
        symbols = rows(
            alpha,
            "MATCH (f:File {filePath:'src/main.go'})-[:DEFINES]->(s)"
            " RETURN s.name AS name, labels(s) AS labels, s.isExported AS exported"
            " ORDER BY name",
        )
        assert [(row["name"], row["exported"]) for row in symbols] == [
            ("Greet", True),
            ("Name", True),
            ("Server", True),
            ("start", False),
        ]
        assert rows(
            alpha,
            "MATCH (o:Struct)-[:HAS_METHOD]->(m:Method) RETURN o.name AS o, m.name AS m",
        ) == [{"o": "Server", "m": "start"}]
        doc = rows(
            alpha,
            "MATCH (s:Function {name:'Greet'}) RETURN s.description AS d, s.signature AS sig",
        )
        assert doc == [
            {
                "d": "Greet returns a greeting — signal ✓.",
                "sig": "func Greet(name string) string",
            }
        ]
        assert rows(beta, "MATCH (s:Class) RETURN s.name AS name") == []


def test_analyze_mixed_language_repository(tmp_path: Path) -> None:
    repo = write_repo(
        tmp_path / "mixed",
        {
            "src/Main.java": ("public class Main {\n    public void run() {}\n}\n"),
            "src/lib.rs": "pub trait Shape {\n    fn area(&self) -> f64;\n}\n",
            "lib/engine.rb": ('require "json"\n\nclass Engine\n  attr_accessor :power\nend\n'),
            "contracts/Token.sol": (
                "contract Token {\n"
                "    event Emitted(uint256 v);\n"
                "    function spin(uint256 v) public {}\n"
                "}\n"
            ),
            "App.kt": "class Application {\n    fun deploy() {}\n}\n",
        },
    )
    with Workspace(tmp_path / "ws", ArcadeDBBackendFactory()) as workspace:
        graph = workspace.analyze(repo, "mixed")
        labels = rows(
            graph,
            "MATCH (s) WHERE s.language IS NOT NULL"
            " RETURN labels(s)[0] AS label, s.name AS name, s.language AS lang"
            " ORDER BY lang, name",
        )
        observed = {(row["label"], row["name"], row["lang"]) for row in labels}
        assert ("Class", "Main", "java") in observed
        assert ("Trait", "Shape", "rust") in observed
        assert ("Property", "power", "ruby") in observed
        assert ("CodeElement", "Emitted", "solidity") in observed
        assert ("Class", "Application", "kotlin") in observed
        assert rows(
            graph,
            "MATCH (o:Class {name:'Application'})-[:HAS_METHOD]->(m) RETURN m.name AS name",
        ) == [{"name": "deploy"}]


def test_analyze_resolves_relationships_end_to_end(tmp_path: Path) -> None:
    repo = write_repo(
        tmp_path / "resolved",
        {
            "pkg/base.py": ("class Figure:\n    def area(self):\n        return 0\n"),
            "pkg/circle.py": (
                "from .base import Figure\n\n\n"
                "class Circle(Figure):\n"
                "    def area(self):\n"
                "        return compute(self.radius)\n\n\n"
                "def compute(v):\n"
                "    return help(v) * v\n\n\n"
                "def help(v):\n"
                "    return v\n"
            ),
        },
    )
    with Workspace(tmp_path / "ws", ArcadeDBBackendFactory()) as workspace:
        graph = workspace.analyze(repo, "resolved")
        imports = rows(
            graph,
            "MATCH (a:File)-[:IMPORTS]->(b:File) RETURN a.filePath AS a, b.filePath AS b",
        )
        assert imports == [{"a": "pkg/circle.py", "b": "pkg/base.py"}]
        assert rows(
            graph,
            "MATCH (m:Method)-[r:CALLS]->(f:Function {name:'compute'})"
            " RETURN m.name AS m, r.confidence AS c",
        ) == [{"m": "area", "c": 0.8}]
        assert rows(
            graph,
            "MATCH (a:Class {name:'Circle'})-[:INHERITS]->(b:Class {name:'Figure'})"
            " RETURN count(*) AS n",
        ) == [{"n": 1}]
        assert rows(
            graph,
            "MATCH (a:Method {name:'area'})-[:OVERRIDES]->(b:Method {name:'area'})"
            " RETURN count(*) AS n",
        ) == [{"n": 1}]
        folder_imports = rows(graph, "MATCH (:Folder)-[r:IMPORTS]->(:Folder) RETURN count(r) AS n")
        assert folder_imports == [{"n": 0}]  # same package: no folder edge

        # Derived analysis: the call graph produces a community and the
        # entry method produces a process with ordered steps. Grouped
        # aggregation over this pattern is an ArcadeDB dialect gap, so the
        # assertions use plain rows.
        members = rows(
            graph,
            "MATCH (m)-[:MEMBER_OF]->(c:Community)"
            " RETURN m.name AS member, c.name AS name ORDER BY member",
        )
        assert [row["member"] for row in members] == ["area", "compute", "help"]
        assert len({row["name"] for row in members}) == 1
        processes = rows(
            graph,
            "MATCH (s)-[r:STEP_IN_PROCESS]->(p:Process)"
            " RETURN p.name AS name, s.name AS step, r.step AS number"
            " ORDER BY number",
        )
        assert [row["step"] for row in processes] == ["area", "compute", "help"]
        assert processes[0]["name"] == "pkg.Circle.area-flow"


def test_analyze_accepts_identical_redefinitions(tmp_path: Path) -> None:
    repo = write_repo(
        tmp_path / "dup",
        {"main.go": "package main\n\nfunc perform() {}\n\nfunc perform() {}\n"},
    )
    with Workspace(tmp_path / "ws", ArcadeDBBackendFactory()) as workspace:
        graph = workspace.analyze(repo, "dup")
        counted = rows(graph, "MATCH (f:Function {name:'perform'}) RETURN count(f) AS n")
        assert counted == [{"n": 2}]


def test_analyze_runs_local_scanner_plugin_and_rolls_back_failures(tmp_path: Path) -> None:
    repository = go_repo(tmp_path / "alpha")
    with Workspace(tmp_path / "ws", ArcadeDBBackendFactory()) as workspace:
        with pytest.raises(DiscoveryError, match="not a directory"):
            workspace.analyze(tmp_path / "missing", "alpha")
        with pytest.raises(ModelValidationError, match="GraphEnricher"):
            workspace.analyze(repository, "alpha", plugins=(object(),))  # type: ignore[arg-type]

        graph = workspace.analyze(repository, "alpha", plugins=(ScannerPlugin(),))
        for label in ("Finding", "Security"):
            assert rows(
                graph,
                f"MATCH (f:{label}) RETURN f.severity AS severity,f.line AS line",
            ) == [{"severity": "high", "line": 4}]
        assert rows(
            graph,
            "MATCH (symbol:Function)-[r:FLAGGED_BY]->(f:Finding)"
            " RETURN symbol.name AS symbol,r.provider AS provider,f.severity AS severity,"
            "r.pluginName AS edgePlugin,r.pluginVersion AS edgeVersion,"
            "f.pluginName AS nodePlugin,f.pluginVersion AS nodeVersion",
        ) == [
            {
                "symbol": "Greet",
                "provider": "scanner",
                "severity": "high",
                "edgePlugin": "scanner",
                "edgeVersion": "1",
                "nodePlugin": "scanner",
                "nodeVersion": "1",
            }
        ]
        schema = graph.schema()
        assert {"Finding", "Security"}.issubset(schema.labels)
        assert not any("~" in label for label in schema.labels)

        accepted = workspace._catalog.accepted_snapshot(ProjectId("alpha"))
        assert accepted is not None
        assert dict(accepted.analysis_version.components)["plugin:post_derivation:scanner"] == "1"
        before = rows(graph, "MATCH (n) RETURN count(n) AS n")
        with pytest.raises(PluginError, match="failed for alpha"):
            workspace.analyze(repository, "alpha", plugins=(FailingPlugin(),))
        still_accepted = workspace._catalog.accepted_snapshot(ProjectId("alpha"))
        assert still_accepted is not None
        assert still_accepted.snapshot_id == accepted.snapshot_id
        assert rows(graph, "MATCH (n) RETURN count(n) AS n") == before
