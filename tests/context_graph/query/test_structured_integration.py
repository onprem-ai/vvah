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

from pathlib import Path

import pytest

from vvaharness.context_graph_sdk import (
    AnalysisVersion,
    GraphEdge,
    GraphNode,
    GraphSnapshot,
    ProjectId,
    ProjectMetadata,
    QueryLimits,
    SnapshotId,
    StructuredQueryError,
    StructuredQueryLimitError,
    SymbolAmbiguousError,
    SymbolNotFoundError,
    SymbolSelector,
    Workspace,
    freeze_properties,
)
from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory
from vvaharness.context_graph_sdk.query import ContextLimits, ImpactDirection, ImpactLimits


def resolved_snapshot(snapshot_id: str, *, replacement: bool = False) -> GraphSnapshot:
    project = ProjectId("alpha")

    def node(
        local_id: str,
        label: str | tuple[str, ...],
        name: str,
        file_path: str,
        line: int,
    ) -> GraphNode:
        return GraphNode(
            project,
            local_id,
            (label,) if isinstance(label, str) else label,
            freeze_properties(
                {
                    "name": name,
                    "filePath": file_path,
                    "startLine": line,
                    "endLine": line + 2,
                }
            ),
        )

    root = node("root", ("Function", "Public"), "root", "a.py", 10)
    caller = node("caller", "Function", "caller", "a.py", 1)
    callee = node(
        "new-callee" if replacement else "callee",
        "Function",
        "new" if replacement else "callee",
        "a.py",
        20,
    )
    leaf = node("leaf", "Function", "leaf", "a.py", 30)
    duplicate_a = node("dup-a", "Function", "duplicate", "a.py", 40)
    duplicate_b = node("dup-b", "Function", "duplicate", "b.py", 40)
    interface = node("iface", "Interface", "Contract", "types.py", 1)
    implementation = node("impl", "Class", "Implementation", "impl.py", 1)
    file_a = node("file-a", "File", "a.py", "a.py", 0)
    file_b = node("file-b", "File", "b.py", "b.py", 0)
    process = node("process", "Process", "flow", "", 0)
    nodes = (
        root,
        caller,
        callee,
        leaf,
        duplicate_a,
        duplicate_b,
        interface,
        implementation,
        file_a,
        file_b,
        process,
    )
    edges = [
        GraphEdge(project, caller.id, "CALLS", root.id),
        GraphEdge(project, root.id, "CALLS", callee.id),
        GraphEdge(project, file_a.id, "IMPORTS", file_b.id),
        GraphEdge(project, implementation.id, "IMPLEMENTS", interface.id),
        GraphEdge(project, process.id, "STEP_IN_PROCESS", root.id),
        GraphEdge(project, root.id, "USES", interface.id),
    ]
    if not replacement:
        edges.extend(
            (
                GraphEdge(project, callee.id, "CALLS", root.id),
                GraphEdge(project, callee.id, "SPAWNS", leaf.id),
            )
        )
    return GraphSnapshot(
        ProjectMetadata(project, "Alpha"),
        SnapshotId(snapshot_id),
        AnalysisVersion("0.1.0"),
        nodes,
        tuple(edges),
    )


def test_context_ambiguity_groups_cycles_limits_and_determinism(tmp_path: Path) -> None:
    with Workspace(tmp_path / "workspace", ArcadeDBBackendFactory()) as workspace:
        graph = workspace._publish_snapshot(resolved_snapshot("s1"))
        with pytest.raises(SymbolAmbiguousError) as ambiguous:
            graph.context("duplicate")
        assert len(ambiguous.value.candidate_ids) == 2
        selected = graph.context(SymbolSelector("duplicate", file_path="a.py"))
        assert selected.symbol.file_path == "a.py"
        assert graph.context("dup-a").symbol.local_id == "dup-a"
        with pytest.raises(SymbolNotFoundError):
            graph.context("absent")

        first = graph.context("root", ContextLimits(call_depth=3))
        second = graph.context("root", ContextLimits(call_depth=3))
        assert first == second
        assert first.symbol.labels == ("Function", "Public")
        assert {"Function", "Public"}.issubset(graph.schema().labels)
        assert not any("~" in label for label in graph.schema().labels)
        assert {entity.name for entity in first.callers} == {"caller", "callee"}
        assert [entity.name for entity in first.callees] == ["callee"]
        assert [entity.name for entity in first.imports] == ["b.py"]
        assert [entity.name for entity in first.processes] == ["flow"]
        assert [path.depth for path in first.call_paths] == [1, 2]
        assert all(
            len({entity.id for entity in path.nodes}) == len(path.nodes)
            for path in first.call_paths
        )
        assert graph.context("Contract").implementors[0].name == "Implementation"
        assert any(group.relationship_type == "USES" for group in first.relationships)

        with pytest.raises(StructuredQueryLimitError):
            graph.context("root", ContextLimits(max_edges=1))
        with pytest.raises(StructuredQueryLimitError, match="group"):
            graph.context("root", ContextLimits(group_limit=1))
        with pytest.raises(StructuredQueryLimitError):
            graph.context("root", ContextLimits(call_depth=3, max_paths=1))


def test_impact_directions_allowlists_cycles_and_physical_isolation(tmp_path: Path) -> None:
    with Workspace(tmp_path / "workspace", ArcadeDBBackendFactory()) as workspace:
        graph = workspace._publish_snapshot(resolved_snapshot("s1"))
        downstream = graph.impact("root", ImpactDirection.DOWNSTREAM, ImpactLimits(max_depth=3))
        assert downstream == graph.impact(
            "root", ImpactDirection.DOWNSTREAM, ImpactLimits(max_depth=3)
        )
        assert {entity.name for entity in downstream.affected} == {"callee", "leaf", "Contract"}
        assert all(
            len({entity.id for entity in path.nodes}) == len(path.nodes)
            for path in downstream.paths
        )
        calls_only = graph.impact(
            "root",
            "downstream",
            ImpactLimits(max_depth=3),
            relationship_types=("CALLS",),
        )
        assert {entity.name for entity in calls_only.affected} == {"callee"}
        upstream = graph.impact("leaf", "upstream", ImpactLimits(max_depth=3))
        assert {entity.name for entity in upstream.affected} == {"callee", "root", "caller"}
        with pytest.raises(StructuredQueryLimitError):
            graph.impact("root", "downstream", ImpactLimits(max_nodes=1))
        with pytest.raises(StructuredQueryError, match="unsupported"):
            graph.impact("root", "downstream", relationship_types=("CROSS_REPO_CALLS",))
        with pytest.raises(StructuredQueryError, match="direction"):
            graph.impact("root", "sideways")

        beta = resolved_snapshot("s1")
        beta_project = ProjectId("beta")
        beta_node = GraphNode(
            beta_project,
            "root",
            ("Function",),
            freeze_properties(
                {"name": "root", "filePath": "other.py", "startLine": 1, "endLine": 2}
            ),
        )
        workspace._publish_snapshot(
            GraphSnapshot(
                ProjectMetadata(beta_project, "Beta"),
                SnapshotId("s1"),
                beta.analysis_version,
                (beta_node,),
            )
        )
        assert graph.context("root").symbol.file_path == "a.py"


def test_symbol_filter_precedes_candidate_limit_with_non_symbol_collisions(
    tmp_path: Path,
) -> None:
    project = ProjectId("alpha")
    non_symbols = tuple(
        GraphNode(
            project,
            f"file-{index}",
            ("File",),
            freeze_properties(
                {
                    "name": "collision",
                    "filePath": f"000/{index:03d}.py",
                }
            ),
        )
        for index in range(105)
    )
    symbols = tuple(
        GraphNode(
            project,
            f"symbol-{index}",
            ("Function",),
            freeze_properties(
                {
                    "name": "collision",
                    "filePath": f"zzz/{index}.py",
                    "startLine": index,
                    "endLine": index,
                }
            ),
        )
        for index in range(2)
    )
    snapshot = GraphSnapshot(
        ProjectMetadata(project, "Alpha"),
        SnapshotId("s1"),
        AnalysisVersion("0.1.0"),
        (*non_symbols, *symbols),
    )
    with Workspace(tmp_path / "workspace", ArcadeDBBackendFactory()) as workspace:
        graph = workspace._publish_snapshot(snapshot)
        with pytest.raises(SymbolAmbiguousError) as ambiguous:
            graph.context("collision")
        assert ambiguous.value.candidate_ids == tuple(symbol.id for symbol in symbols)


def test_schema_rejects_worker_truncation(tmp_path: Path) -> None:
    with Workspace(
        tmp_path / "workspace",
        ArcadeDBBackendFactory(),
        default_query_limits=QueryLimits(5.0, 1024 * 1024 * 1024, 1, 1024 * 1024),
    ) as workspace:
        graph = workspace._publish_snapshot(resolved_snapshot("s1"))
        with pytest.raises(StructuredQueryLimitError, match="schema result"):
            graph.schema()


def test_structured_operations_resolve_latest_snapshot(tmp_path: Path) -> None:
    with Workspace(tmp_path / "workspace", ArcadeDBBackendFactory()) as workspace:
        graph = workspace._publish_snapshot(resolved_snapshot("s1"))
        assert [entity.name for entity in graph.context("root").callees] == ["callee"]
        workspace._publish_snapshot(resolved_snapshot("s2", replacement=True))
        assert [entity.name for entity in graph.context("root").callees] == ["new"]
