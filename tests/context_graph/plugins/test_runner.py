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

import time
from collections.abc import Callable
from pathlib import Path

import pytest

from vvaharness.context_graph_sdk import (
    AnalysisVersion,
    GraphEdge,
    GraphMutation,
    GraphNode,
    GraphSnapshot,
    ModelValidationError,
    PluginError,
    ProjectId,
    ProjectMetadata,
    SnapshotId,
    freeze_properties,
)
from vvaharness.context_graph_sdk.pipeline import PluginContext, PluginDiagnostic, PluginLogLevel
from vvaharness.context_graph_sdk.plugins import PluginMetadata, PluginPhase
from vvaharness.context_graph_sdk.plugins.context import (
    BufferedPluginReporter,
    CancellationToken,
    RepositorySourceReader,
)
from vvaharness.context_graph_sdk.plugins.registry import PluginRegistry
from vvaharness.context_graph_sdk.plugins.runner import (
    DEFAULT_LOCAL_PLUGIN_TIMEOUT_SECONDS,
    LocalPluginLimits,
    LocalPluginResult,
    LocalPluginRunner,
)


def candidate() -> GraphSnapshot:
    project = ProjectId("alpha")
    nodes = (
        GraphNode(project, "file", ("File",), freeze_properties({"path": "src/a.py"})),
        GraphNode(project, "symbol", ("Symbol",), freeze_properties({"line": 5})),
        GraphNode(project, "community", ("Community",), freeze_properties({"name": "core"})),
        GraphNode(project, "process", ("Process",), freeze_properties({"rank": 1})),
    )
    return GraphSnapshot(
        ProjectMetadata(project, "Alpha"),
        SnapshotId("s1"),
        AnalysisVersion("0.1.0"),
        nodes,
    )


def candidate_with_edge() -> GraphSnapshot:
    graph = candidate()
    edge = GraphEdge(
        graph.project.project_id,
        graph.nodes[0].id,
        "DEFINES",
        graph.nodes[1].id,
    )
    return GraphSnapshot(
        graph.project,
        graph.snapshot_id,
        graph.analysis_version,
        graph.nodes,
        (edge,),
    )


class MutationPlugin:
    def __init__(
        self,
        name: str,
        phase: PluginPhase,
        callback: Callable[[PluginContext], GraphMutation],
        *,
        priority: int = 0,
    ) -> None:
        self.metadata = PluginMetadata(phase, priority, name, "1")
        self._callback = callback

    def enrich(self, context: PluginContext) -> GraphMutation:
        return self._callback(context)


def run_plugins(
    tmp_path: Path,
    plugins: tuple[MutationPlugin, ...],
    *,
    cancellation: CancellationToken | None = None,
    deadline: float | None = None,
    limits: LocalPluginLimits | None = None,
    derive: Callable[[GraphSnapshot], GraphSnapshot] | None = None,
    graph: GraphSnapshot | None = None,
) -> LocalPluginResult:
    return LocalPluginRunner(limits).run(
        graph or candidate(),
        PluginRegistry(plugins),
        source_reader=RepositorySourceReader(tmp_path),
        cancellation=cancellation or CancellationToken(),
        deadline_monotonic=deadline or time.monotonic() + 60,
        configuration=freeze_properties({"fixture": True}),
        derive=derive,
    )


def test_prior_mutations_are_visible_and_order_is_deterministic(tmp_path: Path) -> None:
    calls: list[str] = []

    def add_first(context: PluginContext) -> GraphMutation:
        calls.append("first")
        context.reporter.log(
            PluginLogLevel.INFO, "first ran", freeze_properties({"plugin": "first"})
        )
        context.reporter.diagnostic(PluginDiagnostic("first.complete", "first ran"))
        node = GraphNode(context.project.project_id, "first", ("Custom",))
        return GraphMutation(context.project.project_id, (node,))

    def observe_first(context: PluginContext) -> GraphMutation:
        calls.append("second")
        assert any(node.local_id == "first" for node in context.graph.nodes)
        return GraphMutation(
            context.project.project_id,
            (GraphNode(context.project.project_id, "second", ("Custom",)),),
        )

    result = run_plugins(
        tmp_path,
        (
            MutationPlugin("second", PluginPhase.POST_DERIVATION, observe_first, priority=20),
            MutationPlugin("first", PluginPhase.POST_DERIVATION, add_first, priority=10),
        ),
    )
    assert calls == ["first", "second"]
    assert {node.local_id for node in result.snapshot.nodes}.issuperset({"first", "second"})
    assert result.logs[0].message == "first ran"
    assert result.diagnostics[0].code == "first.complete"


def test_runner_stamps_plugin_provenance_and_records_components(tmp_path: Path) -> None:
    def enrich(context: PluginContext) -> GraphMutation:
        finding = GraphNode(
            context.project.project_id,
            "finding",
            ("Finding",),
            freeze_properties({"pluginName": "scanner", "severity": "high"}),
        )
        edge = GraphEdge(
            context.project.project_id,
            context.graph.nodes[0].id,
            "FLAGGED_BY",
            finding.id,
            properties=freeze_properties({"pluginVersion": "1", "confidence": 1.0}),
        )
        return GraphMutation(context.project.project_id, (finding,), (edge,))

    plugin = MutationPlugin("scanner", PluginPhase.POST_DERIVATION, enrich)
    first = run_plugins(tmp_path, (plugin,)).snapshot
    second = run_plugins(tmp_path, (plugin,)).snapshot

    finding = next(node for node in first.nodes if node.local_id == "finding")
    assert finding.properties.to_dict() == {
        "pluginName": "scanner",
        "pluginVersion": "1",
        "severity": "high",
    }
    edge = next(edge for edge in first.edges if edge.relationship_type == "FLAGGED_BY")
    assert edge.properties.to_dict() == {
        "confidence": 1.0,
        "pluginName": "scanner",
        "pluginVersion": "1",
    }
    assert first.analysis_version.components == (("plugin:post_derivation:scanner", "1"),)
    assert first == second


def test_runner_rejects_conflicting_existing_component_version(tmp_path: Path) -> None:
    graph = candidate()
    existing = GraphSnapshot(
        graph.project,
        graph.snapshot_id,
        AnalysisVersion(
            graph.analysis_version.sdk_version,
            (("plugin:post_derivation:scanner", "2"),),
        ),
        graph.nodes,
        graph.edges,
    )

    def enrich(context: PluginContext) -> GraphMutation:
        return GraphMutation(context.project.project_id)

    with pytest.raises(PluginError, match="component version conflicts") as failure:
        run_plugins(
            tmp_path,
            (MutationPlugin("scanner", PluginPhase.POST_DERIVATION, enrich),),
            graph=existing,
        )
    assert isinstance(failure.value.__cause__, ModelValidationError)
    assert existing.analysis_version.components == (("plugin:post_derivation:scanner", "2"),)


@pytest.mark.parametrize(
    ("target", "properties"),
    (
        ("node", {"pluginName": "another"}),
        ("edge", {"pluginVersion": "2"}),
        ("node", {"pluginName": None}),
    ),
)
def test_runner_rejects_conflicting_caller_provenance(
    tmp_path: Path,
    target: str,
    properties: dict[str, object],
) -> None:
    def enrich(context: PluginContext) -> GraphMutation:
        finding = GraphNode(
            context.project.project_id,
            "finding",
            ("Finding",),
            freeze_properties(properties if target == "node" else None),
        )
        edge = GraphEdge(
            context.project.project_id,
            context.graph.nodes[0].id,
            "FLAGGED_BY",
            finding.id,
            properties=freeze_properties(properties if target == "edge" else None),
        )
        return GraphMutation(context.project.project_id, (finding,), (edge,))

    with pytest.raises(PluginError, match=r"reserved plugin(Name|Version) provenance"):
        run_plugins(
            tmp_path,
            (MutationPlugin("scanner", PluginPhase.POST_DERIVATION, enrich),),
        )


def test_pre_phase_is_visible_to_post_and_default_enrichment_preserves_derived_nodes(
    tmp_path: Path,
) -> None:
    original = candidate()
    derived = {
        node.id: node
        for node in original.nodes
        if "Community" in node.labels or "Process" in node.labels
    }

    def pre(context: PluginContext) -> GraphMutation:
        return GraphMutation(
            context.project.project_id,
            (GraphNode(context.project.project_id, "pre", ("PreSignal",)),),
        )

    def post(context: PluginContext) -> GraphMutation:
        assert any(node.local_id == "pre" for node in context.graph.nodes)
        assert any(node.local_id == "derived-process" for node in context.graph.nodes)
        return GraphMutation(
            context.project.project_id,
            (GraphNode(context.project.project_id, "finding", ("Finding", "Security")),),
        )

    def derive(graph: GraphSnapshot) -> GraphSnapshot:
        assert any(node.local_id == "pre" for node in graph.nodes)
        derived_process = GraphNode(
            graph.project.project_id,
            "derived-process",
            ("Process",),
            freeze_properties({"rank": 2}),
        )
        return GraphSnapshot(
            graph.project,
            graph.snapshot_id,
            graph.analysis_version,
            (*graph.nodes, derived_process),
            graph.edges,
        )

    result = run_plugins(
        tmp_path,
        (
            MutationPlugin("post", PluginPhase.POST_DERIVATION, post),
            MutationPlugin("pre", PluginPhase.PRE_DERIVATION, pre),
        ),
        derive=derive,
    )
    after = {node.id: node for node in result.snapshot.nodes if node.id in derived}
    assert after == derived
    assert [metadata.name for metadata in result.executed] == ["pre", "post"]
    assert result.snapshot.analysis_version.components == (
        ("plugin:post_derivation:post", "1"),
        ("plugin:pre_derivation:pre", "1"),
    )


def test_invalid_mutation_and_plugin_failure_roll_back_entire_candidate(tmp_path: Path) -> None:
    original = candidate()

    def add_valid(context: PluginContext) -> GraphMutation:
        return GraphMutation(
            context.project.project_id,
            (GraphNode(context.project.project_id, "temporary", ("Custom",)),),
        )

    def fail(context: PluginContext) -> GraphMutation:
        raise RuntimeError(f"scanner failed for {context.project.project_id}")

    with pytest.raises(PluginError, match="scanner failed") as failure:
        run_plugins(
            tmp_path,
            (
                MutationPlugin("valid", PluginPhase.POST_DERIVATION, add_valid, priority=1),
                MutationPlugin("failing", PluginPhase.POST_DERIVATION, fail, priority=2),
            ),
        )
    assert isinstance(failure.value.__cause__, RuntimeError)
    assert failure.value.plugin_name == "failing"
    assert failure.value.phase == PluginPhase.POST_DERIVATION.value
    assert "project=alpha" in (failure.value.context or "")
    assert not any(node.local_id == "temporary" for node in original.nodes)

    def invalid_edge(context: PluginContext) -> GraphMutation:
        missing = GraphNode(context.project.project_id, "missing", ("Symbol",))
        edge = GraphEdge(
            context.project.project_id,
            context.graph.nodes[0].id,
            "INVALID",
            missing.id,
        )
        return GraphMutation(context.project.project_id, edges=(edge,))

    with pytest.raises(PluginError, match="endpoints") as invalid:
        run_plugins(
            tmp_path,
            (MutationPlugin("invalid", PluginPhase.POST_DERIVATION, invalid_edge),),
        )
    assert invalid.value.__cause__ is not None


def test_unknown_and_incident_removals_are_rejected_without_mutating_input(
    tmp_path: Path,
) -> None:
    original = candidate_with_edge()

    def unknown_node(context: PluginContext) -> GraphMutation:
        return GraphMutation(context.project.project_id, removed_node_ids=("missing",))

    def unknown_edge(context: PluginContext) -> GraphMutation:
        return GraphMutation(context.project.project_id, removed_edge_ids=("missing",))

    def incident_node(context: PluginContext) -> GraphMutation:
        return GraphMutation(
            context.project.project_id,
            removed_node_ids=(context.graph.nodes[0].id,),
        )

    for name, callback, message in (
        ("unknown-node", unknown_node, "unknown"),
        ("unknown-edge", unknown_edge, "unknown"),
        ("incident", incident_node, "incident"),
    ):
        with pytest.raises(PluginError, match=message):
            run_plugins(
                tmp_path,
                (MutationPlugin(name, PluginPhase.POST_DERIVATION, callback),),
                graph=original,
            )
    assert len(original.nodes) == 4
    assert len(original.edges) == 1


def test_explicit_edge_and_node_removal_is_visible_and_bounded(tmp_path: Path) -> None:
    original = candidate_with_edge()
    removed_node = original.nodes[0]
    removed_edge = original.edges[0]

    def remove(context: PluginContext) -> GraphMutation:
        return GraphMutation(
            context.project.project_id,
            removed_node_ids=(removed_node.id,),
            removed_edge_ids=(removed_edge.id,),
        )

    def observe(context: PluginContext) -> GraphMutation:
        assert all(node.id != removed_node.id for node in context.graph.nodes)
        assert all(edge.id != removed_edge.id for edge in context.graph.edges)
        return GraphMutation(context.project.project_id)

    plugins = (
        MutationPlugin("remove", PluginPhase.POST_DERIVATION, remove, priority=1),
        MutationPlugin("observe", PluginPhase.POST_DERIVATION, observe, priority=2),
    )
    result = run_plugins(tmp_path, plugins, graph=original)
    assert len(result.snapshot.nodes) == 3
    assert result.snapshot.edges == ()
    with pytest.raises(PluginError, match="removal emission"):
        run_plugins(
            tmp_path,
            plugins[:1],
            graph=original,
            limits=LocalPluginLimits(max_removals_per_plugin=1),
        )


def test_multiple_edge_removal_keeps_unremoved_edges(tmp_path: Path) -> None:
    base = candidate()
    project = base.project.project_id
    nodes = tuple(GraphNode(project, f"chain-{index}", ("Symbol",)) for index in range(65))
    edges = tuple(
        GraphEdge(project, nodes[index].id, "CALLS", nodes[index + 1].id) for index in range(64)
    )
    graph = GraphSnapshot(
        base.project,
        base.snapshot_id,
        base.analysis_version,
        nodes,
        edges,
    )
    removed = tuple(edge.id for edge in edges[::2])

    def remove_many(context: PluginContext) -> GraphMutation:
        return GraphMutation(context.project.project_id, removed_edge_ids=removed)

    result = run_plugins(
        tmp_path,
        (MutationPlugin("remove-many", PluginPhase.POST_DERIVATION, remove_many),),
        graph=graph,
    )
    assert len(result.snapshot.edges) == 32
    removed_set = set(removed)
    assert {edge.id for edge in result.snapshot.edges} == {
        edge.id for edge in edges if edge.id not in removed_set
    }


def test_default_limits_and_deadline_are_valid() -> None:
    limits = LocalPluginLimits()
    assert limits.max_nodes_per_plugin == 10_000
    assert limits.max_edges_per_plugin == 20_000
    assert limits.max_removals_per_plugin == 20_000
    assert limits.max_total_work == 50_000
    assert DEFAULT_LOCAL_PLUGIN_TIMEOUT_SECONDS == 300.0
    with pytest.raises(ModelValidationError, match="positive"):
        LocalPluginLimits(max_total_work=0)


def test_derivation_time_does_not_count_against_the_plugin_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [1_000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    ran: list[str] = []

    def derive_slowly(graph: GraphSnapshot) -> GraphSnapshot:
        clock[0] += 2 * DEFAULT_LOCAL_PLUGIN_TIMEOUT_SECONDS
        return graph

    def record(context: PluginContext) -> GraphMutation:
        ran.append("post")
        return GraphMutation(context.project.project_id)

    run_plugins(
        tmp_path,
        (MutationPlugin("post", PluginPhase.POST_DERIVATION, record),),
        deadline=clock[0] + DEFAULT_LOCAL_PLUGIN_TIMEOUT_SECONDS,
        derive=derive_slowly,
    )
    assert ran == ["post"]


def test_bounds_cancellation_deadline_reporting_and_source_access(tmp_path: Path) -> None:
    (tmp_path / "source.txt").write_text("source text")

    def excessive(context: PluginContext) -> GraphMutation:
        nodes = tuple(
            GraphNode(context.project.project_id, f"extra-{index}", ("Custom",))
            for index in range(2)
        )
        return GraphMutation(context.project.project_id, nodes)

    with pytest.raises(PluginError, match="node emission"):
        run_plugins(
            tmp_path,
            (MutationPlugin("bounded", PluginPhase.POST_DERIVATION, excessive),),
            limits=LocalPluginLimits(max_nodes_per_plugin=1),
        )

    def one_node(context: PluginContext) -> GraphMutation:
        return GraphMutation(
            context.project.project_id,
            (
                GraphNode(
                    context.project.project_id, f"node-{len(context.graph.nodes)}", ("Custom",)
                ),
            ),
        )

    with pytest.raises(PluginError, match="aggregate"):
        run_plugins(
            tmp_path,
            (
                MutationPlugin("one", PluginPhase.POST_DERIVATION, one_node, priority=1),
                MutationPlugin("two", PluginPhase.POST_DERIVATION, one_node, priority=2),
            ),
            limits=LocalPluginLimits(max_total_work=1),
        )

    token = CancellationToken()
    token.cancel()
    with pytest.raises(PluginError, match="cancelled"):
        run_plugins(
            tmp_path,
            (MutationPlugin("cancelled", PluginPhase.POST_DERIVATION, excessive),),
            cancellation=token,
        )

    active_token = CancellationToken()

    def cancel_during_run(context: PluginContext) -> GraphMutation:
        active_token.cancel()
        return GraphMutation(context.project.project_id)

    with pytest.raises(PluginError, match="cancelled"):
        run_plugins(
            tmp_path,
            (MutationPlugin("cancel-during", PluginPhase.POST_DERIVATION, cancel_during_run),),
            cancellation=active_token,
        )
    with pytest.raises(PluginError, match="deadline"):
        run_plugins(
            tmp_path,
            (MutationPlugin("expired", PluginPhase.POST_DERIVATION, excessive),),
            deadline=time.monotonic() - 1,
        )

    reporter = BufferedPluginReporter()
    reporter.log(PluginLogLevel.INFO, "message", freeze_properties())
    reporter.diagnostic(PluginDiagnostic("fixture", "diagnostic"))
    assert reporter.logs[0].message == "message"
    assert reporter.diagnostics[0].code == "fixture"
    assert RepositorySourceReader(tmp_path).read_text("source.txt", 6) == "source"
    with pytest.raises(ModelValidationError, match="escapes"):
        RepositorySourceReader(tmp_path).read_text("../outside", 10)
