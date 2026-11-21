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

import pytest

from vvaharness.context_graph_sdk import (
    AnalysisVersion,
    CorrelationEdge,
    CorrelationType,
    FrozenMap,
    GraphNode,
    GraphSnapshot,
    ModelValidationError,
    NodeRef,
    PluginError,
    ProjectId,
    ProjectMetadata,
    ProjectSnapshot,
    SnapshotId,
    SnapshotLocator,
    freeze_properties,
)
from vvaharness.context_graph_sdk.pipeline import (
    CorrelationContext,
    PluginDiagnostic,
    PluginLogLevel,
)
from vvaharness.context_graph_sdk.plugins import PluginMetadata, PluginPhase
from vvaharness.context_graph_sdk.plugins.context import BufferedPluginReporter, CancellationToken
from vvaharness.context_graph_sdk.plugins.correlation import (
    BoundedAcceptedGraphReader,
    CorrelationEndpointValidator,
    CorrelationProviderRegistry,
    CorrelationRunner,
    ProviderRunLimits,
)


def snapshot(project_name: str, snapshot_name: str) -> GraphSnapshot:
    project = ProjectId(project_name)
    node = GraphNode(project, "api", ("Function",), freeze_properties({"name": "API"}))
    return GraphSnapshot(
        ProjectMetadata(project, project_name.title()),
        SnapshotId(snapshot_name),
        AnalysisVersion("0.1.0"),
        (node,),
    )


def record(graph: GraphSnapshot, path: str) -> ProjectSnapshot:
    locator = SnapshotLocator(graph.project.project_id, graph.snapshot_id, path)
    return ProjectSnapshot(graph.project, graph.snapshot_id, locator, graph.analysis_version, True)


class Provider:
    def __init__(self, name: str = "package", version: str = "1", *, count: int = 1) -> None:
        self.metadata = PluginMetadata(PluginPhase.CORRELATION, 0, name, version)
        self.count = count

    def correlate(self, context: CorrelationContext) -> tuple[CorrelationEdge, ...]:
        context.reporter.log(
            PluginLogLevel.INFO,
            "correlating package identity",
            freeze_properties({"provider": self.metadata.name}),
        )
        context.reporter.diagnostic(PluginDiagnostic("provider.run", "provider executed"))
        if not context.accepted:
            return ()
        candidate_node = context.candidate.nodes[0]
        peer = context.accepted[0]
        rows = context.graph_reader.query(
            peer.locator,
            "MATCH (n {id:$id}) RETURN n.localId AS localId",
            freeze_properties({"id": peer.project.project_id.value}),
            2,
        )
        del rows
        peer_ref = NodeRef(
            peer.project.project_id,
            peer.snapshot_id,
            "api",
            GraphNode(peer.project.project_id, "api", ("Function",)).id,
        )
        candidate_ref = NodeRef(
            candidate_node.project_id,
            context.candidate.snapshot_id,
            candidate_node.local_id,
            candidate_node.id,
        )
        return tuple(
            CorrelationEdge(
                candidate_ref,
                CorrelationType.SHARED_TYPE,
                peer_ref,
                self.metadata.name,
                self.metadata.version,
                1.0,
                "authoritative package identity",
            )
            for _ in range(self.count)
        )


class WrongOwnerProvider(Provider):
    def correlate(self, context: CorrelationContext) -> tuple[CorrelationEdge, ...]:
        edge = super().correlate(context)[0]
        return (
            CorrelationEdge(
                edge.source,
                edge.relationship_type,
                edge.target,
                "other",
                "1",
                edge.confidence,
                edge.reason,
            ),
        )


def accepted_reader(peer: GraphSnapshot, limits: ProviderRunLimits | None = None):
    peer_record = record(peer, f"projects/{peer.project.project_id}/s1")

    def execute(
        locator: SnapshotLocator,
        cypher: str,
        parameters: FrozenMap,
        row_limit: int,
        timeout: float,
    ) -> tuple[FrozenMap, ...]:
        del locator, cypher, parameters, row_limit, timeout
        return (freeze_properties({"localId": "api"}),)

    selected_limits = limits or ProviderRunLimits()
    deadline = time.monotonic() + 60
    return (
        peer_record,
        BoundedAcceptedGraphReader((peer_record,), execute, selected_limits, deadline),
        CorrelationEndpointValidator(
            (peer_record,), execute, selected_limits.max_total_edges, deadline
        ),
    )


def test_registry_manifests_order_and_missing_version_preflight() -> None:
    first = Provider("z", "1")
    second = Provider("a", "2")
    registry = CorrelationProviderRegistry((first, second))
    assert [provider.metadata.name for provider in registry] == ["a", "z"]
    manifests = registry.manifests(ProjectId("alpha"), SnapshotId("s1"))
    assert [(manifest.provider_name, manifest.provider_version) for manifest in manifests] == [
        ("a", "2"),
        ("z", "1"),
    ]
    with pytest.raises(ModelValidationError, match="duplicate"):
        CorrelationProviderRegistry((Provider("same"), Provider("same")))
    with pytest.raises(PluginError, match="version 9"):
        registry.preflight(
            ProjectId("alpha"),
            (type(manifests[0])(ProjectId("alpha"), SnapshotId("s1"), "a", "9"),),
            (),
        )


def test_runner_validates_ownership_endpoints_and_fanout() -> None:
    candidate = snapshot("alpha", "s2")
    peer = snapshot("beta", "s1")
    peer_record, reader, validator = accepted_reader(peer, ProviderRunLimits(max_reader_queries=1))
    registry = CorrelationProviderRegistry((Provider(),))
    result = CorrelationRunner().run(
        candidate,
        (peer_record,),
        registry,
        graph_reader=reader,
        endpoint_validator=validator,
        reporter=BufferedPluginReporter(),
        cancellation=CancellationToken(),
        deadline_monotonic=time.monotonic() + 60,
        configuration=freeze_properties(),
    )
    assert len(result.correlations) == 1
    assert len(result.node_refs) == 2
    assert result.manifests[0].provider_name == "package"
    assert result.logs[0].message == "correlating package identity"
    assert result.diagnostics[0].code == "provider.run"

    _, reader, validator = accepted_reader(peer)
    with pytest.raises(PluginError, match="ownership"):
        CorrelationRunner().run(
            candidate,
            (peer_record,),
            CorrelationProviderRegistry((WrongOwnerProvider(),)),
            graph_reader=reader,
            endpoint_validator=validator,
            reporter=BufferedPluginReporter(),
            cancellation=CancellationToken(),
            deadline_monotonic=time.monotonic() + 60,
            configuration=freeze_properties(),
        )
    _, reader, validator = accepted_reader(peer, ProviderRunLimits(max_edges_per_provider=1))
    with pytest.raises(PluginError, match="fan-out"):
        CorrelationRunner(ProviderRunLimits(max_edges_per_provider=1)).run(
            candidate,
            (peer_record,),
            CorrelationProviderRegistry((Provider(count=2),)),
            graph_reader=reader,
            endpoint_validator=validator,
            reporter=BufferedPluginReporter(),
            cancellation=CancellationToken(),
            deadline_monotonic=time.monotonic() + 60,
            configuration=freeze_properties(),
        )
