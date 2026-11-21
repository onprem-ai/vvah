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

"""PRE_DERIVATION plugin mutations influence derived analysis; POST do not."""

from __future__ import annotations

import time

from vvaharness.context_graph_sdk.analysis import derive_snapshot
from vvaharness.context_graph_sdk.models import (
    AnalysisVersion,
    FrozenMap,
    GraphEdge,
    GraphMutation,
    GraphNode,
    GraphSnapshot,
    ProjectId,
    ProjectMetadata,
    SnapshotId,
    freeze_properties,
)
from vvaharness.context_graph_sdk.pipeline import PluginContext
from vvaharness.context_graph_sdk.plugins.base import PluginMetadata, PluginPhase
from vvaharness.context_graph_sdk.plugins.context import CancellationToken
from vvaharness.context_graph_sdk.plugins.registry import PluginRegistry
from vvaharness.context_graph_sdk.plugins.runner import LocalPluginRunner

PROJECT_ID = ProjectId("plugins")


class _Reader:
    def read_text(self, relative_path: str, max_bytes: int) -> str:
        return ""


def function_node(name: str, path: str, start: int) -> GraphNode:
    return GraphNode(
        PROJECT_ID,
        f"fn:{name}",
        ("Function",),
        freeze_properties(
            {
                "name": name,
                "filePath": path,
                "isExported": True,
                "language": "go",
                "startLine": start,
                "endLine": start + 1,
            }
        ),
    )


def calls_edge(source: GraphNode, target: GraphNode) -> GraphEdge:
    return GraphEdge(
        PROJECT_ID,
        source.id,
        "CALLS",
        target.id,
        properties=freeze_properties({"confidence": 0.8}),
    )


def base_snapshot() -> tuple[GraphSnapshot, GraphEdge]:
    chain = [function_node(f"step{i}", "m/core.go", i * 10) for i in range(4)]
    isolated = [function_node(f"island{i}", "m/island.go", i * 10) for i in range(3)]
    edges = [calls_edge(chain[i], chain[i + 1]) for i in range(3)]
    edges.extend(calls_edge(isolated[i], isolated[i + 1]) for i in range(2))
    snapshot = GraphSnapshot(
        ProjectMetadata(PROJECT_ID, "Plugins"),
        SnapshotId("s1"),
        AnalysisVersion("0"),
        tuple(chain + isolated),
        tuple(edges),
    )
    # A bridge edge that a plugin may add: it merges both call chains.
    bridge = calls_edge(chain[3], isolated[0])
    return snapshot, bridge


class BridgePlugin:
    def __init__(self, phase: PluginPhase, bridge: GraphEdge) -> None:
        self.metadata = PluginMetadata(phase, 0, "bridge", "1")
        self._bridge = bridge

    def enrich(self, context: PluginContext) -> GraphMutation:
        return GraphMutation(PROJECT_ID, edges=(self._bridge,))


def run_with(plugin: BridgePlugin | None) -> GraphSnapshot:
    snapshot, _ = base_snapshot()
    registry = PluginRegistry((plugin,) if plugin is not None else ())
    result = LocalPluginRunner().run(
        snapshot,
        registry,
        source_reader=_Reader(),
        cancellation=CancellationToken(),
        deadline_monotonic=time.monotonic() + 60.0,
        configuration=FrozenMap(),
        derive=derive_snapshot,
    )
    return result.snapshot


def derived_view(snapshot: GraphSnapshot) -> tuple[set[tuple[str, int]], set[str]]:
    communities: set[tuple[str, int]] = set()
    processes: set[str] = set()
    for node in snapshot.nodes:
        properties = node.properties.to_dict()
        if "Community" in node.labels:
            name = properties["name"]
            size = properties["size"]
            assert isinstance(name, str) and isinstance(size, int)
            communities.add((name, size))
        if "Process" in node.labels:
            process_name = properties["name"]
            assert isinstance(process_name, str)
            processes.add(process_name)
    return communities, processes


def test_no_plugin_path_still_derives() -> None:
    communities, processes = derived_view(run_with(None))
    assert {size for _, size in communities} == {4, 3}
    assert processes == {"m.step0-flow", "m.island0-flow"}


def test_pre_derivation_plugin_edge_changes_communities_and_processes() -> None:
    _, bridge = base_snapshot()
    pre = BridgePlugin(PluginPhase.PRE_DERIVATION, bridge)
    communities, processes = derived_view(run_with(pre))
    baseline_communities, baseline_processes = derived_view(run_with(None))
    # The bridge visibly changes the partition and merges the island flow
    # into the main flow (island0 is no longer an entry point).
    assert communities != baseline_communities
    assert processes == {"m.step0-flow"}
    assert baseline_processes == {"m.step0-flow", "m.island0-flow"}


def test_post_derivation_plugin_edge_does_not_change_derived_analysis() -> None:
    _, bridge = base_snapshot()
    post = BridgePlugin(PluginPhase.POST_DERIVATION, bridge)
    result = run_with(post)
    communities, processes = derived_view(result)
    baseline_communities, baseline_processes = derived_view(run_with(None))
    assert communities == baseline_communities
    assert processes == baseline_processes
    # The post-phase edge itself is still present in the published graph.
    assert any(edge.relationship_type == "CALLS" and edge.id == bridge.id for edge in result.edges)
