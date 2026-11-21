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

"""Opt-in fixed production ingestion loads used for release acceptance.

Set CONTEXT_GRAPH_RUN_FIXED_LOADS=1 to run the representative and larger
batteries. They are excluded from routine pytest runs because the larger case
creates 425,000 nodes and relationships in an embedded database.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from vvaharness.context_graph_sdk import (
    AnalysisVersion,
    GraphEdge,
    GraphNode,
    GraphSnapshot,
    ProjectId,
    ProjectMetadata,
    SnapshotId,
    Workspace,
)
from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory

pytestmark = pytest.mark.skipif(
    os.environ.get("CONTEXT_GRAPH_RUN_FIXED_LOADS") != "1",
    reason="fixed ingestion loads are release-only",
)


def fixed_snapshot(project_name: str, node_count: int, edge_count: int) -> GraphSnapshot:
    project = ProjectId(project_name)
    nodes = tuple(GraphNode(project, f"node-{index}", ("Symbol",)) for index in range(node_count))
    edges = tuple(
        GraphEdge(
            project,
            nodes[index % node_count].id,
            "CALLS",
            nodes[(index + 1) % node_count].id,
            discriminator=str(index),
        )
        for index in range(edge_count)
    )
    return GraphSnapshot(
        ProjectMetadata(project, project_name),
        SnapshotId("s1"),
        AnalysisVersion("acceptance"),
        nodes,
        edges,
    )


@pytest.mark.parametrize(("node_count", "edge_count"), ((6_500, 36_000), (65_000, 360_000)))
def test_fixed_production_ingestion_loads(tmp_path: Path, node_count: int, edge_count: int) -> None:
    with Workspace(tmp_path / "workspace", ArcadeDBBackendFactory()) as workspace:
        graph = workspace._publish_snapshot(fixed_snapshot("load", node_count, edge_count))
        accepted = workspace._catalog.accepted_snapshot(ProjectId("load"))
        assert accepted is not None
        integrity = Path(
            accepted.locator.database_path, ".context-graph-sdk-fingerprint"
        ).read_text()
        assert f'"nodeCount":{node_count}' in integrity
        assert f'"edgeCount":{edge_count}' in integrity
        assert graph.project_id == ProjectId("load")
