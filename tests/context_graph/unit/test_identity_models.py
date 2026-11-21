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

import hashlib

import pytest

from vvaharness.context_graph_sdk import (
    AnalysisVersion,
    CorrelationType,
    GraphEdge,
    GraphMutation,
    GraphNode,
    GraphSnapshot,
    ModelValidationError,
    ProjectId,
    ProjectMetadata,
    SnapshotId,
    freeze_properties,
    make_edge_id,
    make_global_id,
    make_local_id,
)


def expected_hash(namespace: str, *components: str) -> str:
    digest = hashlib.sha256(namespace.encode())
    for component in components:
        encoded = component.encode()
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return digest.hexdigest()


def test_project_and_snapshot_ids_validate_boundaries() -> None:
    assert str(ProjectId("org.project-1")) == "org.project-1"
    assert str(SnapshotId("snap_2026-01")) == "snap_2026-01"
    for invalid in ("", ":bad", "bad/id", "a" * 129):
        with pytest.raises(ModelValidationError):
            ProjectId(invalid)


def test_stable_ids_are_sha256_and_domain_separated() -> None:
    project = ProjectId("alpha")
    local = make_local_id("symbol", "src/a.py", "handler", "2")
    assert local == expected_hash("local:symbol", "src/a.py", "handler", "2")
    assert make_global_id(project, local) == expected_hash("global-node", "alpha", local)
    assert make_edge_id(project, "source", "CALLS", "target") == expected_hash(
        "local-edge", "alpha", "source", "CALLS", "target", ""
    )
    assert make_local_id("file", "ab", "c") != make_local_id("file", "a", "bc")


def test_snapshot_rejects_cross_project_nodes_and_missing_endpoints() -> None:
    alpha = ProjectId("alpha")
    beta = ProjectId("beta")
    a = GraphNode(alpha, "a", ("Symbol",))
    b = GraphNode(alpha, "b", ("Symbol",))
    cross = GraphNode(beta, "b", ("Symbol",))
    edge = GraphEdge(alpha, a.id, "CALLS", b.id)
    metadata = ProjectMetadata(alpha, "Alpha")
    version = AnalysisVersion("0.1.0")
    GraphSnapshot(metadata, SnapshotId("s1"), version, (b, a), (edge,))

    with pytest.raises(ModelValidationError, match="belong"):
        GraphSnapshot(metadata, SnapshotId("s1"), version, (a, cross))
    with pytest.raises(ModelValidationError, match="endpoints"):
        GraphSnapshot(metadata, SnapshotId("s1"), version, (a,), (edge,))


def test_mutation_rejects_cross_project_and_duplicate_records() -> None:
    alpha = ProjectId("alpha")
    beta_node = GraphNode(ProjectId("beta"), "node", ("Symbol",))
    with pytest.raises(ModelValidationError, match="mutation nodes"):
        GraphMutation(alpha, (beta_node,))
    node = GraphNode(alpha, "node", ("Symbol",))
    with pytest.raises(ModelValidationError, match="duplicate node"):
        GraphMutation(alpha, (node, node))
    with pytest.raises(ModelValidationError, match="duplicate removed edge"):
        GraphMutation(alpha, removed_edge_ids=("edge", "edge"))
    with pytest.raises(ModelValidationError, match="add and remove"):
        GraphMutation(alpha, (node,), removed_node_ids=(node.id,))


def test_project_graph_rejects_correlation_store_schema() -> None:
    project = ProjectId("alpha")
    node = GraphNode(project, "node", ("NodeRef",))
    with pytest.raises(ModelValidationError, match="correlation-store labels"):
        GraphSnapshot(
            ProjectMetadata(project, "Alpha"),
            SnapshotId("s1"),
            AnalysisVersion("0.1.0"),
            (node,),
        )
    ordinary = GraphNode(project, "ordinary", ("Symbol",), freeze_properties())
    with pytest.raises(ModelValidationError, match="correlation store"):
        GraphEdge(
            project,
            ordinary.id,
            CorrelationType.CROSS_REPO_CALLS.value,
            ordinary.id,
        )


def test_supplied_node_and_edge_ids_must_match_identity() -> None:
    project = ProjectId("alpha")
    with pytest.raises(ModelValidationError, match="global id"):
        GraphNode(project, "node", ("Symbol",), id="0" * 64)
    node = GraphNode(project, "node", ("Symbol",))
    with pytest.raises(ModelValidationError, match="edge id"):
        GraphEdge(project, node.id, "CALLS", node.id, id="0" * 64)
