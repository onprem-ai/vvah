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

import pytest

from vvaharness.context_graph_sdk import (
    AnalysisVersion,
    CorrelationEdge,
    CorrelationEndpointRole,
    CorrelationType,
    ModelValidationError,
    NodeRef,
    ProjectId,
    ProjectMetadata,
    ProjectSnapshot,
    SnapshotId,
    SnapshotLocator,
    make_global_id,
)
from vvaharness.context_graph_sdk.models import CatalogPublication, ResolvedCorrelation


def project_snapshot(
    project_name: str, snapshot_name: str, *, accepted: bool = True
) -> ProjectSnapshot:
    project_id = ProjectId(project_name)
    snapshot_id = SnapshotId(snapshot_name)
    return ProjectSnapshot(
        ProjectMetadata(project_id, project_name.title()),
        snapshot_id,
        SnapshotLocator(project_id, snapshot_id, f"projects/{project_name}/{snapshot_name}"),
        AnalysisVersion("0.1.0"),
        accepted,
    )


def node_ref(project_name: str, snapshot_name: str, local_id: str = "symbol") -> NodeRef:
    project_id = ProjectId(project_name)
    return NodeRef(
        project_id, SnapshotId(snapshot_name), local_id, make_global_id(project_id, local_id)
    )


def test_snapshot_locator_must_match_record() -> None:
    alpha = ProjectId("alpha")
    with pytest.raises(ModelValidationError, match="locator"):
        ProjectSnapshot(
            ProjectMetadata(alpha, "Alpha"),
            SnapshotId("s1"),
            SnapshotLocator(alpha, SnapshotId("s2"), "projects/alpha/s2"),
            AnalysisVersion("0.1.0"),
            True,
        )


def test_catalog_publication_requires_candidate_touching_persisted_refs() -> None:
    candidate = project_snapshot("alpha", "s2")
    source = node_ref("alpha", "s2")
    target = node_ref("beta", "s1")
    edge = CorrelationEdge(
        source,
        CorrelationType.CROSS_REPO_CALLS,
        target,
        "provider",
        "1",
        1.0,
        "identity",
    )
    publication = CatalogPublication(candidate, (source, target), (edge,))
    assert publication.snapshot == candidate
    with pytest.raises(ModelValidationError, match="persisted NodeRefs"):
        CatalogPublication(candidate, (source,), (edge,))
    unrelated = CorrelationEdge(
        node_ref("beta", "s1"),
        CorrelationType.CROSS_REPO_CALLS,
        node_ref("gamma", "s1"),
        "provider",
        "1",
        1.0,
        "identity",
    )
    with pytest.raises(ModelValidationError, match="candidate project"):
        CatalogPublication(candidate, (unrelated.source, unrelated.target), (unrelated,))


def test_node_ref_and_correlation_snapshot_invariants() -> None:
    source = node_ref("alpha", "s1")
    target = node_ref("beta", "s7")
    edge = CorrelationEdge(
        source,
        CorrelationType.CROSS_REPO_CALLS,
        target,
        "package-identity",
        "1",
        0.95,
        "matching authoritative package coordinates",
    )
    assert edge.source.snapshot_id == SnapshotId("s1")
    assert edge.target.snapshot_id == SnapshotId("s7")
    target_snapshot = project_snapshot("beta", "s7")
    assert (
        ResolvedCorrelation(edge, CorrelationEndpointRole.SOURCE, target_snapshot).related_snapshot
        == target_snapshot
    )
    source_snapshot = project_snapshot("alpha", "s1")
    assert (
        ResolvedCorrelation(edge, CorrelationEndpointRole.TARGET, source_snapshot).related_snapshot
        == source_snapshot
    )

    with pytest.raises(ModelValidationError, match="different projects"):
        CorrelationEdge(
            source, CorrelationType.SHARED_TYPE, node_ref("alpha", "s2"), "p", "1", 1.0, "same"
        )
    with pytest.raises(ModelValidationError, match="confidence"):
        CorrelationEdge(source, CorrelationType.SHARED_TYPE, target, "p", "1", 1.1, "bad")
    with pytest.raises(ModelValidationError, match="global id"):
        NodeRef(ProjectId("alpha"), SnapshotId("s1"), "symbol", "0" * 64)
