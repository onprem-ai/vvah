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

from vvaharness.context_graph_sdk.analysis.inputs import inputs_from_snapshot
from vvaharness.context_graph_sdk.models import (
    AnalysisVersion,
    GraphNode,
    GraphSnapshot,
    ProjectId,
    ProjectMetadata,
    SnapshotId,
    freeze_properties,
)

PROJECT_ID = ProjectId("multilabel")


def node(local_id: str, labels: tuple[str, ...], name: str) -> GraphNode:
    return GraphNode(
        PROJECT_ID,
        local_id,
        labels,
        freeze_properties(
            {"name": name, "filePath": "m/a.go", "isExported": True, "language": "go"}
        ),
    )


def test_multi_label_nodes_pick_canonical_analysis_label() -> None:
    snapshot = GraphSnapshot(
        ProjectMetadata(PROJECT_ID, "Multi"),
        SnapshotId("s1"),
        AnalysisVersion("0"),
        (
            # GraphNode sorts labels, so "Aux" precedes "Function"; the
            # allowlist must still classify this node as a Function.
            node("fn", ("Function", "Aux"), "perform"),
            node("md", ("Auxiliary", "Method"), "act"),
            node("plain", ("Widget",), "item"),
        ),
    )
    inputs = inputs_from_snapshot(snapshot)
    assert inputs.nodes["fn"].label == "Function"
    assert inputs.nodes["md"].label == "Method"
    assert inputs.nodes["plain"].label == "Widget"
