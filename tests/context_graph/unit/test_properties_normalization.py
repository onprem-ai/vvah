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

import math
from typing import cast

import pytest

from vvaharness.context_graph_sdk import (
    AnalysisVersion,
    FrozenMap,
    GraphEdge,
    GraphNode,
    GraphSnapshot,
    ModelValidationError,
    ProjectId,
    ProjectMetadata,
    SnapshotId,
    freeze_properties,
    graph_fingerprint,
    normalize_snapshot,
)
from vvaharness.context_graph_sdk.models import MAX_PROPERTY_ITEMS, PropertyValue, freeze_value


def build_snapshot(snapshot_id: str, reverse: bool = False) -> GraphSnapshot:
    project = ProjectId("alpha")
    nodes = [
        GraphNode(
            project,
            "a",
            ("Symbol", "Exported"),
            freeze_properties({"z": 2, "nested": {"b": True, "a": [1, "x"]}}),
        ),
        GraphNode(project, "b", ("File",), freeze_properties({"path": "src/a.py"})),
    ]
    edge = GraphEdge(
        project, nodes[1].id, "DEFINES", nodes[0].id, properties=freeze_properties({"line": 3})
    )
    if reverse:
        nodes.reverse()
    return GraphSnapshot(
        ProjectMetadata(project, "Alpha"),
        SnapshotId(snapshot_id),
        AnalysisVersion("0.1.0", (("python", "1"),)),
        tuple(nodes),
        (edge,),
    )


def test_recursive_properties_are_frozen_and_sorted() -> None:
    properties = freeze_properties({"z": [1, None], "a": {"y": 2, "x": False}})
    assert [key for key, _ in properties.entries] == ["a", "z"]
    assert properties.to_dict() == {"a": {"x": False, "y": 2}, "z": [1, None]}


@pytest.mark.parametrize("value", [b"bytes", object(), math.inf, math.nan])
def test_unsupported_property_values_are_rejected(value: object) -> None:
    with pytest.raises(ModelValidationError):
        freeze_properties({"bad": value})


def test_direct_frozen_map_construction_still_validates_values() -> None:
    with pytest.raises(ModelValidationError, match="unsupported frozen"):
        FrozenMap((("bad", cast(PropertyValue, object())),))


def test_freeze_value_is_idempotent_for_frozen_maps() -> None:
    frozen = freeze_properties({"value": [1, 2]})
    assert freeze_value(frozen) is frozen


def test_property_budget_is_shared_across_the_whole_tree() -> None:
    # Each child sequence is below the limit; only their aggregate is invalid.
    with pytest.raises(ModelValidationError, match="aggregate"):
        freeze_properties({"left": [0] * 5_000, "right": [0] * 5_000})
    with pytest.raises(ModelValidationError, match="aggregate"):
        FrozenMap((("items", cast(PropertyValue, (0,) * MAX_PROPERTY_ITEMS)),))


def test_property_budget_accepts_exact_boundary() -> None:
    value = freeze_properties({"items": [0] * (MAX_PROPERTY_ITEMS - 1)})
    assert len(cast(tuple[PropertyValue, ...], value["items"])) == MAX_PROPERTY_ITEMS - 1


def test_property_depth_is_bounded() -> None:
    nested: object = "leaf"
    for _ in range(10):
        nested = [nested]
    with pytest.raises(ModelValidationError, match="depth"):
        freeze_properties({"nested": nested})


def test_normalization_and_fingerprint_are_authoritative_and_deterministic() -> None:
    first = build_snapshot("s1")
    second = build_snapshot("s2", reverse=True)
    assert normalize_snapshot(first) == normalize_snapshot(second)
    assert graph_fingerprint(first) == graph_fingerprint(second)
    assert len(graph_fingerprint(first)) == 64
