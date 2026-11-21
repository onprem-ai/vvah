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
import os

import pytest

from vvaharness.context_graph_sdk.analysis.communities import (
    is_connected,
    split_disconnected_communities,
)
from vvaharness.context_graph_sdk.analysis.leiden import (
    Adjacency,
    LeidenOptions,
    Objective,
    leiden,
    modularity,
    quality,
)


def undirected(edges: list[tuple[str, str, float]]) -> Adjacency:
    adjacency: Adjacency = {}
    for source, target, weight in edges:
        adjacency.setdefault(source, {})
        adjacency.setdefault(target, {})
        adjacency[source][target] = adjacency[source].get(target, 0.0) + weight
        adjacency[target][source] = adjacency[target].get(source, 0.0) + weight
    return adjacency


def clique(prefix: str, size: int) -> list[tuple[str, str, float]]:
    nodes = [f"{prefix}{i}" for i in range(size)]
    return [(nodes[i], nodes[j], 1.0) for i in range(size) for j in range(i + 1, size)]


def planted_cliques(count: int, size: int) -> Adjacency:
    """Ring of cliques joined by single bridges — unambiguous ground truth."""
    edges: list[tuple[str, str, float]] = []
    for index in range(count):
        edges.extend(clique(f"c{index:03d}_", size))
    for index in range(count):
        edges.append((f"c{index:03d}_0", f"c{(index + 1) % count:03d}_1", 1.0))
    return undirected(edges)


def groups(membership: dict[str, int]) -> dict[int, set[str]]:
    result: dict[int, set[str]] = {}
    for node, community in membership.items():
        result.setdefault(community, set()).add(node)
    return result


def test_two_triangles_partition_and_exact_modularity() -> None:
    adjacency = undirected([*clique("a", 3), *clique("b", 3), ("a0", "b0", 1.0)])
    result = leiden(adjacency)
    assert result.cluster_count == 2
    partition = groups(result.membership)
    assert {frozenset(m) for m in partition.values()} == {
        frozenset({"a0", "a1", "a2"}),
        frozenset({"b0", "b1", "b2"}),
    }
    # Hand-computed modularity for the optimal partition: 2*(3/7 - (7/14)^2).
    assert abs(result.quality - 0.35714285) < 0.001
    assert abs(modularity(adjacency, result.membership) - result.quality) < 1e-12


def test_planted_cliques_exact_cluster_count_for_all_objectives() -> None:
    adjacency = planted_cliques(8, 5)
    # CPM with the default resolution 1.0 keeps unit-weight cliques as
    # singletons (merge gain is exactly zero at maximum density), so the
    # planted test uses a resolution below the intra-clique density.
    cases = (
        LeidenOptions(objective=Objective.MODULARITY),
        LeidenOptions(objective=Objective.CPM, resolution=0.5),
        LeidenOptions(objective=Objective.ERDOS_RENYI),
    )
    for options in cases:
        result = leiden(adjacency, options)
        assert result.cluster_count == 8, options.objective
        for members in groups(result.membership).values():
            assert is_connected(adjacency, sorted(members))


def test_repeated_runs_with_seed_42_are_identical() -> None:
    adjacency = planted_cliques(12, 4)
    first = leiden(adjacency)
    for _ in range(3):
        again = leiden(adjacency)
        assert again.membership == first.membership
        assert again.quality == first.quality


def test_quality_does_not_decrease_with_more_iterations() -> None:
    adjacency = planted_cliques(10, 5)
    two = leiden(adjacency, LeidenOptions(max_iterations=2))
    converged = leiden(adjacency, LeidenOptions(max_iterations=-1))
    assert converged.quality >= two.quality - 1e-9


def test_cpm_resolution_moves_cluster_count_in_expected_direction() -> None:
    adjacency = planted_cliques(6, 6)
    low = leiden(adjacency, LeidenOptions(objective=Objective.CPM, resolution=0.05))
    high = leiden(adjacency, LeidenOptions(objective=Objective.CPM, resolution=1.0))
    assert high.cluster_count >= low.cluster_count


def test_invalid_weights_fall_back_to_singletons() -> None:
    adjacency: Adjacency = {"a": {"b": math.nan}, "b": {"a": math.nan}}
    result = leiden(adjacency)
    assert result.membership == {"a": 0, "b": 1}
    assert math.isnan(result.quality)
    negative: Adjacency = {"a": {"b": -1.0}, "b": {"a": -1.0}}
    assert leiden(negative).cluster_count == 2


def test_edgeless_and_empty_graphs() -> None:
    assert leiden({}).membership == {}
    lonely: Adjacency = {"a": {}, "b": {}}
    result = leiden(lonely)
    assert result.cluster_count == 2


def test_dense_and_sparse_planted_graphs_at_scale() -> None:
    dense = planted_cliques(50, 8)  # 400 nodes, dense within cliques
    dense_result = leiden(dense)
    assert dense_result.cluster_count == 50
    sparse = undirected(
        [(f"n{i:04d}", f"n{i + 1:04d}", 1.0) for i in range(999)]
    )  # 1000-node chain
    sparse_result = leiden(sparse)
    assert sparse_result.cluster_count > 1
    for members in groups(sparse_result.membership).values():
        assert is_connected(sparse, sorted(members))


@pytest.mark.skipif(
    os.environ.get("CONTEXT_GRAPH_RUN_SCALE_BENCHMARKS") != "1",
    reason="set CONTEXT_GRAPH_RUN_SCALE_BENCHMARKS=1 for the 10,000-node production benchmark",
)
def test_sparse_planted_graph_at_ten_thousand_nodes() -> None:
    sparse = undirected([(f"n{i:05d}", f"n{i + 1:05d}", 1.0) for i in range(9_999)])
    result = leiden(sparse)
    assert len(result.membership) == 10_000
    assert result.cluster_count > 1


@pytest.mark.skipif(
    os.environ.get("CONTEXT_GRAPH_RUN_SCALE_BENCHMARKS") != "1",
    reason="set CONTEXT_GRAPH_RUN_SCALE_BENCHMARKS=1 for the 10,000-node production benchmark",
)
def test_dense_planted_graph_at_ten_thousand_nodes() -> None:
    dense = planted_cliques(1_000, 10)
    result = leiden(dense)
    assert len(result.membership) == 10_000
    assert result.cluster_count == 1_000


def test_disconnected_community_split_guarantee() -> None:
    adjacency = undirected([("a", "b", 1.0), ("c", "d", 1.0)])
    forced = {"a": 0, "b": 0, "c": 0, "d": 0}
    split = split_disconnected_communities(adjacency, forced)
    partition = groups(split)
    assert {frozenset(m) for m in partition.values()} == {
        frozenset({"a", "b"}),
        frozenset({"c", "d"}),
    }


def test_option_none_versus_explicit_zero_semantics() -> None:
    adjacency = undirected([*clique("a", 4), *clique("b", 4), ("a0", "b0", 1.0)])
    default_cpm = leiden(adjacency, LeidenOptions(objective=Objective.CPM))
    # Explicit 0.0 is honored: without a penalty term, everything merges.
    zero_cpm = leiden(adjacency, LeidenOptions(objective=Objective.CPM, resolution=0.0))
    assert zero_cpm.cluster_count == 1
    assert default_cpm.cluster_count >= zero_cpm.cluster_count
    explicit_beta = leiden(adjacency, LeidenOptions(beta=0.01))
    default_beta = leiden(adjacency)
    assert explicit_beta.membership == default_beta.membership


def test_max_iterations_zero_keeps_initial_partition() -> None:
    adjacency = undirected([*clique("a", 3), *clique("b", 3), ("a0", "b0", 1.0)])
    # Zero means "no local-move iterations": singletons are returned as-is.
    result = leiden(adjacency, LeidenOptions(max_iterations=0))
    assert result.cluster_count == len(adjacency)
    seeded = leiden(
        adjacency,
        LeidenOptions(max_iterations=0, start_partition={node: 0 for node in adjacency}),
    )
    assert seeded.cluster_count == 1


def test_all_community_labels_unique_even_with_mass_collisions() -> None:
    from vvaharness.context_graph_sdk.analysis.communities import detect_communities
    from vvaharness.context_graph_sdk.analysis.inputs import AnalysisInputs, AnalysisNode

    inputs = AnalysisInputs()
    for index in range(105):
        for suffix in ("a", "b"):
            node_id = f"{suffix}{index:03d}"
            inputs.nodes[node_id] = AnalysisNode(
                node_id,
                "act",
                "Function",
                f"srv{index:03d}/engine/file.go",
                True,
                "go",
            )
        inputs.edges.append((f"a{index:03d}", f"b{index:03d}", "CALLS", 0.8))
    records = detect_communities(inputs)
    assert len(records) == 105
    names = [record.name for record in records]
    assert len(names) == len(set(names))


def test_quality_tolerance_against_known_value_for_cpm() -> None:
    adjacency = undirected([*clique("a", 4), *clique("b", 4), ("a0", "b0", 1.0)])
    membership = {f"a{i}": 0 for i in range(4)} | {f"b{i}": 1 for i in range(4)}
    # CPM with resolution 1: internal weight (both directions) = 2*12 = 24;
    # sum of squared cluster sizes = 32; total weight = 13.
    expected = (24 - 32) / (2 * 13.0)
    value = quality(adjacency, membership, LeidenOptions(objective=Objective.CPM))
    assert abs(value - expected) < 0.001
