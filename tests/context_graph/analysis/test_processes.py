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

from vvaharness.context_graph_sdk.analysis.inputs import inputs_from_records
from vvaharness.context_graph_sdk.analysis.processes import (
    ProcessOptions,
    ProcessRecord,
    detect_processes,
)
from vvaharness.context_graph_sdk.errors import ModelValidationError
from vvaharness.context_graph_sdk.extractors.records import (
    ExtractionResult,
    FileExtraction,
    Symbol,
    symbol_id,
)
from vvaharness.context_graph_sdk.models import LocalRelationshipType
from vvaharness.context_graph_sdk.resolution.context import ResolutionResult


def make_symbol(name: str, path: str, label: str = "Function", owner: str = "") -> Symbol:
    return Symbol(
        id=symbol_id(label, path, name, owner),
        name=name,
        label=label,
        file_path=path,
        start_line=1,
        end_line=2,
        is_exported=True,
        language="go",
        owner_name=owner,
    )


class Fixture:
    def __init__(self) -> None:
        self.symbols: dict[str, Symbol] = {}
        self.result = ResolutionResult()

    def symbol(self, name: str, path: str, label: str = "Function", owner: str = "") -> Symbol:
        symbol = make_symbol(name, path, label, owner)
        self.symbols[symbol.id] = symbol
        return symbol

    def edge(
        self,
        source: Symbol,
        relationship: LocalRelationshipType,
        target: Symbol,
        confidence: float = 0.8,
    ) -> None:
        self.result.add_edge(source.id, relationship, target.id, {"confidence": confidence})

    def inputs(self):
        extraction = ExtractionResult(
            (("all", FileExtraction(symbols=tuple(self.symbols.values()))),)
        )
        return inputs_from_records(extraction, self.result)

    def detect(self, options: ProcessOptions | None = None) -> list[ProcessRecord]:
        return detect_processes(self.inputs(), {}, options or ProcessOptions(min_steps=2))


def chain(fixture: Fixture, prefix: str, path: str, length: int) -> list[Symbol]:
    nodes = [fixture.symbol(f"{prefix}{i}", path) for i in range(length)]
    for index in range(length - 1):
        fixture.edge(nodes[index], LocalRelationshipType.CALLS, nodes[index + 1])
    return nodes


def test_flow_contents_naming_and_step_order() -> None:
    fixture = Fixture()
    nodes = chain(fixture, "step", "engine/core.go", 4)
    records = fixture.detect()
    assert len(records) == 1
    record = records[0]
    assert record.name == "engine.step0-flow"
    assert record.entry_point_id == nodes[0].id
    assert [step for _, step in record.steps] == [1, 2, 3, 4]
    assert record.step_count == 4


def test_duplicate_flows_deduplicated_by_step_fingerprint() -> None:
    fixture = Fixture()
    main = chain(fixture, "bootstrap", "m/main.go", 3)
    # Two mutually-calling spawn targets trace identical step sets; the
    # fingerprint keeps only the first (smallest entry id) flow.
    a = fixture.symbol("twin_a", "m/g.go")
    b = fixture.symbol("twin_b", "m/g.go")
    fixture.edge(main[0], LocalRelationshipType.SPAWNS, a)
    fixture.edge(main[0], LocalRelationshipType.SPAWNS, b)
    fixture.edge(a, LocalRelationshipType.CALLS, b)
    fixture.edge(b, LocalRelationshipType.CALLS, a)
    records = fixture.detect()
    twin_records = [record for record in records if record.entry_point_id in (a.id, b.id)]
    assert len(twin_records) == 1
    assert twin_records[0].entry_point_id == min(a.id, b.id)


def test_depth_branching_and_min_step_bounds() -> None:
    fixture = Fixture()
    deep = chain(fixture, "deep", "m/deep.go", 8)
    records = fixture.detect(ProcessOptions(max_depth=3, min_steps=2))
    deep_record = next(r for r in records if r.entry_point_id == deep[0].id)
    assert deep_record.step_count == 4  # entry + 3 depth levels

    wide = Fixture()
    root = wide.symbol("root", "m/wide.go")
    children = [wide.symbol(f"child{i}", "m/wide.go") for i in range(12)]
    for child in children:
        wide.edge(root, LocalRelationshipType.CALLS, child)
    wide_records = wide.detect(ProcessOptions(max_branching=2, min_steps=2))
    # Depth-0 branching allows 2x the limit.
    assert wide_records[0].step_count == 1 + 4

    short = Fixture()
    chain(short, "short", "m/s.go", 2)
    assert short.detect(ProcessOptions(min_steps=3)) == []


def test_max_processes_is_finite_and_validated() -> None:
    fixture = Fixture()
    assert ProcessOptions().max_processes > 0
    for invalid in (0, -1, 100_001):
        with pytest.raises(ModelValidationError, match="max_processes"):
            fixture.detect(ProcessOptions(min_steps=2, max_processes=invalid))


def test_max_processes_bound_and_low_confidence_edges_skipped() -> None:
    fixture = Fixture()
    for index in range(5):
        chain(fixture, f"f{index}_", f"m/p{index}.go", 3)
    limited = fixture.detect(ProcessOptions(min_steps=2, max_processes=2))
    assert len(limited) == 2

    weak = Fixture()
    a = weak.symbol("one", "m/w.go")
    b = weak.symbol("two", "m/w.go")
    c = weak.symbol("three", "m/w.go")
    weak.edge(a, LocalRelationshipType.CALLS, b, confidence=0.8)
    weak.edge(b, LocalRelationshipType.CALLS, c, confidence=0.2)  # below MinConfidence
    records = weak.detect(ProcessOptions(min_steps=2))
    assert records[0].step_count == 2  # low-confidence edge not followed


def test_spawn_and_delegate_targets_become_entry_points() -> None:
    fixture = Fixture()
    main = chain(fixture, "bootstrap", "m/main.go", 3)
    worker = chain(fixture, "laborer", "m/worker.go", 3)
    fixture.edge(main[0], LocalRelationshipType.SPAWNS, worker[0])
    handler = chain(fixture, "handler", "m/handler.go", 4)
    fixture.edge(main[0], LocalRelationshipType.DELEGATES_TO, handler[0])
    records = fixture.detect(ProcessOptions(min_steps=2))
    entry_ids = {record.entry_point_id for record in records}
    assert worker[0].id in entry_ids  # spawn target
    assert handler[0].id in entry_ids  # delegate target (0 callers, >=3 callees)


def test_test_flows_are_dampened_below_production_flows() -> None:
    fixture = Fixture()
    production = chain(fixture, "production", "engine/run.go", 5)
    test_nodes = [fixture.symbol(f"trial{i}", "engine/run_test.go") for i in range(5)]
    for index in range(4):
        fixture.edge(test_nodes[index], LocalRelationshipType.CALLS, test_nodes[index + 1])
    records = detect_processes(
        fixture.inputs(), {}, ProcessOptions(min_steps=2, exclude_tests=False)
    )
    by_entry = {record.entry_point_id: record for record in records}
    assert by_entry[test_nodes[0].id].importance < by_entry[production[0].id].importance

    # Default options exclude test entry points entirely.
    default_records = fixture.detect(ProcessOptions(min_steps=2))
    assert test_nodes[0].id not in {record.entry_point_id for record in default_records}


def test_confidence_zero_edges_are_followed_as_unspecified() -> None:
    fixture = Fixture()
    a = fixture.symbol("zero_a", "m/z.go")
    b = fixture.symbol("zero_b", "m/z.go")
    c = fixture.symbol("zero_c", "m/z.go")
    fixture.edge(a, LocalRelationshipType.CALLS, b, confidence=0.8)
    # Confidence 0 means "unspecified" and must be followed; only explicit
    # low-but-positive confidence is pruned.
    fixture.result.add_edge(b.id, LocalRelationshipType.CALLS, c.id, {"confidence": 0.0})
    records = fixture.detect(ProcessOptions(min_steps=2))
    assert records[0].step_count == 3


def test_entry_point_score_uses_documented_formula() -> None:
    fixture = Fixture()
    nodes = chain(fixture, "bootstrap", "m/main.go", 3)
    record = fixture.detect()[0]
    # Formula: callees/(callers+1) * exported(2.0); the entry has one outgoing
    # CALLS edge, zero callers, and is exported.
    assert record.entry_point_score == 2.0
    assert record.entry_point_id == nodes[0].id


def test_pagerank_topology_excludes_own_entry_consistently() -> None:
    from vvaharness.context_graph_sdk.analysis.processes import flow_rank_topology

    # These exact matrices are the discriminating assertions for the
    # self-entry defect; a published-importance check cannot distinguish it
    # without reimplementing the importance formula.
    # Flow 0's steps contain its own entry ("p") plus one child entry ("c");
    # flow 1 is the child. Its own entry must not count toward out-degree,
    # so flow 0 splits its rank share across exactly one target.
    flow_steps = [["p", "x", "c"], ["c", "y"]]
    entry_to_index = {"p": 0, "c": 1}
    invokers, out_degree = flow_rank_topology(flow_steps, entry_to_index)
    assert invokers == [[], [0]]
    assert out_degree == [1, 0]

    # Two children: the share splits in half, never in thirds via the
    # self-entry (the previous defect counted "p" itself).
    flow_steps = [["p", "c", "d"], ["c"], ["d"]]
    entry_to_index = {"p": 0, "c": 1, "d": 2}
    invokers, out_degree = flow_rank_topology(flow_steps, entry_to_index)
    assert out_degree == [2, 0, 0]
    assert invokers == [[], [0], [0]]


def test_repeated_detection_is_identical() -> None:
    fixture = Fixture()
    main = chain(fixture, "core", "m/core.go", 5)
    helper = chain(fixture, "assist", "m/util.go", 3)
    fixture.edge(main[2], LocalRelationshipType.CALLS, helper[0])
    first = fixture.detect()
    for _ in range(3):
        assert fixture.detect() == first
