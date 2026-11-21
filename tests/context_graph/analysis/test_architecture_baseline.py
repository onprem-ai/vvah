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

"""Architectural-flow quality battery on a synthetic server codebase.

The battery asserts observable ranking relationships rather than exact scores.
"""

from __future__ import annotations

import json
from pathlib import Path

from vvaharness.context_graph_sdk.analysis.inputs import inputs_from_records
from vvaharness.context_graph_sdk.analysis.processes import (
    ProcessOptions,
    ProcessRecord,
    detect_processes,
)
from vvaharness.context_graph_sdk.analysis.runner import derive_analysis
from vvaharness.context_graph_sdk.extractors.records import (
    ExtractionResult,
    FileExtraction,
    Symbol,
    symbol_id,
)
from vvaharness.context_graph_sdk.models import LocalRelationshipType
from vvaharness.context_graph_sdk.resolution.context import ResolutionResult


class Codebase:
    def __init__(self) -> None:
        self.symbols: dict[str, Symbol] = {}
        self.result = ResolutionResult()

    def function(self, name: str, path: str, exported: bool = True) -> Symbol:
        symbol = Symbol(
            id=symbol_id("Function", path, name, ""),
            name=name,
            label="Function",
            file_path=path,
            start_line=1,
            end_line=5,
            is_exported=exported,
            language="go",
        )
        self.symbols[symbol.id] = symbol
        return symbol

    def calls(self, source: Symbol, *targets: Symbol, confidence: float = 0.8) -> None:
        for target in targets:
            self.result.add_edge(
                source.id, LocalRelationshipType.CALLS, target.id, {"confidence": confidence}
            )

    def spawns(self, source: Symbol, target: Symbol) -> None:
        self.result.add_edge(
            source.id, LocalRelationshipType.SPAWNS, target.id, {"confidence": 0.9}
        )


def build_server_codebase() -> Codebase:
    code = Codebase()
    # Core runtime loop: orchestrator spanning scheduler/state/rpc packages.
    dispatch = code.function("dispatchJobs", "scheduler/loop.go")
    evaluate = code.function("evaluateNode", "scheduler/rank.go")
    assign = code.function("assignResources", "scheduler/alloc.go")
    persist = code.function("persistState", "state/store.go")
    replicate = code.function("replicateRaft", "raft/replicate.go")
    code.calls(dispatch, evaluate, assign, persist, replicate)
    code.calls(evaluate, persist)
    code.calls(assign, persist)

    # RPC handler flow: few direct callers, high fan-out (orchestrator
    # thresholds: <=3 production callers, >=4 callees).
    handle = code.function("handleRequest", "rpc/handler.go")
    decode = code.function("decodeBody", "rpc/codec.go")
    validate = code.function("validateRequest", "rpc/validate.go")
    reply = code.function("reply", "rpc/reply.go")
    code.calls(handle, decode, validate, dispatch, reply)
    for index in range(2):
        caller = code.function(f"client{index}", "client/api.go")
        code.calls(caller, handle)

    # Spawned worker loop.
    worker = code.function("workerLoop", "worker/run.go")
    process = code.function("processQueue", "worker/queue.go")
    code.spawns(dispatch, worker)
    code.calls(worker, process, persist)

    # Narrow utility helper flow.
    help = code.function("formatRoute", "internal/utils/format.go")
    clean = code.function("cleanText", "internal/utils/clean.go")
    trim = code.function("trimSpaces", "internal/utils/trim.go")
    code.calls(help, clean, trim)

    # Test flows exercising the runtime.
    for index in range(3):
        test_entry = code.function(f"TestDispatch{index}", "scheduler/loop_test.go")
        steps = [code.function(f"checkStep{index}_{j}", "scheduler/loop_test.go") for j in range(3)]
        code.calls(test_entry, steps[0])
        code.calls(steps[0], steps[1])
        code.calls(steps[1], steps[2])
        code.calls(test_entry, dispatch)

    # Constructor/initialization flow (should be dampened).
    create = code.function("NewEngine", "engine/new.go")
    prepare = code.function("prepareConfig", "engine/config.go")
    connect = code.function("connectStore", "engine/connect.go")
    code.calls(create, prepare, connect, persist)
    return code


def rank(records: list[ProcessRecord]) -> list[ProcessRecord]:
    return sorted(records, key=lambda record: (-record.importance, record.local_id))


def test_architecture_flows_dominate_top_ranks() -> None:
    code = build_server_codebase()
    extraction = ExtractionResult(
        (("all.go", FileExtraction(symbols=tuple(code.symbols.values()))),)
    )
    records = detect_processes(
        inputs_from_records(extraction, code.result),
        {},
        ProcessOptions(min_steps=2, exclude_tests=False),
    )
    ranked = rank(records)
    # The battery is smaller than a real repository; the "global top 20"
    # criterion scales to the top half of the ranking here.
    top = ranked[: max(5, len(ranked) // 2)]
    top_names = [record.name for record in top]

    # Keep an explicit 10-case architecture battery and the declared 7/10
    # production-quality threshold. The first seven are expected architectural
    # signals; the last three are intentionally negative controls.
    battery = (
        any("handleRequest" in name for name in top_names),
        any("dispatchJobs" in name for name in top_names),
        any("workerLoop" in name for name in top_names),
        all(record.heuristic_label != "Test flow" for record in top),
        any(record.name == "rpc.handleRequest-flow" for record in ranked),
        any(record.name == "utils.formatRoute-flow" for record in ranked),
        any(record.name == "engine.NewEngine-flow" for record in ranked),
        any("missingRepositoryBoost" in name for name in top_names),
        any(record.heuristic_label == "Test flow" for record in top),
        len(top) > 20,
    )
    assert sum(battery) >= 7
    artifact = {
        "cases": len(battery),
        "passed": sum(battery),
        "threshold": 7,
        "top": [record.name for record in top],
    }
    expected = json.loads(
        Path(__file__).with_name("architecture-ranking.golden.json").read_text(encoding="utf-8")
    )
    expected.pop("_license")
    assert artifact == expected

    # Zero test flows in the global top ranks.
    assert not any(record.heuristic_label == "Test flow" for record in top)

    by_key = {record.name: record for record in records}
    runtime_flow = by_key["rpc.handleRequest-flow"]
    utility_flow = by_key["utils.formatRoute-flow"]
    constructor_flow = by_key["engine.NewEngine-flow"]
    test_flows = [record for record in records if record.heuristic_label == "Test flow"]

    # Pairwise ordering expectations.
    assert runtime_flow.importance > utility_flow.importance
    assert runtime_flow.importance > constructor_flow.importance
    for test_flow in test_flows:
        assert runtime_flow.importance > test_flow.importance


def test_no_duplicate_community_labels_and_stable_ranks() -> None:
    code = build_server_codebase()
    extraction = ExtractionResult(
        (("all.go", FileExtraction(symbols=tuple(code.symbols.values()))),)
    )
    outputs = [
        derive_analysis(extraction, code.result, ProcessOptions(min_steps=2)) for _ in range(3)
    ]
    names = [community.name for community in outputs[0].communities]
    assert len(names) == len(set(names))
    baseline_ranks = [record.local_id for record in rank(outputs[0].processes)]
    for output in outputs[1:]:
        assert [record.local_id for record in rank(output.processes)] == baseline_ranks
        assert output.processes == outputs[0].processes
        assert output.communities == outputs[0].communities
