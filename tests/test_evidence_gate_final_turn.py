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

"""EvidenceGate and ModelCallBudget must not contradict each other on the last call.

The budget's final turn withdraws every tool but the outcome. With the gate composed OUTSIDE
the budget, a verdict missing graph evidence on that turn was rejected ("call a graph tool
now") and re-asked through the budget, which withdrew the tools again: two wasted full-context
calls, then a relent, on every session that reached the cap without a graph call. Now the
budget sits outside the gate, the gate accepts at once when the tools it would ask for are gone,
and the budget first spends one evidence turn on the graph call while the gate still needs it.
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from types import SimpleNamespace

from fixtures.ctx_builders import make_ctx
from langchain.agents.middleware.types import ModelRequest, ModelResponse
from langchain_core.messages import AIMessage
from langchain_core.tools import tool

import vvaharness.backends.harness.deepagents.evidence_gate as eg
from vvaharness.backends.harness.deepagents.evidence_gate import EvidenceGate
from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
from vvaharness.backends.harness.deepagents.tool_budget import ToolCallBudget
from vvaharness.codegraph.security.view import SecurityView
from vvaharness.pipeline.stages import s2
from vvaharness.pipeline.stages.replay import RecordTranscript
from vvaharness.pipeline.stages.s4 import session as s4s
from vvaharness.util.counters import COUNTERS


@tool("GraphImporters")
def graph_importers(file: str) -> str:
    """Who imports *file*."""
    return file


@tool("read_file")
def read_file(file_path: str) -> str:
    """Read *file_path*."""
    return file_path


@tool("write_todos")
def write_todos(todos: list[str]) -> str:
    """Update the plan."""
    return ""


@tool("ThreatModel")
def threat_model(threats: list[str]) -> str:
    """The outcome."""
    return ""


_ALL = [graph_importers, read_file, write_todos, threat_model]
_OUTCOME = frozenset({"ThreatModel"})


def _request(state: dict | None = None) -> ModelRequest:
    return ModelRequest(model=SimpleNamespace(), messages=[], system_message=None,
                        tool_choice=None, tools=list(_ALL), state=state or {}, runtime=None)


def _verdict() -> ModelResponse:
    return ModelResponse(result=[AIMessage(content="")], structured_response=object())


def _working() -> ModelResponse:
    return ModelResponse(result=[AIMessage(content="", tool_calls=[
        {"name": "read_file", "args": {"file_path": "app.py"}, "id": "c1"}])])


class _Model:
    """Scripted replies; records the tool names and last message each call was sent."""

    def __init__(self, *replies: ModelResponse | Callable[[], ModelResponse]) -> None:
        self._replies = list(replies)
        self.calls: list[tuple[set[str], str]] = []

    def __call__(self, request: ModelRequest) -> ModelResponse:
        last = request.messages[-1].content if request.messages else ""
        self.calls.append(({t.name for t in request.tools}, str(last)))
        reply = self._replies.pop(0)
        return reply() if callable(reply) else reply


def _session(budget: ModelCallBudget, gate: EvidenceGate, model: _Model, turns: int,
             state: dict | None = None) -> list[ModelResponse]:
    """*turns* agent-loop model calls through budget(outer) -> gate(inner) -> model."""
    return [budget.wrap_model_call(_request(state), lambda r: gate.wrap_model_call(r, model))
            for _ in range(turns)]


def _gate(**kw) -> EvidenceGate:
    return EvidenceGate(max_rejections=2, counter="s2_evidence_gate_rejected", **kw)


def test_a_verdict_on_the_final_turn_is_accepted_once_not_re_asked_twice():
    """Calls 1-3 never call a graph tool; call 4 is the final turn."""
    eg._WARNED_RELENTED.clear()
    gate = _gate(required_tools=frozenset({"GraphImporters"}))
    budget = ModelCallBudget(limit=4, outcome_tools=_OUTCOME,
                             counter="s2_model_call_budget_final_turn")
    model = _Model(_working(), _working(), _working(), _verdict())
    out = _session(budget, gate, model, 4)
    assert out[-1].structured_response is not None
    assert len(model.calls) == 4  # no re-ask: before the fix, calls 5 and 6 were rejected retries
    assert model.calls[-1][0] == {"ThreatModel"}
    assert COUNTERS.get("s2_evidence_gate_rejected") == 0
    assert COUNTERS.get("s2_evidence_gate_rejected_relented") == 1
    assert COUNTERS.get("s2_evidence_gate_rejected_relented_unsatisfiable") == 1
    assert COUNTERS.get("s2_evidence_gate_rejected_relented_missing_graph") == 1


def test_the_budget_spends_an_evidence_turn_on_the_graph_call_before_the_final_turn():
    gate = _gate(required_tools=frozenset({"GraphImporters"}))
    budget = ModelCallBudget(limit=2, outcome_tools=_OUTCOME, evidence_gate=gate,
                             counter="s2_model_call_budget_final_turn",
                             evidence_counter="s2_model_call_budget_evidence_turn")

    def graph_call() -> ModelResponse:
        gate.wrap_tool_call(SimpleNamespace(tool_call={"name": "GraphImporters"}), lambda r: None)
        return _working()

    model = _Model(_working(), graph_call, _verdict())
    _session(budget, gate, model, 3)
    (_, _), (evidence_tools, evidence_msg), (final_tools, final_msg) = model.calls
    assert evidence_tools == {"GraphImporters", "ThreatModel"}
    assert evidence_msg.startswith("ONE CALL BEFORE YOUR FINAL TURN")
    assert final_tools == {"ThreatModel"}
    assert final_msg.startswith("FINAL TURN")
    assert COUNTERS.get("s2_model_call_budget_evidence_turn") == 1
    assert COUNTERS.get("s2_model_call_budget_final_turn") == 1
    assert COUNTERS.get("s2_evidence_gate_rejected") == 0
    assert COUNTERS.get("s2_evidence_gate_rejected_relented") == 0


def test_a_verdict_on_the_evidence_turn_is_re_asked_for_the_graph_call_only():
    """The graph tool is still bound there, so the gate rejects; todos are not (no write_todos)."""
    gate = _gate(required_tools=frozenset({"GraphImporters"}))
    budget = ModelCallBudget(limit=2, outcome_tools=_OUTCOME, evidence_gate=gate)
    state = {"todos": [{"content": "trace the login handler", "status": "pending"}]}
    model = _Model(_working(), _verdict(), _working())
    _session(budget, gate, model, 2, state)
    nudge = model.calls[2][1]
    assert nudge.startswith("HOLD.")
    assert "GraphImporters" in nudge
    assert "trace the login handler" not in nudge
    assert COUNTERS.get("s2_evidence_gate_rejected") == 1


def test_the_evidence_turn_is_granted_once_and_never_once_the_gate_is_satisfied():
    gate = _gate(required_tools=frozenset({"GraphImporters"}))
    budget = ModelCallBudget(limit=1, outcome_tools=_OUTCOME, evidence_gate=gate)
    model = _Model(_working(), _working(), _working())
    _session(budget, gate, model, 3)
    assert [tools for tools, _ in model.calls][1:] == [{"ThreatModel"}, {"ThreatModel"}]
    assert COUNTERS.get("model_call_budget_evidence_turn") == 1

    satisfied = _gate(required_tools=frozenset({"GraphImporters"}))
    satisfied.wrap_tool_call(SimpleNamespace(tool_call={"name": "GraphImporters"}), lambda r: None)
    budget = ModelCallBudget(limit=1, outcome_tools=_OUTCOME, evidence_gate=satisfied)
    model = _Model(_working())
    _session(budget, satisfied, model, 1)
    assert model.calls[0][0] == {"ThreatModel"}
    assert COUNTERS.get("model_call_budget_evidence_turn") == 1  # unchanged


def test_an_unfinished_plan_on_the_final_turn_is_accepted_once_and_named():
    eg._WARNED_RELENTED.clear()
    gate = _gate()
    budget = ModelCallBudget(limit=2, outcome_tools=_OUTCOME)
    state = {"todos": [{"content": "trace the login handler", "status": "in_progress"}]}
    model = _Model(_working(), _verdict())
    _session(budget, gate, model, 2, state)
    assert len(model.calls) == 2
    assert COUNTERS.get("s2_evidence_gate_rejected_relented_unsatisfiable") == 1
    assert COUNTERS.get("s2_evidence_gate_rejected_relented_missing_plan") == 1
    assert COUNTERS.get("s2_evidence_gate_rejected_relented_missing_graph") == 0


def test_an_unfinished_plan_mid_session_is_still_rejected():
    gate = _gate()
    budget = ModelCallBudget(limit=4, outcome_tools=_OUTCOME)
    state = {"todos": [{"content": "trace the login handler", "status": "pending"}]}
    model = _Model(_working(), _verdict(), _working())
    _session(budget, gate, model, 2, state)
    assert "trace the login handler" in model.calls[2][1]
    assert COUNTERS.get("s2_evidence_gate_rejected") == 1


def test_a_relent_after_exhausted_rejections_names_its_reason(capsys):
    eg._WARNED_RELENTED.clear()
    gate = EvidenceGate(max_rejections=1, counter="s2_evidence_gate_rejected",
                        required_tools=frozenset({"GraphImporters"}))
    model = _Model(_verdict(), _verdict())
    gate.wrap_model_call(_request(), model)
    assert len(model.calls) == 2
    assert COUNTERS.get("s2_evidence_gate_rejected_relented") == 1
    assert COUNTERS.get("s2_evidence_gate_rejected_relented_unsatisfiable") == 0
    assert "shipped without graph-tool evidence" in capsys.readouterr().err


def test_the_async_path_accepts_a_final_turn_verdict_once():
    gate = _gate(required_tools=frozenset({"GraphImporters"}))
    budget = ModelCallBudget(limit=2, outcome_tools=_OUTCOME)
    model = _Model(_working(), _verdict())

    async def run() -> None:
        for _ in range(2):
            async def inner(r: ModelRequest) -> ModelResponse:
                async def call(rr: ModelRequest) -> ModelResponse:
                    return model(rr)
                return await gate.awrap_model_call(r, call)
            await budget.awrap_model_call(_request(), inner)

    asyncio.run(run())
    assert len(model.calls) == 2
    assert COUNTERS.get("s2_evidence_gate_rejected_relented_unsatisfiable") == 1


def _order(middleware) -> tuple[ModelCallBudget, EvidenceGate]:
    budget = next(m for m in middleware if isinstance(m, ModelCallBudget))
    gate = next(m for m in middleware if isinstance(m, EvidenceGate))
    assert middleware.index(budget) < middleware.index(gate)  # first entry is outermost
    # A tool budget outside the call budget withdraws its spent tools before the evidence turn
    assert all(middleware.index(t) < middleware.index(budget)
               for t in middleware if isinstance(t, ToolCallBudget))
    return budget, gate


def test_s2_puts_the_call_budget_outside_the_gate_and_links_them(monkeypatch):
    seen: dict = {}

    def fake_dispatch_agentic(_user_prompt, **kw):
        seen.update(kw)
        return '{"assets": [], "trust_boundaries": [], "threats": [], "open_questions": []}'

    monkeypatch.setattr(s2._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    cfg = SimpleNamespace(
        step2=SimpleNamespace(baseline="none", max_model_calls=4),
        models=SimpleNamespace(threatmodel=SimpleNamespace(id="m", via="deepagents")))
    ctx = make_ctx(graph_handle=SimpleNamespace(node_count=50, edge_count=100,
                                                security_view=SecurityView()))
    s2.run("/nonexistent-repo", "repo", cfg, [], [], ctx=ctx)
    middleware = list(seen["parent_middleware"])
    budget, gate = _order(middleware)
    assert budget._gate is gate
    # Inside the gate, as in S4, S6 and S8: a deadline replay then sees every re-ask and nudge
    recorder = next(m for m in middleware if isinstance(m, RecordTranscript))
    assert middleware.index(gate) < middleware.index(recorder)


def test_s4_puts_the_call_budget_outside_the_gate_and_links_them():
    s4cfg = SimpleNamespace(max_model_calls=8, planning=True, evidence_gate=True,
                            require_graph=True, cwe_tools=False)
    ctx = make_ctx(graph_handle=SimpleNamespace(node_count=50, edge_count=100))
    _, _, middleware = s4s._tool_setup(ctx, s4cfg)
    budget, gate = _order(list(middleware))
    assert budget._gate is gate


def test_s6_puts_the_call_budget_outside_the_gate_and_links_them():
    from test_s6_verify import _s6_cfg

    from vvaharness.pipeline.stages.s6 import session as s6s

    cfg = _s6_cfg("sdk")
    cfg.step6_verify.require_graph = True
    cfg.step6_verify.graph_tool_budget = 4
    cfg.step6_verify.max_model_calls = 6
    healthy = SimpleNamespace(node_count=50, edge_count=100)
    _, _, middleware = s6s._tool_setup(SimpleNamespace(graph_handle=healthy), cfg, 1)
    budget, gate = _order(list(middleware))
    assert budget._gate is gate


def test_s8_puts_the_call_budget_outside_the_gate_and_links_them():
    from vvaharness.pipeline.stages.s8 import session as s8s

    cfg = SimpleNamespace(step8=SimpleNamespace(max_turns=6, graph_tool_budget=4,
                                                require_graph=True, evidence_gate_refusals=2))
    ctx = make_ctx(graph_handle=SimpleNamespace(node_count=50, edge_count=100,
                                                security_view=SecurityView()))
    _, _, middleware = s8s._tools(ctx, cfg, True)
    budget, gate = _order(list(middleware))
    assert budget._gate is gate

