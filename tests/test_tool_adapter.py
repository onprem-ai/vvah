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

"""Agentic parity: the in-process langchain-tool adapter for sdk/openai.

These tests pin the four parity claims the module's docstring makes, because each is a
claim about QUALITY that a scan cannot observe for itself:

* the tool stack really is materialised from the caller's own ToolBuilder,
* budgets meter the caller's OWN ToolCallBudget instances (shared spend and counters —
  not a clone with its own allowance),
* tool results pass through the redaction seam and the shared size cap,
* the EvidenceGate degradation is COUNTED and WARNED, never silently equated.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from langchain_core.tools import tool

from vvaharness.backends.harness import middleware_hooks
from vvaharness.backends.harness.deepagents.evidence_gate import EvidenceGate
from vvaharness.backends.harness.deepagents.tool_budget import ToolCallBudget
from vvaharness.backends.llm import tool_adapter
from vvaharness.util.counters import COUNTERS


@tool
def Probe(file: str, symbol: str = "x") -> dict:
    """Probe docstring reaching the model."""
    return {"file": file, "symbol": symbol}


@tool
def Boom(file: str) -> dict:
    """Raises, to prove a tool fault cannot kill the loop."""
    raise RuntimeError("cypher exploded with key sk-ant-SECRETVALUE1234567")


@tool
def Big(n: int = 1) -> str:
    """Returns a very large body, to prove the shared cap applies."""
    return "z" * 200_000


def _builder(*tools):
    """A ToolBuilder with the shipped contract: readers first, then the named fact tools."""
    def _build(options, *, allowed_tools=None):
        assert not allowed_tools, "the adapter must ask for NO reader tools"
        wanted = set(options.fact_tools)
        return [t for t in tools if t.name in wanted]
    return _build


# ── materialisation ──────────────────────────────────────────────────────────

def test_build_converts_langchain_tools_to_anthropic_schemas(tmp_path):
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",))
    assert stack is not None
    assert stack.names == ("Probe",)
    (schema,) = stack.schemas
    # The Anthropic shape, which sdk.agentic takes verbatim and openai.agentic converts
    # at its own boundary — one schema serves both routes.
    assert schema["name"] == "Probe"
    assert "Probe docstring" in schema["description"]
    assert schema["input_schema"]["type"] == "object"
    assert set(schema["input_schema"]["properties"]) == {"file", "symbol"}
    # `symbol` has a default, so it is optional; `file` does not, so it is required.
    assert schema["input_schema"]["required"] == ["file"]


def test_build_returns_none_when_there_is_nothing_to_carry(tmp_path):
    """None is the signal a stage route gate reads to withhold the tool paragraph."""
    assert tool_adapter.build(None, model="m", cwd=str(tmp_path),
                              fact_tools=("Probe",)) is None
    assert tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                              fact_tools=()) is None
    # A builder that yields nothing (no graph handle) is the live case.
    assert tool_adapter.build(_builder(), model="m", cwd=str(tmp_path),
                              fact_tools=("Probe",)) is None


def test_build_filters_out_tools_outside_fact_tools(tmp_path):
    """Belt to allowed_tools=()'s braces: a builder that ignores the argument can't smuggle."""
    def _greedy(options, *, allowed_tools=None):
        return [Probe, Big]

    stack = tool_adapter.build(_greedy, model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",))
    assert stack is not None
    assert stack.names == ("Probe",)


# ── dispatch ─────────────────────────────────────────────────────────────────

def test_dispatch_runs_the_tool_and_serialises_structured_results(tmp_path):
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",))
    out = stack.dispatch("Probe", {"file": "app.py", "symbol": "login"})
    assert '"file": "app.py"' in out
    assert '"symbol": "login"' in out


def test_dispatch_logs_one_line_per_owned_call(tmp_path, capsys):
    """One stderr line per dispatch this stack owns, matching whatever counter
    already tracks tool_calls_total in the caller's own agentic loop — the
    dispatch previously ran silently, so nothing printed the tool's name/args
    or how the call landed."""
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",))
    capsys.readouterr()
    stack.dispatch("Probe", {"file": "app.py", "symbol": "login"})
    err = capsys.readouterr().err
    assert err.count("[tool-adapter] tool Probe(") == 1


def test_dispatch_does_not_log_an_unowned_name(tmp_path, capsys):
    """A name this stack does not own returns None with no line — the localtools
    branch that actually runs it logs its own, separate line."""
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",))
    capsys.readouterr()
    stack.dispatch("Read", {"path": "app.py"})
    assert capsys.readouterr().err == ""


def test_dispatch_logs_a_refusal_and_an_error_too(tmp_path, capsys):
    """Every outcome the stack owns logs — refused, errored, or run — since
    tool_calls_total in the caller bumps once per dispatch regardless of which."""
    budget = ToolCallBudget(frozenset({"Probe"}), limit=0,
                            counter="t_adapter_log_refusal")
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",), parent_middleware=(budget,))
    capsys.readouterr()
    stack.dispatch("Probe", {"file": "app.py"})
    assert "[tool-adapter] tool Probe(" in capsys.readouterr().err

    boom_stack = tool_adapter.build(_builder(Boom), model="m", cwd=str(tmp_path),
                                    fact_tools=("Boom",))
    capsys.readouterr()
    boom_stack.dispatch("Boom", {"file": "app.py"})
    assert "[tool-adapter] tool Boom(" in capsys.readouterr().err


def test_dispatch_defers_unknown_names_so_localtools_still_run(tmp_path):
    """None is the extra_dispatch contract both loops implement; Read/Glob/Grep depend on it."""
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",))
    assert stack.dispatch("Read", {"path": "app.py"}) is None


def test_dispatch_turns_a_tool_fault_into_data_and_redacts_it(tmp_path):
    stack = tool_adapter.build(_builder(Boom), model="m", cwd=str(tmp_path),
                               fact_tools=("Boom",))
    out = stack.dispatch("Boom", {"file": "app.py"})
    assert out.startswith("ERROR: RuntimeError")
    # A raised message can carry a credential it read; it is masked like any other output.
    assert "SECRETVALUE1234567" not in out
    assert COUNTERS.snapshot().get("llm_adapter_tool_error_Boom", 0) >= 1


def test_dispatch_caps_an_oversized_result_with_the_shared_helper(tmp_path):
    from vvaharness.backends.llm import tools as localtools

    stack = tool_adapter.build(_builder(Big), model="m", cwd=str(tmp_path),
                               fact_tools=("Big",))
    out = stack.dispatch("Big", {})
    assert len(out) < 200_000
    assert len(out) <= localtools.TOOL_RESULT_CAP + 200
    assert "truncated" in out


def test_dispatch_masks_secrets_in_a_successful_tool_result(tmp_path):
    @tool
    def Leaky(file: str) -> str:
        """Returns a graph row that happens to contain a credential."""
        return "password = hunter2supersecret"

    stack = tool_adapter.build(_builder(Leaky), model="m", cwd=str(tmp_path),
                               fact_tools=("Leaky",))
    out = stack.dispatch("Leaky", {"file": "cfg.py"})
    assert "hunter2supersecret" not in out


# ── budget: the caller's OWN instances ───────────────────────────────────────

def test_budget_meters_the_callers_own_instance_not_a_clone(tmp_path):
    """The whole parity claim: same limit, same accumulated spend, same counters."""
    budget = ToolCallBudget(frozenset({"Probe"}), limit=2,
                            counter="t_adapter_budget_exhausted")
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",),
                               parent_middleware=(budget,))
    assert "app.py" in stack.dispatch("Probe", {"file": "app.py"})
    assert "b.py" in stack.dispatch("Probe", {"file": "b.py"})
    refused = stack.dispatch("Probe", {"file": "c.py"})
    assert "budget for this session is exhausted" in refused
    # The refusal came from the caller's instance: its own counter moved, and the
    # in-loop seam on the SAME object now refuses too (shared spend, not a copy).
    assert COUNTERS.snapshot().get("t_adapter_budget_exhausted", 0) >= 1
    assert budget.refusal_for("Probe") is not None


def test_budget_does_not_meter_a_name_it_does_not_own(tmp_path):
    budget = ToolCallBudget(frozenset({"Other"}), limit=0,
                            counter="t_adapter_unmetered")
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",),
                               parent_middleware=(budget,))
    assert "app.py" in stack.dispatch("Probe", {"file": "app.py"})


def test_middleware_without_a_refusal_seam_is_ignored_not_crashed_on(tmp_path):
    """TodoListMiddleware and friends ride in parent_middleware and have no refusal_for."""
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",),
                               parent_middleware=(SimpleNamespace(),))
    assert "app.py" in stack.dispatch("Probe", {"file": "app.py"})


# ── EvidenceGate: degraded to telemetry, and SAID so ─────────────────────────

def test_evidence_gate_degradation_is_counted_and_warned(tmp_path, capsys):
    gate = EvidenceGate(required_tools=frozenset({"Probe"}),
                        counter="t_adapter_gate")
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",),
                               parent_middleware=(gate,))
    assert stack.required == frozenset({"Probe"})
    before = COUNTERS.snapshot().get(tool_adapter.EVIDENCE_UNENFORCED_COUNTER, 0)
    middleware_hooks._WARNED.clear()
    stack.report_evidence_degradation(tag="s6 verify[1] f0", label="sdk")
    err = capsys.readouterr().err
    assert "WARN [sdk]" in err
    assert "already rejected" in err
    assert tool_adapter.EVIDENCE_UNENFORCED_COUNTER in err
    assert (COUNTERS.snapshot().get(tool_adapter.EVIDENCE_UNENFORCED_COUNTER, 0)
            == before + 1)


def test_evidence_gate_is_silent_when_a_required_tool_was_called(tmp_path, capsys):
    gate = EvidenceGate(required_tools=frozenset({"Probe"}),
                        counter="t_adapter_gate_ok")
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",),
                               parent_middleware=(gate,))
    stack.dispatch("Probe", {"file": "app.py"})
    before = COUNTERS.snapshot().get(tool_adapter.EVIDENCE_UNENFORCED_COUNTER, 0)
    capsys.readouterr()
    stack.report_evidence_degradation(tag="s6", label="sdk")
    assert capsys.readouterr().err == ""
    assert (COUNTERS.snapshot().get(tool_adapter.EVIDENCE_UNENFORCED_COUNTER, 0)
            == before)


def test_a_refused_call_does_not_count_as_evidence(tmp_path, capsys):
    """A budget refusal ran no tool, so it must not satisfy the evidence requirement."""
    budget = ToolCallBudget(frozenset({"Probe"}), limit=0,
                            counter="t_adapter_zero_budget")
    gate = EvidenceGate(required_tools=frozenset({"Probe"}),
                        counter="t_adapter_gate_refused")
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",),
                               parent_middleware=(budget, gate))
    assert "exhausted" in stack.dispatch("Probe", {"file": "app.py"})
    middleware_hooks._WARNED.clear()
    capsys.readouterr()
    stack.report_evidence_degradation(tag="s6", label="sdk")
    assert "WARN [sdk]" in capsys.readouterr().err


def test_invalid_args_are_rejected_before_budget_and_evidence_credit(tmp_path):
    """A capitalized key never reaches `invoke`: it must not spend the budget or
    satisfy the EvidenceGate, exactly like a budget refusal does not."""
    budget = ToolCallBudget(frozenset({"Probe"}), limit=1,
                            counter="t_adapter_validate_budget")
    gate = EvidenceGate(required_tools=frozenset({"Probe"}),
                        counter="t_adapter_validate_gate")
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",),
                               parent_middleware=(budget, gate))
    out = stack.dispatch("Probe", {"File": "app.py"})
    assert out.startswith("ERROR: ValidationError:")
    assert stack.exhausted_tools() == frozenset()
    assert stack.submit_guard() is not None


def test_no_required_tools_means_no_degradation_to_report(tmp_path, capsys):
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",))
    capsys.readouterr()
    stack.report_evidence_degradation(tag="s2", label="openai")
    assert capsys.readouterr().err == ""


def test_the_degradation_warning_fires_once_per_route_and_stage(tmp_path, capsys):
    gate = EvidenceGate(required_tools=frozenset({"Probe"}), counter="t_adapter_once")
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",), parent_middleware=(gate,))
    middleware_hooks._WARNED.clear()
    stack.report_evidence_degradation(tag="s6", label="sdk")
    assert "WARN [sdk]" in capsys.readouterr().err
    stack.report_evidence_degradation(tag="s6", label="sdk")
    assert capsys.readouterr().err == ""


# ── EvidenceGate: the submit_guard seam — enforced, not just reported ───────

def test_submit_guard_holds_when_no_required_tool_was_called(tmp_path):
    """Unlike the old telemetry-only path, `submit_guard` gives sdk/openai's
    forced-submit arm text to hand back and re-ask, exactly as ToolCallBudget's
    `refusal_for` gives the budget arm text — same instance, same counter."""
    gate = EvidenceGate(required_tools=frozenset({"Probe"}), max_rejections=1,
                        counter="t_adapter_submit_guard")
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",), parent_middleware=(gate,))
    before = COUNTERS.snapshot().get("t_adapter_submit_guard", 0)
    hold = stack.submit_guard()
    assert hold is not None
    assert "TraceReach(file, symbol)" in hold
    assert COUNTERS.snapshot().get("t_adapter_submit_guard", 0) == before + 1
    # max_rejections=1 is spent — the gate relents rather than holding forever.
    assert stack.submit_guard() is None


def test_submit_guard_allows_once_dispatch_fed_the_required_tool(tmp_path):
    """`ToolStack.dispatch` must feed the SAME EvidenceGate instance the adapter reads,
    not just its own local `_called` bookkeeping — otherwise submit_guard could never
    see evidence gathered through the adapter's own dispatch seam."""
    gate = EvidenceGate(required_tools=frozenset({"Probe"}),
                        counter="t_adapter_submit_guard_ok")
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",), parent_middleware=(gate,))
    assert stack.submit_guard() is not None
    stack.dispatch("Probe", {"file": "app.py"})
    assert stack.submit_guard() is None


def test_exhausted_tools_reports_a_spent_budget(tmp_path):
    """Fed to `sdk.agentic`/`openai.agentic` so they withdraw the name instead of
    letting the model keep spending turns on calls `dispatch` will only refuse."""
    budget = ToolCallBudget(frozenset({"Probe"}), limit=1,
                            counter="t_adapter_exhausted")
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",), parent_middleware=(budget,))
    assert stack.exhausted_tools() == frozenset()
    stack.dispatch("Probe", {"file": "app.py"})
    assert stack.exhausted_tools() == frozenset({"Probe"})


def test_exhausted_tools_ignores_middleware_with_no_seam(tmp_path):
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",),
                               parent_middleware=(SimpleNamespace(),))
    assert stack.exhausted_tools() == frozenset()


def test_submit_guard_ignores_middleware_with_no_hold_seam(tmp_path):
    """ToolCallBudget/TodoListMiddleware-shaped objects have no `hold_for_verdict`;
    they must be skipped, not crashed on, exactly like `_budget_refusal` skips a
    middleware with no `refusal_for`."""
    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",),
                               parent_middleware=(SimpleNamespace(),))
    assert stack.submit_guard() is None


def test_submit_guard_forwards_the_candidate_response(tmp_path):
    """A `hold_for_verdict` that inspects content (unlike EvidenceGate) must see the response."""
    seen = []

    class _ContentGate:
        def hold_for_verdict(self, response=None, available=None):
            seen.append(response)

    stack = tool_adapter.build(_builder(Probe), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe",),
                               parent_middleware=(_ContentGate(),))
    assert stack.submit_guard("the-candidate") is None
    assert seen == ["the-candidate"]


# ── the documented deepagents-only list is not faked ─────────────────────────

def test_the_adapter_publishes_no_todo_or_subagent_tool(tmp_path):
    """TodoList/subagents stay deepagents-only — documented, never faked.

    A prompt that mentions `write_todos` on a route where it does not exist is worse than
    one that does not: the model plans against a tool it cannot call.
    """
    stack = tool_adapter.build(_builder(Probe, Big), model="m", cwd=str(tmp_path),
                               fact_tools=("Probe", "Big"))
    published = {s["name"] for s in stack.schemas}
    assert not {"write_todos", "task", "Task", "Agent"} & published


@pytest.mark.parametrize("name", ["EVIDENCE_UNENFORCED_COUNTER", "ToolStack", "build"])
def test_public_surface(name):
    assert name in tool_adapter.__all__
