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

"""s4/session.py's dispatch wiring: what each session receives (output ceiling, turn
and call limits, tool list, graph-gated prompts), the json-repair re-ask included,
and fresh middleware on every attempt."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fixtures.ctx_builders import make_ctx
from langchain.agents.middleware import TodoListMiddleware

from vvaharness.backends.harness.models import CallTimeoutError
from vvaharness.codegraph.tools import GRAPH_TOOL_NAMES
from vvaharness.models import ContextPackage, Finding, VulnClass
from vvaharness.models.scan.work import InvestigationUnit
from vvaharness.pipeline.stages.replay import Transcript
from vvaharness.pipeline.stages.s2 import session as s2_session
from vvaharness.pipeline.stages.s4 import session as s4_session
from vvaharness.pipeline.stages.s6 import session as s6_session


def _ctx() -> ContextPackage:
    return ContextPackage(repo_root="/nonexistent-repo", language="python")


def _unit(**kw) -> InvestigationUnit:
    return InvestigationUnit(
        id="threat-t1", threat="t", surface="ep", actor="remote_unauth",
        asset="a", impact="high", likelihood="possible", **kw,
    )


def _cfg(**step4_kwargs) -> SimpleNamespace:
    return SimpleNamespace(
        step4=SimpleNamespace(
            planning=False, cwe_tools=False,
            **step4_kwargs,
        ),
        models=SimpleNamespace(deepdive=SimpleNamespace(id="claude-test", via="sdk")),
    )


def _refuted_reply(unit_id: str) -> str:
    return json.dumps({"unit_id": unit_id, "verdict": "refuted",
                       "rationale": "no reachable sink", "findings": []})


def test_investigate_unit_forwards_the_hardcoded_max_tokens(monkeypatch):
    """The S4 output-token budget is hardcoded now (_MAX_TOKENS); a config override has no effect."""
    captured = {}

    def fake_dispatch_agentic(*_a, **kw):
        captured.update(kw)
        return _refuted_reply("threat-t1")

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    unit = _unit()
    s4_session.investigate_unit(unit, _ctx(), Path("/nonexistent-repo"),
                                _cfg(max_tokens=48000))
    assert captured["max_output_tokens"] == s4_session._MAX_TOKENS


# ─────────────────────────────────────────────────────────────────────────────
# build_system_prompt() used to unconditionally
# include the six-graph-tools duty regardless of whether a graph was actually
# registered on the session (graph_tools.py's `_graph_tools` builds an empty
# tool list when `ctx.graph_handle is None`, the same as `_ctx()` here) --
# telling the model it has tools it cannot call. The follow-up widened the
# same gate to every other prompt that named a graph tool: the shell duty's
# hand-off, the planner's step 3 (TodoListMiddleware), the sweep's
# REACHABILITY pass and the community block of the first user turn -- so the
# assertion runs over the FULL rendered set, not the system prompt alone.
# ─────────────────────────────────────────────────────────────────────────────

_HEALTHY_GRAPH = SimpleNamespace(node_count=50, edge_count=100)
_BATCH_REPLY = json.dumps({"outcomes": [json.loads(_refuted_reply("threat-t1"))]})


def _capture_dispatch(monkeypatch, reply: str) -> dict:
    """Stub dispatch_agentic, keeping its first user turn and every keyword it got."""
    captured = {}

    def fake_dispatch_agentic(prompt, **kw):
        captured["prompt"] = prompt
        captured.update(kw)
        return reply

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    return captured


def _rendered_prompt_set(captured: dict) -> str:
    """Everything the model is told: system prompt, first user turn, and the planner's
    system prompt (`TodoListMiddleware` injects it when step4.planning is on)."""
    plan = [m.system_prompt for m in captured["parent_middleware"]
            if isinstance(m, TodoListMiddleware)]
    assert plan, "planning must be on so the plan prompt is part of the rendered set"
    return "\n".join([captured["system_prompt"], captured["prompt"], *plan])


def _planning_cfg(**step4_kwargs) -> SimpleNamespace:
    cfg = _cfg(**step4_kwargs)
    cfg.step4.planning = True  # so the plan prompt is part of the rendered set
    return cfg


def _assert_graph_tools_named(rendered: str, expected: bool) -> None:
    for name in GRAPH_TOOL_NAMES:
        assert (name in rendered) is expected, (
            f"{name} {'missing with a real graph' if expected else 'named with no graph'} "
            "registered")


@pytest.mark.parametrize("override", [None, 3])
@pytest.mark.parametrize(("section", "default", "build"), [
    ("step2", 64, lambda cfg: s2_session._call_budget(cfg, None)),
    ("step4", 50, lambda cfg: s4_session._call_budget(cfg, "InvestigationOutcome")),
    ("step6_verify", 50, lambda cfg: s6_session._call_budget(cfg, 1)),
])
def test_the_session_model_call_cap_comes_from_config(section, default, build, override):
    knobs = {} if override is None else {"max_model_calls": override}
    cfg = SimpleNamespace(**{section: SimpleNamespace(**knobs)})
    assert build(cfg)._limit == (default if override is None else override)


def test_a_batched_session_with_no_call_cap_renders_the_unbudgeted_plan(monkeypatch):
    captured = _capture_dispatch(monkeypatch, _BATCH_REPLY)
    second = _unit().model_copy(update={"id": "threat-t2"})
    s4_session._batch_reply([_unit(), second], _ctx(), Path("/nonexistent-repo"),
                            _planning_cfg(max_model_calls=0))
    assert "MODEL CALLS FOR THIS" not in captured["prompt"]
    assert s4_session.session_call_budget(_cfg(max_model_calls=0), 2) == 0


@pytest.mark.parametrize(("step4", "expected"), [({"max_turns": 7}, 7), ({}, 100)])
def test_the_session_turn_limit_comes_from_config(monkeypatch, step4, expected):
    cfg = _cfg(**step4)
    captured = _capture_dispatch(monkeypatch, _refuted_reply("threat-t1"))
    s4_session.investigate_unit(_unit(), _ctx(), Path("/nonexistent-repo"), cfg)
    assert captured["max_turns"] == expected
    captured = _capture_dispatch(monkeypatch, _BATCH_REPLY)
    s4_session._batch_reply([_unit()], _ctx(), Path("/nonexistent-repo"), cfg)
    assert captured["max_turns"] == expected


@pytest.mark.parametrize("max_model_calls", [0, 3])  # the breadth and the budgeted sweep
def test_investigate_unit_prompt_set_names_no_graph_tool_when_ctx_has_no_graph_handle(
        monkeypatch, max_model_calls):
    captured = _capture_dispatch(monkeypatch, _refuted_reply("threat-t1"))
    s4_session.investigate_unit(_unit(communities=["auth"]), _ctx(),
                                Path("/nonexistent-repo"),
                                _planning_cfg(max_model_calls=max_model_calls))
    rendered = _rendered_prompt_set(captured)
    assert "You have five graph tools" not in rendered
    _assert_graph_tools_named(rendered, expected=False)
    assert "CALL-GRAPH NEIGHBOURHOODS:\n  auth\n" in rendered  # the names stay as context


@pytest.mark.parametrize("max_model_calls", [0, 3])
def test_investigate_unit_prompt_set_names_graph_tools_when_a_real_graph_is_present(
        monkeypatch, max_model_calls):
    captured = _capture_dispatch(monkeypatch, _refuted_reply("threat-t1"))
    ctx = ContextPackage(repo_root="/nonexistent-repo", language="python",
                         graph_handle=_HEALTHY_GRAPH)
    s4_session.investigate_unit(_unit(communities=["auth"]), ctx, Path("/nonexistent-repo"),
                                _planning_cfg(max_model_calls=max_model_calls))
    rendered = _rendered_prompt_set(captured)
    assert "You have five graph tools" in rendered
    _assert_graph_tools_named(rendered, expected=True)


@pytest.mark.parametrize("max_model_calls", [0, 3])
def test_investigate_batch_prompt_set_names_no_graph_tool_when_ctx_has_no_graph_handle(
        monkeypatch, max_model_calls):
    """Batch sibling: `_batch_reply` renders through build_batch_prompt instead."""
    captured = _capture_dispatch(monkeypatch, _BATCH_REPLY)
    s4_session._batch_reply([_unit(communities=["auth"])], _ctx(), Path("/nonexistent-repo"),
                            _planning_cfg(max_model_calls=max_model_calls))
    rendered = _rendered_prompt_set(captured)
    _assert_graph_tools_named(rendered, expected=False)
    assert "CALL-GRAPH NEIGHBOURHOODS:\n  auth\n" in rendered


@pytest.mark.parametrize("max_model_calls", [0, 3])
def test_investigate_batch_prompt_set_names_graph_tools_when_a_real_graph_is_present(
        monkeypatch, max_model_calls):
    captured = _capture_dispatch(monkeypatch, _BATCH_REPLY)
    ctx = ContextPackage(repo_root="/nonexistent-repo", language="python",
                         graph_handle=_HEALTHY_GRAPH)
    s4_session._batch_reply([_unit(communities=["auth"])], ctx, Path("/nonexistent-repo"),
                            _planning_cfg(max_model_calls=max_model_calls))
    _assert_graph_tools_named(_rendered_prompt_set(captured), expected=True)


def test_investigate_unit_repair_reuses_the_full_token_ceiling_not_a_clamp(
        monkeypatch):
    """The json-repair re-ask must reuse the full _MAX_TOKENS ceiling, not a
    smaller literal -- a repair re-emits the FULL outcome, so a smaller
    budget would turn a recoverable shape error into a real truncation."""
    repair_calls = []

    def fake_dispatch_agentic(*_a, **_kw):
        return "not json at all"  # forces the repair path

    def fake_dispatch_prompt(*_a, **kw):
        repair_calls.append(kw)
        return _refuted_reply("threat-t1")

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    monkeypatch.setattr(s4_session._deepagents, "dispatch_prompt", fake_dispatch_prompt)
    unit = _unit()
    s4_session.investigate_unit(unit, _ctx(), Path("/nonexistent-repo"), _cfg())
    assert len(repair_calls) == 1
    assert repair_calls[0]["max_tokens"] == s4_session._MAX_TOKENS


def test_investigate_batch_repair_reuses_the_full_token_ceiling_not_a_clamp(
        monkeypatch):
    """Same rule as investigate_unit's repair, for the shared-batch path."""
    repair_calls = []

    def fake_dispatch_agentic(*_a, **_kw):
        return "not json at all"

    def fake_dispatch_prompt(*_a, **kw):
        repair_calls.append(kw)
        return json.dumps({"outcomes": [json.loads(_refuted_reply("threat-t1"))]})

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    monkeypatch.setattr(s4_session._deepagents, "dispatch_prompt", fake_dispatch_prompt)
    batch = [_unit()]
    s4_session.investigate_batch(batch, _ctx(), Path("/nonexistent-repo"), _cfg())
    assert len(repair_calls) == 1
    assert repair_calls[0]["max_tokens"] == s4_session._MAX_TOKENS


def _assert_retry_gets_fresh_middleware(monkeypatch, run) -> None:
    """The no-thinking retry must not inherit the rejected attempt's spend."""
    from vvaharness.backends.harness.deepagents.evidence_gate import EvidenceGate
    from vvaharness.backends.harness.deepagents.tool_budget import ToolCallBudget

    attempts: list[tuple] = []

    def fake_dispatch_agentic(*_a, **kw):
        mw = kw["parent_middleware"]
        budget = next(m for m in mw if isinstance(m, ToolCallBudget))
        gate = next(m for m in mw if isinstance(m, EvidenceGate))
        attempts.append((budget, gate, budget._spent, gate._rejected))
        if len(attempts) == 1:
            budget._spent, gate._rejected = 5, 2  # the first attempt's usage
            raise RuntimeError("StructuredOutputValidationError: no outcome tool call")
        return _refuted_reply("threat-t1")

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    run()
    assert len(attempts) == 2
    first, retry = attempts
    assert retry[0] is not first[0] and retry[1] is not first[1]
    assert retry[2:] == (0, 0)


def test_investigate_unit_retry_rebuilds_budget_and_gate(monkeypatch):
    cfg = _cfg(require_graph=False)
    cfg.step4.planning = True  # the gate rides on the planner
    _assert_retry_gets_fresh_middleware(monkeypatch, lambda: s4_session.investigate_unit(
        _unit(), _ctx(), Path("/nonexistent-repo"), cfg))


def test_investigate_batch_retry_rebuilds_budget_and_gate(monkeypatch):
    cfg = _cfg(require_graph=False)
    cfg.step4.planning = True  # the gate rides on the planner
    _assert_retry_gets_fresh_middleware(monkeypatch, lambda: s4_session._batch_reply(
        [_unit()], _ctx(), Path("/nonexistent-repo"), cfg))


def test_investigate_unit_retry_counts_degenerate_stand_down_once_not_per_attempt(
        monkeypatch):
    """Regression: `_gate` rebuilds fresh on every dispatch attempt (see
    `_assert_retry_gets_fresh_middleware`), and used to bump
    `evidence_gate_stood_down_degenerate_graph` every time it did -- so a unit
    that took the unforced structured-output retry got double-counted even
    though only ONE unit was investigated, corrupting the manifest's counters
    block (manifest.py:479)."""
    from vvaharness.util.counters import COUNTERS

    cfg = _cfg()  # require_graph defaults True; _ctx() has no graph_handle -> degenerate
    cfg.step4.planning = True  # the gate rides on the planner
    _assert_retry_gets_fresh_middleware(monkeypatch, lambda: s4_session.investigate_unit(
        _unit(), _ctx(), Path("/nonexistent-repo"), cfg))
    assert COUNTERS.get("evidence_gate_stood_down_degenerate_graph") == 1


def test_investigate_batch_retry_counts_degenerate_stand_down_once_not_per_attempt(
        monkeypatch):
    """Batch sibling of the unit-retry regression above."""
    from vvaharness.util.counters import COUNTERS

    cfg = _cfg()
    cfg.step4.planning = True
    _assert_retry_gets_fresh_middleware(monkeypatch, lambda: s4_session._batch_reply(
        [_unit()], _ctx(), Path("/nonexistent-repo"), cfg))
    assert COUNTERS.get("evidence_gate_stood_down_degenerate_graph") == 1


# ── VVAH-E007: model-call-budget exhaustion stops the unit early ────────────

def _model_call_budget_of(parent_middleware):
    from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
    (budget,) = [m for m in parent_middleware if isinstance(m, ModelCallBudget)]
    return budget


def test_investigate_unit_call_budget_opts_into_vvah_e007_with_the_unit_tag(monkeypatch):
    """`_call_budget` must opt S4 into `raise_when_exhausted`, unlike S6's
    identical middleware (see test_s6_verify.py), and label it with the same
    tag `dispatch_agentic` gets -- so a raised VVAH-E007 and its errors.jsonl
    record name the same unit."""
    seen = {}

    def fake_dispatch_agentic(_prompt, **kw):
        seen.update(kw)
        return _refuted_reply("threat-t1")

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    s4_session.investigate_unit(_unit(), _ctx(), Path("/nonexistent-repo"),
                                _cfg(max_model_calls=3))
    budget = _model_call_budget_of(seen["parent_middleware"])
    assert budget._raise_when_exhausted is True
    assert budget._stage == seen["tag"] == "s4 threat-t1"


def test_investigate_batch_call_budget_opts_into_vvah_e007_with_the_batch_tag(monkeypatch):
    """Batch sibling of the test above."""
    seen = {}

    def fake_dispatch_agentic(_prompt, **kw):
        seen.update(kw)
        return json.dumps({"outcomes": [json.loads(_refuted_reply("threat-t1"))]})

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    s4_session._batch_reply([_unit()], _ctx(), Path("/nonexistent-repo"),
                            _cfg(max_model_calls=3))
    budget = _model_call_budget_of(seen["parent_middleware"])
    assert budget._raise_when_exhausted is True
    assert budget._stage == seen["tag"] == "s4 batch[1] threat-t1"


def test_investigate_unit_propagates_vvah_e007_uncaught_instead_of_degrading_silently(
        monkeypatch):
    """Regression: before this fix, a unit whose forced final turn still
    didn't reach the outcome tool just kept re-issuing that same final-turn
    notice on every remaining turn until `max_turns` cut it off -- the real
    cause (a budget too small for the unit) was indistinguishable from any
    other loss. Driving `ModelCallBudget` exactly as the real agent loop
    would (one call spends the last slot, a second means the model still
    didn't call the outcome tool) must now raise `ModelCallBudgetExhaustedError`
    out of `investigate_unit` uncaught -- NOT swallowed by the unforced-retry
    wrapper, which only retries a structured-output failure."""
    import pytest
    from langchain.agents.middleware.types import ModelRequest, ModelResponse
    from langchain_core.messages import AIMessage

    from vvaharness.backends.harness.models import ModelCallBudgetExhaustedError

    def _request() -> ModelRequest:
        return ModelRequest(model=SimpleNamespace(), messages=[], system_message=None,
                            tool_choice=None, tools=[], state={}, runtime=None)

    def _ok(_request: ModelRequest) -> ModelResponse:
        return ModelResponse(result=[AIMessage(content="not the outcome tool")])

    def fake_dispatch_agentic(_prompt, **kw):
        budget = _model_call_budget_of(kw["parent_middleware"])
        for _ in range(budget._limit):
            budget.wrap_model_call(_request(), _ok)   # spends every slot: forced final turn
        return budget.wrap_model_call(_request(), _ok)   # still no outcome tool call: exhausted

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    with pytest.raises(ModelCallBudgetExhaustedError) as excinfo:
        s4_session.investigate_unit(_unit(), _ctx(), Path("/nonexistent-repo"), _cfg())
    assert excinfo.value.error_code == "VVAH-E007"
    assert excinfo.value.stage == "s4 threat-t1"


@pytest.mark.parametrize(("step4_kwargs", "expected"), [
    ({}, ["Read", "Glob", "Grep"]),
    ({"allowed_tools": ["Read", "Grep"]}, ["Read", "Grep"]),
])
def test_investigate_unit_forwards_its_allowed_tools(monkeypatch, step4_kwargs, expected):
    """S4 names its read-only tool set on every route; without one the cli leg runs unjailed."""
    captured = _capture_dispatch(monkeypatch, _refuted_reply("threat-t1"))
    s4_session.investigate_unit(_unit(), _ctx(), Path("/nonexistent-repo"), _cfg(**step4_kwargs))
    assert captured.get("allowed_tools") == expected


def _clock_stubs(monkeypatch, module) -> dict:
    """Stubs a stage's deadline, resume and tool-free replay seams; what each was given lands in the dict."""
    seen: dict = {"prompt_timeouts": []}

    def deadline(call, *, seconds, **_kw):
        seen["deadline"] = seconds
        raise CallTimeoutError("slow", stage="t")

    monkeypatch.setattr(module, "run_with_deadline", deadline)
    monkeypatch.setattr(module, "resume_or_replay",
                        lambda sid, replay, **kw: seen.update(resume=kw["timeout"]) or "ok")
    monkeypatch.setattr(module._deepagents, "dispatch_prompt",
                        lambda prompt, **kw: seen["prompt_timeouts"].append(kw["timeout"]) or "ok")
    return seen


def test_s2_clocks_come_from_the_step2_config(monkeypatch):
    seen = _clock_stubs(monkeypatch, s2_session)
    cfg = SimpleNamespace(
        step2=SimpleNamespace(baseline="none", deadline=111, resume_timeout=22,
                              replay_timeout=33, timeout=44),
        models=SimpleNamespace(threatmodel=SimpleNamespace(id="m", via="deepagents")))
    ctx = make_ctx(graph_handle=None)
    assert s2_session._threatmodel_call("user", cfg, "/nonexistent-repo", ctx) == "ok"
    route = SimpleNamespace(response_model=None)
    s2_session._replay_leg("user", cfg, "/nonexistent-repo", "sys", Transcript(), route)
    s2_session._oneshot("p", cfg, "/nonexistent-repo", "sys", route, tag="t", effort=None)
    assert (seen["deadline"], seen["resume"], seen["prompt_timeouts"]) == (111, 22, [33, 44])


def test_s4_clocks_come_from_the_step4_config(monkeypatch):
    seen = _clock_stubs(monkeypatch, s4_session)
    cfg = SimpleNamespace(models=SimpleNamespace(deepdive="m"),
                          step4=SimpleNamespace(deadline=111, resume_timeout=22, replay_timeout=33))
    assert s4_session._deadline_bounded(lambda: "x", lambda: "y", cfg=cfg, tag="t",
                                        session_id="s") == "ok"
    s4_session._replay_call("p", Transcript(), cfg=cfg, repo_root=Path("."), tag="t",
                            response_model=None)
    assert (seen["deadline"], seen["resume"], seen["prompt_timeouts"]) == (111, 22, [33])


def test_s6_clocks_come_from_the_step6_config(monkeypatch):
    seen = _clock_stubs(monkeypatch, s6_session)
    cfg = SimpleNamespace(
        models=SimpleNamespace(verify="m"),
        step6_verify=SimpleNamespace(batch_deadline=111, resume_timeout=22, replay_timeout=33))
    finding = Finding(chunk_id="chunk-01", file="src/app.py", line_start=10, line_end=12,
                      vuln_class=VulnClass.INJECTION, title="SQL injection in handler",
                      description="user input flows into a raw query",
                      code_snippet="cur.execute('SELECT ' + user_in)")
    items = [("f0", finding)]
    ctx = ContextPackage(repo_root="/nonexistent-repo", language="python")
    assert s6_session._dispatch(items, ctx, cfg, [], "t") == "ok"
    s6_session._replay_leg(items, ctx, cfg, "t", Transcript())
    assert (seen["deadline"], seen["resume"], seen["prompt_timeouts"]) == (111, 22, [33])


def test_s4_session_clock_stops_the_route_before_the_configured_deadline():
    def clock(deadline: int) -> float:
        cfg = SimpleNamespace(models=SimpleNamespace(deepdive="m"),
                              step4=SimpleNamespace(deadline=deadline))
        return s4_session._session_timeout(cfg, None)

    assert 0 < clock(111) < 111 < clock(5000)


def _unclocked_stubs(monkeypatch, module) -> list:
    """A call that times out on a dead connection, and a resume seam that records any use."""
    resumed: list = []

    def dead_connection(call, **_kw):
        raise CallTimeoutError("dead connection", stage="t")

    monkeypatch.setattr(module, "run_with_deadline", dead_connection)
    monkeypatch.setattr(module, "resume_or_replay",
                        lambda *a, **kw: resumed.append(kw) or "resumed")
    return resumed


def test_s2_with_no_clock_raises_a_timeout_instead_of_replaying(monkeypatch):
    resumed = _unclocked_stubs(monkeypatch, s2_session)
    cfg = SimpleNamespace(
        step2=SimpleNamespace(baseline="none", deadline=0, resume_timeout=0,
                              replay_timeout=0, timeout=0),
        models=SimpleNamespace(threatmodel=SimpleNamespace(id="m", via="deepagents")))
    with pytest.raises(CallTimeoutError):
        s2_session._threatmodel_call("user", cfg, "/nonexistent-repo", make_ctx(graph_handle=None))
    assert resumed == []


def test_s4_with_no_clock_raises_a_timeout_instead_of_replaying(monkeypatch):
    resumed = _unclocked_stubs(monkeypatch, s4_session)
    cfg = SimpleNamespace(models=SimpleNamespace(deepdive="m"),
                          step4=SimpleNamespace(deadline=0, resume_timeout=0, replay_timeout=0))
    with pytest.raises(CallTimeoutError):
        s4_session._deadline_bounded(lambda: "x", lambda: "y", cfg=cfg, tag="t", session_id="s")
    assert resumed == []


def test_s6_with_no_clock_raises_a_timeout_instead_of_replaying(monkeypatch):
    resumed = _unclocked_stubs(monkeypatch, s6_session)
    cfg = SimpleNamespace(
        models=SimpleNamespace(verify="m"),
        step6_verify=SimpleNamespace(batch_deadline=0, resume_timeout=0, replay_timeout=0,
                                     batch_wall_clock_ceiling=0))
    finding = Finding(chunk_id="chunk-01", file="src/app.py", line_start=10, line_end=12,
                      vuln_class=VulnClass.INJECTION, title="SQL injection in handler")
    ctx = ContextPackage(repo_root="/nonexistent-repo", language="python")
    with pytest.raises(CallTimeoutError):
        s6_session._dispatch([("f0", finding)], ctx, cfg, [], "t")
    assert resumed == []
