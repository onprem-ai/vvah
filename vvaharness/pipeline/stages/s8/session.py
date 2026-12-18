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

"""One read-only chain review session per evidence window: tools, dispatch, reply."""
from __future__ import annotations

import json
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Literal

from langchain.agents.middleware import AgentMiddleware
from pydantic import BaseModel

from vvaharness.backends.harness import ToolBuilder, compose_tool_builders
from vvaharness.backends.harness.deepagents.evidence_gate import EvidenceGate, gate_rule
from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
from vvaharness.backends.harness.deepagents.tool_budget import ToolCallBudget
from vvaharness.backends.harness.models import CallTimeoutError, is_halt_error
from vvaharness.backends.llm import cli
from vvaharness.backends.llm import deepagents as _deepagents
from vvaharness.backends.llm.models import (
    RESPONSE_MODEL_VIAS,
    GuardrailBlocked,
    model_refusal_from,
    plain_json_schema,
    validate_detection_tools,
)
from vvaharness.backends.llm.registry import resolve
from vvaharness.codegraph.build import graph_is_degenerate
from vvaharness.codegraph.tools import build_graph_tool_builder
from vvaharness.models import ContextPackage, Finding
from vvaharness.pipeline.stages.replay import (
    S8_REPLAY_INSTRUCTION,
    RecordTranscript,
    Transcript,
    deadline_bound,
    pinned_session,
    replay_prompt,
    reraise_unless_clocked,
    resume_or_replay,
    run_with_deadline,
)
from vvaharness.pipeline.stages.s6.prompts import build_shared_context
from vvaharness.pipeline.stages.s8.links import Link, _Reach
from vvaharness.pipeline.stages.s8.prompts import (
    REPLY_SHAPE,
    build_chain_prompt,
    build_chain_system,
    repair_prompt,
)
from vvaharness.pipeline.stages.s8.windows import Window, window_payload
from vvaharness.report.redact import redact
from vvaharness.util import console, logs
from vvaharness.util import errlog as _errlog
from vvaharness.util.config import effort_tier, knob
from vvaharness.util.counters import COUNTERS
from vvaharness.util.events import Event
from vvaharness.util.json_extract import extract_json
from vvaharness.util.response_quality import dispatch_or_retry_unforced, stage_floors
from vvaharness.util.warn_once import warn_once

log = logs.get_logger(__name__)

#: The graph tools a chain review uses: callers and call paths. Reach is in the payload already.
FACT_TOOLS = ("InspectCode", "TraceImpact")

#: The replay restates a transcript; it needs the smallest reasoning budget.
_REPLAY_EFFORT = "low"

#: Listed in warn_once._REGISTRY_SITES: reset per repo in a batch run
_WARNED: set[str] = set()


class StepJudgement(BaseModel):
    """One step's likelihood, its reason from that step's facts, and the context it needs."""

    finding: str
    likelihood: Literal["high", "medium", "low"]
    reason: str
    requires: list[str] = []


class ChainJudgement(BaseModel):
    """One assessed rule chain (``rule_chain`` set) or one proposed chain."""

    steps: list[str]
    rule_chain: int | None = None
    hops: list[str] = []
    judgements: list[StepJudgement]
    impact: Literal["critical", "high", "medium", "low"]
    impact_reason: str
    realism: Literal["realistic", "unlikely", "infeasible"]
    realism_reason: str
    infeasible_step: str | None = None
    blocked_by: list[str] = []


class ChainJudgements(BaseModel):
    """The chain review's reply for one window; ``chains`` is required, so prose never validates."""

    chains: list[ChainJudgement]


#: An empty chain list is a valid reply, so the length floor is the shortest valid one.
_SHORTEST_REPLY = len(ChainJudgements(chains=[]).model_dump_json())


@dataclass(frozen=True)
class WindowResult:
    """One reviewed window: its judgements, or None with the status that says why."""

    window: Window
    judgements: ChainJudgements | None
    status: Literal["judged", "unparseable", "refused", "failed"]


def chain_model(cfg) -> object:
    """``models.chain``, else ``models.verify``: the chain review runs on the verifier's model."""
    return getattr(cfg.models, "chain", None) or cfg.models.verify


def _effort(cfg) -> str | None:
    """`step8.effort`: the registered tier when unset, None for an explicit null."""
    return effort_tier(cfg, "step8.effort")


def _response_model(model) -> type[ChainJudgements] | None:
    """The structured-output model, on the routes that honour one."""
    return ChainJudgements if resolve(model).via in RESPONSE_MODEL_VIAS else None


def _graph(ctx: ContextPackage, cfg, via: str) -> bool:
    """Whether the session gets the graph tools: the route delivers them, the graph answers."""
    ok, reason = _deepagents.route_carries_tools(cfg, via)
    if not ok:
        warn_once(_WARNED, f"no-graph:{via}",
                  f"WARN [s8]: {reason} — the chain review runs with file reads and searches only. "
                  f"Route models.chain (or models.verify) via: deepagents, sdk or openai to give "
                  f"it the graph tools.")
        return False
    if not graph_is_degenerate(ctx):
        return True
    if knob(cfg, "step8.require_graph"):
        warn_once(_WARNED, "degenerate-graph",
                  "WARN [s8]: step8.require_graph is on but the code graph is absent or "
                  "degenerate — the chain review runs with file reads and searches only and the "
                  "graph-tool requirement stands down.")
        COUNTERS.bump("evidence_gate_stood_down_degenerate_graph")
    return False


def _tools(ctx: ContextPackage, cfg, graph: bool
           ) -> tuple[ToolBuilder | None, tuple[str, ...], tuple[AgentMiddleware, ...]]:
    """The session's graph tool builder, fact-tool names and budget middleware."""
    gate = (EvidenceGate(max_rejections=knob(cfg, "step8.evidence_gate_refusals"),
                         counter="s8_evidence_gate_rejected",
                         required_tools=frozenset(FACT_TOOLS))
            if graph and knob(cfg, "step8.require_graph") else None)
    budget = ModelCallBudget(limit=knob(cfg, "step8.max_turns"),
                             outcome_tools=frozenset({ChainJudgements.__name__}),
                             counter="s8_model_call_budget_final_turn", evidence_gate=gate,
                             evidence_counter="s8_model_call_budget_evidence_turn")
    if not graph:
        return None, (), (budget,)
    # Budget outside the gate: the gate then sees the final turn's withdrawn tools and accepts
    middleware = (ToolCallBudget(frozenset(FACT_TOOLS), limit=knob(cfg, "step8.graph_tool_budget"),
                                 counter="s8_graph_tool_budget_exhausted"), budget, gate)
    return (compose_tool_builders(build_graph_tool_builder(ctx)), FACT_TOOLS,
            tuple(m for m in middleware if m is not None))


def _agentic(prompt: str, ctx: ContextPackage, cfg, tag: str, transcript: Transcript, *,
             session_id: str, graph: bool, drop_thinking: bool) -> str:
    """The window's tool-using session, which the stage deadline wraps."""
    model = chain_model(cfg)
    via = resolve(model).via
    effort = None if drop_thinking else _effort(cfg)
    builder, fact_tools, middleware = _tools(ctx, cfg, graph)
    with stage_floors(tag, min_chars=_SHORTEST_REPLY, min_tokens=1):
        return _deepagents.dispatch_agentic(
            prompt,
            model=model,
            cfg=cfg,
            cwd=str(ctx.repo_root),
            system_prompt=build_chain_system(graph, gate_rule(middleware)),
            graph_name="s8-chain",
            graph_first=graph,
            tag=tag,
            allowed_tools=validate_detection_tools(knob(cfg, "step8.allowed_tools"),
                                                   config_key="step8.allowed_tools", via=via),
            tool_builder=builder,
            fact_tools=fact_tools,
            response_model=_response_model(model),
            parent_middleware=(*middleware, RecordTranscript(transcript)),
            cache_prefix=build_shared_context(ctx) or None,
            max_budget_usd=knob(cfg, "step8.max_budget_usd"),
            max_turns=knob(cfg, "step8.max_turns"),
            effort=effort,
            max_output_tokens=knob(cfg, "step8.max_tokens"),
            timeout=deadline_bound(None, knob(cfg, "step8.deadline"), effort, via=via),
            session_id=session_id,
        )


def _replay(prompt: str, ctx: ContextPackage, cfg, tag: str, transcript: Transcript) -> str:
    """Re-ask for the judgements with no tools, from the transcript the stopped session reached."""
    model = chain_model(cfg)
    return _deepagents.dispatch_prompt(
        replay_prompt(transcript, prompt, instruction=S8_REPLAY_INSTRUCTION, stage="s8"),
        model=model, cfg=cfg, cwd=str(ctx.repo_root), system_prompt=REPLY_SHAPE,
        graph_name="s8-chain", tag=f"{tag} replay", max_tokens=knob(cfg, "step8.max_tokens"),
        timeout=knob(cfg, "step8.replay_timeout"), response_model=_response_model(model),
        effort=_REPLAY_EFFORT)


def _dispatch(prompt: str, ctx: ContextPackage, cfg, tag: str, *, graph: bool,
              drop_thinking: bool) -> str:
    """Run the window's session; at the deadline, resume it for the reply, else replay it."""
    transcript = Transcript()
    deadline = knob(cfg, "step8.deadline")
    with pinned_session("s8", tag.replace(" ", "-")) as session_id:
        try:
            return run_with_deadline(
                lambda: _agentic(prompt, ctx, cfg, tag, transcript, session_id=session_id,
                                 graph=graph, drop_thinking=drop_thinking),
                seconds=deadline, stage=tag, effort=_effort(cfg))
        except CallTimeoutError as exc:
            reraise_unless_clocked(exc, deadline)
            console.write(f"  [s8] {tag}: deadline {deadline}s hit — resuming the session for "
                          f"the judgements")
            return resume_or_replay(
                session_id, lambda: _replay(prompt, ctx, cfg, tag, transcript),
                model=chain_model(cfg), cfg=cfg, instruction=S8_REPLAY_INSTRUCTION, stage="s8",
                tag=tag, timeout=knob(cfg, "step8.resume_timeout"))


def parse_reply(raw: str) -> ChainJudgements | None:
    """*raw* as ChainJudgements: the whole reply, else the JSON object inside prose, else None."""
    try:
        return ChainJudgements.model_validate_json(raw)
    except ValueError:
        pass
    try:
        return ChainJudgements.model_validate(extract_json(raw))
    except ValueError:
        return None


def _judge(window: Window, findings: list[Finding], reach: _Reach, paths: list[list[Link]],
           ctx: ContextPackage, cfg, tag: str,
           unit_threats: Mapping[str, tuple[str, ...]] | None) -> WindowResult:
    """One window's session, then one repair turn when its reply does not parse."""
    model = chain_model(cfg)
    effort = _effort(cfg)
    graph = _graph(ctx, cfg, resolve(model).via)
    prompt = build_chain_prompt(window_payload(window, findings, reach, paths, ctx, cfg,
                                               unit_threats), knob(cfg, "step8.max_turns"))
    raw = dispatch_or_retry_unforced(
        lambda *, drop_thinking: _dispatch(prompt, ctx, cfg, tag, graph=graph,
                                           drop_thinking=drop_thinking),
        tag, stage="s8", effort=_deepagents.droppable_effort(model, effort, agentic=True),
        may_retry=lambda: effort is not None)
    parsed = parse_reply(raw)
    if parsed is None and raw.strip():
        COUNTERS.bump("s8_agent_repair_attempted")
        repair_tag = f"{tag} json-repair"
        with stage_floors(repair_tag, min_chars=_SHORTEST_REPLY, min_tokens=1):
            parsed = parse_reply(_deepagents.dispatch_prompt(
                repair_prompt(raw, json.dumps(plain_json_schema(ChainJudgements))),
                model=model, cfg=cfg, cwd=str(ctx.repo_root), system_prompt=REPLY_SHAPE,
                graph_name="s8-chain", tag=repair_tag,
                max_tokens=knob(cfg, "step8.max_tokens"), response_model=_response_model(model)))
    if parsed is None:
        COUNTERS.bump("s8_agent_reply_unparseable")
        console.write(f"  [s8] {tag}: the reply did not parse; its rule chains ship as built")
        return WindowResult(window, None, "unparseable")
    console.write(f"  [s8] {tag}: {len(parsed.chains)} chain judgement(s)")
    return WindowResult(window, parsed, "judged")


def _guarded(window: Window, findings: list[Finding], reach: _Reach, paths: list[list[Link]],
             ctx: ContextPackage, cfg, index: int,
             unit_threats: Mapping[str, tuple[str, ...]] | None) -> WindowResult:
    """One window's review; any failure but a halt error leaves that window's rule chains alone."""
    tag = f"s8 window {index}"
    via = resolve(chain_model(cfg)).via
    try:
        result = _judge(window, findings, reach, paths, ctx, cfg, tag, unit_threats)
    except Exception as e:
        if is_halt_error(e):
            raise
        _errlog.log("s8", tag, e, recovered=True, findings=len(window.members))
        refusal = e if isinstance(e, GuardrailBlocked) else model_refusal_from(
            e, route=via, stage="s8")
        if refusal is not None:
            COUNTERS.bump("s8_agent_refused")
            log.warning(Event.S8_AGENT_REFUSED, route=via, stage="s8", window=index,
                        category=getattr(refusal, "category", None) or "")
            warn_once(_WARNED, f"refused:{via}",
                      f"WARN [s8]: the model on via: {via} declined a chain review; that "
                      f"window keeps its rule chains and the scan continues.")
            return WindowResult(window, None, "refused")
        COUNTERS.bump("s8_agent_failed")
        log.warning(Event.S8_AGENT_FAILED, route=via, stage="s8", window=index,
                    error=type(e).__name__, detail=redact(str(e))[:400])
        return WindowResult(window, None, "failed")
    COUNTERS.bump("s8_agent_windows_run")
    return result


def judge_windows(windows: list[Window], findings: list[Finding], reach: _Reach,
                  paths: list[list[Link]], ctx: ContextPackage, cfg,
                  unit_threats: Mapping[str, tuple[str, ...]] | None = None
                  ) -> list[WindowResult]:
    """The first ``step8.max_windows`` windows, ``step8.parallel`` at a time, in window order."""
    if not knob(cfg, "step8.agent_chains") or not windows:
        return []
    COUNTERS.bump("s8_agent_runs")
    chosen = windows[:knob(cfg, "step8.max_windows")]
    if skipped := len(windows) - len(chosen):
        COUNTERS.bump("s8_agent_windows_skipped", skipped)
        console.write(f"  [s8] chain review: {len(chosen)} of {len(windows)} windows "
                      f"(step8.max_windows); the other {skipped} keep their rule chains")
    pool = ThreadPoolExecutor(max_workers=knob(cfg, "step8.parallel"),
                              thread_name_prefix="s8-chain")
    futures = [pool.submit(_guarded, w, findings, reach, paths, ctx, cfg, n, unit_threats)
               for n, w in enumerate(chosen, 1)]
    try:
        return [f.result() for f in futures]
    except BaseException:
        # A halt error or an interrupt: stop the sessions still running, as S4 does
        n = cli.abort()
        console.write(f"  [s8] chain review stopped — killed {n} running subprocess(es)")
        pool.shutdown(wait=False, cancel_futures=True)
        raise
    finally:
        pool.shutdown(wait=True)


__all__ = ["FACT_TOOLS", "ChainJudgement", "ChainJudgements", "StepJudgement", "WindowResult",
           "chain_model", "judge_windows", "parse_reply"]
