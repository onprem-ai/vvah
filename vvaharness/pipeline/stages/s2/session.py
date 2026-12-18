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


"""Step 2's dispatch: the agentic threat-model call, its graph gate and its hollow retry."""
from __future__ import annotations
from vvaharness.util import logs

import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TypeVar

from langchain_core.tools import BaseTool

# Module import keeps the monkeypatch seam for tests.
from langchain.agents.middleware import AgentMiddleware, TodoListMiddleware

from vvaharness.backends.harness import StreamingOptions
from vvaharness.backends.harness.deepagents.evidence_gate import EvidenceGate, gate_rule
from vvaharness.backends.harness.deepagents.file_coverage_gate import (
    FileCoverageGate,
    _CoverageGate,
    file_coverage_anchors,
    file_coverage_scope,
)
from vvaharness.backends.harness.deepagents.sink_coverage_gate import SinkCoverageGate
from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
from vvaharness.backends.harness.deepagents.tool_budget import ToolCallBudget
from vvaharness.codegraph.security.view import view_for
from vvaharness.backends.harness.models import CallTimeoutError, is_halt_error
from vvaharness.backends.llm import deepagents as _deepagents
from vvaharness.backends.llm.models import RESPONSE_MODEL_VIAS, validate_detection_tools
from vvaharness.backends.llm.registry import resolve
from vvaharness.codegraph.build import MIN_GRAPH_NODES_FOR_GATE, graph_is_degenerate
from vvaharness.codegraph.tools import (
    GRAPH_EVIDENCE_TOOL_NAMES,
    build_graph_tool_builder,
    graph_tool_names,
)
from vvaharness.evidence import ThreatEvidence
from vvaharness.models import ContextPackage, ThreatModel
from vvaharness.pipeline.stages.replay import (
    S2_REPLAY_INSTRUCTION,
    RecordTranscript,
    Transcript,
    deadline_bound,
    release_pinned_session,
    replay_prompt,
    reraise_unless_clocked,
    resume_or_replay,
    run_with_deadline,
    session_id_for,
)
from vvaharness.pipeline.stages.s2.outcomes import _finalize_threats, _parse_threat_model
from vvaharness.pipeline.stages.s2.prompts import (
    SYSTEM,
    _AGENTIC_SYSTEM_LINE,
    _COVERAGE_SYSTEM_LINE,
    _FILE_TOOLS_SYSTEM_LINE,
    _GRAPH_TOOLS_SYSTEM_LINE,
    _RECORD_THREAT_HINT,
    _RECORD_THREAT_SYSTEM_LINE,
    _shell_system_line,
    _repair_json_prompt,
    agentic_system,
    snapshot_system,
)
from vvaharness.pipeline.stages.s2.record_threat_tool import (
    RECORD_THREAT_TOOL_NAME,
    RECORD_THREATS_TOOL_NAME,
    build_record_threat_tools,
)
from vvaharness.pipeline.stages.s2_planning import build_plan_system_prompt
from vvaharness.pipeline.stages.s2_planning import (
    PLAN_TOOL_DESCRIPTION as S2_PLAN_TOOL_DESCRIPTION,
)
from vvaharness.skills import inject_skills
from vvaharness.util import console
from vvaharness.util.config import effort_tier, knob
from vvaharness.util.counters import COUNTERS
from vvaharness.util.exceptions import S2HollowAfterRetry
from vvaharness.util.warn_once import warn_once
from vvaharness.util.events import Event

log = logs.get_logger(__name__)

_DISPATCH_TAG = "s2 threatmodel"

_GRAPH_NAME = "s2-threatmodel"

_MAX_TOKENS = 64000
_REQUIRE_GRAPH_REJECTIONS = 2
_REPLAY_MAX_TOKENS = 16000

#: The replay restates a transcript; it needs the smallest reasoning budget, not the stage's.
_REPLAY_EFFORT = "low"
_NOT_READING = frozenset({"write_todos", ThreatModel.__name__, "ls", "glob"})
_WARNED_NO_GRAPH_TOOLS: set[str] = set()
_G = TypeVar("_G", bound=_CoverageGate)
_WARNED_DEGENERATE_GRAPH: set[str] = set()

#: Appended to the retry prompt: the fresh call has no memory of the hollow one, and no tools.
_HOLLOW_RETRY_DIRECTIVES = {
    "no_threats": (
        "A previous attempt returned a threat model with zero threats. This call has no tools: "
        "model the system from the snapshot above, naming surface_files only from FILE INVENTORY."),
    "no_validated_surface": (
        "A previous attempt returned threats, but not one named a surface_files path that exists "
        "in the FILE INVENTORY, so every threat was unusable and no later stage could act on any "
        "of them. This call has no tools: model the system from the snapshot above, and give each "
        "threat at least one surface_files path copied EXACTLY from FILE INVENTORY."),
}


@dataclass(frozen=True)
class _Route:
    """The threatmodel route's via, step2 effort and structured-output model, resolved once."""

    via: str
    effort: str | None
    response_model: type[ThreatModel] | None


def _route(cfg: object) -> _Route:
    """Resolves *cfg*'s threatmodel route."""
    via = resolve(cfg.models.threatmodel).via
    # RESPONSE_MODEL_VIAS, not a local set: s2/s4/s6 must agree on the same route or a scan splits
    return _Route(via, effort_tier(cfg, "step2.effort"),
                  ThreatModel if via in RESPONSE_MODEL_VIAS else None)


def _size_factor(cfg: object, ctx: ContextPackage | None) -> tuple[int, int]:
    """The S2 size-scale factor as (numerator, per_files): min(per_files + files, max_factor * per_files) / per_files."""
    per_files = int(knob(cfg, "step2.size_scale.per_files"))
    files = len(ctx.all_files) if ctx is not None else 0
    return min(per_files + files, int(knob(cfg, "step2.size_scale.max_factor")) * per_files), per_files


def s2_bound(cfg: object, ctx: ContextPackage | None, key: str) -> int:
    """`step2.<key>` grown by the size-scale factor for *ctx*'s file count; a base <= 0 (unbounded) stays 0."""
    base = int(knob(cfg, f"step2.{key}"))
    if base <= 0:
        return 0
    numerator, per_files = _size_factor(cfg, ctx)
    return -(-base * numerator // per_files)


def _graph_tool_limit(configured: int, scope_files: int, sink_files: int) -> int:
    """*configured*, raised to one graph call per file a coverage hold may list, plus headroom."""
    if not (scope_files or sink_files):
        return configured
    return max(configured, 8 + scope_files + sink_files)


def _plus_gate_rounds(limit: int, rounds: int) -> int:
    """*limit* plus the coverage gates' re-ask *rounds*; 0 (unbounded) stays 0."""
    return limit + rounds if limit > 0 else 0


def _call_budget(cfg: object, ctx: ContextPackage | None,
                 gate: EvidenceGate | None = None, gate_rounds: int = 0) -> ModelCallBudget | None:
    """s2's in-session cut: on the last permitted call every tool but ThreatModel is withdrawn."""
    # This is the cut-and-report that the wall-clock step2.deadline approximates from OUTSIDE the
    # session. The budget does it from INSIDE: same conversation, same message objects, prompt
    # cache intact, no second API call. A wall clock cannot do that -- it can only kill and re-ask.
    limit = _plus_gate_rounds(s2_bound(cfg, ctx, "max_model_calls"), gate_rounds)
    if limit <= 0:
        return None
    return ModelCallBudget(limit=limit,
                           outcome_tools=frozenset({ThreatModel.__name__}),
                           counter="s2_model_call_budget_final_turn",
                           evidence_gate=gate,
                           evidence_counter="s2_model_call_budget_evidence_turn")


def _reading_gate(*, graph: bool = False) -> EvidenceGate:
    """Hold a ThreatModel submitted before any graph query (or, without a graph, any read)."""
    return EvidenceGate(
        max_rejections=_REQUIRE_GRAPH_REJECTIONS,
        counter="s2_evidence_gate_rejected",
        required_tools=frozenset(GRAPH_EVIDENCE_TOOL_NAMES) if graph else frozenset(),
        require_tool_call=True,
        ignored_tools=_NOT_READING,
    )


def _coverage_scope(cfg: object, ctx: ContextPackage | None, tools_ok: bool) -> frozenset[str]:
    """The files the S2 file gate holds the model to, empty when the gate will not be built."""
    handle = getattr(ctx, "graph_handle", None)
    if ctx is None or handle is None or not (tools_ok and knob(cfg, "step2.file_coverage")):
        return frozenset()
    return file_coverage_scope(ctx, view_for(handle))


def _file_coverage_gate(ctx: ContextPackage | None,
                        scope: frozenset[str]) -> FileCoverageGate | None:
    """A `FileCoverageGate` over *scope*, or None when *scope* is empty."""
    if not scope or ctx is None:
        return None
    return FileCoverageGate(
        scope=scope,
        repo_root=ctx.repo_root,
        anchors=file_coverage_anchors(ctx, view_for(ctx.graph_handle)),
        counter="s2_file_coverage_gate_rejected",
    )


def _sink_coverage_gate(cfg: object, ctx: ContextPackage | None,
                        tools_ok: bool) -> SinkCoverageGate | None:
    """A `SinkCoverageGate` for *ctx*'s sinks when `step2.sink_coverage` is on and the route has a tool seam, else None."""
    if not (knob(cfg, "step2.sink_coverage") and tools_ok and ctx and ctx.unsafe_sinks):
        return None
    return SinkCoverageGate(
        sinks=tuple(ctx.unsafe_sinks),
        counter="s2_sink_coverage_gate_rejected",
        repo_root=ctx.repo_root,
    )


def _graph_tool_route_ok(cfg: object, via: str) -> bool:
    """Whether the threatmodel route *via* can actually run the graph tools, warning once if not."""
    ok, reason = _deepagents.route_carries_tools(cfg, via)
    if ok:
        return True
    warn_once(
        _WARNED_NO_GRAPH_TOOLS, via,
        f"WARN [s2]: step2.graph_tools is on and a code graph exists, but "
        f"{reason} — running S2 without the graph tools, and NOT telling the "
        f"model about tools it cannot call. To use them: route models.threatmodel "
        f"via: deepagents.")
    return False


def _needs_tool_stack(gate: _G | None, label: str, via: str, *, stackless: bool) -> _G | None:
    """*gate*, or None with a one-time warning when *stackless* leaves no tool result to credit it."""
    if gate is None or not stackless:
        return gate
    warn_once(
        _WARNED_NO_GRAPH_TOOLS, f"{label}:{via}",
        f"WARN [s2]: {label} is on, but via: {via} has no tool stack here, so no tool result "
        f"would reach its gate — running S2 without it. To use it: set step2.graph_tools, or "
        f"route models.threatmodel via: deepagents.")
    return None


def _record_threat_gate(cfg: object) -> EvidenceGate:
    """Hold a verdict until RecordThreat or RecordThreats has been called once."""
    return EvidenceGate(
        max_rejections=knob(cfg, "step2.record_threat_max_rejections"),
        counter="s2_record_threat_evidence_gate_rejected",
        required_tools=frozenset({RECORD_THREAT_TOOL_NAME, RECORD_THREATS_TOOL_NAME}),
        kind="record_threat",
        hint=_RECORD_THREAT_HINT,
    )


def _with_record_threat(record_threat: bool, cfg: object, ctx: ContextPackage | None,
                        scan_id: str, tool_builder: object, fact_tools: tuple[str, ...]) -> tuple:
    """*tool_builder*/*fact_tools*/prompt line/gate, with RecordThreat and RecordThreats added when *record_threat* is on."""
    if not record_threat or ctx is None:
        return tool_builder, fact_tools, "", None
    base_builder = tool_builder

    def _combined(options: StreamingOptions, *, allowed_tools: Sequence[str] | None) -> list[BaseTool]:
        built = list(base_builder(options, allowed_tools=allowed_tools)) if base_builder else []
        return [*built, *build_record_threat_tools(scan_id, ctx)]

    return (_combined, (*fact_tools, RECORD_THREAT_TOOL_NAME, RECORD_THREATS_TOOL_NAME),
            _RECORD_THREAT_SYSTEM_LINE,
            _record_threat_gate(cfg))


def _threatmodel_call(user: str, cfg: object, repo_root: str,
                       ctx: ContextPackage | None = None,
                       *, drop_thinking: bool = False,
                       require_tool_call: bool = False,
                       scan_id: str = "",
                       degenerate_stand_down_counted: list[bool] | None = None,
                       record_threat: bool = False,
                       tools_ok: bool = True,
                       file_scope: frozenset[str] = frozenset()) -> str:
    """Issues the primary agentic threat-model completion, with graph tools when the route can carry them."""
    route = _route(cfg)
    tool_builder = None
    fact_tools: tuple[str, ...] = ()
    graph_tools_line = ""
    parent_middleware: tuple[AgentMiddleware, ...] = ()
    gate_installed = False
    graph_ready = False
    if (ctx is not None and getattr(ctx, "graph_handle", None) is not None
            and knob(cfg, "step2.graph_tools")
            and _graph_tool_route_ok(cfg, route.via)):
        tool_builder = build_graph_tool_builder(ctx)
        fact_tools = graph_tool_names()
        # Tools stay registered on a degenerate graph; the prompt stops selling them as reliable
        degenerate = graph_is_degenerate(ctx)
        graph_tools_line = "" if degenerate else _GRAPH_TOOLS_SYSTEM_LINE
        graph_tool_limit = knob(cfg, "step2.graph_tool_budget")
        # Coverage needs graph calls to read through: one InspectCode per file the file gate may
        # ask for, one FindSinks per file with sinks the sink gate may ask for; plus headroom for
        # the model's own FindSources/TraceReach/TraceImpact/InspectCode calls.
        sink_files = len({s.file for s in ctx.unsafe_sinks}) if knob(cfg, "step2.sink_coverage") else 0
        graph_tool_limit = _graph_tool_limit(graph_tool_limit, len(file_scope), sink_files)
        parent_middleware = (ToolCallBudget(
            frozenset(graph_tool_names()) - {"ReadFiles"},
            limit=graph_tool_limit,
            counter="s2_graph_tool_budget_exhausted",
        ),)
        if knob(cfg, "step2.planning"):
            parent_middleware += (TodoListMiddleware(
                system_prompt=build_plan_system_prompt(not degenerate),
                tool_description=S2_PLAN_TOOL_DESCRIPTION,
            ),)
        gate_installed = bool(knob(cfg, "step2.require_graph"))
        graph_ready = not degenerate
        if gate_installed and degenerate:
            warn_once(
                _WARNED_DEGENERATE_GRAPH, "s2-require-graph",
                "WARN [s2]: step2.require_graph is on but the code graph is degenerate (zero "
                f"edges, fewer than {MIN_GRAPH_NODES_FOR_GATE} nodes, or an unreadable security "
                "index) — standing the graph-tool requirement down; the threat model is still "
                "held until the session has read the code.")
            # Once per S2 run: the unforced retry and the refusal resend rebuild this gate
            if not (degenerate_stand_down_counted and degenerate_stand_down_counted[0]):
                COUNTERS.bump("evidence_gate_stood_down_degenerate_graph")
                if degenerate_stand_down_counted is not None:
                    degenerate_stand_down_counted[0] = True
    gate = (_reading_gate(graph=gate_installed and graph_ready)
            if gate_installed or (require_tool_call and route.via == "deepagents") else None)
    coverage_gate = _file_coverage_gate(ctx, file_scope)
    sink_gate = _sink_coverage_gate(cfg, ctx, tools_ok)
    tool_builder, fact_tools, record_threat_line, record_threat_gate = _with_record_threat(
        record_threat, cfg, ctx, scan_id, tool_builder, fact_tools)
    stackless = tool_builder is None and route.via != "deepagents"
    coverage_gate = _needs_tool_stack(coverage_gate, "step2.file_coverage", route.via,
                                      stackless=stackless)
    sink_gate = _needs_tool_stack(sink_gate, "step2.sink_coverage", route.via, stackless=stackless)
    gate_rounds = sum(g.rounds for g in (coverage_gate, sink_gate) if g is not None)
    budget = _call_budget(cfg, ctx, gate, gate_rounds)
    shell = _deepagents.route_shell_tool(route.via, granted=bool(knob(cfg, "step2.bash")),
                                         allowed_tools=knob(cfg, "step2.allowed_tools"))
    rule = gate_rule((gate,))
    system_prompt = (agentic_system(route.response_model is not None, graph=bool(graph_tools_line))
                     + _AGENTIC_SYSTEM_LINE + graph_tools_line + (f"\n\n{rule}" if rule else "")
                     + _FILE_TOOLS_SYSTEM_LINE + record_threat_line
                     + (_COVERAGE_SYSTEM_LINE if coverage_gate is not None else "")
                     + (_shell_system_line(shell) if shell else ""))
    console.write("  [s2] skill applied: threat-modeling (in the system prompt)")
    session_id = session_id_for("s2", "threatmodel")
    transcript = Transcript()
    # Budget outside the gate: the gate then sees the final turn's withdrawn tools and accepts.
    # The transcript innermost, as in S4, S6 and S8, so it records every gate re-ask
    parent_middleware += tuple(
        m for m in (budget, gate, coverage_gate, sink_gate, record_threat_gate,
                    RecordTranscript(transcript))
        if m is not None)
    effort = None if drop_thinking else route.effort
    deadline = s2_bound(cfg, ctx, "deadline")
    numerator, per_files = _size_factor(cfg, ctx)
    if ctx is not None and numerator > per_files:
        console.write(f"  [s2] bounds scaled ×{numerator / per_files:.2f} for {len(ctx.all_files)} files")
    try:
        return run_with_deadline(
            lambda: _agentic_leg(user, cfg, repo_root, system_prompt, parent_middleware,
                                 tool_builder, fact_tools, route, ctx,
                                 session_id=session_id, effort=effort,
                                 graph_first=bool(graph_tools_line), gate_rounds=gate_rounds),
            seconds=deadline, stage=_DISPATCH_TAG, effort=effort)
    except CallTimeoutError as exc:
        reraise_unless_clocked(exc, deadline, s2_bound(cfg, ctx, "timeout"))
        console.write(f"  [s2] deadline {deadline}s hit — resuming the session (or re-asking "
                      f"from the transcript) for the threat model")
        return resume_or_replay(
            session_id,
            lambda: _replay_leg(user, cfg, repo_root, system_prompt, transcript, route),
            model=cfg.models.threatmodel, cfg=cfg, instruction=S2_REPLAY_INSTRUCTION,
            stage="s2", tag=_DISPATCH_TAG,
            timeout=knob(cfg, "step2.resume_timeout"))
    finally:
        release_pinned_session(session_id)
        for g in (coverage_gate, sink_gate):
            if g is not None:
                g.summarize()


def _oneshot(prompt: str, cfg: object, repo_root: str, system_prompt: str, route: _Route,
             *, tag: str, effort: str | None, max_tokens: int = _MAX_TOKENS,
             timeout: int | None = None, ctx: ContextPackage | None = None) -> str:
    """One tool-less threat-model completion on the threatmodel route."""
    return _deepagents.dispatch_prompt(
        prompt,
        model=cfg.models.threatmodel,
        cfg=cfg,
        cwd=repo_root,
        system_prompt=system_prompt,
        max_tokens=max_tokens,
        timeout=s2_bound(cfg, ctx, "timeout") if timeout is None else timeout,
        response_model=route.response_model,
        tag=f"{_DISPATCH_TAG} {tag}",
        graph_name=_GRAPH_NAME,
        effort=effort,
    )


def _repair_leg(raw: str, err: Exception, cfg: object, repo_root: str,
                ctx: ContextPackage | None = None) -> str:
    """Re-asks for *raw*, which failed to parse with *err*, restructured into the schema."""
    route = _route(cfg)
    return _oneshot(_repair_json_prompt(raw, err), cfg, repo_root, SYSTEM, route,
                    tag="json-repair", effort=route.effort, ctx=ctx)


def _replay_leg(user: str, cfg: object, repo_root: str, system_prompt: str,
                transcript: Transcript, route: _Route) -> str:
    """Re-asks for the threat model with no tools, from the transcript the killed session reached."""
    # LOWEST effort: the reasoning already happened in the killed session and is IN the transcript,
    # so a high budget pays for the same reasoning twice.
    started = time.monotonic()
    out = _oneshot(replay_prompt(transcript, user, instruction=S2_REPLAY_INSTRUCTION, stage="s2"),
                   cfg, repo_root, system_prompt, route, tag="replay", effort=_REPLAY_EFFORT,
                   max_tokens=_REPLAY_MAX_TOKENS,
                   timeout=knob(cfg, "step2.replay_timeout"))
    console.write(f"  [s2] replay returned in {time.monotonic() - started:.1f}s")
    return out


def _agentic_leg(user: str, cfg: object, repo_root: str, system_prompt: str,
                 parent_middleware: tuple, tool_builder: object, fact_tools: tuple[str, ...],
                 route: _Route, ctx: ContextPackage | None, *, session_id: str,
                 effort: str | None, graph_first: bool, gate_rounds: int = 0) -> str:
    """The unbounded agentic threat-model call that the stage deadline wraps."""
    return _deepagents.dispatch_agentic(
        user,
        model=cfg.models.threatmodel,
        cfg=cfg,
        system_prompt=system_prompt,
        # via:cli honours it verbatim; else read-only, so graph names go via fact_tools/tool_builder
        allowed_tools=validate_detection_tools(
            knob(cfg, "step2.allowed_tools"),
            config_key="step2.allowed_tools",
            via=route.via),
        cwd=repo_root,
        max_turns=_plus_gate_rounds(s2_bound(cfg, ctx, "max_turns"), gate_rounds),
        # step2.timeout binds via:cli and via:deepagents; sdk/openai rely on max_turns alone
        timeout=deadline_bound(s2_bound(cfg, ctx, "timeout"), s2_bound(cfg, ctx, "deadline"),
                               effort, via=route.via),
        max_output_tokens=_MAX_TOKENS,
        tag=_DISPATCH_TAG,
        graph_name=_GRAPH_NAME,
        tool_builder=tool_builder,
        fact_tools=fact_tools,
        response_model=route.response_model,
        parent_middleware=parent_middleware,
        effort=effort,
        skill_root=inject_skills(Path(repo_root)) if knob(cfg, "step2.skills") else None,
        allow_shell=bool(knob(cfg, "step2.bash")),
        session_id=session_id,
        graph_first=graph_first,
    )


def _snapshot_leg(user: str, cfg: object, repo_root: str,
                  ctx: ContextPackage | None = None) -> str:
    """Re-ask for the threat model from the structural snapshot alone, with no tools, after a hollow agentic reply."""
    route = _route(cfg)
    return _oneshot(user, cfg, repo_root, snapshot_system(), route, tag="snapshot",
                    effort=route.effort, ctx=ctx)


def _hollow_reason(tm: ThreatModel, resolved: bool) -> str:
    """Why s3 would mint nothing from *tm*, or "" when at least one threat is actionable."""
    if not tm.threats:
        return "no_threats"
    if resolved and not any(t.surface_files for t in tm.threats):
        return "no_validated_surface"
    return ""


def _retry_if_hollow(tm: ThreatModel, ev: ThreatEvidence,
                     user: str, cfg, repo_root: str,
                     ctx: ContextPackage | None, keep_ids: bool = False) -> ThreatModel:
    """Re-asks once, with no tools, when a non-empty repo yielded nothing s3 could mint a unit for."""
    if not knob(cfg, "step2.empty_retry"):
        return tm
    reason = _hollow_reason(tm, ctx is not None)
    if not reason:
        return tm
    # Zero threats on a zero-file repo is honest: a retry carries the same empty inventory
    if not ev.file_count:
        return tm
    COUNTERS.bump("s2_empty_retry_attempted")
    COUNTERS.bump(f"s2_hollow_{reason}")
    log.warning(Event.S2_HOLLOW_RETRY_ATTEMPTED, reason=reason, threats=len(tm.threats))
    try:
        retry_tm = _parse_threat_model(_snapshot_leg(
            user + "\n\n" + _HOLLOW_RETRY_DIRECTIVES[reason], cfg, repo_root, ctx))
    except Exception as e:
        if is_halt_error(e):
            raise
        # Keep the first model; run() logs the loss once, so no errlog (one hollow != 2 failures)
        log.warning(Event.S2_HOLLOW_RETRY_FAILED, detail=str(e))
        return tm
    _finalize_threats(retry_tm, ctx, keep_ids=keep_ids)
    retry_reason = _hollow_reason(retry_tm, ctx is not None)
    if not retry_reason:
        COUNTERS.bump("s2_empty_retry_recovered")
        log.warning(Event.S2_RETRY_RECOVERED, threats=len(retry_tm.threats))
        return retry_tm
    COUNTERS.bump("s2_hollow_after_retry")
    log.error(Event.S2_HOLLOW_RETRY_EMPTY, reason=retry_reason,
              remedy="check the s2 transcript: the model returned no threat naming a file from "
                     "the inventory, twice. Re-run, or route models.threatmodel elsewhere")
    raise S2HollowAfterRetry(retry_reason)

