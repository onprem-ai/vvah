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

"""One agentic session per threat: tool set, dispatch, and reply reduction."""
from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from langchain.agents.middleware import AgentMiddleware, TodoListMiddleware

from vvaharness.backends.harness import ToolBuilder, compose_tool_builders
from vvaharness.backends.harness.deepagents.evidence_gate import EvidenceGate, gate_rule
from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
from vvaharness.backends.harness.deepagents.outcome_check import OutcomeCheck
from vvaharness.backends.harness.deepagents.tool_budget import ToolCallBudget
from vvaharness.backends.harness.models import CallTimeoutError
from vvaharness.backends.llm import cli
from vvaharness.backends.llm import deepagents as _deepagents
from vvaharness.backends.llm.models import (
    RESPONSE_MODEL_VIAS,
    refusal_resend_allowed,
    validate_detection_tools,
)
from vvaharness.backends.llm.registry import resolve
from vvaharness.codegraph.build import MIN_GRAPH_NODES_FOR_GATE, graph_is_degenerate
from vvaharness.codegraph.tools import (
    GRAPH_EVIDENCE_TOOL_NAMES,
    build_graph_tool_builder,
    graph_tool_names,
)
from vvaharness.models import ContextPackage, DroppedFinding, Finding, InvestigationUnit, UnitSize
from vvaharness.models.scan.findings import INVESTIGATION_CAP, INVESTIGATION_MERGE
from vvaharness.models.vocab import strongest
from vvaharness.pipeline.reconcile import merge_row
from vvaharness.pipeline.stages.replay import (
    S4_REPLAY_INSTRUCTION,
    RecordTranscript,
    Transcript,
    deadline_bound,
    pinned_session,
    replay_prompt,
    reraise_unless_clocked,
    resume_or_replay,
    run_with_deadline,
)
from vvaharness.pipeline.stages.s4.outcomes import (
    InvestigationOutcome,
    InvestigationOutcomes,
    reduce_outcomes,
    site_hold,
    split_batch_reply,
)
from vvaharness.pipeline.stages.s4.prompts import (
    PLAN_TOOL_DESCRIPTION,
    batch_lens_names,
    build_batch_prompt,
    build_initial_prompt,
    build_plan_system_prompt,
    build_system_prompt,
)
from vvaharness.rules.kb_tools import KB_TOOL_NAMES, build_kb_tool_builder
from vvaharness.skills import inject_skills
from vvaharness.util import console, logs
from vvaharness.util import errlog as _errlog
from vvaharness.util.config import effort_tier, knob
from vvaharness.util.counters import COUNTERS
from vvaharness.util.events import Event
from vvaharness.util.response_quality import dispatch_or_retry_unforced
from vvaharness.util.warn_once import warn_once

log = logs.get_logger(__name__)

_STRUCTURED_VIAS = RESPONSE_MODEL_VIAS

_WARNED_DEGENERATE_GRAPH: set[str] = set()

#: Hardcoded, not a config knob (nobody tuning a scan config can intuit a good value for this).
_GRAPH_CALLS_PER_EXTRA_UNIT = 4
_CWE_CALLS_PER_EXTRA_UNIT = 2
_EVIDENCE_GATE_REFUSALS = 3
_REPLAY_MAX_TOKENS = 16000
_MAX_TOKENS = 64000
_MAX_FINDINGS_PER_RUN = 50


def _log_skills(label: str, units: list[InvestigationUnit]) -> None:
    """One line naming the skills a session's prompt carries, so their use is visible per unit."""
    lenses = ", ".join(batch_lens_names(units)) or "none"
    cwes = ", ".join(dict.fromkeys(c for u in units for c in u.cwes)) or "-"
    console.write(f"  [s4] {label}: skills applied: sibling-instances, {lenses}  (cwes: {cwes})")


def deepdive_tools(cfg) -> list[str]:
    """The native tool allowlist every S4 session passes to dispatch_agentic."""
    # Without one the cli bridge sends `--tools ""` and the plain cli leg no jail at all
    return validate_detection_tools(
        knob(cfg, "step4.allowed_tools"),
        config_key="step4.allowed_tools", via=resolve(cfg.models.deepdive).via)


def _budget(limit: int, names: tuple[str, ...], counter: str) -> ToolCallBudget | None:
    """A budget metering *names*, or None when *limit* is <= 0 (unmetered)."""
    if limit <= 0:
        return None
    return ToolCallBudget(frozenset(names), limit=limit, counter=counter)


def _batch_limit(limit: int, members: int, per_member: int = 1) -> int:
    """*limit* grown by *per_member* calls per extra batch member; a limit <= 0 stays 0 (unmetered)."""
    return limit + per_member * max(0, members - 1) if limit > 0 else 0


def session_call_budget(cfg, members: int = 1) -> int:
    """The model calls a session of *members* units may make, the last reserved for the outcome."""
    return _batch_limit(knob(cfg, "step4.max_model_calls"), members)


def _call_budget(cfg, outcome: str, members: int = 1, *, tag: str = "",
                 gate: EvidenceGate | None = None) -> ModelCallBudget | None:
    """The session's model-call cap, `step4.max_model_calls` per session (<= 0 means unmetered)."""
    # VVAH-E007: no raise_when_exhausted loops to max_turns uncaused; *tag* must match the caller's
    limit = knob(cfg, "step4.max_model_calls")
    if limit <= 0:
        return None
    return ModelCallBudget(limit=_batch_limit(limit, members),
                           outcome_tools=frozenset({outcome}),
                           counter="s4_model_call_budget_final_turn",
                           raise_when_exhausted=True, stage=tag, evidence_gate=gate,
                           evidence_counter="s4_model_call_budget_evidence_turn")


def _graph_tools_registered(ctx: ContextPackage) -> bool:
    """Whether this session's prompts name the graph tools."""
    # The ONE predicate every graph-naming prompt is gated on: tools register whenever a handle
    # does, but a degenerate graph answers nothing useful, so the prompts stop naming them
    return not graph_is_degenerate(ctx)


def _planner(cfg, graph: bool = True) -> TodoListMiddleware | None:
    """The planning middleware, unless `step4.planning` turns it off; `graph` picks the wording."""
    if not knob(cfg, "step4.planning"):
        return None
    return TodoListMiddleware(system_prompt=build_plan_system_prompt(graph),
                              tool_description=PLAN_TOOL_DESCRIPTION)


def _system_prompt(cfg, graph: bool, tools: Sequence[str]) -> str:
    """The session's cached system prompt, naming the shell the session really has, if any."""
    shell = _deepagents.route_shell_tool(resolve(cfg.models.deepdive).via,
                                         granted=bool(knob(cfg, "step4.bash")),
                                         allowed_tools=tools)
    return build_system_prompt(shell=bool(shell), graph=graph, shell_tool=shell,
                               cwe_tool=bool(knob(cfg, "step4.cwe_tools")))


def _gate(cfg, ctx: ContextPackage, *,
         degenerate_stand_down_counted: list[bool] | None = None) -> EvidenceGate | None:
    """The outcome-tool gate: the plan half under planning, the graph half under require_graph."""
    # Caller's flag, shared across retries: _tool_setup is per-attempt, so the counter would double
    planning = bool(knob(cfg, "step4.planning"))
    if planning and not knob(cfg, "step4.evidence_gate"):
        return None
    declared = bool(knob(cfg, "step4.require_graph"))
    if not planning and not declared:
        return None
    degenerate = declared and graph_is_degenerate(ctx)
    if degenerate:
        warn_once(
            _WARNED_DEGENERATE_GRAPH, "s4-require-graph",
            "WARN [s4]: step4.require_graph is on but the code graph is absent "
            f"or degenerate (zero edges, fewer than {MIN_GRAPH_NODES_FOR_GATE} "
            "nodes, or an unreadable security index) — standing the graph-tool "
            "requirement down; with planning on, the todo-list gate still applies.")
        if degenerate_stand_down_counted is None or not degenerate_stand_down_counted[0]:
            if degenerate_stand_down_counted is not None:
                degenerate_stand_down_counted[0] = True
            COUNTERS.bump("evidence_gate_stood_down_degenerate_graph")
    # A degenerate graph answers nothing useful, so requiring a call would only burn a turn
    required = frozenset(GRAPH_EVIDENCE_TOOL_NAMES) if declared and not degenerate else frozenset()
    if not planning and not required:
        return None
    return EvidenceGate(max_rejections=_EVIDENCE_GATE_REFUSALS,
                        counter="s4_evidence_gate_rejected",
                        required_tools=required)


def _site_check(units: list[InvestigationUnit] | None,
                budget: ModelCallBudget | None) -> OutcomeCheck | None:
    """One re-ask for listed sites the outcome leaves unanswered, standing down on the final turn."""
    if not units or not any(u.sinks for u in units):
        return None
    return OutcomeCheck(site_hold(units), counter="s4_site_check_rejected",
                        stand_down=(lambda: budget.final_turn_issued) if budget is not None else None)


def _tool_setup(ctx: ContextPackage, cfg, outcome: str = InvestigationOutcome.__name__,
                members: int = 1, *,
                degenerate_stand_down_counted: list[bool] | None = None,
                tag: str = "", graph: bool = True,
                units: list[InvestigationUnit] | None = None,
                ) -> tuple[ToolBuilder, tuple[str, ...], tuple[AgentMiddleware, ...]]:
    """Compose S4's tool builders, fact-tool names, and its per-session middleware."""
    builders = [build_graph_tool_builder(ctx)]
    names = graph_tool_names()
    middleware = [_budget(_batch_limit(knob(cfg, "step4.graph_tool_budget"), members,
                                       _GRAPH_CALLS_PER_EXTRA_UNIT),
                          tuple(n for n in names if n != "ReadFiles"),
                          "s4_graph_tool_budget_exhausted")]
    if knob(cfg, "step4.cwe_tools"):
        builders.append(build_kb_tool_builder())
        names += KB_TOOL_NAMES
        middleware.append(_budget(_batch_limit(knob(cfg, "step4.cwe_tool_budget"), members,
                                               _CWE_CALLS_PER_EXTRA_UNIT),
                                  KB_TOOL_NAMES, "s4_cwe_tool_budget_exhausted"))
    gate = _gate(cfg, ctx, degenerate_stand_down_counted=degenerate_stand_down_counted)
    budget = _call_budget(cfg, outcome, members, tag=tag, gate=gate)
    # Budget outside the gate and the site check: they then see the final turn's withdrawn tools
    middleware.extend([_planner(cfg, graph), budget, gate, _site_check(units, budget)])
    return compose_tool_builders(*builders), names, tuple(m for m in middleware if m)


def _load_code(unit: InvestigationUnit, repo_root: Path, cfg) -> str | None:
    """Whole-file source when `step4.inline_source` is on; `None` otherwise and always for LARGE."""
    if unit.size == UnitSize.LARGE or not knob(cfg, "step4.inline_source"):
        return None
    from vvaharness.pipeline.stages.s4_deepdive import _load_files_full
    return _load_files_full(unit.files, repo_root)


def _repair_prompt(raw: str, unit_id: str) -> str:
    return (
        "REPAIR TASK: the previous reply was supposed to be a JSON object matching "
        "the InvestigationOutcome schema (unit_id, verdict, rationale, findings[]) "
        f"but failed to parse. Return ONLY the corrected JSON object. `unit_id` MUST "
        f"be exactly {unit_id!r}. Preserve every finding and fact already present.\n\n"
        f"--- ORIGINAL REPLY ---\n{raw}"
    )


#: The replay restates a transcript; it needs the smallest reasoning budget, not the stage's.
_REPLAY_EFFORT = "low"


def _session_timeout(cfg, effort: str | None) -> float | None:
    """The route session clock, stopping the session before step4.deadline abandons it."""
    # S4 sets no session clock of its own; step4.deadline is the only one it hands the route
    return deadline_bound(None, knob(cfg, "step4.deadline"), effort,
                          via=resolve(cfg.models.deepdive).via)


def _deadline_bounded(call, replay, *, cfg, tag: str, session_id: str) -> str:
    """*call*'s reply, or a resume of its own session once step4.deadline elapses."""
    deadline = knob(cfg, "step4.deadline")
    try:
        return run_with_deadline(call, seconds=deadline, stage=tag, effort=_REPLAY_EFFORT)
    except CallTimeoutError as exc:
        reraise_unless_clocked(exc, deadline)
        console.write(f"  [s4] {tag}: deadline {deadline}s hit — resuming the session "
                      f"for its outcome")
        return resume_or_replay(session_id, replay, model=cfg.models.deepdive, cfg=cfg,
                                instruction=S4_REPLAY_INSTRUCTION, stage="s4", tag=tag,
                                timeout=knob(cfg, "step4.resume_timeout"))


def _replay_call(prompt_text: str, transcript: Transcript, *, cfg, repo_root: Path,
                 tag: str, response_model) -> str:
    """One tool-free, lowest-effort re-ask for the outcome the killed session never reported."""
    return _deepagents.dispatch_prompt(
        replay_prompt(transcript, prompt_text, instruction=S4_REPLAY_INSTRUCTION, stage="s4"),
        model=cfg.models.deepdive,
        cfg=cfg,
        cwd=str(repo_root),
        graph_name="s4-deepdive",
        tag=f"{tag} replay",
        max_tokens=_REPLAY_MAX_TOKENS,
        timeout=knob(cfg, "step4.replay_timeout"),
        response_model=response_model,
        effort=_REPLAY_EFFORT,
    )


def refusal_split_enabled(cfg) -> bool:
    """Whether a refused batch is retried in halves: ``split_retry`` and ``refusal_retries`` on, any route."""
    # Route-blind by design: a unit a batch refusal lost gets one send in a smaller session on every
    # route, including the OpenAI-compatible ones that refusal_resend_allowed keeps from re-sending.
    return bool(knob(cfg, "step4.split_retry")) and bool(knob(cfg, "refusal_retries"))


def _investigate_unit_once(unit: InvestigationUnit, ctx: ContextPackage, repo_root: Path,
                           cfg, *, resend_refusal: bool = True) -> list[Finding]:
    """Run one agentic session for *unit* and return the findings it confirmed."""
    from vvaharness.pipeline.stages.s4_deepdive import _build_shared_context_block

    code = _load_code(unit, repo_root, cfg)
    response_model = (InvestigationOutcome
                      if resolve(cfg.models.deepdive).via in _STRUCTURED_VIAS
                      else None)
    # Fresh per unit, not per attempt: the _gate stand-down counter must bump once per unit
    degenerate_stand_down_counted = [False]
    tag = f"s4 {unit.id}"
    # One value for every prompt this session renders (system, first turn, planner).
    graph = _graph_tools_registered(ctx)
    metered = _deepagents.model_calls_metered(resolve(cfg.models.deepdive).via)
    effort = effort_tier(cfg, "step4.effort")
    tools = deepdive_tools(cfg)
    def _dispatch(*, drop_thinking: bool) -> str:
        # Rebuilt per attempt: budgets and gate are stateful, so reuse starts with the first spend
        tool_builder, fact_tools, middleware = _tool_setup(
            ctx, cfg,
            degenerate_stand_down_counted=degenerate_stand_down_counted, tag=tag,
            graph=graph, units=[unit])
        initial = build_initial_prompt(unit, code, session_call_budget(cfg), graph=graph,
                                       gate_rule=gate_rule(middleware), metered=metered)
        _log_skills(unit.id, [unit])
        transcript = Transcript()
        middleware = (*middleware, RecordTranscript(transcript))
        with pinned_session("s4", unit.id) as session_id:
            return _deadline_bounded(
                lambda: _agentic(initial, tool_builder, fact_tools, middleware,
                                 session_id=session_id, drop_thinking=drop_thinking),
                lambda: _replay_call(initial, transcript, cfg=cfg, repo_root=repo_root,
                                     tag=tag, response_model=response_model),
                cfg=cfg, tag=tag, session_id=session_id)

    def _agentic(initial: str, tool_builder, fact_tools, middleware, *, session_id: str,
                 drop_thinking: bool) -> str:
        return _deepagents.dispatch_agentic(
            initial,
            model=cfg.models.deepdive,
            cfg=cfg,
            cwd=str(repo_root),
            system_prompt=_system_prompt(cfg, graph, tools),
            graph_name="s4-deepdive",
            graph_first=graph,
            tag=tag,
            tool_builder=tool_builder,
            fact_tools=fact_tools,
            response_model=response_model,
            allowed_tools=tools,
            parent_middleware=middleware,
            max_output_tokens=_MAX_TOKENS,
            cache_prefix=_build_shared_context_block(ctx) or None,
            skill_root=inject_skills(repo_root) if knob(cfg, "step4.skills") else None,
            effort=None if drop_thinking else effort,
            max_turns=knob(cfg, "step4.max_turns"),
            timeout=_session_timeout(cfg, None if drop_thinking else effort),
            # Shell reads cost a few lines vs a whole file; natives unscoped (_permitted_natives)
            allow_shell=bool(knob(cfg, "step4.bash")),
            session_id=session_id,
        )

    raw = dispatch_or_retry_unforced(
        _dispatch, unit.id, stage="s4",
        effort=_deepagents.droppable_effort(cfg.models.deepdive, effort, agentic=True),
        resend_refusal=resend_refusal and refusal_resend_allowed(cfg, cfg.models.deepdive))
    findings, by_unit = reduce_outcomes([unit], {unit.id: raw},
                                        repo_root=str(repo_root), inventory=set(ctx.all_files),
                                        sinks=ctx.unsafe_sinks)
    if by_unit[unit.id] == "failed":
        # recovered=True records the repair ATTEMPT, not a loss; a permanent failure raises instead
        console.write(f"  [s4] {unit.id}: primary reply did not parse; "
                      f"attempting one bounded repair re-ask")
        _errlog.log("s4", unit.id, "primary reply did not parse as an "
                    "InvestigationOutcome", reason="s4_outcome_repair_attempted",
                    recovered=True)
        COUNTERS.bump("s4_outcome_repaired_attempt")
        repaired = _deepagents.dispatch_prompt(
            _repair_prompt(raw, unit.id),
            model=cfg.models.deepdive,
            cfg=cfg,
            cwd=str(repo_root),
            graph_name="s4-deepdive",
            tag=f"s4 {unit.id} json-repair",
            # A repair re-emits the full outcome, so a smaller budget makes it a real truncation
            max_tokens=_MAX_TOKENS,
            response_model=response_model,
        )
        findings, by_unit = reduce_outcomes([unit], {unit.id: repaired},
                                            repo_root=str(repo_root), inventory=set(ctx.all_files),
                                            sinks=ctx.unsafe_sinks)
        if by_unit[unit.id] != "failed":
            COUNTERS.bump("s4_outcome_repaired_ok")
    if by_unit[unit.id] == "failed":
        raise RuntimeError(f"s4-deepdive: {unit.id}'s session reply did not parse "
                           "as an InvestigationOutcome, even after repair")

    return findings


def _cap_findings(unit_id: str, findings: list[Finding],
                  rows: list[DroppedFinding] | None = None) -> list[Finding]:
    """Keep `_MAX_FINDINGS_PER_RUN` of *findings* after the same-site merge, each first site before any repeat-site copy; run on every session, batched or not. *rows* receives an EXCLUDED row per finding cut."""
    cap = _MAX_FINDINGS_PER_RUN
    if cap and len(findings) > cap:
        # Caps ONE session. Finding has no confidence to rank by, and a repeat-site copy must not
        # cut another finding's first site; the sort is stable, so each tier keeps reported order
        order = sorted(range(len(findings)), key=lambda i: (
            2 if findings[i].is_repeat_clone else bool(findings[i].alias_of)))
        cut = set(order[cap:])
        COUNTERS.bump("s4_findings_truncated", len(cut))
        log.warning(Event.S4_FINDINGS_CAPPED, unit=unit_id, findings=len(findings), cap=cap,
                    dropped=len(cut))
        if rows is not None:
            rows.extend(DroppedFinding.of(f, "EXCLUDED", f"{INVESTIGATION_CAP}: unit {unit_id} keeps {cap} "
                                          "findings, each first site before any repeat-site copy",
                                          identity=True, keep=True)
                        for i, f in enumerate(findings) if i in cut)
        findings = [f for i, f in enumerate(findings) if i not in cut]
    return findings


def _inherit_severities(best: dict[tuple, Finding], keys: list[tuple],
                        findings: list[Finding]) -> None:
    """Raise each kept finding to the most severe label among the findings that share its key."""
    for key, f in zip(keys, findings):
        kept = best[key]
        label = strongest([kept.severity, f.severity])
        if label != kept.severity:
            kept.severity = label
            COUNTERS.bump("s4_unit_key_severity_inherited")


def _dedup_by_key(findings: list[Finding], line_bucket: int,
                  rows: list[DroppedFinding] | None = None) -> tuple[list[Finding], int]:
    """Collapse findings that repeat one site, keeping the one `Finding.survivor_key` ranks first; run on every session, batched or not. *rows* receives a DUPLICATE row per finding merged."""
    # Two sites in one bucket stay apart: S5 folds nearby ones and keeps each site as a location
    best: dict[tuple, Finding] = {}
    keys = [(*f.canonical_key(line_bucket), f.site_key) for f in findings]
    for key, f in zip(keys, findings):
        if key not in best or f.survivor_key() < best[key].survivor_key():
            best[key] = f
    _inherit_severities(best, keys, findings)
    # Counted, not silently dropped: the "N findings" line else implies every raw hit was distinct
    merged = len(findings) - len(best)
    if merged > 0:
        COUNTERS.bump("s4_unit_key_deduped", merged)
    survivors = {id(f) for f in best.values()}
    if rows is not None:
        rows.extend(merge_row(f, best[key], INVESTIGATION_MERGE, keep=True)
                    for key, f in zip(keys, findings) if id(f) not in survivors)
    return [f for f in findings if id(f) in survivors], merged


def investigate_unit(unit: InvestigationUnit, ctx: ContextPackage, repo_root: Path, cfg,
                     stats: dict | None = None, *, resend_refusal: bool = True) -> list[Finding]:
    """Run one agentic session for *unit*, collapsing same-site findings by canonical key; *stats* receives the merge count and the audit rows of what it removed."""
    if cli.aborted():
        raise RuntimeError("aborted by user (Ctrl-C)")
    line_bucket = knob(cfg, "step4.line_bucket")
    findings = _investigate_unit_once(unit, ctx, repo_root, cfg, resend_refusal=resend_refusal)
    rows: list[DroppedFinding] = []
    deduped, merged = _dedup_by_key(findings, line_bucket, rows)
    kept = _cap_findings(unit.id, deduped, rows)
    if stats is not None:
        stats["merged"] = merged
        stats["dropped"] = rows
    return kept


def _batch_repair_prompt(raw: str, unit_ids: list[str]) -> str:
    return (
        "REPAIR TASK: the previous reply was supposed to be a JSON object "
        '{"outcomes": [...]} holding one InvestigationOutcome (unit_id, verdict, rationale, '
        "findings[]) for EACH of these units, but failed to parse. Return ONLY the corrected "
        f"JSON object. The `unit_id` values MUST be exactly these, one entry each: {unit_ids}. "
        f"Preserve every finding and fact already present.\n\n--- ORIGINAL REPLY ---\n{raw}"
    )


def _batch_reply(batch: list[InvestigationUnit], ctx: ContextPackage, repo_root: Path,
                 cfg) -> str:
    """Run one shared session over *batch* and return its raw reply."""
    from vvaharness.pipeline.stages.s4_deepdive import (
        _build_shared_context_block,
        _load_files_full,
    )

    files = list(dict.fromkeys(f for u in batch for f in u.files))
    code = (_load_files_full(files, repo_root)
            if knob(cfg, "step4.inline_source")
            and all(u.size != UnitSize.LARGE for u in batch) else None)
    response_model = (InvestigationOutcomes
                      if resolve(cfg.models.deepdive).via in _STRUCTURED_VIAS
                      else None)
    # Fresh per batch, not per attempt: see _investigate_unit_once's identical guard.
    degenerate_stand_down_counted = [False]
    tag = f"s4 batch[{len(batch)}] {batch[0].id}"
    # One value for every prompt this session renders, as in _investigate_unit_once.
    graph = _graph_tools_registered(ctx)
    metered = _deepagents.model_calls_metered(resolve(cfg.models.deepdive).via)
    effort = effort_tier(cfg, "step4.effort")
    tools = deepdive_tools(cfg)
    def _dispatch(*, drop_thinking: bool) -> str:
        # Rebuilt per attempt: stateful budgets and gate, as in _investigate_unit_once.
        tool_builder, fact_tools, middleware = _tool_setup(
            ctx, cfg, InvestigationOutcomes.__name__, len(batch),
            degenerate_stand_down_counted=degenerate_stand_down_counted, tag=tag,
            graph=graph, units=batch)
        _log_skills(",".join(u.id for u in batch), batch)
        initial = build_batch_prompt(batch, code, len(files),
                                     session_call_budget(cfg, len(batch)), graph=graph,
                                     gate_rule=gate_rule(middleware), metered=metered)
        transcript = Transcript()
        middleware = (*middleware, RecordTranscript(transcript))
        with pinned_session("s4", batch[0].id) as session_id:
            return _deadline_bounded(
                lambda: _agentic(initial, tool_builder, fact_tools, middleware,
                                 session_id=session_id, drop_thinking=drop_thinking),
                lambda: _replay_call(initial, transcript, cfg=cfg, repo_root=repo_root,
                                     tag=tag, response_model=response_model),
                cfg=cfg, tag=tag, session_id=session_id)

    def _agentic(initial: str, tool_builder, fact_tools, middleware, *, session_id: str,
                 drop_thinking: bool) -> str:
        return _deepagents.dispatch_agentic(
            initial,
            model=cfg.models.deepdive,
            cfg=cfg,
            cwd=str(repo_root),
            system_prompt=_system_prompt(cfg, graph, tools),
            graph_name="s4-deepdive",
            graph_first=graph,
            tag=tag,
            tool_builder=tool_builder,
            fact_tools=fact_tools,
            response_model=response_model,
            allowed_tools=tools,
            parent_middleware=middleware,
            max_output_tokens=_MAX_TOKENS,
            cache_prefix=_build_shared_context_block(ctx) or None,
            skill_root=inject_skills(repo_root) if knob(cfg, "step4.skills") else None,
            effort=None if drop_thinking else effort,
            max_turns=knob(cfg, "step4.max_turns"),
            timeout=_session_timeout(cfg, None if drop_thinking else effort),
            allow_shell=bool(knob(cfg, "step4.bash")),
            session_id=session_id,
        )

    return dispatch_or_retry_unforced(
        _dispatch, f"batch[{len(batch)}] {batch[0].id}", stage="s4",
        effort=_deepagents.droppable_effort(cfg.models.deepdive, effort, agentic=True),
        # A refused batch is retried in halves instead; each half's own send is the retry
        resend_refusal=(refusal_resend_allowed(cfg, cfg.models.deepdive)
                        and not refusal_split_enabled(cfg)))


def investigate_batch(batch: list[InvestigationUnit], ctx: ContextPackage, repo_root: Path,
                      cfg, *, stats: dict | None = None
                      ) -> tuple[dict[str, list[Finding]], dict[str, str]]:
    """Run one shared session over *batch*: each member's findings and verdict, with uninvestigated/failed for omitted or unparsed members."""
    ids = [u.id for u in batch]
    raw = _batch_reply(batch, ctx, repo_root, cfg)
    per_unit = split_batch_reply(raw, ids)
    if not per_unit:
        console.write(f"  [s4] batch[{len(batch)}] {batch[0].id}: shared session reply "
                      f"did not parse; attempting one bounded repair re-ask")
        _errlog.log("s4", f"batch[{len(batch)}] {batch[0].id}",
                    "shared session reply did not parse as InvestigationOutcomes",
                    reason="s4_batch_repair_attempted", recovered=True)
        COUNTERS.bump("s4_batch_repaired_attempt")
        repaired = _deepagents.dispatch_prompt(
            _batch_repair_prompt(raw, ids),
            model=cfg.models.deepdive,
            cfg=cfg,
            cwd=str(repo_root),
            graph_name="s4-deepdive",
            tag=f"s4 batch[{len(batch)}] {batch[0].id} json-repair",
            # A repair re-emits the full outcomes, so a smaller budget makes it a real truncation
            max_tokens=_MAX_TOKENS,
            response_model=(InvestigationOutcomes
                            if resolve(cfg.models.deepdive).via in _STRUCTURED_VIAS
                            else None),
        )
        per_unit = split_batch_reply(repaired, ids)
        if per_unit:
            COUNTERS.bump("s4_batch_repaired_ok")
    if not per_unit:
        raise RuntimeError(f"s4-deepdive: the shared session for {ids} returned no parseable "
                           "InvestigationOutcomes, even after repair")
    findings, by_unit = reduce_outcomes(batch, per_unit,
                                        repo_root=str(repo_root), inventory=set(ctx.all_files),
                                        sinks=ctx.unsafe_sinks)
    out: dict[str, list[Finding]] = {u.id: [] for u in batch}
    for f in findings:
        out.setdefault(f.chunk_id, []).append(f)
    # Same guards as the single-unit path, per member: a batch is otherwise the only
    # s4 leg that ships uncapped, undeduped findings
    line_bucket = knob(cfg, "step4.line_bucket")
    merged_by_unit: dict[str, int] = {}
    dropped_by_unit: dict[str, list[DroppedFinding]] = {}
    for u in batch:
        rows = dropped_by_unit[u.id] = []
        deduped, merged_by_unit[u.id] = _dedup_by_key(out[u.id], line_bucket, rows)
        out[u.id] = _cap_findings(u.id, deduped, rows)
    if stats is not None:
        stats["merged_by_unit"] = merged_by_unit
        stats["dropped_by_unit"] = dropped_by_unit
    for verdict in by_unit.values():
        if verdict in {"uninvestigated", "failed"}:
            COUNTERS.bump(f"s4_batch_member_{verdict}")
    return out, by_unit
