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


"""Step 2 — the application threat model, reasoned over s1's mapped attack surface."""
from __future__ import annotations

import json
from collections import Counter

from vvaharness.backends.harness.models import is_halt_error
from vvaharness.backends.llm import deepagents as _deepagents
from vvaharness.backends.llm.models import refusal_resend_allowed
from vvaharness.evidence import ThreatEvidence, config_evidence, gather
from vvaharness.models import (
    CVE,
    AppProfile,
    ContextPackage,
    Control,
    Threat,
    ThreatModel,
    _cap_threats,
)
from vvaharness.orchestrator.identity import threat_identity
from vvaharness.orchestrator.store.threats import (
    load_threats,
    save_threats,
    threat_site_key,
)
from vvaharness.pipeline.stages.s2.baseline import (
    _baseline_audit,
    _category_covered_elsewhere,
    _required_baselines,
)
from vvaharness.pipeline.stages.s2.deterministic import (
    build_threat_model as _build_deterministic,
)
from vvaharness.pipeline.stages.s2.outcomes import (
    _finalize_threats,
    _parse_threat_model,
)
from vvaharness.pipeline.stages.s2.prompts import (
    _AGENTIC_SYSTEM_LINE,
    _GRAPH_TOOLS_SYSTEM_LINE,
    SYSTEM,
    _baseline_block,
    _build_user_prompt,
)
from vvaharness.pipeline.stages.s2.session import (
    _WARNED_NO_GRAPH_TOOLS,
    _coverage_scope,
    _graph_tool_route_ok,
    _repair_leg,
    _retry_if_hollow,
    _route,
    _threatmodel_call,
)
from vvaharness.report.redact import redact
from vvaharness.util import console, logs
from vvaharness.util import errlog as _errlog
from vvaharness.util.config import knob
from vvaharness.util.counters import COUNTERS
from vvaharness.util.events import Event
from vvaharness.util.response_quality import dispatch_or_retry_unforced
from vvaharness.util.warn_once import warn_once

log = logs.get_logger(__name__)

__all__ = ["SYSTEM", "gather", "run"]


def _record_config_evidence(repo_root: str, ctx: ContextPackage | None, ev: ThreatEvidence) -> None:
    """Record what the threat model got of each config file type; no prompt or field changes."""
    tally, missing = config_evidence(repo_root, ctx, ev)
    COUNTERS.note("s2_config_evidence_by_type", json.dumps(tally, sort_keys=True))
    for reason, n in missing.items():
        COUNTERS.bump(f"s2_config_rep_no_body_{reason}", n)
    if missing:
        log.warning(Event.S2_CONFIG_REP_NO_BODY, files=sum(missing.values()), reasons=dict(missing))
    seen = sum((Counter(row) for row in tally.values()), Counter())
    console.counts("s2", "config evidence", types=len(tally), body=seen["body"],
                   name_only=seen["name_only"], inventory_only=seen["inventory_only"],
                   absent=seen["absent"])


def run(repo_root: str, repo_name: str, cfg,
        known_cves: list[CVE], controls: list[Control],
        ctx: ContextPackage | None = None,
        app_profile: AppProfile | None = None,
        scan_id: str = "") -> ThreatModel:
    tracker = getattr(cfg, "_scan_progress", None)
    log.info("s2/threatmodel: starting threat modeling for %s", repo_name)
    if knob(cfg, "step2.mode") == "deterministic":
        if ctx is None or getattr(ctx, "graph_handle", None) is None:
            raise ValueError(
                "step2.mode: deterministic needs a graph handle from S0; got none "
                "(standalone S2 invocation outside a scan cannot use this mode)")
        tm = _build_deterministic(ctx)
        _finalize_threats(tm, ctx)
        COUNTERS.bump("s2_deterministic_mode")
        console.counts("s2", "done (deterministic)", assets=len(tm.assets),
                       trust_boundaries=len(tm.trust_boundaries), threats=len(tm.threats))
        log.info("s2/threatmodel: deterministic threat model complete - threats=%d",
                 len(tm.threats))
        return tm
    if ctx is not None:
        log.debug("s2/threatmodel: context has_ast_view=%s files=%d",
                  hasattr(ctx, 'ast_context_view'), len(getattr(ctx, 'all_files', []) or []))
    ev = gather(repo_root, ctx)
    _record_config_evidence(repo_root, ctx, ev)
    note = console.counts("s2", "evidence", files=ev.file_count, modules=len(ev.modules),
                          entry_points=len(ev.entry_points), config_reps=len(ev.config_reps),
                          api_artefacts=len(ev.api_artefacts), docs=len(ev.docs),
                          manifests=len(ev.manifests))
    if tracker is not None:
        tracker.stage_note("s2", f"evidence {note}")
    console.write(f"  [s2] frontier: {ev.file_count} / {ev.original_file_count} files "
                  f"(AST-focused evidence view)")

    baseline_mode = knob(cfg, "step2.baseline")
    kinds, baseline = _baseline_block(ev, ctx, baseline_mode)
    COUNTERS.note("s2_repo_kinds", ",".join(sorted(kinds)))
    console.write(f"  [s2] baseline={baseline_mode} repo_kind={sorted(kinds) or '-'}")

    via = _route(cfg).via
    tools_ok, no_tools_why = _deepagents.route_carries_tools(cfg, via)
    coverage_knobs = [f"step2.{k}" for k in ("file_coverage", "sink_coverage") if knob(cfg, f"step2.{k}")]
    if coverage_knobs and not tools_ok:
        warn_once(_WARNED_NO_GRAPH_TOOLS, f"coverage:{via}",
                  f"WARN [s2]: {' and '.join(coverage_knobs)} on, but {no_tools_why} — running S2 "
                  f"without the coverage gates and without RecordThreat mode; the threat model "
                  f"comes from the model's reply. To use them: route models.threatmodel via: deepagents.")
    record_threat_mode = (bool(knob(cfg, "step2.file_coverage")) and ctx is not None
                          and bool(scan_id) and tools_ok)
    file_scope = _coverage_scope(cfg, ctx, tools_ok)
    user = _build_user_prompt(repo_name, ev, known_cves, controls,
                              app_profile=app_profile,
                              baseline_block=baseline,
                              record_threat=record_threat_mode)
    if tracker is not None:
        tracker.stage_note("s2", "threat-model LLM request started")

    stand_down_counted = [False]
    try:
        # A memoised model or manual thinking can still drop forced tool_choice (a session may
        # end on prose), and the tier's thinking shares the stage's output-token budget:
        # either failure gets one resend without it
        raw = dispatch_or_retry_unforced(
            lambda *, drop_thinking: _threatmodel_call(user, cfg, repo_root, ctx,
                                                       drop_thinking=drop_thinking,
                                                       require_tool_call=ev.file_count > 0,
                                                       scan_id=scan_id,
                                                       degenerate_stand_down_counted=stand_down_counted,
                                                       record_threat=record_threat_mode,
                                                       tools_ok=tools_ok, file_scope=file_scope),
            repo_name, stage="s2",
            effort=_deepagents.droppable_effort(cfg.models.threatmodel, _route(cfg).effort,
                                                agentic=True),
            may_retry=lambda: bool(knob(cfg, "step2.empty_retry")),
            resend_refusal=refusal_resend_allowed(cfg, cfg.models.threatmodel))
    except Exception as e:
        # Record-then-raise, never swallow: swallowing reads as a stage that merely found
        # nothing. One record even after a failed retry (one bad reply != two failures).
        log.error(Event.S2_CALL_FAILED, detail=redact(str(e)))
        kept = len(load_threats(scan_id)) if record_threat_mode and not is_halt_error(e) else 0
        if not kept:
            _errlog.log("s2", repo_name, e, reason="threat_model_call_failed")
            raise
        _errlog.log("s2", repo_name, e, reason="threat_model_call_failed",
                    note=f"kept {kept} recorded threat(s) as a partial threat model")
        COUNTERS.bump("s2_degraded")
        COUNTERS.bump("s2_partial_threat_model", kept)
        console.write(f"WARN [s2]: the threat-model session failed ({type(e).__name__}); "
                      f"continuing with the {kept} threat(s) it had recorded. The threat model "
                      f"has no assets or trust boundaries.")
        raw = "{}"
    if tracker is not None:
        tracker.stage_note("s2", "threat-model LLM response received")

    try:
        tm = _parse_threat_model(raw)
    except Exception as parse_err:
        # Repair keeps the full step2 caps: it re-emits the FULL model, so a smaller cap truncates
        console.write(f"  [s2] threat-model response did not parse, retrying repair "
                      f"— {parse_err}")
        # Deliberately NOT errlogged: a non-zero errors_by_stage reads as degraded; counter instead
        COUNTERS.bump("s2_parse_repair_attempted")
        repaired = None
        try:
            repaired = _repair_leg(raw, parse_err, cfg, repo_root, ctx)
            tm = _parse_threat_model(repaired)
        except Exception as e:
            # No threat model != found nothing: the raise makes the orchestrator bump s2_degraded
            log.error(Event.S2_RESPONSE_UNPARSEABLE, detail=str(e))
            # redact the FULL text BEFORE the [:500] cut, or capping first leaks a bisected secret
            _errlog.log("s2", repo_name, e,
                        reason="threat_model_parse_failed",
                        raw_head=redact((repaired if repaired is not None
                                         else raw) or "")[:500],
                        note="s2 JSON extraction or model validation failed "
                             "after one repair retry; s3–s8 will receive no "
                             "threat context")
            raise
        COUNTERS.bump("s2_parse_repair_recovered")
        log.warning(Event.S2_PARSE_REPAIR_RECOVERED)

    if record_threat_mode and ctx is not None:
        # RecordThreat's rows plus any reply threat the model never recorded: no threat is lost.
        stored = load_threats(scan_id)
        known = {(threat_identity(t), t.threat) for t in stored}
        fresh: list[Threat] = []
        for t in tm.threats:
            site_key = threat_site_key(t, ctx.unsafe_sinks, ctx.entry_points)
            key = (threat_identity(t.model_copy(update={"site_key": site_key})), t.threat)
            if key not in known:
                known.add(key)
                fresh.append(t)
        save_threats(scan_id, fresh, ctx.entry_points, ctx.unsafe_sinks)
        tm.threats = load_threats(scan_id)
        console.write(f"  [s2] file_coverage: {len(stored)} threat(s) from RecordThreat, "
                      f"{len(fresh)} more from the model's final reply")
        if COUNTERS.get("s2_model_call_budget_final_turn"):
            log.warning("s2_call_cap_ended_record_session", recorded=len(stored))
            console.write(f"WARN [s2]: the model-call cap (step2.max_model_calls) ended the "
                          f"RecordThreat session after {len(stored)} recorded threat(s); threats "
                          f"not yet recorded at that point are lost. Raise step2.max_model_calls, "
                          f"or set 0 for no cap.")

    _finalize_threats(tm, ctx, keep_ids=record_threat_mode)

    tm = _retry_if_hollow(tm, ev, user, cfg, repo_root, ctx, keep_ids=record_threat_mode)

    if not tm.threats:                    # success path, not inside an except —
        # DELIBERATELY UNMARKED: the only signal of a vacuous reply; completed_with_errors is meant
        _errlog.log(
            "s2", "threatmodel",
            "zero threats — s3's per-threat annotator has nothing to "
            "annotate; the run proceeds with no threat-derived targeting",
        )
        if ev.file_count > 0:
            # Becomes Metrics.s2_degraded; a zero-file repo stays un-bumped, nothing to model
            COUNTERS.bump("s2_degraded")

    # Audit BEFORE the ranking: baseline threats are low-likelihood, so they rank last
    undisposed = _baseline_audit(tm, kinds)

    tm = _cap_threats(tm, len(tm.threats))  # ranks and sorts threats; no cap, never truncates

    # A count tells an operator nothing actionable; the ids themselves do.
    COUNTERS.note("s2_baseline_undisposed", ",".join(sorted(undisposed)))
    if undisposed:
        # The ids NOT undisposed are available to cover an undisposed id's alias
        disposed = _required_baselines(kinds) - set(undisposed)
        # ALL covered elsewhere is a note; a PARTIAL match must not be marked recovered=True
        all_covered_elsewhere = all(
            _category_covered_elsewhere(bid, tm.threats, disposed=disposed)
            for bid in undisposed)
        if all_covered_elsewhere:
            _errlog.log("s2", repo_name, "baseline items undisposed",
                        reason="baseline_items_undisposed",
                        baseline_ids=sorted(undisposed),
                        recovered=True)
            COUNTERS.bump("s2_baseline_undisposed_recovered")
        else:
            # DELIBERATELY UNMARKED: s3 targets units off baseline threats, so this is a real gap
            _errlog.log("s2", repo_name, "baseline items undisposed",
                        reason="baseline_items_undisposed",
                        baseline_ids=sorted(undisposed))
        log.warning(Event.S2_BASELINE_UNDISPOSED, count=len(undisposed),
                    baseline_ids=sorted(undisposed),
                    covered_elsewhere=all_covered_elsewhere)

    console.counts("s2", "done", assets=len(tm.assets),
                   trust_boundaries=len(tm.trust_boundaries), threats=len(tm.threats))
    log.info("s2/threatmodel: threat model complete - assets=%d boundaries=%d threats=%d",
             len(tm.assets), len(tm.trust_boundaries), len(tm.threats))
    return tm
