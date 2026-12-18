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
"""FinalReport's metrics, scan-health, coverage and scope renderers."""
from __future__ import annotations

import logging
from collections import Counter
from typing import TYPE_CHECKING

from vvaharness.models.scan._finding_section import _EV_POSITIVE_ONLY_NOTE
from vvaharness.models.scan._render import (
    _md_cell,
)
from vvaharness.models.scan._sections_pipeline import (
    _render_chunk_kind_line,
    _render_pipeline_diagnostics,
)

if TYPE_CHECKING:  # typing only: report.py imports this module at runtime
    from vvaharness.models.scan.findings import RankedFinding
    from vvaharness.models.scan.metrics import ScanMetrics
    from vvaharness.models.scan.report import DiffScanSummary, FinalReport

log = logging.getLogger(__name__)


#: Business-language phrase per ``force_full_reason`` code: names the raw code the way
#: an operator would say it.
_FULL_REASON_PHRASES: dict[str, str] = {
    "dependency_manifest": "a dependency manifest changed",
    "security_posture": "a security-relevant file changed",
    "change_ratio": "the changed-file ratio exceeded the configured cap",
    "graph_degenerate": "the code graph could not be built reliably",
    "no_reference": "no prior scan was available to compare against",
    "operator_override": "requested with --force-full",
    "reference_stale": "the prior scan's reference commit is not reachable from HEAD",
    "closure_truncated": "the code-graph neighborhood search was truncated",
    "policy_unavailable": "the diff-scan policy file could not be loaded",
}

#: Business-language phrase per ``carry_reason``: a carried-forward finding's wording
#: varies by WHY it carried.
_CARRY_REASON_PHRASES: dict[str, str] = {
    "region_unchanged": ("re-examined, not re-reported, but its code is unchanged — "
                         "prior verdict kept"),
    "region_unknown": ("its file's changes could not be mapped to a line region this "
                       "scan — prior verdict kept, unverified"),
    "uncovered": "its file was in scope, but no analysis unit actually investigated it this scan",
    "out_of_scope": "its file was outside this scan's examined scope entirely",
    "degraded": "this scan is degraded, so no resolution claim is made on its behalf",
    "other_engine": ("it came from an engine this scan does not rerun, so its absence "
                     "here is no sign it was fixed — prior verdict kept"),
    "not_in_inventory": ("its file isn't part of this scan's walked inventory at all "
                         "(excluded by config, or a file type this scan never covers)"),
    "title_mismatch": ("its code changed and was re-examined; a finding of the same weakness "
                       "is still reported nearby under another title, so no fix is claimed — "
                       "prior verdict kept"),
}
_DEFAULT_CARRY_PHRASE = ("not re-examined in this scan because the code it affects was "
                        "unchanged (or outside this scan's examined scope)")


def _render_full_scan_fallback(ds: DiffScanSummary) -> list[str]:
    """``## Diff scan``'s ``mode == "full"`` branch -- a fallback's business-language reason."""
    if ds.force_full_reason:
        phrase = _FULL_REASON_PHRASES.get(ds.force_full_reason, ds.force_full_reason)
        return [(f"This was a full scan ({phrase} — `{ds.force_full_reason}`), "
                "not a diff scan — every file in scope was examined."), ""]
    return ["This was a full scan, not a diff scan — every file in scope was examined.", ""]


def _render_base_widened_note(ds: DiffScanSummary) -> list[str]:
    """The base-widening disclosure line: present only when the effective base was widened."""
    if not ds.base_widened:
        return []
    req = (ds.requested_base_sha or "")[:12] or "the requested base"
    eff = (ds.base_sha or "")[:12] or "the reference scan's commit"
    return [(f"- The scan base was widened from `{req}` to `{eff}` (the prior "
            "scan's own commit), so changes since the reference stay in scope.")]


def _render_new_count_lines(ds: DiffScanSummary) -> list[str]:
    """The ``new`` bullet, with the changed/unchanged-region split sub-bullets when known."""
    out = [(f"- **{ds.new_count}** new finding(s) — detected this scan, no match "
           "in the prior scan.")]
    if ds.new_count and (ds.new_in_changed_region_count or ds.new_in_unchanged_region_count):
        out.append(f"  - {ds.new_in_changed_region_count} in changed code "
                   "(introduced or touched by this diff)")
        out.append(f"  - {ds.new_in_unchanged_region_count} newly detected in unchanged "
                   "code (not introduced by this change)")
    return out


def _render_resolved_list(ds: DiffScanSummary) -> list[str]:
    """The itemized "findings resolved since the prior scan" block; empty when none."""
    if not ds.resolved:
        return []
    out = [("Findings resolved since the prior scan (their region was actually "
           "re-examined and the issue is gone):"), ""]
    for r in ds.resolved:
        cwe = f" ({r.cwe})" if r.cwe else ""
        out.append(f"- `{_md_cell(r.file)}:{r.line}` {_md_cell(r.title)}{cwe}")
    out.append("")
    return out


def _carried_count(report: FinalReport) -> int:
    return sum(1 for rf in report.findings if rf.carried_forward)


def _render_carried_forward_note(report: FinalReport) -> list[str]:
    """The "N previously reported finding(s) were not re-examined" lead-in; empty when none."""
    carried = _carried_count(report)
    if not carried:
        return []
    return [(f"{carried} previously reported finding(s) were not re-examined in this "
            "scan because the code they affect was unchanged (or outside this scan's "
            "examined scope). Their last known status is carried forward below, not "
            "re-verified."), ""]


def _render_diff_scan(report: FinalReport) -> list[str]:
    """The ``## Diff scan`` section: business-language mode, counts and carry/skip reasons."""
    # Business language because this document is read by humans, not
    # machines -- the audit-only coverage-bucket fields stay in findings.json
    # only. Carried-forward
    # findings (``existing`` with ``detected_this_scan: false``) get their own
    # subsection here, never mixed into the main ``## Findings`` list, so a
    # reader can't mistake a reproduced prior verdict for fresh work.
    ds = report.diff_scan
    if ds is None:
        return []
    out = ["## Diff scan", ""]
    if ds.mode == "full":
        out.extend(_render_full_scan_fallback(ds))
        return out
    base = ds.base_ref or ds.base_sha or "the base"
    out.append(f"This scan examined only the files changed since `{base}` "
               "plus their code-graph neighborhood, not the whole repository.")
    out.append("")
    out.extend(_render_base_widened_note(ds))
    out.extend(_render_new_count_lines(ds))
    carried = _carried_count(report)
    out.append(f"- **{ds.existing_count}** existing finding(s) — "
               f"{ds.existing_count - carried} matched to the prior scan, {carried} carried "
               "forward and not re-examined.")
    out.append(f"- **{ds.resolved_count}** resolved finding(s) — matched to the prior scan, "
               "and this scan actually examined the code that produced them, confirming "
               "they are gone.")
    out.append(f"- **{ds.regressed_count}** regressed finding(s) — matched to the prior scan, "
               "but severity or weakness class got worse.")
    out.append("")
    out.extend(_render_carried_forward_note(report))
    out.extend(_render_resolved_list(ds))
    out.append("")
    return out


def split_findings(report: FinalReport, *, posture_channel: bool
                   ) -> tuple[list[tuple[int, RankedFinding]], list[tuple[int, RankedFinding]]]:
    """``(main, posture)``, 1-based positions preserved so chain step indices still resolve."""
    # A carried-forward (not re-examined this scan) finding goes to neither bucket -- it gets
    # its own subsection via :func:`_render_carried_forward`, never the main/posture split, so
    # a reproduced prior verdict can't read as this scan's own fresh work.
    main: list[tuple[int, RankedFinding]] = []
    posture: list[tuple[int, RankedFinding]] = []
    for i, rf in enumerate(report.findings, 1):
        if rf.carried_forward:
            continue
        (posture if posture_channel and rf.finding.channel == "posture" else main).append((i, rf))
    return main, posture


def _render_carried_forward(report: FinalReport) -> list[str]:
    """``## Carried forward — not re-examined``, kept apart from ``## Findings``."""
    # These rows are a prior scan's reproduced verdict, not this scan's own
    # detection output -- mixing them into the main findings list would make a
    # stale verdict read as freshly confirmed. The wording per row varies
    # by ``carry_reason``.
    carried = [(i, rf) for i, rf in enumerate(report.findings, 1) if rf.carried_forward]
    if not carried:
        return []
    out = [
        "## Carried forward — not re-examined",
        "",
        ("_These findings were reported by a prior scan and reproduced here unchanged — "
         "this scan did not look at the code that produced them, so their status is "
         "carried forward, not re-verified._"),
        "",
    ]
    for i, rf in carried:
        f = rf.finding
        cwe = f" ({f.cwe})" if f.cwe else ""
        assert rf.diff is not None  # noqa: S101 — carried_forward guarantees diff is set
        reason = rf.diff.carry_reason
        phrase = _CARRY_REASON_PHRASES.get(reason, _DEFAULT_CARRY_PHRASE) if reason else \
            _DEFAULT_CARRY_PHRASE
        out.append(f"- **#{i}** `{_md_cell(f.file)}:{f.line_start}` {_md_cell(f.title)}{cwe} "
                   f"— [{rf.severity.value.upper()}] — {phrase}")
    out.append("")
    return out


def _render_metrics(report, *, unreachable_appendix: bool = True) -> list[str]:
    m = report.metrics
    lines = [
        "## Scan Metrics",
        "",
        f"- Scan ID: {m.scan_id}",
        f"- Module: {m.module_name}",
        f"- Start: {m.start_ts}",
        f"- End: {m.end_ts}",
        f"- Duration (sec): {m.duration_sec:.0f}",
        f"- Files in scope: {m.total_files_in_scope}",
        f"- Files analyzed (unique): {m.analyzed_files_unique}",
        f"- Coverage: {m.coverage_pct:.1f}% (files analyzed / files in scope)",
        _render_chunk_kind_line(report),
        f"- Tokens (prompt): {m.prompt_tokens if m.prompt_tokens is not None else 'unavailable'}",
        f"- Tokens (completion): {m.completion_tokens if m.completion_tokens is not None else 'unavailable'}",
        f"- Tokens (total): {m.total_tokens if m.total_tokens is not None else 'unavailable'}",
        "",
    ]
    if m.folders_scanned:
        lines.append(f"- Folders scanned: {len(m.folders_scanned)}")
    lines.extend(_render_pipeline_diagnostics(report,
        unreachable_appendix=unreachable_appendix))
    if m.tokens_by_phase:
        lines.extend([
            "### Tokens by Phase",
            "",
            ("_Prompt = fresh + cache-write (billable). Cache-read shown "
            "separately, NOT included in totals._"),
            "",
            "| Phase | Calls | Prompt | Completion | Total | % | Cache-read (excl.) |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ])
        grand = sum(b["prompt"] + b["completion"]
                    for b in m.tokens_by_phase.values()) or 1
        for ph, b in sorted(m.tokens_by_phase.items(),
                            key=lambda kv: -(kv[1]["prompt"] + kv[1]["completion"])):
            phase_label = "unscoped (outside stage wrapper)" if ph in {
                "unlabeled", "unscoped"
            } else ph
            tot = b["prompt"] + b["completion"]
            lines.append(
                f"| {phase_label} | {b['calls']} | {b['prompt']:,} | {b['completion']:,} "
                f"| {tot:,} | {tot / grand * 100:.1f} | {b['cache_read']:,} |"
            )
        lines.append("")
    if m.loc_in_scope_by_language:
        lines.extend([
            "### Language LOC Coverage",
            "",
            "| Language | LOC in scope | LOC scanned | Coverage % |",
            "|---|---:|---:|---:|",
        ])
        for lang, loc_in in sorted(m.loc_in_scope_by_language.items()):
            loc_sc = m.loc_scanned_by_language.get(lang, 0)
            pct = (loc_sc / loc_in * 100) if loc_in else 0.0
            lines.append(f"| {lang} | {loc_in} | {loc_sc} | {pct:.1f} |")
        lines.append("")
    return lines

def _render_verification(report: FinalReport, *, posture_channel: bool = True) -> list[str]:
    """The ## Verification funnel, every term to reconcile raw -> reported, then Since last scan."""
    drops = report.dropped
    by_reason = Counter(d.reason for d in drops)
    fp, unc = by_reason["FALSE_POSITIVE"], by_reason["UNCONFIRMED"]
    # Undetermined verifications are NOT confirmed FPs; counted apart, not folded into FP
    verr = report._verifier_error_count()
    # An S4 merge happened before the raw count, so neither number may hold it
    dup = sum(1 for d in drops if d.reason == "DUPLICATE" and not d.merged_in_investigation)
    dup_pre = sum(1 for d in drops if d.merged_before_verification)
    s4_merged = sum(1 for d in drops if d.merged_in_investigation)
    s4_capped = sum(1 for d in drops if d.capped_in_investigation)
    verified_tp, verified_fp = report._verified_tp_fp()
    _tp_plus_fp = verified_tp + verified_fp
    # Spelled out: Scan Health counts undetermined outcomes as verdicts too
    rate = (f"{verified_tp / _tp_plus_fp * 100:.1f}%" if _tp_plus_fp
            else "n/a (no TRUE_POSITIVE/FALSE_POSITIVE verdicts)")
    # The Findings heading counts the main list only when posture findings are split out
    n_posture = (sum(1 for rf in report.findings if rf.finding.channel == "posture")
                 if posture_channel else 0)
    split = (f" ({len(report.findings) - n_posture} application-defect + {n_posture} posture)"
             if n_posture else "")
    out = [
        "## Verification",
        f"- Raw findings (pre-verification): {report.raw_findings_count}",
        (f"- Verified true positives: {verified_tp} → {len(report.findings)} "
         f"reported after dedup{split}"),
    ]
    out.extend([
        f"- False positives (dropped): {fp}",
        f"- Unconfirmed (dropped — verifier confidence below the gate): {unc}",
        f"- Verifier errors (excluded — undetermined, not confirmed clean): {verr}",
    ])
    out.extend([
        (f"- Duplicates collapsed (all passes): {dup} — {dup_pre} before verification, "
         f"{dup - dup_pre} after"),
        (f"- Removed in investigation, before the raw count: {s4_merged + s4_capped} "
         f"({s4_merged} merged, {s4_capped} over the cap)"),
        f"- Verifier confirmation rate: {rate}",
        ("  - True positives as a share of the verifier's true- and false-positive "
         "verdicts on candidates the harness itself produced; the harness grading its "
         "own findings, not precision against ground truth."),
    ])
    out.extend(_ev_lines(report))
    return out


def _ev_lines(report: FinalReport) -> list[str]:
    """EV's roll-up (when a reported finding was live-tested) and rescued-row lines."""
    # Counts findings IN THIS REPORT; the live-tested total of record is S6's funnel line
    _ev = [rf.finding.ev_status for rf in report.findings]
    ev_confirmed = _ev.count("CONFIRMED")
    ev_not = _ev.count("NOT_CONFIRMED")
    ev_inconc = _ev.count("INCONCLUSIVE")
    ev_tested = ev_confirmed + ev_not + ev_inconc
    out: list[str] = []
    if ev_tested:
        out = [
            (f"- Exploit verification: {ev_confirmed} confirmed live, "
             f"{ev_not} not confirmed, {ev_inconc} requiring review "
             f"({ev_tested} live-tested)"),
            f"  - {_EV_POSITIVE_ONLY_NOTE}",
        ]
    # A rescued row (router.py:_rescue) is in the reported count but not the true-positive
    # count above. Not gated on ev_tested: s7 is EV-blind and may collapse the rescued row
    # onto an untested canonical. Omitted at 0 like "of which" (older checkpoints read 0).
    m = report.metrics
    rescued = m.ev_rescued_count if m else 0
    if rescued:
        out.append("- Kept without a true-positive verdict (exploit-verified live, dropped "
                   f"by the static verifier): {rescued}")
    return out


#: (counter prefix, stage label) for every stage whose evidence gate may relent.
_RELENT_STAGES: tuple[tuple[str, str], ...] = (
    ("s2", "S2 threat model"),
    ("s4", "S4 deep-dive"),
    ("s6", "S6 verification"),
    ("s8", "S8 chain review"),
)


#: (suffix of ``{prefix}_evidence_gate_rejected_relented_missing_*``, what the stage lacked)
_RELENT_REASONS: tuple[tuple[str, str], ...] = (
    ("graph", "graph-tool evidence"),
    ("plan", "a finished plan"),
    ("tool_call", "a tool call"),
)


def _relent_reason(m: ScanMetrics, prefix: str) -> str:
    """What *prefix*'s relents shipped without, from the per-reason counters."""
    base = f"{prefix}_evidence_gate_rejected_relented_missing_"
    parts = [text for kind, text in _RELENT_REASONS if getattr(m, base + kind, 0)]
    if not parts:
        # Metrics from a run before the per-reason counters: the gate's evidence, unnamed
        return "the evidence its gate requires"
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]


def _relent_line(m: ScanMetrics, prefix: str, label: str, relented: int) -> str:
    """The ⚠️ bullet for one stage whose evidence gate relented *relented* time(s)."""
    rejected = getattr(m, f"{prefix}_evidence_gate_rejected", 0)
    after = f" after {rejected} rejected attempt(s)" if rejected else ""
    line = (f"- ⚠️ {label} proceeded without {_relent_reason(m, prefix)}{after} "
            f"(`{prefix}_evidence_gate_rejected_relented`={relented}).")
    unsatisfiable = getattr(m, f"{prefix}_evidence_gate_rejected_relented_unsatisfiable", 0)
    if unsatisfiable:
        line += (f" {unsatisfiable} of those came on the model-call budget's final turn or "
                 "after a tool budget ran out, with the tools that could supply it withdrawn "
                 f"(`{prefix}_evidence_gate_rejected_relented_unsatisfiable`).")
    final = getattr(m, f"{prefix}_model_call_budget_final_turn", 0)
    if final:
        evidence = getattr(m, f"{prefix}_model_call_budget_evidence_turn", 0)
        line += (f" The model-call budget forced its final turn {final} time(s) "
                 f"(`{prefix}_model_call_budget_final_turn`) and granted {evidence} "
                 "evidence turn(s) for a graph call first "
                 f"(`{prefix}_model_call_budget_evidence_turn`).")
    return line


def _relent_lines(m: ScanMetrics | None) -> list[str]:
    """One ⚠️ bullet per stage whose evidence gate relented without full evidence."""
    if m is None:
        return []
    return [_relent_line(m, prefix, label, relented)
            for prefix, label in _RELENT_STAGES
            if (relented := getattr(m, f"{prefix}_evidence_gate_rejected_relented", 0))]


def _unranked_lines(report: FinalReport) -> list[str]:
    """One bullet with S8's ranked/omitted split, present only when a chain step got no entry."""
    ranked, by_design, feeder_missed = report.unranked_split()
    total = ranked + by_design + feeder_missed
    if not feeder_missed:
        return []
    line = f"- S8 ranked {ranked} of {total} finding(s)"
    if by_design:
        line += f"; {by_design} omitted by design (no chain role)"
    if feeder_missed:
        line += f"; {feeder_missed} feed a chain step but got no entry"
    return [line + "."]


def _render_scan_health(report) -> list[str]:
    """The Scan Health section: coverage loss and per-stage errors, empty when healthy."""
    from pathlib import Path
    m = report.metrics
    lines: list[str] = []
    degraded = getattr(report, "degraded", False)
    failed = m.chunks_failed if m else 0
    errs = (m.errors_by_stage if m else {}) or {}
    hollow = report.is_hollow()
    coverage = report.coverage_degraded()
    relents = _relent_lines(m)
    unranked = _unranked_lines(report)
    if not (degraded or failed or errs or hollow or coverage or relents or unranked
            or (m and m.deepdive_skipped)):
        return lines
    lines.extend(["## Scan Health", ""])
    if m and m.deepdive_skipped:
        lines.append("- External findings supplied; S4 deep-dive intentionally skipped. "
                     "No deep-dive coverage is claimed; downstream verification is separate.")
    if hollow:
        lines.append(
            "- ⚠️ **Hollow scan** — analysis completed but the "
            "threat-model pass produced no usable threats on a non-empty "
            "repository; coverage and ranking for this scan may be "
            "understated.")
    lines.extend(_coverage_degraded_lines(report, coverage))
    if degraded:
        # s8 always supplies a reason; the fallback is for hand-built reports.
        reason = getattr(report, "degraded_reason", "") or "(no reason recorded)"
        lines.append(f"- ⚠️ **DEGRADED** — {reason}")
    if failed:
        attempted = (m.chunks_attempted or m.chunks_total) if m else 0
        lines.append(f"- ⚠️ Degraded coverage: {failed}/{attempted} deep-dive "
                     "chunk(s) failed or timed out — their findings are "
                     "absent from this report. (Unit count, not files; needn't "
                     "match the file coverage % above.)")
    if errs:
        brk = ", ".join(f"{s}={n}" for s, n in sorted(errs.items()))
        # "Non-fatal", not "unrecovered": include_recovered=True here, unlike util/status.py's line
        lines.append(f"- Non-fatal errors logged by stage: {brk}")
    lines.extend(relents)
    lines.extend(unranked)
    if m and m.errors_log_path:
        lines.append(f"- Full error log: `{Path(m.errors_log_path).name}`")
    lines.append("")
    return lines

def _coverage_degraded_lines(report, reasons: tuple[str, ...]) -> list[str]:
    """One ``- ⚠️`` bullet, with its magnitude, per ``coverage_degraded()`` reason code."""
    m = report.metrics
    out: list[str] = []
    if "s6_undetermined" in reasons:
        # Denominator is every VERDICT reached, not the findings shipped; same pre-dedup pair
        n = report._undetermined_drop_count()
        tp, fp = report._verified_tp_fp()
        total = n + tp + fp
        out.append(
            f"- ⚠️ **Verification coverage loss** — {n} of {total} "
            f"verdicts were undetermined ({n / total * 100:.0f}%); those "
            "findings are neither confirmed nor cleared.")
    if "zero_analysis" in reasons:
        _all_detector = bool(report.findings) and all(rf.finding.origin == "detector"
                                                      for rf in report.findings)
        _source = ("from injected detector findings, not a reviewed "
                   "analysis" if _all_detector else
                   "from injected findings, not a reviewed analysis")
        if m.deepdive_skipped:
            _source = "from external input and downstream processing, not S4 deep-dive analysis"
        out.append(
            f"- ⚠️ **No file reached deep-dive analysis** — "
            f"{m.total_files_in_scope} file(s) were in scope but 0 were "
            f"analysed (0% coverage), so every finding in this report "
            f"comes {_source}.")
    if "llm_turn_cap_exhausted" in reasons:
        out.append(
            f"- ⚠️ **Turn budget exhausted** — "
            f"{m.llm_turn_cap_exhausted} agentic session(s) exhausted "
            "their turn budget and were forced to answer from partial "
            "evidence. Their units still recorded outcome=completed: "
            "this discloses reduced depth, it does not mean those units "
            "failed.")
    return out

def _render_scope_appendix(report) -> list[str]:
    m = report.metrics
    out = ["", "---", "", "## Appendix: Scan Scope", ""]

    if m.folders_scanned:
        out.append(f"### Folders scanned ({len(m.folders_scanned)})")
        out.append("")
        # Repo-controlled names in code spans: without the backtick fold a dir name injects Markdown
        for d in m.folders_scanned:
            out.append(f"- `{_md_cell(d).replace(chr(96), chr(0x2CB))}/`")
        out.append("")

    from vvaharness.scope.walk import excluded_total  # keeps vvaharness.models a leaf

    ex = m.excluded or {}
    if n_total := excluded_total(ex):
        out.append(f"### Excluded from scan ({n_total} files)")
        out.append("")
        if ex.get("dirs"):
            out.append("**Folders** (matched `exclude_dirs`):")
            out.append("")
            for d, n in sorted(ex["dirs"].items(), key=lambda kv: -kv[1]):
                out.append(f"- `{_md_cell(d).replace(chr(96), chr(0x2CB))}/`"
                           f" — {n} file(s)")
            out.append("")
        if ex.get("exts"):
            out.append("**File types** (matched `exclude_exts`):")
            out.append("")
            for e, n in sorted(ex["exts"].items(), key=lambda kv: -kv[1]):
                out.append(f"- `*{_md_cell(e).replace(chr(96), chr(0x2CB))}`"
                           f" — {n} file(s)")
            out.append("")
        if ex.get("globs"):
            out.append("**Patterns** (matched `exclude_globs`):")
            out.append("")
            for g, n in sorted(ex["globs"].items(), key=lambda kv: -kv[1]):
                out.append(f"- `{_md_cell(g).replace(chr(96), chr(0x2CB))}`"
                           f" — {n} file(s)")
            out.append("")
        if ex.get("oversize"):
            out.append(f"**Oversize** (> `max_file_kb`): {ex['oversize']} files")
            out.append("")
            for path, sz in ex.get("oversize_files") or []:
                out.append(f"- `{_md_cell(path).replace(chr(96), chr(0x2CB))}`"
                           f" — {sz / 1024:.0f} KB")
            if ex.get("oversize_files"):
                out.append("")
        if ex.get("symlinks"):
            out.append("**Symlinks** (target resolves outside the repo — "
                       "not followed):")
            out.append("")
            for path, n in sorted(ex["symlinks"].items(),
                                  key=lambda kv: -kv[1]):
                out.append(f"- `{_md_cell(path).replace(chr(96), chr(0x2CB))}`"
                           + (f" — {n} files" if n != 1 else ""))
            out.append("")
        if ex.get("symlink_targets"):
            out.append("**Symlinks** (target is excluded from scope):")
            out.append("")
            out.extend(f"- `{_md_cell(path).replace(chr(96), chr(0x2CB))}`"
                       for path in sorted(ex["symlink_targets"]))
            out.append("")
        dd = ex.get("config_dedup") or {}
        if dd.get("dropped"):
            out.append(
                f"**Config dedup**: {dd['candidates']} config files -> "
                f"{dd['clusters']} shape-clusters; kept {dd['kept_reps']} "
                f"representatives + {dd['promoted']} promoted "
                f"(suspicious value), dropped {dd['dropped']} "
                f"near-duplicates.")
            out.append("")
            for c in dd.get("top_clusters") or []:
                out.append(
                    f"- `{_md_cell(c['sample']).replace(chr(96), chr(0x2CB))}`"
                    f" x{c['size']} "
                    f"(kept {len(c['reps'])}, dropped {c['dropped']})")
            if dd.get("promoted_files"):
                out.append("")
                out.append("Promoted (suspicious value not present in "
                           "cluster representative):")
                out.append("")
                # `why` names the matched KEY/rule, value stripped, but still derives from repo text
                for p, why in dd["promoted_files"]:
                    out.append(
                        f"- `{_md_cell(p).replace(chr(96), chr(0x2CB))}` — "
                        f"`{_md_cell(why).replace(chr(96), chr(0x2CB))}`")
            out.append("")

    return out
