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


"""Step 8 — ranking plus attack chains: rule chains, then a chain review checked in code."""
from __future__ import annotations

from collections.abc import Mapping

from vvaharness.backends.harness.models import is_halt_error
from vvaharness.models import (
    ContextPackage,
    DroppedFinding,
    FinalReport,
    Finding,
    ScanMetrics,
)
from vvaharness.models.scan.findings import (
    CHAIN_PROVEN,
    CHAIN_REJECTED,
    CHAIN_UNPROVEN,
    chain_partition,
)
from vvaharness.pipeline.stages.s8.judged import PROPOSED_NOTE, Judged, apply, check, members
from vvaharness.pipeline.stages.s8.links import chain_of, chain_paths, path_steps
from vvaharness.pipeline.stages.s8.outcomes import (
    deterministic_report,
    finish_chains,
    rank,
    templated_summary,
)
from vvaharness.pipeline.stages.s8.session import WindowResult, judge_windows
from vvaharness.pipeline.stages.s8.windows import Window, build_windows
from vvaharness.report.redact import redact
from vvaharness.util import console, logs
from vvaharness.util import errlog as _errlog
from vvaharness.util.counters import COUNTERS
from vvaharness.util.events import Event

log = logs.get_logger(__name__)


def _empty_report(ctx: ContextPackage, dropped: list[DroppedFinding], raw_findings_count: int,
                  metrics: ScanMetrics | None) -> FinalReport:
    """The report for a scan with nothing verified, telling "read nothing" from "found nothing"."""
    empty = metrics is not None and not metrics.total_files_in_scope
    return FinalReport(
        repo_root=ctx.repo_root,
        findings=[],
        chains=[],
        dropped=dropped,
        raw_findings_count=raw_findings_count,
        metrics=metrics,
        summary=("0 files analysed — no conclusion can be drawn about "
                 "this repository; check the S1 file inventory and "
                 "exclusions." if empty else
                 "No findings survived adversarial verification."),
        degraded=empty,
        enrichment_unavailable=empty,
        degraded_reason=("scope was empty: 0 files reached analysis"
                         if empty else ""),
    )


def _partition_counts(report: FinalReport) -> tuple[int, int, int]:
    """``(proven, unproven, rejected)`` chain counts."""
    parts = [chain_partition(c) for c in report.chains]
    return (parts.count(CHAIN_PROVEN), parts.count(CHAIN_UNPROVEN), parts.count(CHAIN_REJECTED))


def _coverage(windows: list[Window], results: list[WindowResult], findings: list[Finding]) -> str:
    """One sentence on how much of the scan the chain review read; empty when it did not run."""
    if not results:
        return ""
    judged = [r for r in results if r.judgements is not None]
    read = sum(len(r.window.members) for r in judged)
    return (f"The chain review covered {len(judged)} of {len(windows)} window(s) of related "
            f"findings ({read} of {len(findings)} finding(s)).")


def _chain_summary(report: FinalReport, coverage: str = "") -> str:
    """The templated severity summary, the chains built, and the chain review's coverage."""
    proven, unproven, rejected = _partition_counts(report)
    parts = [templated_summary(report.findings)]
    if proven:
        parts.append(f"{proven} attack chain(s) link findings into a multi-step path.")
    if unproven:
        parts.append(f"{unproven} chain(s) rest on a link the scan could not check.")
    if rejected:
        parts.append(f"{rejected} rule chain(s) were judged infeasible.")
    if coverage:
        parts.append(coverage)
    return " ".join(parts)


def _review_failed(e: Exception) -> None:
    """One record for a failed check of the review's judgements; the rule chains ship."""
    COUNTERS.bump("s8_agent_failed")
    log.warning(Event.S8_AGENT_FAILED, stage="s8", window=0, error=type(e).__name__,
                detail=redact(str(e))[:400])
    _errlog.log("s8", "chain-check", e, recovered=True)


def _count_agent_chains(chains) -> None:
    """The review's chain outcomes, counted once the report holds them."""
    for counter, n in (("s8_agent_chains_proven",
                        sum(1 for c in chains if PROPOSED_NOTE in c.disclosures
                            and chain_partition(c) == CHAIN_PROVEN)),
                       ("s8_agent_chains_unproven",
                        sum(1 for c in chains if chain_partition(c) == CHAIN_UNPROVEN)),
                       ("s8_agent_chains_rejected",
                        sum(1 for c in chains if chain_partition(c) == CHAIN_REJECTED))):
        if n:
            COUNTERS.bump(counter, n)


def build_report(findings: list[Finding], ctx: ContextPackage, cfg,
                 dropped: list[DroppedFinding], raw_findings_count: int,
                 metrics: ScanMetrics | None,
                 unit_threats: Mapping[str, tuple[str, ...]] | None = None
                 ) -> tuple[FinalReport, str]:
    """The ranked report and its gated chains, and the chain review's coverage sentence."""
    reach, paths = chain_paths(findings, ctx)
    windows = build_windows(findings, reach, paths, cfg)
    results = judge_windows(windows, findings, reach, paths, ctx, cfg, unit_threats)
    judged: Judged | None = None
    if any(r.judgements is not None for r in results):
        try:
            judged = check(results, findings, reach, paths, ctx, cfg)
            ranked, number, dropped_out = rank(findings, members(judged, paths), dropped)
            chains = finish_chains(apply(judged, paths, findings, reach, number, cfg), ranked,
                                   ctx.repo_root, cfg)
        except Exception as e:
            if is_halt_error(e):
                raise
            _review_failed(e)
            judged = None
    if judged is None:
        ranked, number, dropped_out = rank(findings, {s for p in paths for s in path_steps(p)},
                                           dropped)
        chains = finish_chains([chain_of(p, findings, reach, number) for p in paths], ranked,
                               ctx.repo_root, cfg)
    else:
        _count_agent_chains(chains)
    report = FinalReport(
        repo_root=ctx.repo_root,
        findings=ranked,
        chains=chains,
        chains_invalid=judged.invalid if judged else 0,
        chains_dropped=judged.dropped if judged else 0,
        chains_deduped=judged.deduped if judged else 0,
        dropped=dropped_out,
        raw_findings_count=raw_findings_count,
        metrics=metrics,
        summary="",
    )
    return report, _coverage(windows, results, findings)


def run(findings: list[Finding], ctx: ContextPackage, cfg, *,
        dropped: list[DroppedFinding] | None = None,
        raw_findings_count: int = 0,
        metrics: ScanMetrics | None = None,
        unit_threats: Mapping[str, tuple[str, ...]] | None = None) -> FinalReport:
    dropped = dropped or []
    if not findings:
        return _empty_report(ctx, dropped, raw_findings_count, metrics)
    original_severity = {id(f): f.severity for f in findings}
    try:
        report, coverage = build_report(findings, ctx, cfg, dropped, raw_findings_count,
                                        metrics, unit_threats)
    except Exception as e:
        # An authentication or proxy failure in the chain review stops the scan, as in S4/S6
        if is_halt_error(e):
            raise
        for f in findings:
            f.severity = original_severity[id(f)]
        log.warning(Event.S8_HYDRATION_FAILED, detail=redact(str(e)))
        _errlog.log("s8", "chain-build", e)
        return deterministic_report(
            ctx, findings, dropped, raw_findings_count, metrics,
            failure=f"chain building failed ({redact(str(e))[:400]})",
        )
    report.summary = _chain_summary(report, coverage)
    proven, unproven, rejected = _partition_counts(report)
    console.write(f"  [s8] done: {len(report.findings)} ranked findings, "
                  f"{len(report.chains)} chains ({proven} proven, {unproven} unproven, "
                  f"{rejected} rejected)")
    return report
