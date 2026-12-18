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
"""The final report and its Markdown rendering."""
from __future__ import annotations

import logging
import re
from typing import Literal

from pydantic import BaseModel, Field

from vvaharness.models.scan._finding_section import (
    finding_description_lines,
    finding_section_lines,
)
from vvaharness.models.scan._render import (
    _demote_md_headings,
    _md_cell,
)
from vvaharness.models.scan._sections_chain import (
    _app_profile_lines,
    _render_chains,
    _render_threat_model,
    _render_unreachable_appendix,
)
from vvaharness.models.scan._sections_metrics import (
    _render_carried_forward,
    _render_diff_scan,
    _render_metrics,
    _render_scan_health,
    _render_scope_appendix,
    _render_verification,
    split_findings,
)
from vvaharness.models.scan.findings import (
    CHAIN_PROVEN,
    NOT_RANKED_NOTE,
    Chain,
    DroppedFinding,
    RankedFinding,
    chain_partition,
)
from vvaharness.models.scan.inputs import AppProfile
from vvaharness.models.scan.metrics import ScanMetrics
from vvaharness.models.scan.threat import ThreatModel

__all__ = [
    "DiffScanSummary", "FinalReport", "finding_description_lines", "finding_section_lines",
]

log = logging.getLogger(__name__)


class ResolvedSummary(BaseModel):
    """A `resolved` finding's identity, kept lightweight."""
    # The full prior ``Finding`` already lives in the reference scan's own
    # findings.json; duplicating it here would just drift.
    file: str
    line: int
    title: str
    cwe: str | None = None


class DiffScanSummary(BaseModel):
    """A diff scan's lineage, coverage and classification tallies -- ``reconcile.py``'s output."""
    # ``None`` on a full scan (nothing to reconcile against). Additive-only on
    # ``FinalReport``: pydantic v2's default ``extra="ignore"`` on this model
    # and on ``FinalReport`` itself means an old findings.json loads fine with
    # this block absent, and an old reader drops it silently -- the block
    # itself needed no ``schema_version`` bump.
    mode: Literal["diff", "full"]
    base_ref: str | None = None
    base_sha: str | None = None
    head_sha: str | None = None
    # Lineage: this scan's own id, and the reference scan's, chained back to a first full scan.
    scan_id: str
    predecessor_scan_id: str | None = None
    chain_length: int = 1
    reference_scan_age_days: float | None = None
    predecessor_git_sha: str | None = None
    predecessor_vvah_version: str | None = None
    predecessor_profile_hash: str | None = None
    # State tallies.
    new_count: int = 0
    existing_count: int = 0
    # The "existing" findings that were carried, not detected again; a file outside the walked
    # inventory included. carried_forward_count below counts their files.
    carried_forward_findings_count: int = 0
    resolved_count: int = 0
    regressed_count: int = 0
    resolved: list[ResolvedSummary] = Field(default_factory=list)
    force_full_reason: str | None = None
    # The --diff-base the operator actually passed, and whether it was
    # widened back to the reference scan's own commit. base_widened=True means the
    # effective base above is OLDER than requested_base_sha.
    requested_base_sha: str | None = None
    base_widened: bool = False
    # "new" split by whether the finding's own lines were actually touched
    # by this diff -- a "new" finding in UNCHANGED code is detection variance, not something
    # this change introduced. Each is <= new_count; a finding whose region is unknown counts
    # in neither.
    new_in_changed_region_count: int = 0
    new_in_unchanged_region_count: int = 0
    # Diff-scan coverage buckets, over the S0-walked inventory.
    scanned_changed_count: int = 0
    scanned_closure_count: int = 0
    carried_forward_count: int = 0       # a count of files, as each count of this group is
    unscanned_no_reference_count: int = 0
    unscanned_declared_count: int = 0
    # Unit-level accounting of the S3-to-S4 unit filter (its own bucket pair, see reconcile.py).
    investigated_count: int = 0
    out_of_diff_scope_count: int = 0
    # Matching-tier counts, keyed "0"/"1"/"2" as strings (pydantic dict keys must be str-coercible).
    match_tier_counts: dict[str, int] = Field(default_factory=dict)
    graph_degenerate: bool = False


def _render_cmdb_caveat(report: FinalReport) -> list[str]:
    if report.app_profile is not None:
        return []
    # No CMDB: P1/P2 are structurally unreachable (appcontext needs externally_facing)
    return [
        ("_No CMDB/application context was supplied for this scan — "
         "OffensivePriority is capped at its lowest reachable tier "
         "(P3/P4) for every finding below; it is not an individual "
         "low-priority assessment._"),
        "",
    ]


def _render_metrics_section(report: FinalReport, *, unreachable_appendix: bool) -> list[str]:
    if not report.metrics:
        return []
    return _render_metrics(report, unreachable_appendix=unreachable_appendix)


def _render_threat_model_section(report: FinalReport) -> list[str]:
    if report.threat_model:
        return _render_threat_model(report)
    if report.app_profile:
        return ["## Threat Model", "", *_app_profile_lines(report)]
    return []


def _render_posture_section(posture: list[tuple[int, RankedFinding]]) -> list[str]:
    if not posture:
        return []
    out = [
        "",
        f"## Posture Findings ({len(posture)})",
        "",
        ("_Build, deploy, and dependency-posture findings the "
         "verifier routed out of the application-defect list. They "
         "keep their original finding numbers (the exploit-chain step "
         "indices reference them) and their severity; remediation "
         "skips them by default._"),
        "",
    ]
    for i, rf in posture:
        out.extend(finding_section_lines(i, rf))
    return out


def _render_findings_sections(report: FinalReport, *, posture_channel: bool) -> list[str]:
    _main, _posture = split_findings(report, posture_channel=posture_channel)
    out = ["", f"## Findings ({len(_main)})", ""]
    # Disclaimer only when the heading count is NOT the report total
    if _posture:
        out.extend([
            (f"_Application-defect findings only — {len(_posture)} "
             "posture finding(s) are listed separately under Posture "
             f"Findings below ({len(report.findings)} in total)._"),
            "",
        ])
    for i, rf in _main:
        out.extend(finding_section_lines(i, rf))
    out.extend(_render_posture_section(_posture))
    return out


_DROPPED_TAGS = {
    "FALSE_POSITIVE":    "FP",
    "UNCONFIRMED":       "UNCONFIRMED",
    "VERIFY_ERROR":      "VERIFY-ERR",
    "EXCLUDED":          "EXCLUDED",
    "GUARDRAIL_BLOCKED": "GUARDRAIL",
}


def _dropped_finding_tag(d: DroppedFinding) -> str:
    if d.reason != "DUPLICATE":
        return _DROPPED_TAGS.get(d.reason, d.reason)
    if d.canonical_idx is not None:
        return f"DUP of #{d.canonical_idx + 1}"
    return "DUP (investigation)" if d.merged_in_investigation else "DUP (pre-verify)"


def _render_dropped_section(report: FinalReport) -> list[str]:
    out = ["", "## Dropped Findings", ""]
    if not report.dropped:
        out.append("_None._")
        out.append("")
        return out
    for d in report.dropped:
        tag = _dropped_finding_tag(d)
        out.append(f"- **[{tag}]** `{_md_cell(d.file).replace(chr(96), chr(0x2CB))}:{d.line}` "
                   f"{d.vuln_class.value} ({_md_cell(d.chunk_id)}) — "
                   f"{_md_cell(d.detail)}")
    out.append("")
    return out


def _render_scope_appendix_section(report: FinalReport) -> list[str]:
    if not report.metrics:
        return []
    return _render_scope_appendix(report)


def _render_unreachable_appendix_section(report: FinalReport, *,
                                         unreachable_appendix: bool) -> list[str]:
    if not (report.unreachable_files and unreachable_appendix):
        return []
    return _render_unreachable_appendix(report)


#: The ``findings.json`` shape this release writes; bump on a breaking change. Consumers key on it
REPORT_SCHEMA_VERSION = "2.0"


class FinalReport(BaseModel):
    schema_version: str = REPORT_SCHEMA_VERSION
    repo_root: str
    repo_name: str | None = None     # repository_name from repos.txt/csv — used for the report title
    git_sha: str | None = None       # HEAD at scan time; step 10 refuses on mismatch
    findings: list[RankedFinding]
    chains: list[Chain]
    # Proposed chains whose steps resolve to fewer than two distinct findings
    chains_dropped: int = 0
    # Proposed chains equal to a chain already kept: a different claim from chains_dropped
    chains_deduped: int = 0
    # Proposed chains that could not be read: chains_dropped's claim is false of them
    chains_invalid: int = 0
    # Set by no stage since 1.7.0; kept so SDK code written for 1.5.1 still reads it
    unpromoted_links: list[tuple[int, int]] = []
    dropped: list[DroppedFinding] = []
    raw_findings_count: int = 0      # pre-verification count
    metrics: ScanMetrics | None = None
    threat_model: ThreatModel | None = None
    app_profile: AppProfile | None = None
    # No unit named them, so nothing read them; None (not []) = knob off, [] = s3 found zero
    unreachable_files: list[str] | None = None
    # Threat ids whose surface had no validated file, so no unit and no review ever saw them
    threats_without_unit: list[str] | None = None
    summary: str
    degraded: bool = False
    degraded_reason: str = ""
    # Narrower than `degraded`: true only when `chains=[]` is NOT a trustworthy "zero chains found"
    enrichment_unavailable: bool = False
    # Diff-scan lineage/coverage/classification summary; None on a full scan (reconcile.py).
    diff_scan: DiffScanSummary | None = None

    # The one hollowness predicate: s9/health.py calls it too, so report and SARIF cannot disagree

    def is_hollow(self) -> bool:
        """True when files were in scope, the threat-model pass degraded, and nothing came out."""
        # A degraded diff scan whose ONLY findings are carried-forward (reproduced from
        # the reference, not this scan's own output) is still hollow -- carried findings
        # don't count as "something came out" here.
        m = self.metrics
        if m is None or any(not rf.carried_forward for rf in self.findings):
            return False
        # Different builders stamp field and snapshot; either can default on an old payload
        raw = max(self.raw_findings_count or 0,
                  getattr(m, "raw_findings_count", 0) or 0)
        return bool(not raw
                    and (getattr(m, "total_files_in_scope", 0) or 0) > 0
                    and getattr(m, "s2_degraded", False))

    def _verifier_error_count(self) -> int:
        """Dropped findings the verifier returned no verdict for: errors and guardrail blocks."""
        return sum(1 for d in self.dropped if d.reason in ("VERIFY_ERROR", "GUARDRAIL_BLOCKED"))

    def _undetermined_drop_count(self) -> int:
        """Drops with no verdict, or a verdict held below the floor; never an FP or a duplicate."""
        return sum(1 for d in self.dropped
                  if d.reason in ("VERIFY_ERROR", "GUARDRAIL_BLOCKED", "UNCONFIRMED"))

    def unranked_split(self) -> tuple[int, int, int]:
        """``(ranked, by_design, feeder_missed)`` over findings; always sums to their count."""
        # An unproven or rejected chain ranks nothing, so its steps were never owed an entry
        feeders = {s for c in self.chains if chain_partition(c) == CHAIN_PROVEN
                   for s in c.steps[:-1]}
        unranked = [i for i, rf in enumerate(self.findings)
                   if rf.exploitability_notes == NOT_RANKED_NOTE]
        feeder_missed = sum(1 for i in unranked if i in feeders)
        by_design = len(unranked) - feeder_missed
        ranked = len(self.findings) - len(unranked)
        return ranked, by_design, feeder_missed

    def _verified_tp_fp(self) -> tuple[int, int]:
        """(true positives, false positives) as the verifier decided them, pre-s7-dedup."""
        # Never raw_findings_count: its pool is not a TP/FP population (s6 rows, s7 dupes)
        m = self.metrics
        if m is not None:
            return m.true_positive_count, m.false_positive_count
        # A hand-built report with no metrics falls back to post-dedup counts.
        return (len(self.findings),
                sum(1 for d in self.dropped if d.reason == "FALSE_POSITIVE"))

    def coverage_degraded(self) -> tuple[str, ...]:
        """The reason codes for lost analysis coverage, empty when a scan is healthy here."""
        # Excludes s3_unreachable_files by design: non-zero in most healthy scans, would always fire
        m = self.metrics
        if m is None:
            return ()
        # A diff scan that deliberately investigated nothing (a docs-only PR, or a PR
        # whose only changes land outside every S4 unit's coverage) legitimately has
        # zero analyzed files -- that's correct diff-scope behavior, not degraded
        # coverage. Guarded on investigated_count == 0 specifically: a diff scan that
        # DID investigate something but still ended up with zero analyzed files (a
        # real failure) must still get this reason, same as a full scan would.
        zero_analysis_is_expected = bool(
            self.diff_scan and self.diff_scan.mode == "diff"
            and self.diff_scan.investigated_count == 0)
        fired = (
            ("s6_undetermined", self._undetermined_drop_count() > 0),
            ("zero_analysis", m.total_files_in_scope > 0 and m.analyzed_files_unique == 0
                              and not zero_analysis_is_expected),
            ("llm_turn_cap_exhausted", m.llm_turn_cap_exhausted > 0),
            ("s4_units_failed", m.chunks_failed > 0),
        )
        return tuple(code for code, hit in fired if hit)

    def to_markdown(self, *, posture_channel: bool = True,
                    unreachable_appendix: bool = True) -> str:
        # `posture_channel` defaults True to match `build_sarif`, so MD and SARIF cannot disagree
        safe_title = re.sub(r"[<>`|\[\]]", "", str(self.repo_name or self.repo_root or ""))
        out = [
            f"# Agentic SAST — {safe_title}",
            "",
            "## Summary",
            _demote_md_headings(self.summary, escape_angles=True),
            "",
        ]
        out.extend(_render_diff_scan(self))
        out.extend(_render_cmdb_caveat(self))
        out.extend(_render_metrics_section(self, unreachable_appendix=unreachable_appendix))
        out.extend(_render_scan_health(self))
        out.extend(_render_threat_model_section(self))
        out.extend(_render_verification(self, posture_channel=posture_channel))
        out.extend(_render_findings_sections(self, posture_channel=posture_channel))
        out.extend(_render_carried_forward(self))
        out.extend(_render_chains(self))
        out.extend(_render_dropped_section(self))
        out.extend(_render_scope_appendix_section(self))
        out.extend(_render_unreachable_appendix_section(
            self, unreachable_appendix=unreachable_appendix))
        return "\n".join(out)
