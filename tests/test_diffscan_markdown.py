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

"""to_markdown()'s "## Diff scan" section and its "## Carried forward" subsection.

Business-language rendering: the audit-only coverage-bucket fields
stay in findings.json, never leak into this human-facing doc unrendered.
"""
from __future__ import annotations

from vvaharness.models import (
    DiffScanSummary,
    FinalReport,
    Finding,
    FindingDiff,
    RankedFinding,
    ResolvedSummary,
    Severity,
)


def _finding(line_start: int, **kw) -> Finding:
    base = dict(chunk_id="c", file="a.py", line_start=line_start, vuln_class="other",
               title="t", description="d", code_snippet="x")
    base.update(kw)
    return Finding(**base)


def test_no_diff_scan_section_on_a_full_scan():
    f = _finding(1)
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=f, severity=Severity.HIGH,
                                                 exploitability_notes="")])
    md = report.to_markdown()
    assert "## Diff scan" not in md


def test_diff_scan_section_renders_mode_and_counts():
    new_rf = RankedFinding(
        finding=_finding(1, title="new one"), severity=Severity.HIGH, exploitability_notes="",
        diff=FindingDiff(state="new", detected_this_scan=True, examined_scope="in_scope",
                         match_tier=None))
    report = FinalReport(
        repo_root="/r", summary="s", chains=[], findings=[new_rf],
        diff_scan=DiffScanSummary(
            mode="diff", scan_id="scan-1", base_ref="HEAD~1", new_count=1, existing_count=0,
            resolved_count=2, regressed_count=0,
            resolved=[ResolvedSummary(file="old.py", line=5, title="old bug", cwe="CWE-89")]))
    md = report.to_markdown()
    assert "## Diff scan" in md
    assert "**1** new finding(s)" in md
    assert "**2** resolved finding(s)" in md
    assert "`old.py:5`" in md
    assert "old bug" in md


def test_full_scan_mode_diff_scan_section_names_the_reason():
    report = FinalReport(
        repo_root="/r", summary="s", chains=[], findings=[],
        diff_scan=DiffScanSummary(mode="full", scan_id="scan-1", force_full_reason="change_ratio"))
    md = report.to_markdown()
    assert "## Diff scan" in md
    assert "full scan" in md
    assert "change_ratio" in md


def test_carried_forward_findings_render_in_their_own_subsection_not_in_findings():
    normal_rf = RankedFinding(
        finding=_finding(1, title="normal finding"), severity=Severity.HIGH,
        exploitability_notes="",
        diff=FindingDiff(state="new", detected_this_scan=True, examined_scope="in_scope",
                         match_tier=None))
    carried_rf = RankedFinding(
        finding=_finding(99, title="carried finding", file="untouched.py"),
        severity=Severity.LOW, exploitability_notes="",
        diff=FindingDiff(state="existing", detected_this_scan=False,
                         examined_scope="out_of_scope", match_tier=None))
    report = FinalReport(
        repo_root="/r", summary="s", chains=[], findings=[normal_rf, carried_rf],
        diff_scan=DiffScanSummary(mode="diff", scan_id="scan-1", new_count=1, existing_count=1))
    md = report.to_markdown()

    assert "## Carried forward" in md
    findings_section = md.split("## Findings")[1].split("## Carried forward")[0]
    carried_section = md.split("## Carried forward")[1]

    # The carried finding's title appears in the carried section, never in ## Findings.
    assert "carried finding" not in findings_section
    assert "carried finding" in carried_section
    assert "normal finding" in findings_section


def test_carried_forward_subsection_absent_when_nothing_was_carried():
    new_rf = RankedFinding(
        finding=_finding(1), severity=Severity.HIGH, exploitability_notes="",
        diff=FindingDiff(state="new", detected_this_scan=True, examined_scope="in_scope",
                         match_tier=None))
    report = FinalReport(
        repo_root="/r", summary="s", chains=[], findings=[new_rf],
        diff_scan=DiffScanSummary(mode="diff", scan_id="scan-1", new_count=1))
    md = report.to_markdown()
    assert "## Carried forward" not in md


def test_base_widened_is_mentioned_in_the_diff_scan_section():
    f = _finding(1)
    report = FinalReport(
        repo_root="/r", summary="s", chains=[],
        findings=[RankedFinding(finding=f, severity=Severity.HIGH, exploitability_notes="",
                                diff=FindingDiff(state="new", detected_this_scan=True,
                                                 examined_scope="in_scope", match_tier=None))],
        diff_scan=DiffScanSummary(mode="diff", scan_id="scan-1", new_count=1,
                                  base_widened=True, requested_base_sha="a" * 40,
                                  base_sha="b" * 40))
    md = report.to_markdown()
    assert "widened" in md
    assert ("a" * 12) in md
    assert ("b" * 12) in md


def test_new_count_splits_by_region_changed_when_available():
    f = _finding(1)
    report = FinalReport(
        repo_root="/r", summary="s", chains=[],
        findings=[RankedFinding(finding=f, severity=Severity.HIGH, exploitability_notes="",
                                diff=FindingDiff(state="new", detected_this_scan=True,
                                                 examined_scope="in_scope", match_tier=None,
                                                 region_changed=False))],
        diff_scan=DiffScanSummary(mode="diff", scan_id="scan-1", new_count=1,
                                  new_in_changed_region_count=0,
                                  new_in_unchanged_region_count=1))
    md = report.to_markdown()
    assert "newly detected in unchanged code" in md


def test_carried_forward_wording_varies_by_carry_reason():
    normal_rf = RankedFinding(
        finding=_finding(1, title="normal finding"), severity=Severity.HIGH,
        exploitability_notes="",
        diff=FindingDiff(state="new", detected_this_scan=True, examined_scope="in_scope",
                         match_tier=None))
    carried_rf = RankedFinding(
        finding=_finding(99, title="carried finding", file="untouched.py"),
        severity=Severity.LOW, exploitability_notes="",
        diff=FindingDiff(state="existing", detected_this_scan=False,
                         examined_scope="in_scope", match_tier=None,
                         carry_reason="region_unchanged"))
    report = FinalReport(
        repo_root="/r", summary="s", chains=[], findings=[normal_rf, carried_rf],
        diff_scan=DiffScanSummary(mode="diff", scan_id="scan-1", new_count=1, existing_count=1))
    md = report.to_markdown()
    assert "prior verdict kept" in md


def test_full_scan_fallback_names_the_reason_in_business_language():
    report = FinalReport(
        repo_root="/r", summary="s", chains=[], findings=[],
        diff_scan=DiffScanSummary(mode="full", scan_id="scan-1",
                                  force_full_reason="dependency_manifest"))
    md = report.to_markdown()
    assert "dependency_manifest" in md
    assert "dependency manifest changed" in md
