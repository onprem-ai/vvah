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

"""Tests for ``orchestrator.case_ids`` — the stable per-finding identity.

The id names the case directory, so the properties under test are not cosmetic:

  * two findings must never share one id, because the second case file would overwrite the
    first with no trace that a finding was there;
  * the same finding must mint the same id across processes, hosts, and path spellings, or the
    case forks into two directories;
  * a re-run that moves a line or reworks a title must NOT mint a new id.
"""
from __future__ import annotations

import unicodedata

import pytest

from vvaharness.diffscan.plan import DiffPlan, ReferenceScan
from vvaharness.models import FinalReport, Finding, FindingDiff, InvestigationUnit, RankedFinding, Severity
from vvaharness.orchestrator.case_ids import CASE_ID_PREFIX, case_id_for, mint_case_ids, mint_diff_case_ids
from vvaharness.orchestrator.scan.reporting import DiffReportInputs, _write_reports


def _report(*findings: Finding, repo_root: str = "/w/repo") -> FinalReport:
    return FinalReport(
        repo_root=repo_root,
        summary="s",
        chains=[],
        findings=[RankedFinding(finding=f, severity=Severity.HIGH,
                                exploitability_notes="") for f in findings],
    )


def _finding(**over) -> Finding:
    base = {"title": "SQLi", "file": "app/db.py", "line_start": 42,
            "vuln_class": "injection", "cwe": "CWE-89"}
    return Finding(**{**base, **over})


def _ids(report: FinalReport) -> list[str]:
    return [rf.finding.case_id for rf in report.findings]


def test_minted_id_is_prefixed_and_stable():
    """The id is versioned by prefix and reproducible from content alone."""
    first, second = _report(_finding()), _report(_finding())
    mint_case_ids(first)
    mint_case_ids(second)
    assert _ids(first)[0].startswith(CASE_ID_PREFIX)
    assert _ids(first) == _ids(second)


@pytest.mark.parametrize("over", [
    {"line_start": 47},                  # same 10-line bucket
    {"title": "SQL injection in login"},  # reworded by a later run
    {"description": "different prose"},
    {"confidence": 0.9},
])
def test_id_survives_the_jitter_a_rerun_produces(over):
    """Line jitter inside one bucket and LLM rewording must not fork the case."""
    plain, jittered = _report(_finding()), _report(_finding(**over))
    mint_case_ids(plain)
    mint_case_ids(jittered)
    assert _ids(plain) == _ids(jittered)


@pytest.mark.parametrize("over", [
    {"line_start": 52},          # next bucket up
    {"file": "app/other.py"},
    {"cwe": "CWE-79"},
])
def test_id_changes_when_the_addressed_content_changes(over):
    """A different file, class, or bucket is a different case."""
    plain, moved = _report(_finding()), _report(_finding(**over))
    mint_case_ids(plain)
    mint_case_ids(moved)
    assert _ids(plain) != _ids(moved)


def test_absolute_and_relative_paths_mint_the_same_id():
    """A scan holding an absolute path and a consumer holding a relative one agree.

    Otherwise the same bug is two cases depending on which process minted first.
    """
    relative = _report(_finding(file="app/db.py"))
    absolute = _report(_finding(file="/w/repo/app/db.py"))
    mint_case_ids(relative)
    mint_case_ids(absolute)
    assert _ids(relative) == _ids(absolute)


def test_windows_separators_and_nfd_paths_fold_to_one_id():
    """Separator style and Unicode normal form are spellings, not identities."""
    posix = _report(_finding(file="app/café/db.py"))
    windows_nfd = _report(_finding(
        file=unicodedata.normalize("NFD", "app\\café\\db.py")))
    mint_case_ids(posix)
    mint_case_ids(windows_nfd)
    assert _ids(posix) == _ids(windows_nfd)


def test_same_bucket_collision_is_disambiguated_not_dropped():
    """Two findings one file, one class, one bucket apart get two distinct ids.

    This is the case the whole module exists for: without disambiguation both hash the same,
    and the second case file silently overwrites the first.
    """
    report = _report(_finding(line_start=42, title="a"),
                     _finding(line_start=45, title="b"))
    stats = mint_case_ids(report)
    ids = _ids(report)
    assert len(set(ids)) == 2
    assert stats == {"minted": 2, "collisions": 1, "preassigned": 0}


def test_collision_disambiguation_ignores_report_order():
    """The salt follows content, not list position, so a reordered report is unchanged."""
    forward = _report(_finding(line_start=42, title="a"),
                      _finding(line_start=45, title="b"))
    reversed_ = _report(_finding(line_start=45, title="b"),
                        _finding(line_start=42, title="a"))
    mint_case_ids(forward)
    mint_case_ids(reversed_)
    assert set(_ids(forward)) == set(_ids(reversed_))
    # And each finding keeps ITS id, not just the set: title "a" maps to one id either way.
    by_title = {rf.finding.title: rf.finding.case_id for rf in reversed_.findings}
    assert by_title["a"] == _ids(forward)[0]


def test_preassigned_ids_are_kept_and_reserved():
    """A resumed report keeps the ids its case directories already use.

    And a newly minted id can never land on a pre-assigned one, even in the same bucket.
    """
    existing = _finding(line_start=42, title="a")
    mint_case_ids(_report(existing))
    kept = existing.case_id
    report = _report(existing, _finding(line_start=45, title="b"))
    stats = mint_case_ids(report)
    assert existing.case_id == kept
    assert stats["preassigned"] == 1 and stats["minted"] == 1
    assert len(set(_ids(report))) == 2


def test_duplicate_preassigned_ids_are_refused():
    """A report that already carries a clash stops the run before anything is written."""
    report = _report(_finding(title="a", case_id="vvaf1_dupe"),
                     _finding(title="b", file="other.py", case_id="vvaf1_dupe"))
    with pytest.raises(ValueError, match="minted twice"):
        mint_case_ids(report)


def _linked(finding: Finding, prior: Finding, tier: int) -> RankedFinding:
    return RankedFinding(finding=finding, severity=Severity.HIGH, exploitability_notes="",
                         diff=FindingDiff(state="existing", detected_this_scan=True,
                                          examined_scope="in_scope", match_tier=tier,
                                          prior_finding_id=prior.case_id))


def test_a_diff_scan_keeps_a_prior_id_only_through_an_honest_link():
    """A finding keeps its prior's id when its own scan detected that prior in the same bucket and no stronger link took it; a reference is input, so a crafted id never passes."""
    shared, elsewhere, carried = (_finding(line_start=line) for line in (42, 72, 2))
    for f in (shared, elsewhere, carried):
        mint_case_ids(_report(f))
    carried.line_start = carried.line_end = 12  # a diff moved it while carrying it: its id names bucket 0
    crafted = _finding(file="app/other.py", case_id="../../escape")
    reference = _report(shared, elsewhere, crafted)
    reference.findings.append(RankedFinding(
        finding=carried, severity=Severity.HIGH, exploitability_notes="",
        diff=FindingDiff(state="existing", detected_this_scan=False, examined_scope="out_of_scope")))
    report = FinalReport(repo_root="/w/repo", summary="s", chains=[], findings=[
        _linked(_finding(line_start=45), shared, 0),
        _linked(_finding(line_start=43), shared, 3),  # sibling absorption: the same prior, a weaker tier
        _linked(_finding(line_start=66), elsewhere, 2),
        _linked(_finding(line_start=15), carried, 0),
        _linked(_finding(file="app/other.py", line_start=44), crafted, 0)])
    mint_diff_case_ids(report, reference)
    first, sibling, *others = report.findings
    assert first.finding.case_id == shared.case_id
    assert sibling.finding.case_id not in (shared.case_id, case_id_for("/w/repo", sibling.finding))
    assert [r.finding.case_id for r in others] == [case_id_for("/w/repo", r.finding) for r in others]


# Findings of one weakness 12 lines apart, so a carried one's old bucket meets another; and two
# findings of one weakness in one bucket, so a missed one leaves its bucket-mate alone
_CHAIN_ISSUES = (
    (38, "CWE-862", "Widget delete route skips the session check"),
    (50, "CWE-862", "Export job runs without a role gate"),
    (62, "CWE-862", "Webhook handler trusts anonymous callers"),
    (44, "CWE-352", "Settings form lacks a forgery token"),
    (56, "CWE-352", "Profile update accepts cross-origin posts"),
    (80, "CWE-89", "Report query concatenates the sort column"),
    (84, "CWE-89", "Search filter joins raw keywords into SQL"),
)
# A ten-line shift then none: a stale carried id meets a finding in its old bucket on unmoved lines
_CHAIN_SHIFTS = (0, 10, 0, 7, 0, 3)


def _chain_scan(issues, shift: int, scan: int) -> FinalReport:
    findings = []
    for i in issues:
        first_line, cwe, title = _CHAIN_ISSUES[i]
        line = first_line + shift + (scan * (i + 1)) % 2
        findings.append(_finding(file="a.py", line_start=line, line_end=line, cwe=cwe, title=title,
                                 vuln_class="auth", content_id=f"vvac1_{i + 1:032x}",
                                 place_id=f"vvac1_{i + 101:032x}"))
    return _report(*findings, repo_root="/w/r")


def test_a_chain_of_diff_scans_keeps_ids_unique_and_links_on_their_own_issue(tmp_path):
    """Over 100 diff scans: ids stay unique, each finding links to its own issue, and an unmoved one keeps its id."""
    repo, out_path = tmp_path / "repo", tmp_path / "out" / "r_report.md"
    repo.mkdir()
    reference = out_path.parent / "findings.json"
    unit = InvestigationUnit(id="u1", threat="t", surface="s", actor="external", asset="a",
                             impact="low", likelihood="low", files=["a.py"])
    shift = 0
    _write_reports(_chain_scan(range(len(_CHAIN_ISSUES)), shift, 0), repo, {}, out_path)
    for scan in range(1, 101):
        prior = {rf.finding.case_id: rf
                 for rf in FinalReport.model_validate_json(reference.read_text()).findings}
        step = _CHAIN_SHIFTS[scan % len(_CHAIN_SHIFTS)]
        shift += step
        plan = DiffPlan(mode="diff", base_ref="HEAD~1", base_sha="b", head_sha="h", changed=["a.py"],
                        hunks={"a.py": [(0, 0, 1, step) if step else (5000, 1, 5000, 1)]},
                        reference=ReferenceScan(path=str(reference)))
        report = _chain_scan([i for i in range(len(_CHAIN_ISSUES)) if (scan + 2 * i) % 3], shift, scan)
        _write_reports(report, repo, {}, out_path, diff=DiffReportInputs(
            plan=plan, unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))
        for rf in report.findings:
            f, d = rf.finding, rf.diff
            linked = prior[d.prior_finding_id] if d.detected_this_scan else prior[f.case_id]
            assert (scan, d.state, linked.finding.content_id) == (scan, "existing", f.content_id)
            if not linked.carried_forward and linked.finding.line_start // 10 == f.line_start // 10:
                assert (scan, f.case_id) == (scan, linked.finding.case_id)


def _alias_chain_scan(line: int, *, judged: bool) -> FinalReport:
    copy = _finding(file="a.py", line_start=line, line_end=line + 1, cwe="CWE-614",
                    title="Session cookie sent without the secure attribute",
                    content_id="vvac1_" + "2" * 32, place_id="vvac1_" + "3" * 32)
    main = copy.model_copy(update={"cwe": "CWE-1004", "content_id": "vvac1_" + "1" * 32,
                                   "title": "Session cookie readable by page scripts"})
    if not judged:
        return _report(main, copy, repo_root="/w/r")
    main.tags, main.alias_finding_ids = ["CWE-614"], [case_id_for("/w/r", copy)]
    return _report(main, repo_root="/w/r")


def test_a_chain_of_diff_scans_reads_an_alias_copy_as_the_tag_that_it_became(tmp_path):
    """Scans alternate between an alias copy and its tag: each one writes, resolves nothing and holds each id once."""
    repo, out_path = tmp_path / "repo", tmp_path / "out" / "r_report.md"
    repo.mkdir()
    reference = out_path.parent / "findings.json"
    unit = InvestigationUnit(id="u1", threat="t", surface="s", actor="external", asset="a",
                             impact="low", likelihood="low", files=["a.py"])
    line = 40
    _write_reports(_alias_chain_scan(line, judged=False), repo, {}, out_path)
    for scan in range(1, 21):
        step = (0, 10, 150, 3)[scan % 4]
        # Each diff edits the second line of the statement's span, so a missed copy reads as resolved
        edit = (line + 1, 1, line + step + 1, 1)
        plan = DiffPlan(mode="diff", base_ref="HEAD~1", base_sha="b", head_sha="h", changed=["a.py"],
                        hunks={"a.py": [(0, 0, 1, step), edit] if step else [edit]},
                        reference=ReferenceScan(path=str(reference)))
        line += step
        report = _alias_chain_scan(line, judged=scan % 2 == 1)
        _write_reports(report, repo, {}, out_path, diff=DiffReportInputs(
            plan=plan, unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))
        ids = [i for rf in report.findings for i in (rf.finding.case_id, *rf.finding.alias_finding_ids)]
        assert (scan, report.diff_scan.resolved_count, len(ids)) == (scan, 0, len(set(ids)))
        assert [rf.diff.detected_this_scan for rf in report.findings] == [True] * len(report.findings)


def test_an_alias_id_that_names_a_live_finding_or_two_survivors_leaves_every_list():
    """Two alias copies of one CWE in one 10-line bucket share their unsalted id."""
    def alias_id(line: int) -> str:
        return case_id_for("/w/repo", _finding(line_start=line, cwe="CWE-614", title="flag"))
    survivor = _finding(line_start=40, cwe="CWE-1004", alias_finding_ids=[alias_id(40)])
    bucket_mate = _finding(line_start=44, cwe="CWE-614", title="flag")
    report = _report(survivor, bucket_mate)
    mint_case_ids(report)
    assert bucket_mate.case_id == alias_id(44) == alias_id(40)
    assert survivor.alias_finding_ids == []
    one, two = (_finding(line_start=n, cwe="CWE-1004", alias_finding_ids=[alias_id(n)])
                for n in (40, 44))
    mint_case_ids(_report(one, two))
    assert one.alias_finding_ids == two.alias_finding_ids == []
