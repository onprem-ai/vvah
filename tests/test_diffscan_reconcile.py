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

"""reconcile.py's state taxonomy, tested without a real code graph (``graph_handle=None``
degrades tier 1 to tier 2 gracefully, per its own contract) except for the one test that
specifically exercises tier 1's enclosing-symbol lookup against a REAL built graph --
a fake graph cannot show a graph-shaped bug."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from vvaharness.codegraph.build import build_graph
from vvaharness.diffscan.plan import DiffPlan, ReferenceScan
from vvaharness.diffscan.reconcile import (
    CoverageInvariantError,
    ReconcileInputs,
    reconcile,
)
from vvaharness.models import DupLocation, FinalReport, Finding, InvestigationUnit, RankedFinding
from vvaharness.util.counters import COUNTERS


#: A title with real words: tiers 1 and 2 need a title overlap, and "t" scores 0.
_SQL_TITLE = "SQL query built from request input"


def _finding(**kw) -> Finding:
    base = dict(chunk_id="c", file="a.py", line_start=10, line_end=10,
               vuln_class="injection", title="t", description="d", code_snippet="x",
               severity="medium")
    base.update(kw)
    return Finding(**base)


def _ranked(**kw) -> RankedFinding:
    sev = kw.pop("severity", "medium")
    f = _finding(severity=sev, **kw)
    return RankedFinding(finding=f, severity=sev, exploitability_notes="")


def _unit(uid: str, files: list[str]) -> InvestigationUnit:
    return InvestigationUnit(
        id=uid, threat="t", surface="s", actor="external", asset="a",
        impact="low", likelihood="low", files=files)


def _write_reference(tmp_path: Path, report: FinalReport) -> Path:
    p = tmp_path / "reference_findings.json"
    p.write_text(report.model_dump_json(), encoding="utf-8")
    return p


def _plan(*, changed: list[str], reference_path: Path | None, reference_git_sha: str = "deadbeef",
         deleted: list[str] | None = None, renames: dict[str, str] | None = None,
         base_ref: str = "HEAD~1", hunks: dict | None = None,
         added: list[str] | None = None, closure: list[str] | None = None,
         resolution_hunks: dict | None = None) -> DiffPlan:
    reference = (ReferenceScan(path=str(reference_path), git_sha=reference_git_sha)
                if reference_path else None)
    return DiffPlan(mode="diff", base_ref=base_ref, base_sha="base123", head_sha="head456",
                    changed=changed, deleted=deleted or [], renames=renames or {},
                    closure=closure or [], reference=reference, hunks=hunks or {},
                    resolution_hunks=resolution_hunks, added=added or [])


def _inputs(*, repo_root: str = "/r", unit_outcomes: dict[str, str],
           units: list[InvestigationUnit], walked_inventory: list[str],
           graph_handle=None, relabel_link=False) -> ReconcileInputs:
    return ReconcileInputs(repo_root=repo_root, unit_outcomes=unit_outcomes, units=units,
                           walked_inventory=walked_inventory, graph_handle=graph_handle,
                           relabel_link=relabel_link)


def test_full_scan_mode_is_a_noop():
    """A full scan has nothing to reconcile against -- diff_scan stays None."""
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[_ranked()])
    plan = DiffPlan(mode="full")
    reconcile(report, plan, _inputs(unit_outcomes={}, units=[], walked_inventory=[]))
    assert report.diff_scan is None
    assert report.findings[0].diff is None


def test_tier0_skips_a_prior_finding_whose_line_the_diff_moved(tmp_path):
    """Ten lines inserted above two same-CWE findings ten lines apart move the first into the
    second's old 10-line bucket, so its new case_id equals the second's old one."""
    title = "SQL query built from request input"
    prior = [_finding(line_start=95, line_end=95, cwe="CWE-89", title=title,
                      case_id="vvaf1_" + "9" * 32),
             _finding(line_start=105, line_end=105, cwe="CWE-89", title=title,
                      case_id="vvaf1_" + "a" * 32)]
    ref_path = _write_reference(tmp_path, FinalReport(
        repo_root="/r", summary="s", chains=[],
        findings=[RankedFinding(finding=f, severity="medium", exploitability_notes="")
                  for f in prior]))
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[
        _ranked(line_start=105, line_end=105, cwe="CWE-89", title=title,
                case_id="vvaf1_" + "a" * 32),
        _ranked(line_start=115, line_end=115, cwe="CWE-89", title=title,
                case_id="vvaf1_" + "b" * 32)])
    # Ten lines inserted after old line 9: old 95 is now 105, old 105 is now 115
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": [(9, 0, 10, 10)]})
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[_unit("u1", ["a.py"])],
        walked_inventory=["a.py"]))

    # Each current finding links by its translated line, never by the colliding case_id
    assert [(rf.diff.state, rf.diff.match_tier) for rf in report.findings] == [
        ("existing", 2), ("existing", 2)]
    assert report.diff_scan.match_tier_counts.get("0", 0) == 0
    assert report.diff_scan.resolved_count == 0


def test_tier0_skips_a_prior_finding_whose_file_the_diff_renamed(tmp_path):
    """A new file at a renamed file's old path mints the renamed prior's case_id: no link across the rename."""
    case_id = "vvaf1_" + "c" * 32
    ref_path = _write_reference(tmp_path, FinalReport(repo_root="/r", summary="s", chains=[], findings=[
        RankedFinding(finding=_finding(file="old_name.py", cwe="CWE-89", title=_SQL_TITLE,
                                       case_id=case_id),
                      severity="medium", exploitability_notes="")]))
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[
        _ranked(file="old_name.py", cwe="CWE-89", title=_SQL_TITLE, case_id=case_id)])
    files = ["new_name.py", "old_name.py"]
    plan = _plan(changed=files, added=["old_name.py"], reference_path=ref_path,
                 renames={"old_name.py": "new_name.py"})
    reconcile(report, plan, _inputs(unit_outcomes={"u1": "completed"}, units=[_unit("u1", files)],
                                    walked_inventory=files))

    assert report.findings[0].diff.state == "new"


def test_tier0_leaves_a_bucket_with_two_prior_findings_to_the_other_tiers(tmp_path):
    """Two prior findings of one weakness share a bucket, so a salt, not the code, picks between their ids."""
    first, search = "vvaf1_" + "d" * 32, "Search filter reaches cursor execute"
    prior = [_finding(line_start=41, line_end=41, cwe="CWE-89", title=_SQL_TITLE, case_id=first),
             _finding(line_start=45, line_end=45, cwe="CWE-89", title=search,
                      case_id="vvaf1_" + "e" * 32)]
    # The other finding's id and the line order both point at the first one; the title does not
    current = [_finding(line_start=42, line_end=42, cwe="CWE-89", title=search, case_id=first)]
    rf = _reconciled(tmp_path, prior, current).findings[0]
    assert (rf.diff.match_tier, rf.diff.prior_finding_id) == (2, "vvaf1_" + "e" * 32)


def test_tier0_leaves_a_place_with_a_finding_on_new_lines_to_the_other_tiers(tmp_path):
    """S4 did not report the prior finding again, and a new one of its weakness sits on lines the
    diff added in the same bucket: the counts match, but the new finding is new, not the old one."""
    prior = [_finding(line_start=12, line_end=12, cwe="CWE-89",
                      title="Lookup query concatenates username", case_id="vvaf1_" + "1" * 32)]
    current = [_finding(line_start=15, line_end=15, cwe="CWE-89",
                        title="Search filter reaches cursor execute")]
    # Three lines added after old line 13: the prior finding's line 12 does not move
    report = _reconciled(tmp_path, prior, current, hunks={"a.py": [(13, 0, 14, 3)]})

    assert [(rf.finding.line_start, rf.diff.state, rf.diff.detected_this_scan)
            for rf in report.findings] == [(15, "new", True), (12, "existing", False)]
    assert report.diff_scan.new_count == 1
    assert report.diff_scan.match_tier_counts.get("0", 0) == 0


def test_tiers_1_and_2_need_a_title_overlap_and_carry_a_refused_prior(tmp_path):
    """Two findings of one CWE seven lines apart, in two buckets, whose titles share no word are
    two issues: no link. When the diff touched the prior one, it is carried, never resolved. A
    prior finding that no tier would have linked anyway still resolves."""
    lookup, search = "Lookup query concatenates username", "Search filter reaches cursor execute"

    def run(prior_lines: dict[int, str], current_line: int, hunks: dict) -> FinalReport:
        ref_path = _write_reference(tmp_path, FinalReport(
            repo_root="/r", summary="s", chains=[], findings=[
                RankedFinding(finding=_finding(line_start=ln, line_end=ln, cwe="CWE-89",
                                               title=title),
                              severity="medium", exploitability_notes="")
                for ln, title in prior_lines.items()]))
        report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[
            _ranked(line_start=current_line, line_end=current_line, cwe="CWE-89", title=search)])
        reconcile(report, _plan(changed=["a.py"], reference_path=ref_path, hunks=hunks),
                  _inputs(unit_outcomes={"u1": "completed"}, units=[_unit("u1", ["a.py"])],
                          walked_inventory=["a.py"]))
        return report

    assert run({8: lookup}, 15, {}).findings[0].diff.state == "new"
    refused = run({8: lookup}, 15, {"a.py": [(8, 1, 8, 1)]})
    assert [(rf.diff.state, rf.diff.detected_this_scan, rf.diff.carry_reason,
             rf.diff.examined_scope) for rf in refused.findings] == [
        ("new", True, None, "in_scope"), ("existing", False, "title_mismatch", "in_scope")]
    assert refused.diff_scan.resolved_count == 0
    # The current finding links its own title at line 12; the fixed one at line 17 resolves
    fixed = run({12: search, 17: lookup}, 11, {"a.py": [(17, 1, 17, 1)]})
    assert [(rf.diff.state, rf.diff.match_tier) for rf in fixed.findings] == [("existing", 2)]
    assert fixed.diff_scan.resolved_count == 1


def test_a_tier_2_match_publishes_the_prior_finding_id(tmp_path):
    prior = _finding(line_start=8, cwe="CWE-89", title=_SQL_TITLE, case_id="vvaf1_" + "1" * 32)
    ref_path = _write_reference(tmp_path, FinalReport(
        repo_root="/r", summary="s", chains=[],
        findings=[RankedFinding(finding=prior, severity="medium", exploitability_notes="")]))
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[
        _ranked(line_start=15, cwe="CWE-89", title=_SQL_TITLE, case_id="vvaf1_" + "2" * 32),
        _ranked(file="b.py", line_start=3, cwe="CWE-79", title="Reflected markup in reply")])
    reconcile(report, _plan(changed=["a.py", "b.py"], reference_path=ref_path),
              _inputs(unit_outcomes={"u1": "completed"}, units=[_unit("u1", ["a.py", "b.py"])],
                      walked_inventory=["a.py", "b.py"]))

    assert [(rf.diff.state, rf.diff.match_tier, rf.diff.prior_finding_id)
            for rf in report.findings] == [("existing", 2, "vvaf1_" + "1" * 32), ("new", None, "")]


def test_tier0_links_the_only_finding_of_a_place_whatever_its_title(tmp_path):
    """The only finding of one bucket and weakness on both sides is the strongest match, whatever its title."""
    prior_finding = _finding(case_id="vvaf1_" + "a" * 32)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    current_finding = _finding(line_start=17, title="Reworded with no shared word")
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=current_finding, severity="medium",
                                                 exploitability_notes="")])
    # An edit below the bucket: the prior finding's line did not move
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": [(30, 1, 30, 1)]})
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert report.diff_scan is not None
    diff = report.findings[0].diff
    assert diff.state == "existing"
    assert diff.match_tier == 0
    assert diff.detected_this_scan is True
    assert report.diff_scan.match_tier_counts["0"] == 1


def test_tier1_same_symbol_match_via_real_graph(tmp_path):
    """Tier 1: same path, same class key, same enclosing symbol -- resolved through a REAL graph."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("# pad\n" * 7 +
        "def vulnerable():\n    x = 1\n    y = 2\n    z = 3\n    return x + y + z\n",
        encoding="utf-8")
    ws_dir = tmp_path / "ws"
    handle = build_graph(str(repo), "reconcile-tier1-test", ws_dir)
    try:
        prior_finding = _finding(file="a.py", line_start=9, cwe="CWE-89", title=_SQL_TITLE)
        prior_report = FinalReport(repo_root=str(repo), summary="s", chains=[],
                                   findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                           exploitability_notes="")])
        ref_path = _write_reference(tmp_path, prior_report)

        # Same symbol ("vulnerable", lines 8-12), another bucket of it
        current_finding = _finding(file="a.py", line_start=11, cwe="CWE-89", title=_SQL_TITLE)
        report = FinalReport(repo_root=str(repo), summary="s", chains=[],
                             findings=[RankedFinding(finding=current_finding, severity="medium",
                                                     exploitability_notes="")])
        plan = _plan(changed=["a.py"], reference_path=ref_path)
        unit = _unit("u1", ["a.py"])
        reconcile(report, plan, _inputs(
            repo_root=str(repo), unit_outcomes={"u1": "completed"}, units=[unit],
            walked_inventory=["a.py"], graph_handle=handle))

        diff = report.findings[0].diff
        assert diff.state == "existing"
        assert diff.match_tier == 1
    finally:
        handle.close()


def test_tier2_line_bucket_match_without_a_graph(tmp_path):
    """Tier 2: no graph available (None) -- falls back to the LINE_BUCKET line-distance match."""
    prior_finding = _finding(file="a.py", line_start=8, cwe="CWE-89", title=_SQL_TITLE)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    # 5 lines away: within LINE_BUCKET (10), in the next bucket, graph_handle=None.
    current_finding = _finding(file="a.py", line_start=13, cwe="CWE-89", title=_SQL_TITLE)
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=current_finding, severity="medium",
                                                 exploitability_notes="")])
    plan = _plan(changed=["a.py"], reference_path=ref_path)
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"],
        graph_handle=None))

    diff = report.findings[0].diff
    assert diff.state == "existing"
    assert diff.match_tier == 2


def test_a_tie_between_two_equally_near_candidates_is_left_unmatched_as_new():
    """Two prior findings equidistant from one current finding: the tie is never guessed."""
    # The titles pass the title check, so the tie rule is what leaves it unmatched
    prior_findings = [
        RankedFinding(finding=_finding(file="a.py", line_start=9, cwe="CWE-89", title=_SQL_TITLE),
                     severity="medium", exploitability_notes=""),
        RankedFinding(finding=_finding(file="a.py", line_start=21, cwe="CWE-89", title=_SQL_TITLE),
                     severity="medium", exploitability_notes=""),
    ]
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[], findings=prior_findings)

    # equidistant: 6 vs 6
    current_finding = _finding(file="a.py", line_start=15, cwe="CWE-89", title=_SQL_TITLE)
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=current_finding, severity="medium",
                                                 exploitability_notes="")])

    with tempfile.TemporaryDirectory() as td:
        ref_path = _write_reference(Path(td), prior_report)
        plan = _plan(changed=["a.py"], reference_path=ref_path)
        unit = _unit("u1", ["a.py"])
        reconcile(report, plan, _inputs(
            unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    diff = report.findings[0].diff
    assert diff.state == "new"
    assert diff.match_tier is None


def test_resolved_requires_in_scope_examination(tmp_path):
    """A prior finding with no current match: resolved ONLY when its file was actually
    covered by a completed unit this scan, AND its own lines were actually modified by
    this diff -- the single highest-stakes rule of the state taxonomy."""
    prior_finding = _finding(file="a.py", line_start=10, line_end=10)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    # The hunk modifies old line 10 -- exactly the prior finding's own line -- so the
    # tightened resolution guard is satisfied.
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": [(10, 1, 10, 1)]})
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert report.diff_scan.resolved_count == 1
    assert report.diff_scan.existing_count == 0
    assert len(report.findings) == 0  # resolved findings are dropped, not carried


def test_wide_span_finding_not_falsely_resolved_by_an_edit_elsewhere_in_the_span(tmp_path):
    """A prior finding's own [line_start, line_end] can be far wider than its actual
    sink (S4 sometimes reports a whole function body) -- an edit anywhere else in
    that span must not manufacture a false resolution."""
    prior_finding = _finding(file="a.py", line_start=10, line_end=18, sink_ref="a.py:10")
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    # The hunk touches line 14 -- inside the raw [10, 18] span, but nowhere near the
    # narrowed [9, 11] region around the finding's own sink line.
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": [(14, 1, 14, 1)]})
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert report.diff_scan.resolved_count == 0
    assert report.diff_scan.existing_count == 1
    assert len(report.findings) == 1
    assert report.findings[0].diff.carry_reason == "region_unchanged"


def test_wide_span_finding_resolves_when_its_own_sink_line_is_touched(tmp_path):
    """The same wide-span finding as above DOES resolve when the edit actually touches
    its narrowed (sink-anchored) region -- the fix is a narrowing, not a blanket
    "wide spans never resolve" rule."""
    prior_finding = _finding(file="a.py", line_start=10, line_end=18, sink_ref="a.py:10")
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": [(10, 1, 10, 1)]})
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert report.diff_scan.resolved_count == 1
    assert len(report.findings) == 0


def test_wide_span_without_a_usable_sink_ref_anchors_on_line_start(tmp_path):
    """No sink_ref (or one pointing at a different file) still narrows -- just anchored
    on line_start instead of the sink line."""
    prior_finding = _finding(file="a.py", line_start=10, line_end=18, sink_ref="other.py:14")
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    # Touches line 14 -- inside the raw span, and would be inside a sink_ref=a.py:14
    # anchor too, but sink_ref points at a DIFFERENT file, so the anchor falls back to
    # line_start=10, whose narrowed region [9, 11] this hunk does not touch.
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": [(14, 1, 14, 1)]})
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert report.diff_scan.resolved_count == 0
    assert report.findings[0].diff.carry_reason == "region_unchanged"


def test_narrow_span_finding_keeps_using_its_full_span_unchanged(tmp_path):
    """A span already at the RESOLUTION_MAX_SPAN boundary (here: 4 lines, 10-13) is
    used as-is, not narrowed -- narrowing only kicks in on wide spans."""
    prior_finding = _finding(file="a.py", line_start=10, line_end=13)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    # Touches line 13 -- inside the full [10, 13] span, which stays untouched by the fix.
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": [(13, 1, 13, 1)]})
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert report.diff_scan.resolved_count == 1


def test_changed_but_uncovered_file_carries_forward_not_resolved(tmp_path):
    """A file IS in diff scope but its unit never actually completed (e.g. halted) --
    absence must read as 'not re-examined', never as resolution."""
    prior_finding = _finding(file="a.py", line_start=10)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    plan = _plan(changed=["a.py"], reference_path=ref_path)
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "halted"}, units=[unit], walked_inventory=["a.py"]))

    assert report.diff_scan.resolved_count == 0
    assert report.diff_scan.existing_count == 1
    assert len(report.findings) == 1
    carried = report.findings[0].diff
    assert carried.state == "existing"
    assert carried.detected_this_scan is False
    assert carried.examined_scope == "out_of_scope"


def test_unchanged_closure_only_file_carries_forward_not_resolved(tmp_path):
    """A file outside diff scope entirely (never changed, never pulled in by closure)
    is never in_scope for resolution -- it carries forward unresolved, by design."""
    prior_finding = _finding(file="unrelated.py", line_start=10)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    plan = _plan(changed=["a.py"], reference_path=ref_path)  # "unrelated.py" not in scope
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit],
        walked_inventory=["a.py", "unrelated.py"]))

    assert report.diff_scan.resolved_count == 0
    assert report.diff_scan.existing_count == 1
    assert report.findings[0].diff.examined_scope == "out_of_scope"


def test_closure_only_covered_file_carries_forward_as_region_unchanged_not_unknown(tmp_path):
    """A file in scope ONLY via the code-graph closure -- never itself in
    `changed` -- never gets a `hunks_by_file` entry (hunks are only ever computed for
    files in `changed`). Before the fix, falling through to `hunks_by_file.get(...)`
    misread "never asked" as the ambiguous "region_unknown" (`examined_scope:
    out_of_scope`) instead of the deterministic "region_unchanged" (`examined_scope:
    in_scope`) its own construction guarantees: a file the diff never listed as changed
    has, by definition, no touched lines in it. Safe either way (never resolves), but
    the carried-forward label and SARIF/Markdown wording were wrong."""
    prior_finding = _finding(file="closure_only.py", line_start=10)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    plan = _plan(changed=["a.py"], closure=["closure_only.py"], reference_path=ref_path)
    unit = _unit("u1", ["a.py", "closure_only.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit],
        walked_inventory=["a.py", "closure_only.py"]))

    assert report.diff_scan.resolved_count == 0
    assert report.diff_scan.existing_count == 1
    carried = report.findings[0].diff
    assert carried.examined_scope == "in_scope"
    assert carried.carry_reason == "region_unchanged"


def test_deleted_file_is_resolved_even_without_a_covering_unit(tmp_path):
    """A deleted file is in_scope unconditionally -- there is no code left to investigate,
    so unit coverage can't gate it the way an unchanged file's does."""
    prior_finding = _finding(file="gone.py", line_start=10)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    plan = _plan(changed=[], reference_path=ref_path, deleted=["gone.py"])
    reconcile(report, plan, _inputs(unit_outcomes={}, units=[], walked_inventory=[]))

    assert report.diff_scan.resolved_count == 1
    assert len(report.findings) == 0


def test_degraded_report_emits_zero_resolved(tmp_path):
    """Hard rule: a degraded report must never claim a finding is resolved, even when its
    file would otherwise qualify as in_scope."""
    prior_finding = _finding(file="a.py", line_start=10)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[],
                         degraded=True, degraded_reason="s4 failed")
    plan = _plan(changed=["a.py"], reference_path=ref_path)
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert report.diff_scan.resolved_count == 0
    assert len(report.findings) == 1  # carried forward instead
    assert report.findings[0].diff.state == "existing"
    assert report.findings[0].diff.detected_this_scan is False


def test_rename_remaps_prior_path_before_matching(tmp_path):
    """A prior finding at the OLD path must be mapped forward via DiffPlan.renames before
    comparison -- otherwise a pure rename reads as both a resolved-old and a new-current."""
    prior_finding = _finding(file="old_name.py", line_start=10, cwe="CWE-89", title=_SQL_TITLE)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    current_finding = _finding(file="new_name.py", line_start=10, cwe="CWE-89", title=_SQL_TITLE)
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=current_finding, severity="medium",
                                                 exploitability_notes="")])
    plan = _plan(changed=["new_name.py"], reference_path=ref_path,
                renames={"old_name.py": "new_name.py"})
    unit = _unit("u1", ["new_name.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["new_name.py"]))

    assert report.diff_scan.new_count == 0
    assert report.diff_scan.resolved_count == 0
    diff = report.findings[0].diff
    assert diff.state == "existing"
    assert diff.match_tier == 2  # same path (post-rename) + class key + within LINE_BUCKET


_REWORDED_TITLE = "Username concatenated into database statement"


def _renamed(tmp_path, *, hunks: list, current_title: str) -> FinalReport:
    """One finding at line 10 of old_name.py, its file renamed to new_name.py with *hunks*."""
    prior = _finding(file="old_name.py", line_start=10, cwe="CWE-89", title=_SQL_TITLE)
    ref_path = _write_reference(tmp_path, FinalReport(
        repo_root="/r", summary="s", chains=[],
        findings=[RankedFinding(finding=prior, severity="medium", exploitability_notes="")]))
    current = _finding(file="new_name.py", line_start=10, cwe="CWE-89", title=current_title)
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[
        RankedFinding(finding=current, severity="medium", exploitability_notes="")])
    plan = _plan(changed=["new_name.py"], reference_path=ref_path,
                 renames={"old_name.py": "new_name.py"}, hunks={"new_name.py": hunks})
    reconcile(report, plan, _inputs(unit_outcomes={"u1": "completed"},
                                    units=[_unit("u1", ["new_name.py"])],
                                    walked_inventory=["new_name.py"]))
    return report


def test_a_renamed_file_links_its_finding_whatever_the_new_title(tmp_path):
    """The path is part of every id, so the place links it: no title check, no carried copy."""
    report = _renamed(tmp_path, hunks=[], current_title=_REWORDED_TITLE)

    assert len(report.findings) == 1
    diff = report.findings[0].diff
    assert (diff.state, diff.match_tier) == ("existing", 0)
    assert (report.diff_scan.new_count, report.diff_scan.resolved_count) == (0, 0)


def test_a_renamed_file_edited_below_the_finding_still_links_it(tmp_path):
    report = _renamed(tmp_path, hunks=[(40, 1, 40, 1)], current_title=_REWORDED_TITLE)

    assert len(report.findings) == 1
    assert (report.findings[0].diff.state, report.findings[0].diff.match_tier) == ("existing", 0)


def test_a_rename_that_moves_the_line_still_needs_the_title(tmp_path):
    """The place is no proof once the line moved, so tiers 1 and 2 decide, with the title check."""
    moved = [(2, 0, 3, 5)]   # five lines inserted above the finding
    same_title = _renamed(tmp_path, hunks=moved, current_title=_SQL_TITLE)
    assert (same_title.findings[0].diff.state, same_title.findings[0].diff.match_tier) == (
        "existing", 2)

    (tmp_path / "reworded").mkdir()
    reworded = _renamed(tmp_path / "reworded", hunks=moved, current_title=_REWORDED_TITLE)
    assert reworded.findings[0].diff.state == "new"


def test_regressed_on_severity_increase(tmp_path):
    """Same site and title, severity got worse, AND the diff touched this finding's own
    lines -- regressed, not existing. The hunk covers the line, so tier 0 skips the pair and
    tier 2 links it."""
    case_id = "vvaf1_" + "b" * 32
    prior_finding = _finding(case_id=case_id, severity="low", title=_SQL_TITLE)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="low",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    current_finding = _finding(case_id=case_id, severity="critical", title=_SQL_TITLE)
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=current_finding, severity="critical",
                                                 exploitability_notes="")])
    # Hunk covers line 10 (both findings' line_start) -- region_changed=True.
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": [(10, 1, 10, 1)]})
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert report.findings[0].diff.state == "regressed"
    assert report.diff_scan.regressed_count == 1


def test_a_regressed_finding_records_its_prior_severity_in_the_report_and_sarif(tmp_path):
    """A severity rise on touched lines is regressed, and the prior severity is recorded."""
    from vvaharness.pipeline.stages.s9.typed_sarif import build_sarif
    case_id = "vvaf1_" + "e" * 32
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[RankedFinding(
        finding=_finding(case_id=case_id, severity="medium", title=_SQL_TITLE),
        severity="medium", exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[RankedFinding(
        finding=_finding(case_id=case_id, severity="high", title=_SQL_TITLE),
        severity="high", exploitability_notes="")])
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": [(10, 1, 10, 1)]})
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[_unit("u1", ["a.py"])],
        walked_inventory=["a.py"]))

    diff = report.findings[0].diff
    assert (diff.state, diff.prior_severity) == ("regressed", "medium")
    result = build_sarif(report, "APP-1", None)["runs"][0]["results"][0]
    assert result["properties"]["vvaDiff"]["priorSeverity"] == "medium"


def test_severity_increase_on_untouched_region_stays_existing(tmp_path):
    """An LLM re-rating the SAME untouched finding between scans (severity jumped,
    but the diff never touched its lines) must not read as a regression -- same
    tolerate-but-disclose treatment tier 3's CWE relabel already gets."""
    case_id = "vvaf1_" + "d" * 32
    prior_finding = _finding(case_id=case_id, severity="low")
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="low",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    current_finding = _finding(case_id=case_id, severity="critical")
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=current_finding, severity="critical",
                                                 exploitability_notes="")])
    # Hunk is far from line 10 (both findings' line_start) -- region_changed=False.
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": [(50, 1, 50, 1)]})
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    diff = report.findings[0].diff
    assert diff.state == "existing"
    assert diff.prior_severity == "low"
    assert report.diff_scan.regressed_count == 0
    assert report.diff_scan.existing_count == 1


def test_no_reference_everything_current_is_new():
    """No --diff-reference at all: every current finding is new, nothing to carry forward."""
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[_ranked()])
    plan = _plan(changed=["a.py"], reference_path=None)
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert report.diff_scan.new_count == 1
    assert report.diff_scan.resolved_count == 0
    assert report.findings[0].diff.state == "new"


def test_carried_forward_findings_are_appended_at_the_end():
    """Carried-forward findings must land at the END of report.findings, never inserted
    earlier -- chain step indices and unpromoted_links tuples index into this list
    positionally, so an insertion would silently corrupt them."""
    current = _ranked(file="current.py", line_start=1)
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[current])

    prior_finding = _finding(file="untouched.py", line_start=1)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    with tempfile.TemporaryDirectory() as td:
        ref_path = _write_reference(Path(td), prior_report)
        plan = _plan(changed=["current.py"], reference_path=ref_path)
        unit = _unit("u1", ["current.py"])
        reconcile(report, plan, _inputs(
            unit_outcomes={"u1": "completed"}, units=[unit],
            walked_inventory=["current.py", "untouched.py"]))

    assert len(report.findings) == 2
    assert report.findings[0].finding.file == "current.py"  # original index 0 preserved
    assert report.findings[1].finding.file == "untouched.py"  # carried, appended at the end
    assert report.findings[1].diff.detected_this_scan is False


def test_coverage_invariant_raises_on_a_unit_missing_an_outcome():
    """Deliberately break the invariant: a unit minted by S3 with no recorded outcome at
    all must raise, not silently pass -- this is the one thing the invariant CAN catch."""
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    plan = _plan(changed=["a.py"], reference_path=None)
    unit = _unit("u1", ["a.py"])
    with pytest.raises(CoverageInvariantError):
        reconcile(report, plan, _inputs(
            unit_outcomes={}, units=[unit], walked_inventory=["a.py"]))  # u1 has no outcome


def test_coverage_invariant_raises_on_a_stray_outcome_for_an_unminted_unit():
    """The reverse break: an outcome recorded for a unit id that was never minted by S3."""
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    plan = _plan(changed=["a.py"], reference_path=None)
    with pytest.raises(CoverageInvariantError):
        reconcile(report, plan, _inputs(
            unit_outcomes={"ghost-unit": "completed"}, units=[], walked_inventory=["a.py"]))


# ---------------------------------------------------------------------------
# Tier 3 same-site relabel tolerance, sibling absorption,
# region-aware resolution/carry, and the fallback-only summary.
# ---------------------------------------------------------------------------

def test_tier3_same_site_cwe_relabel_is_existing_with_prior_cwe(tmp_path):
    """The LLM relabels the same, untouched site between scans
    (CWE-94 -> CWE-209) -- tiers 0-2 require an exact class-key match and would call
    this NEW; tier 3 tolerates it and records the prior CWE instead."""
    prior_finding = _finding(file="a.py", line_start=42, cwe="CWE-94",
                             title="Debug mode enabled exposes sensitive info")
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    current_finding = _finding(file="a.py", line_start=42, cwe="CWE-209",
                               title="Debug mode enabled leaks sensitive info")
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=current_finding, severity="medium",
                                                 exploitability_notes="")])
    # No hunks recorded for a.py at all here -- region unknown, never promoted to regressed.
    plan = _plan(changed=["a.py"], reference_path=ref_path)
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    diff = report.findings[0].diff
    assert diff.state == "existing"
    assert diff.match_tier == 3
    assert diff.prior_cwe == "CWE-94"
    assert report.diff_scan.match_tier_counts["3"] == 1


def test_tier3_cwe_diff_plus_region_changed_is_regressed(tmp_path):
    """Same relabel as above, but THIS TIME the diff actually touched the finding's own
    line -- tier 3's tolerance is specifically for UNTOUCHED code, so this must be
    regressed, not existing."""
    prior_finding = _finding(file="a.py", line_start=42, cwe="CWE-94",
                             title="Debug mode enabled exposes sensitive info")
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    current_finding = _finding(file="a.py", line_start=42, cwe="CWE-209",
                               title="Debug mode enabled leaks sensitive info")
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=current_finding, severity="medium",
                                                 exploitability_notes="")])
    # A hunk that modifies line 42 itself -- the current finding's own region changed.
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": [(42, 1, 42, 1)]})
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    diff = report.findings[0].diff
    assert diff.state == "regressed"
    assert diff.region_changed is True


def test_tier3_sibling_absorption_matches_a_second_same_site_finding(tmp_path):
    """s7_dedup deliberately keeps same-site, different-class siblings distinct -- the
    prior scan only ever reported ONE of them. The sibling absorption pass lets the
    SECOND current-scan sibling match that same already-matched prior finding instead of
    reading as spurious NEW churn."""
    prior_finding = _finding(file="a.py", line_start=42, cwe="CWE-209",
                             title="Debug mode enabled exposes sensitive info")
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    # c1: the best-overlap match -- claims the prior finding in the normal tier-3 pass.
    c1 = _finding(file="a.py", line_start=42, cwe="CWE-489",
                 title="Debug mode enabled leaks sensitive info")
    # c2: a same-site sibling s7 kept distinct -- lower overlap, left unmatched by the
    # normal pass (the prior finding is already taken), absorbed by the sibling pass.
    c2 = _finding(file="a.py", line_start=43, cwe="CWE-94",
                 title="Debug mode enabled discloses credentials info")
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[
        RankedFinding(finding=c1, severity="medium", exploitability_notes=""),
        RankedFinding(finding=c2, severity="medium", exploitability_notes=""),
    ])
    plan = _plan(changed=["a.py"], reference_path=ref_path)
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert report.diff_scan.new_count == 0  # neither sibling reads as spurious churn
    diff1, diff2 = report.findings[0].diff, report.findings[1].diff
    assert diff1.state == "existing" and diff1.match_tier == 3
    assert diff2.state == "existing" and diff2.match_tier == 3
    assert report.diff_scan.match_tier_counts["3"] == 2


def test_tier3_negative_line_delta_too_large(tmp_path):
    """A high-overlap title match beyond TIER3_LINE_DELTA lines away must NOT match --
    tier 3 is a same-SITE tolerance, not a same-file-anywhere one."""
    prior_finding = _finding(file="a.py", line_start=10, cwe="CWE-94",
                             title="Debug mode enabled exposes sensitive info")
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    current_finding = _finding(file="a.py", line_start=25, cwe="CWE-209",
                               title="Debug mode enabled exposes sensitive info")
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=current_finding, severity="medium",
                                                 exploitability_notes="")])
    plan = _plan(changed=["a.py"], reference_path=ref_path)
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert report.findings[0].diff.state == "new"
    assert report.diff_scan.match_tier_counts["3"] == 0


def test_tier3_negative_title_mismatch_same_site(tmp_path):
    """Two unrelated weaknesses on the same endpoint (CSRF vs. a brute-force guard) --
    same file, close lines, but the titles don't overlap enough to be the same finding."""
    prior_finding = _finding(file="mfa.py", line_start=40, cwe="CWE-352",
                             title="CSRF missing token on MFA verification endpoint")
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    current_finding = _finding(file="mfa.py", line_start=41, cwe="CWE-307",
                               title="No rate limiting on MFA brute-force attempts")
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=current_finding, severity="medium",
                                                 exploitability_notes="")])
    plan = _plan(changed=["mfa.py"], reference_path=ref_path)
    unit = _unit("u1", ["mfa.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["mfa.py"]))

    assert report.findings[0].diff.state == "new"
    assert report.diff_scan.match_tier_counts["3"] == 0


def test_unknown_region_never_resolves_and_carries_as_region_unknown(tmp_path):
    """No hunks recorded for the prior finding's file at all (unknown -- e.g. a rename
    or binary) -- resolution must never guess; it carries forward instead."""
    prior_finding = _finding(file="a.py", line_start=10, line_end=10)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    plan = _plan(changed=["a.py"], reference_path=ref_path)  # no hunks entry for a.py at all
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert report.diff_scan.resolved_count == 0
    assert len(report.findings) == 1
    assert report.findings[0].diff.carry_reason == "region_unknown"


def test_unchanged_region_miss_carries_as_region_unchanged(tmp_path):
    """Hunks ARE known for the prior finding's file, but they don't touch its own
    lines -- the LLM simply didn't re-report it; this must never read as resolved."""
    prior_finding = _finding(file="a.py", line_start=10, line_end=10)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    # A hunk elsewhere in the file (line 50), nowhere near the finding's own line 10.
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": [(50, 1, 50, 1)]})
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert report.diff_scan.resolved_count == 0
    assert len(report.findings) == 1
    carried = report.findings[0].diff
    assert carried.state == "existing"
    assert carried.detected_this_scan is False
    assert carried.examined_scope == "in_scope"
    assert carried.carry_reason == "region_unchanged"


def test_forward_line_mapping_across_a_large_insertion(tmp_path):
    """A prior finding's line must be mapped FORWARD across hunks before
    distance-based matching -- a 15-line insertion ahead of it (beyond LINE_BUCKET=10)
    would otherwise make an unmoved finding look like it vanished."""
    prior_finding = _finding(file="a.py", line_start=10, cwe="CWE-89", title=_SQL_TITLE)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    # Same finding, same CWE, now sitting 15 lines further down because of the insertion.
    current_finding = _finding(file="a.py", line_start=25, cwe="CWE-89", title=_SQL_TITLE)
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=current_finding, severity="medium",
                                                 exploitability_notes="")])
    # A pure 15-line insertion after old line 9 (git's own "-N,0" convention: the
    # anchor is the line BEFORE the insertion), pushing old line 10 down to new line
    # 25 -- (10, 0, 10, 15) would wrongly treat old line 10 itself as the anchor.
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": [(9, 0, 10, 15)]})
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    diff = report.findings[0].diff
    assert diff.state == "existing"
    assert diff.match_tier == 2  # same class key, within LINE_BUCKET once mapped forward


def test_added_file_region_changed_is_always_true(tmp_path):
    """A brand-new file (no blob at the hunk basis) -- every line in it is new, so a
    finding there is always region_changed=True, never guessed as unknown."""
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[_ranked(file="new_file.py", line_start=3)])
    plan = _plan(changed=["new_file.py"], reference_path=None, added=["new_file.py"])
    unit = _unit("u1", ["new_file.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["new_file.py"]))

    assert report.findings[0].diff.region_changed is True
    assert report.diff_scan.new_in_changed_region_count == 1
    assert report.diff_scan.new_in_unchanged_region_count == 0


def test_summarize_fallback_records_operator_override():
    """Every force-full fallback gets a report.diff_scan trace, with NO
    per-finding classification -- the operator-override case."""
    from vvaharness.diffscan.reconcile import summarize_fallback

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[_ranked()])
    plan = DiffPlan(mode="full", base_ref="HEAD~1", base_sha="base123", head_sha="head456",
                    force_full_reason="operator_override")
    summarize_fallback(report, plan)

    assert report.diff_scan is not None
    assert report.diff_scan.mode == "full"
    assert report.diff_scan.force_full_reason == "operator_override"
    assert report.diff_scan.base_ref == "HEAD~1"
    assert report.diff_scan.new_count == 0
    assert report.findings[0].diff is None  # no per-finding classification


def test_summarize_fallback_records_dependency_manifest():
    """The same trace, for a change-class-policy-triggered fallback instead of an operator one."""
    from vvaharness.diffscan.reconcile import summarize_fallback

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    plan = DiffPlan(mode="full", base_ref="HEAD~1", base_sha="base123", head_sha="head456",
                    force_full_reason="dependency_manifest")
    summarize_fallback(report, plan)

    assert report.diff_scan is not None
    assert report.diff_scan.force_full_reason == "dependency_manifest"


def test_summarize_fallback_is_a_noop_without_a_force_full_reason():
    """A full scan with no diff flags at all has nothing to disclose."""
    from vvaharness.diffscan.reconcile import summarize_fallback

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    plan = DiffPlan(mode="full")
    summarize_fallback(report, plan)
    assert report.diff_scan is None


# ---------------------------------------------------------------------------
# Carried-forward findings must not drive remediation/validation or
# hide hollow scans (findings.py's carried_forward, the two coverage-invariant-crash
# fixes, forward-mapped carried Finding coordinates, and tier-3's false-positive fixes).
# ---------------------------------------------------------------------------

def test_carried_forward_property_true_only_for_an_undetected_existing_finding():
    from vvaharness.models.scan.findings import FindingDiff

    carried = _ranked()
    carried.diff = FindingDiff(state="existing", detected_this_scan=False,
                               examined_scope="out_of_scope", match_tier=None,
                               carry_reason="out_of_scope")
    assert carried.carried_forward is True

    fresh_existing = _ranked()
    fresh_existing.diff = FindingDiff(state="existing", detected_this_scan=True,
                                      examined_scope="in_scope", match_tier=1)
    assert fresh_existing.carried_forward is False

    no_diff = _ranked()
    assert no_diff.carried_forward is False


def test_degraded_scan_still_resolves_a_deleted_file(tmp_path):
    """A degraded scan must still resolve a prior finding whose file this diff
    deleted outright -- that's known deterministically from the change set itself,
    independent of whether some S4 unit halted elsewhere."""
    prior_finding = _finding(file="gone.py", line_start=10)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[],
                         degraded=True, degraded_reason="s4 failed")
    plan = _plan(changed=[], reference_path=ref_path, deleted=["gone.py"])
    reconcile(report, plan, _inputs(unit_outcomes={}, units=[], walked_inventory=["gone.py"]))

    assert report.diff_scan.resolved_count == 1
    assert len(report.findings) == 0  # resolved, not carried forward


def test_prior_file_not_in_walked_inventory_carries_without_crashing(tmp_path):
    """A prior finding's file legitimately absent from THIS run's walked
    inventory (e.g. excluded by a config change) must carry forward with
    carry_reason="not_in_inventory" -- and must NOT trip the coverage invariant,
    since it was never a candidate for that accounting in the first place."""
    prior_finding = _finding(file="excluded.py", line_start=10)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    # "excluded.py" is in neither `changed` nor `walked_inventory` -- a file the walker
    # itself never saw this run, not merely out of this diff's scope.
    plan = _plan(changed=["a.py"], reference_path=ref_path)
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert len(report.findings) == 1
    carried = report.findings[0].diff
    assert carried.state == "existing"
    assert carried.carry_reason == "not_in_inventory"
    assert report.diff_scan is not None
    # The file is left out of the carried_files tally, but its finding counts
    assert (report.diff_scan.carried_forward_count,
            report.diff_scan.carried_forward_findings_count) == (0, 1)


def test_the_diff_block_counts_carried_findings_beside_carried_files(tmp_path):
    """Three carried findings in one file count 3 in the findings count and 1 in the file count;
    a finding detected again is existing but not carried."""
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[
        RankedFinding(finding=_finding(file=file, line_start=line, title=f"{_SQL_TITLE} {line}"),
                      severity="medium", exploitability_notes="")
        for file, line in (("old.py", 10), ("old.py", 20), ("old.py", 30), ("a.py", 40))])
    ref_path = _write_reference(tmp_path, prior_report)
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[
        _ranked(file="a.py", line_start=40, line_end=40, title=f"{_SQL_TITLE} 40")])
    plan = _plan(changed=["a.py"], reference_path=ref_path)
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[_unit("u1", ["a.py"])],
        walked_inventory=["a.py", "old.py"]))

    diff_scan = report.diff_scan
    assert diff_scan is not None
    assert [rf.diff.state for rf in report.findings] == ["existing"] * 4
    assert (diff_scan.existing_count, diff_scan.carried_forward_findings_count,
            diff_scan.carried_forward_count) == (4, 3, 1)
    assert ("**4** existing finding(s) — 1 matched to the prior scan, 3 carried forward"
            in report.to_markdown())


def test_carried_finding_file_and_line_are_forward_mapped(tmp_path):
    """A carried-forward Finding's own file/line must reflect the forward-mapped
    (rename-applied, hunk-shifted) coordinates -- not the stale prior-scan values --
    sink_ref included."""
    prior_finding = _finding(file="old_name.py", line_start=10, line_end=10,
                             sink_ref="old_name.py:10")
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    # Renamed to new_name.py, AND a pure 2-line insertion after old line 5 shifts old
    # line 10 forward to new line 12 (git's own "-N,0" convention: anchor is the
    # preceding line).
    plan = _plan(changed=["new_name.py"], reference_path=ref_path,
                renames={"old_name.py": "new_name.py"},
                hunks={"new_name.py": [(5, 0, 6, 2)]})
    unit = _unit("u1", ["new_name.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["new_name.py"]))

    assert len(report.findings) == 1
    carried = report.findings[0].finding
    assert carried.file == "new_name.py"
    assert carried.line_start == 12
    assert carried.sink_ref == "new_name.py:12"


def test_every_line_field_of_a_carried_finding_moves_with_it(tmp_path):
    """Every line field of a carried finding moves with its own file, an "also at" location or
    a ref in another, renamed file included, and no span ends above its start."""
    prior_finding = _finding(
        file="a.py", line_start=30, line_end=30, repeat_site_lines=[50, 40], sink_ref="b.py:7",
        duplicates=[DupLocation(file="a.py", line_start=70, line_end=65, vuln_class="injection"),
                    DupLocation(file="a.py", line_start=60, line_end=61, vuln_class="injection"),
                    DupLocation(file="b.py", line_start=7, vuln_class="injection")])
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    # a.py: two lines inserted after line 5, and line 61 rewritten. b.py renamed to c.py, with
    # three lines inserted after line 1
    plan = _plan(changed=["a.py", "c.py"], reference_path=ref_path, renames={"b.py": "c.py"},
                 hunks={"a.py": [(5, 0, 6, 2), (61, 1, 63, 1)], "c.py": [(1, 0, 2, 3)]})
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[_unit("u1", ["a.py", "c.py"])],
        walked_inventory=["a.py", "c.py"]))

    carried = report.findings[0].finding
    assert (carried.line_start, carried.line_end, carried.repeat_site_lines, carried.sink_ref) == (
        32, 32, [42, 52], "c.py:10")
    assert [(d.file, d.line_start, d.line_end) for d in carried.duplicates] == [
        ("a.py", 72, 72), ("a.py", 62, 63), ("c.py", 10, 0)]


@pytest.mark.parametrize(("file", "site_key", "renames", "new_file", "expected"), [
    ("a.py", "a.py:10:execute", {}, "a.py", "a.py:20:execute"),
    ("old.py", "old.py:10:execute", {"old.py": "new.py"}, "new.py", "new.py:20:execute"),
    ("a.py", "a.py:3:execute", {}, "a.py", "a.py:3:execute"),   # above the insertion: stays
    ("a.py", "route:GET /users", {}, "a.py", "route:GET /users"),   # not a file:line:function key
    ("a.py", "", {}, "a.py", ""),   # no key: the identity key is built from file and line
])
def test_the_site_key_of_a_carried_finding_moves_with_it(tmp_path, file, site_key, renames,
                                                       new_file, expected):
    """A line-form site key names the sink line, so it moves with its file and line like every
    other line field of a carried finding; any other key keeps its text."""
    prior = _finding(file=file, line_start=10, line_end=10, cwe="CWE-89", title=_SQL_TITLE,
                     site_key=site_key)
    ref_path = _write_reference(tmp_path, FinalReport(
        repo_root="/r", summary="s", chains=[],
        findings=[RankedFinding(finding=prior, severity="medium", exploitability_notes="")]))
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    # Ten lines inserted after line 5 move the sink from line 10 to line 20
    plan = _plan(changed=[new_file], reference_path=ref_path, renames=renames,
                 hunks={new_file: [(5, 0, 6, 10)]})
    reconcile(report, plan, _inputs(unit_outcomes={"u1": "completed"},
                                    units=[_unit("u1", [new_file])], walked_inventory=[new_file]))

    carried = report.findings[0].finding
    assert (carried.file, carried.line_start, carried.site_key) == (new_file, 20, expected)


def test_the_site_key_of_a_carried_finding_follows_the_file_it_names(tmp_path):
    """The key names the sink's own file, not the finding's: a finding reported in a.py whose
    sink sits in b.py, which the diff renamed to c.py with three lines inserted at its top."""
    prior = _finding(file="a.py", line_start=30, line_end=30, cwe="CWE-89", title=_SQL_TITLE,
                     site_key="b.py:7:execute")
    ref_path = _write_reference(tmp_path, FinalReport(
        repo_root="/r", summary="s", chains=[],
        findings=[RankedFinding(finding=prior, severity="medium", exploitability_notes="")]))
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    plan = _plan(changed=["a.py", "c.py"], reference_path=ref_path, renames={"b.py": "c.py"},
                 hunks={"a.py": [(100, 0, 101, 1)], "c.py": [(1, 0, 2, 3)]})
    reconcile(report, plan, _inputs(unit_outcomes={"u1": "completed"},
                                    units=[_unit("u1", ["a.py", "c.py"])],
                                    walked_inventory=["a.py", "c.py"]))

    carried = report.findings[0].finding
    assert (carried.file, carried.line_start, carried.site_key) == ("a.py", 30, "c.py:10:execute")


@pytest.mark.parametrize("relabel_link", [False, True])
def test_a_new_issue_at_the_old_line_of_a_carried_finding_is_new(tmp_path, relabel_link):
    """Chain of two diff scans. Scan B carries a finding from line 10 to line 20. In scan C a
    different issue appears at line 10 with that line's own site key: it must not link to the
    carried finding by the stale key, or a gate on `new` never sees it."""
    prior = _finding(line_start=10, line_end=10, cwe="CWE-89", title=_SQL_TITLE,
                     site_key="a.py:10:execute")
    ref_a = _write_reference(tmp_path, FinalReport(
        repo_root="/r", summary="s", chains=[],
        findings=[RankedFinding(finding=prior, severity="medium", exploitability_notes="")]))
    scan_b = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    inputs = _inputs(unit_outcomes={"u1": "completed"}, units=[_unit("u1", ["a.py"])],
                     walked_inventory=["a.py"], relabel_link=relabel_link)
    reconcile(scan_b, _plan(changed=["a.py"], reference_path=ref_a,
                            hunks={"a.py": [(5, 0, 6, 10)]}), inputs)
    assert scan_b.findings[0].finding.line_start == 20

    (tmp_path / "b").mkdir()
    ref_b = _write_reference(tmp_path / "b", scan_b)
    new_issue = _ranked(line_start=10, line_end=10, cwe="CWE-89", site_key="a.py:10:execute",
                        title="Cookie value concatenated into a statement")
    scan_c = FinalReport(repo_root="/r", summary="s", chains=[], findings=[new_issue])
    # Scan C rewrites line 10 only: the carried finding at line 20 is not touched
    reconcile(scan_c, _plan(changed=["a.py"], reference_path=ref_b,
                            hunks={"a.py": [(10, 1, 10, 1)]}), inputs)

    states = {rf.finding.line_start: rf.diff for rf in scan_c.findings}
    assert states[10].state == "new"
    assert (states[20].state, states[20].detected_this_scan) == ("existing", False)
    assert (scan_c.diff_scan.new_count, scan_c.diff_scan.existing_count) == (1, 1)


def test_a_carried_finding_found_again_at_its_new_line_links_by_its_site_key(tmp_path):
    """The moved key is also what a rescan of the carried place carries: scan C reports the
    issue at line 20 under its own key and title, and the identity key links it."""
    prior = _finding(line_start=10, line_end=10, cwe="CWE-89", title=_SQL_TITLE,
                     site_key="a.py:10:execute")
    ref_a = _write_reference(tmp_path, FinalReport(
        repo_root="/r", summary="s", chains=[],
        findings=[RankedFinding(finding=prior, severity="medium", exploitability_notes="")]))
    scan_b = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    inputs = _inputs(unit_outcomes={"u1": "completed"}, units=[_unit("u1", ["a.py"])],
                     walked_inventory=["a.py"])
    reconcile(scan_b, _plan(changed=["a.py"], reference_path=ref_a,
                            hunks={"a.py": [(5, 0, 6, 10)]}), inputs)

    (tmp_path / "b").mkdir()
    ref_b = _write_reference(tmp_path / "b", scan_b)
    again = _ranked(line_start=20, line_end=20, cwe="CWE-89", site_key="a.py:20:execute",
                    title="Cookie value concatenated into a statement")
    scan_c = FinalReport(repo_root="/r", summary="s", chains=[], findings=[again])
    reconcile(scan_c, _plan(changed=["a.py"], reference_path=ref_b,
                            hunks={"a.py": [(10, 1, 10, 1)]}), inputs)

    diff = scan_c.findings[0].diff
    assert (diff.state, diff.link_tier, diff.detected_this_scan) == ("existing", "exact", True)
    assert (scan_c.diff_scan.new_count, scan_c.diff_scan.existing_count) == (0, 1)


def test_a_new_sink_at_the_old_key_line_of_a_prior_is_new(tmp_path):
    """One diff scan. The prior's own line does not move, so it stays in place, but its key
    names a sink line the diff moved. A new issue at that old sink line must not link to it by
    the stale key, or both findings read `existing` and a gate on `new` never sees it."""
    prior = _finding(line_start=10, line_end=10, cwe="CWE-89", title=_SQL_TITLE,
                     site_key="a.py:15:execute")
    ref = _write_reference(tmp_path, FinalReport(
        repo_root="/r", summary="s", chains=[],
        findings=[RankedFinding(finding=prior, severity="medium", exploitability_notes="")]))
    again = _ranked(line_start=10, line_end=10, cwe="CWE-89", site_key="a.py:18:execute",
                    title=_SQL_TITLE)
    added = _ranked(line_start=15, line_end=15, cwe="CWE-89", site_key="a.py:15:execute",
                    title="Cookie value concatenated into a statement")
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[again, added])
    # Three lines inserted after line 12 move the prior's sink from line 15 to line 18
    reconcile(report, _plan(changed=["a.py"], reference_path=ref,
                            hunks={"a.py": [(12, 0, 13, 3)]}),
              _inputs(unit_outcomes={"u1": "completed"}, units=[_unit("u1", ["a.py"])],
                      walked_inventory=["a.py"]))

    assert [rf.diff.state for rf in report.findings] == ["existing", "new"]
    assert (report.diff_scan.new_count, report.diff_scan.existing_count) == (1, 1)


def test_tier3_generic_title_does_not_match_an_unrelated_finding(tmp_path):
    """A title that strips down to an EMPTY token set (path-derived words,
    stopwords, short words only) must never read as 1.0 overlap -- that would let
    tier 3 match two completely unrelated findings on a generic/path-only title."""
    prior_finding = _finding(file="app.py", line_start=10, cwe="CWE-89",
                             title="app.py")
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    current_finding = _finding(file="app.py", line_start=11, cwe="CWE-79",
                               title="app.py")
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=current_finding, severity="medium",
                                                 exploitability_notes="")])
    plan = _plan(changed=["app.py"], reference_path=ref_path)
    unit = _unit("u1", ["app.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["app.py"]))

    assert report.findings[0].diff.state == "new"
    assert report.diff_scan.match_tier_counts["3"] == 0


def test_tier3_requires_the_same_vuln_class(tmp_path):
    """Close line proximity and decent title overlap are not enough on their
    own -- two findings of a DIFFERENT vulnerability class must never match via tier 3,
    which only ever exists to tolerate a same-site CWE relabel WITHIN the same class."""
    prior_finding = _finding(file="a.py", line_start=42, cwe="CWE-94",
                             vuln_class="injection",
                             title="Debug mode enabled exposes sensitive info")
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    current_finding = _finding(file="a.py", line_start=43, cwe="CWE-209",
                               vuln_class="info-leak",
                               title="Debug mode enabled exposes sensitive info")
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=current_finding, severity="medium",
                                                 exploitability_notes="")])
    plan = _plan(changed=["a.py"], reference_path=ref_path)
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert report.findings[0].diff.state == "new"
    assert report.diff_scan.match_tier_counts["3"] == 0


def test_a_differently_titled_finding_at_a_fixed_site_is_new_and_carries_the_prior(tmp_path):
    """A fix lands on a prior finding's own line, and a finding of the same weakness with
    another title is reported four lines below. The titles overlap too little for tier 2,
    so the pair does not link: the current finding is new, and the prior one is carried as
    existing with carry_reason title_mismatch, never resolved, because a refused link is no
    evidence of a fix. A refused pair is no match, so prior_region_modified stays unset."""
    prior_finding = _finding(file="a.py", line_start=10, line_end=10, cwe="CWE-601",
                             title="Open redirect via user-controlled next param")
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)

    # Same file and class, within LINE_BUCKET of the prior finding (graph_handle=None
    # degrades tier 1 to tier 2); the two titles overlap at 0.2, below the 0.35 floor.
    current_finding = _finding(file="a.py", line_start=14, line_end=14, cwe="CWE-601",
                               title="Open redirect via backslash bypass of urlparse check")
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=current_finding, severity="medium",
                                                 exploitability_notes="")])
    # The fix's hunk touches the prior finding's own old line (10).
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": [(10, 1, 10, 1)]})
    unit = _unit("u1", ["a.py"])
    reconcile(report, plan, _inputs(
        unit_outcomes={"u1": "completed"}, units=[unit], walked_inventory=["a.py"]))

    assert [(rf.diff.state, rf.diff.match_tier, rf.diff.carry_reason)
            for rf in report.findings] == [("new", None, None), ("existing", None, "title_mismatch")]
    assert report.findings[0].diff.prior_region_modified is None
    assert report.diff_scan.resolved_count == 0


def _reconciled(tmp_path, prior: list[Finding], current: list[Finding], *, repo_root="/r",
                graph_handle=None, hunks=None, relabel_link=False) -> FinalReport:
    ref_path = _write_reference(tmp_path, FinalReport(
        repo_root=repo_root, summary="s", chains=[],
        findings=[RankedFinding(finding=f, severity="medium", exploitability_notes="")
                  for f in prior]))
    report = FinalReport(repo_root=repo_root, summary="s", chains=[], findings=[
        RankedFinding(finding=f, severity="medium", exploitability_notes="") for f in current])
    reconcile(report, _plan(changed=["a.py"], reference_path=ref_path, hunks=hunks),
              _inputs(repo_root=repo_root, unit_outcomes={"u1": "completed"},
                      units=[_unit("u1", ["a.py"])], walked_inventory=["a.py"],
                      graph_handle=graph_handle, relabel_link=relabel_link))
    return report


def test_a_moved_finding_with_a_reworded_title_links_by_its_content_id(tmp_path):
    content_id = "vvac1_" + "e" * 32
    prior = _finding(line_start=40, line_end=40, cwe="CWE-89", content_id=content_id,
                     title="SQL query built from request input", case_id="vvaf1_" + "4" * 32)
    current = _finding(line_start=47, line_end=47, cwe="CWE-89", content_id=content_id,
                       title="Unsanitised identifier reaches the database")
    rf, *_carried = _reconciled(tmp_path, [prior], [current], hunks={"a.py": [(0, 0, 1, 7)]}).findings
    assert (rf.diff.state, rf.diff.match_tier, rf.diff.link_tier, rf.diff.prior_finding_id) == (
        "existing", 0, "content", "vvaf1_" + "4" * 32)


def test_a_relabel_inside_one_family_is_existing_with_the_prior_cwe(tmp_path):
    prior = _finding(line_start=10, line_end=10, cwe="CWE-89", title=_SQL_TITLE)
    current = _finding(line_start=15, line_end=15, cwe="CWE-943", title=_SQL_TITLE)
    rf, *_carried = _reconciled(tmp_path, [prior], [current]).findings
    assert (rf.diff.state, rf.diff.match_tier, rf.diff.prior_cwe) == ("existing", 2, "CWE-89")


def test_two_methods_of_one_name_do_not_link_in_tier_1(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    filler = "    x = 1\n" * 12
    (repo / "a.py").write_text(
        "class Alpha:\n    def run(self, q):\n" + filler + "        return q\n\n\n"
        "class Beta:\n    def run(self, q):\n" + filler + "        return q\n", encoding="utf-8")
    handle = build_graph(str(repo), "reconcile-two-methods", tmp_path / "ws")
    try:
        prior = _finding(line_start=3, line_end=3, cwe="CWE-89", title=_SQL_TITLE)
        current = _finding(line_start=21, line_end=21, cwe="CWE-89", title=_SQL_TITLE)
        (rf, *_carried) = _reconciled(tmp_path, [prior], [current], repo_root=str(repo),
                                      graph_handle=handle).findings
    finally:
        handle.close()
    assert rf.diff.state == "new"


def test_two_labels_that_name_no_cwe_stay_two_classes(tmp_path):
    prior = _finding(line_start=10, line_end=10, cwe="NVD-CWE-Other", title=_SQL_TITLE)
    current = _finding(line_start=15, line_end=15, cwe="A03:2021", title=_SQL_TITLE)
    rf, *_carried = _reconciled(tmp_path, [prior], [current]).findings
    assert rf.diff.state == "new"


def _relabelled(tmp_path, *, relabel_link: bool) -> FinalReport:
    place_id = "vvac1_" + "f" * 32
    prior = _finding(line_start=40, line_end=40, cwe="CWE-89", place_id=place_id,
                     title="SQL query built from request input", case_id="vvaf1_" + "5" * 32)
    current = _finding(line_start=47, line_end=47, cwe="CWE-20", place_id=place_id,
                       title="Unchecked identifier reaches the database layer")
    return _reconciled(tmp_path, [prior], [current], relabel_link=relabel_link)


def test_with_the_knob_on_a_relabelled_finding_keeps_its_history(tmp_path):
    report = _relabelled(tmp_path, relabel_link=True)
    (rf,) = report.findings
    assert (rf.diff.state, rf.diff.match_tier, rf.diff.link_tier, rf.diff.prior_cwe,
            rf.finding.cwe, rf.diff.prior_finding_id) == (
        "existing", 3, "relabel", "CWE-89", "CWE-20", "vvaf1_" + "5" * 32)
    assert report.diff_scan.resolved_count == 0


def test_with_the_knob_off_the_relabel_tier_does_not_run(tmp_path):
    report = _relabelled(tmp_path, relabel_link=False)
    assert report.findings[0].diff.state == "new"


def test_relabel_link_is_on_unless_the_caller_turns_it_off():
    assert ReconcileInputs(repo_root="/r", unit_outcomes={}, units=[],
                           walked_inventory=[]).relabel_link is True


def test_a_relabelled_rescan_beside_a_comment_only_insertion_reports_one_finding(tmp_path):
    place_id = "vvac1_" + "a" * 32
    prior = _finding(line_start=29, line_end=35, cwe="CWE-829", place_id=place_id,
                     title="Build script installs dependencies without integrity verification",
                     case_id="vvaf1_" + "8" * 32)
    # Six comment lines go in above line 29, so the finding moves to 35 and is reported again
    # under another weakness family with a reworded title
    current = _finding(line_start=35, line_end=41, cwe="CWE-494", place_id=place_id,
                       title="Dependency download skips the checksum check")
    report = _reconciled(tmp_path, [prior], [current], hunks={"a.py": [(28, 0, 29, 6)]},
                         relabel_link=True)
    (rf,) = report.findings
    assert (rf.diff.state, rf.diff.link_tier, rf.diff.prior_cwe) == ("existing", "relabel", "CWE-829")
    assert (report.diff_scan.new_count, report.diff_scan.resolved_count) == (0, 0)


def test_a_finding_on_another_statement_at_the_same_lines_stays_new(tmp_path):
    prior = _finding(line_start=29, line_end=35, cwe="CWE-829", place_id="vvac1_" + "a" * 32,
                     title="Build script installs dependencies without integrity verification",
                     case_id="vvaf1_" + "8" * 32)
    current = _finding(line_start=35, line_end=41, cwe="CWE-494", place_id="vvac1_" + "b" * 32,
                       title="Dependency download skips the checksum check")
    report = _reconciled(tmp_path, [prior], [current], hunks={"a.py": [(28, 0, 29, 6)]},
                         relabel_link=True)
    assert report.findings[0].diff.state == "new"
    assert report.diff_scan.new_count == 1


def test_a_relabel_link_comes_before_sibling_absorption_and_names_the_prior_cwe(tmp_path):
    place_id, sql_id, xss_id = "vvac1_" + "d" * 32, "vvaf1_" + "1" * 32, "vvaf1_" + "2" * 32
    prior = [_finding(line_start=40, line_end=40, cwe="CWE-89", title=_SQL_TITLE, case_id=sql_id),
             _finding(line_start=42, line_end=43, cwe="CWE-79", place_id=place_id,
                      title="Reflected markup echoes the search term", case_id=xss_id)]
    current = [_finding(line_start=40, line_end=40, cwe="CWE-89", title=_SQL_TITLE, case_id=sql_id),
               _finding(line_start=42, line_end=43, cwe="CWE-20", place_id=place_id,
                        title="Request input reaches the query builder unchecked")]
    # The diff edits line 43 only, so the statement on line 42 keeps its place id
    report = _reconciled(tmp_path, prior, current, hunks={"a.py": [(43, 1, 43, 1)]},
                         relabel_link=True)
    rf = report.findings[1]
    assert (rf.diff.state, rf.diff.link_tier, rf.diff.prior_cwe, rf.diff.prior_finding_id) == (
        "regressed", "relabel", "CWE-79", xss_id)
    assert report.diff_scan.resolved_count == 0


_COOKIE_PLACE = "vvac1_" + "c" * 32


@pytest.mark.parametrize(("place_id", "current_place", "shift", "edited"), [
    (_COOKIE_PLACE, _COOKIE_PLACE, 0, 41), (_COOKIE_PLACE, _COOKIE_PLACE, 150, 41), ("", "", 0, 41),
    (_COOKIE_PLACE, "vvac1_" + "d" * 32, 0, 40)])
def test_a_prior_alias_copy_that_became_a_tag_is_neither_resolved_nor_carried(
        tmp_path, place_id, current_place, shift, edited):
    main_id, alias_id = "vvaf1_" + "6" * 32, "vvaf1_" + "7" * 32
    prior = [_finding(line_start=40, line_end=41, cwe="CWE-1004", place_id=place_id,
                      title="Session cookie readable by page scripts", case_id=main_id),
             _finding(line_start=40, line_end=41, cwe="CWE-614", place_id=place_id,
                      title="Session cookie sent without the secure attribute",
                      case_id=alias_id)]
    current = _finding(line_start=40 + shift, line_end=41 + shift, cwe="CWE-1004",
                       place_id=current_place, title="Session cookie readable by page scripts",
                       tags=["CWE-614"])
    # An edit of line 41 keeps the statement on line 40 and its place id; an edit of line 40
    # gives it another. Either way an unmatched prior copy on the edited span reads as resolved
    edit = (edited, 1, edited + shift, 1)
    hunks = {"a.py": [(0, 0, 1, shift), edit] if shift else [edit]}
    report = _reconciled(tmp_path, prior, [current], hunks=hunks)
    assert [rf.finding.cwe for rf in report.findings] == ["CWE-1004"]
    assert report.diff_scan.resolved_count == 0
    assert report.findings[0].finding.alias_finding_ids == [alias_id]


@pytest.mark.parametrize(("hunks", "state"), [({}, "new"), ({"a.py": [(30, 1, 30, 1)]}, "existing")])
def test_a_changed_file_with_unknown_hunks_never_links_by_the_stored_line(tmp_path, hunks, state):
    """Unknown hunks may have moved any line, so the exact and place tiers skip that file."""
    prior = _finding(line_start=10, line_end=10, cwe="CWE-89",
                     title="Login handler concatenates username into query")
    current = _finding(line_start=10, line_end=10, cwe="CWE-89",
                       title="Report export builds ORDER BY from parameter")
    COUNTERS.reset()
    rf, *carried = _reconciled(tmp_path, [prior], [current], hunks=hunks).findings
    assert rf.diff.state == state
    if state == "new":
        assert [c.diff.carry_reason for c in carried] == ["region_unknown"]


def test_a_reference_from_before_content_ids_still_reconciles_and_says_so(tmp_path):
    """A schema 1.0 reference loads; a moved finding with a new title is new, never resolved."""
    prior = _finding(line_start=40, line_end=40, cwe="CWE-89", title=_SQL_TITLE,
                     case_id="vvaf1_" + "4" * 32)
    data = json.loads(FinalReport(repo_root="/r", summary="s", chains=[], findings=[
        RankedFinding(finding=prior, severity="medium", exploitability_notes="")]).model_dump_json())
    data["schema_version"] = "1.0"
    for rf in data["findings"]:
        for key in ("content_id", "place_id", "tags", "alias_finding_ids", "alias_of",
                    "same_control_as", "repeat_site_lines"):
            rf["finding"].pop(key, None)
    ref_path = tmp_path / "reference_v1.json"
    ref_path.write_text(json.dumps(data), encoding="utf-8")
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[_ranked(
        line_start=47, line_end=47, cwe="CWE-89", content_id="vvac1_" + "e" * 32,
        title="Unsanitised identifier reaches the database")])
    COUNTERS.reset()
    reconcile(report, _plan(changed=["a.py"], reference_path=ref_path,
                            hunks={"a.py": [(0, 0, 1, 7)]}),
              _inputs(unit_outcomes={"u1": "completed"}, units=[_unit("u1", ["a.py"])],
                      walked_inventory=["a.py"]))
    assert [rf.diff.state for rf in report.findings] == ["new", "existing"]
    assert report.findings[1].diff.detected_this_scan is False
    assert report.diff_scan.resolved_count == 0
    assert COUNTERS.get("diff_reference_without_content_ids") == 1


def _carried_after(tmp_path, prior_finding, hunks, *, degraded=False):
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[],
                               findings=[RankedFinding(finding=prior_finding, severity="medium",
                                                       exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[], degraded=degraded)
    plan = _plan(changed=["a.py"], reference_path=ref_path, hunks={"a.py": hunks})
    reconcile(report, plan, _inputs(unit_outcomes={"u1": "completed"},
                                    units=[_unit("u1", ["a.py"])], walked_inventory=["a.py"]))
    assert len(report.findings) == 1
    return report.findings[0].finding


def test_a_carried_span_never_ends_above_its_start(tmp_path):
    """A degraded scan carries a finding whose start sits in deleted lines, so it stays
    unmapped, while its end maps to a line above it."""
    carried = _carried_after(tmp_path, _finding(line_start=11, line_end=14), [(8, 5, 7, 0)],
                             degraded=True)
    assert (carried.line_start, carried.line_end) == (11, 11)
