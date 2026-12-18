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

"""When a prior finding that S4 no longer reports may be called ``resolved``."""
from __future__ import annotations

import pytest
from test_diffscan_reconcile import _finding, _inputs, _plan, _unit, _write_reference

from vvaharness.diffscan.noncode import is_noncode_line
from vvaharness.diffscan.plan import DiffPlan
from vvaharness.diffscan.reconcile import reconcile
from vvaharness.models import FinalReport, RankedFinding

_JAVA = "svc/Forwarder.java"


def _outcome(tmp_path, prior, hunks, *, resolution=None, file=_JAVA, deleted=None):
    """Reconcile an empty current scan against *prior*; return ``(report, carried)``."""
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[
        RankedFinding(finding=prior, severity="medium", exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    plan = _plan(changed=[] if deleted else [file], deleted=deleted, reference_path=ref_path,
                 hunks={file: hunks},
                 resolution_hunks=None if resolution is None else {file: resolution})
    reconcile(report, plan, _inputs(unit_outcomes={"u1": "completed"},
                                    units=[_unit("u1", [file])], walked_inventory=[file]))
    return report


def _wide(**kw):
    """A wide-span shape: a whole lambda body reported, sink on its first line."""
    base = {"file": _JAVA, "line_start": 60, "line_end": 80, "sink_ref": f"{_JAVA}:60",
            "cwe": "CWE-441"}
    return _finding(**{**base, **kw})


@pytest.mark.parametrize(("path", "text", "expected"), [
    ("a.java", "    // note", True), ("a.java", "  /* start", True), ("a.java", " * doc", True),
    ("a.java", " */", True), ("a.java", "   ", True), ("a.java", "", True),
    ("a.java", "x = 1; // trailing", False), ("a.c", "*p = 0;", False),
    ("a.c", "--count;", False), ("a.py", "# note", True), ("a.py", "x = 1  # note", False),
    ("a.yaml", "# note", True), ("a.html", "<!-- note -->", True),
    ("a.txt", "# note", False), ("a.txt", "  ", True), ("a.java", "*****", True),
    ("a.java", "**/", True), ("a.c", "*\tnote", True), ("a.c", "**p = 0;", False),
    ("a.php", "# note", True), ("a.php", "#[Route('/x')]", False), ("a.hh", "// note", True),
    ("a.sc", "// note", True), ("main.tf", "// note", True), ("q.sql", "-- note", True),
    ("Dockerfile", "# note", True), ("Makefile", "# note", True), ("x/.bashrc", "# note", True),
])
def test_is_noncode_line(path, text, expected):
    assert is_noncode_line(path, text) is expected


@pytest.mark.parametrize("hunk", [(59, 0, 60, 6), (65, 0, 66, 2), (80, 0, 81, 1),
                                  (60, 1, 60, 2), (61, 1, 61, 1)])
def test_comment_or_blank_hunk_anywhere_near_the_sink_never_resolves(tmp_path, hunk):
    report = _outcome(tmp_path, _wide(), [hunk], resolution=[])
    assert report.diff_scan.resolved_count == 0
    assert report.findings[0].diff.carry_reason == "region_unchanged"


def test_comment_only_hunk_in_a_plan_without_resolution_hunks_still_falls_back(tmp_path):
    """A plan checkpointed before ``resolution_hunks`` existed reads ``hunks`` as before."""
    report = _outcome(tmp_path, _wide(), [(60, 1, 60, 2)], resolution=None)
    assert report.diff_scan.resolved_count == 1


def test_rewriting_the_sink_line_resolves_a_wide_span_finding(tmp_path):
    hunk = (60, 1, 60, 1)
    report = _outcome(tmp_path, _wide(), [hunk], resolution=[hunk])
    assert report.diff_scan.resolved_count == 1


def test_a_functional_insertion_next_to_the_sink_is_carried_not_resolved(tmp_path):
    hunk = (59, 0, 60, 1)
    report = _outcome(tmp_path, _wide(), [hunk], resolution=[hunk])
    assert report.diff_scan.resolved_count == 0
    assert report.findings[0].diff.carry_reason == "region_unchanged"


def test_deleting_the_sink_line_still_resolves(tmp_path):
    hunk = (60, 1, 59, 0)
    report = _outcome(tmp_path, _wide(), [hunk], resolution=[hunk])
    assert report.diff_scan.resolved_count == 1


def test_a_deleted_file_still_resolves_its_finding(tmp_path):
    report = _outcome(tmp_path, _wide(), [], deleted=[_JAVA])
    assert report.diff_scan.resolved_count == 1


def test_rewriting_the_line_next_to_a_wide_span_sink_resolves_it(tmp_path):
    """The narrowing cut the span to its sink at 60, so a fix on line 59 is credited."""
    hunk = (59, 1, 59, 1)
    report = _outcome(tmp_path, _wide(), [hunk], resolution=[hunk])
    assert report.diff_scan.resolved_count == 1


@pytest.mark.parametrize("hunk", [(11, 1, 11, 4), (13, 1, 13, 1)])
def test_a_rewrite_next_to_a_one_line_finding_is_carried_not_resolved(tmp_path, hunk):
    """A one-line finding at 12 that S4 did not report again: a rewrite of line 11 or 13 may
    be a fix or an unrelated edit, so the finding is carried until S4 checks it again."""
    prior = _finding(file="app.py", line_start=12, line_end=12, cwe="CWE-601")
    report = _outcome(tmp_path, prior, [hunk], resolution=[hunk], file="app.py")
    assert report.diff_scan.resolved_count == 0
    assert report.findings[0].diff.carry_reason == "region_unchanged"


def test_rewrite_two_lines_above_a_one_line_finding_is_not_a_touch(tmp_path):
    prior = _finding(file="app.py", line_start=12, line_end=12, cwe="CWE-601")
    hunk = (10, 1, 10, 1)
    report = _outcome(tmp_path, prior, [hunk], resolution=[hunk], file="app.py")
    assert report.diff_scan.resolved_count == 0


def test_comment_hunk_still_discloses_prior_region_modified(tmp_path):
    """The comment never resolves the finding, but a matched one still reports the edit."""
    title = "Proxy route forwards client headers to an upstream service"
    prior = _wide(title=title)
    prior_report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[
        RankedFinding(finding=prior, severity="medium", exploitability_notes="")])
    ref_path = _write_reference(tmp_path, prior_report)
    current = _wide(line_start=66, line_end=86, sink_ref=f"{_JAVA}:66", title=title)
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[
        RankedFinding(finding=current, severity="medium", exploitability_notes="")])
    plan = _plan(changed=[_JAVA], reference_path=ref_path,
                 hunks={_JAVA: [(59, 0, 60, 6)]}, resolution_hunks={_JAVA: []})
    reconcile(report, plan, _inputs(unit_outcomes={"u1": "completed"},
                                    units=[_unit("u1", [_JAVA])], walked_inventory=[_JAVA]))
    assert report.findings[0].diff.state == "existing"
    assert report.findings[0].diff.prior_region_modified is True


def test_plan_without_resolution_hunks_loads_from_an_old_checkpoint():
    old = DiffPlan(mode="diff").model_dump_json(exclude={"resolution_hunks"})
    assert DiffPlan.model_validate_json(old).resolution_hunks is None
