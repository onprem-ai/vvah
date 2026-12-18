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

"""A diff scan resolves only what its own S4 deep dive could have re-detected: a prior
finding another engine produced is carried forward unless its file was deleted."""
from __future__ import annotations

from pathlib import Path

import pytest
from test_diffscan_reconcile import _inputs, _plan, _ranked, _unit, _write_reference

from vvaharness.diffscan.reconcile import reconcile
from vvaharness.models import FinalReport


def _prior(tmp_path: Path, **kw) -> Path:
    base = {"title": "sql string concat"} | kw
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[_ranked(**base)])
    return _write_reference(tmp_path, report)


def _reconcile(reference: Path, *, changed: list[str], deleted: list[str] | None = None,
               covered: list[str], units_cover: list[str] | None = None,
               closure: list[str] | None = None, added: list[str] | None = None) -> FinalReport:
    report = FinalReport(repo_root="/r", summary="s", chains=[], findings=[])
    plan = _plan(changed=changed, deleted=deleted, closure=closure, added=added,
                 reference_path=reference,
                 hunks={f: [(10, 1, 10, 1)] for f in changed if f not in (added or [])})
    unit = _unit("u1", covered if units_cover is None else units_cover)
    reconcile(report, plan, _inputs(unit_outcomes={"u1": "completed"}, units=[unit],
                                    walked_inventory=covered))
    return report


@pytest.mark.parametrize("origin", ["semgrep:python.lang.security.sql-concat", "external",
                                    "detector"])
def test_a_finding_from_another_engine_is_carried_not_resolved(tmp_path, origin):
    """Its own lines changed in a file S4 covered, but S4 never produced it, so S4 missing it
    proves nothing."""
    report = _reconcile(_prior(tmp_path, origin=origin), changed=["a.py"], covered=["a.py"])

    assert report.diff_scan.resolved_count == 0
    assert report.diff_scan.existing_count == 1
    diff = report.findings[0].diff
    assert diff.state == "existing"
    assert diff.detected_this_scan is False
    assert diff.carry_reason == "other_engine"
    assert diff.examined_scope == "in_scope"


def test_another_engines_finding_keeps_the_reason_its_file_gives(tmp_path):
    """``other_engine`` only replaces a would-be ``resolved``; a file S4 never examined or
    left untouched still reports why."""
    ref = _prior(tmp_path, origin="semgrep:rule")

    uncovered = _reconcile(ref, changed=["a.py"], covered=["a.py", "b.py"], units_cover=["b.py"])
    assert uncovered.findings[0].diff.carry_reason == "uncovered"

    closure_only = _reconcile(ref, changed=["b.py"], covered=["a.py", "b.py"], closure=["a.py"])
    assert closure_only.findings[0].diff.carry_reason == "region_unchanged"

    added = _reconcile(ref, changed=["a.py"], covered=["a.py"], added=["a.py"])
    assert added.findings[0].diff.carry_reason == "other_engine"


@pytest.mark.parametrize("origin", ["investigation", "", "s6_discovered"])
def test_an_s4_finding_still_resolves(tmp_path, origin):
    """``""`` is how a finding from before S4 stamped its origin reads."""
    report = _reconcile(_prior(tmp_path, origin=origin), changed=["a.py"], covered=["a.py"])

    assert report.diff_scan.resolved_count == 1
    assert report.findings == []


def test_a_finding_from_another_engine_resolves_when_its_file_is_deleted(tmp_path):
    report = _reconcile(_prior(tmp_path, origin="semgrep:rule", file="gone.py"),
                        changed=[], deleted=["gone.py"], covered=[])

    assert report.diff_scan.resolved_count == 1
    assert report.findings == []
