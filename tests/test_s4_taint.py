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

"""
General s4 dispatch resilience tests: the agentic session's malformed-reply
repair retry, and the stage-marker/error-accounting distinction between a
recovered transient parse failure and a genuine run failure.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from vvaharness.models import ContextPackage, Finding, InvestigationUnit, Severity
from vvaharness.pipeline.stages import s4_deepdive as s4
from vvaharness.pipeline.stages.s4 import session as s4_session
from vvaharness.util import errlog
from vvaharness.util.counters import COUNTERS
from vvaharness.util.stage_telemetry import STAGES
from vvaharness.util.status import stage


def _ctx() -> ContextPackage:
    return ContextPackage(repo_root="/nonexistent-repo", language="python",
                          all_files=[], entry_points=[], unsafe_sinks=[])


def _unit(uid: str = "chunk-01") -> InvestigationUnit:
    return InvestigationUnit(id=uid, threat="x", surface="s", actor="remote_unauth",
                             asset="a", impact="high", likelihood="likely",
                             file_ids=["a.py"])


def _cfg() -> SimpleNamespace:
    return SimpleNamespace(
        step4=SimpleNamespace(planning=False, cwe_tools=False, line_bucket=10,
                              parallel=1),
        models=SimpleNamespace(deepdive=SimpleNamespace(id="claude-test", via="sdk")),
    )


def _valid_refuted(unit_id: str) -> str:
    return json.dumps({"unit_id": unit_id, "verdict": "refuted",
                       "rationale": "no reachable sink", "findings": []})


def test_investigate_unit_repairs_malformed_reply_once(monkeypatch):
    """The primary reply fails InvestigationOutcome validation; the repair
    retry, on the SAME dispatch seam, recovers it."""
    unit = _unit()
    seen = []

    def fake_dispatch_agentic(user_prompt, **_kw):
        seen.append(user_prompt)
        return "not valid json at all"

    def fake_dispatch_prompt(user_prompt, **_kw):
        seen.append(user_prompt)
        return _valid_refuted(unit.id)

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    monkeypatch.setattr(s4_session._deepagents, "dispatch_prompt", fake_dispatch_prompt)

    out = s4_session.investigate_unit(unit, _ctx(), Path("/nonexistent-repo"), _cfg())

    assert out == []
    assert len(seen) == 2
    assert seen[1].startswith("REPAIR TASK:")


# ─────────────────────────────────────────────────────────────────────────────
# Error accounting: a parse whose repair retry succeeds is a recovered
# transient and must not flip the stage to completed_with_errors; a chunk
# whose every run genuinely failed still must (marker dilution).
# ─────────────────────────────────────────────────────────────────────────────

def test_repaired_reply_closes_stage_plain_completed(monkeypatch):
    """A parse failure whose repair retry SUCCEEDS logs only a recovered=True
    record, so the stage closes as plain ``completed`` — the marker must not
    fire on a healthy run."""
    unit = _unit()
    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic",
                        lambda *_a, **_k: "not valid json at all")
    monkeypatch.setattr(s4_session._deepagents, "dispatch_prompt",
                        lambda *_a, **_k: _valid_refuted(unit.id))

    with stage("Step 4 — Deep dive", stage_id="s4"):
        out = s4_session.investigate_unit(unit, _ctx(), Path("/nonexistent-repo"), _cfg())

    assert out == []
    assert STAGES.snapshot()["s4"]["outcome"] == "completed"
    recs = [json.loads(ln) for ln in
            errlog.current_path().read_text().splitlines() if ln.strip()]
    assert [r.get("recovered") for r in recs] == [True]  # diagnostic survives


# ─────────────────────────────────────────────────────────────────────────────
# The within-unit canonical_key dedup must not collapse duplicate rows silently.
# Pins that the collapse is counted (COUNTERS) and surfaced (stats out-param
# consumed by s4_deepdive.py's console lines), not just dropped.
# ─────────────────────────────────────────────────────────────────────────────

def _dupe_finding(title: str) -> Finding:
    return Finding(title=title, file="a.py", line_start=10, line_end=12,
                  vuln_class="injection", severity="high",
                  description="d", code_snippet="x=1", cwe="CWE-89")


def test_investigate_unit_counts_and_reports_same_key_collapse(monkeypatch):
    """One run reports the same site twice (two InvestigatedFinding rows that
    resolve to the same canonical_key) -- previously collapsed with no trace.
    Now: COUNTERS.bump("s4_unit_key_deduped") fires and `stats["merged"]`
    tells the caller how many rows were folded away."""
    unit = _unit()
    monkeypatch.setattr(
        s4_session, "_investigate_unit_once",
        lambda *_a, **_k: [_dupe_finding("dupe A"), _dupe_finding("dupe B")])

    stats: dict = {}
    out = s4_session.investigate_unit(unit, _ctx(), Path("/nonexistent-repo"),
                                      _cfg(), stats=stats)

    assert len(out) == 1                       # only one survivor per key
    assert stats["merged"] == 1                # the second row folded in
    assert COUNTERS.get("s4_unit_key_deduped") == 1


def test_investigate_unit_writes_an_audit_row_for_each_same_site_merge(monkeypatch):
    monkeypatch.setattr(
        s4_session, "_investigate_unit_once",
        lambda *_a, **_k: [_dupe_finding("dupe A"), _dupe_finding("dupe B")])
    stats: dict = {}

    s4_session.investigate_unit(_unit(), _ctx(), Path("/nonexistent-repo"), _cfg(), stats=stats)

    assert [(r.reason, r.merge_rule, r.title, r.survivor_site_key, r.survivor_line,
             r.survivor_cwe) for r in stats["dropped"]] == [
        ("DUPLICATE", "investigation_same_site", "dupe B", "a.py:10:CWE-89", 10, "CWE-89")]


def test_the_kept_finding_of_one_site_takes_the_most_severe_label():
    critical = _dupe_finding("dupe B")
    critical.severity = Severity.CRITICAL
    out, merged = s4_session._dedup_by_key([_dupe_finding("dupe A"), critical], 5)
    assert [(f.title, f.severity) for f in out] == [("dupe A", Severity.CRITICAL)]
    assert merged == COUNTERS.get("s4_unit_key_severity_inherited") == 1


def test_investigate_unit_no_collapse_leaves_counter_untouched(monkeypatch):
    """Distinct findings (different lines) share no canonical_key: no merge,
    no counter bump, `stats["merged"]` reports 0."""
    unit = _unit()
    monkeypatch.setattr(
        s4_session, "_investigate_unit_once",
        lambda *_a, **_k: [_dupe_finding("only one")])

    stats: dict = {}
    out = s4_session.investigate_unit(unit, _ctx(), Path("/nonexistent-repo"),
                                      _cfg(), stats=stats)

    assert len(out) == 1
    assert stats["merged"] == 0
    assert COUNTERS.get("s4_unit_key_deduped") == 0


def test_s4_run_console_line_drops_high_confidence_label(monkeypatch, capsys):
    """The console summary used to claim every survivor was a "high-confidence"
    finding even though confidence is a uniform 0.5 default no stage writes --
    meaningless. It must no longer say so, and must disclose a same-key merge
    when one happened."""
    unit = _unit()
    monkeypatch.setattr(
        s4_session, "_investigate_unit_once",
        lambda *_a, **_k: [_dupe_finding("dupe A"), _dupe_finding("dupe B")])

    s4.run([unit], _ctx(), _cfg())

    err = capsys.readouterr().err
    assert "high-confidence" not in err
    assert "1 merged, same site" in err


def test_unit_whose_every_run_fails_still_flips_stage_marker(monkeypatch):
    """A parse failure whose repair ALSO fails raises out of the unit; `run()`
    catches it and logs an UNMARKED record, so the stage closes
    ``completed_with_errors`` — real losses keep flipping the marker."""
    unit = _unit()
    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic",
                        lambda *_a, **_k: "not valid json at all")
    monkeypatch.setattr(s4_session._deepagents, "dispatch_prompt",
                        lambda *_a, **_k: "still not valid json")

    with stage("Step 4 — Deep dive", stage_id="s4"):
        findings, outcomes = s4.run([unit], _ctx(), _cfg())

    assert findings == []
    assert outcomes[unit.id] == "error"
    assert STAGES.snapshot()["s4"]["outcome"] == "completed_with_errors"
    assert errlog.count_for_stage("s4", include_recovered=False) >= 1
