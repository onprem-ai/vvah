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

"""A relent is the only health signal in some runs; it must not render a blank section.

`_render_scan_health`'s early-return guard checked `degraded`, `chunks_failed`,
`errors_by_stage`, `is_hollow()` and `coverage_degraded()` only -- a run whose sole anomaly is
an evidence-gate relent (`*_evidence_gate_rejected_relented`, already in `ScanMetrics`, no DTO
growth) produced no `## Scan Health` section at all.
"""
from __future__ import annotations

from vvaharness.models import Finding, Severity, VulnClass
from vvaharness.models.scan.findings import NOT_RANKED_NOTE, Chain, RankedFinding
from vvaharness.models.scan.metrics import ScanMetrics
from vvaharness.models.scan.report import FinalReport


def _report(tmp_path, **metrics_kwargs) -> FinalReport:
    m = ScanMetrics(**metrics_kwargs)
    return FinalReport(repo_root=str(tmp_path), findings=[], chains=[],
                       raw_findings_count=0, metrics=m, summary="s")


def _finding(title: str) -> Finding:
    return Finding(chunk_id="chunk-01", file="src/app.c", line_start=1, line_end=2,
                   vuln_class=VulnClass.HEAP_OVERFLOW, title=title,
                   description="d", code_snippet="c")


def test_relent_alone_produces_a_scan_health_section(tmp_path):
    rep = _report(tmp_path, s2_evidence_gate_rejected=2,
                  s2_evidence_gate_rejected_relented=1,
                  s2_evidence_gate_rejected_relented_missing_graph=1)
    md = rep.to_markdown()
    assert "## Scan Health" in md
    assert ("S2 threat model proceeded without graph-tool evidence after "
            "2 rejected attempt(s)") in md
    assert "s2_evidence_gate_rejected_relented" in md


def test_each_relented_stage_gets_its_own_bullet(tmp_path):
    rep = _report(tmp_path, s4_evidence_gate_rejected=3,
                  s4_evidence_gate_rejected_relented=1,
                  s4_evidence_gate_rejected_relented_missing_graph=1,
                  s6_evidence_gate_rejected=1,
                  s6_evidence_gate_rejected_relented=1,
                  s6_evidence_gate_rejected_relented_missing_graph=1)
    md = rep.to_markdown()
    assert "S4 deep-dive proceeded without graph-tool evidence after 3 rejected attempt(s)" in md
    assert "S6 verification proceeded without graph-tool evidence after 1 rejected attempt(s)" in md
    assert "S2 threat model" not in md


def test_a_relent_names_the_unfinished_plan_not_graph_evidence(tmp_path):
    """A gate that had its graph call but not a finished plan must not claim missing graph."""
    rep = _report(tmp_path, s2_evidence_gate_rejected=2,
                  s2_evidence_gate_rejected_relented=1,
                  s2_evidence_gate_rejected_relented_missing_plan=1)
    md = rep.to_markdown()
    assert "S2 threat model proceeded without a finished plan after 2 rejected attempt(s)" in md
    assert "graph-tool evidence" not in md


def test_a_relent_lists_every_reason_it_shipped_without(tmp_path):
    rep = _report(tmp_path, s2_evidence_gate_rejected=2,
                  s2_evidence_gate_rejected_relented=1,
                  s2_evidence_gate_rejected_relented_missing_graph=1,
                  s2_evidence_gate_rejected_relented_missing_plan=1)
    assert ("proceeded without graph-tool evidence and a finished plan after 2 rejected"
            in rep.to_markdown())


def test_a_relent_without_reason_counters_names_no_specific_evidence(tmp_path):
    """Metrics from before the per-reason counters still render, without a guessed reason."""
    rep = _report(tmp_path, s2_evidence_gate_rejected=2, s2_evidence_gate_rejected_relented=1)
    md = rep.to_markdown()
    assert "S2 threat model proceeded without the evidence its gate requires after 2" in md
    assert "graph-tool evidence" not in md


def test_a_final_turn_relent_says_the_tools_were_withdrawn_and_shows_the_budget(tmp_path):
    rep = _report(tmp_path, s2_evidence_gate_rejected_relented=1,
                  s2_evidence_gate_rejected_relented_unsatisfiable=1,
                  s2_evidence_gate_rejected_relented_missing_plan=1,
                  s2_model_call_budget_final_turn=1, s2_model_call_budget_evidence_turn=1)
    md = rep.to_markdown()
    assert "S2 threat model proceeded without a finished plan (`" in md
    assert "rejected attempt" not in md
    assert "1 of those came on the model-call budget's final turn" in md
    assert "`s2_evidence_gate_rejected_relented_unsatisfiable`" in md
    assert "forced its final turn 1 time(s) (`s2_model_call_budget_final_turn`)" in md
    assert "granted 1 evidence turn(s)" in md


def test_an_unranked_finding_alone_produces_a_scan_health_section(tmp_path):
    """f0 got a chain-pass entry (ranked); f1 is a non-terminal chain step with no entry (a
    reply defect); f2 is the chain's terminal step with no entry (by design)."""
    findings = [_finding(t) for t in ("A", "B", "C")]
    ranked = [
        RankedFinding(finding=findings[0], severity=Severity.HIGH, exploitability_notes="n0"),
        RankedFinding(finding=findings[1], severity=Severity.HIGH,
                     exploitability_notes=NOT_RANKED_NOTE),
        RankedFinding(finding=findings[2], severity=Severity.HIGH,
                     exploitability_notes=NOT_RANKED_NOTE),
    ]
    chain = Chain(title="A chain", steps=[0, 1, 2], severity=Severity.HIGH, narrative="n")
    m = ScanMetrics()
    rep = FinalReport(repo_root=str(tmp_path), findings=ranked, chains=[chain],
                      raw_findings_count=3, metrics=m, summary="s")
    md = rep.to_markdown()
    assert "## Scan Health" in md
    assert ("S8 ranked 1 of 3 finding(s); 1 omitted by design (no chain role); "
            "1 feed a chain step but got no entry.") in md


def test_findings_off_every_chain_are_healthy_and_add_no_scan_health_bullet(tmp_path):
    findings = [_finding(t) for t in ("A", "B")]
    ranked = [RankedFinding(finding=f, severity=Severity.HIGH, exploitability_notes=NOT_RANKED_NOTE)
              for f in findings]
    rep = FinalReport(repo_root=str(tmp_path), findings=ranked, chains=[],
                      raw_findings_count=2, metrics=ScanMetrics(), summary="s")
    assert "S8 ranked" not in rep.to_markdown()


def test_not_ranked_note_keeps_the_v151_text_unranked_split_matches():
    assert NOT_RANKED_NOTE == ("(no chain role found by the chaining pass; "
                               "severity from the CVSS band)")
