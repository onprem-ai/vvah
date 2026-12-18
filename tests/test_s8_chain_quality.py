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

"""S8's chain gates end to end: the severity lift, the quality notes, near-duplicate disclosure and the knobs."""
from __future__ import annotations

import itertools
import json

from vvaharness.models import (
    Chain,
    FinalReport,
    Finding,
    LinkEvidence,
    RankedFinding,
    Severity,
    VulnClass,
)
from vvaharness.pipeline.stages.s8.outcomes import finish_chains
from vvaharness.util.counters import COUNTERS


def _finding(line: int, title: str, *, cvss: str | None = None,
             control_absence: bool = False) -> Finding:
    return Finding(chunk_id="c1", file="app.py", line_start=line, line_end=line,
                   vuln_class=VulnClass.OTHER, title=title, cvss_rating=cvss,
                   control_absence=control_absence)


def _ranked(*findings: Finding, severity: Severity = Severity.MEDIUM) -> list[RankedFinding]:
    return [RankedFinding(finding=f, severity=severity, exploitability_notes="")
            for f in findings]


def _chain(steps, *, cited: bool = True, severity: Severity = Severity.MEDIUM) -> Chain:
    line = 41 if cited else 999
    links = [LinkEvidence(from_id=f"#{a + 1}", to_id=f"#{b + 1}", mechanism="M.",
                          file="app.py", line=line)
             for a, b in itertools.pairwise(steps)]
    return Chain(title="t", steps=list(steps), severity=severity, link_evidence=links,
                 narrative="boom")


class _Step8:
    chain_quality_checks = True
    chain_dedup = True


class _Cfg:
    def __init__(self, **over):
        self.step8 = _Step8()
        for k, v in over.items():
            setattr(self.step8, k, v)


def _repo(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n" * 60, encoding="utf-8")
    return tmp_path


def _critical_pair():
    return _ranked(_finding(10, "A", cvss="Critical"), _finding(40, "B", cvss="Critical"))


def test_an_unevidenced_link_is_zeroed_and_counted(tmp_path):
    (chain,) = finish_chains([_chain([0, 1], cited=False)], _critical_pair(), _repo(tmp_path),
                             _Cfg())
    assert chain.link_coverage == "0/1"
    assert chain.link_evidence[0].line == 0
    assert COUNTERS.get("s8_chain_link_coverage_short") == 1


def test_a_passive_middle_step_is_annotated(tmp_path):
    ranked = _ranked(_finding(10, "no rate limit", cvss="Critical", control_absence=True),
                     _finding(40, "command injection", cvss="Critical"))
    (chain,) = finish_chains([_chain([0, 1], severity=Severity.LOW)], ranked, _repo(tmp_path),
                             _Cfg())
    assert any("carries forward" in a for a in chain.quality_notes)


def test_a_chain_without_cvss_bands_keeps_its_rating(tmp_path):
    ranked = _ranked(_finding(10, "A"), _finding(40, "B"))
    (chain,) = finish_chains([_chain([0, 1])], ranked, _repo(tmp_path), _Cfg())
    assert chain.severity is Severity.MEDIUM
    assert chain.severity_decision == ""
    assert chain.disclosures == []


def test_quality_checks_off_ships_no_annotations_or_coverage(tmp_path):
    ranked = _ranked(_finding(10, "no rate limit", control_absence=True),
                     _finding(40, "command injection"))
    (chain,) = finish_chains([_chain([0, 1], cited=False)], ranked, _repo(tmp_path),
                             _Cfg(chain_quality_checks=False))
    assert chain.quality_notes == []
    assert chain.link_coverage == ""


def test_a_caller_without_config_gets_the_shipped_defaults(tmp_path):
    (chain,) = finish_chains([_chain([0, 1], cited=False)], _critical_pair(), _repo(tmp_path),
                             None)
    assert chain.link_coverage == "0/1"


def _two_starts_one_sink():
    return _ranked(_finding(10, "entry A"), _finding(20, "entry B"), _finding(40, "sink"))


def test_near_duplicate_chains_are_annotated_by_finding_number(tmp_path):
    chains = finish_chains([_chain([0, 2]), _chain([1, 2])], _two_starts_one_sink(),
                           _repo(tmp_path), _Cfg())
    for chain in chains:
        assert any("finding #3" in a for a in chain.disclosures)
        assert all("finding #3" not in a for a in chain.quality_notes)
    assert COUNTERS.get("s8_chain_near_duplicate") == 1


def test_the_near_duplicate_note_names_first_steps_not_entries(tmp_path):
    chains = finish_chains([_chain([0, 2]), _chain([1, 2])], _two_starts_one_sink(),
                           _repo(tmp_path), _Cfg())
    for chain in chains:
        (note,) = chain.disclosures
        assert "different first step" in note
        assert "entry point" not in note


def test_dedup_off_discloses_no_near_duplicates(tmp_path):
    chains = finish_chains([_chain([0, 2]), _chain([1, 2])], _two_starts_one_sink(),
                           _repo(tmp_path), _Cfg(chain_dedup=False))
    assert [c.disclosures for c in chains] == [[], []]


def test_chains_sort_strongest_first_and_ties_keep_their_order(tmp_path):
    ranked = _two_starts_one_sink()
    chains = finish_chains([_chain([0, 1], severity=Severity.LOW),
                            _chain([0, 2], severity=Severity.HIGH),
                            _chain([1, 2], severity=Severity.LOW)],
                           ranked, _repo(tmp_path), _Cfg(chain_dedup=False))
    assert [c.steps for c in chains] == [[0, 2], [0, 1], [1, 2]]


def test_one_hardening_check_at_many_positions_is_one_quality_note(tmp_path):
    ranked = _ranked(_finding(10, "entry"),
                     _finding(20, "no rate limit", control_absence=True),
                     _finding(30, "no audit log", control_absence=True),
                     _finding(40, "sink"))
    chains = finish_chains([_chain([0, 1, 2, 3])], ranked, _repo(tmp_path), _Cfg())
    (note,) = chains[0].quality_notes
    assert "Step(s) 2, 3" in note
    assert COUNTERS.get("s8_chain_hardening_step") == 2
    report = FinalReport(repo_root=str(tmp_path), findings=ranked, chains=chains, summary="s")
    assert "### Lower-confidence chains" not in report.to_markdown()


def test_disclosures_are_routed_apart_from_failed_checks(tmp_path):
    ranked = _ranked(_finding(10, "entry A", cvss="Critical"),
                     _finding(20, "entry B", cvss="Critical"), _finding(40, "sink"))
    chains = finish_chains([_chain([0, 2], cited=False), _chain([1, 2], cited=False)], ranked,
                           _repo(tmp_path), _Cfg())
    for chain in chains:
        assert len(chain.disclosures) == 1
        assert len(chain.quality_notes) == 1
    md = FinalReport(repo_root=str(tmp_path), findings=ranked, chains=chains,
                     summary="s").to_markdown()
    assert "### Lower-confidence chains" not in md
    assert "with a different first step" in md


def test_no_internal_qa_wording_reaches_the_rendered_report(tmp_path):
    ranked = _critical_pair()
    chains = finish_chains([_chain([0, 1]), _chain([1, 0], cited=False)], ranked,
                           _repo(tmp_path), _Cfg())
    md = FinalReport(repo_root=str(tmp_path), findings=ranked, chains=chains,
                     summary="s").to_markdown()
    for leaked in ("the chaining pass rated", "The chaining pass rates", "Severity lifted to",
                   "below its strongest constituent", "without naming a"):
        assert leaked not in md


def test_structured_fields_survive_the_json_round_trip(tmp_path):
    ranked = _critical_pair()
    chains = finish_chains([_chain([0, 1], cited=False)], ranked, _repo(tmp_path), _Cfg())
    report = FinalReport(repo_root=str(tmp_path), findings=ranked, chains=chains, summary="s")
    (reloaded,) = FinalReport.model_validate(json.loads(report.model_dump_json())).chains
    assert reloaded == chains[0]
