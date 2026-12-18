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

"""S8 as a stage: ranking, report numbering, chains through the real link rules, and the deterministic floor."""
from __future__ import annotations

from types import SimpleNamespace as NS

from vvaharness.models import (
    ContextPackage,
    DroppedFinding,
    FinalReport,
    Finding,
    ScanMetrics,
    Severity,
    VulnClass,
)
from vvaharness.models.scan.findings import NOT_RANKED_NOTE
from vvaharness.models.scan.surface import EntryPoint
from vvaharness.models.vocab import sev_from_band
from vvaharness.pipeline.stages import s8_chain
from vvaharness.pipeline.stages.s8 import outcomes as s8
from vvaharness.util import errlog
from vvaharness.util.counters import COUNTERS


def _finding(line: int, title: str, cwe: str | None = None, *,
             severity: Severity = Severity.MEDIUM, file: str = "app.py", **over) -> Finding:
    return Finding(chunk_id="chunk-01", file=file, line_start=line, line_end=line + 1,
                   vuln_class=VulnClass.OTHER, title=title, cwe=cwe, severity=severity, **over)


def _ctx(repo_root=".", entry_files=("app.py",)) -> ContextPackage:
    return ContextPackage(repo_root=str(repo_root), language="python",
                          entry_points=[EntryPoint(file=f, function="h", kind="network")
                                        for f in entry_files])


class _Cfg:
    step8 = None


def _repo(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n" * 60, encoding="utf-8")
    return tmp_path


def _never(*a, **k):
    raise AssertionError("no chain building with no findings")


def test_sev_from_band_maps_bands():
    assert sev_from_band("Critical") is Severity.CRITICAL
    assert sev_from_band("High") is Severity.HIGH
    assert sev_from_band("Medium") is Severity.MEDIUM
    assert sev_from_band("low") is Severity.LOW
    assert sev_from_band(None) is None
    assert sev_from_band("Unknown") is None
    assert sev_from_band("None") is None


def test_final_severity_prefers_vsvs_then_base_then_the_carried_label():
    assert s8.final_severity(NS(vsvs_rating="Critical", cvss_rating="Medium"),
                             Severity.LOW) is Severity.CRITICAL
    assert s8.final_severity(NS(vsvs_rating=None, cvss_rating="High"),
                             Severity.LOW) is Severity.HIGH
    assert s8.final_severity(NS(vsvs_rating=None, cvss_rating=None),
                             Severity.HIGH) is Severity.HIGH
    assert s8.final_severity(NS(vsvs_rating=None, cvss_rating="Medium"),
                             Severity.HIGH) is Severity.MEDIUM


def test_offensive_rank_orders_p1_first():
    assert s8.offensive_rank(NS(offensive_priority="P1")) == 1
    assert s8.offensive_rank(NS(offensive_priority="P4")) == 4
    assert s8.offensive_rank(NS(offensive_priority=None)) == 9
    assert s8.offensive_rank(NS(offensive_priority="bogus")) == 9


def test_run_no_findings_returns_empty_report(monkeypatch):
    monkeypatch.setattr(s8_chain, "build_report", _never)
    dropped = [DroppedFinding(file="a.c", line=1, vuln_class=VulnClass.OTHER,
                              title="t", chunk_id="c", reason="FALSE_POSITIVE")]
    rep = s8_chain.run([], _ctx(), _Cfg(), dropped=dropped, raw_findings_count=3)
    assert isinstance(rep, FinalReport)
    assert (rep.findings, rep.chains, rep.dropped) == ([], [], dropped)
    assert rep.raw_findings_count == 3
    assert "No findings survived" in rep.summary


def test_zero_coverage_is_not_reported_as_a_clean_result(monkeypatch):
    monkeypatch.setattr(s8_chain, "build_report", _never)
    rep = s8_chain.run([], _ctx(), _Cfg(), metrics=ScanMetrics(total_files_in_scope=0))
    assert rep.degraded is True
    assert "0 files analysed" in rep.summary
    assert "no conclusion can be drawn" in rep.summary
    assert rep.degraded_reason == "scope was empty: 0 files reached analysis"
    assert "DEGRADED" in rep.to_markdown()


def test_no_findings_with_real_coverage_or_no_metrics_stays_clean(monkeypatch):
    monkeypatch.setattr(s8_chain, "build_report", _never)
    for metrics in (ScanMetrics(total_files_in_scope=19, analyzed_files_unique=18), None):
        rep = s8_chain.run([], _ctx(), _Cfg(), metrics=metrics)
        assert rep.degraded is False
        assert rep.summary == "No findings survived adversarial verification."
        assert rep.degraded_reason == ""


def _traversal_to_secret(tmp_path, entry_files=("app.py",)):
    findings = [_finding(10, "Path traversal in download", "CWE-22", severity=Severity.LOW,
                         code_snippet="open(name).read()"),
                _finding(30, "Hardcoded API key", "CWE-798", severity=Severity.HIGH),
                _finding(50, "Verbose banner", "CWE-400", file="other.py")]
    return s8_chain.run(findings, _ctx(_repo(tmp_path), entry_files), _Cfg(),
                        raw_findings_count=3)


def test_findings_are_ranked_by_severity_and_stamped(tmp_path):
    rep = _traversal_to_secret(tmp_path)
    assert [rf.finding.title for rf in rep.findings] == [
        "Hardcoded API key", "Verbose banner", "Path traversal in download"]
    assert [rf.severity for rf in rep.findings] == [Severity.HIGH, Severity.MEDIUM,
                                                    Severity.LOW]
    assert all(rf.finding.severity is rf.severity for rf in rep.findings)
    notes = {rf.finding.title: rf.exploitability_notes for rf in rep.findings}
    assert notes["Verbose banner"] == NOT_RANKED_NOTE
    assert notes["Path traversal in download"] == notes["Hardcoded API key"] == ""
    assert errlog.count_for_stage("s8") == 0


def test_chain_text_cites_the_report_numbering(tmp_path):
    rep = _traversal_to_secret(tmp_path)
    (chain,) = rep.chains
    assert chain.steps == [2, 0]
    assert chain.title == "Path traversal in download → Hardcoded API key"
    (link,) = chain.link_evidence
    assert (link.from_id, link.to_id, link.file, link.line) == ("#3", "#1", "app.py", 30)
    assert link.mechanism.startswith("#3 reads the file that holds the secret #1 commits")
    assert chain.narrative.startswith("Starting at #3, ")
    assert "secret disclosure at #1." in chain.narrative
    assert chain.entry_reachability == "#3 sits in app.py, which declares an entry point"
    assert chain.link_coverage == "1/1" and chain.quality_notes == []
    assert rep.summary == ("3 verified finding(s): 1 high, 1 medium, 1 low. "
                           "1 attack chain(s) link findings into a multi-step path.")
    md = rep.to_markdown()
    assert "- #3 → #1 — #3 reads the file that holds the secret #1 commits" in md
    assert "**Path:** #3 Path traversal in download → #1 Hardcoded API key" in md


def test_a_chain_takes_its_strongest_steps_band(tmp_path):
    (chain,) = _traversal_to_secret(tmp_path).chains
    assert chain.severity is Severity.HIGH
    assert "_Severity aligned" not in chain.narrative


def test_a_chain_with_no_shown_entry_says_so(tmp_path):
    (chain,) = _traversal_to_secret(tmp_path, entry_files=()).chains
    assert chain.narrative.startswith("If an attacker reaches #3")
    assert chain.narrative.endswith("No entry point reaching #3 was shown.")
    assert chain.entry_reachability == ""
    assert COUNTERS.get("s8_chain_no_entry_shown") == 1


def test_chain_preconditions_are_cleaned_and_rendered(tmp_path):
    findings = [_finding(10, "Traversal", "CWE-22", preconditions=[" victim clicks ", "", "a"],
                         code_snippet="open(name).read()"),
                _finding(30, "Key", "CWE-798", preconditions=["victim clicks", "b"])]
    rep = s8_chain.run(findings, _ctx(_repo(tmp_path)), _Cfg())
    (chain,) = rep.chains
    assert chain.preconditions == ["victim clicks", "a"]
    assert "**Requires:** victim clicks, a" in rep.to_markdown()


def test_stage_without_links_ships_no_chains(tmp_path):
    findings = [_finding(10, "A", "CWE-400", file="a.py"), _finding(10, "B", "CWE-400",
                                                                    file="b.py")]
    rep = s8_chain.run(findings, _ctx(tmp_path), _Cfg())
    assert rep.chains == [] and rep.degraded is False
    assert rep.summary == "2 verified finding(s): 2 medium."
    md = rep.to_markdown()
    assert "No exploit chains were identified" in md
    assert "DEGRADED" not in md


def test_dropped_duplicate_canonical_idx_is_remapped(tmp_path):
    findings = [_finding(10, "LOW", severity=Severity.LOW),
                _finding(20, "HIGH", severity=Severity.HIGH)]
    dup = DroppedFinding(file="d.c", line=5, vuln_class=VulnClass.OTHER, title="dup",
                         chunk_id="c", reason="DUPLICATE", canonical_idx=1)
    rep = s8_chain.run(findings, _ctx(tmp_path), _Cfg(), dropped=[dup])
    assert rep.findings[0].finding.title == "HIGH"
    assert rep.dropped[0].canonical_idx == 0


def test_a_failed_build_degrades_to_the_floor_with_severities_restored(monkeypatch, tmp_path):
    findings = [_finding(10, "LOW", severity=Severity.LOW),
                _finding(20, "HIGH", severity=Severity.HIGH)]

    def partial_then_boom(findings, *a):
        findings[0].severity = Severity.CRITICAL
        raise RuntimeError("graph unreadable")

    monkeypatch.setattr(s8_chain, "build_report", partial_then_boom)
    dup = DroppedFinding(file="d.c", line=5, vuln_class=VulnClass.OTHER, title="dup",
                         chunk_id="c", reason="DUPLICATE", canonical_idx=1)
    rep = s8_chain.run(findings, _ctx(tmp_path), _Cfg(), dropped=[dup])
    assert rep.degraded is True
    assert "chain building failed (graph unreadable)" in rep.degraded_reason
    assert [rf.finding.title for rf in rep.findings] == ["HIGH", "LOW"]
    assert findings[0].severity is Severity.LOW
    assert rep.dropped[0].canonical_idx == 0
    assert "verified finding(s)" in rep.summary
