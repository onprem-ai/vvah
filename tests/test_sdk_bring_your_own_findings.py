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

"""Bring-your-own findings: Semgrep findings become the S4 checkpoint a resumed scan reads at S5."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_diffscan_plan import _commit_all, _git_init

from vvaharness import config as config_mod
from vvaharness.models import Finding, Severity, VulnClass
from vvaharness.models.scan.findings import ORIGIN_EXTERNAL
from vvaharness.orchestrator import scan
from vvaharness.orchestrator import store as _store
from vvaharness.orchestrator.checkpoints import load_ckpt, repo_id_for
from vvaharness.plugins.semgrep.findings import (
    MAX_FINDINGS,
    SemgrepFindingsError,
    findings_from_semgrep,
)
from vvaharness.sdk.handoff import HandoffError, inject_findings


def _result(check_id: str, path: str, line: int, cwe: object = None,
            metadata_extra: dict | None = None, **extra: object) -> dict:
    """One semgrep result in the shape `semgrep --json` actually emits."""
    metadata = ({} if cwe is None else {"cwe": cwe}) | (metadata_extra or {})
    return {"check_id": check_id, "path": path, "start": {"line": line},
            "extra": {"message": f"{check_id} fired", "metadata": metadata, **extra}}


def test_a_semgrep_report_becomes_findings() -> None:
    doc = {"results": [_result("py.sqli", "app/db.py", 42, ["CWE-89: SQLi"], severity="ERROR")]}
    findings = findings_from_semgrep(doc)
    assert len(findings) == 1
    assert findings[0].file == "app/db.py"
    assert findings[0].line_start == 42
    assert findings[0].vuln_class is VulnClass.INJECTION
    assert findings[0].cwe == "CWE-89"
    assert findings[0].origin == "semgrep:py.sqli"


@pytest.mark.parametrize(("cwe", "expected"), [
    (["CWE-89"], VulnClass.INJECTION),
    (["CWE-502"], VulnClass.DESERIALIZATION),
    (["CWE-362"], VulnClass.RACE),
    (["CWE-200"], VulnClass.INFO_LEAK),
    (["CWE-306"], VulnClass.LOGIC),
    (["CWE-99999"], VulnClass.OTHER),
    (None, VulnClass.OTHER),
])
def test_cwe_maps_to_a_vuln_class_and_never_drops_the_finding(cwe, expected) -> None:
    """An unmappable CWE must classify as `other`, not vanish; a lost finding is a lost bug."""
    findings = findings_from_semgrep({"results": [_result("r", "a.py", 1, cwe)]})
    assert len(findings) == 1
    assert findings[0].vuln_class is expected


def test_a_result_with_no_location_is_dropped_rather_than_faked() -> None:
    """vvaharness keys findings by file:line, so inventing a location would corrupt dedup."""
    doc = {"results": [{"check_id": "x", "extra": {}},
                       _result("ok", "a.py", 3)]}
    assert [f.origin for f in findings_from_semgrep(doc)] == ["semgrep:ok"]


def test_a_string_cwe_is_accepted_as_well_as_a_list() -> None:
    """Semgrep emits cwe as either a bare string or a list; both must parse."""
    assert findings_from_semgrep(
        {"results": [_result("r", "a.py", 1, "CWE-502: x")]})[0].vuln_class is (
        VulnClass.DESERIALIZATION)


def test_missing_results_key_raises_rather_than_returning_nothing() -> None:
    """Silently returning [] would read as 'the scan was clean'."""
    with pytest.raises(SemgrepFindingsError, match="no 'results' list"):
        findings_from_semgrep({"errors": []})


def test_an_oversized_result_set_is_refused() -> None:
    doc = {"results": [_result(f"r{i}", "a.py", 1) for i in range(MAX_FINDINGS + 1)]}
    with pytest.raises(SemgrepFindingsError, match="MAX_FINDINGS"):
        findings_from_semgrep(doc)


def test_a_report_on_disk_parses(tmp_path: Path) -> None:
    report = tmp_path / "semgrep.json"
    report.write_text(json.dumps({"results": [_result("py.sqli", "a.py", 5, ["CWE-89"])]}))
    assert findings_from_semgrep(report)[0].cwe == "CWE-89"


def test_malformed_json_names_the_file(tmp_path: Path) -> None:
    report = tmp_path / "bad.json"
    report.write_text("{not json")
    with pytest.raises(SemgrepFindingsError, match="cannot read semgrep JSON"):
        findings_from_semgrep(report)


def _findings() -> list[Finding]:
    return findings_from_semgrep({"results": [
        _result("py.sqli", "app/db.py", 42, ["CWE-89"]),
        _result("py.deser", "app/p.py", 7, ["CWE-502"]),
    ]})


def test_injected_findings_lose_their_ids_so_s5_stamps_each_one(tmp_path: Path) -> None:
    """An id from outside names the line it was minted for, and S5 may anchor the finding on
    another line: the checkpoint holds no id, so S5 stamps every finding itself."""
    repo = tmp_path / "app"
    repo.mkdir()
    stale = "vvac1_" + "0" * 32
    handoff = inject_findings(repo, [f.model_copy(update={"content_id": stale, "place_id": stale})
                                     for f in _findings()])

    ckpt_dir = _store.state_root() / "checkpoints" / handoff.repo_id
    loaded = load_ckpt(ckpt_dir, handoff.scan_id, "s4")["findings"]
    assert [(f.content_id, f.place_id) for f in map(Finding.model_validate, loaded)] == [
        ("", ""), ("", "")]


def test_injected_findings_land_in_the_s4_checkpoint_a_resume_reads(tmp_path: Path) -> None:
    """The whole handoff: what inject_findings writes is what scan.py's resume loads at s4."""
    repo = tmp_path / "app"
    repo.mkdir()
    handoff = inject_findings(repo, _findings())
    assert handoff.stage == "s4"
    assert handoff.finding_count == 2
    assert handoff.resume_argv == ("--resume",)
    assert handoff.repo_id == repo_id_for(repo)
    with pytest.warns(DeprecationWarning, match="Handoff.repo_id"):
        assert handoff.run_id == handoff.repo_id

    ckpt_dir = _store.state_root() / "checkpoints" / handoff.repo_id
    loaded = load_ckpt(ckpt_dir, handoff.scan_id, "s4")
    assert loaded is not None
    assert {"findings", "outcomes"} <= set(loaded)
    assert len(loaded["findings"]) == 2
    assert loaded["input_kind"] == "external"
    assert set(loaded["outcomes"].values()) == {"injected"}
    assert {f["file"] if isinstance(f, dict) else f.file
            for f in loaded["findings"]} == {"app/db.py", "app/p.py"}


def test_an_injected_finding_without_an_origin_is_stamped_external(tmp_path: Path) -> None:
    """``""`` also reads as an S4 finding, which a diff scan resolves; an injected one must not."""
    repo = tmp_path / "app"
    repo.mkdir()
    bare = Finding(chunk_id="x", file="app/db.py", line_start=3, line_end=3,
                   vuln_class=VulnClass.INJECTION, title="t", description="d",
                   code_snippet="c", severity=Severity.HIGH)
    assert bare.origin == ""
    handoff = inject_findings(repo, [bare])
    ckpt_dir = _store.state_root() / "checkpoints" / handoff.repo_id
    loaded = load_ckpt(ckpt_dir, handoff.scan_id, "s4")
    assert [f.origin if hasattr(f, "origin") else f["origin"] for f in loaded["findings"]] == [
        ORIGIN_EXTERNAL]
    assert set(loaded["outcomes"]) == {ORIGIN_EXTERNAL}
    assert bare.origin == ""


def test_outcomes_name_the_supplier_so_coverage_is_not_blank(tmp_path: Path) -> None:
    """S4's resume path rebuilds metrics from outcomes; an empty dict reads as zero coverage."""
    repo = tmp_path / "app"
    repo.mkdir()
    handoff = inject_findings(repo, _findings())
    ckpt_dir = _store.state_root() / "checkpoints" / handoff.repo_id
    outcomes = load_ckpt(ckpt_dir, handoff.scan_id, "s4")["outcomes"]
    assert outcomes
    assert all(k.startswith("semgrep:") for k in outcomes)


def test_an_empty_finding_list_is_refused(tmp_path: Path) -> None:
    """Injecting nothing would write a checkpoint that makes a resumed scan report zero findings."""
    repo = tmp_path / "app"
    repo.mkdir()
    with pytest.raises(HandoffError, match="no findings"):
        inject_findings(repo, [])


def test_legacy_handoff_signature_does_not_relabel_real_unit_outcomes():
    from vvaharness.orchestrator.checkpoints import s4_input_kind

    findings = _findings()
    outcomes = dict.fromkeys([finding.origin for finding in findings], "confirmed")
    assert s4_input_kind({"findings": findings, "outcomes": outcomes}) == "external"
    outcomes["unit-1"] = "error"
    assert s4_input_kind({"findings": findings, "outcomes": outcomes}) == "deepdive"
    assert s4_input_kind({"findings": [], "outcomes": {}}) == "deepdive"
    assert s4_input_kind({"findings": findings, "outcomes": outcomes,
                          "input_kind": "deepdive"}) == "deepdive"


def test_a_non_finding_is_refused(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    repo.mkdir()
    with pytest.raises(HandoffError, match="must be a Finding"):
        inject_findings(repo, [{"file": "a.py"}])


def test_a_missing_repo_is_refused(tmp_path: Path) -> None:
    with pytest.raises(HandoffError, match="not a directory"):
        inject_findings(tmp_path / "nope", _findings())


def test_injecting_also_seeds_s2_and_s3_so_discovery_does_not_silently_rerun(tmp_path) -> None:
    """scan_repo gates each stage on its OWN checkpoint, so seeding s4 alone still RUNS s2.

    s2 is agentic. A caller who said "use my findings" and got billed for a threat model has been
    surprised by us, not by the pipeline. Without the seed, s2 runs on every resume."""
    repo = tmp_path / "app"
    repo.mkdir()
    handoff = inject_findings(repo, _findings())
    ckpt_dir = _store.state_root() / "checkpoints" / handoff.repo_id
    assert handoff.skipped == ("s2", "s3")
    for stage_id in handoff.skipped:
        assert load_ckpt(ckpt_dir, handoff.scan_id, stage_id) is not None


def test_skip_discovery_false_leaves_the_real_threat_model_to_run(tmp_path) -> None:
    repo = tmp_path / "app2"
    repo.mkdir()
    handoff = inject_findings(repo, _findings(), skip_discovery=False)
    ckpt_dir = _store.state_root() / "checkpoints" / handoff.repo_id
    assert handoff.skipped == ()
    assert load_ckpt(ckpt_dir, handoff.scan_id, "s2") is None


def test_repo_relative_conversion_is_what_s5_can_actually_resolve(tmp_path) -> None:
    """Semgrep given an absolute target emits absolute paths, and S5 drops every one of them.

    Without conversion, S5 excludes every injected finding, and none reaches verification."""
    root = tmp_path / "app"
    root.mkdir()
    doc = {"results": [_result("py.sqli", f"{root}/db.py", 9, ["CWE-89"])]}
    assert findings_from_semgrep(doc)[0].file == f"{root}/db.py"
    assert findings_from_semgrep(doc, repo=root)[0].file == "db.py"


@pytest.mark.parametrize(("cwe", "expected"), [
    (["CWE-943"], VulnClass.INJECTION),
    (["CWE-117"], VulnClass.INJECTION),
    (["CWE-704"], VulnClass.TYPE_CONFUSION),
    (["CWE-319"], VulnClass.INFO_LEAK),
    (["CWE-798"], VulnClass.INFO_LEAK),
])
def test_a_cwe_that_IS_a_vuln_class_maps_to_it(cwe, expected) -> None:
    """Common Semgrep CWEs map to a class instead of folding to OTHER."""
    assert findings_from_semgrep({"results": [_result("r", "a.py", 1, cwe)]})[0].vuln_class is (
        expected)


@pytest.mark.parametrize("cwe", [["CWE-1333"], ["CWE-601"], ["CWE-327"], ["CWE-384"]])
def test_a_cwe_the_enum_cannot_express_stays_other_and_carries_a_label(cwe) -> None:
    """Forcing ReDoS or open-redirect into logic-flaw asserts a class that is not true.

    s5/collapse.py dedupes on vuln_class, so a wrong class is not cosmetic. VulnClass has no
    entry for these, so vuln_class_label -- which s8/validate.py already reads for coverage --
    is the honest home for the real wording."""
    f = findings_from_semgrep({"results": [_result("r", "a.py", 1, cwe)]})[0]
    assert f.vuln_class is VulnClass.OTHER
    assert f.vuln_class_label


def test_the_label_prefers_the_rules_own_wording_over_the_mitre_name() -> None:
    """Semgrep rule authors name the class themselves; that beats our CWE table."""
    doc = {"results": [_result("r", "a.py", 1, ["CWE-1333"], metadata_extra={
        "vulnerability_class": ["Denial of Service"]})]}
    assert findings_from_semgrep(doc)[0].vuln_class_label == "Denial of Service"


def test_a_mapped_class_carries_no_label_so_the_field_stays_a_signal() -> None:
    """A label on a finding whose class is known would make s8's coverage words double-count."""
    assert findings_from_semgrep(
        {"results": [_result("r", "a.py", 1, ["CWE-89"])]})[0].vuln_class_label == ""


def test_a_diff_scan_refuses_to_resume_injected_findings(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A diff scan reconciles only its own S4 units, so it must not silently drop the handoff."""
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "a.py").write_text("a = 1\n", encoding="utf-8")
    _git_init(repo)
    (repo / "a.py").write_text("a = 2\n", encoding="utf-8")
    _commit_all(repo, "c")
    inject_findings(repo, _findings())

    def no_scan(*args, **kwargs):
        raise AssertionError("the scan must not open")

    monkeypatch.setattr(_store, "start_scan", no_scan)
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    args = SimpleNamespace(resume=True, stop_after="s9", config=str(config_path),
                           auto_step1=False, diff_base="HEAD~1", diff_file=None,
                           diff_reference=None, force_full=False)
    outcome = scan.scan_repo(repo, "app", None, args, config_mod.load(config_path))
    assert outcome.exit_code == 2
