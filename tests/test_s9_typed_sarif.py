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

"""The typed SARIF emitter, the sole SARIF producer.

Spec conformance is guarded by the schema test
(test_sarif_schema_compliance.py); this module pins the behavioral
contract: kept quirks, restored fields, redaction ordering, the
health block, and the s9 routing. (The legacy MD-re-parse emitter that
used to be the byte oracle here was deleted with the
``step9.legacy_md_sarif`` escape hatch.)"""
from __future__ import annotations

import json

from vvaharness.models import (
    DroppedFinding,
    DupLocation,
    FinalReport,
    Finding,
    RankedFinding,
    ScanMetrics,
    Severity,
    Threat,
    ThreatModel,
    VulnClass,
)
from vvaharness.pipeline.stages import s9_sarif
from vvaharness.pipeline.stages.s9.health import scan_health
from vvaharness.pipeline.stages.s9.typed_sarif import (
    CONTENT_FINGERPRINT_KEY,
    FINGERPRINT_KEY,
    build_sarif,
    write_sarif,
)
from vvaharness.report.appcontext import AppInfo, vsvs_score
from vvaharness.report.cwe import cwe_name
from vvaharness.util.counters import COUNTERS

_VEC = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_APP = AppInfo(id="APP-1", name="payments", externally_facing=True,
               pci_scoped=True, source="application")


def _full_finding(**over) -> Finding:
    """Every emission-relevant surface populated."""
    # The DTO's vsvs fields mirror what pipeline._enrich_findings stamps: the
    # deterministic recompute from (vector, app).
    v = vsvs_score(_VEC, _APP)
    fields = dict(
        title="SQLi in login", file="app/db.py", line_start=42, line_end=44,
        vuln_class="injection", severity=Severity.CRITICAL, cwe="CWE-89",
        impact="Data exfiltration.", description="User input reaches execute().",
        exploit_scenario="POST crafted payload.",
        preconditions=["network access"],
        recommendation="Parameterize the query.",
        code_snippet="cur.execute(q)",
        source_ref="app/web.py:11", sink_ref="app/db.py:42",
        duplicates=[
            DupLocation(file="app/admin.py", line_start=77, line_end=79,
                        vuln_class="injection", title="SQLi in admin",
                        sink_ref="app/admin.py:78", reasoning="same root cause"),
            DupLocation(file="app/report.py", line_start=12,
                        vuln_class="injection"),
        ],
        backfilled_refs=["sink_ref"],
        case_id="vvaf1_0123456789abcdef0123456789abcdef",
        exploitability_notes="",
        verdict="TRUE_POSITIVE", verdict_confidence=9, verdict_reason="reachable",
        cvss_vector=_VEC, cvss_score=9.8, cvss_rating="Critical",
        vsvs_vector=v.vector, vsvs_score=v.score, vsvs_rating=v.rating,
        offensive_priority="P1", offensive_reason="unauthenticated endpoint",
    )
    fields.update(over)
    return Finding(**fields)


def _bare_finding(**over) -> Finding:
    """No CWE resolvable, no CVSS vector — the fallback paths."""
    fields = dict(
        title="Odd logging", file="app/log.py", line_start=7,
        vuln_class="other", severity=Severity.INFO,
        description="Writes secrets to stdout.", code_snippet="print(x)",
        case_id="vvaf1_fedcba9876543210fedcba9876543210",
    )
    fields.update(over)
    return Finding(**fields)


def _report(findings: list[tuple[Finding, Severity]], **over) -> FinalReport:
    fields = dict(
        repo_root="/w/repo", repo_name="repo", summary="Two issues found.",
        chains=[], raw_findings_count=len(findings),
        findings=[RankedFinding(finding=f, severity=sev,
                                exploitability_notes="reachable from the API")
                  for f, sev in findings],
    )
    fields.update(over)
    return FinalReport(**fields)


def _result(doc: dict, i: int = 0) -> dict:
    return doc["runs"][0]["results"][i]


def _cfg(duplicate_result_guard: bool = True, posture_channel: bool = True):
    """The two emission knobs, shaped like the loaded Config tree."""
    from types import SimpleNamespace
    return SimpleNamespace(
        step9=SimpleNamespace(duplicate_result_guard=duplicate_result_guard),
        output=SimpleNamespace(posture_channel=posture_channel),
    )


# ── kept quirks (legacy-compatibility contract) ──────────────────────────────

def test_no_vector_finding_keeps_the_not_computed_line_in_description():
    doc = build_sarif(_report([(_bare_finding(), Severity.INFO)]), None, None)
    assert "**CVSS 3.1:** _not computed_" in _result(doc)["properties"]["description"]


def test_rule_id_is_the_renderers_class_label():
    doc = build_sarif(_report([(_full_finding(), Severity.CRITICAL),
                               (_bare_finding(), Severity.INFO)]),
                      None, None)
    results = doc["runs"][0]["results"]
    assert results[0]["ruleId"].startswith("CWE-89: ")
    assert results[1]["ruleId"] == "other"     # no CWE resolves for "other"
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == [results[0]["ruleId"], "other"]


def test_rule_properties_carry_the_cwe_tag_and_a_severity_github_reads():
    """GitHub code scanning reads rule-level tags and security-severity, not the result-level copy."""
    doc = build_sarif(_report([
        (_bare_finding(cwe="CWE-79", vuln_class="injection"), Severity.HIGH),
    ]), None, None)
    rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["properties"]["tags"] == ["security", "external/cwe/cwe-79"]
    assert isinstance(rule["properties"]["security-severity"], str)


def test_widened_cwe_vocabulary_names_a_previously_bare_ruleid():
    """Widening `report.cwe.CWE_NAMES` names CWE ids that used to fall back to
    the bare `CWE-NNN` shape everywhere a name would appear: `ruleId`, the rule
    catalog's `shortDescription`, and the CWE taxonomy's `name`/
    `shortDescription`/`helpUri` — all three read through `cwe_name()`, so
    widening the dict alone widens all three with no separate SARIF-shape
    change. This is the accepted, one-time ruleId-shift cost `_class_label`'s
    docstring documents: a finding that used to ship bare `CWE-88` now ships
    `CWE-88: <name>`, closing any open alert keyed on the old bare ruleId."""
    assert cwe_name("CWE-88") == (
        "Improper Neutralization of Argument Delimiters in a Command "
        "('Argument Injection')"
    )
    doc = build_sarif(_report([
        (_bare_finding(cwe="CWE-88", vuln_class="injection"), Severity.HIGH),
        (_bare_finding(cwe="CWE-256", vuln_class="other",
                       case_id="vvaf1_1111111111111111111111111111111a"),
         Severity.MEDIUM),
        (_bare_finding(cwe="CWE-1004", vuln_class="other",
                       case_id="vvaf1_1111111111111111111111111111111b"),
         Severity.LOW),
    ]), None, None)
    results = doc["runs"][0]["results"]
    rules_by_id = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    taxa_by_id = {t["id"]: t for t in doc["runs"][0]["taxonomies"][0]["taxa"]}

    for result, cwe_id in zip(results, ("CWE-88", "CWE-256", "CWE-1004")):
        name = cwe_name(cwe_id)
        assert name, f"{cwe_id} must resolve to a MITRE name"
        rule_id = f"{cwe_id}: {name}"
        assert result["ruleId"] == rule_id
        assert rules_by_id[rule_id]["shortDescription"]["text"] == name
        taxon = taxa_by_id[cwe_id]
        assert taxon["name"] == name
        assert taxon["shortDescription"]["text"] == name
        n = cwe_id.split("-")[-1]
        assert taxon["helpUri"] == f"https://cwe.mitre.org/data/definitions/{n}.html"


def test_dedup_count_is_the_last_legacy_property():
    props = _result(build_sarif(
        _report([(_full_finding(), Severity.CRITICAL)]), None, None))["properties"]
    keys = list(props)
    assert keys.index("dedupRelatedLocationCount") == keys.index("description") + 1


def test_description_truncates_at_4000_chars():
    doc = build_sarif(_report([(_bare_finding(description="D" * 6000),
                                Severity.INFO)]), None, None)
    desc = _result(doc)["properties"]["description"]
    assert len(desc) == 4001 and desc.endswith("…")


def test_ev_block_stays_out_of_description_and_props():
    f = _full_finding(ev_status="CONFIRMED", ev_evidence="reflected the marker",
                      ev_confidence_score=9, ev_method="agent-judged",
                      ev_confidence="high", ev_repro="GET /x?id=1",
                      ev_curl="curl -i 'http://x/1'")
    doc = build_sarif(_report([(f, Severity.CRITICAL)]), "APP-1", _APP)
    desc = _result(doc)["properties"]["description"]
    assert "**Exploit Verification:**" not in desc
    assert "reflected the marker" not in desc
    assert not any(k.lower().startswith("ev") for k in _result(doc)["properties"])


# ── redaction ordering (leak regressions) ────────────────────────────────────

def test_redaction_precedes_the_4000_char_cut():
    """A secret straddling the truncation boundary must already be masked —
    cutting first bisects the key so no pattern matches the fragment."""
    key = ("-----BEGIN RSA PRIVATE KEY-----\n"
           + "MIIEowIBAAKCAQEA" + "A" * 800 + "\n"
           + "-----END RSA PRIVATE KEY-----")
    f = _bare_finding(description="x" * 3700, code_snippet=key)
    doc = build_sarif(_report([(f, Severity.INFO)]), None, None)
    desc = _result(doc)["properties"]["description"]
    assert "PRIVATE KEY-----" not in desc
    assert "[REDACTED-PRIVATE-KEY]" in desc


def test_secret_mask_shifts_the_truncation_window():
    """Masking happens before the cut, so the shorter placeholder pulls extra
    tail characters into the 4000-char window."""
    f = _bare_finding(description="AKIA" + "A" * 16 + " leaked. " + "y" * 6000)
    doc = build_sarif(_report([(f, Severity.INFO)]), None, None)
    desc = _result(doc)["properties"]["description"]
    assert "[REDACTED-AWS-KEY]" in desc and "AKIA" not in desc
    assert len(desc) == 4001


# ── parser-interaction pins ──────────────────────────────────────────────────

def test_lookalike_lines_do_not_override_dto_props():
    """A look-alike inside a fenced snippet is verbatim description content;
    properties always come from the DTO."""
    f = _full_finding(code_snippet="retries: 3\nconfidence: 0.9",
                      recommendation="Also at: `utils/helper.py:88`\nFix it.")
    props = _result(build_sarif(_report([(f, Severity.CRITICAL)]),
                                "APP-1", _APP))["properties"]
    assert props["dedupRelatedLocationCount"] == 2       # the DTO value, real duplicates only
    assert "confidence: 0.9" in props["description"]     # fenced → verbatim


def test_fenced_finding_header_cannot_split_a_finding():
    f = _full_finding(
        code_snippet="2024.01.01 [CRITICAL] auth failed for admin\nraise")
    results = build_sarif(_report([(f, Severity.CRITICAL)]),
                          None, None)["runs"][0]["results"]
    assert len(results) == 1
    desc = results[0]["properties"]["description"]
    assert "[CRITICAL] auth failed" in desc
    assert "Parameterize the query." in desc     # text AFTER the snippet survives


def test_fenced_boundary_prose_cannot_truncate_the_parse():
    f = _full_finding(code_snippet="Dropped Findings cache follows\nx = 1")
    results = build_sarif(_report([(f, Severity.CRITICAL),
                                   (_bare_finding(), Severity.INFO)]),
                          None, None)["runs"][0]["results"]
    assert len(results) == 2
    assert "Parameterize the query." in results[0]["properties"]["description"]


def test_malformed_cwe_degrades_instead_of_crashing():
    doc = build_sarif(
        _report([(_full_finding(cwe="CWE-XYZ"), Severity.CRITICAL),
                 (_bare_finding(cwe="CWE79", vuln_class="injection"),
                  Severity.INFO)]),
        None, None)
    results = doc["runs"][0]["results"]
    assert results[0]["properties"]["cweId"] == "CWE-74"   # class fallback
    assert results[1]["properties"]["cweId"] == "CWE-79"   # canonicalized


def test_empty_title_finding_keeps_its_full_narrative():
    # The legacy parser's section-heading regex needed a non-empty title and
    # would have lost the whole narrative (a bare-description fallback papered
    # over it). Provenance tagging is structural: the description survives a
    # degenerate title untouched.
    f = _bare_finding(title="", description="SQLi via the id parameter.")
    doc = build_sarif(_report([(f, Severity.INFO)]), None, None)
    desc = _result(doc)["properties"]["description"]
    assert "SQLi via the id parameter." in desc
    assert "#### Description" in desc


# ── restored fields ──────────────────────────────────────────────────────────

def test_case_id_is_stamped_inline_under_the_stable_key():
    # The literal IS the cross-artifact contract — pin it.
    assert FINGERPRINT_KEY == "vvaFindingId/v1"
    doc = build_sarif(_report([(_full_finding(), Severity.CRITICAL)]), None, None)
    assert _result(doc)["partialFingerprints"] == {
        FINGERPRINT_KEY: "vvaf1_0123456789abcdef0123456789abcdef"}


def test_the_content_id_is_a_second_fingerprint():
    assert CONTENT_FINGERPRINT_KEY == "vvaContentId/v1"
    content_id = "vvac1_" + "c" * 32
    finding = _full_finding().model_copy(update={"content_id": content_id})
    doc = build_sarif(_report([(finding, Severity.CRITICAL)]), None, None)
    assert _result(doc)["partialFingerprints"] == {
        FINGERPRINT_KEY: "vvaf1_0123456789abcdef0123456789abcdef",
        CONTENT_FINGERPRINT_KEY: content_id}


def test_refs_become_a_role_annotated_code_flow():
    result = _result(build_sarif(_report([(_full_finding(), Severity.CRITICAL)]),
                                 None, None))
    steps = result["codeFlows"][0]["threadFlows"][0]["locations"]
    roles = {(s["location"].get("properties") or {}).get("role"): s["location"]
             for s in steps}
    src, snk = roles["source"], roles["sink"]
    assert src["physicalLocation"]["artifactLocation"]["uri"] == "app/web.py"
    assert src["physicalLocation"]["region"]["startLine"] == 11
    assert snk["physicalLocation"]["artifactLocation"]["uri"] == "app/db.py"
    assert snk["physicalLocation"]["region"]["startLine"] == 42
    assert all(s["importance"] == "essential" for s in steps)
    related = result["relatedLocations"]
    assert related[0]["physicalLocation"]["artifactLocation"]["uri"] == "app/admin.py"
    assert not [rl for rl in related if (rl.get("properties") or {}).get("role")]


def test_a_related_location_that_ends_above_its_start_has_no_end_line():
    finding = _bare_finding(duplicates=[DupLocation(file="app/log.py", line_start=60, line_end=55,
                                                    vuln_class=VulnClass.OTHER)])
    doc = build_sarif(_report([(finding, Severity.LOW)]), None, None)
    assert _result(doc)["relatedLocations"][0]["physicalLocation"]["region"] == {"startLine": 60}


def test_duplicate_locations_carry_their_metadata():
    doc = build_sarif(_report([(_full_finding(), Severity.CRITICAL)]), None, None)
    related = _result(doc)["relatedLocations"]
    assert related[0]["properties"] == {
        "title": "SQLi in admin", "vulnClass": "injection",
        "sinkRef": "app/admin.py:78"}
    assert related[1]["properties"] == {"vulnClass": "injection"}
    assert related[0]["physicalLocation"]["region"] == {"startLine": 77, "endLine": 79}
    assert related[1]["physicalLocation"]["region"] == {"startLine": 12}


def test_uri_is_the_verbatim_path_not_the_md_mangled_one():
    doc = build_sarif(_report([(_bare_finding(file="app/we`ird|.py"),
                                Severity.INFO)]), None, None)
    assert (_result(doc)["locations"][0]["physicalLocation"]
            ["artifactLocation"]["uri"]) == "app/we`ird|.py"


def test_backfilled_refs_recorded_as_provenance():
    doc = build_sarif(_report([(_full_finding(), Severity.CRITICAL)]), None, None)
    assert _result(doc)["properties"]["backfilledRefs"] == ["sink_ref"]


# ── run identity ─────────────────────────────────────────────────────────────

def test_identity_read_from_app_profile_when_args_absent():
    from vvaharness.models.scan.inputs import AppProfile
    report = _report([(_bare_finding(), Severity.INFO)],
                     app_profile=AppProfile(application_id="APP-9",
                                            name="ledger", source="application"))
    props = build_sarif(report, None, None)["runs"][0]["properties"]
    assert props["applicationId"] == "APP-9"
    assert props["applicationName"] == "ledger"
    assert props["cmdbSource"] == "application"


def test_identity_resolves_atomically_profile_first():
    from vvaharness.models.scan.inputs import AppProfile
    other = AppInfo(id="APP-2", name="other-app", externally_facing=False,
                    pci_scoped=False, source="cmdb")
    report = _report([(_bare_finding(), Severity.INFO)],
                     app_profile=AppProfile(application_id="APP-9",
                                            name="ledger", source="application"))
    props = build_sarif(report, "APP-2", other)["runs"][0]["properties"]
    assert props["applicationId"] == "APP-9"
    assert props["applicationName"] == "ledger"
    assert props["cmdbSource"] == "application"


# ── the scan-health contract ─────────────────────────────────────────────

def test_clean_run_health_block():
    doc = build_sarif(_report([(_full_finding(), Severity.CRITICAL)]), None, None)
    run = doc["runs"][0]
    assert run["invocations"] == [{"executionSuccessful": True}]
    assert run["properties"]["enrichmentUnavailable"] is False
    assert "scanDegraded" not in run["properties"]
    assert "unrankedFallback" not in run["properties"]


def test_degraded_run_health_block_carries_the_actual_reason():
    report = _report(
        [(_full_finding(), Severity.CRITICAL)],
        degraded=True,
        enrichment_unavailable=True,
        degraded_reason="chain building unavailable: provider down",
        metrics=ScanMetrics(total_files_in_scope=12, chunks_failed=2,
                            errors_by_stage={"s4": 3, "s2": 1}),
    )
    run = build_sarif(report, None, None)["runs"][0]
    notes = [n["message"]["text"]
             for n in run["invocations"][0]["toolExecutionNotifications"]]
    assert notes == [
        "s2: 1 non-fatal error(s) logged",
        "s4: 3 non-fatal error(s) logged",
        "2 deep-dive unit(s) failed or timed out; their findings are absent",
        "chain building unavailable: provider down",
    ]
    # Degradation means enrichment was unavailable — NOT execution failure:
    # a report that reached S9 executed successfully unless scope was empty.
    assert run["invocations"][0]["executionSuccessful"] is True
    assert run["properties"]["enrichmentUnavailable"] is True


def test_empty_scope_is_the_only_execution_failure():
    report = _report([], degraded=True, enrichment_unavailable=True,
                     degraded_reason="scope was empty: 0 files reached analysis",
                     metrics=ScanMetrics(total_files_in_scope=0))
    run = build_sarif(report, None, None)["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False
    assert run["properties"]["enrichmentUnavailable"] is True


def test_empty_findings_report():
    doc = build_sarif(_report([]), None, None)
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["rules"] == []
    assert doc["runs"][0]["invocations"] == [{"executionSuccessful": True}]


# ── numeric/fallback pins (ported from the deleted legacy-emitter tests) ────

def test_rank_is_the_cvss_score_scaled_into_0_100():
    doc = build_sarif(_report([(_full_finding(), Severity.CRITICAL),
                               (_bare_finding(), Severity.INFO)]), None, None)
    results = doc["runs"][0]["results"]
    assert results[0]["rank"] == 98.0          # 9.8 × 10, never > 100
    assert 0.0 <= results[0]["rank"] <= 100.0
    assert "rank" not in results[1]            # no vector → no rank


def test_security_severity_falls_back_by_severity_band():
    doc = build_sarif(_report([(_bare_finding(), Severity.HIGH)]), None, None)
    props = _result(doc)["properties"]
    assert props["security-severity"] == "7.0"
    assert props["cvssRating"] == "High"       # rated from the fallback number


def test_sarif_level_mapping():
    doc = build_sarif(
        _report([(_full_finding(), Severity.CRITICAL),
                 (_bare_finding(title="m"), Severity.MEDIUM),
                 (_bare_finding(title="l"), Severity.LOW),
                 (_bare_finding(title="i"), Severity.INFO)]), None, None)
    assert [r["level"] for r in doc["runs"][0]["results"]] == [
        "error", "warning", "note", "note"]


def test_region_defaults_uri_when_file_missing():
    doc = build_sarif(_report([(_bare_finding(file=""), Severity.INFO)]),
                      None, None)
    loc = _result(doc)["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "unknown"
    assert loc["region"]["startLine"] == 7


def test_cwe_backfilled_from_vuln_class_when_token_absent():
    doc = build_sarif(_report([(_full_finding(cwe=None), Severity.CRITICAL)]),
                      None, None)
    props = _result(doc)["properties"]
    assert props["cweId"] == "CWE-74"          # injection class fallback
    doc2 = build_sarif(_report([(_bare_finding(), Severity.INFO)]), None, None)
    assert "cweId" not in _result(doc2)["properties"]   # "other" resolves none


# ── routing + write path ─────────────────────────────────────────────────────

def test_s9_run_writes_the_typed_document(tmp_path):
    report = _report([(_full_finding(), Severity.CRITICAL)])
    sarif = tmp_path / "r.sarif"
    out = s9_sarif.run(report, sarif, application_id="APP-1", app_info=_APP)
    assert out == sarif
    doc = json.loads(sarif.read_text(encoding="utf-8"))
    assert doc["runs"][0]["results"][0]["partialFingerprints"][FINGERPRINT_KEY]
    assert doc["runs"][0]["properties"]["enrichmentUnavailable"] is False


def test_write_sarif_redacts_and_ends_with_newline(tmp_path):
    f = _bare_finding(description="card 4111 1111 1111 1111 in logs")
    report = _report([(f, Severity.INFO)])
    out = write_sarif(report, tmp_path / "r.sarif", None, None)
    text = out.read_text(encoding="utf-8")
    assert text.endswith("}\n")
    assert "4111 1111 1111 1111" not in text


# ── the exact-duplicate emit guard (step9.duplicate_result_guard) ───────────
# Emit-only hygiene: byte-identical rows vanish from SARIF while findings.json
# and dropped[] keep the full audit trail. The row that ships is the STRONGEST
# twin — severity, then confidence, then report order.

def _twin(case_suffix: str, **over) -> Finding:
    fields = dict(
        title="Session cookie configured without flags",
        file="pkg/settings.py", line_start=6, cwe="CWE-614",
        description="Cookie set without Secure/HttpOnly.",
        case_id="vvaf1_" + case_suffix * 32,
    )
    fields.update(over)
    return _bare_finding(**fields)


def test_the_strongest_twin_is_the_row_that_ships():
    """Severity is not in the guard's key, so first-wins could keep the LOW twin
    of a CRITICAL/LOW pair — one result at `level: note` with
    `security-severity: 0.1`, the CRITICAL surviving only as an alias id. A
    code-scanning gate that fails on `error` then passes a CRITICAL finding."""
    doc = build_sarif(_report([(_twin("a"), Severity.LOW),
                               (_twin("b"), Severity.CRITICAL)]), None, None)
    (result,) = doc["runs"][0]["results"]
    assert result["level"] == "error"
    assert result["properties"]["security-severity"] == "9.0"
    assert result["partialFingerprints"] == {
        FINGERPRINT_KEY: "vvaf1_" + "b" * 32}
    # the demoted twin is still joinable, as an alias on the row that shipped
    assert result["properties"]["aliasFindingIds"] == ["vvaf1_" + "a" * 32]
    assert COUNTERS.get("s9_sarif_dup_result_suppressed") == 1


def test_exact_duplicate_result_suppressed_first_wins():
    doc = build_sarif(_report([(_twin("a"), Severity.MEDIUM),
                               (_twin("b"), Severity.MEDIUM)]), None, None)
    results = doc["runs"][0]["results"]
    assert len(results) == 1
    # the FIRST twin's identity survives
    assert results[0]["partialFingerprints"] == {
        FINGERPRINT_KEY: "vvaf1_" + "a" * 32}
    assert COUNTERS.get("s9_sarif_dup_result_suppressed") == 1


def test_same_site_different_cwe_is_not_a_duplicate_result():
    doc = build_sarif(_report([(_twin("a"), Severity.MEDIUM),
                               (_twin("b", cwe="CWE-1275"), Severity.MEDIUM)]),
                      None, None)
    assert len(doc["runs"][0]["results"]) == 2
    assert COUNTERS.get("s9_sarif_dup_result_suppressed") == 0


def test_posture_twin_never_absorbs_the_main_channel_defect():
    """Channel is in the guard's key: a CRITICAL application defect folding
    into its posture twin would ship the defect stamped `channel: posture` —
    which remediation and CI gates skip by default — with the CRITICAL case
    surviving only as an alias id."""
    doc = build_sarif(_report([(_twin("a"), Severity.CRITICAL),
                               (_twin("b", channel="posture"), Severity.LOW)]),
                      None, None)
    results = doc["runs"][0]["results"]
    assert len(results) == 2
    assert [r["properties"]["channel"] for r in results] == ["main", "posture"]
    assert COUNTERS.get("s9_sarif_dup_result_suppressed") == 0


def test_detector_and_deep_dive_rows_are_not_twins():
    """Origin is in the guard's key: same coordinates, different provenance."""
    doc = build_sarif(_report([(_twin("a", origin="detector"), Severity.MEDIUM),
                               (_twin("b"), Severity.MEDIUM)]), None, None)
    assert len(doc["runs"][0]["results"]) == 2
    assert COUNTERS.get("s9_sarif_dup_result_suppressed") == 0


def test_suppressed_twin_contributes_no_rule_or_taxon():
    # The skip happens BEFORE the rules/taxa bookkeeping, so a suppressed
    # twin cannot widen the rule catalog or the CWE taxonomy.
    doc = build_sarif(_report([(_twin("a"), Severity.MEDIUM),
                               (_twin("b"), Severity.MEDIUM)]), None, None)
    assert len(doc["runs"][0]["tool"]["driver"]["rules"]) == 1
    assert len(doc["runs"][0]["taxonomies"][0]["taxa"]) == 1


def _dedup_related(result: dict) -> list[dict]:
    """The dedup relatedLocations only (role-annotated refs excluded)."""
    return [rl for rl in result.get("relatedLocations", [])
            if (rl.get("properties") or {}).get("role") not in ("source", "sink")]


def test_dup_location_echoing_the_primary_is_suppressed():
    f = _bare_finding(
        file="svc/db.py", line_start=5,
        duplicates=[
            DupLocation(file="svc/db.py", line_start=5, line_end=12,
                        vuln_class="other"),
            DupLocation(file="svc/db.py", line_start=20, line_end=32,
                        vuln_class="other"),
            DupLocation(file="svc/db.py", line_start=20, line_end=28,
                        vuln_class="other"),
        ])
    result = _result(build_sarif(_report([(f, Severity.INFO)]), None, None))
    dups = _dedup_related(result)
    assert [d["physicalLocation"]["region"]["startLine"] for d in dups] == [20]
    # the count is the POST-suppression emitted count
    assert result["properties"]["dedupRelatedLocationCount"] == 1
    # One echo of the primary anchor, one repeat of an already-emitted dup
    # site: both land on the report-wide dup-site key.
    assert COUNTERS.get("s9_sarif_dup_site_deduped") == 2


def test_all_dup_locations_suppressed_omits_the_count_key():
    f = _bare_finding(
        file="svc/db.py", line_start=5,
        duplicates=[DupLocation(file="svc/db.py", line_start=5,
                                vuln_class="other")])
    result = _result(build_sarif(_report([(f, Severity.INFO)]), None, None))
    assert _dedup_related(result) == []
    assert "dedupRelatedLocationCount" not in result["properties"]


def test_role_annotated_refs_stay_out_of_related_locations():
    f = _bare_finding(source_ref="app/log.py:7", sink_ref="app/log.py:7")
    result = _result(build_sarif(_report([(f, Severity.INFO)]), None, None))
    steps = result["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [(s["location"]["properties"] or {}).get("role") for s in steps] == [
        "source", "sink"]
    assert "relatedLocations" not in result


# ── report-wide duplicate-site suppression (the s7 retention's emit half) ───

def _sink_finding(file: str, line: int, cwe: str = "CWE-89", **over) -> Finding:
    fields = dict(title=f"Injection at {file}", file=file, line_start=line,
                  vuln_class="injection", cwe=cwe,
                  description="Tainted value reaches the sink.")
    fields.update(over)
    return _bare_finding(**fields)


def test_dup_site_colliding_with_any_primary_is_suppressed():
    # Primaries seed the seen-set up front, so the collision suppresses even
    # though the carrying result is emitted BEFORE the colliding primary.
    a = _sink_finding("app/a.py", 3, duplicates=[
        DupLocation(file="app/x.py", line_start=10, vuln_class="injection")])
    b = _sink_finding("app/x.py", 10)
    doc = build_sarif(_report([(a, Severity.HIGH), (b, Severity.HIGH)]),
                      None, None)
    assert _dedup_related(_result(doc, 0)) == []
    assert "dedupRelatedLocationCount" not in _result(doc, 0)["properties"]
    assert COUNTERS.get("s9_sarif_dup_site_deduped") == 1


def test_dup_site_same_coordinates_different_cwe_is_kept():
    a = _sink_finding("app/a.py", 3, duplicates=[
        DupLocation(file="app/x.py", line_start=10, vuln_class="injection")])
    b = _sink_finding("app/x.py", 10, cwe="CWE-78")
    doc = build_sarif(_report([(a, Severity.HIGH), (b, Severity.HIGH)]),
                      None, None)
    assert len(_dedup_related(_result(doc, 0))) == 1
    assert COUNTERS.get("s9_sarif_dup_site_deduped") == 0


def test_dup_sites_deduped_across_findings_first_emission_wins():
    dup = dict(file="app/y.py", line_start=33, vuln_class="injection")
    a = _sink_finding("app/a.py", 3, duplicates=[DupLocation(**dup)])
    b = _sink_finding("app/b.py", 8, duplicates=[DupLocation(**dup)])
    doc = build_sarif(_report([(a, Severity.HIGH), (b, Severity.HIGH)]),
                      None, None)
    assert len(_dedup_related(_result(doc, 0))) == 1
    assert _dedup_related(_result(doc, 1)) == []
    assert COUNTERS.get("s9_sarif_dup_site_deduped") == 1


def test_batch_prefix_reaches_dup_locations_at_the_producer():
    """Batch mode (--group-by-app) prefixes paths at the PRODUCER
    (`_enrich_findings`), and the prefix must reach DupLocation paths and refs
    too — a prefixed primary beside an unprefixed dup spelled the two sides of
    every s9 dup-site key differently, silently disabling both guards."""
    from vvaharness.orchestrator.enrich_findings import _enrich_findings
    f = _sink_finding("svc/db.py", 5, duplicates=[
        DupLocation(file="svc/db.py", line_start=5, vuln_class="injection",
                    sink_ref="svc/db.py:5"),
        DupLocation(file="svc/db.py", line_start=91, vuln_class="injection")])
    _enrich_findings([f], None, path_prefix="repo")
    assert f.file == "repo/svc/db.py"
    assert [d.file for d in f.duplicates] == ["repo/svc/db.py"] * 2
    assert f.duplicates[0].sink_ref == "repo/svc/db.py:5"
    doc = build_sarif(_report([(f, Severity.MEDIUM)]), None, None)
    result = _result(doc)
    # the primary-echoing dup is suppressed; the distinct site survives with
    # the batch-layout URI
    dups = _dedup_related(result)
    assert [d["physicalLocation"]["artifactLocation"]["uri"] for d in dups] \
        == ["repo/svc/db.py"]
    assert result["properties"]["dedupRelatedLocationCount"] == 1
    assert COUNTERS.get("s9_sarif_dup_site_deduped") == 1


def test_batch_prefixed_sibling_primary_also_suppresses_a_dup_site():
    """The report-wide leg of the same key: a dup restating ANOTHER finding's
    anchor is just as uninformative as one restating its own — and after the
    producer-side prefix both spellings already match."""
    from vvaharness.orchestrator.enrich_findings import _enrich_findings
    a = _sink_finding("svc/a.py", 3, duplicates=[
        DupLocation(file="svc/b.py", line_start=8, vuln_class="injection")])
    b = _sink_finding("svc/b.py", 8)
    _enrich_findings([a, b], None, path_prefix="repo")
    doc = build_sarif(_report([(a, Severity.HIGH), (b, Severity.HIGH)]),
                      None, None)
    assert _dedup_related(_result(doc, 0)) == []
    assert COUNTERS.get("s9_sarif_dup_site_deduped") == 1


def test_root_level_file_never_folds_onto_a_nested_namesake():
    """No path-spelling heuristics in s9: a dup at root-level ``utils.py`` and
    a primary at ``app/utils.py`` are DIFFERENT files, and the dup (a
    legitimate extra call site) must ship. The deleted alias map folded any
    path onto "itself plus one leading component" with no batch gate, so this
    cross-file collision suppressed real call sites in every non-batch scan."""
    a = _sink_finding("app/utils.py", 10)
    b = _sink_finding("svc/db.py", 5, duplicates=[
        DupLocation(file="utils.py", line_start=10, vuln_class="injection")])
    doc = build_sarif(_report([(a, Severity.HIGH), (b, Severity.HIGH)]),
                      None, None)
    dups = _dedup_related(_result(doc, 1))
    assert [d["physicalLocation"]["artifactLocation"]["uri"] for d in dups] \
        == ["utils.py"]
    assert COUNTERS.get("s9_sarif_dup_site_deduped") == 0


def test_duplicate_result_guard_off_is_byte_identical_to_the_old_emit():
    # Kill switch: every suppression above is inert — the twin emits, the
    # primary-echoing dup emits, the count is len(duplicates), and no
    # counter moves.
    f = _twin("a", duplicates=[
        DupLocation(file="pkg/settings.py", line_start=6, vuln_class="other")])
    doc = build_sarif(_report([(f, Severity.MEDIUM),
                               (_twin("b"), Severity.MEDIUM)]),
                      None, None, cfg=_cfg(duplicate_result_guard=False))
    results = doc["runs"][0]["results"]
    assert len(results) == 2
    assert len(_dedup_related(results[0])) == 1
    assert results[0]["properties"]["dedupRelatedLocationCount"] == 1
    assert COUNTERS.get("s9_sarif_dup_result_suppressed") == 0
    assert COUNTERS.get("s9_sarif_dup_site_deduped") == 0


def test_emit_is_deterministic():
    report = _report([(_twin("a"), Severity.MEDIUM),
                      (_twin("b"), Severity.MEDIUM),
                      (_full_finding(), Severity.CRITICAL)])
    assert json.dumps(build_sarif(report, None, None)) == \
        json.dumps(build_sarif(report, None, None))


def test_log_line_reports_the_emitted_result_count(tmp_path, capsys):
    report = _report([(_twin("a"), Severity.MEDIUM),
                      (_twin("b"), Severity.MEDIUM)])
    write_sarif(report, tmp_path / "r.sarif", None, None)
    assert "(1 results)" in capsys.readouterr().err


# ── channel + provenance stamps (carried, never derived here) ───────────────

def test_channel_property_carries_the_dto_stamp_verbatim():
    doc = build_sarif(_report([(_bare_finding(), Severity.INFO),
                               (_bare_finding(title="p", channel="posture"),
                                Severity.INFO)]), None, None)
    assert _result(doc, 0)["properties"]["channel"] == "main"
    assert _result(doc, 1)["properties"]["channel"] == "posture"


def test_channel_stamp_is_gated_by_the_posture_channel_knob():
    doc = build_sarif(_report([(_bare_finding(channel="posture"),
                                Severity.INFO)]),
                      None, None, cfg=_cfg(posture_channel=False))
    assert "channel" not in _result(doc)["properties"]


def test_origin_property_carries_the_dto_field_verbatim():
    """`properties.origin` reads the typed `Finding.origin` field — no
    chunk_id prefix sniffing (a chunk_id that merely LOOKS like the detector
    pass no longer forges provenance)."""
    doc = build_sarif(_report([(_bare_finding(origin="detector",
                                              chunk_id="detector-py-eval"),
                                Severity.INFO),
                               (_bare_finding(title="d", chunk_id="c7"),
                                Severity.INFO),
                               (_bare_finding(title="s",
                                              chunk_id="detector-lookalike"),
                                Severity.INFO)]), None, None)
    assert _result(doc, 0)["properties"]["origin"] == "detector"
    assert "origin" not in _result(doc, 1)["properties"]
    # unstamped field ⇒ no stamp, whatever the chunk_id spells
    assert "origin" not in _result(doc, 2)["properties"]


# ── the health `hollow` key (exit-0-but-empty observability) ────────────────

def test_hollow_true_for_empty_yield_on_degraded_threat_model():
    h = scan_health(_report([], metrics=ScanMetrics(total_files_in_scope=12,
                                                    s2_degraded=True)))
    assert h["hollow"] is True
    # the pinned contract is untouched: reaching S9 with scope executed fine
    assert h["executionSuccessful"] is True


def test_external_input_reports_skipped_deepdive_without_fabricated_failures():
    report = _report([], metrics=ScanMetrics(total_files_in_scope=2, deepdive_skipped=True))
    run = build_sarif(report, None, None)["runs"][0]
    assert run["properties"]["deepdiveSkipped"] is True
    assert run["properties"]["coverageDegradedReasons"] == ["zero_analysis"]
    notifications = run["invocations"][0].get("toolExecutionNotifications", [])
    assert not any("failed or timed" in item["message"]["text"] for item in notifications)
    normal = build_sarif(_report([], metrics=ScanMetrics()), None, None)["runs"][0]
    assert normal["properties"]["deepdiveSkipped"] is False


def test_hollow_false_when_anything_was_found_or_s2_was_healthy():
    m = ScanMetrics(total_files_in_scope=12, s2_degraded=True)
    # shipped findings
    assert scan_health(_report([(_bare_finding(), Severity.INFO)],
                               metrics=m))["hollow"] is False
    # raw findings existed even though none shipped
    assert scan_health(_report([], raw_findings_count=4,
                               metrics=m))["hollow"] is False
    # threat model was healthy — an empty yield is a legitimate all-clear
    assert scan_health(_report(
        [], metrics=ScanMetrics(total_files_in_scope=12)))["hollow"] is False
    # no metrics at all — nothing to base the judgement on
    assert scan_health(_report([]))["hollow"] is False


def test_hollow_false_for_empty_scope_which_stays_the_execution_failure():
    h = scan_health(_report([], metrics=ScanMetrics(total_files_in_scope=0,
                                                    s2_degraded=True)))
    assert h["hollow"] is False
    assert h["executionSuccessful"] is False


# ── the health `threats_total` / `threats_without_unit` keys ────────────────

def _threat(tid: str) -> Threat:
    return Threat(id=tid, threat=f"threat {tid}", actor="remote_unauth",
                 surface="s", surface_files=["a.py"], asset="x",
                 impact="high", likelihood="likely")


def test_scan_health_stamps_threats_total_and_without_unit():
    tm = ThreatModel(threats=[_threat("T1"), _threat("T2"), _threat("T3")])
    h = scan_health(_report([], threat_model=tm,
                            threats_without_unit=["T2", "T3"]))
    assert h["threats_total"] == 3
    assert h["threats_without_unit"] == ["T2", "T3"]


def test_scan_health_threats_without_unit_is_none_when_the_payload_predates_the_field():
    """Mirrors FinalReport's null-vs-empty contract (tests/test_models.py) so the SARIF
    and findings.json say the same thing for a pre-field checkpoint."""
    h = scan_health(_report([]))
    assert h["threats_total"] == 0
    assert h["threats_without_unit"] is None


def test_scan_health_threats_without_unit_empty_list_means_every_threat_got_a_unit():
    h = scan_health(_report([], threats_without_unit=[]))
    assert h["threats_without_unit"] == []


def test_threat_coverage_is_machine_readable_in_the_sarif():
    tm = ThreatModel(threats=[_threat("T1"), _threat("T2"), _threat("T3")])
    run = build_sarif(_report([], threat_model=tm, threats_without_unit=["T2", "T3"]),
                      None, None)["runs"][0]
    assert run["properties"]["threatsTotal"] == 3
    assert run["properties"]["threatsWithoutUnit"] == ["T2", "T3"]


def test_a_fully_covered_run_emits_threat_coverage_keys_rather_than_omitting_them():
    rep = _report([], threat_model=ThreatModel(threats=[_threat("T1")]),
                  threats_without_unit=[])
    props = build_sarif(rep, None, None)["runs"][0]["properties"]
    assert props["threatsTotal"] == 1
    assert props["threatsWithoutUnit"] == []


def test_a_pre_field_payload_emits_null_threat_coverage_not_full_coverage():
    rep = _report([], threat_model=ThreatModel(threats=[_threat("T1")]))
    props = build_sarif(rep, None, None)["runs"][0]["properties"]
    assert props["threatsTotal"] == 1
    assert props["threatsWithoutUnit"] is None


def test_written_sarif_carries_threats_without_unit_after_redaction(tmp_path):
    tm = ThreatModel(threats=[_threat("T1"), _threat("T2")])
    write_sarif(_report([], threat_model=tm, threats_without_unit=["T2"]),
                tmp_path / "r.sarif", None, None)
    doc = json.loads((tmp_path / "r.sarif").read_text(encoding="utf-8"))
    assert doc["runs"][0]["properties"]["threatsWithoutUnit"] == ["T2"]


# ── the health `coverage_degraded` signal (real coverage loss, distinct from
#    `degraded`/`hollow`) ───────────────────────────────────────────────────

def _dropped(reason: str) -> DroppedFinding:
    return DroppedFinding(file="app/x.py", line=1, vuln_class="other",
                          title="dropped", chunk_id="c1", reason=reason)


def test_coverage_degraded_empty_for_a_healthy_scan():
    """No undetermined drops, files were analyzed, no turn-cap hits: the
    signal must not fire, and neither must anything it feeds."""
    report = _report([(_bare_finding(), Severity.INFO)],
                     metrics=ScanMetrics(total_files_in_scope=10,
                                         analyzed_files_unique=10))
    assert report.coverage_degraded() == ()
    h = scan_health(report)
    assert h["coverage_degraded"] is False
    assert h["coverage_degraded_reasons"] == []


def test_coverage_degraded_on_s6_undetermined_drops():
    """A VERIFY_ERROR or GUARDRAIL_BLOCKED drop is a lost verdict, not a
    confirmed false positive — any such drop means coverage was lost."""
    report = _report([], dropped=[_dropped("VERIFY_ERROR")],
                     metrics=ScanMetrics(total_files_in_scope=10,
                                         analyzed_files_unique=10))
    assert report.coverage_degraded() == ("s6_undetermined",)
    assert scan_health(report)["coverage_degraded"] is True

    guardrail = _report([], dropped=[_dropped("GUARDRAIL_BLOCKED")],
                        metrics=ScanMetrics(total_files_in_scope=10,
                                            analyzed_files_unique=10))
    assert guardrail.coverage_degraded() == ("s6_undetermined",)

    held = _report([], dropped=[_dropped("UNCONFIRMED")],
                   metrics=ScanMetrics(total_files_in_scope=10, analyzed_files_unique=10))
    assert held.coverage_degraded() == ("s6_undetermined",)

    # a confirmed false positive is NOT an undetermined verdict
    clean_drop = _report([], dropped=[_dropped("FALSE_POSITIVE")],
                         metrics=ScanMetrics(total_files_in_scope=10,
                                             analyzed_files_unique=10))
    assert clean_drop.coverage_degraded() == ()

    # neither is a resolved duplicate or an operator exclusion (the pipeline
    # made a definite call in both cases)
    for reason in ("DUPLICATE", "EXCLUDED"):
        other_drop = _report([], dropped=[_dropped(reason)],
                             metrics=ScanMetrics(total_files_in_scope=10,
                                                 analyzed_files_unique=10))
        assert other_drop.coverage_degraded() == ()


def test_coverage_degraded_is_empty_without_metrics():
    """No metrics snapshot at all (an older or minimally-built report) must
    read as "nothing to say", not raise on a missing attribute."""
    report = _report([], metrics=None)
    assert report.coverage_degraded() == ()


def test_coverage_degraded_on_zero_analysis():
    """Files were in scope but none got analyzed — real coverage loss, not
    the empty-scope case (which stays executionSuccessful=false, untouched
    here)."""
    report = _report([(_bare_finding(), Severity.INFO)],
                     metrics=ScanMetrics(total_files_in_scope=10,
                                         analyzed_files_unique=0))
    assert report.coverage_degraded() == ("zero_analysis",)
    # an empty-scope scan (nothing was ever in scope) does not additionally
    # trip this reason — that is a different, already-covered case.
    empty_scope = _report([], metrics=ScanMetrics(total_files_in_scope=0,
                                                  analyzed_files_unique=0))
    assert empty_scope.coverage_degraded() == ()


def test_coverage_degraded_on_turn_cap_exhausted():
    report = _report([(_bare_finding(), Severity.INFO)],
                     metrics=ScanMetrics(total_files_in_scope=10,
                                         analyzed_files_unique=10,
                                         llm_turn_cap_exhausted=2))
    assert report.coverage_degraded() == ("llm_turn_cap_exhausted",)
    assert scan_health(report)["coverage_degraded_reasons"] == [
        "llm_turn_cap_exhausted"]


def test_coverage_degraded_on_failed_s4_units():
    report = _report([(_bare_finding(), Severity.INFO)],
                     metrics=ScanMetrics(total_files_in_scope=10,
                                         analyzed_files_unique=10,
                                         chunks_failed=1))
    assert report.coverage_degraded() == ("s4_units_failed",)
    run = build_sarif(report, None, None)["runs"][0]
    assert run["properties"]["coverageDegraded"] is True
    assert run["properties"]["coverageDegradedReasons"] == ["s4_units_failed"]


def test_coverage_degraded_is_machine_readable_in_the_sarif():
    report = _report([], dropped=[_dropped("VERIFY_ERROR")],
                     metrics=ScanMetrics(total_files_in_scope=10,
                                         analyzed_files_unique=10))
    run = build_sarif(report, None, None)["runs"][0]
    assert run["properties"]["coverageDegraded"] is True
    assert run["properties"]["coverageDegradedReasons"] == ["s6_undetermined"]


def test_a_healthy_run_emits_coverage_degraded_false_rather_than_omitting_it():
    doc = build_sarif(_report([(_bare_finding(), Severity.INFO)],
                              metrics=ScanMetrics(total_files_in_scope=10,
                                                  analyzed_files_unique=10)),
                      None, None)
    props = doc["runs"][0]["properties"]
    assert props["coverageDegraded"] is False
    assert props["coverageDegradedReasons"] == []


# ── the two emission knobs must REACH the emitter (integration plumbing) ──────

def test_the_stage_entry_point_threads_cfg_to_the_emitter(tmp_path):
    """``s9_sarif.run`` -> ``write_sarif`` is the only route
    the scan takes to SARIF. Both knobs restate their packaged default inside
    the emitter, so a passthrough that drops ``cfg`` leaves them registered,
    documented and DEAD — the document would be identical whatever the
    operator configured. Asserting through the STAGE entry point (not
    build_sarif) is the point: that is the layer where the argument was lost."""
    report = _report([(_twin("a"), Severity.MEDIUM),
                      (_twin("b"), Severity.MEDIUM)])
    out = s9_sarif.run(report, tmp_path / "off.sarif",
                       cfg=_cfg(duplicate_result_guard=False,
                                posture_channel=False))
    doc = json.loads(out.read_text())
    # Guard off => the byte-identical twin is emitted, not suppressed.
    assert len(doc["runs"][0]["results"]) == 2
    # posture_channel off => no channel stamp on any result.
    assert all("channel" not in r["properties"]
               for r in doc["runs"][0]["results"])


def test_the_stage_entry_point_defaults_to_the_packaged_knobs(tmp_path):
    """Omitting cfg keeps the shipped behaviour, so the new parameter cannot
    change any caller that does not pass one."""
    report = _report([(_twin("a"), Severity.MEDIUM),
                      (_twin("b"), Severity.MEDIUM)])
    doc = json.loads(s9_sarif.run(report, tmp_path / "on.sarif").read_text())
    assert len(doc["runs"][0]["results"]) == 1
    assert doc["runs"][0]["results"][0]["properties"]["channel"] == "main"


def test_the_hollow_flag_is_machine_readable_in_the_sarif():
    """`hollow` must reach a machine-readable artifact. It is not a findings.json
    field (``is_hollow`` is a method, so it never serializes) and the Markdown
    sentence is prose, so the SARIF run property is the only place a harness can
    read it — which is what lets a hollow run be told apart from a clean one
    despite both reporting executionSuccessful=true."""
    hollow = _report([], metrics=ScanMetrics(total_files_in_scope=12,
                                             s2_degraded=True))
    doc = build_sarif(hollow, None, None)
    run = doc["runs"][0]
    assert run["properties"]["hollow"] is True
    # The pinned contract is untouched: reaching S9 with scope executed fine.
    assert run["invocations"][0]["executionSuccessful"] is True


def test_a_healthy_run_emits_hollow_false_rather_than_omitting_it():
    """Always emitted, so a missing key means an older document, not health."""
    doc = build_sarif(_report([(_bare_finding(), Severity.INFO)]), None, None)
    assert doc["runs"][0]["properties"]["hollow"] is False


# ── a suppressed duplicate keeps its cross-artifact identity ──────────────────
# The duplicate-emit guard keeps ONE row per (file, line, class, message,
# channel, origin) so a
# reader is not shown the same line five times. Each suppressed twin is still a
# distinct case with its own remediation and validation record, and both
# augmenters join on the case id — so an id that appears nowhere in the document
# matches nothing and silently renders no block. The survivor publishes them.

def _twin_report():
    """Two distinct findings that render to the identical SARIF row."""
    from vvaharness.models import Finding, FinalReport, RankedFinding, Severity
    def _f(case_id, vuln_class):
        return Finding(title="Same title", file="app/x.py", line_start=7,
                       vuln_class=vuln_class, severity=Severity.HIGH,
                       cwe="CWE-79", case_id=case_id)
    findings = [_f("case-alpha", "injection"), _f("case-beta", "other")]
    return FinalReport(
        repo_root="/w/r", repo_name="r", summary="s", chains=[],
        raw_findings_count=len(findings),
        findings=[RankedFinding(finding=f, severity=f.severity,
                                exploitability_notes="n") for f in findings])


def _cfg_guard(on: bool):
    from types import SimpleNamespace
    return SimpleNamespace(step9=SimpleNamespace(duplicate_result_guard=on),
                           output=SimpleNamespace(posture_channel=False))


def test_a_suppressed_twins_case_id_survives_as_an_alias():
    from vvaharness.pipeline.stages.s9.typed_sarif import (
        ALIAS_KEY,
        build_sarif,
        result_identifies,
    )
    doc = build_sarif(_twin_report(), None, None, cfg=_cfg_guard(True))
    results = doc["runs"][0]["results"]
    assert len(results) == 1, "the guard should keep one row"
    survivor = results[0]
    assert survivor["properties"][ALIAS_KEY] == ["case-beta"]
    # Both cases must still resolve to the row a reader sees, or their
    # remediation/validation blocks would have nowhere to attach.
    assert result_identifies(survivor, "case-alpha")
    assert result_identifies(survivor, "case-beta")
    assert not result_identifies(survivor, "case-unrelated")


def test_no_alias_key_appears_when_nothing_was_suppressed():
    from vvaharness.pipeline.stages.s9.typed_sarif import ALIAS_KEY, build_sarif
    doc = build_sarif(_twin_report(), None, None, cfg=_cfg_guard(False))
    results = doc["runs"][0]["results"]
    assert len(results) == 2, "guard off ⇒ both rows emitted"
    for r in results:
        assert ALIAS_KEY not in (r.get("properties") or {})


def test_an_aliased_result_still_validates_against_the_schema():
    import json
    import jsonschema
    from pathlib import Path
    from vvaharness.pipeline.stages.s9.typed_sarif import build_sarif
    schema = json.loads(
        (Path(__file__).parent / "fixtures" / "sarif-2.1.0.schema.json")
        .read_text(encoding="utf-8"))
    doc = build_sarif(_twin_report(), None, None, cfg=_cfg_guard(True))
    jsonschema.Draft7Validator(schema).validate(doc)


# ─────────────────────────────────────────────────────────────────────────────
# threatsTotal is post-cap, so the cap must be machine-readable
# ─────────────────────────────────────────────────────────────────────────────

def _capped_metrics(raw: int = 56, truncated: int = 6, promoted: int = 2):
    from vvaharness.models.scan.metrics import ScanMetrics
    return ScanMetrics(s2_threats_raw=raw, s2_threats_truncated=truncated,
                       s2_threats_promoted=promoted, total_files_in_scope=10)


def test_the_cap_is_machine_readable_so_threats_total_is_not_read_as_everything_found():
    tm = ThreatModel(threats=[_threat(f"T{i}") for i in range(1, 51)])
    rep = _report([], threat_model=tm, threats_without_unit=[], metrics=_capped_metrics())
    props = build_sarif(rep, None, None)["runs"][0]["properties"]
    assert props["threatsTotal"] == 50
    assert props["threatsBeforeCap"] == 56
    assert props["threatsTruncated"] == 6
    assert props["threatsPromoted"] == 2


def test_a_truncated_run_warns_even_when_nothing_else_warned():
    """The notification list is attached before this point, so a late append would be dropped."""
    tm = ThreatModel(threats=[_threat("T1")])
    rep = _report([], threat_model=tm, threats_without_unit=[], metrics=_capped_metrics())
    run = build_sarif(rep, None, None)["runs"][0]
    texts = [n["message"]["text"]
             for n in run["invocations"][0].get("toolExecutionNotifications", [])]
    assert any("exceeded the S2 threat cap" in t for t in texts), texts


def test_an_uncapped_run_emits_the_keys_at_zero_and_no_warning():
    tm = ThreatModel(threats=[_threat("T1")])
    rep = _report([], threat_model=tm, threats_without_unit=[],
                  metrics=_capped_metrics(raw=1, truncated=0, promoted=0))
    run = build_sarif(rep, None, None)["runs"][0]
    assert run["properties"]["threatsTruncated"] == 0
    texts = [n["message"]["text"]
             for n in run["invocations"][0].get("toolExecutionNotifications", [])]
    assert not any("threat cap" in t for t in texts)


def test_the_evicted_threat_ids_are_recorded_rather_than_only_counted():
    from vvaharness.models.scan.threat import _cap_threats
    from vvaharness.util.counters import COUNTERS

    COUNTERS.reset_all()
    tm = ThreatModel(threats=[_threat(f"T{i}") for i in range(1, 9)])
    capped = _cap_threats(tm, 5)
    kept = {t.id for t in capped.threats}
    evicted = [t.id for t in tm.threats if t.id not in kept]
    assert evicted, "the cap must have dropped something for this to be meaningful"
    assert COUNTERS.snapshot()["s2_threats_evicted_ids"] == ",".join(evicted)


def test_markdown_and_sarif_agree_on_an_unusual_cwe_spelling():
    from vvaharness.models.scan._finding_section import finding_section_lines
    from vvaharness.report.cwe import cwe_label
    f = _bare_finding(cwe="cwe_089", vuln_class="injection")
    doc = build_sarif(_report([(f, Severity.HIGH)]), None, None)
    md = "\n".join(finding_section_lines(1, RankedFinding(finding=f, severity=Severity.HIGH,
                                                           exploitability_notes="")))
    label = cwe_label("CWE-89")
    assert _result(doc)["ruleId"] == label
    assert f"**Class:** {label}" in md
    assert "https://cwe.mitre.org/data/definitions/89.html" in md


def test_a_finding_with_two_tags_publishes_three_taxa_main_first_and_its_alias_ids():
    from vvaharness.pipeline.stages.s9.typed_sarif import ALIAS_KEY, build_sarif
    removed = "vvaf1_" + "a" * 32
    f = _bare_finding(cwe="CWE-1004", tags=["CWE-614", "CWE-1275"], alias_finding_ids=[removed])
    for guard in (True, False):
        doc = build_sarif(_report([(f, Severity.HIGH)]), None, None, cfg=_cfg(guard))
        assert [t["id"] for t in _result(doc)["taxa"]] == ["CWE-1004", "CWE-614", "CWE-1275"]
        assert _result(doc)["properties"][ALIAS_KEY] == [removed]
        run_taxa = {t["id"] for t in doc["runs"][0]["taxonomies"][0]["taxa"]}
        assert {"CWE-1004", "CWE-614", "CWE-1275"} <= run_taxa
    # A twin that the guard suppresses passes its own alias ids to the result that stays
    report = _twin_report()
    report.findings[1].finding.alias_finding_ids = [removed]
    report.findings[1].finding.tags = ["CWE-1275"]
    doc = build_sarif(report, None, None, cfg=_cfg_guard(True))
    assert doc["runs"][0]["results"][0]["properties"][ALIAS_KEY] == ["case-beta", removed]
    assert [t["id"] for t in doc["runs"][0]["results"][0]["taxa"]] == ["CWE-79", "CWE-1275"]
