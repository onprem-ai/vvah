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

"""Every emitted SARIF must validate against the official OASIS SARIF 2.1.0
JSON schema (vendored from schemastore.org, which mirrors the spec at
docs.oasis-open.org/sarif/sarif/v2.1.0). Validated surface: a synthetic
degraded run, covering the scan-health invocation block on top of the
regular result/rule/taxonomy shapes.

Pins, for example, that the CWE taxonomy GUID is a valid RFC-4122 UUID
(variant nibble); an invalid one fails every guid-typed field in every document.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from vvaharness.models import (
    FinalReport,
    Finding,
    RankedFinding,
    ScanMetrics,
    Severity,
    Threat,
    ThreatModel,
)
from vvaharness.pipeline.stages.s9.typed_sarif import build_sarif
from vvaharness.report.redact import redact_tree

_FIXTURES = Path(__file__).parent / "fixtures"
_SCHEMA = json.loads((_FIXTURES / "sarif-2.1.0.schema.json").read_text(
    encoding="utf-8"))
_VALIDATOR = Draft7Validator(_SCHEMA)


def _assert_valid(doc: dict, label: str) -> None:
    errors = ["/".join(map(str, e.path)) + ": " + e.message[:140]
              for e in _VALIDATOR.iter_errors(doc)]
    assert not errors, f"{label}: {len(errors)} schema violation(s):\n" + \
        "\n".join(errors[:10])


def test_degraded_run_with_health_block_validates():
    f = Finding(chunk_id="c", file="a.py", line_start=1, vuln_class="other",
                title="t", description="d", code_snippet="x", case_id="vvaf1_" + "0" * 32,
                content_id="vvac1_" + "0" * 32)
    report = FinalReport(
        repo_root="/r", summary="s", chains=[], raw_findings_count=1,
        findings=[RankedFinding(finding=f, severity=Severity.INFO,
                                exploitability_notes="n")],
        degraded=True, degraded_reason="chain building unavailable: test",
        metrics=ScanMetrics(total_files_in_scope=3, chunks_failed=2,
                            errors_by_stage={"s4": 1}))
    doc = build_sarif(report, "APP-1", None)
    _assert_valid(redact_tree(doc), "degraded synthetic")


def _stamped_report() -> FinalReport:
    """Posture + detector + a byte-identical twin: exercises the channel and
    origin stamps, the duplicate-result fold (aliasFindingIds), and the
    dup-site suppression in one report."""
    from vvaharness.models import DupLocation

    posture = Finding(
        chunk_id="c1", file="deploy/base.cfg", line_start=4,
        vuln_class="other", cwe="CWE-1104", channel="posture",
        title="Unmaintained base image", description="d", code_snippet="x",
        case_id="vvaf1_" + "1" * 32)
    detector = Finding(
        chunk_id="detector-py-eval", origin="detector",
        file="app/run.py", line_start=9,
        vuln_class="injection", cwe="CWE-95",
        title="eval on request input", description="d", code_snippet="x",
        case_id="vvaf1_" + "2" * 32,
        # one dup echoing the primary (suppressed), one distinct (emitted)
        duplicates=[DupLocation(file="app/run.py", line_start=9,
                                vuln_class="injection"),
                    DupLocation(file="app/run.py", line_start=40,
                                vuln_class="injection")])
    twin = detector.model_copy(update={"case_id": "vvaf1_" + "3" * 32,
                                       "duplicates": []})
    return FinalReport(
        repo_root="/r", summary="s", chains=[], raw_findings_count=3,
        findings=[RankedFinding(finding=f, severity=Severity.HIGH,
                                exploitability_notes="n")
                  for f in (posture, detector, twin)],
        metrics=ScanMetrics(total_files_in_scope=3))


def test_stamped_and_suppressed_run_validates():
    """The additive result properties (``channel``, ``origin``) and the
    post-suppression dedup shapes must stay inside SARIF 2.1.0: every new
    key lives under ``properties.*`` and never invents a schema field."""
    doc = build_sarif(_stamped_report(), "APP-1", None)
    results = doc["runs"][0]["results"]
    # the guard fired and the stamps are present — then the whole document
    # must still validate against the official schema
    assert len(results) == 2
    assert results[0]["properties"]["channel"] == "posture"
    assert results[1]["properties"]["origin"] == "detector"
    assert results[1]["properties"]["dedupRelatedLocationCount"] == 1
    assert all("baselineState" not in r for r in results)
    _assert_valid(redact_tree(doc), "stamped/suppressed synthetic")


def test_augmented_document_validates(tmp_path):
    """An AUGMENTED document — after the s10 remediation and s11 validation
    augmenters wrote their blocks into the SARIF copy — must still validate:
    SARIF 2.1.0's ``result`` is ``additionalProperties: false``, so any block
    landing outside ``properties.*`` fails schema validation (and a GitHub
    code-scanning upload of the augmented copy). Exercises the primary block,
    the alias block (one row answering for a folded twin), and the s10
    skipped-fill on an untouched result."""
    from vvaharness.models import (
        FindingCase,
        MergeReadiness,
        Provenance,
        Remediation,
        RemediationKind,
    )
    from vvaharness.remediation_agent.report_augment import (
        augment_reports as s10_augment,
    )
    from vvaharness.validation.models import ValidationResult
    from vvaharness.validation.report.augment import (
        augment_reports as s11_augment,
    )
    from vvaharness.validation.report.models import ValidatedFinding

    detector_id, twin_id = "vvaf1_" + "2" * 32, "vvaf1_" + "3" * 32
    doc = build_sarif(_stamped_report(), "APP-1", None)
    scan = tmp_path / "security-scan"
    scan.mkdir()
    (scan / "demo_report.sarif").write_text(
        json.dumps(redact_tree(doc), indent=2), encoding="utf-8")
    (scan / "demo_report.md").write_text(
        "# demo\n\n## Findings (3)\n\n"
        "### 2. [HIGH] eval on request input\n\n#### Description\nd.\n",
        encoding="utf-8")

    def _case(case_id: str, slug: str) -> None:
        d = tmp_path / "security-remediation" / slug
        d.mkdir(parents=True)
        FindingCase(
            case_id=case_id,
            finding=Finding(title="eval on request input", file="app/run.py",
                            line_start=9, vuln_class="injection",
                            case_id=case_id),
        ).with_attempt(Remediation(
            kind=RemediationKind.EDITS_APPLIED, summary="patched",
            files_touched=("app/run.py",),
            produced_by=Provenance(engine="test"),
        )).write(d / "finding_case.json")

    _case(detector_id, "01_own")
    _case(twin_id, "02_twin")     # folded onto the same row → alias block
    s10_augment(tmp_path)

    def _pair(case_id: str) -> ValidatedFinding:
        f = Finding(title="eval on request input", file="app/run.py",
                    line_start=9, vuln_class="injection", case_id=case_id)
        row = ValidationResult(
            finding_number=0, tracking_id=case_id,
            finding_title="eval on request input", finding_description="",
            affected_files="app/run.py", fixed="Yes", partially_fixed="No",
            not_fixed="No", files_needing_fixes="",
            reason_for_decision="Fixed", severity="High",
            pr_merge_readiness=MergeReadiness.READY.value, recommendations="",
            fix_confidence=0.9, gate_results_json="", justification="ok")
        return ValidatedFinding(f, row)

    s11_augment(tmp_path, [_pair(detector_id), _pair(twin_id)])

    augmented = json.loads(
        (tmp_path / "security-remediation" / "demo_report.sarif")
        .read_text(encoding="utf-8"))
    results = augmented["runs"][0]["results"]
    survivor = next(r for r in results
                    if (r.get("partialFingerprints") or {})
                    .get("vvaFindingId/v1") == detector_id)
    assert survivor["properties"]["remediation"]["remediationStatus"]
    assert twin_id in survivor["properties"]["remediationAliases"]
    assert survivor["properties"]["validation"]["validationStatus"] == "fixed"
    assert twin_id in survivor["properties"]["validationAliases"]
    # the untouched result got the explicit skipped fill — also under properties
    assert all("remediation" in (r.get("properties") or {}) for r in results)
    # nothing augmented leaked into top-level result keys
    for r in results:
        assert not {"remediation", "validation", "remediationAliases",
                    "validationAliases"} & set(r)
    _assert_valid(augmented, "augmented (s10+s11) document")


@pytest.mark.parametrize("value", [["T1"], [], None])
def test_threat_coverage_run_properties_validate_for_every_value_shape(value):
    """runs[].properties.threatsWithoutUnit is a list, or null for a pre-field payload."""
    f = Finding(chunk_id="c", file="a.py", line_start=1, vuln_class="other",
                title="t", description="d", code_snippet="x")
    report = FinalReport(
        repo_root="/r", summary="s", chains=[], raw_findings_count=1,
        findings=[RankedFinding(finding=f, severity=Severity.HIGH,
                                exploitability_notes="n")],
        threat_model=ThreatModel(threats=[Threat(
            id="T1", threat="threat T1", actor="remote_unauth", surface="s",
            surface_files=["a.py"], asset="x", impact="high", likelihood="likely")]),
        threats_without_unit=value)
    doc = redact_tree(build_sarif(report, "APP-1", None))
    assert "threatsWithoutUnit" in doc["runs"][0]["properties"]
    _assert_valid(doc, f"threat coverage {value!r}")
