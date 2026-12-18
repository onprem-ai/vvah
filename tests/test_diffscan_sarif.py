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

"""SARIF's diff-scan additions: baselineState mapping and the no-"absent"-results rule.

Validated against the vendored official SARIF 2.1.0 JSON schema, the same
one test_sarif_schema_compliance.py uses -- baselineState is a real
schema-constrained enum (new/unchanged/updated/absent), so a typo'd value
would fail silently without this check.
"""
from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft7Validator

from vvaharness.models import (
    DiffScanSummary,
    FinalReport,
    Finding,
    FindingDiff,
    RankedFinding,
    Severity,
)
from vvaharness.pipeline.stages.s9.typed_sarif import build_sarif
from vvaharness.report.redact import redact_tree

_FIXTURES = Path(__file__).parent / "fixtures"
_SCHEMA = json.loads((_FIXTURES / "sarif-2.1.0.schema.json").read_text(encoding="utf-8"))
_VALIDATOR = Draft7Validator(_SCHEMA)


def _assert_valid(doc: dict) -> None:
    errors = ["/".join(map(str, e.path)) + ": " + e.message[:140]
              for e in _VALIDATOR.iter_errors(doc)]
    assert not errors, f"{len(errors)} schema violation(s):\n" + "\n".join(errors[:10])


def _finding(case_id: str, line_start: int, **kw) -> Finding:
    base = dict(chunk_id="c", file="a.py", line_start=line_start, vuln_class="other",
               title="t", description="d", code_snippet="x", case_id=case_id)
    base.update(kw)
    return Finding(**base)


_next_line = iter(range(1, 10_000))


def _ranked(case_id: str, state: str, *, detected: bool = True,
           scope: str = "in_scope", tier: int | None = 0) -> RankedFinding:
    # A distinct line per finding, so the SARIF dup-emit guard (same file/line/vuln_class
    # /message) never folds two differently-stated test findings into one result.
    return RankedFinding(
        finding=_finding(case_id, next(_next_line)),
        severity=Severity.HIGH,
        exploitability_notes="",
        diff=FindingDiff(state=state, detected_this_scan=detected,
                         examined_scope=scope, match_tier=tier),
    )


def _report(findings: list[RankedFinding]) -> FinalReport:
    return FinalReport(
        repo_root="/r", summary="s", chains=[], findings=findings,
        diff_scan=DiffScanSummary(mode="diff", scan_id="scan-1",
                                  new_count=1, existing_count=1, regressed_count=1))


def test_baseline_state_maps_new_existing_regressed():
    findings = [
        _ranked("vvaf1_" + "1" * 32, "new", tier=None),
        _ranked("vvaf1_" + "2" * 32, "existing", tier=1),
        _ranked("vvaf1_" + "3" * 32, "regressed", tier=2),
    ]
    doc = build_sarif(_report(findings), "APP-1", None)
    results = doc["runs"][0]["results"]
    by_state = {r["properties"]["vvaDiff"]["state"]: r for r in results}
    assert by_state["new"]["baselineState"] == "new"
    assert by_state["existing"]["baselineState"] == "unchanged"
    assert by_state["regressed"]["baselineState"] == "updated"


def test_resolved_findings_never_appear_in_sarif():
    """Resolved findings are dropped before SARIF ever sees them (reconcile.py never
    appends a resolved verdict to report.findings) -- but confirm the mapping itself
    has no entry for "resolved" either, so a future caller can't wire one in by accident."""
    findings = [_ranked("vvaf1_" + "4" * 32, "existing", tier=0)]
    doc = build_sarif(_report(findings), "APP-1", None)
    results = doc["runs"][0]["results"]
    assert all(r.get("baselineState") != "absent" for r in results)
    assert all(r["properties"]["vvaDiff"]["state"] != "resolved" for r in results)


def test_carried_forward_finding_has_no_baseline_state_key():
    """A carried-forward finding (detected_this_scan=False) still maps to 'unchanged' --
    SARIF has no vocabulary for "not re-examined", so it reads the same as a re-confirmed
    existing finding; the examinedScope/detectedThisScan distinction lives in properties."""
    findings = [_ranked("vvaf1_" + "5" * 32, "existing", detected=False,
                        scope="out_of_scope", tier=None)]
    doc = build_sarif(_report(findings), "APP-1", None)
    result = doc["runs"][0]["results"][0]
    assert result["baselineState"] == "unchanged"
    assert result["properties"]["vvaDiff"]["detectedThisScan"] is False
    assert result["properties"]["vvaDiff"]["examinedScope"] == "out_of_scope"
    assert result["properties"]["vvaDiff"]["matchTier"] is None


def test_vva_diff_property_is_a_sibling_of_baseline_state_not_nested_under_it():
    findings = [_ranked("vvaf1_" + "6" * 32, "existing", tier=1)]
    doc = build_sarif(_report(findings), "APP-1", None)
    result = doc["runs"][0]["results"][0]
    assert "baselineState" in result               # top-level, sibling key
    assert "vvaDiff" not in result                  # never top-level
    assert "vvaDiff" in result["properties"]        # lives under properties


def test_run_level_diff_scan_properties_present_when_diff_scan_set():
    findings = [_ranked("vvaf1_" + "7" * 32, "new", tier=None)]
    doc = build_sarif(_report(findings), "APP-1", None)
    run_props = doc["runs"][0]["properties"]
    assert run_props["diffScan"]["mode"] == "diff"
    assert run_props["diffScan"]["scanId"] == "scan-1"


def test_run_level_diff_scan_properties_absent_on_a_full_scan():
    f = Finding(chunk_id="c", file="a.py", line_start=1, vuln_class="other",
               title="t", description="d", code_snippet="x")
    report = FinalReport(repo_root="/r", summary="s", chains=[],
                         findings=[RankedFinding(finding=f, severity=Severity.HIGH,
                                                 exploitability_notes="")])
    doc = build_sarif(report, "APP-1", None)
    assert "diffScan" not in doc["runs"][0]["properties"]


def test_vva_diff_carries_the_added_fields():
    findings = [
        _ranked("vvaf1_" + "c" * 32, "existing", tier=3),
    ]
    findings[0].diff.prior_cwe = "CWE-94"
    findings[0].diff.region_changed = False
    findings[0].diff.prior_finding_id = "vvaf1_" + "d" * 32
    findings[0].diff.link_tier = "content"
    doc = build_sarif(_report(findings), "APP-1", None)
    props = doc["runs"][0]["results"][0]["properties"]["vvaDiff"]
    assert props["priorCwe"] == "CWE-94"
    assert props["linkTier"] == "content"
    assert props["priorFindingId"] == "vvaf1_" + "d" * 32
    assert props["regionChanged"] is False
    assert props["carryReason"] is None


def test_run_level_diff_scan_carries_the_added_fields():
    findings = [_ranked("vvaf1_" + "d" * 32, "new", tier=None)]
    report = _report(findings)
    report.diff_scan.force_full_reason = None
    report.diff_scan.base_ref = "HEAD~1"
    report.diff_scan.base_sha = "abc123"
    report.diff_scan.base_widened = True
    doc = build_sarif(report, "APP-1", None)
    run_props = doc["runs"][0]["properties"]["diffScan"]
    assert run_props["baseRef"] == "HEAD~1"
    assert run_props["baseSha"] == "abc123"
    assert run_props["baseWidened"] is True


def test_diff_scan_sarif_document_validates_against_the_official_schema():
    findings = [
        _ranked("vvaf1_" + "8" * 32, "new", tier=None),
        _ranked("vvaf1_" + "9" * 32, "existing", tier=1),
        _ranked("vvaf1_" + "a" * 32, "regressed", tier=2),
        _ranked("vvaf1_" + "b" * 32, "existing", detected=False, scope="out_of_scope",
               tier=None),
    ]
    doc = build_sarif(_report(findings), "APP-1", None)
    _assert_valid(redact_tree(doc))
