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

"""Tests for combined-report augmentation: remediation results written into SARIF + MD.

Mirrors tests/test_validate_report_augment.py (the s11 validation analog). The
remediation results are read back from the per-finding ``finding_case.json`` records the
agent already wrote, so these tests construct those cases on disk and assert the copied
SARIF/MD gain the matching remediation block/section.

The report bucket is DERIVED from each case's attempt sequence (``derive.state_of``), so
these tests build the attempts that imply a bucket rather than writing a status string —
there is no longer a status string to write.
"""
import json
from pathlib import Path

from vvaharness.models import (
    Decision,
    Disposition,
    Finding,
    FindingCase,
    Provenance,
    Remediation,
    RemediationKind,
    Verdict,
)
from vvaharness.remediation_agent.report_augment import augment_reports

_SARIF = {
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {"name": "Agentic SAST"}},
        "results": [{
            "ruleId": "CWE-862",
            "level": "error",
            "message": {"text": "Missing authz on mutations  [CVSS 9.8]"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "app/svc.py"},
                "region": {"startLine": 134},
            }}],
            "properties": {"severity": "high"},
        }],
    }],
}

_MD = """# Agentic SAST — demo

## Findings (1)

### 1. [HIGH] Missing authz on mutations

#### Description
Unauthenticated mutation endpoints.

## Analysis
Confirmed.
"""


def _props(result: dict) -> dict:
    """The result's ``properties`` bag — where every augmented block lives
    (SARIF 2.1.0 forbids extra top-level result keys)."""
    return result.get("properties") or {}


def _scan_repo(tmp_path: Path) -> Path:
    scan = tmp_path / "security-scan"
    scan.mkdir(parents=True)
    (scan / "demo_report.sarif").write_text(json.dumps(_SARIF, indent=2))
    (scan / "demo_report.md").write_text(_MD)
    return tmp_path


def _write_case(repo: Path, *, kind=RemediationKind.EDITS_APPLIED, disposition=None,
                decision=None, summary="parameterized JQL",
                files=("app/svc.py",), triage=None, slug="01_missing-authz",
                title="Missing authz on mutations", file="app/svc.py", line_start=134,
                remediated_by=None, verdict_by=None):
    """Write a per-finding finding_case.json (+ optional evidence/triage.json).

    *decision* attaches a validator verdict to the attempt, which is how a case reaches
    the VALIDATED / FAILED states — the augmenter must handle both without a status field."""
    d = repo / "security-remediation" / slug
    d.mkdir(parents=True, exist_ok=True)
    case = FindingCase(
        case_id=f"abc123-{slug}",
        finding=Finding(title=title, file=file, line_start=line_start,
                        vuln_class="injection"),
    ).with_attempt(Remediation(
        kind=kind, summary=summary, disposition=disposition,
        files_touched=tuple(files),
        produced_by=remediated_by or Provenance(engine="test"),
    ))
    if decision is not None:
        case = case.with_verdict(Verdict(decision=decision, rationale="because",
                                         produced_by=verdict_by or Provenance()))
    case.write(d / "finding_case.json")
    if triage is not None:
        ev = d / "evidence"
        ev.mkdir(parents=True, exist_ok=True)
        (ev / "triage.json").write_text(json.dumps(triage, indent=2))
    return d


def _write_denied(repo: Path, **kw) -> Path:
    """A case the policy gate refused: nothing attempted, reason in the sidecar."""
    return _write_case(repo, kind=RemediationKind.NO_ACTION,
                       disposition=Disposition.POLICY_DENIED, summary="",
                       files=(), **kw)


def _write_false_positive(repo: Path, **kw) -> Path:
    """A case an engine declined as a false positive."""
    return _write_case(repo, kind=RemediationKind.NO_ACTION,
                       disposition=Disposition.FALSE_POSITIVE, summary="",
                       files=(), **kw)


def test_copies_report_into_security_remediation(tmp_path: Path) -> None:
    repo = _scan_repo(tmp_path)
    _write_case(repo)
    augment_reports(repo)
    assert (repo / "security-remediation" / "demo_report.sarif").exists()
    assert (repo / "security-remediation" / "demo_report.md").exists()


def test_sarif_gains_remediation_block(tmp_path: Path) -> None:
    repo = _scan_repo(tmp_path)
    _write_case(repo)
    augment_reports(repo)
    doc = json.loads((repo / "security-remediation" / "demo_report.sarif").read_text())
    block = _props(doc["runs"][0]["results"][0])["remediation"]
    assert block["remediationStatus"] == "remediated"
    assert "parameterized JQL" in block["remediationReason"]


def test_scan_original_untouched(tmp_path: Path) -> None:
    repo = _scan_repo(tmp_path)
    _write_case(repo)
    augment_reports(repo)
    scan = json.loads((repo / "security-scan" / "demo_report.sarif").read_text())
    assert "remediation" not in _props(scan["runs"][0]["results"][0])


def test_md_gains_remediation_section(tmp_path: Path) -> None:
    repo = _scan_repo(tmp_path)
    _write_case(repo)
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    assert "### Remediation" in md
    assert "**Status:** remediated" in md
    assert "**Summary:** parameterized JQL" in md
    assert "**Approach:**" in md
    assert "`app/svc.py`" in md


def test_files_touched_deduplicated(tmp_path: Path) -> None:
    """Each touched file is listed only once even if the DTO repeats it."""
    repo = _scan_repo(tmp_path)
    _write_case(repo, files=("app/svc.py", "app/svc.py", "app/util.py", "app/svc.py"))
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    assert md.count("`app/svc.py`") == 1
    assert md.count("`app/util.py`") == 1


def test_idempotent_no_duplicate_section(tmp_path: Path) -> None:

    repo = _scan_repo(tmp_path)
    _write_case(repo)
    augment_reports(repo)
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    assert md.count("### Remediation") == 1
    doc = json.loads((repo / "security-remediation" / "demo_report.sarif").read_text())
    assert isinstance(_props(doc["runs"][0]["results"][0])["remediation"], dict)


def test_policy_denied_maps_to_deny(tmp_path: Path) -> None:
    repo = _scan_repo(tmp_path)
    _write_denied(repo, triage={"final_verdict": "REJECT",
                                "policy_reason": "CWE-89 denied by policy"})
    augment_reports(repo)
    doc = json.loads((repo / "security-remediation" / "demo_report.sarif").read_text())
    block = _props(doc["runs"][0]["results"][0])["remediation"]
    assert block["remediationStatus"] == "deny"
    assert "denied by policy" in block["remediationReason"]
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    assert "**Status:** deny" in md


def test_policy_denied_without_sidecar_still_reads_deny(tmp_path: Path) -> None:
    """The bucket comes from the disposition, so a missing triage sidecar cannot
    downgrade a policy denial into a generic skip — only its reason gets less specific."""
    repo = _scan_repo(tmp_path)
    _write_denied(repo)
    augment_reports(repo)
    doc = json.loads((repo / "security-remediation" / "demo_report.sarif").read_text())
    block = _props(doc["runs"][0]["results"][0])["remediation"]
    assert block["remediationStatus"] == "deny"
    assert block["remediationReason"] == "policy gate denied automated remediation"


def test_false_positive_maps_to_skipped(tmp_path: Path) -> None:
    repo = _scan_repo(tmp_path)
    _write_false_positive(repo)
    augment_reports(repo)
    doc = json.loads((repo / "security-remediation" / "demo_report.sarif").read_text())
    block = _props(doc["runs"][0]["results"][0])["remediation"]
    assert block["remediationStatus"] == "skipped"
    assert block["remediationReason"] == "finding rejected as a false positive"


def test_validated_verdict_maps_to_remediated(tmp_path: Path) -> None:
    """A case the validator confirmed FIXED must land in the 'remediated' bucket,
    not fall through to 'skipped' (which would mislabel a confirmed fix on an
    out-of-order augment re-run)."""
    repo = _scan_repo(tmp_path)
    _write_case(repo, decision=Decision.FIXED, summary="confirmed fixed by s11")
    augment_reports(repo)
    doc = json.loads((repo / "security-remediation" / "demo_report.sarif").read_text())
    block = _props(doc["runs"][0]["results"][0])["remediation"]
    assert block["remediationStatus"] == "remediated"
    assert "confirmed fixed by s11" in block["remediationReason"]
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    assert "**Status:** remediated" in md


def test_failed_validation_maps_to_skipped_with_rework_reason(tmp_path: Path) -> None:
    """A fix that landed but did NOT pass review is not remediated, and says why."""
    repo = _scan_repo(tmp_path)
    _write_case(repo, decision=Decision.NOT_FIXED, summary="")
    augment_reports(repo)
    doc = json.loads((repo / "security-remediation" / "demo_report.sarif").read_text())
    block = _props(doc["runs"][0]["results"][0])["remediation"]
    assert block["remediationStatus"] == "skipped"
    assert block["remediationReason"] == (
        "fix applied but failed validation; needs rework")


def test_inconclusive_validation_does_not_claim_no_fix_was_applied(tmp_path: Path) -> None:
    """A fix that landed and whose validation came back INCONCLUSIVE (CaseState.OPEN,
    the re-validatable path) must not be reported with "remediation not applied" --
    a fix WAS applied; only the validation verdict is still pending."""
    repo = _scan_repo(tmp_path)
    _write_case(repo, decision=Decision.INCONCLUSIVE, summary="")
    augment_reports(repo)
    doc = json.loads((repo / "security-remediation" / "demo_report.sarif").read_text())
    block = _props(doc["runs"][0]["results"][0])["remediation"]
    assert block["remediationStatus"] == "skipped"
    assert block["remediationReason"] == (
        "fix applied; validation inconclusive, pending re-validation")
    assert "not applied" not in block["remediationReason"]


def test_no_change_claim_inconclusive_validation_does_not_claim_a_fix_was_applied(
    tmp_path: Path,
) -> None:
    """A declined (no_action/NOT_APPLICABLE) case that S11 recorded INCONCLUSIVE never
    had code change in the first place -- unlike the genuine-patch INCONCLUSIVE case
    above, saying "fix applied" here would be false."""
    repo = _scan_repo(tmp_path)
    _write_case(repo, kind=RemediationKind.NO_ACTION, disposition=Disposition.NOT_APPLICABLE,
               summary="", files=(), decision=Decision.INCONCLUSIVE)
    augment_reports(repo)
    doc = json.loads((repo / "security-remediation" / "demo_report.sarif").read_text())
    block = _props(doc["runs"][0]["results"][0])["remediation"]
    assert block["remediationStatus"] == "skipped"
    assert block["remediationReason"] == (
        "engine reported no fix was needed; S11 could not independently confirm it")
    assert "fix applied" not in block["remediationReason"]


def test_no_change_claim_never_reviewed_does_not_imply_s11_tried(tmp_path: Path) -> None:
    """A declined case with no verdict at all (S11 off -- the packaged default) must not
    say "S11 could not confirm it": S11 never ran, so it never tried and failed."""
    repo = _scan_repo(tmp_path)
    _write_case(repo, kind=RemediationKind.NO_ACTION, disposition=Disposition.NOT_APPLICABLE,
               summary="", files=())  # no `decision=` -- no verdict attached
    augment_reports(repo)
    doc = json.loads((repo / "security-remediation" / "demo_report.sarif").read_text())
    block = _props(doc["runs"][0]["results"][0])["remediation"]
    assert block["remediationStatus"] == "skipped"
    assert block["remediationReason"] == (
        "engine reported no fix was needed; not independently reviewed")
    assert "S11 could not" not in block["remediationReason"]


def test_already_resolved_says_no_patch_and_that_s11_does_not_review_it(
    tmp_path: Path,
) -> None:
    """S11 skips already_resolved and persists nothing, so the report is its only record;
    it must not claim a diff was written and is "awaiting validation"."""
    repo = _scan_repo(tmp_path)
    _write_case(repo, kind=RemediationKind.ALREADY_RESOLVED, summary="", files=())
    augment_reports(repo)
    doc = json.loads((repo / "security-remediation" / "demo_report.sarif").read_text())
    block = _props(doc["runs"][0]["results"][0])["remediation"]
    assert block["remediationStatus"] == "remediated"
    assert block["remediationReason"] == (
        "vulnerability already absent; no patch needed (already_resolved: S10 closed "
        "this case with no patch; S11 does not review it)")
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    assert "S11 does not review it" in md
    assert "awaiting validation" not in md
    assert "written as a unified diff" not in md


def test_unprocessed_finding_gets_skipped_block_and_section(tmp_path: Path) -> None:
    # Two findings in the report, but only finding #1 has a DTO. Finding #2 was
    # never processed → it must still get an explicit skipped block + section.
    repo = _scan_repo(tmp_path)
    # add a second result + finding to the scan report
    import json as _json
    sarif = _json.loads((repo / "security-scan" / "demo_report.sarif").read_text())
    sarif["runs"][0]["results"].append({
        "ruleId": "CWE-89", "level": "error",
        "message": {"text": "SQL injection in reporting query"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "app/reports.py"},
            "region": {"startLine": 50}}}],
        "properties": {"severity": "high"},
    })
    (repo / "security-scan" / "demo_report.sarif").write_text(_json.dumps(sarif, indent=2))
    md = (repo / "security-scan" / "demo_report.md").read_text()
    md += "\n### 2. [HIGH] SQL injection in reporting query\n\n#### Description\nUnsafe query.\n"
    (repo / "security-scan" / "demo_report.md").write_text(md)

    _write_case(repo)  # only finding #1
    augment_reports(repo)

    doc = json.loads((repo / "security-remediation" / "demo_report.sarif").read_text())
    results = doc["runs"][0]["results"]
    # both results carry a remediation block
    assert all("remediation" in _props(r) for r in results)
    by_rule = {r["ruleId"]: _props(r)["remediation"]["remediationStatus"] for r in results}
    assert by_rule["CWE-862"] == "remediated"
    assert by_rule["CWE-89"] == "skipped"
    # MD has a skipped section for the unprocessed finding
    out_md = (repo / "security-remediation" / "demo_report.md").read_text()
    assert out_md.count("### Remediation") == 2
    assert "finding not processed for remediation" in out_md


def test_md_gains_remediation_summary(tmp_path: Path) -> None:
    repo = _scan_repo(tmp_path)
    _write_case(repo)
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    assert "## Remediation Summary" in md
    assert "- Total findings (true positive): 1" in md
    assert "- Findings in scope for remediation: 1" in md
    assert "- Remediated: 1" in md
    assert "- Success Rate(remediated/true positive): 100%" in md


def test_summary_in_scope_is_case_count(tmp_path: Path) -> None:
    # 3 findings (3 case folders): one remediated, one false positive, one policy-denied.
    # "In scope" == a case file exists == 3, regardless of outcome.
    repo = _scan_repo(tmp_path)
    _write_case(repo, slug="01_a", title="Missing authz on mutations",
                file="app/svc.py", line_start=134)
    _write_false_positive(repo, slug="02_b", title="FP finding",
                          file="app/fp.py", line_start=1)
    _write_denied(repo, slug="03_c", title="Denied finding",
                  file="app/d.py", line_start=2,
                  triage={"final_verdict": "REJECT",
                          "policy_reason": "CWE-89 denied by policy"})
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    # true positives = 3 total - 1 FP = 2; in scope = 3 cases; remediated = 1.
    assert "- Total findings (true positive): 2" in md
    assert "- Findings in scope for remediation: 3" in md
    assert "- Remediated: 1" in md
    # The label says "/true positive", so the rate must divide by true
    # positives (2), not in-scope (3): 1 / 2 = 50%, not 1 / 3 = 33%.
    assert "- Success Rate(remediated/true positive): 50%" in md


def _spent(prompt: int, completion: int) -> Provenance:
    return Provenance(engine="test", prompt_tokens=prompt, completion_tokens=completion,
                      total_tokens=prompt + completion)


def test_summary_sums_s10_tokens_and_says_s11_did_not_run(tmp_path: Path) -> None:
    repo = _scan_repo(tmp_path)
    _write_case(repo, slug="01_a", remediated_by=_spent(17827, 4267))
    _write_case(repo, slug="02_b", title="Other", file="app/o.py", line_start=1,
                remediated_by=_spent(173, 33))
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    assert "- S10 tokens (prompt / completion / total): 18000 / 4300 / 22300\n" in md
    assert "- S11 tokens (prompt / completion / total): not run\n" in md


def test_summary_reports_unavailable_not_zero_when_no_usage_was_reported(
    tmp_path: Path,
) -> None:
    repo = _scan_repo(tmp_path)
    _write_case(repo, decision=Decision.FIXED)  # both Provenances carry no tokens
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    assert "- S10 tokens (prompt / completion / total): unavailable\n" in md
    assert "- S11 tokens (prompt / completion / total): unavailable\n" in md


def test_summary_counts_cases_that_reported_no_usage(tmp_path: Path) -> None:
    repo = _scan_repo(tmp_path)
    _write_case(repo, slug="01_a", decision=Decision.FIXED,
                verdict_by=_spent(67001, 26367))
    _write_case(repo, slug="02_b", title="Other", file="app/o.py", line_start=1,
                decision=Decision.INCONCLUSIVE)
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    assert ("- S11 tokens (prompt / completion / total): 67001 / 26367 / 93368 "
            "(1 of 2 reported no usage)\n") in md


def test_s11_augment_refreshes_the_summary_with_its_tokens(tmp_path: Path) -> None:
    """S11 writes its verdicts after S10 rendered the summary; its augment must re-render it."""
    from vvaharness.validation.report import augment_reports as validation_augment

    repo = _scan_repo(tmp_path)
    case_dir = _write_case(repo, remediated_by=_spent(10, 5))
    augment_reports(repo)
    md_path = repo / "security-remediation" / "demo_report.md"
    assert "- S11 tokens (prompt / completion / total): not run\n" in md_path.read_text()

    case_path = case_dir / "finding_case.json"
    FindingCase.read(case_path).with_verdict(Verdict(
        decision=Decision.FIXED, rationale="ok", produced_by=_spent(100, 20),
    )).write(case_path)
    validation_augment(repo, [])

    md = md_path.read_text()
    assert md.count("## Remediation Summary") == 1
    assert "- S10 tokens (prompt / completion / total): 10 / 5 / 15\n" in md
    assert "- S11 tokens (prompt / completion / total): 100 / 20 / 120\n" in md


def test_summary_idempotent(tmp_path: Path) -> None:
    repo = _scan_repo(tmp_path)
    _write_case(repo)
    augment_reports(repo)
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    assert md.count("## Remediation Summary") == 1


def test_no_dtos_no_copy(tmp_path: Path) -> None:


    # security-scan/ present but no remediation DTOs → best-effort no-op.
    repo = _scan_repo(tmp_path)
    augment_reports(repo)
    assert not (repo / "security-remediation" / "demo_report.sarif").exists()


def test_missing_scan_report_no_crash(tmp_path: Path) -> None:
    # DTO present but no security-scan report → no crash, no copied report.
    _write_case(tmp_path)
    augment_reports(tmp_path)
    assert not (tmp_path / "security-remediation" / "demo_report.sarif").exists()


def test_md_summary_escapes_markdown_and_html(tmp_path: Path) -> None:
    """A model-controlled remediation summary containing Markdown/HTML must be
    neutralised in the rendered Markdown report — no raw tags, no active emphasis
    or links, and the structural ``### Remediation`` heading cannot be forged by
    embedded newlines."""
    repo = _scan_repo(tmp_path)
    nasty = (
        "<script>alert(1)</script> **bold** `code` "
        "[click](http://evil)\n### Remediation\n- **Status:** Fixed"
    )
    _write_case(repo, summary=nasty)
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()

    # Raw HTML tags are entity-escaped (inert in an HTML-capable renderer).
    assert "<script>" not in md
    assert "&lt;script&gt;" in md
    # Markdown metacharacters in the untrusted value are backslash-escaped.
    assert "\\*\\*bold\\*\\*" in md
    assert "\\`code\\`" in md
    assert "\\[click\\]" in md
    # The forged heading + embedded newline cannot create a second Remediation
    # block: only the genuine harness-emitted heading exists.
    assert md.count("### Remediation") == 1


def test_md_file_names_are_safe_code_spans(tmp_path: Path) -> None:
    """A malicious touched-file name with a backtick cannot break out of its
    inline code span to inject Markdown/HTML."""
    repo = _scan_repo(tmp_path)
    _write_case(repo, files=("app/svc.py`<script>bad</script>",))
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    # No raw tag survives; angle brackets are entity-escaped inside the span.
    assert "<script>" not in md
    assert "&lt;script&gt;bad&lt;/script&gt;" in md
    # The embedded backtick is stripped so the code span cannot be broken out of.
    assert "app/svc.py`" not in md


def test_md_escape_folds_unicode_line_separators() -> None:
    """U+2028/U+2029/NEL are honoured by str.splitlines() and some renderers, so an escaped value carrying one could still forge a second ``### Remediation`` heading."""
    from vvaharness.remediation_agent.report_augment.mdsafe import _md_escape
    for sep in ("\u2028", "\u2029", "\x85"):
        out = _md_escape(f"fixed{sep}### Remediation")
        assert "\n" not in out and sep not in out
        assert out == "fixed \\#\\#\\# Remediation"


def test_md_escape_strips_bidi_and_zero_width() -> None:
    """Bidi overrides / zero-width chars / BOM must be stripped so a status or summary cannot be visually reversed or hide content (Trojan-Source)."""
    from vvaharness.remediation_agent.report_augment.mdsafe import _md_escape
    out = _md_escape("fi\u202exed\u200b sta\ufefftus")
    assert out == "fixed status"


def test_md_code_span_strips_backtick_and_invisibles() -> None:
    from vvaharness.remediation_agent.report_augment.mdsafe import _md_code_span
    out = _md_code_span("app/`sv\u202ec\u2028.py")
    # Backtick stripped, bidi stripped, line separator folded to a space.
    assert out == "`app/svc .py`"


def test_mdsafe_shares_models_render_boundary_regexes() -> None:
    """Guard against re-duplication: mdsafe must keep using the shared render-boundary regexes from vvaharness.models, not a private copy."""
    from vvaharness import models
    from vvaharness.remediation_agent.report_augment import mdsafe
    assert mdsafe._MD_INVISIBLE_RX is models._MD_INVISIBLE_RX
    assert mdsafe._MD_LINEBREAK_RX is models._MD_LINEBREAK_RX


def _scan_repo_two_findings(tmp_path: Path, t1: str, t2: str) -> Path:
    """A scan report (SARIF + MD) carrying two findings with the given titles."""
    scan = tmp_path / "security-scan"
    scan.mkdir(parents=True)
    sarif = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Agentic SAST"}},
            "results": [
                {"ruleId": "CWE-89", "level": "error",
                 "message": {"text": t1},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": "app/a.py"},
                     "region": {"startLine": 10}}}]},
                {"ruleId": "CWE-89", "level": "error",
                 "message": {"text": t2},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": "app/b.py"},
                     "region": {"startLine": 20}}}]},
            ],
        }],
    }
    (scan / "demo_report.sarif").write_text(json.dumps(sarif, indent=2))
    (scan / "demo_report.md").write_text(
        "# Agentic SAST — demo\n\n## Findings (2)\n\n"
        f"### 1. [HIGH] {t1}\n\n#### Description\nfirst.\n\n"
        f"### 2. [HIGH] {t2}\n\n#### Description\nsecond.\n")
    return tmp_path


def _remediation_section_for(md: str, heading_title: str) -> str:
    """Return the text of the finding segment whose heading carries *heading_title*.

    Bounds the segment by the NEXT numbered finding heading (``### N.``) so the
    inserted ``### Remediation`` subsection stays inside it."""
    import re as _re
    start = md.index(f"] {heading_title}")
    m = _re.search(r"\n### \d+\. ", md[start + 1:])
    end = (start + 1 + m.start()) if m else len(md)
    return md[start:end]


def test_md_overlapping_titles_match_correct_section(tmp_path: Path) -> None:
    """Two findings with overlapping titles must each receive THEIR OWN
    remediation result, not be cross-matched by substring."""
    t1 = "SQL injection"
    t2 = "SQL injection in reporting query"
    repo = _scan_repo_two_findings(tmp_path, t1, t2)
    _write_case(repo, slug="01_a", title=t1, file="app/a.py", line_start=10,
               summary="fix for short title")
    _write_case(repo, slug="02_b", title=t2, file="app/b.py", line_start=20,
               summary="fix for long title")
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()

    seg1 = _remediation_section_for(md, t1)
    seg2 = _remediation_section_for(md, t2)
    # Each finding's own remediation summary lands under its own heading.
    assert "fix for short title" in seg1
    assert "fix for long title" not in seg1
    assert "fix for long title" in seg2
    assert "fix for short title" not in seg2


def test_md_duplicate_titles_at_different_locations_each_get_own_block(
        tmp_path: Path) -> None:
    """Two findings can share the SAME exact title (same root cause, different
    file/line) without being ambiguous: the SARIF side already disambiguates them
    by location, and the Markdown augmenter must reuse that match (by report
    ordinal) rather than falling back to its own title-only comparison, which
    cannot tell the two apart and used to render both as skipped."""
    t = "Hardcoded credential"
    repo = _scan_repo_two_findings(tmp_path, t, t)
    _write_case(repo, slug="01_a", title=t, file="app/a.py", line_start=10,
               summary="unique-summary-A")
    _write_case(repo, slug="02_b", title=t, file="app/b.py", line_start=20,
               summary="unique-summary-B")
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    seg1 = _remediation_section_for(md, t)
    # two segments share the same heading text, so bound the second from where the first ends
    seg2 = md[md.index(seg1) + len(seg1):]
    assert "unique-summary-A" in seg1 and "unique-summary-B" not in seg1
    assert "unique-summary-B" in seg2 and "unique-summary-A" not in seg2
    assert "finding not processed for remediation" not in md


def test_md_ordinal_collision_falls_back_instead_of_misattributing(
        tmp_path: Path) -> None:
    """Two DIFFERENT cases resolving (via the no-fingerprint loc/title fallback)
    to the SAME SARIF row is not a safe ordinal match for either — the ordinal
    map must drop that row rather than hand one case's heading the other case's
    summary (last-write-wins would do exactly that)."""
    t = "Hardcoded credential"
    repo = _scan_repo_two_findings(tmp_path, t, t)
    # Collapse the second SARIF result onto the first result's exact location, so
    # BOTH cases resolve (by location fallback, no fingerprint) to results[0];
    # results[1] then matches neither case.
    sarif_path = repo / "security-scan" / "demo_report.sarif"
    doc = json.loads(sarif_path.read_text())
    doc["runs"][0]["results"][1]["locations"] = doc["runs"][0]["results"][0]["locations"]
    sarif_path.write_text(json.dumps(doc, indent=2))
    _write_case(repo, slug="01_a", title=t, file="app/a.py", line_start=10,
               summary="unique-summary-A")
    _write_case(repo, slug="02_b", title=t, file="app/b.py", line_start=20,
               summary="unique-summary-B")
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    # The collision drops the shared ordinal; both headings fall back to the
    # (also ambiguous, since the titles collide too) title match and skip —
    # neither one is handed the OTHER case's summary.
    assert "unique-summary-A" not in md
    assert "unique-summary-B" not in md


def test_md_duplicate_titles_fail_closed_without_sarif_signal(
        tmp_path: Path) -> None:
    """When the SARIF side has nothing to offer (e.g. no results at all) the
    Markdown augmenter has no ordinal match to fall back on, and its own
    title-only comparison still correctly refuses to guess between two cases
    that share an exact title — the original CWE-345 fail-closed path is
    unchanged for the case it was actually meant for."""
    t = "Hardcoded credential"
    repo = _scan_repo_two_findings(tmp_path, t, t)
    sarif_path = repo / "security-scan" / "demo_report.sarif"
    doc = json.loads(sarif_path.read_text())
    doc["runs"][0]["results"] = []
    sarif_path.write_text(json.dumps(doc, indent=2))
    _write_case(repo, slug="01_a", title=t, file="app/a.py", line_start=10,
               summary="unique-summary-A")
    _write_case(repo, slug="02_b", title=t, file="app/b.py", line_start=20,
               summary="unique-summary-B")
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    assert "unique-summary-A" not in md
    assert "unique-summary-B" not in md
    assert md.count("finding not processed for remediation") == 2


def test_explicit_report_path_is_honoured(tmp_path: Path) -> None:
    """Passing the explicit canonical report binds augmentation to THAT file."""
    repo = _scan_repo(tmp_path)
    _write_case(repo)
    report_md = repo / "security-scan" / "demo_report.md"
    augment_reports(repo, report_md)
    assert (repo / "security-remediation" / "demo_report.sarif").exists()
    out_md = (repo / "security-remediation" / "demo_report.md").read_text()
    assert "### Remediation" in out_md


def test_planted_report_does_not_win_over_explicit(tmp_path: Path) -> None:
    """A planted, lexically-newer report in security-scan/ must NOT be selected
    when the caller passes the real canonical report."""
    repo = _scan_repo(tmp_path)
    _write_case(repo)
    scan = repo / "security-scan"
    # Plant a newer (sorts last) attacker report whose findings differ.
    (scan / "zzz_99999999T999999Z_report.sarif").write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Agentic SAST"}},
                  "results": [{"ruleId": "CWE-1", "level": "note",
                               "message": {"text": "planted"},
                               "locations": [{"physicalLocation": {
                                   "artifactLocation": {"uri": "evil.py"},
                                   "region": {"startLine": 1}}}]}]}],
    }, indent=2))
    (scan / "zzz_99999999T999999Z_report.md").write_text(
        "# planted\n\n## Findings (1)\n\n### 1. [LOW] planted\n\n#### Description\nx.\n")

    real_md = scan / "demo_report.md"
    augment_reports(repo, real_md)
    # The canonical demo report is the one copied + augmented, not the planted one.
    assert (repo / "security-remediation" / "demo_report.sarif").exists()
    assert not (repo / "security-remediation"
                / "zzz_99999999T999999Z_report.sarif").exists()


def test_glob_fallback_refuses_ambiguous_multiple_reports(tmp_path: Path) -> None:
    """With NO explicit report and MULTIPLE candidates present, the glob fallback
    must refuse to guess (the old newest-wins was tamperable) — nothing copied."""
    repo = _scan_repo(tmp_path)
    _write_case(repo)
    scan = repo / "security-scan"
    (scan / "second_20990101T000000Z_report.sarif").write_text(
        json.dumps(_SARIF, indent=2))
    (scan / "second_20990101T000000Z_report.md").write_text(_MD)
    augment_reports(repo)  # no explicit report → ambiguous → bail
    assert not (repo / "security-remediation" / "demo_report.sarif").exists()
    assert not (repo / "security-remediation"
                / "second_20990101T000000Z_report.sarif").exists()


def test_glob_fallback_single_report_still_works(tmp_path: Path) -> None:
    """Back-compat: with exactly one report and no explicit path, the glob
    fallback still augments it."""
    repo = _scan_repo(tmp_path)
    _write_case(repo)
    augment_reports(repo)  # single report present → proceed
    assert (repo / "security-remediation" / "demo_report.sarif").exists()




# ── fingerprint-first matching ─────

def _fingerprinted_sarif() -> dict:
    """Two results at the SAME (file, line) — the multi-CWE pileup — each
    with its inline vvaFindingId/v1 fingerprint."""
    def _res(cwe: str, case_id: str, title: str) -> dict:
        return {
            "ruleId": cwe, "level": "error",
            "message": {"text": f"{title}  [CVSS 9.8]"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "app/svc.py"},
                "region": {"startLine": 134}}}],
            "partialFingerprints": {"vvaFindingId/v1": case_id},
        }
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Agentic SAST"}},
        "results": [_res("CWE-862", "vvaf1_" + "a" * 32, "Missing authz"),
                    _res("CWE-352", "vvaf1_" + "b" * 32, "CSRF on mutations")]}]}


def _write_minted_case(repo: Path, *, case_id: str, slug: str, title: str):
    d = repo / "security-remediation" / slug
    d.mkdir(parents=True, exist_ok=True)
    case = FindingCase(
        case_id=case_id,
        finding=Finding(title=title, file="app/svc.py", line_start=134,
                        vuln_class="injection", case_id=case_id),
    ).with_attempt(Remediation(
        kind=RemediationKind.EDITS_APPLIED, summary="fixed",
        files_touched=("app/svc.py",),
        produced_by=Provenance(engine="test")))
    case.write(d / "finding_case.json")


def test_fingerprint_disambiguates_same_line_multi_cwe(tmp_path: Path) -> None:
    """The loc tuple piles same-line cases onto result #1 (the other result
    reads falsely 'skipped'); the fingerprint routes each block home."""
    repo = tmp_path
    scan = repo / "security-scan"
    scan.mkdir(parents=True)
    (scan / "demo_report.sarif").write_text(json.dumps(_fingerprinted_sarif(), indent=2))
    (scan / "demo_report.md").write_text(_MD)
    _write_minted_case(repo, case_id="vvaf1_" + "b" * 32,
                       slug="01_csrf", title="CSRF on mutations")
    _write_minted_case(repo, case_id="vvaf1_" + "a" * 32,
                       slug="02_authz", title="Missing authz")
    augment_reports(repo)
    sarif = repo / "security-remediation" / "demo_report.sarif"
    results = json.loads(sarif.read_text())["runs"][0]["results"]
    statuses = [_props(r)["remediation"]["remediationStatus"] for r in results]
    assert "skipped" not in statuses          # both matched, neither falsely skipped


def test_foreign_fingerprint_result_excluded_from_fallback(tmp_path: Path) -> None:
    doc = _fingerprinted_sarif()
    doc["runs"][0]["results"] = doc["runs"][0]["results"][:1]
    repo = tmp_path
    scan = repo / "security-scan"
    scan.mkdir(parents=True)
    (scan / "demo_report.sarif").write_text(json.dumps(doc, indent=2))
    (scan / "demo_report.md").write_text(_MD)
    # a case whose id appears in NO SARIF (e.g. stale artifacts): the lone
    # result carries a different fingerprint, so it must not absorb the block
    _write_minted_case(repo, case_id="vvaf1_" + "c" * 32,
                       slug="01_stranger", title="Missing authz")
    augment_reports(repo)
    sarif = repo / "security-remediation" / "demo_report.sarif"
    result = json.loads(sarif.read_text())["runs"][0]["results"][0]
    assert _props(result)["remediation"]["remediationStatus"] == "skipped"


# ── one row, N cases: the S9 duplicate-emit guard's alias list ───────────────


def _write_minted_denied_case(repo: Path, *, case_id: str, slug: str, title: str):
    """A policy-denied case carrying an explicit minted id, so it can be the twin."""
    d = repo / "security-remediation" / slug
    d.mkdir(parents=True, exist_ok=True)
    FindingCase(
        case_id=case_id,
        finding=Finding(title=title, file="app/svc.py", line_start=134,
                        vuln_class="injection", case_id=case_id),
    ).with_attempt(Remediation(
        kind=RemediationKind.NO_ACTION, summary="",
        disposition=Disposition.POLICY_DENIED,
        produced_by=Provenance(engine="test"))).write(d / "finding_case.json")


# (the aliased-SARIF shape comes from the shared `aliased_sarif` conftest fixture)


def test_alias_case_never_overwrites_the_survivors_block(
        tmp_path: Path, aliased_sarif) -> None:
    """Both cases match the one row; the row keeps the block its OWN fingerprint
    promises and the alias's status is recorded beside it.

    The defect: a blind ``match["remediation"] = …`` let the twin's block land
    on the survivor's row, so the row whose fingerprint says case-A shipped
    case-B's "deny" — a consumer read "policy-denied" for a fixed finding."""
    survivor = "vvaf1_" + "a" * 32
    twin = "vvaf1_" + "b" * 32
    repo = tmp_path
    scan = repo / "security-scan"
    scan.mkdir(parents=True)
    (scan / "demo_report.sarif").write_text(
        json.dumps(aliased_sarif(survivor, twin), indent=2))
    (scan / "demo_report.md").write_text(_MD)
    _write_minted_case(repo, case_id=survivor, slug="01_authz",
                       title="Missing authz")
    # processed second, so the pre-fix overwrite always cost the survivor
    _write_minted_denied_case(repo, case_id=twin, slug="02_denied",
                              title="Missing authz")
    augment_reports(repo)
    result = json.loads(
        (repo / "security-remediation" / "demo_report.sarif").read_text()
    )["runs"][0]["results"][0]
    assert _props(result)["remediation"]["remediationStatus"] == "remediated"
    assert _props(result)["remediationAliases"][twin]["remediationStatus"] == "deny"


# ── segmentation across ``## ``-level headings between finding sections ──────


_MD_WITH_POSTURE = """# Agentic SAST — demo

## Findings (1)

### 1. [HIGH] Missing authz on mutations

#### Description
Unauthenticated mutation endpoints.

## Posture Findings (1)

_Build, deploy, and dependency-posture findings._

### 2. [LOW] Unmaintained base image

#### Description
Old base image.
"""


def test_md_block_stays_above_an_interleaved_posture_heading(tmp_path: Path) -> None:
    """`## Posture Findings` sits BETWEEN finding sections; segmenting on
    `### ` alone attached finding #1's Remediation block below the posture
    heading and its intro text."""
    repo = _scan_repo(tmp_path)
    (repo / "security-scan" / "demo_report.md").write_text(_MD_WITH_POSTURE)
    _write_case(repo, summary="MAIN-BLOCK")
    augment_reports(repo)
    md = (repo / "security-remediation" / "demo_report.md").read_text()
    # one real section + one skipped section for the unprocessed posture finding
    assert md.count("### Remediation") == 2
    # finding #1's block sits ABOVE the posture heading, not under it
    assert md.index("MAIN-BLOCK") < md.index("## Posture Findings")
    # the posture intro text is preserved verbatim below the heading
    assert "_Build, deploy, and dependency-posture findings._" in md
    # the report-level summary still lands at the very end
    assert md.rindex("## Remediation Summary") > md.rindex("### 2. [LOW]")
