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

"""Unit tests for vvaharness.models data contracts.

Pure pydantic models — no network, no LLM, no subprocess. Deterministic.
Focus: Finding uses line_start (not line), model defaults/validation,
the LLM-output coercion validators, and the Severity/VulnClass enums.
"""
import json
import re

import pytest
from pydantic import ValidationError

from vvaharness.models import (
    Asset,
    Chain,
    Control,
    ContextPackage,
    DroppedFinding,
    DupLocation,
    EntryPoint,
    Finding,
    InvestigationUnit,
    ScanMetrics,
    ScopeEntry,
    Severity,
    Sink,
    TaskManifest,
    Threat,
    UnitSize,
    VulnClass,
)


def _minimal_finding(**overrides):
    """Finding with all required fields filled; override as needed."""
    base = dict(
        chunk_id="chunk-01",
        file="src/app.c",
        line_start=42,
        line_end=48,
        vuln_class=VulnClass.HEAP_OVERFLOW,
        title="heap overflow in parse",
        description="An attacker-controlled length leads to heap overflow.",
        code_snippet="memcpy(dst, src, len);",
    )
    base.update(overrides)
    return Finding(**base)


def test_finding_uses_line_start_not_line():
    f = _minimal_finding(line_start=100, line_end=120)
    assert f.line_start == 100
    assert f.line_end == 120
    # The field is line_start; there is no `line` attribute on Finding.
    assert not hasattr(f, "line")


def test_finding_requires_line_start_and_line_end():
    # Omitting line_start must raise — it is a required field with no default.
    with pytest.raises(ValidationError):
        Finding(
            chunk_id="c",
            file="f.c",
            line_end=10,
            vuln_class=VulnClass.OTHER,
            title="t",
            description="d",
            code_snippet="s",
            )


def test_finding_defaults():
    f = _minimal_finding()
    # Optional fields default to safe empties / None.
    assert f.cwe is None
    assert f.impact == ""
    assert f.exploit_scenario == ""
    assert f.preconditions == []
    assert f.recommendation == ""
    assert f.source_ref is None
    assert f.sink_ref is None
    assert f.duplicates == []
    # Step-6 verification fields default unset.
    assert f.verdict is None
    assert f.verdict_confidence is None
    assert f.cvss_vector is None
    assert f.cvss_score is None
    # Post-s7 enrichment defaults.
    assert f.vsvs_score is None
    assert f.offensive_priority is None


def test_canonical_key_buckets_line_number():
    a = _minimal_finding(line_start=142)
    b = _minimal_finding(line_start=145)
    # Same file + vuln_class + cwe + line bucket (//10) → identical identity.
    assert a.canonical_key() == b.canonical_key()
    assert a.canonical_key() == ("src/app.c", 14, VulnClass.HEAP_OVERFLOW, a.cwe)


def test_canonical_key_distinct_across_bucket_boundary():
    a = _minimal_finding(line_start=149)
    b = _minimal_finding(line_start=150)
    assert a.canonical_key() != b.canonical_key()


def test_canonical_key_separates_co_located_distinct_cwes():
    # A cookie set without HttpOnly (CWE-1004) and without Secure (CWE-614) is two
    # defects at one line. VulnClass folds both onto the same member, so keying on
    # vuln_class alone collapsed one of them away.
    a = _minimal_finding(line_start=105, cwe="CWE-1004")
    b = _minimal_finding(line_start=105, cwe="CWE-614")
    assert a.vuln_class == b.vuln_class
    assert a.canonical_key(5) != b.canonical_key(5)


def test_severity_string_values():
    assert Severity.CRITICAL.value == "critical"
    assert Severity.HIGH.value == "high"
    assert Severity.MEDIUM.value == "medium"
    assert Severity.LOW.value == "low"
    assert Severity.INFO.value == "info"
    # str-Enum: members compare equal to their string value.
    assert Severity.CRITICAL == "critical"


def test_severity_constructed_from_string():
    assert Severity("critical") is Severity.CRITICAL
    assert Severity("info") is Severity.INFO


def test_severity_rejects_unknown_value():
    with pytest.raises(ValueError):
        Severity("catastrophic")


def test_vuln_class_values():
    assert VulnClass.UAF.value == "use-after-free"
    assert VulnClass.INJECTION.value == "injection"
    assert VulnClass.DESERIALIZATION.value == "unsafe-deserialization"
    assert VulnClass("logic-flaw") is VulnClass.LOGIC


def test_control_kind_exact_value():
    assert Control(name="gw", kind="auth").kind == "auth"


def test_control_kind_alias_maps_to_member():
    assert Control(name="gw", kind="authentication").kind == "auth"
    assert Control(name="waf", kind="WAF").kind == "input-validation"
    assert Control(name="sb", kind="seccomp").kind == "sandbox"


def test_control_kind_unknown_falls_back_to_other():
    assert Control(name="x", kind="quantum-shield").kind == "other"


def test_asset_sensitivity_default_and_alias():
    assert Asset(name="db").sensitivity == "medium"
    assert Asset(name="db", sensitivity="crit").sensitivity == "critical"
    assert Asset(name="db", sensitivity="bogus").sensitivity == "medium"


def test_threat_actor_alias_and_default():
    t = Threat(surface_files=[],
        id="T1", threat="RCE", actor="anonymous", surface="api",
        asset="db", impact="critical", likelihood="likely",
    )
    assert t.actor == "remote_unauth"


def test_threat_actor_unknown_falls_back():
    t = Threat(surface_files=[],
        id="T2", threat="x", actor="martian", surface="s",
        asset="a", impact="high", likelihood="rare",
    )
    assert t.actor == "remote_auth"


def test_threat_impact_existential_alias():
    t = Threat(surface_files=[],
        id="T3", threat="x", actor="insider", surface="s",
        asset="a", impact="catastrophic", likelihood="possible",
    )
    assert t.impact == "existential"


def test_threat_likelihood_alias():
    t = Threat(surface_files=[],
        id="T4", threat="x", actor="insider", surface="s",
        asset="a", impact="low", likelihood="very_unlikely",
    )
    assert t.likelihood == "very_rare"


def test_sink_line_default_and_string_coercion():
    assert Sink(file="f.c", function="strcpy").line == 0
    assert Sink(file="f.c", function="strcpy", line="57").line == 57


def test_sink_line_bad_value_falls_back_zero():
    assert Sink(file="f.c", function="strcpy", line="not-a-number").line == 0
    assert Sink(file="f.c", function="strcpy", line=None).line == 0


def _iu_kwargs(**overrides):
    """Every InvestigationUnit field with no default, filled minimally."""
    base = dict(id="threat-t1", threat="t", surface="s", actor="remote_unauth",
               asset="a", impact="high", likelihood="likely")
    base.update(overrides)
    return base


def _minimal_unit(**overrides) -> InvestigationUnit:
    return InvestigationUnit(**_iu_kwargs(**overrides))


def test_investigation_unit_defaults():
    u = _minimal_unit()
    assert u.size is UnitSize.MEDIUM
    assert u.risk_rank == 999
    assert u.files == []
    assert u.controls == ""
    assert u.evidence == ""
    assert u.sinks == []
    assert u.entry_points == []
    assert u.related_cves == []
    assert u.cwes == []
    assert u.communities == []
    assert u.languages == []


def test_investigation_unit_size_alias_coercion():
    assert _minimal_unit(size="tiny").size is UnitSize.SMALL
    assert _minimal_unit(size="xl").size is UnitSize.LARGE
    assert _minimal_unit(size="bogus").size is UnitSize.MEDIUM


def test_investigation_unit_risk_rank_string_coercion():
    assert _minimal_unit(risk_rank="3").risk_rank == 3
    assert _minimal_unit(risk_rank="garbage").risk_rank == 999


def test_investigation_unit_sinks_and_entry_points_are_typed_submodels():
    sink = Sink(file="a.py", line=10, function="f", cwe=["CWE-89"])
    ep = EntryPoint(file="a.py", function="handle", kind="network",
                    reachable_from_unauth=True)
    u = _minimal_unit(sinks=[sink], entry_points=[ep])
    assert isinstance(u.sinks[0], Sink)
    assert isinstance(u.entry_points[0], EntryPoint)
    assert u.sinks[0].cwe == ["CWE-89"]
    assert u.entry_points[0].reachable_from_unauth is True


def _assert_canonical_site_key(key: str) -> None:
    """Every site_key producer in the system -- `Sink.site_key()`, `EntryPoint.site_key()`,
    `s4.outcomes._finding_site_key`'s three tiers, `s5.reanchor`'s fallback -- must emit this
    one shape: exactly 3 non-empty colon-separated parts, `file:line:qualifier`, line numeric.
    A key missing its line/qualifier collides with anything else sharing that bare prefix, with
    no `cwe_conflict()`/category gate ever seeing it (that gate only runs on the qualifier) --
    this is the exact class of bug the SQLi-over-merge and bare-`file:line` fixes both closed.
    A future producer that regresses to a 2-part or empty-qualifier shape should fail this."""
    parts = key.split(":")
    assert len(parts) == 3, f"site_key must be file:line:qualifier, got {len(parts)} parts: {key!r}"
    file, line, qualifier = parts
    assert file, f"empty file segment: {key!r}"
    assert line.isdigit(), f"non-numeric line segment: {key!r}"
    assert qualifier, f"empty qualifier segment: {key!r}"


@pytest.mark.parametrize("key", [
    Sink(file="a.py", line=10, function="f").site_key(),
    EntryPoint(file="a.py", function="handle", kind="network", line=42).site_key(),
    EntryPoint(file="a.py", function="handle", kind="network").site_key(),  # line defaults to 0
])
def test_site_key_producers_emit_one_canonical_shape(key):
    _assert_canonical_site_key(key)


@pytest.mark.parametrize("field,value,expected", [
    # bare scalar where a list of strings belongs → wrapped
    ("files", "a.py", ["a.py"]),
    ("related_cves", "CVE-2024-1234", ["CVE-2024-1234"]),
    ("languages", "python", ["python"]),
    ("communities", "auth", ["auth"]),
    ("cwes", "CWE-79", ["CWE-79"]),
])
def test_investigation_unit_off_schema_shape_coercion(field, value, expected):
    kwargs = _iu_kwargs(**{field: value})
    assert getattr(InvestigationUnit(**kwargs), field) == expected


def test_task_manifest_field_shape_coercion():
    m = TaskManifest.model_validate({"units": [], "unreachable_files": "a.py"})
    assert m.unreachable_files == ["a.py"]


def test_task_manifest_threats_without_unit_field_shape_coercion():
    m = TaskManifest.model_validate({"units": [], "threats_without_unit": "T1"})
    assert m.threats_without_unit == ["T1"]


def test_task_manifest_units_stays_strict():
    # A missing/null "units" key is the marker of a genuinely malformed
    # reply and must keep raising — shape coercion must not soften it.
    with pytest.raises(ValidationError):
        TaskManifest.model_validate({})
    with pytest.raises(ValidationError):
        TaskManifest.model_validate({"units": None})


def test_investigation_unit_coercion_rejects_unrecognisable_shapes():
    # The unit is assembled by S3 from already-validated data, but the
    # off-schema-shape guard still normalises the recognisable shapes only,
    # never arbitrary data.
    with pytest.raises(ValidationError):
        InvestigationUnit(**_iu_kwargs(files={"a": 1}))
    with pytest.raises(ValidationError):
        InvestigationUnit(risk_rank=1)        # required fields missing


def test_finding_round_trip_model_dump():
    f = _minimal_finding(
        cwe="CWE-122",
        preconditions=["attacker controls length"],
        duplicates=[DupLocation(
            file="src/other.c", line_start=10, vuln_class=VulnClass.HEAP_OVERFLOW,
        )],
    )
    data = f.model_dump()
    assert data["line_start"] == 42
    assert "line" not in data            # confirms field name, not legacy `line`
    assert data["cwe"] == "CWE-122"

    rebuilt = Finding(**data)
    assert rebuilt == f
    assert rebuilt.line_start == f.line_start
    assert rebuilt.duplicates[0].file == "src/other.c"


def test_dup_location_defaults():
    d = DupLocation(file="a.c", line_start=5, vuln_class=VulnClass.RACE)
    assert d.line_end == 0
    assert d.title == ""
    assert d.source_ref is None


def test_chain_round_trip_with_severity_enum():
    c = Chain(
        title="UAF -> arb write",
        steps=[0, 1],
        severity=Severity.CRITICAL,
        narrative="step chain",
    )
    data = c.model_dump()
    assert data["severity"] == "critical"
    rebuilt = Chain(**data)
    assert rebuilt.severity is Severity.CRITICAL


def test_dropped_finding_valid_reason():
    d = DroppedFinding(
        file="f.c", line=3, vuln_class=VulnClass.OTHER,
        title="t", chunk_id="c", reason="FALSE_POSITIVE",
    )
    assert d.reason == "FALSE_POSITIVE"
    assert d.canonical_idx is None


def test_dropped_finding_rejects_bad_reason():
    with pytest.raises(ValidationError):
        DroppedFinding(
            file="f.c", line=3, vuln_class=VulnClass.OTHER,
            title="t", chunk_id="c", reason="MAYBE",
        )


def test_scan_metrics_coverage_pct():
    m = ScanMetrics(total_files_in_scope=200, analyzed_files_unique=50)
    assert m.coverage_pct == pytest.approx(25.0)


def test_scan_metrics_coverage_pct_zero_scope():
    assert ScanMetrics().coverage_pct == 0.0


def test_scan_metrics_has_no_precision_property():
    """The only TP/(TP+FP) site is _sections_metrics._render_verification, labelled a confirmation rate."""
    assert not hasattr(ScanMetrics(), "verification_precision_pct")

from vvaharness.models import (
    AppProfile,
    FinalReport,
    RankedFinding,
    ThreatModel,
    _demote_md_headings,
    _md_cell,
)


def test_demote_md_headings_demotes_leading_atx():
    assert _demote_md_headings("## Analysis\nbody") == "**Analysis**\nbody"
    assert _demote_md_headings("# H1") == "**H1**"
    assert _demote_md_headings("###### H6") == "**H6**"


def test_demote_md_headings_preserves_inline_and_fenced():
    # inline '#' is not a heading
    assert _demote_md_headings("use C# or #1 or #define") == "use C# or #1 or #define"
    # '#' comment inside a fenced code block must survive
    src = "```python\n# a comment\nx = 1\n```"
    assert _demote_md_headings(src) == src
    # 4-space indent is a code block, not an ATX heading
    assert _demote_md_headings("    # indented") == "    # indented"


def test_demote_md_headings_empty_and_none():
    assert _demote_md_headings("") == ""
    assert _demote_md_headings(None) is None


def test_md_cell_escapes_pipe_and_newline():
    assert _md_cell("a|b") == "a\\|b"
    assert _md_cell("line1\nline2") == "line1 line2"
    assert _md_cell(None) == ""


def test_md_cell_escapes_backslash_before_pipe():
    # A supplied "\" must be doubled, else it consumes the escape added for "|" and the
    # raw delimiter survives into the rendered table.
    assert _md_cell(r"a\|b") == r"a\\\|b"


def test_md_cell_folds_all_line_break_forms():
    # Every separator str.splitlines() honours must fold to a space, or a value
    # could still forge a row/heading when the report is later split into lines.
    assert _md_cell("a\rb") == "a b"
    assert _md_cell("a\r\nb") == "a  b"          # CR and LF each become a space
    for sep in ("\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85",
                "\u2028", "\u2029"):
        assert _md_cell(f"a{sep}b") == "a b", repr(sep)
        assert not _md_cell(f"a{sep}b").splitlines()[1:], repr(sep)


def test_md_cell_strips_control_chars_keeps_tab():
    assert _md_cell("a\x00b\x08c\x7fd\x1be") == "abcde"
    assert _md_cell("a\tb") == "a\tb"            # tab is legitimate cell content


def test_md_cell_strips_bidi_and_zero_width():
    # Bidi overrides / isolates and zero-width chars can visually reorder or
    # hide rendered text (e.g. disguise a FAILED status) -- they must not survive.
    assert _md_cell("FA\u202eDELI") == "FADELI"   # RLO gone, no visual reversal
    for ch in ("\u200b", "\u200e", "\u200f", "\u202a", "\u202e",
               "\u2060", "\u2066", "\u2069", "\ufeff", "\u00ad", "\u061c"):
        assert _md_cell(f"a{ch}b") == "ab", repr(ch)


def test_md_cell_zero_width_cannot_split_escape():
    # A zero-width char between "\" and "|" must not defeat the delimiter escape.
    assert _md_cell("a\\\u200b|b") == r"a\\\|b"


def test_md_cell_non_string_and_whitespace():
    assert _md_cell(123) == "123"
    assert _md_cell("  padded  ") == "padded"


def test_md_cell_escapes_angles_and_ampersand():
    # CWE-79: a model-authored title/field must not land raw HTML in report.md.
    assert _md_cell("<img onerror=x>") == "&lt;img onerror=x&gt;"
    assert _md_cell("a&b") == "a&amp;b"


def test_md_cell_amp_not_double_escaped_via_angle_entities():
    # "&" must be escaped before "<"/">" are translated, or the "&" the entities
    # introduce (e.g. "&lt;") would itself be re-escaped into "&amp;lt;".
    assert _md_cell("<&>") == "&lt;&amp;&gt;"


def test_to_markdown_renders_the_one_verdict_prose_field():
    f = _minimal_finding(
        verdict="TRUE_POSITIVE", verdict_confidence=8, verdict_reason="confirmed")
    rf = RankedFinding(finding=f, severity=Severity.HIGH, exploitability_notes="n")
    rep = FinalReport(repo_root="/x", findings=[rf], chains=[], summary="s")
    md = rep.to_markdown()
    assert "#### Adversarial verification" in md
    assert "**Verdict:** TRUE_POSITIVE (confidence: 8/10) — confirmed" in md


def test_to_markdown_neutralizes_injected_precondition_bullet():
    # A model-supplied list field carrying a newline + ATX heading must not
    # break out of its bullet into a structural heading in the rendered report.
    f = _minimal_finding(preconditions=["ok\n## Injected Heading"])
    rf = RankedFinding(finding=f, severity=Severity.HIGH, exploitability_notes="n")
    rep = FinalReport(repo_root="/x", findings=[rf], chains=[], summary="s")
    md = rep.to_markdown()
    # no rendered LINE may start with the injected heading (newline collapsed)
    assert not any(ln.lstrip().startswith("## Injected")
                   for ln in md.splitlines())
    assert "- ok ## Injected Heading" in md     # flattened onto one bullet
    # the undetermined-verification line is rendered (0 here, additive)
    assert "Verifier errors (excluded" in md


def test_to_markdown_neutralizes_injected_cmdb_app_profile():
    # application_id / name / source come from --application-id and the CMDB CSV
    # (operator/enterprise-supplied). A crafted value with a newline must not
    # terminate the "Application profile (CMDB)" list and inject a real heading
    # or link into the rendered threat-model section.
    f = _minimal_finding()
    rf = RankedFinding(finding=f, severity=Severity.HIGH, exploitability_notes="n")
    ap = AppProfile(
        application_id="APP1\n## Pwned ID",
        name="evil\n## Pwned Name\n[click](http://evil)",
        source="src\n## Pwned Source",
    )
    rep = FinalReport(repo_root="/x", findings=[rf], chains=[], summary="s",
                      threat_model=ThreatModel(), app_profile=ap)
    md = rep.to_markdown()
    # The structural heading is still rendered…
    assert "### Application profile (CMDB)" in md
    # …but none of the injected payloads become real lines of their own.
    for ln in md.splitlines():
        assert not ln.lstrip().startswith("## Pwned")
        assert ln.strip() != "[click](http://evil)"
    # Newlines were collapsed (values flattened inline, not dropped).
    assert "## Pwned Name" in md          # present, but inline within the bullet


def test_to_markdown_escapes_angle_brackets_in_title():
    # CWE-79: a model-authored title must not land raw HTML in the
    # "### N. [SEV] <title>" heading of report.md.
    f = _minimal_finding(title="XSS <img src=x onerror=alert(1)>")
    md = _report_with(f).to_markdown()
    assert "<img src=x onerror=alert(1)>" not in md
    assert "&lt;img src=x onerror=alert(1)&gt;" in md


def test_to_markdown_escapes_angle_brackets_in_offensive_reason():
    # CWE-79: offensive_reason was interpolated with no escaping at all.
    f = _minimal_finding(
        offensive_priority="P1",
        offensive_reason="reachable via <script>alert(1)</script>",
    )
    md = _report_with(f).to_markdown()
    assert "<script>alert(1)</script>" not in md
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in md


def _report_with(finding):
    rf = RankedFinding(finding=finding, severity=Severity.HIGH,
                       exploitability_notes="n")
    return FinalReport(repo_root="/x", findings=[rf], chains=[], summary="s")


def test_to_markdown_backfills_cwe_from_vuln_class_when_token_absent():
    # cwe is None but vuln_class=use-after-free → deterministic CWE-416 line.
    f = _minimal_finding(vuln_class=VulnClass.UAF, cwe=None)
    md = _report_with(f).to_markdown()
    assert "**CWE:** CWE-416" in md
    assert "data/definitions/416.html" in md


def test_to_markdown_uses_explicit_cwe_token_over_fallback():
    # An explicit cwe token is preserved (passes through cwe_for unchanged).
    f = _minimal_finding(vuln_class=VulnClass.UAF, cwe="CWE-787")
    md = _report_with(f).to_markdown()
    assert "**CWE:** CWE-787" in md
    assert "CWE-416" not in md


def test_to_markdown_other_class_renders_no_cwe_line():
    # "other" maps to no CWE → no **CWE:** line (honest: unclassified).
    f = _minimal_finding(vuln_class=VulnClass.OTHER, cwe=None)
    md = _report_with(f).to_markdown()
    assert "**CWE:**" not in md


# ── **File:** line: hostile paths cannot close the code span ──────────────────

def test_to_markdown_folds_backtick_in_file_path_and_round_trips():
    # Finding.file is model-authored (LLM JSON) and reflects an
    # attacker-nameable filename. A raw backtick would close the code span
    # early and truncate the path every downstream parser recovers.
    f = _minimal_finding(file="weird`file.py", line_start=10, line_end=10)
    md = _report_with(f).to_markdown()
    file_line = next(ln for ln in md.splitlines()
                     if ln.startswith("**File:**"))
    # No raw backtick between the span delimiters; folded to the U+02CB
    # lookalike instead.
    assert "`weird`" not in file_line
    assert "\u02cb" in file_line
    # The remediation agent's parser recovers the FULL folded location, not a path
    # truncated at the backtick. It splits `path:start-end` into typed fields, so the
    # round-trip is checked per field rather than against the raw span.
    from vvaharness.remediation_agent.report_parser.parse import parse_findings
    parsed = parse_findings(md)
    assert parsed
    assert parsed[0].file == "weird\u02cbfile.py"
    assert (parsed[0].finding.line_start, parsed[0].finding.line_end) == (10, 10)


def test_to_markdown_benign_file_path_renders_byte_identically():
    # CRITICAL INVARIANT: a legitimate path (no backtick / pipe / backslash /
    # newline / bidi character) must render exactly as before the escaping —
    # the report parsers and ~30 existing parse_findings tests depend on it.
    f = _minimal_finding()   # file="src/app.c", lines 42-48
    md = _report_with(f).to_markdown()
    assert "**File:** `src/app.c:42-48`" in md


def test_to_markdown_also_at_refs_fold_backticks_and_sarif_keeps_the_real_path():
    # Duplicate call-site paths take the same model-authored channel: the MD
    # line folds a backtick to the U+02CB lookalike so it cannot close the
    # code span, while the SARIF relatedLocations come straight from the
    # typed duplicates \u2014 the REAL path, no folding, no re-parse.
    f = _minimal_finding(duplicates=[
        DupLocation(file="src/other.c", line_start=7,
                    vuln_class=VulnClass.RACE),
        DupLocation(file="bad`tick.c", line_start=3, line_end=9,
                    vuln_class=VulnClass.RACE),
    ])
    report = _report_with(f)
    also = next(ln for ln in report.to_markdown().splitlines()
                if ln.startswith("**Also at:**"))
    assert "bad`" not in also
    assert "src/other.c:7" in also and "bad\u02cbtick.c:3-9" in also
    from vvaharness.pipeline.stages.s9.typed_sarif import build_sarif
    result = build_sarif(report, "app1", None)["runs"][0]["results"][0]
    dup_locs = [(rl["physicalLocation"]["artifactLocation"]["uri"],
                 rl["physicalLocation"]["region"]["startLine"])
                for rl in result.get("relatedLocations", [])
                if rl.get("properties", {}).get("role") not in ("source", "sink")]
    assert ("src/other.c", 7) in dup_locs
    assert ("bad`tick.c", 3) in dup_locs


def test_merged_locations_claim_no_shared_root_cause_or_fix():
    f = _minimal_finding(duplicates=[DupLocation(file="src/other.c", line_start=7,
                                                 vuln_class=VulnClass.RACE)])
    report = _report_with(f)
    md = report.to_markdown()
    from vvaharness.pipeline.stages.s9.typed_sarif import build_sarif
    result = build_sarif(report, "app1", None)["runs"][0]["results"][0]
    msgs = [rl["message"]["text"] for rl in result["relatedLocations"]
            if rl.get("properties", {}).get("role") not in ("source", "sink")]
    assert ("*1 other location(s) were reported as the same weakness and merged into this "
            "finding before verification, and were not verified on their own; check each "
            "location.*") in md
    assert "Also confirmed at" not in md
    assert msgs == ["Additional location, reported as the same weakness and merged before "
                    "verification; not verified on its own."]
    assert not any("same fix" in text or "same root cause" in text for text in (md, *msgs))


def test_a_location_s6_verified_on_its_own_is_reported_as_confirmed():
    """An S7 same-control merge carries a finding S6 verified: it needs the fix, not a check."""
    from vvaharness.models.scan.findings import MERGE_RULES
    f = _minimal_finding(duplicates=[
        DupLocation(file="src/other.c", line_start=7, vuln_class=VulnClass.RACE),
        DupLocation(file="src/conf.c", line_start=30, vuln_class=VulnClass.RACE,
                    reasoning=MERGE_RULES["same_control"]),
    ])
    report = _report_with(f)
    lines = report.to_markdown().splitlines()
    assert "**Also confirmed at:** `src/conf.c:30`" in lines
    assert "**Also at:** `src/other.c:7`" in lines
    assert ("*1 other location(s) were verified as findings of their own and merged into "
            "this one as the same control; each needs the fix.*") in lines
    from vvaharness.pipeline.stages.s9.typed_sarif import build_sarif
    result = build_sarif(report, "app1", None)["runs"][0]["results"][0]
    msgs = {rl["physicalLocation"]["artifactLocation"]["uri"]: rl["message"]["text"]
            for rl in result["relatedLocations"]
            if rl.get("properties", {}).get("role") not in ("source", "sink")}
    assert msgs["src/conf.c"] == ("Additional location, verified as a finding of its own and "
                                  "merged as the same control; needs the fix.")
    assert msgs["src/other.c"].endswith("not verified on its own.")


def test_a_verified_repeat_of_a_merged_location_keeps_the_stronger_claim():
    from vvaharness.models.scan.findings import MERGE_RULES, verified_on_its_own
    from vvaharness.pipeline.stages.s5.collapse import dedup_locations
    early = DupLocation(file="a.c", line_start=3, vuln_class=VulnClass.RACE, reasoning="duplicate")
    other = DupLocation(file="b.c", line_start=9, vuln_class=VulnClass.RACE)
    verified = early.model_copy(update={"reasoning": MERGE_RULES["alias_tag"]})
    kept = dedup_locations([early, other, verified])
    assert [(d.file, verified_on_its_own(d)) for d in kept] == [("a.c", True), ("b.c", False)]
    # ...and an unverified repeat never downgrades a verified first entry
    assert verified_on_its_own(dedup_locations([verified, early])[0])


def test_to_markdown_adversarial_file_paths_are_neutralised():
    # U+2028 line separator (forged row), U+202E bidi override (visually
    # reversed path), and an embedded newline must all be folded/stripped so
    # the **File:** line stays a single honest line.
    for hostile in ("a.py\u2028### 99. [CRITICAL] forged",
                    "src/\u202eyp.evil",
                    "a.py\n### 99. [CRITICAL] forged"):
        f = _minimal_finding(file=hostile)
        md = _report_with(f).to_markdown()
        assert "\u2028" not in md
        assert "\u202e" not in md
        assert not any(ln.startswith("### 99.") for ln in md.splitlines())


# ── InvestigationUnit: file_ids alias, size default survives a trimmed schema ─

def test_investigation_unit_file_ids_alias_populates_files():
    u = _minimal_unit(file_ids=["a.py", "b.py"])
    assert u.files == ["a.py", "b.py"]


def test_investigation_unit_model_validate_file_ids_does_not_silently_empty_files():
    # Before the alias existed, a payload keyed "file_ids" validated
    # successfully with files left at its empty default — no ValidationError,
    # so a fallback path built for exactly this situation never fired.
    u = InvestigationUnit.model_validate(_iu_kwargs(file_ids=["a.py"]))
    assert u.files == ["a.py"]


def test_investigation_unit_files_keyword_still_works():
    u = _minimal_unit(files=["x.py"])
    assert u.files == ["x.py"]


def test_investigation_unit_model_validate_files_key_still_works():
    u = InvestigationUnit.model_validate(_iu_kwargs(files=["x.py"]))
    assert u.files == ["x.py"]


def test_investigation_unit_size_default_preserved_without_size_in_payload():
    u = InvestigationUnit.model_validate(_iu_kwargs(files=["a.py"]))
    assert u.size is UnitSize.MEDIUM


# ── ScanMetrics: new fields default; older serialized reports still parse ─────

def test_scan_metrics_new_fields_all_defaulted():
    m = ScanMetrics()
    assert m.s2_degraded is False
    assert m.s2_threats_raw == 0
    assert m.s2_threats_truncated == 0
    assert m.s2_threats_promoted == 0
    assert m.s2_baseline_undisposed == []
    assert m.s2_repo_kinds == []
    assert m.s4_findings_truncated == 0
    assert m.chunks_by_kind == {}
    assert m.s2_surface_files_dropped == 0


def test_scan_metrics_legacy_payload_without_new_fields_still_validates():
    # A payload shaped like a report serialized before these fields existed.
    legacy = {
        "scan_id": "run-1",
        "chunks_total": 3,
        "chunks_risk": 1,
        "chunks_catchall": 1,
        "chunks_specialist": 1,
    }
    m = ScanMetrics.model_validate(legacy)
    assert m.chunks_total == 3
    assert m.s2_degraded is False
    assert m.chunks_by_kind == {}


def test_scope_entry_kind_widened_to_five_kinds_plus_other():
    for kind in ("risk", "catchall", "specialist", "taint", "threat", "other"):
        assert ScopeEntry(name="x", kind=kind, files=[]).kind == kind


def test_scope_entry_rejects_unknown_kind():
    with pytest.raises(ValidationError):
        ScopeEntry(name="x", kind="bogus", files=[])


# ── ThreatModel.to_compact_prompt_block: default caps ──

def _threat(i: int) -> Threat:
    return Threat(surface_files=[],
        id=f"T{i}", threat=f"threat number {i}", actor="remote_auth",
        surface="s", asset="a", impact="medium", likelihood="possible",
    )


def test_compact_prompt_block_bare_call_still_yields_twelve():
    tm = ThreatModel(threats=[_threat(i) for i in range(50)])
    block = tm.to_compact_prompt_block()
    threat_lines = [ln for ln in block.splitlines() if re.match(r"^  - T\d+ ", ln)]
    assert len(threat_lines) == 12
    assert "…(truncated)" in block


# ── ThreatModel.threat_ids / TaskManifest.threats_without_unit_for ──────────
#    Reuses the int-keyed `_threat(i)` above (do not add a str-keyed twin).

def test_threat_ids_fall_back_to_position_when_blank():
    blank = _threat(2).model_copy(update={"id": ""})
    tm = ThreatModel(threats=[_threat(1), blank, _threat(3)])
    assert tm.threat_ids() == ["T1", "T2", "T3"]


def test_threats_without_unit_for_lists_threats_with_no_unit_in_the_manifest():
    m = TaskManifest(units=[_minimal_unit(id="threat-t1")])
    tm = ThreatModel(threats=[_threat(1), _threat(2), _threat(3)])
    assert m.threats_without_unit_for(tm) == ["T2", "T3"]


def test_threats_without_unit_for_is_empty_when_every_threat_has_a_unit():
    m = TaskManifest(units=[_minimal_unit(id="threat-t1"),
                            _minimal_unit(id="threat-t2")])
    tm = ThreatModel(threats=[_threat(1), _threat(2)])
    assert m.threats_without_unit_for(tm) == []


def test_threats_without_unit_for_returns_the_recorded_drops_without_a_threat_model():
    m = TaskManifest(units=[_minimal_unit(id="chunk-01")],
                     threats_without_unit=["T2", "T3"])
    assert m.threats_without_unit_for(None) == ["T2", "T3"]


# ── Dead ContextPackage methods removed; AppProfile/ThreatModel keep theirs ─
#    (to_decompose_prompt_block, id_inventory, _file_inventory_block and
#    _signatures_block were the strategist's prompt renderers; S3 is now
#    deterministic and never calls any of them.)

def test_context_package_dead_prompt_methods_removed():
    assert not hasattr(ContextPackage, "to_prompt_block")
    assert not hasattr(ContextPackage, "_call_graph_block")
    assert not hasattr(ContextPackage, "to_decompose_prompt_block")
    assert not hasattr(ContextPackage, "id_inventory")
    assert not hasattr(ContextPackage, "_file_inventory_block")
    assert not hasattr(ContextPackage, "_signatures_block")


def test_app_profile_and_threat_model_to_prompt_block_untouched():
    from vvaharness.models import AppProfile
    assert hasattr(AppProfile, "to_prompt_block")
    assert hasattr(ThreatModel, "to_prompt_block")


# ── Unreachable-files appendix: current semantics, no dead-knob advice ──

def test_unreachable_files_defaults_to_null_not_empty_list():
    """Unset must serialize as JSON null, not []. Both used to be the
    same `[]`, so findings.json could not tell "the appendix knob was off,
    this was never populated" apart from "the knob was on and s3 genuinely
    found zero unreachable files" — despite metrics.s3_unreachable_files
    sitting right next to it and possibly disagreeing."""
    f = _minimal_finding()
    rf = RankedFinding(finding=f, severity=Severity.HIGH, exploitability_notes="n")
    rep = FinalReport(repo_root="/x", findings=[rf], chains=[], summary="s")
    assert rep.unreachable_files is None
    assert rep.model_dump(mode="json")["unreachable_files"] is None
    # A genuinely empty list (appendix knob on, s3 found nothing) still
    # round-trips as an empty list, distinguishable from the unset default.
    rep.unreachable_files = []
    assert rep.model_dump(mode="json")["unreachable_files"] == []


def test_threats_without_unit_defaults_to_null_not_empty_list():
    """Same null-vs-empty distinction as unreachable_files just above."""
    f = _minimal_finding()
    rf = RankedFinding(finding=f, severity=Severity.HIGH, exploitability_notes="n")
    rep = FinalReport(repo_root="/x", findings=[rf], chains=[], summary="s")
    assert rep.threats_without_unit is None
    assert rep.model_dump(mode="json")["threats_without_unit"] is None
    rep.threats_without_unit = []
    assert rep.model_dump(mode="json")["threats_without_unit"] == []


def test_unreachable_appendix_states_nothing_reviewed_these_files():
    """The appendix must describe today's producer (s3's "named by no
    investigation unit" coverage report) — the old copy cited a deleted
    step3.catchall_mode knob and claimed specialist passes still covered
    source files."""
    f = _minimal_finding()
    rf = RankedFinding(finding=f, severity=Severity.HIGH, exploitability_notes="n")
    rep = FinalReport(
        repo_root="/x", findings=[rf], chains=[], summary="s",
        unreachable_files=["src/app.py", "Makefile"],
    )
    md = rep.to_markdown()
    assert "## Appendix — Files Named by No Investigation Unit (2)" in md
    assert "no review pass read them" in md
    assert "- `src/app.py`" in md and "- `Makefile`" in md
    # The retired claims must be gone.
    assert "catchall_mode" not in md
    assert "specialist passes" not in md and "Still covered" not in md


def test_unreachable_appendix_render_is_gated_by_its_parameter():
    """to_markdown(unreachable_appendix=False) suppresses the appendix even
    when a payload carries unreachable_files (render-side gate; the
    scan.py call site threads cfg output.emit_unreachable_appendix)."""
    f = _minimal_finding()
    rf = RankedFinding(finding=f, severity=Severity.HIGH, exploitability_notes="n")
    rep = FinalReport(
        repo_root="/x", findings=[rf], chains=[], summary="s",
        unreachable_files=["src/app.py"],
    )
    assert "Files Named by No Investigation Unit" in rep.to_markdown()
    assert "Files Named by No Investigation Unit" not in rep.to_markdown(
        unreachable_appendix=False)


# ── _render_metrics: chunks_by_kind and the stage-counter diagnostics ─────────

def _report_with_metrics(m: ScanMetrics) -> FinalReport:
    f = _minimal_finding()
    rf = RankedFinding(finding=f, severity=Severity.HIGH, exploitability_notes="n")
    return FinalReport(repo_root="/x", findings=[rf], chains=[], summary="s", metrics=m)


def test_metrics_with_no_counters_renders_no_diagnostics_section():
    md = _report_with_metrics(ScanMetrics()).to_markdown()
    assert "Pipeline Diagnostics" not in md
    # the always-present chunk line still renders, from the legacy trio
    assert "- Chunks: 0 (risk=0, catch-all=0, specialist=0)" in md


def test_legacy_metrics_payload_still_renders_the_legacy_trio():
    # A payload shaped like a report serialized before any of the new fields
    # existed must still validate AND still render without raising.
    legacy = {
        "scan_id": "run-1", "chunks_total": 3,
        "chunks_risk": 1, "chunks_catchall": 1, "chunks_specialist": 1,
    }
    m = ScanMetrics.model_validate(legacy)
    md = _report_with_metrics(m).to_markdown()
    assert "- Chunks: 3 (risk=1, catch-all=1, specialist=1)" in md
    assert "Pipeline Diagnostics" not in md


def test_site_coverage_appendix_counts_findings_cleared_swept_unclaimed():
    m = ScanMetrics(s3_sites_enriched=10, s3_sites_swept=3, s3_sites_unclaimed=1,
                    s4_site_answered=5, s4_site_cleared=2, s4_site_unanswered=1)

    md = _report_with_metrics(m).to_markdown()

    assert ("- Enriched sites: 10 in scope, 6 listed by threat units and 3 by sweep units, "
            "**1 listed by no unit (never reviewed)**. Deep dive answered 5 with a finding, "
            "cleared 2 and left 1 unanswered.") in md


def test_chunks_by_kind_renders_all_five_kinds_plus_other():
    m = ScanMetrics(chunks_total=6, chunks_by_kind={
        "risk": 1, "catchall": 1, "specialist": 1,
        "taint": 1, "threat": 1, "other": 1,
    })
    md = _report_with_metrics(m).to_markdown()
    assert ("- Chunks: 6 (risk=1, catch-all=1, specialist=1, taint=1, "
            "threat=1, other=1)") in md
    # chunks_by_kind takes over from the legacy trio when populated, even
    # though the legacy fields still default to 0 alongside it.
    assert "chunks_risk" not in md


def test_chunks_by_kind_empty_dict_falls_back_to_legacy_trio():
    m = ScanMetrics(chunks_total=2, chunks_risk=1, chunks_catchall=1, chunks_by_kind={})
    md = _report_with_metrics(m).to_markdown()
    assert "- Chunks: 2 (risk=1, catch-all=1, specialist=0)" in md


def test_pipeline_diagnostics_degraded():
    m = ScanMetrics(s2_degraded=True)
    md = _report_with_metrics(m).to_markdown()
    assert "### Pipeline Diagnostics" in md
    assert "Threat model: **degraded**" in md


def test_pipeline_diagnostics_threat_counters():
    m = ScanMetrics(s2_threats_raw=15, s2_threats_truncated=3, s2_threats_promoted=1,
                    s2_baseline_undisposed=["BL-WEB-A03"], s2_repo_kinds=["web-api"])
    md = _report_with_metrics(m).to_markdown()
    assert "Threats identified before ranking: 15" in md
    assert "Threats truncated by the prompt cap: 3" in md
    assert "re-promoted after truncation" in md and "1" in md
    assert "BL-WEB-A03" in md
    assert "Repository kind(s) detected: web-api" in md


def test_pipeline_diagnostics_step2_cap_counters():
    m = ScanMetrics(s2_frontier_files_excluded=238, s2_frontier_entry_points_excluded=8,
                    s2_inventory_files_truncated=40)
    md = _report_with_metrics(m).to_markdown()
    assert "Threat-model prompt truncated by step2 caps:** inventory files 40" in md
    assert "Threat-model evidence excluded by step2 caps:** files 238, entry points 8" in md
    assert "sinks" not in md.split("excluded by step2 caps")[1].splitlines()[0]


def test_coverage_and_degraded_coverage_lines_label_their_different_denominators():
    """Coverage% is file-based; "Degraded coverage" is unit/chunk-based. A run
    where completed units happen to cover most files (10/18 chunks failed,
    but the 8 that succeeded cover 75% of files) must not render the two
    numbers side by side with no indication they count different things."""
    m = ScanMetrics(total_files_in_scope=20, analyzed_files_unique=15,  # 75.0%
                    chunks_total=18, chunks_attempted=18, chunks_failed=10)
    md = _report_with_metrics(m).to_markdown()
    assert "- Coverage: 75.0% (files analyzed / files in scope)" in md
    assert "Degraded coverage: 10/18 deep-dive chunk(s) failed" in md
    assert "Unit count, not files" in md


def test_pipeline_diagnostics_s4_truncation_renders_when_nonzero():
    m = ScanMetrics(s4_findings_truncated=4)
    md = _report_with_metrics(m).to_markdown()
    assert "### Pipeline Diagnostics" in md
    assert "**Deep-dive findings discarded by the per-call cap: 4**" in md


def test_pipeline_diagnostics_s4_truncation_absent_when_zero():
    md = _report_with_metrics(ScanMetrics()).to_markdown()
    assert "Deep-dive findings discarded" not in md


def test_pipeline_diagnostics_s6_confidence_counters_render_when_nonzero():
    m = ScanMetrics(s6_confidence_clamped=3, s6_confidence_uniform=12)
    md = _report_with_metrics(m).to_markdown()
    assert "### Pipeline Diagnostics" in md
    assert "**Verifier confidence scores rewritten by the 0-10 clamp: 3**" in md
    assert "`s6_confidence_clamped`" in md
    assert "**Every verdict at one confidence: 12**" in md
    assert "`s6_confidence_uniform`" in md


def test_pipeline_diagnostics_s6_confidence_counters_absent_when_zero():
    md = _report_with_metrics(ScanMetrics()).to_markdown()
    assert "rewritten by the 0-10 clamp" not in md
    assert "Every verdict at one confidence" not in md


def test_pipeline_diagnostics_oversize_prompts_renders_when_nonzero():
    m = ScanMetrics(deepagents_oversize_prompts=3)
    md = _report_with_metrics(m).to_markdown()
    assert "### Pipeline Diagnostics" in md
    assert "**Calls refused as over-ceiling on the deepagents route: 3**" in md
    assert "VVAH-E004" in md


def test_pipeline_diagnostics_oversize_prompts_absent_when_zero():
    md = _report_with_metrics(ScanMetrics()).to_markdown()
    assert "over-ceiling on the deepagents route" not in md


def test_pipeline_diagnostics_tool_state_not_roundtripped_renders_when_nonzero():
    m = ScanMetrics(deepagents_tool_state_not_roundtripped=1)
    md = _report_with_metrics(m).to_markdown()
    assert "### Pipeline Diagnostics" in md
    assert "Tool-call replays rejected for missing per-turn state on the "\
        "deepagents route: 1**" in md
    assert "VVAH-E006" in md


def test_pipeline_diagnostics_tool_state_not_roundtripped_absent_when_zero():
    md = _report_with_metrics(ScanMetrics()).to_markdown()
    assert "Tool-call replays rejected for missing per-turn state" not in md


def test_pipeline_diagnostics_truncated_replies_renders_when_nonzero():
    m = ScanMetrics(llm_truncated_replies=2)
    md = _report_with_metrics(m).to_markdown()
    assert "### Pipeline Diagnostics" in md
    assert "**LLM replies cut off by the output-token budget: 2**" in md
    assert "VVAH-E005" in md


def test_pipeline_diagnostics_truncated_replies_absent_when_zero():
    md = _report_with_metrics(ScanMetrics()).to_markdown()
    assert "cut off by the output-token budget" not in md


def test_pipeline_diagnostics_truncated_replies_line_is_route_agnostic():
    """Whether a doubled-budget retry was possible is per call (a budget at
    the model cap, or a doubling that would overflow the context window,
    raises without one), so the line must not assert that every counted reply
    had a retry — and it points at the errors log for each call's case."""
    md = _report_with_metrics(ScanMetrics(llm_truncated_replies=1)).to_markdown()
    assert "retry both hit the completion cap" not in md
    assert "Whether a doubled-budget retry was possible is per call" in md
    assert "no headroom to retry with" in md
    assert "The errors log names the stage and the case" in md


def test_pipeline_diagnostics_llm_adapter_evidence_gate_renders_when_nonzero():
    m = ScanMetrics(llm_adapter_evidence_gate_unenforced=3)
    md = _report_with_metrics(m).to_markdown()
    assert "### Pipeline Diagnostics" in md
    assert ("**Verdicts reached without a required fact-tool call on "
            "via: sdk / via: openai: 3**") in md
    # The token the route's one-time WARN names, so the two can be matched.
    assert "`llm_adapter_evidence_gate_unenforced`" in md
    assert "via: deepagents if the gate must actually hold" in md


def test_pipeline_diagnostics_cli_mcp_evidence_gate_renders_when_nonzero():
    m = ScanMetrics(cli_mcp_evidence_gate_unenforced=2)
    md = _report_with_metrics(m).to_markdown()
    assert "### Pipeline Diagnostics" in md
    assert ("**Verdicts reached without a required fact-tool call on "
            "via: cli: 2**") in md
    assert "`cli_mcp_evidence_gate_unenforced`" in md
    assert "`llm_adapter_evidence_gate_unenforced`" not in md


def test_pipeline_diagnostics_evidence_gates_absent_when_zero():
    md = _report_with_metrics(ScanMetrics()).to_markdown()
    assert "without a required fact-tool call" not in md


def test_pipeline_diagnostics_unreachable_files_points_at_the_knob_when_off():
    m = ScanMetrics(s3_unreachable_files=4, total_files_in_scope=10)
    md = _report_with_metrics(m).to_markdown(unreachable_appendix=False)
    assert "### Pipeline Diagnostics" in md
    assert ("- Files named by no investigation unit: 4 of 10 in-scope "
            "file(s) got no reviewer") in md
    assert "set output.emit_unreachable_appendix: true to list them" in md


def test_pipeline_diagnostics_unreachable_files_points_at_the_appendix_when_on():
    m = ScanMetrics(s3_unreachable_files=2, total_files_in_scope=10)
    rep = _report_with_metrics(m)
    rep.unreachable_files = ["a.py", "b.py"]
    md = rep.to_markdown(unreachable_appendix=True)
    assert "2 of 10 in-scope file(s) got no reviewer" in md
    assert "they are listed in the appendix below" in md
    assert "emit_unreachable_appendix" not in md
    # Knob on but a payload that never carried the list (populated only while
    # the knob was on at scan time): still point at the knob.
    bare = _report_with_metrics(m).to_markdown(unreachable_appendix=True)
    assert "set output.emit_unreachable_appendix: true to list them" in bare


def test_pipeline_diagnostics_unreachable_files_absent_when_zero():
    md = _report_with_metrics(ScanMetrics()).to_markdown()
    assert "Files named by no investigation unit" not in md


def test_unreachable_files_count_never_feeds_coverage_degraded():
    """Non-zero on most healthy whole-repo scans, so it stays a diagnostics
    line and never becomes a coverage_degraded() reason."""
    m = ScanMetrics(s3_unreachable_files=9, total_files_in_scope=10,
                    analyzed_files_unique=1)
    rep = _report_with_metrics(m)
    assert rep.coverage_degraded() == ()
    assert "## Scan Health" not in rep.to_markdown()


def test_pipeline_diagnostics_threats_without_unit_renders_the_count():
    m = ScanMetrics(s3_threats_without_unit=3)
    md = _report_with_metrics(m).to_markdown()
    assert "### Pipeline Diagnostics" in md
    assert "- Threats with no investigation unit minted: 3 — never reviewed." in md


def test_pipeline_diagnostics_threats_without_unit_lists_the_ids():
    rep = _report_with_metrics(ScanMetrics(s3_threats_without_unit=2))
    rep.threats_without_unit = ["T2", "T3"]
    assert ("- Threats with no investigation unit minted: 2 (T2, T3) "
            "— never reviewed.") in rep.to_markdown()


def test_pipeline_diagnostics_threats_without_unit_absent_when_zero():
    md = _report_with_metrics(ScanMetrics()).to_markdown()
    assert "no investigation unit was minted" not in md


def test_threats_without_unit_count_never_feeds_coverage_degraded():
    """Same reasoning as s3_unreachable_files just above: this is reported
    as a Pipeline Diagnostics line, never folded into coverage_degraded()."""
    m = ScanMetrics(s3_threats_without_unit=2, total_files_in_scope=10,
                    analyzed_files_unique=10)
    rep = _report_with_metrics(m)
    assert rep.coverage_degraded() == ()


# ── _render_threat_model: the Ranked-threats `Investigation unit` column ─────

_RANKED_HEADER_8 = ("| ID | Threat | Actor | Surface | Asset | Impact | Likelihood "
                    "| Controls |")
_RANKED_HEADER_9 = _RANKED_HEADER_8 + " Investigation unit |"


def test_ranked_threats_table_marks_threats_that_minted_no_unit():
    rep = _report_with_metrics(ScanMetrics())
    rep.threat_model = ThreatModel(threats=[_threat(1), _threat(2)])
    rep.threats_without_unit = ["T2"]
    md = rep.to_markdown()
    assert _RANKED_HEADER_9 in md
    rows = {ln.split(" | ")[0]: ln for ln in md.splitlines() if ln.startswith("| T")}
    assert rows["| T1"].endswith("| - | minted |")
    assert rows["| T2"].endswith("| - | **none — never reviewed** |")


def test_ranked_threats_table_all_minted_when_no_threat_was_dropped():
    rep = _report_with_metrics(ScanMetrics())
    rep.threat_model = ThreatModel(threats=[_threat(1), _threat(2)])
    rep.threats_without_unit = []
    md = rep.to_markdown()
    assert _RANKED_HEADER_9 in md
    assert all(ln.endswith("| minted |") for ln in md.splitlines() if ln.startswith("| T"))
    assert "never reviewed" not in md


def test_ranked_threats_table_omits_unit_column_when_coverage_is_unknown():
    """None = the s8 row predates the field (report.py), so no column, not 'minted'."""
    rep = _report_with_metrics(ScanMetrics())
    rep.threat_model = ThreatModel(threats=[_threat(1), _threat(2)])
    md = rep.to_markdown()
    assert _RANKED_HEADER_8 in md
    assert "Investigation unit" not in md


def test_degraded_for_an_unrelated_reason_still_shows_the_exploit_chains_section():
    """`degraded` now also covers a legacy-checkpoint gap or a full S2 failure,
    neither of which means s8's own chains=[] is untrustworthy. Only
    `enrichment_unavailable` (set by outcomes.py/s8_chain.py alongside `degraded`
    for their own real chain-unavailable cases) may suppress the section."""
    f = _minimal_finding()
    rf = RankedFinding(finding=f, severity=Severity.HIGH, exploitability_notes="n")
    rep = FinalReport(repo_root="/x", findings=[rf], chains=[], summary="s",
                      degraded=True, degraded_reason="s2 failed: timeout")
    md = rep.to_markdown()
    assert "## Exploit Chains" in md
    assert rep.enrichment_unavailable is False


def test_enrichment_unavailable_suppresses_the_exploit_chains_section():
    f = _minimal_finding()
    rf = RankedFinding(finding=f, severity=Severity.HIGH, exploitability_notes="n")
    rep = FinalReport(repo_root="/x", findings=[rf], chains=[], summary="s",
                      degraded=True, enrichment_unavailable=True,
                      degraded_reason="chain building unavailable: x")
    assert "## Exploit Chains" not in rep.to_markdown()


def test_unranked_split_separates_by_design_from_feeder_misses():
    """ranked/by_design/feeder_missed over a small fixture: f0 got a chain-pass entry (ranked);
    f1 is a non-terminal chain step with no entry (a reply defect: the prompt's own rule says it
    should have had one); f2 is the chain's terminal step with no entry (by design — the sparse-
    ranking contract working as intended)."""
    from vvaharness.models.scan.findings import NOT_RANKED_NOTE

    findings = [_minimal_finding(title=t) for t in ("A", "B", "C")]
    ranked = [
        RankedFinding(finding=findings[0], severity=Severity.HIGH, exploitability_notes="n0"),
        RankedFinding(finding=findings[1], severity=Severity.HIGH,
                     exploitability_notes=NOT_RANKED_NOTE),
        RankedFinding(finding=findings[2], severity=Severity.HIGH,
                     exploitability_notes=NOT_RANKED_NOTE),
    ]
    chain = Chain(title="A chain", steps=[0, 1, 2], severity=Severity.HIGH, narrative="n")
    rep = FinalReport(repo_root="/x", findings=ranked, chains=[chain], summary="s")
    assert rep.unranked_split() == (1, 1, 1)


def test_the_final_report_keeps_the_v151_fields():
    from vvaharness.models.scan.findings import LinkEvidence

    v151 = {
        Chain: {
            "blocked_by_controls", "disclosures", "entry_reachability", "link_coverage",
            "link_evidence", "narrative", "preconditions", "quality_notes", "severity",
            "severity_decision", "steps", "title",
        },
        Finding: {
            "backfilled_refs", "case_id", "channel", "chunk_id", "code_snippet", "control_absence",
            "cvss_rating", "cvss_score", "cvss_vector", "cwe", "description", "duplicates",
            "ev_confidence", "ev_confidence_score", "ev_cvss_rating", "ev_cvss_score",
            "ev_cvss_vector", "ev_evidence", "ev_method", "ev_reason_source", "ev_repro",
            "ev_repro_detail", "ev_status", "exploit_scenario", "exploitability_notes", "file",
            "impact", "is_repeat_clone", "line_end", "line_start", "offensive_priority",
            "offensive_reason", "origin", "pre_anchor_line", "preconditions", "recommendation",
            "severity", "severity_prose_mismatch", "sink_ref", "source_ref", "title", "verdict",
            "verdict_confidence", "verdict_reason", "vsvs_rating", "vsvs_score", "vsvs_vector",
            "vuln_class", "vuln_class_label",
        },
        FinalReport: {
            "app_profile", "chains", "chains_deduped", "chains_dropped", "chains_invalid",
            "degraded", "degraded_reason", "dropped", "enrichment_unavailable", "findings",
            "git_sha", "metrics", "raw_findings_count", "repo_name", "repo_root", "schema_version",
            "summary", "threat_model", "threats_without_unit", "unpromoted_links",
            "unreachable_files",
        },
        LinkEvidence: {
            "file", "from_id", "line", "mechanism", "to_id",
        },
        RankedFinding: {
            "exploitability_notes", "finding", "severity",
        },
    }
    for model, names in v151.items():
        assert names <= set(model.model_fields), (model.__name__, names - set(model.model_fields))


def test_link_evidence_reads_the_v151_input_shapes():
    payload = json.dumps({"title": "A chain", "steps": [0, 1], "severity": "high", "narrative": "n",
                          "link_evidence": [
                              {"from_id": "#1", "to_id": "#2", "mechanism": "m",
                               "file_line": "app.py:41 -> app.py:10"},
                              {"from_id": "#1", "to_id": "#2", "mechanism": None,
                               "file": "app.py", "line": "line 42"},
                              {"from_id": 1, "to_id": 2, "mechanism": 5, "file": None, "line": -3},
                              {"file": "a.py", "line": 10 ** 400}]})
    links = Chain.model_validate_json(payload).link_evidence
    assert [(ln.from_id, ln.mechanism, ln.file, ln.line) for ln in links] == [
        ("#1", "m", "app.py", 41), ("#1", "", "app.py", 0), ("1", "5", "", 0), ("", "", "a.py", 0)]


def test_blocked_by_renders_apart_from_requires():
    chain = Chain(title="A chain", steps=[0, 1], severity=Severity.HIGH, narrative="n",
                  preconditions=["an admin session"], blocked_by_controls=["waf"])
    findings = [RankedFinding(finding=_minimal_finding(title=t), severity=Severity.HIGH,
                              exploitability_notes="") for t in ("A", "B")]
    md = FinalReport(repo_root="/x", findings=findings, chains=[chain], summary="s").to_markdown()
    assert "  \n**Requires:** an admin session  \n**Blocked if present:** waf" in md


def test_pipeline_diagnostics_omits_fields_left_at_default():
    # Only one counter set — every other field (all still at their zero/empty
    # default) must NOT render a row.
    m = ScanMetrics(s2_surface_files_dropped=7)
    md = _report_with_metrics(m).to_markdown()
    assert "surface paths dropped (no such in-scope file): 7" in md
    for absent in ("Threats identified", "Threats truncated", "re-promoted",
                  "Baseline checklist", "Repository kind(s)",
                  "Empty chunks dropped", "coverage backstop",
                  "Fallback chunks skipped", "Cohesion groups formed",
                  "Chunks packed into", "Deep-dive findings discarded",
                  "degraded", "strategist:"):
        assert absent not in md


def test_pipeline_diagnostics_structured_retry_and_reask_lines():
    """The re-dispatch and re-ask counters render, with the cut-offs and drops as context."""
    m = ScanMetrics(
        s4_structured_retry_attempted=3, s4_structured_retry_recovered=2,
        s2_truncated_retry_attempted=1, s2_truncated_retry_recovered=1,
        llm_structured_retry_truncated=2, s2_empty_retry_attempted=1,
        sdk_tool_choice_dropped_for_thinking=28,
        s6_outcome_repaired_attempt=1, llm_structured_prose_reask=1,
        llm_structured_submit_rejected=2,
    )
    md = _report_with_metrics(m).to_markdown()
    assert "### Pipeline Diagnostics" in md
    assert "3 after a rejected structured reply (2 recovered)" in md
    assert "1 after a reply clipped at a budget the route could not grow (1 recovered)" in md
    assert "2 of the rejected finals had hit the output-token budget" in md
    assert "Hollow threat model re-sampled: 1" in md
    assert "28 structured call(s) carried no forced" in md
    assert "1 json-repair call(s) (0 repaired), 1 prose re-ask(s), 2 rejected submit(s)" in md
    for token in ("`llm_structured_retry_truncated`", "`s2_empty_retry_attempted`",
                  "`sdk_tool_choice_dropped_for_thinking`", "`llm_structured_prose_reask`",
                  "`llm_structured_submit_rejected`"):
        assert token in md


def test_tool_choice_drops_alone_render_no_diagnostics_line():
    """A drop with no retry costs nothing: the drop counter is context, never a line."""
    m = ScanMetrics(sdk_tool_choice_dropped_for_thinking=28)
    assert "Pipeline Diagnostics" not in _report_with_metrics(m).to_markdown()


def test_pipeline_diagnostics_surface_files_dropped_renders_the_count():
    m = ScanMetrics(s2_surface_files_dropped=4)
    md = _report_with_metrics(m).to_markdown()
    assert "### Pipeline Diagnostics" in md
    assert "- Threat-model surface paths dropped (no such in-scope file): 4" in md


def test_pipeline_diagnostics_surface_files_dropped_absent_when_zero():
    md = _report_with_metrics(ScanMetrics()).to_markdown()
    assert "Threat-model surface paths dropped" not in md


def test_threats_without_unit_for_counts_a_merged_threat_as_investigated():
    m = TaskManifest(units=[_minimal_unit(id="threat-t1", merged_threat_ids=["threat-t2"])])
    tm = ThreatModel(threats=[_threat(1), _threat(2), _threat(3)])
    assert m.threats_without_unit_for(tm) == ["T3"]


def test_to_markdown_names_the_tags_and_the_main_of_an_alias():
    tagged = _minimal_finding(cwe="CWE-1004", tags=["CWE-614", "CWE-1275"])
    alias = _minimal_finding(cwe="CWE-614", alias_of="CWE-1004")
    md = _report_with(tagged).to_markdown()
    assert "**Also CWE:** CWE-614, CWE-1275" in md
    assert "**Reported with:** CWE-1004" in _report_with(alias).to_markdown()
