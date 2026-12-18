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

"""The validation verdict must have a way back out of each persona session.

S11 has no orchestrator model. Each persona is its own read-only session that returns a
``PersonaReport`` as structured output; the host stamps the reports, runs the consensus and
writes ``validation_report.json`` / ``synthesized_gates.json`` itself, and the downstream
collector scores those files on the host. These tests pin each half of that contract: every
persona session asks for the ``PersonaReport`` schema, a report that only arrives as JSON text
is still harvested, a persona with no report casts no vote (and never crashes the panel), and
the host-written files parse and score with the host's decision, never a self-reported one.

Offline and deterministic: no network, no LLM, no subprocess.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from vvaharness.backends.harness import (
    HarnessResult,
    HarnessSessionInit,
    OneShotOptions,
    StreamingOptions,
)
from vvaharness.backends.harness.claude.options import (
    _resolve_output_schema,
    _sanitize_schema,
    build_oneshot_sdk_options,
    build_streaming_sdk_options,
)
from vvaharness.backends.harness.claude.translate import translate_result
from vvaharness.models import (
    FIX_VALIDATION_GATES,
    Decision,
    Finding,
    Provenance,
    Remediation,
    VulnClass,
)
from vvaharness.validation.case_api import validate_case
from vvaharness.validation.config import load_config
from vvaharness.validation.constants.artifacts import (
    DIFF_FILENAME,
    MANIFEST_FILENAME,
    SYNTHESIZED_GATES_FILENAME,
    VALIDATION_REPORT_FILENAME,
)
from vvaharness.validation.constants.paths import FIX_VALIDATION
from vvaharness.validation.constants.policy import (
    DEFAULT_ALLOWED_OUTPUT_FILES,
    VALIDATION_POLICY,
)
from vvaharness.validation.io._host_score import load_synthesized_gates, verdict_for
from vvaharness.validation.io.result_collector import collect_and_enrich
from vvaharness.validation.models import Manifest, PersonaReport
from vvaharness.validation.models.output import (
    OutputFinding,
    ValidationOutput,
    ValidationReport,
)
from vvaharness.validation.session import launcher as launcher_mod
from vvaharness.validation.session.launcher import _failure_reason

PERSONAS = FIX_VALIDATION.agent_names
CASE = "CASE-7"
_DIFF = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-eval(x)\n+ast.literal_eval(x)\n"
_RETRY_SUBTYPE = "error_max_structured_output_retries"
_SECRET = "AKIA" + "ABCDEFGHIJKLMNOP"


def _finding() -> Finding:
    return Finding(title="eval on request input", file="app.py", line_start=1,
                   vuln_class=VulnClass.INJECTION, description="eval reached from a route",
                   cwe="CWE-95", origin="test", case_id=CASE)


def _manifest() -> Manifest:
    return Manifest(case_id=CASE, session_id="sess", finding=_finding(),
                    affected_files=["app.py"])


def _workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "ws" / CASE
    ws.mkdir(parents=True)
    (ws / "app.py").write_text("ast.literal_eval(x)\n", encoding="utf-8")
    (ws / DIFF_FILENAME).write_text(_DIFF, encoding="utf-8")
    _manifest().write(ws / MANIFEST_FILENAME)
    return ws


def _gates(status: str = "pass", summary: str = "ok") -> list[dict[str, Any]]:
    return [{"gate_name": g, "status": status, "summary": summary} for g in FIX_VALIDATION_GATES]


def _report(persona: str, status: str = "pass", summary: str = "ok") -> PersonaReport:
    return PersonaReport(persona=persona, tracking_id=CASE, gates=_gates(status, summary))


def _persona_in(prompt: str) -> str:
    return next(p for p in PERSONAS if f"**{p}**" in prompt)


def _success(report: PersonaReport | None) -> HarnessResult:
    return HarnessResult(subtype="success", session_id="s", result_text="", structured=report)


def _split(persona: str) -> PersonaReport:
    """The penetration tester dissents on every gate, so the tie-breaker is started."""
    return _report(persona, "fail" if persona == "penetration-tester" else "pass")


class _FakeHarness:
    """Answers each persona session with the terminal result *result_for* returns for it."""

    def __init__(self, result_for: Callable[[str], HarnessResult]) -> None:
        self.calls: list[tuple[str, StreamingOptions]] = []
        self._result_for = result_for

    async def run_streaming(self, prompt: str, options: StreamingOptions):
        self.calls.append((prompt, options))
        yield HarnessSessionInit(session_id="s")
        yield self._result_for(_persona_in(prompt))


def _config(tmp_path: Path, **overrides: Any):
    return load_config(tmp_path, overrides=overrides or None)  # type: ignore[arg-type]


def _run(tmp_path: Path, result_for: Callable[[str], HarnessResult]) -> tuple[int, Path]:
    ws = _workspace(tmp_path)
    code = asyncio.run(launcher_mod.launch_session(
        _config(tmp_path), _manifest(), ws, ws,
        harness=_FakeHarness(result_for)))  # type: ignore[arg-type]
    return code, ws


def _votes(ws: Path) -> list[set[str]]:
    entries = json.loads((ws / SYNTHESIZED_GATES_FILENAME).read_text())
    assert [e["tracking_id"] for e in entries] == [CASE]
    return [set(g["persona_votes"]) for g in entries[0]["gates"]]


def _justification(ws: Path) -> str:
    return json.loads((ws / VALIDATION_REPORT_FILENAME).read_text())["findings"][0][
        "justification"]


# Schema resolution


def test_no_schema_when_neither_field_is_set(tmp_path: Path) -> None:
    options = StreamingOptions(model="m", cwd=tmp_path)
    assert _resolve_output_schema(options) is None


def test_explicit_output_schema_wins_over_response_model(tmp_path: Path) -> None:
    options = StreamingOptions(
        model="m",
        cwd=tmp_path,
        output_schema={"type": "object", "title": "Explicit"},
        response_model=PersonaReport,
    )
    assert _resolve_output_schema(options) == {"type": "object", "title": "Explicit"}


def test_schema_derived_from_response_model(tmp_path: Path) -> None:
    options = StreamingOptions(model="m", cwd=tmp_path, response_model=PersonaReport)
    assert _resolve_output_schema(options) == PersonaReport.model_json_schema()


def test_non_pydantic_response_model_degrades_to_none(tmp_path: Path) -> None:
    """``response_model`` is typed ``type``, so a plain class must not raise."""
    options = StreamingOptions(model="m", cwd=tmp_path, response_model=int)
    assert _resolve_output_schema(options) is None


def test_sanitize_strips_the_dialect_declaration_only() -> None:
    """A ``$schema`` key fails the CLI at startup; ``$defs``/``$ref`` resolve fine."""
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "$defs": {"Inner": {"type": "string"}},
        "properties": {"a": {"$ref": "#/$defs/Inner"}},
    }
    out = _sanitize_schema(schema)
    assert "$schema" not in out
    assert out["$defs"] == {"Inner": {"type": "string"}}
    assert out["properties"] == {"a": {"$ref": "#/$defs/Inner"}}


# The regression: every persona session must request structured output


def _claude_config(tmp_path: Path, via: str):
    fake_claude = tmp_path / "bin" / "claude"
    fake_claude.parent.mkdir()
    fake_claude.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_claude.chmod(0o755)
    cfg = _config(tmp_path, via=via)
    return cfg.model_copy(update={"agent": cfg.agent.model_copy(
        update={"binary": str(fake_claude)})})


@pytest.mark.parametrize("via", ["cli", "sdk"])
def test_every_persona_session_requests_the_persona_report_schema(
    tmp_path: Path, via: str,
) -> None:
    ws = _workspace(tmp_path)
    cfg = _claude_config(tmp_path, via)
    personas = launcher_mod._personas(cfg)
    assert [p.name for p in personas] == list(PERSONAS)
    for persona in personas:
        options = launcher_mod.build_persona_options(cfg, _manifest(), ws, ws, persona)
        assert options.response_model is PersonaReport
        sdk_opts = build_streaming_sdk_options(options)
        assert sdk_opts.output_format == {
            "type": "json_schema",
            "schema": PersonaReport.model_json_schema(),
        }, persona.name


def test_deepagents_persona_sessions_carry_the_persona_report_model(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    cfg = _config(tmp_path)
    assert cfg.agent.via == "deepagents"
    for persona in launcher_mod._personas(cfg):
        options = launcher_mod.build_persona_options(cfg, _manifest(), ws, ws, persona)
        assert options.response_model is PersonaReport
        assert _resolve_output_schema(options) == PersonaReport.model_json_schema()


def test_oneshot_options_request_structured_output(tmp_path: Path) -> None:
    options = OneShotOptions(model="m", cwd=tmp_path, response_model=PersonaReport)
    sdk_opts = build_oneshot_sdk_options(options)
    assert sdk_opts.output_format == {
        "type": "json_schema",
        "schema": PersonaReport.model_json_schema(),
    }


def test_streaming_options_omit_output_format_when_no_schema(tmp_path: Path) -> None:
    sdk_opts = build_streaming_sdk_options(StreamingOptions(model="m", cwd=tmp_path))
    assert sdk_opts.output_format is None


# Tripwires on the schemas the CLI has to accept / the host parses with


@pytest.mark.parametrize("model", [PersonaReport, ValidationOutput])
def test_schema_declares_no_dialect(model: type) -> None:
    """Declaring a dialect makes the CLI reject the schema before the run starts."""
    assert "$schema" not in model.model_json_schema()


def _refs(node: object) -> set[str]:
    """Collect every ``$ref`` target name reachable in *node*."""
    if isinstance(node, dict):
        found = set()
        for key, value in node.items():
            if key == "$ref" and isinstance(value, str):
                found.add(value.rsplit("/", 1)[-1])
            else:
                found |= _refs(value)
        return found
    if isinstance(node, list):
        return set().union(*(_refs(item) for item in node)) if node else set()
    return set()


@pytest.mark.parametrize("model", [PersonaReport, ValidationOutput])
def test_every_ref_resolves_into_defs(model: type) -> None:
    schema = model.model_json_schema()
    refs = _refs(schema)
    assert refs, "expected the schema to use $defs/$ref"
    assert refs <= set(schema.get("$defs", {}))


# Failure diagnostics


def test_translate_result_carries_errors() -> None:
    message = SimpleNamespace(
        subtype=_RETRY_SUBTYPE,
        is_error=True,
        session_id="s1",
        result=None,
        structured_output=None,
        errors=["schema mismatch on gates[0]"],
        usage=None,
        total_cost_usd=None,
    )
    result = translate_result(message)[0]
    assert isinstance(result, HarnessResult)
    assert result.errors == ["schema mismatch on gates[0]"]


def test_failure_reason_names_the_subtype_and_errors() -> None:
    reason = _failure_reason(
        HarnessResult(subtype=_RETRY_SUBTYPE, errors=["did not match schema"]),
        1,
    )
    assert _RETRY_SUBTYPE in reason
    assert "did not match schema" in reason
    assert "retries were exhausted" in reason or "retracted" in reason


def test_failure_reason_without_a_terminal_result() -> None:
    assert "no terminal result" in _failure_reason(None, 2)


# Harvesting persona reports


def test_structured_reports_from_every_persona_all_vote(tmp_path: Path) -> None:
    code, ws = _run(tmp_path, lambda persona: _success(_split(persona)))
    assert code == 0
    assert _votes(ws) == [set(PERSONAS)] * len(FIX_VALIDATION_GATES)
    assert "No report from" not in _justification(ws)


def test_a_json_report_in_result_text_is_still_accepted(tmp_path: Path) -> None:
    """No structured output, but the final text is a PersonaReport: the vote counts."""
    def result_for(persona: str) -> HarnessResult:
        if persona != "penetration-tester":
            return _success(_split(persona))
        text = "\n" + _split(persona).model_dump_json() + "\n"
        return HarnessResult(subtype="success", session_id="s", result_text=text,
                             structured=None)

    code, ws = _run(tmp_path, result_for)
    assert code == 0
    assert _votes(ws) == [set(PERSONAS)] * len(FIX_VALIDATION_GATES)
    assert "No report from" not in _justification(ws)


def test_a_structured_dict_report_is_accepted(tmp_path: Path) -> None:
    """A route that hands back the raw structured dict (not a model) still votes."""
    def result_for(persona: str) -> HarnessResult:
        return HarnessResult(subtype="success", session_id="s", result_text="",
                             structured=_split(persona).model_dump(mode="json"))

    _code, ws = _run(tmp_path, result_for)
    assert _votes(ws) == [set(PERSONAS)] * len(FIX_VALIDATION_GATES)


@pytest.mark.parametrize("text", ["", "I reviewed the diff; it looks fixed.",
                                  '{"persona": "penetration-tester"}'])
def test_a_persona_with_neither_casts_no_vote(tmp_path: Path, text: str) -> None:
    """Prose, empty text, or JSON that is not a PersonaReport: no vote, no crash."""
    def result_for(persona: str) -> HarnessResult:
        if persona == "penetration-tester":
            return HarnessResult(subtype="success", session_id="s", result_text=text,
                                 structured=None)
        return _success(_report(persona))

    code, ws = _run(tmp_path, result_for)
    assert code == 0
    assert _votes(ws) == [{"security-architect", "cross-repo-analyzer"}] * len(
        FIX_VALIDATION_GATES)
    assert "No report from: penetration-tester." in _justification(ws)


def test_structured_retry_failure_on_one_persona_drops_only_that_persona(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    def result_for(persona: str) -> HarnessResult:
        if persona == "cross-repo-analyzer":
            return HarnessResult(subtype=_RETRY_SUBTYPE, session_id="s", is_error=True,
                                 errors=["did not match schema"], structured=None)
        return _success(_split(persona))

    code, ws = _run(tmp_path, result_for)
    assert code == 0
    assert _votes(ws) == [{"security-architect", "penetration-tester"}] * len(
        FIX_VALIDATION_GATES)
    assert "No report from: cross-repo-analyzer." in _justification(ws)
    # The operator is told why that persona is missing.
    err = capsys.readouterr().err
    assert "no report from cross-repo-analyzer" in err
    assert _RETRY_SUBTYPE in err


def test_zero_reports_is_inconclusive_via_validate_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every persona exhausts its structured retries: no vote at all => INCONCLUSIVE, no score."""
    harness = _FakeHarness(lambda persona: HarnessResult(
        subtype=_RETRY_SUBTYPE, session_id="s", is_error=True, structured=None))
    monkeypatch.setattr(launcher_mod, "get_harness", lambda via=None: harness)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("eval(x)\n", encoding="utf-8")
    verdict = validate_case(_finding(), Remediation(kind="diff_proposed", summary="s",
                                                    diff=_DIFF),
                            repo=repo, config=_config(tmp_path))
    assert len(harness.calls) == len(PERSONAS)
    assert verdict.decision is Decision.INCONCLUSIVE
    assert verdict.score is None
    assert verdict.gates == ()


# The host-written files: parse, and score on the host


def test_host_written_report_parses_and_carries_the_host_narrative(tmp_path: Path) -> None:
    _code, ws = _run(tmp_path, lambda persona: _success(_split(persona)))
    on_disk = json.loads((ws / VALIDATION_REPORT_FILENAME).read_text())
    raw = on_disk["findings"][0]
    # The host never writes a self-reported verdict or score.
    assert "fix_status" not in raw and "raw_score" not in raw
    report = ValidationReport.from_file(ws / VALIDATION_REPORT_FILENAME)
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.tracking_id == CASE
    assert finding.finding_title == "eval on request input"
    assert finding.finding_description == "eval reached from a route"
    assert finding.affected_files == "app.py"
    assert finding.justification.startswith(
        "Panel reports: security-architect, penetration-tester, cross-repo-analyzer.")
    assert finding.conditions_for_full_fix == []
    # The two host files together are exactly a ValidationOutput.
    gates = json.loads((ws / SYNTHESIZED_GATES_FILENAME).read_text())
    output = ValidationOutput.model_validate({**on_disk, "synthesized_gates": gates})
    assert [e.tracking_id for e in output.synthesized_gates] == [CASE]
    assert {g.gate_name for g in output.synthesized_gates[0].gates} == set(FIX_VALIDATION_GATES)


def test_collector_scores_host_gates_and_ignores_the_schema_defaults(tmp_path: Path) -> None:
    """fix_status/raw_score default to UNVERIFIABLE/0.0; the host's gates still say FIXED."""
    _code, ws = _run(tmp_path, lambda persona: _success(_report(persona)))
    finding = ValidationReport.from_file(ws / VALIDATION_REPORT_FILENAME).findings[0]
    assert finding.fix_status == "UNVERIFIABLE"
    assert finding.raw_score == 0.0
    [collected] = collect_and_enrich(ws)
    verdict = collected.verdict
    assert verdict.decision is Decision.FIXED
    assert verdict.score == pytest.approx(1.0)
    assert {g.name for g in verdict.gates} == set(FIX_VALIDATION_GATES)
    assert verdict.engine_rationale == finding.justification
    assert collected.row.tracking_id == CASE


def test_collector_ignores_a_self_reported_fix_status(tmp_path: Path) -> None:
    """A stray fix_status/raw_score in the report never overrides the host's decision."""
    _code, ws = _run(tmp_path, lambda persona: _success(
        _report(persona, "fail", "second sink in views.py left unescaped")))
    path = ws / VALIDATION_REPORT_FILENAME
    doc = json.loads(path.read_text())
    doc["findings"][0].update({"fix_status": "Fixed", "raw_score": 1.0})
    path.write_text(json.dumps(doc), encoding="utf-8")
    [collected] = collect_and_enrich(ws)
    assert collected.verdict.decision is Decision.NOT_FIXED
    assert collected.verdict.score != pytest.approx(1.0)
    assert collected.verdict.conditions  # the failing gates become conditions


def test_no_gates_file_fails_closed(tmp_path: Path) -> None:
    """No host gates for the case: no number to report, not a zero-confidence claim."""
    verdict = verdict_for(None, load_synthesized_gates(tmp_path).get(CASE),
                          provenance=Provenance())
    assert verdict.decision is Decision.INCONCLUSIVE
    assert verdict.score is None
    assert verdict.gates == ()


# Redaction and legacy-field tolerance


def test_host_written_report_never_carries_a_persona_echoed_secret(tmp_path: Path) -> None:
    _code, ws = _run(tmp_path, lambda persona: _success(
        _report(persona, "fail", f"key {_SECRET} is still hardcoded")))
    text = (ws / VALIDATION_REPORT_FILENAME).read_text()
    assert "still hardcoded" in text
    assert _SECRET not in text
    assert _SECRET not in (ws / SYNTHESIZED_GATES_FILENAME).read_text()


def test_report_redacts_narrative_at_the_parse_boundary(tmp_path: Path) -> None:
    (tmp_path / VALIDATION_REPORT_FILENAME).write_text(json.dumps({"findings": [{
        "tracking_id": CASE, "finding_title": "t", "finding_description": f"d {_SECRET}",
        "affected_files": "app.py", "justification": f"saw {_SECRET}",
        "conditions_for_full_fix": [f"rotate {_SECRET}"],
        "recommendations": [f"drop {_SECRET}"],
    }]}), encoding="utf-8")
    finding = ValidationReport.from_file(tmp_path / VALIDATION_REPORT_FILENAME).findings[0]
    dumped = finding.model_dump_json()
    assert _SECRET not in dumped
    assert finding.justification.startswith("saw ")


def test_report_parse_names_the_file_on_malformed_json(tmp_path: Path) -> None:
    path = tmp_path / VALIDATION_REPORT_FILENAME
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match=VALIDATION_REPORT_FILENAME):
        ValidationReport.from_file(path)


def test_output_finding_tolerates_legacy_and_stray_fields() -> None:
    finding = OutputFinding.model_validate({
        "tracking_id": CASE, "finding_title": "t", "finding_description": "d",
        "affected_files": ["app.py", "views.py"],
        "fix_status": "Partially Fixed", "raw_score": 1.7, "merge_readiness": "Ready",
        "severity": "High", "files_needing_fixes": ["views.py"],
        "some_future_field": {"x": 1},
    })
    assert finding.affected_files == "app.py,views.py"
    assert finding.files_needing_fixes == "views.py"
    assert finding.raw_score == 1.0  # clamped, not rejected
    assert finding.fix_status == "Partially Fixed"
    assert not hasattr(finding, "some_future_field")


def test_validation_output_tolerates_stray_top_level_fields() -> None:
    output = ValidationOutput.model_validate({
        "target_jira_status": "", "findings": [], "synthesized_gates": [],
        "orchestrator_notes": "ignored",
    })
    assert output.findings == [] and output.synthesized_gates == []


# Policy


def test_validation_policy_grants_no_write_and_no_dispatch() -> None:
    """The host persists artifacts and runs the panel; personas only read."""
    assert set(VALIDATION_POLICY.allowed_tools) == {"Read", "Grep", "Glob"}
    for denied in ("Write", "Edit", "NotebookEdit", "Bash", "Agent", "Task"):
        assert denied in VALIDATION_POLICY.disallowed_tools


def test_allowed_output_files_kept_as_defence_in_depth() -> None:
    assert SYNTHESIZED_GATES_FILENAME in DEFAULT_ALLOWED_OUTPUT_FILES
    assert VALIDATION_REPORT_FILENAME in DEFAULT_ALLOWED_OUTPUT_FILES
