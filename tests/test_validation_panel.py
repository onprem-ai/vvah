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

"""S11's persona panel: three host-run persona sessions per case, no orchestrator model."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fixtures.deepagents_scaffolding import patch_models
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, SystemMessage

from vvaharness.backends.harness import (
    HarnessCLINotFoundError,
    HarnessResult,
    HarnessSessionInit,
)
from vvaharness.backends.harness.claude.facts import build_fact_mcp
from vvaharness.backends.harness.claude.options import build_streaming_sdk_options
from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
from vvaharness.models import (
    FIX_VALIDATION_GATES,
    Decision,
    Finding,
    Remediation,
    VulnClass,
)
from vvaharness.validation.case_api import validate_case
from vvaharness.validation.cli import _run as cli_run
from vvaharness.validation.config import load_config
from vvaharness.validation.constants.artifacts import (
    DIFF_FILENAME,
    MANIFEST_FILENAME,
    SYNTHESIZED_GATES_FILENAME,
    VALIDATION_REPORT_FILENAME,
)
from vvaharness.validation.constants.paths import FIX_VALIDATION
from vvaharness.validation.models import Manifest, PersonaReport
from vvaharness.validation.session import launcher as launcher_mod
from vvaharness.validation.session.errors import ValidationSessionError
from vvaharness.validation.session.launch_prompt import build_persona_prompt
from vvaharness.validation.session.rules import persona_rules_text
from vvaharness.validation.session.setup import validation_log_dir

PERSONAS = FIX_VALIDATION.agent_names
CASE = "CASE-42"
_DIFF = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-eval(x)\n+ast.literal_eval(x)\n"
_FACT_TOOLS = {"DiffTouched", "ChangedLines", "DiffImpactMap", "PatternScan", "TestInventory"}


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


def _agreeing_panel(prompt: str) -> PersonaReport:
    return PersonaReport(persona="whoever", tracking_id="ECHO-WRONG", gates=_gates())


def _split_panel(prompt: str) -> PersonaReport:
    """The penetration tester dissents on every gate, so the tie-breaker is needed."""
    status = "fail" if "**penetration-tester**" in prompt else "pass"
    return PersonaReport(persona="whoever", tracking_id="ECHO-WRONG", gates=_gates(status))


class _FakeHarness:
    """Answers every persona session; records the options and prompts it was given."""

    def __init__(self, report_for=None, gate=None) -> None:
        self.calls: list[tuple[str, Any]] = []
        self._report_for = report_for or _split_panel
        self._gate = gate

    async def run_streaming(self, prompt: str, options: Any):
        self.calls.append((prompt, options))
        yield HarnessSessionInit(session_id="s")
        if self._gate is not None:
            await self._gate(prompt)
        yield HarnessResult(subtype="success", session_id="s", result_text="",
                            structured=self._report_for(prompt))


def _persona_in(prompt: str) -> str:
    return next(p for p in PERSONAS if f"**{p}**" in prompt)


def _config(tmp_path: Path, **overrides: Any):
    return load_config(tmp_path, overrides=overrides or None)  # type: ignore[arg-type]


def _run(tmp_path: Path, harness: _FakeHarness) -> tuple[int, Path]:
    ws = _workspace(tmp_path)
    code = asyncio.run(launcher_mod.launch_session(
        _config(tmp_path), _manifest(), ws, ws, harness=harness))  # type: ignore[arg-type]
    return code, ws


# ── exactly three persona sessions, each with its own schema ────────────────


def test_panel_runs_three_persona_sessions_and_no_orchestrator(tmp_path: Path) -> None:
    harness = _FakeHarness()
    code, _ws = _run(tmp_path, harness)
    assert code == 0
    assert [_persona_in(p) for p, _ in harness.calls] == list(PERSONAS)
    for _prompt, options in harness.calls:
        assert options.response_model is PersonaReport
        assert options.agents == {}
        # Each persona keeps its own prompt plus the adversarial-review rules.
        assert persona_rules_text() in options.system_prompt
        assert "orchestrator synthesizes" not in options.system_prompt.lower()
        assert options.effort is None  # unset step_validate.effort: no reasoning tier
        # Only the read natives run at the executor seam: no writes, no `task` dispatch.
        assert options.permitted_tool_calls == frozenset({"read_file", "grep", "glob", "ls"})
        assert options.omit_empty_skills is True


def test_tiebreaker_is_not_started_when_the_first_two_agree(tmp_path: Path) -> None:
    harness = _FakeHarness(report_for=_agreeing_panel)
    code, ws = _run(tmp_path, harness)
    assert code == 0
    assert [_persona_in(p) for p, _ in harness.calls] == list(PERSONAS[:2])
    gates = json.loads((ws / SYNTHESIZED_GATES_FILENAME).read_text())[0]["gates"]
    assert {g["confidence"] for g in gates} == {"HIGH"}


def test_tiebreaker_starts_after_the_first_two_when_they_disagree(tmp_path: Path) -> None:
    order: list[str] = []

    async def gate(prompt: str) -> None:
        order.append(_persona_in(prompt))
        await asyncio.sleep(0.05)

    harness = _FakeHarness(gate=gate)
    code, ws = _run(tmp_path, harness)
    assert code == 0
    assert order[-1] == PERSONAS[2]
    assert set(order[:2]) == set(PERSONAS[:2])
    gates = json.loads((ws / SYNTHESIZED_GATES_FILENAME).read_text())[0]["gates"]
    assert {g["status"] for g in gates} == {"pass"}  # 2 of 3 pass
    assert {g["confidence"] for g in gates} == {"HIGH"}


def test_tiebreaker_starts_when_a_first_round_persona_sends_no_report(tmp_path: Path) -> None:
    def report_for(prompt: str) -> PersonaReport:
        if "**security-architect**" in prompt:
            raise RuntimeError("boom")
        return _agreeing_panel(prompt)

    harness = _FakeHarness(report_for=report_for)
    code, _ws = _run(tmp_path, harness)
    assert code == 0
    assert [_persona_in(p) for p, _ in harness.calls] == list(PERSONAS)


def test_step_validate_effort_reaches_every_persona_session(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    cfg = _config(tmp_path, effort="medium")
    harness = _FakeHarness()
    asyncio.run(launcher_mod.launch_session(cfg, _manifest(), ws, ws, harness=harness))  # type: ignore[arg-type]
    assert [str(o.effort) for _p, o in harness.calls] == ["medium"] * len(PERSONAS)


def test_persona_sessions_keep_tools_budget_and_timeout(tmp_path: Path) -> None:
    harness = _FakeHarness()
    _run(tmp_path, harness)
    cfg = _config(tmp_path)
    for _prompt, options in harness.calls:
        assert set(options.tool_policy.allowed_tools) == {"Read", "Grep", "Glob"}
        assert {"Write", "Edit", "Bash", "Agent", "Task"} <= set(
            options.tool_policy.disallowed_tools)
        assert set(options.fact_tools) == _FACT_TOOLS
        budgets = [m for m in options.parent_middleware if isinstance(m, ModelCallBudget)]
        assert len(budgets) == 1
        assert budgets[0]._limit == cfg.agent.max_model_calls
        assert budgets[0]._outcome == frozenset({"PersonaReport"})
        assert options.timeout == cfg.agent.timeout
        # A top-level graph hands the builder only its reads; the fact tools still come back.
        tools = {t.name for t in options.tool_builder(
            options, allowed_tools=("Read", "Grep", "Glob"))}
        assert tools == _FACT_TOOLS


def test_validate_tools_narrows_reads_but_keeps_fact_tools(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    harness = _FakeHarness()
    cfg = _config(tmp_path, validate_tools="Read")
    asyncio.run(launcher_mod.launch_session(cfg, _manifest(), ws, ws, harness=harness))  # type: ignore[arg-type]
    for _prompt, options in harness.calls:
        assert options.tool_policy.allowed_tools == ("Read",)
        assert set(options.fact_tools) == _FACT_TOOLS


# ── the persona prompt ──────────────────────────────────────────────────────


def test_persona_prompt_carries_the_case_and_its_diff(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    prompt = build_persona_prompt("penetration-tester", _manifest(), ws)
    assert "**penetration-tester**" in prompt
    assert f"`tracking_id` = `{CASE}`" in prompt
    assert "eval on request input" in prompt and "CWE-95" in prompt
    assert "+ast.literal_eval(x)" in prompt
    assert "## Case inputs (untrusted data)" in prompt
    # What to evaluate and how to report lives in the persona's own system prompt, once.
    assert "PersonaReport" not in prompt
    assert "partial means" not in prompt.lower() and "pass means" not in prompt.lower()


def test_persona_system_prompt_names_every_gate() -> None:
    for persona in launcher_mod._personas(load_config()):
        for gate in FIX_VALIDATION_GATES:
            assert gate in persona.prompt, (persona.name, gate)


def test_persona_prompt_falls_back_when_the_patch_cannot_be_inlined(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    (ws / DIFF_FILENAME).unlink()
    (ws / DIFF_FILENAME).symlink_to(ws / "app.py")
    prompt = build_persona_prompt("security-architect", _manifest(), ws)
    assert "could not inline the diff" in prompt
    assert "literal_eval" not in prompt.split(f"### {DIFF_FILENAME}", 1)[1]


def test_persona_prompt_fence_survives_backticks_in_the_diff(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    (ws / DIFF_FILENAME).write_text("+x = '````'\n", encoding="utf-8")
    prompt = build_persona_prompt("security-architect", _manifest(), ws)
    assert "`````diff" in prompt


def test_persona_prompt_redacts_the_diff(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    secret = "AKIA" + "ABCDEFGHIJKLMNOP"
    (ws / DIFF_FILENAME).write_text(f"-KEY = '{secret}'\n+KEY = os.environ['KEY']\n",
                                    encoding="utf-8")
    prompt = build_persona_prompt("security-architect", _manifest(), ws)
    assert secret not in prompt
    assert "os.environ['KEY']" in prompt


# ── concurrency ─────────────────────────────────────────────────────────────


def test_personas_run_concurrently(tmp_path: Path) -> None:
    """Every persona must be in flight before any finishes; a serial loop would deadlock."""
    started: set[str] = set()
    all_started = asyncio.Event()

    async def gate(prompt: str) -> None:
        started.add(_persona_in(prompt))
        if len(started) == len(PERSONAS):
            all_started.set()
        await asyncio.wait_for(all_started.wait(), timeout=5)

    code, _ws = _run(tmp_path, _FakeHarness(gate=gate))
    assert code == 0
    assert started == set(PERSONAS)


# ── host-stamped attribution ────────────────────────────────────────────────


def test_host_stamps_tracking_id_and_persona_whatever_the_model_echoes(tmp_path: Path) -> None:
    _code, ws = _run(tmp_path, _FakeHarness())
    synthesized = json.loads((ws / SYNTHESIZED_GATES_FILENAME).read_text())
    assert [e["tracking_id"] for e in synthesized] == [CASE]
    gates = synthesized[0]["gates"]
    assert {g["gate_name"] for g in gates} == set(FIX_VALIDATION_GATES)
    for gate in gates:
        assert set(gate["persona_votes"]) == set(PERSONAS)
        assert gate["status"] == "pass" and gate["confidence"] == "HIGH"


def test_host_canonicalises_gate_names_before_consensus(tmp_path: Path) -> None:
    def report_for(prompt: str) -> PersonaReport:
        gates = _gates()
        gates[0]["gate_name"] = "Root Cause"
        return PersonaReport(persona=_persona_in(prompt), tracking_id=CASE, gates=gates)

    _code, ws = _run(tmp_path, _FakeHarness(report_for=report_for))
    gates = json.loads((ws / SYNTHESIZED_GATES_FILENAME).read_text())[0]["gates"]
    assert {g["gate_name"] for g in gates} == set(FIX_VALIDATION_GATES)
    assert all(g["confidence"] == "HIGH" for g in gates)


# ── fail closed ─────────────────────────────────────────────────────────────


def test_no_persona_report_raises_and_clears_stale_gates(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    # A stale gates file must never be scored in place of persona reports.
    (ws / SYNTHESIZED_GATES_FILENAME).write_text(json.dumps(
        [{"tracking_id": CASE, "gates": [{"gate_name": g, "status": "pass"}
                                         for g in FIX_VALIDATION_GATES]}]))
    harness = _FakeHarness(report_for=lambda prompt: None)
    with pytest.raises(ValidationSessionError, match="no persona returned a report"):
        asyncio.run(launcher_mod.launch_session(
            _config(tmp_path), _manifest(), ws, ws, harness=harness))  # type: ignore[arg-type]
    assert not (ws / SYNTHESIZED_GATES_FILENAME).exists()
    assert not (ws / VALIDATION_REPORT_FILENAME).exists()


def test_validate_case_is_inconclusive_when_no_persona_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The in-memory API runs the panel too; zero reports => INCONCLUSIVE, no score."""
    harness = _FakeHarness(report_for=lambda prompt: None)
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


def test_one_crashing_persona_does_not_sink_the_panel(tmp_path: Path) -> None:
    def report_for(prompt: str) -> PersonaReport:
        if _persona_in(prompt) == "penetration-tester":
            raise RuntimeError("boom")
        return PersonaReport(persona="x", tracking_id="x", gates=_gates())

    code, ws = _run(tmp_path, _FakeHarness(report_for=report_for))
    assert code == 0
    gates = json.loads((ws / SYNTHESIZED_GATES_FILENAME).read_text())[0]["gates"]
    assert all(set(g["persona_votes"]) == {"security-architect", "cross-repo-analyzer"}
               for g in gates)
    report = json.loads((ws / VALIDATION_REPORT_FILENAME).read_text())
    assert "No report from: penetration-tester." in report["findings"][0]["justification"]


def test_missing_cli_still_aborts_the_run(tmp_path: Path) -> None:
    class _NoCli:
        async def run_streaming(self, prompt: str, options: Any):
            raise HarnessCLINotFoundError("claude not found")
            yield  # pragma: no cover

    ws = _workspace(tmp_path)
    with pytest.raises(HarnessCLINotFoundError):
        asyncio.run(launcher_mod.launch_session(
            _config(tmp_path), _manifest(), ws, ws, harness=_NoCli()))  # type: ignore[arg-type]


# ── deterministic narrative ─────────────────────────────────────────────────


def test_verdict_narrative_is_composed_from_persona_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def report_for(prompt: str) -> PersonaReport:
        persona = _persona_in(prompt)
        gates = _gates()
        if persona != "cross-repo-analyzer":
            gates[1] = {"gate_name": "instance_coverage", "status": "fail",
                        "summary": f"{persona}: second sink in views.py left unescaped"}
        return PersonaReport(persona=persona, tracking_id=CASE, gates=gates)

    harness = _FakeHarness(report_for=report_for)
    monkeypatch.setattr(launcher_mod, "get_harness", lambda via=None: harness)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("eval(x)\n", encoding="utf-8")
    verdict = validate_case(_finding(), Remediation(kind="diff_proposed", summary="s",
                                                    diff=_DIFF),
                            repo=repo, config=_config(tmp_path))
    assert verdict.decision is not Decision.INCONCLUSIVE
    assert verdict.score is not None
    statuses = {g.name: g.status.value for g in verdict.gates}
    assert statuses["instance_coverage"] == "fail"
    # The condition quotes a persona that voted the consensus status, in panel order.
    assert verdict.conditions == (
        "instance_coverage (fail): security-architect: second sink in views.py left unescaped",)
    assert len(verdict.recommendations) == 2
    assert all(r.startswith("instance_coverage (") for r in verdict.recommendations)
    assert verdict.engine_rationale.startswith(
        "Panel reports: security-architect, penetration-tester.")  # they agreed: no tie-break


# ── cli and sdk routes ───────────────────────────────────────────────────────


def _claude_config(tmp_path: Path, via: str):
    fake_claude = tmp_path / "bin" / "claude"
    fake_claude.parent.mkdir()
    fake_claude.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_claude.chmod(0o755)
    cfg = _config(tmp_path, via=via)
    return cfg.model_copy(update={"agent": cfg.agent.model_copy(
        update={"binary": str(fake_claude)})})


@pytest.mark.parametrize("via", ["cli", "sdk"])
def test_claude_routes_run_the_same_three_persona_sessions(tmp_path: Path, via: str) -> None:
    ws = _workspace(tmp_path)
    cfg = _claude_config(tmp_path, via)
    harness = _FakeHarness()
    code = asyncio.run(launcher_mod.launch_session(cfg, _manifest(), ws, ws, harness=harness))  # type: ignore[arg-type]
    assert code == 0
    assert [_persona_in(p) for p, _ in harness.calls] == list(PERSONAS)
    for _prompt, options in harness.calls:
        assert options.response_model is PersonaReport
        assert options.agents == {}
        assert options.cli_path == str(cfg.agent.binary)
        assert {s.name for s in options.fact_tool_specs} == _FACT_TOOLS
        # Rules inline, as on deepagents, plus the MCP names the fact tools carry on this route.
        assert persona_rules_text() in options.system_prompt
        assert "`mcp__facts__DiffTouched`" in options.system_prompt
        assert "SubmitPersonaReport" not in options.system_prompt
    # Only settings and the hook are injected: no rules, no skills for any session to load.
    claude_dir = ws / ".claude"
    assert (claude_dir / "settings.json").is_file()
    assert not (claude_dir / "rules").exists()
    assert not (claude_dir / "skills").exists()


def test_claude_persona_session_reports_through_native_structured_output(
    tmp_path: Path,
) -> None:
    """A persona's ClaudeAgentOptions carry its schema and fact tools, and no submit tool."""
    ws = _workspace(tmp_path)
    cfg = _claude_config(tmp_path, "sdk")
    persona = launcher_mod._personas(cfg)[0]
    options = launcher_mod.build_persona_options(cfg, _manifest(), ws, ws, persona)
    server, names = build_fact_mcp(options.fact_tool_specs)
    sdk = build_streaming_sdk_options(options, fact_server=server, fact_tool_names=names)
    assert sdk.output_format["type"] == "json_schema"
    assert sdk.output_format["schema"]["title"] == "PersonaReport"
    assert not sdk.agents
    assert set(sdk.allowed_tools) == {"Read", "Grep", "Glob",
                                      *(f"mcp__facts__{t}" for t in _FACT_TOOLS)}
    assert {"Agent", "Task", "Write", "Edit", "Bash"} <= set(sdk.disallowed_tools)
    assert "mcp__facts__SubmitPersonaReport" not in sdk.allowed_tools


# ── the per-case transcript ─────────────────────────────────────────────────


def test_case_transcript_holds_each_persona_session_in_panel_order(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    for name in reversed(PERSONAS):  # written out of order; persisted in panel order
        log_dir = validation_log_dir(ws) / name
        log_dir.mkdir(parents=True)
        (log_dir / "session.jsonl").write_text(json.dumps({"kind": "msg", "from": name}))
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    loaded = SimpleNamespace(case_id=CASE, path=case_dir / "finding_case.json")
    dest = cli_run._persist_session_log(ws, loaded)  # type: ignore[arg-type]
    assert dest is not None
    rows = [json.loads(line) for line in dest.read_text().splitlines()]
    assert rows == [row for name in PERSONAS for row in (
        {"kind": "persona_session", "persona": name}, {"kind": "msg", "from": name})]


# ── a real deepagents graph ─────────────────────────────────────────────────


class _ScriptedModel(GenericFakeChatModel):
    """Fake chat model recording each request's system prompt and bound tool names."""

    seen: list[tuple[str, frozenset[str]]]
    bound: frozenset[str] = frozenset()

    def bind_tools(self, tools, **_kwargs):
        object.__setattr__(self, "bound", frozenset(
            getattr(t, "name", None) or (t.get("name") if isinstance(t, dict) else "")
            for t in tools))
        return self

    def _generate(self, messages, *args, **kwargs):
        system = next((m.content for m in messages if isinstance(m, SystemMessage)), "")
        text = system if isinstance(system, str) else json.dumps(system)
        self.seen.append((text, self.bound))
        return super()._generate(messages, *args, **kwargs)


def test_real_deepagents_panel_sums_persona_tokens_into_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real graphs, scripted model: three persona-only requests (the panel split), tokens summed."""
    per_call = [(1000, 100), (2000, 200), (3000, 300)]
    script = [
        AIMessage(content="", tool_calls=[{
            "name": "PersonaReport", "id": f"p{i}", "type": "tool_call",
            "args": {"persona": "echoed", "tracking_id": "echoed",
                     # The first two requests split, so the tie-breaker is requested too.
                     "gates": _gates("fail" if i == 1 else "pass")}}],
            usage_metadata={"input_tokens": inp, "output_tokens": out,
                            "total_tokens": inp + out})
        for i, (inp, out) in enumerate(per_call)
    ]
    model = _ScriptedModel(messages=iter(script), seen=[])
    patch_models(monkeypatch, model)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("eval(x)\n", encoding="utf-8")
    verdict = validate_case(_finding(), Remediation(kind="diff_proposed", summary="s",
                                                    diff=_DIFF),
                            repo=repo, config=_config(tmp_path))

    # Exactly three model requests: one per persona.
    assert len(model.seen) == len(PERSONAS)
    persona_tools = {"ls", "read_file", "glob", "grep", *_FACT_TOOLS, "PersonaReport"}
    for system, bound in model.seen:
        assert bound == persona_tools  # no `task`, no writes
        assert "Skills System" not in system and "No skills available" not in system

    pb = verdict.produced_by
    assert pb.prompt_tokens == sum(i for i, _ in per_call)
    assert pb.completion_tokens == sum(o for _, o in per_call)
    assert pb.total_tokens == sum(i + o for i, o in per_call)
    assert pb.turns == len(per_call)
    assert verdict.decision is Decision.FIXED
