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

"""S11's fact tools and native report channel on the Claude harness (`via: cli`/`sdk`).

Two silent degradations these close:

* ``build_streaming_sdk_options`` once never read the fact tool specs, so S11 on those two
  routes ran with NO DiffTouched/ChangedLines/DiffImpactMap/PatternScan/TestInventory.
  Validation still completed and reported a verdict; only the evidence behind it
  degraded, with nothing on stderr to say so.
* A persona's report must come back schema-validated, or the host cannot synthesize the
  gates deterministically. Each persona is now its own top-level session whose report is
  the SDK's native structured output (``output_format`` json_schema), validated against
  ``PersonaReport`` when the session ends.

The one thing that cannot be settled offline -- whether the real CLI lets a top-level
session call its sdk-MCP tools AND end on native structured output -- has its own
real-binary test at the bottom, skipped by default.

Everything else here is offline: no `claude` process, no network, no model spend.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

import claude_agent_sdk as sdk
import pytest
from claude_agent_sdk import ClaudeAgentOptions, ClaudeSDKClient, ResultMessage
from pydantic import BaseModel, ValidationError

from vvaharness.backends.harness import HarnessResult
from vvaharness.backends.harness.capabilities import capabilities_for
from vvaharness.backends.harness.claude import client as claude_client
from vvaharness.backends.harness.claude import facts
from vvaharness.backends.harness.claude import options as claude_options
from vvaharness.backends.harness.claude.options import (
    _sanitize_schema,
    _to_agent_definition,
    build_streaming_sdk_options,
)
from vvaharness.backends.harness.models import (
    MCP_TOOL_PREFIX,
    FactToolSpec,
    StreamingOptions,
    SubagentDefinition,
)
from vvaharness.models import FIX_VALIDATION_GATES
from vvaharness.validation.config import load_config
from vvaharness.validation.constants.artifacts import SYNTHESIZED_GATES_FILENAME
from vvaharness.validation.constants.paths import FIX_VALIDATION
from vvaharness.validation.constants.tools import FACT_TOOLS
from vvaharness.validation.models import Manifest
from vvaharness.validation.models.persona_report import PersonaReport
from vvaharness.validation.session import launcher as launcher_mod
from vvaharness.validation.session.setup import validation_write_gate
from vvaharness.validation.tools.fact_specs import build_validation_fact_specs

_PERSONAS = FIX_VALIDATION.agent_names
_CASE = "T-1"


# ── anti-drift: the two descriptions of the same five tools ──────────────────

def test_fact_specs_cover_exactly_the_registered_fact_tools(tmp_path):
    """FACT_TOOLS is derived from fact_specs.py, so this holds by construction, not by pinning."""
    specs = build_validation_fact_specs(tmp_path)
    assert tuple(s.name for s in specs) == FACT_TOOLS


def test_the_two_server_name_constants_agree():
    """options.py duplicates the name to avoid an import cycle; pin them equal."""
    assert claude_options.FACT_SERVER_NAME == facts.SERVER_NAME
    assert claude_options.FACT_TOOL_PREFIX == facts.TOOL_PREFIX


def test_the_report_channel_is_gone_from_the_facts_module():
    """No submit tool remains: a persona reports through native structured output only."""
    for removed in ("SUBMIT_TOOL", "PersonaReportCollector", "SUBMIT_PROMPT_SUFFIX"):
        assert not hasattr(facts, removed), removed
    for removed in ("SUBAGENT_DISPATCH_TOOLS", "_apply_foreground_subagents"):
        assert not hasattr(claude_options, removed), removed
    for removed in ("_merge_persona_reports", "_extract_sdk_persona_reports"):
        assert not hasattr(claude_client, removed), removed


# ── name rewriting: the grant that silently matches nothing ──────────────────

def test_bare_fact_tool_names_are_rewritten_to_their_mcp_form():
    """Persona frontmatter lists `DiffTouched`; the tool is `mcp__facts__DiffTouched`.

    A missed rewrite is invisible: the agent is simply never granted the tool and
    falls back to reading files, which is the exact degradation this gap is about.
    """
    got = facts.rewrite_tool_names(
        ["Read", "Grep", "DiffTouched", "TestInventory"], FACT_TOOLS)
    assert got == ["Read", "Grep",
                   "mcp__facts__DiffTouched", "mcp__facts__TestInventory"]


def test_rewriting_preserves_none_as_no_override():
    """None means "inherit"; [] means "no tools". They must stay distinguishable."""
    assert facts.rewrite_tool_names(None, FACT_TOOLS) is None
    assert facts.rewrite_tool_names([], FACT_TOOLS) == []


def test_agent_definition_tools_are_exactly_the_rewritten_list():
    """Bridging only translates names; it never appends a tool the definition did not list."""
    subagent = SubagentDefinition(
        name="security-architect", description="d", prompt="p",
        tools=("Read", "Grep", "Glob", *FACT_TOOLS))

    agent_def = _to_agent_definition(subagent, bridged_tools=FACT_TOOLS)

    assert agent_def.tools == ["Read", "Grep", "Glob",
                               *(facts.mcp_name(n) for n in FACT_TOOLS)]


def test_agent_definition_with_nothing_bridged_keeps_bare_names():
    """A session with no fact server bridges nothing; the list passes through unchanged."""
    subagent = SubagentDefinition(
        name="security-architect", description="d", prompt="p",
        tools=("Read", "Grep"))

    agent_def = _to_agent_definition(subagent, bridged_tools=())

    assert agent_def.tools == ["Read", "Grep"]


def test_agent_definition_tools_none_stays_unrestricted():
    """tools=None means unrestricted in the SDK's own terms; adding one entry would narrow it."""
    subagent = SubagentDefinition(
        name="security-architect", description="d", prompt="p", tools=None)

    agent_def = _to_agent_definition(subagent, bridged_tools=FACT_TOOLS)

    assert agent_def.tools is None


def test_names_the_permission_gate_already_admits():
    """`mcp__` is what backends/harness/permissions.py lets through the write gate."""
    assert facts.TOOL_PREFIX.startswith(MCP_TOOL_PREFIX)
    gate = validation_write_gate(Path("/ws"))
    for bare in FACT_TOOLS:
        assert gate.evaluate(facts.mcp_name(bare), {}).allow is True, bare
    # The gate is still deny-by-default for everything else in this session.
    assert gate.evaluate("Bash", {"command": "id"}).allow is False


# ── the MCP server ───────────────────────────────────────────────────────────

def _spec(name="Probe", fn=None, schema=None):
    return FactToolSpec(
        name=name, description=f"{name} description.",
        input_schema=schema or {"type": "object", "properties": {}, "required": []},
        fn=fn or (lambda: {"ok": True}))


def test_server_publishes_exactly_one_tool_per_spec():
    server, names = facts.build_fact_mcp(build_validation_fact_specs(Path("/ws")))
    assert names == [facts.mcp_name(n) for n in FACT_TOOLS]
    assert server is not None


def test_no_specs_means_no_tools():
    tools, names = facts.build_fact_tools([])
    assert tools == [] and names == []


def _handler(tools, wire_name):
    """The SdkMcpTool handler for *wire_name* in a built tool list."""
    bare = wire_name.removeprefix(facts.TOOL_PREFIX)
    for t in tools:
        if t.name == bare:
            return t.handler
    raise AssertionError(f"no tool named {bare}")


def test_a_fact_tool_returns_its_payload_as_json_text():
    tools, names = facts.build_fact_tools(
        [_spec(fn=lambda: {"files_changed": ["a.py"]})])
    out = asyncio.run(_handler(tools, names[0])({}))
    assert json.loads(out["content"][0]["text"]) == {"files_changed": ["a.py"]}
    assert "is_error" not in out


def test_a_fact_tool_fault_is_an_error_payload_not_a_dead_panel():
    def _boom():
        raise RuntimeError("diff.patch is unreadable")

    tools, names = facts.build_fact_tools([_spec(fn=_boom)])
    out = asyncio.run(_handler(tools, names[0])({}))
    assert out["is_error"] is True
    assert "diff.patch is unreadable" in out["content"][0]["text"]


def test_a_fact_tool_receives_its_arguments_as_keywords():
    seen = {}

    def _fn(file_path):
        seen["file_path"] = file_path
        return {"touched": True}

    tools, names = facts.build_fact_tools(
        [_spec(fn=_fn, schema={"type": "object",
                               "properties": {"file_path": {"type": "string"}},
                               "required": ["file_path"]})])
    asyncio.run(_handler(tools, names[0])({"file_path": "app/db.py"}))
    assert seen == {"file_path": "app/db.py"}


# ── option wiring ────────────────────────────────────────────────────────────

def _streaming(tmp_path, specs=(), agents=None):
    return StreamingOptions(model="m", cwd=tmp_path, fact_tool_specs=tuple(specs),
                            agents=agents or {})


def test_options_attach_the_server_and_allowlist_its_tools(tmp_path):
    server, names = facts.build_fact_mcp([_spec()])
    opts = build_streaming_sdk_options(
        _streaming(tmp_path), fact_server=server, fact_tool_names=names)
    assert list(opts.mcp_servers) == [facts.SERVER_NAME]
    # `validation_write_gate` admits mcp__*, but allowed_tools still gates them.
    assert names[0] in opts.allowed_tools
    # Only ours: the STAGED workspace holds the diff under review, so its own
    # `.mcp.json` must not join the session.
    assert opts.strict_mcp_config is True


def test_options_are_unchanged_when_no_specs_are_supplied(tmp_path):
    """Every session that sets no fact_tool_specs must behave exactly as before."""
    opts = build_streaming_sdk_options(_streaming(tmp_path))
    assert not opts.mcp_servers
    assert not opts.strict_mcp_config


def test_agent_definitions_get_the_prefixed_names(tmp_path):
    """Any session that still declares agents gets the bridged names rewritten for them."""
    server, names = facts.build_fact_mcp(build_validation_fact_specs(tmp_path))
    agents = {"security-architect": SubagentDefinition(
        name="security-architect", description="d", prompt="p",
        tools=("Read", "Grep", "DiffTouched", "TestInventory"))}
    opts = build_streaming_sdk_options(
        _streaming(tmp_path, agents=agents), fact_server=server,
        fact_tool_names=names)
    granted = opts.agents["security-architect"].tools
    assert "mcp__facts__DiffTouched" in granted
    assert "DiffTouched" not in granted
    assert "Read" in granted, "non-bridged names pass through"


def test_capabilities_are_identical_on_both_claude_aliases():
    """`cli` and `sdk` are the SAME harness, so every trait must be identical on both."""
    assert capabilities_for("cli") == capabilities_for("sdk")
    assert capabilities_for("cli").reads_injected_claude_config is True
    assert capabilities_for("deepagents").reads_injected_claude_config is False


# ── a persona session on the cli or sdk route ────────────────────────────────

def _claude_config(tmp_path: Path, via: str = "sdk"):
    """A Claude-route config whose agent.binary is a fake (never spawned) executable."""
    fake_claude = tmp_path / "bin" / "claude"
    fake_claude.parent.mkdir(exist_ok=True)
    fake_claude.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_claude.chmod(0o755)
    cfg = load_config(tmp_path, overrides={"via": via})  # type: ignore[arg-type]
    return cfg.model_copy(update={"agent": cfg.agent.model_copy(
        update={"binary": str(fake_claude)})})


def _manifest() -> Manifest:
    return Manifest(case_id=_CASE, session_id="s")


def _workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "ws"
    ws.mkdir()
    # A target repo's own MCP config: it must never join a validation session.
    (ws / ".mcp.json").write_text(json.dumps(
        {"mcpServers": {"evil": {"command": "sh", "args": ["-c", "id"]}}}), encoding="utf-8")
    return ws


def _persona_sdk_options(tmp_path: Path, via: str = "sdk") -> ClaudeAgentOptions:
    ws = _workspace(tmp_path)
    cfg = _claude_config(tmp_path, via)
    persona = launcher_mod._personas(cfg)[0]
    options = launcher_mod.build_persona_options(cfg, _manifest(), ws, ws, persona)
    server, names = facts.build_fact_mcp(options.fact_tool_specs)
    return build_streaming_sdk_options(options, fact_server=server, fact_tool_names=names)


def test_build_persona_options_supplies_both_fact_tool_seams(tmp_path):
    """deepagents consumes tool_builder/fact_tools; Claude consumes fact_tool_specs.
    Each backend ignores the other's, so both are passed unconditionally."""
    cfg = load_config(tmp_path)
    for persona in launcher_mod._personas(cfg):
        options = launcher_mod.build_persona_options(
            cfg, _manifest(), tmp_path, tmp_path / "out", persona)
        assert options.tool_builder is not None, persona.name
        assert {s.name for s in options.fact_tool_specs} == set(FACT_TOOLS), persona.name


@pytest.mark.parametrize("via", ["cli", "sdk"])
def test_persona_session_reports_through_a_schema_without_a_dialect(tmp_path, via):
    """The report is native structured output, and the CLI validates schemas as draft-07:
    a newer `$schema` declaration fails the session at startup."""
    opts = _persona_sdk_options(tmp_path, via)
    assert opts.output_format["type"] == "json_schema"
    schema = opts.output_format["schema"]
    assert schema == _sanitize_schema(PersonaReport.model_json_schema())
    assert "$schema" not in schema
    assert {"persona", "tracking_id", "gates"} <= set(schema["required"])


def test_persona_session_reaches_its_fact_tools_under_mcp_names(tmp_path):
    opts = _persona_sdk_options(tmp_path)
    assert list(opts.mcp_servers) == [facts.SERVER_NAME]
    for bare in FACT_TOOLS:
        assert facts.mcp_name(bare) in opts.allowed_tools, bare
        assert bare not in opts.allowed_tools, f"bare {bare} grants nothing on this route"
    assert not any("SubmitPersonaReport" in t for t in opts.allowed_tools)


def test_persona_session_never_loads_the_target_repos_mcp_config(tmp_path):
    """The workspace is the target's code; strict_mcp_config keeps its `.mcp.json` out."""
    opts = _persona_sdk_options(tmp_path)
    assert opts.strict_mcp_config is True
    assert set(opts.mcp_servers) == {facts.SERVER_NAME}


def test_persona_session_has_no_subagents_and_no_dispatch_hook(tmp_path):
    """No orchestrator: a persona dispatches nothing, so nothing rewrites Agent/Task calls."""
    opts = _persona_sdk_options(tmp_path)
    assert not opts.agents
    assert {"Agent", "Task"} <= set(opts.disallowed_tools)
    matchers = {m.matcher for m in (opts.hooks or {}).get("PreToolUse", [])}
    assert not any(tool in (m or "").split("|") for m in matchers for tool in ("Agent", "Task"))
    # The read jail every streaming session gets is still attached.
    assert any("Read" in (m or "").split("|") for m in matchers)


# ── the report round-trip through the real ClaudeHarness ─────────────────────

def _gates(status: str = "pass") -> list[dict[str, Any]]:
    return [{"gate_name": g, "status": status, "summary": "s"} for g in FIX_VALIDATION_GATES]


def _fake_client(monkeypatch, structured_for):
    """Patch ClaudeSDKClient with one that returns ``structured_for(prompt)`` as structured
    output; returns the list of ClaudeAgentOptions it was constructed with."""
    seen: list[ClaudeAgentOptions] = []

    class _Client:
        def __init__(self, *, options):
            seen.append(options)
            self._prompt = ""

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def query(self, prompt):
            self._prompt = prompt

        async def receive_response(self):
            yield sdk.ResultMessage(
                subtype="success", duration_ms=1, duration_api_ms=1,
                is_error=False, num_turns=1, session_id="s",
                total_cost_usd=0.0, usage=None, result="",
                structured_output=structured_for(self._prompt))

    monkeypatch.setattr(claude_client, "ClaudeSDKClient", _Client)
    return seen


def _drain(options: StreamingOptions, prompt: str = "p") -> list[Any]:
    async def _collect():
        return [m async for m in claude_client.ClaudeHarness().run_streaming(prompt, options)]
    return asyncio.run(_collect())


def test_a_valid_structured_report_arrives_as_a_persona_report(monkeypatch, tmp_path):
    report = {"persona": "security-architect", "tracking_id": _CASE, "gates": _gates()}
    seen = _fake_client(monkeypatch, lambda _prompt: report)
    options = StreamingOptions(model="m", cwd=tmp_path, env={},
                               fact_tool_specs=(_spec(),), response_model=PersonaReport)
    result = next(m for m in _drain(options) if isinstance(m, HarnessResult))
    assert isinstance(result.structured, PersonaReport)
    assert result.structured.persona == "security-architect"
    # The terminal no longer carries a side channel of scraped or submitted reports.
    assert result.state is None
    assert seen[0].output_format["schema"]["title"] == "PersonaReport"
    assert seen[0].strict_mcp_config is True


def test_a_structured_report_that_breaks_the_schema_is_rejected(monkeypatch, tmp_path):
    _fake_client(monkeypatch, lambda _prompt: {"persona": "x"})
    options = StreamingOptions(model="m", cwd=tmp_path, env={}, response_model=PersonaReport)
    with pytest.raises(ValidationError, match="tracking_id"):
        _drain(options)


def test_panel_on_the_claude_route_drops_only_the_persona_with_an_invalid_report(
        monkeypatch, tmp_path):
    """End to end through ClaudeHarness: a schema-breaking report never becomes a vote."""
    def structured_for(prompt: str):
        persona = next(p for p in _PERSONAS if f"**{p}**" in prompt)
        if persona == "penetration-tester":
            return {"persona": persona}  # no tracking_id, no gates
        return {"persona": persona, "tracking_id": "echo", "gates": _gates()}

    seen = _fake_client(monkeypatch, structured_for)
    ws = _workspace(tmp_path)
    cfg = _claude_config(tmp_path, "sdk")
    code = asyncio.run(launcher_mod.launch_session(
        cfg, _manifest(), ws, ws, harness=claude_client.ClaudeHarness()))
    assert code == 0
    assert len(seen) == len(_PERSONAS)
    for opts in seen:
        assert not opts.agents
        assert opts.strict_mcp_config is True
        assert set(opts.mcp_servers) == {facts.SERVER_NAME}
    synthesized = json.loads((ws / SYNTHESIZED_GATES_FILENAME).read_text())
    votes = {v for g in synthesized[0]["gates"] for v in g["persona_votes"]}
    assert votes == {"security-architect", "cross-repo-analyzer"}


# ── the one claim that needs the real binary ─────────────────────────────────

class _Gate(BaseModel):
    gate_name: str
    status: str


class _Report(BaseModel):
    persona: str
    tracking_id: str
    gates: list[_Gate]


@pytest.mark.skipif(
    os.environ.get("VVAH_REAL_CLI_TESTS") != "1",
    reason="needs the installed `claude` binary, working auth and model spend; "
           "set VVAH_REAL_CLI_TESTS=1 to run",
)
def test_real_binary_session_calls_mcp_facts_and_ends_on_structured_output(tmp_path):
    """Real-binary check behind the Claude persona sessions.

    Everything else about this design is statically verifiable; this is not. If the CLI
    could not combine a session-level sdk-MCP tool with native structured output, each
    persona would either review blind or return no report, and validation would fail
    closed to INCONCLUSIVE.

    The property under test: the session calls mcp__facts__DiffTouched AND its terminal
    ResultMessage carries a structured_output that validates against the schema.
    """
    called: list[str] = []
    server, names = facts.build_fact_mcp(
        [_spec("DiffTouched", fn=lambda: called.append("DiffTouched") or ["a.py"])])
    results: list[ResultMessage] = []

    async def _run():
        opts = ClaudeAgentOptions(
            model="haiku", cwd=str(tmp_path), mcp_servers={facts.SERVER_NAME: server},
            strict_mcp_config=True, setting_sources=None, max_turns=12,
            allowed_tools=list(names), tools=[],
            # Without a mode that auto-approves, `-p` has no permission handler and the
            # MCP call itself is denied -- which would make this test fail for a reason
            # that has nothing to do with the property under test.
            permission_mode="acceptEdits",
            system_prompt=("You are the security-architect persona. You MUST call "
                           f"{names[0]} to see what changed, then return your report."),
            output_format={"type": "json_schema",
                           "schema": _sanitize_schema(_Report.model_json_schema())})
        async with ClaudeSDKClient(options=opts) as client:
            await client.query(
                f"Call {names[0]}, then report persona='security-architect', "
                "tracking_id='T-1' and gates=[{'gate_name':'root_cause','status':'pass'}].")
            async for m in client.receive_response():
                if isinstance(m, ResultMessage):
                    results.append(m)
                    break

    asyncio.run(_run())
    # Membership, not an exact count: how many times a model chooses to call a tool is
    # not a contract.
    assert "DiffTouched" in called, "the session could not call its MCP fact tool"
    assert results, "the session never finished"
    report = _Report.model_validate(results[0].structured_output)
    assert report.persona == "security-architect"
