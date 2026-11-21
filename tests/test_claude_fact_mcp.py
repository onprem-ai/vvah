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

"""S11's fact tools and validated report channel on the Claude harness (`via: cli`/`sdk`).

Two silent degradations these close:

* ``build_streaming_sdk_options`` never read ``tool_builder``/``fact_tools``, so S11 on
  those two routes ran with NO DiffTouched/ChangedLines/DiffImpactMap/PatternScan/
  TestInventory. Validation still completed and reported a verdict; only the evidence
  behind it degraded, with nothing on stderr to say so.
* ``returns_schema_validated_reports`` was False, so the host could not synthesize gates
  deterministically and instead asked the model to do the synthesis.

The one thing that cannot be settled offline — whether the real CLI grants a session's
sdk-MCP tools to an ``--agents`` subagent that names them — has its own real-binary test
at the bottom, skipped by default.

Everything else here is offline: no `claude` process, no network, no model spend.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import claude_agent_sdk as sdk
import pytest
from claude_agent_sdk import AgentDefinition, ClaudeAgentOptions, ClaudeSDKClient, ResultMessage
from pydantic import BaseModel

from vvaharness.backends.harness.capabilities import capabilities_for
from vvaharness.backends.harness.claude import client as claude_client
from vvaharness.backends.harness.claude import facts
from vvaharness.backends.harness.claude import options as claude_options
from vvaharness.backends.harness.claude.client import _merge_persona_reports
from vvaharness.backends.harness.claude.options import (
    SUBAGENT_DISPATCH_TOOLS,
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
from vvaharness.validation.config import load_config
from vvaharness.validation.constants.tools import FACT_TOOLS
from vvaharness.validation.io.persona_report_stash import extract_subagent_reports
from vvaharness.validation.models import Manifest
from vvaharness.validation.models.persona_report import PersonaReport
from vvaharness.validation.session.launcher import build_validation_options
from vvaharness.validation.session.setup import validation_write_gate
from vvaharness.validation.tools.deep_tools import _fact_tools
from vvaharness.validation.tools.fact_specs import build_validation_fact_specs


# ── anti-drift: the two descriptions of the same five tools ──────────────────

def test_fact_specs_cover_exactly_the_registered_fact_tools(tmp_path):
    """FACT_TOOLS is the name vocabulary; a spec set that drifts silently drops a grant.

    The deepagents path builds these five as langchain tools in deep_tools.py and this
    path builds them as MCP tools; the two are deliberately separate implementations
    (the S11 DEFAULT stays byte-identical), so the NAMES have to be pinned or a rename
    on one side leaves the other granting a tool that does not exist.
    """
    specs = build_validation_fact_specs(tmp_path)
    assert tuple(s.name for s in specs) == FACT_TOOLS


def test_fact_specs_match_deep_tools(tmp_path):
    """The langchain set and the spec set must expose the same names and arity."""
    lc_tools = _fact_tools(StreamingOptions(model="m", cwd=tmp_path),
                           set(FACT_TOOLS))
    lc_by_name = {t.name: t for t in lc_tools}
    assert set(lc_by_name) == set(FACT_TOOLS)

    for spec in build_validation_fact_specs(tmp_path):
        lc_args = set(lc_by_name[spec.name].args)
        spec_args = set(spec.input_schema.get("properties", {}))
        assert spec_args == lc_args, f"{spec.name} argument drift"


def test_the_two_server_name_constants_agree():
    """options.py duplicates the name to avoid an import cycle; pin them equal."""
    assert claude_options.FACT_SERVER_NAME == facts.SERVER_NAME
    assert claude_options.FACT_TOOL_PREFIX == facts.TOOL_PREFIX


# ── name rewriting: the grant that silently matches nothing ──────────────────

def test_bare_fact_tool_names_are_rewritten_to_their_mcp_form():
    """Persona frontmatter lists `DiffTouched`; the tool is `mcp__facts__DiffTouched`.

    A missed rewrite is invisible: the subagent is simply never granted the tool and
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


def test_persona_agent_definition_can_reach_the_submit_tool():
    """A persona's AgentDefinition.tools must list the submit tool, not just the bridge.

    bridged_tools only tells rewrite_tool_names which BARE names in the persona's
    own list to translate to their mcp__ form; the submit tool is never in a
    persona's own declared tools (it is appended by the prompt suffix, not the
    frontmatter), so a rewrite-only pass drops it and the persona can never submit.
    """
    subagent = SubagentDefinition(
        name="security-architect", description="d", prompt="p",
        tools=("Read", "Grep", "Glob", *FACT_TOOLS))
    bridged = [*FACT_TOOLS, facts.SUBMIT_TOOL]

    agent_def = _to_agent_definition(subagent, bridged_tools=bridged)

    assert facts.mcp_name(facts.SUBMIT_TOOL) in agent_def.tools


def test_submit_tool_not_added_twice_if_already_present():
    submit_name = facts.mcp_name(facts.SUBMIT_TOOL)
    subagent = SubagentDefinition(
        name="security-architect", description="d", prompt="p",
        tools=("Read", submit_name))

    agent_def = _to_agent_definition(subagent, bridged_tools=[facts.SUBMIT_TOOL])

    assert agent_def.tools.count(submit_name) == 1


def test_submit_tool_not_added_when_not_bridged():
    """A session with no fact server bridges nothing; the submit tool must not appear."""
    subagent = SubagentDefinition(
        name="security-architect", description="d", prompt="p",
        tools=("Read", "Grep"))

    agent_def = _to_agent_definition(subagent, bridged_tools=())

    assert facts.mcp_name(facts.SUBMIT_TOOL) not in agent_def.tools


def test_submit_tool_not_added_when_tools_is_none():
    """tools=None means unrestricted in the SDK's own terms; adding one entry would narrow it."""
    subagent = SubagentDefinition(
        name="security-architect", description="d", prompt="p", tools=None)

    agent_def = _to_agent_definition(subagent, bridged_tools=[facts.SUBMIT_TOOL])

    assert agent_def.tools is None


def test_names_the_permission_gate_already_admits():
    """`mcp__` is what backends/harness/permissions.py lets through the write gate."""
    assert facts.TOOL_PREFIX.startswith(MCP_TOOL_PREFIX)
    gate = validation_write_gate(Path("/ws"))
    for bare in (*FACT_TOOLS, facts.SUBMIT_TOOL):
        assert gate.evaluate(facts.mcp_name(bare), {}).allow is True, bare
    # The gate is still deny-by-default for everything else in this session.
    assert gate.evaluate("Bash", {"command": "id"}).allow is False


# ── the MCP server ───────────────────────────────────────────────────────────

def _spec(name="Probe", fn=None, schema=None):
    return FactToolSpec(
        name=name, description=f"{name} description.",
        input_schema=schema or {"type": "object", "properties": {}, "required": []},
        fn=fn or (lambda: {"ok": True}))


def test_server_publishes_one_tool_per_spec_plus_the_report_channel():
    server, names, collector = facts.build_fact_mcp(
        build_validation_fact_specs(Path("/ws")), report_model=_Report)
    assert names == [facts.mcp_name(n) for n in FACT_TOOLS] + [
        facts.mcp_name(facts.SUBMIT_TOOL)]
    assert server is not None
    assert len(collector) == 0


def test_no_report_model_means_fact_tools_only():
    _tools, names, _collector = facts.build_fact_tools([_spec()], report_model=None)
    assert names == [facts.mcp_name("Probe")]


def _handler(tools, wire_name):
    """The SdkMcpTool handler for *wire_name* in a built tool list."""
    bare = wire_name.removeprefix(facts.TOOL_PREFIX)
    for t in tools:
        if t.name == bare:
            return t.handler
    raise AssertionError(f"no tool named {bare}")


def test_a_fact_tool_returns_its_payload_as_json_text():
    tools, names, _ = facts.build_fact_tools(
        [_spec(fn=lambda: {"files_changed": ["a.py"]})], report_model=None)
    out = asyncio.run(_handler(tools, names[0])({}))
    assert json.loads(out["content"][0]["text"]) == {"files_changed": ["a.py"]}
    assert "is_error" not in out


def test_a_fact_tool_fault_is_an_error_payload_not_a_dead_panel():
    def _boom():
        raise RuntimeError("diff.patch is unreadable")

    tools, names, _ = facts.build_fact_tools([_spec(fn=_boom)], report_model=None)
    out = asyncio.run(_handler(tools, names[0])({}))
    assert out["is_error"] is True
    assert "diff.patch is unreadable" in out["content"][0]["text"]


def test_a_fact_tool_receives_its_arguments_as_keywords():
    seen = {}

    def _fn(file_path):
        seen["file_path"] = file_path
        return {"touched": True}

    tools, names, _ = facts.build_fact_tools(
        [_spec(fn=_fn, schema={"type": "object",
                               "properties": {"file_path": {"type": "string"}},
                               "required": ["file_path"]})],
        report_model=None)
    asyncio.run(_handler(tools, names[0])({"file_path": "app/db.py"}))
    assert seen == {"file_path": "app/db.py"}


# ── SubmitPersonaReport: validate-on-submit with retry ───────────────────────

class _Gate(BaseModel):
    gate_name: str
    status: str


class _Report(BaseModel):
    persona: str
    tracking_id: str
    gates: list[_Gate]


def _submit_handler(tools):
    return _handler(tools, facts.mcp_name(facts.SUBMIT_TOOL))


def _valid_report(persona="security-architect", tracking_id="T-1"):
    return {"persona": persona, "tracking_id": tracking_id,
            "gates": [{"gate_name": "root_cause", "status": "pass"}]}


def test_a_valid_report_is_accepted_and_collected():
    tools, _names, collector = facts.build_fact_tools([], report_model=_Report)
    out = asyncio.run(_submit_handler(tools)(_valid_report()))
    assert "is_error" not in out
    assert collector.reports[0]["persona"] == "security-architect"


def test_an_invalid_report_is_rejected_and_names_the_fields():
    """The retry guarantee: deepagents drops a bad report after the fact; here the
    persona is told what is wrong while it can still fix it."""
    tools, _names, collector = facts.build_fact_tools([], report_model=_Report)
    out = asyncio.run(_submit_handler(tools)({"persona": "x"}))
    assert out["is_error"] is True
    assert "tracking_id" in out["content"][0]["text"]
    assert "gates" in out["content"][0]["text"]
    assert facts.SUBMIT_TOOL in out["content"][0]["text"], "must tell it to retry"
    assert len(collector) == 0, "a rejected report must not be collected"


def test_a_resubmission_replaces_the_earlier_report_from_that_persona():
    tools, _names, collector = facts.build_fact_tools([], report_model=_Report)
    submit = _submit_handler(tools)
    asyncio.run(submit(_valid_report()))
    second = _valid_report()
    second["gates"] = [{"gate_name": "root_cause", "status": "fail"}]
    asyncio.run(submit(second))
    assert len(collector) == 1
    assert collector.reports[0]["gates"][0]["status"] == "fail"


def test_reports_from_different_personas_both_survive():
    tools, _names, collector = facts.build_fact_tools([], report_model=_Report)
    submit = _submit_handler(tools)
    asyncio.run(submit(_valid_report("security-architect")))
    asyncio.run(submit(_valid_report("penetration-tester")))
    assert {r["persona"] for r in collector.reports} == {
        "security-architect", "penetration-tester"}


def test_the_submit_schema_has_no_dialect_declaration():
    """The CLI validates schemas as draft-07 and fails at startup on a newer $schema."""
    assert "$schema" not in _sanitize_schema(_Report.model_json_schema())


# ── option wiring ────────────────────────────────────────────────────────────

def _streaming(tmp_path, specs=(), agents=None):
    return StreamingOptions(model="m", cwd=tmp_path, fact_tool_specs=tuple(specs),
                            agents=agents or {})


def test_options_attach_the_server_and_allowlist_its_tools(tmp_path):
    server, names, _ = facts.build_fact_mcp([_spec()], report_model=None)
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
    server, names, _ = facts.build_fact_mcp(
        build_validation_fact_specs(tmp_path), report_model=_Report)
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


_PERSONAS = ("security-architect", "penetration-tester", "cross-repo-analyzer")


def _persona_agents():
    return {name: SubagentDefinition(name=name, description="d", prompt="p",
                                     tools=("Read", "DiffTouched"))
            for name in _PERSONAS}


def _dispatch_hook(tmp_path, report_model=_Report):
    server, names, _ = facts.build_fact_mcp(
        build_validation_fact_specs(tmp_path), report_model=report_model)
    opts = build_streaming_sdk_options(
        _streaming(tmp_path, agents=_persona_agents()), fact_server=server,
        fact_tool_names=names)
    matchers = (opts.hooks or {}).get("PreToolUse", [])
    dispatch_matcher = "|".join(SUBAGENT_DISPATCH_TOOLS)
    return next((m for m in matchers if m.matcher == dispatch_matcher), None)


def _call_hook(matcher, tool_name, tool_input):
    return asyncio.run(matcher.hooks[0](
        {"hook_event_name": "PreToolUse", "tool_name": tool_name,
         "tool_input": tool_input, "tool_use_id": "t"}, "t", None))


@pytest.mark.parametrize("tool_name", ["Agent", "Task"])
@pytest.mark.parametrize("background", [None, True])
def test_persona_dispatch_runs_in_the_foreground(tmp_path, tool_name, background):
    matcher = _dispatch_hook(tmp_path)
    tool_input = {"subagent_type": "penetration-tester", "prompt": "p",
                  "description": "d"}
    if background is not None:
        tool_input["run_in_background"] = background
    out = _call_hook(matcher, tool_name, tool_input)
    specific = out["hookSpecificOutput"]
    assert specific["updatedInput"] == {**tool_input, "run_in_background": False}
    assert specific["permissionDecision"] == "allow"
    assert tool_name in matcher.matcher.split("|")


@pytest.mark.parametrize(("tool_name", "tool_input"), [
    ("Read", {"file_path": "a.py"}),
    ("Agent", {"subagent_type": "general-purpose", "prompt": "p"}),
    ("Agent", {"subagent_type": "security-architect", "prompt": "p",
               "run_in_background": False}),
])
def test_other_calls_pass_through_the_dispatch_hook(tmp_path, tool_name, tool_input):
    assert _call_hook(_dispatch_hook(tmp_path), tool_name, tool_input) == {}


def test_no_dispatch_hook_without_the_submit_tool(tmp_path):
    assert _dispatch_hook(tmp_path, report_model=None) is None


def test_no_dispatch_hook_without_personas(tmp_path):
    """No dispatch matcher without personas; the read jail (every streaming session) still is."""
    server, names, _ = facts.build_fact_mcp([_spec()], report_model=_Report)
    opts = build_streaming_sdk_options(
        _streaming(tmp_path), fact_server=server, fact_tool_names=names)
    matchers = (opts.hooks or {}).get("PreToolUse", [])
    assert "|".join(SUBAGENT_DISPATCH_TOOLS) not in {m.matcher for m in matchers}


def test_submitted_reports_are_merged_with_scraped_ones():
    submitted = [_valid_report("security-architect")]
    scraped = [_valid_report("security-architect"), _valid_report("penetration-tester")]
    scraped[0]["gates"] = []
    merged = _merge_persona_reports(submitted, scraped)
    assert [r["persona"] for r in merged] == ["security-architect", "penetration-tester"]
    assert merged[0] is submitted[0]


def _run_streaming_with(monkeypatch, tmp_path, submitted, scraped):
    collector = facts.PersonaReportCollector()
    for report in submitted:
        collector.add(report)
    scrape_calls: list[str] = []

    def fake_scrape(session_id, _cwd):
        scrape_calls.append(session_id)
        return scraped

    class _Client:
        def __init__(self, *, options):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def query(self, prompt):
            return None

        async def receive_response(self):
            yield sdk.ResultMessage(
                subtype="success", duration_ms=1, duration_api_ms=1,
                is_error=False, num_turns=1, session_id="s",
                total_cost_usd=0.0, usage=None, result="done")

    monkeypatch.setattr(claude_client, "ClaudeSDKClient", _Client)
    monkeypatch.setattr(claude_client, "build_fact_mcp",
                        lambda *_a, **_k: (None, [], collector))
    monkeypatch.setattr(claude_client, "_extract_sdk_persona_reports", fake_scrape)
    options = StreamingOptions(model="m", cwd=tmp_path, env={},
                               fact_tool_specs=(_spec(),), agents=_persona_agents())

    async def _collect():
        return [m async for m in claude_client.ClaudeHarness().run_streaming("p", options)]

    result = next(m for m in asyncio.run(_collect()) if getattr(m, "kind", None) == "result")
    return result.state["sdk_persona_reports"], scrape_calls


def test_a_partial_collector_still_reads_the_other_personas_transcripts(
        monkeypatch, tmp_path):
    reports, scrape_calls = _run_streaming_with(
        monkeypatch, tmp_path,
        submitted=[_valid_report("security-architect")],
        scraped=[_valid_report(p) for p in _PERSONAS])
    assert scrape_calls == ["s"]
    assert sorted(r["persona"] for r in reports) == sorted(_PERSONAS)


def test_a_full_collector_skips_the_transcript_scrape(monkeypatch, tmp_path):
    reports, scrape_calls = _run_streaming_with(
        monkeypatch, tmp_path,
        submitted=[_valid_report(p) for p in _PERSONAS],
        scraped=[])
    assert scrape_calls == []
    assert len(reports) == len(_PERSONAS)


# ── the collector is preferred over the transcript scraper ───────────────────

def test_capability_flip_covers_both_claude_aliases():
    """`cli` and `sdk` are the SAME harness, so the trait must be identical on both."""
    for via in ("cli", "sdk", "deepagents"):
        assert capabilities_for(via).returns_schema_validated_reports is True, via
    assert capabilities_for("openai").returns_schema_validated_reports is False


def test_the_stash_reads_the_collector_output_with_no_changes():
    """persona_report_stash already branches on state["sdk_persona_reports"], so the
    collector plugs into the existing host-synthesis path unchanged."""
    report = {
        "persona": "security-architect", "tracking_id": "T-1",
        "gates": [{"gate_name": "root_cause", "status": "pass",
                   "summary": "s", "evidence": [], "details": ""}],
    }
    out = extract_subagent_reports({"sdk_persona_reports": [report]})
    assert len(out) == 1
    assert isinstance(out[0], PersonaReport)


# ── launcher wiring ──────────────────────────────────────────────────────────

def test_the_launcher_supplies_both_seams(tmp_path):
    """deepagents consumes tool_builder/fact_tools; Claude consumes fact_tool_specs.
    Each backend ignores the other's, so both are passed unconditionally."""
    options = build_validation_options(
        config=load_config(), manifest=Manifest(case_id="T", session_id="s"),
        workspace=tmp_path, output_dir=tmp_path / "out", system_prompt=None)
    assert options.tool_builder is not None
    assert tuple(s.name for s in options.fact_tool_specs) == FACT_TOOLS


def test_the_claude_path_gets_the_submission_prompt_suffix():
    """The persona .md files are NOT edited (the deepagents default stays identical),
    so the channel has to be described through the existing prompt_suffix seam."""
    assert facts.SUBMIT_TOOL in facts.SUBMIT_PROMPT_SUFFIX
    assert facts.mcp_name("DiffTouched") in facts.SUBMIT_PROMPT_SUFFIX


# ── the one claim that needs the real binary ─────────────────────────────────

@pytest.mark.skipif(
    os.environ.get("VVAH_REAL_CLI_TESTS") != "1",
    reason="needs the installed `claude` binary, working auth and model spend; "
           "set VVAH_REAL_CLI_TESTS=1 to run",
)
def test_real_binary_grants_session_mcp_tools_to_an_agents_subagent(tmp_path):
    """Real-binary check behind returns_schema_validated_reports.

    Everything else about this design is statically verifiable; this is not. If the CLI
    granted session-level sdk-MCP tools only to the top-level session and not to an
    `--agents` subagent naming them, the personas would never submit a report, the host
    would synthesize from nothing, and validation would fail closed to UNVERIFIABLE.
    (``AgentDefinition.mcpServers`` exists as the fallback lever if that ever changes.)

    The property under test: the subagent calls BOTH
    mcp__facts__DiffTouched and mcp__facts__SubmitPersonaReport, and the submitted
    payload arrives in this process.
    """
    called: list[str] = []
    server, names, collector = facts.build_fact_mcp(
        [_spec("DiffTouched", fn=lambda: called.append("DiffTouched") or ["a.py"])],
        report_model=_Report)

    async def _run():
        opts = ClaudeAgentOptions(
            model="haiku", cwd=str(tmp_path), mcp_servers={facts.SERVER_NAME: server},
            strict_mcp_config=True, setting_sources=None, max_turns=12,
            allowed_tools=[*names, "Task"], tools=["Task"],
            # Without a mode that auto-approves, `-p` has no permission handler and the
            # Task dispatch itself is denied before any subagent exists — which would
            # make this test fail for a reason that has nothing to do with the grant.
            permission_mode="acceptEdits",
            agents={"security-architect": AgentDefinition(
                description="Reviews a fix for design weaknesses.",
                prompt=("You are the security-architect persona. You MUST call "
                        f"{names[0]} to see what changed, then submit your report "
                        f"by calling {facts.mcp_name(facts.SUBMIT_TOOL)} with "
                        "persona='security-architect', tracking_id='T-1' and gates="
                        "[{'gate_name':'root_cause','status':'pass'}]. "
                        "Do not answer in prose."),
                tools=names)})
        async with ClaudeSDKClient(options=opts) as client:
            await client.query(
                "Use the Task tool to delegate to the security-architect subagent. "
                "It must call its two mcp__facts__ tools. Report what it did.")
            async for m in client.receive_response():
                if isinstance(m, ResultMessage):
                    break

    asyncio.run(_run())
    # Membership, not an exact count: the property under test is "a subagent CAN reach a
    # session-level MCP tool", and how many times a model chooses to call one is not a
    # contract.
    assert "DiffTouched" in called, "the subagent could not call a session MCP tool"
    assert len(collector) >= 1, "the subagent could not submit through the tool"
    assert collector.reports[0]["persona"] == "security-architect"
