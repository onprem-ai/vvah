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

"""Offline tests for the via:cli in-process SDK-MCP tool bridge (``backends/llm/cli_mcp``).

No real `claude` subprocess and no network: ``ClaudeSDKClient`` is replaced with a
fake that plays back typed SDK messages, so the whole surface under test is argv /
option assembly, the langchain→MCP tool conversion, budget metering and the
evidence-gate degradation.

What these pin, and why each matters:

* Option assembly carries the SECURITY posture that makes running a `claude` loop
  inside a scanned repo safe — the repo's `.claude/settings.json` and `.mcp.json`
  must not load (without ``--strict-mcp-config`` a
  target repo's `.mcp.json` server really is spawned on the scan host), tool
  AVAILABILITY is restricted rather than merely permitted, and the gate denies by
  default including every write tool.
* The credential env must NOT promote ``ANTHROPIC_SDK_API_KEY`` — doing so would
  move a subscription/OAuth operator onto API-key billing without saying so.
* The caller's own ``ToolCallBudget`` instance does the metering, so the deepagents
  and cli routes cannot drift apart on limits or counters.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from langchain_core.tools import tool
from pydantic import BaseModel

from vvaharness.backends.harness import middleware_hooks
from vvaharness.backends.harness.models import CoverageUnmetError
from vvaharness.backends.harness.deepagents.evidence_gate import EvidenceGate
from vvaharness.backends.harness.deepagents.file_coverage_gate import (
    NO_PROGRESS_HOLDS,
    FileCoverageGate,
)
from vvaharness.backends.harness.deepagents.tool_budget import ToolCallBudget
from vvaharness.backends.llm import cli as claude_cli
from vvaharness.backends.llm import cli_mcp
from vvaharness.backends.llm.models import plain_json_schema
from vvaharness.backends.llm.tools import _ALWAYS_EXCLUDED_DIRS
from vvaharness.util.counters import COUNTERS
from vvaharness.util.tokens import TOKENS

pytestmark = pytest.mark.skipif(
    not cli_mcp.available(),
    reason="claude-agent-sdk not importable in this environment",
)


# Helpers

@tool
def GraphContext(file: str, symbol: str) -> dict:
    """Callers and callees of a symbol."""
    return {"symbol": symbol, "file": file, "callers": ["a"]}


@tool
def CweGuidance(cwe_id: str) -> dict:
    """Sanitizers known for one CWE id."""
    return {"cwe": cwe_id}


class _Reply(BaseModel):
    """A tiny response_model for the forced-submit-tool tests below."""

    verdict: str
    score: int = 0


def _builder(*tools):
    """A ToolBuilder matching the shipped contract: readers first, then fact tools."""
    def _build(options, *, allowed_tools=None):
        wanted = set(getattr(options, "fact_tools", ()) or ())
        # A real builder prepends readers resolved from allowed_tools; with () that
        # half is empty, which is exactly what the bridge relies on.
        assert allowed_tools == (), "bridge must ask for no reader tools"
        return [t for t in tools if t.name in wanted]
    return _build


class _FakeClient:
    """Stand-in for ClaudeSDKClient replaying a fixed message sequence."""

    captured_options = None
    messages: list = []
    queries: list = []

    def __init__(self, *, options):
        type(self).captured_options = options

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def query(self, prompt):
        type(self).queries.append(prompt)

    async def receive_response(self):
        for m in type(self).messages:
            yield m


def _install_fake_sdk(monkeypatch, *, result="FINAL ANSWER", usage=None,
                      assistant_text="thinking out loud",
                      structured_output=None):
    """Patch claude_agent_sdk's client so _run plays back typed messages offline."""
    import claude_agent_sdk as sdk

    _FakeClient.captured_options = None
    _FakeClient.queries = []
    _FakeClient.messages = [
        sdk.AssistantMessage(content=[sdk.TextBlock(text=assistant_text)],
                             model="m"),
        sdk.ResultMessage(
            subtype="success", duration_ms=1, duration_api_ms=1,
            is_error=False, num_turns=1, session_id="s",
            total_cost_usd=0.0, usage=usage, result=result,
            structured_output=structured_output,
        ),
    ]
    monkeypatch.setattr(sdk, "ClaudeSDKClient", _FakeClient)
    return _FakeClient


def _run_bridge(monkeypatch, **over):
    kwargs = {
        "model": "claude-test",
        "system_prompt": "SYS",
        "allowed_tools": ["Read", "Glob", "Grep"],
        "cwd": ".",
        "tool_builder": _builder(GraphContext),
        "fact_tools": ("GraphContext",),
        "tag": "s2 threatmodel",
    }
    kwargs.update(over)
    return cli_mcp.agentic_with_tools("go", **kwargs)


# ── tool materialisation and schema conversion ───────────────────────────────

def test_materialize_keeps_only_requested_fact_tools():
    built = cli_mcp.materialize(
        _builder(GraphContext, CweGuidance), model="m", cwd=".",
        fact_tools=("CweGuidance",))
    assert [t.name for t in built] == ["CweGuidance"]


def test_materialize_returns_nothing_without_fact_tools():
    """No fact_tools means the caller wanted no bridge — never call the builder."""
    def _explode(*a, **kw):
        raise AssertionError("builder must not run with no fact_tools")

    assert cli_mcp.materialize(_explode, model="m", cwd=".", fact_tools=()) == []


def test_tool_schema_is_an_object_schema_with_required_args():
    schema = cli_mcp.tool_schema(GraphContext)
    assert schema["type"] == "object"
    assert set(schema["properties"]) == {"file", "symbol"}
    assert sorted(schema["required"]) == ["file", "symbol"]


def test_cli_mcp_shares_tool_wire_functions_with_tool_adapter():
    """cli_mcp and tool_adapter must use the SAME functions, not two copies that happen to agree."""
    from vvaharness.backends.llm import tool_adapter

    assert cli_mcp.materialize is tool_adapter.materialize
    assert cli_mcp.tool_schema is tool_adapter.tool_schema
    assert cli_mcp.precheck is tool_adapter.precheck
    assert cli_mcp.record_call is tool_adapter.record_call
    assert cli_mcp.report_evidence_degradation is middleware_hooks.report_evidence_degradation


def test_mcp_names_carry_the_permission_admitted_prefix():
    """`mcp__` is what backends/harness/permissions.py already allows through."""
    assert cli_mcp.mcp_name("GraphContext") == "mcp__vvah_facts__GraphContext"
    assert cli_mcp.TOOL_PREFIX.startswith("mcp__")


# ── option assembly: the security posture ────────────────────────────────────

def test_options_refuse_the_scanned_repos_own_config(monkeypatch):
    """A scanned repo's .claude/settings.json + .mcp.json must never load.

    With a plain argv a target repo's
    `.mcp.json` server IS spawned on the scan host and its `.claude/commands`
    become slash commands. strict_mcp_config + setting_sources=("user",) +
    --disable-slash-commands close all three.
    """
    _install_fake_sdk(monkeypatch)
    _run_bridge(monkeypatch)
    opts = _FakeClient.captured_options

    assert opts.strict_mcp_config is True
    # `user` and NOT project/local: user settings carry apiKeyHelper (gateway auth),
    # the scanned repo's settings carry the attack surface.
    assert tuple(opts.setting_sources) == ("user",)
    assert "disable-slash-commands" in opts.extra_args
    assert list(opts.mcp_servers) == [cli_mcp.SERVER_NAME]


def test_options_restrict_tool_availability_not_just_permission(monkeypatch):
    """`allowed_tools` alone is a permission allowlist; `tools` is the restriction.

    Under `--permission-mode auto` the classifier can approve a tool merely absent
    from the allowlist, so "detection is read-only" needs the built-in set trimmed.
    """
    _install_fake_sdk(monkeypatch)
    _run_bridge(monkeypatch)
    opts = _FakeClient.captured_options

    assert opts.tools == ["Read", "Glob", "Grep"]
    assert "Bash" in opts.disallowed_tools
    assert cli_mcp.mcp_name("GraphContext") in opts.allowed_tools


def test_options_strip_bash_unless_allow_shell(monkeypatch):
    _install_fake_sdk(monkeypatch)
    _run_bridge(monkeypatch, allowed_tools=["Read", "Bash"])
    assert _FakeClient.captured_options.tools == ["Read"]

    _install_fake_sdk(monkeypatch)
    _run_bridge(monkeypatch, allowed_tools=["Read", "Bash"], allow_shell=True)
    opts = _FakeClient.captured_options
    assert opts.tools == ["Read", "Bash"]
    # Bash itself is no longer force-denied, but the internal-dir read jail
    # (unrelated to allow_shell) still applies.
    assert "Bash" not in opts.disallowed_tools
    assert f"Read(./{min(_ALWAYS_EXCLUDED_DIRS)}/**)" in opts.disallowed_tools


def test_options_strip_permission_rule_scoping_from_availability_names(monkeypatch):
    """`--allowedTools` takes rules like `Bash(git *)`; `tools` takes bare names."""
    _install_fake_sdk(monkeypatch)
    _run_bridge(monkeypatch, allowed_tools=["Bash(git *)", "Read"],
                allow_shell=True)
    assert _FakeClient.captured_options.tools == ["Bash", "Read"]


def test_options_pin_the_same_binary_cli_py_uses(monkeypatch):
    _install_fake_sdk(monkeypatch)
    _run_bridge(monkeypatch)
    assert _FakeClient.captured_options.cli_path == claude_cli.claude_cmd()[0]


def test_bridge_forwards_max_tokens_via_env(monkeypatch, capsys):
    """agentic_with_tools() took no max_tokens at all; a configured
    ceiling must now reach the Agent SDK session's env the same way cli.py's
    agentic() sets it for the plain subprocess leg, and its start line."""
    _install_fake_sdk(monkeypatch)
    _run_bridge(monkeypatch, max_tokens=64000)
    assert _FakeClient.captured_options.env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] == "64000"
    assert "max_tokens=64000" in capsys.readouterr().err


def test_bridge_without_max_tokens_sends_no_env_override(monkeypatch):
    monkeypatch.delenv("CLAUDE_CODE_MAX_OUTPUT_TOKENS", raising=False)
    _install_fake_sdk(monkeypatch)
    _run_bridge(monkeypatch)
    assert "CLAUDE_CODE_MAX_OUTPUT_TOKENS" not in _FakeClient.captured_options.env


def test_bridge_env_never_promotes_the_sdk_api_key(monkeypatch):
    """Promoting ANTHROPIC_SDK_API_KEY would move an OAuth operator onto API-key billing.

    agent_sdk._sdk_env() does that promotion deliberately for the remediation route;
    a via:cli role's auth is the binary's own login and must stay that way.
    """
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-should-not-be-promoted")
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "tok-should-not-be-promoted")
    env = cli_mcp._bridge_env()
    assert "ANTHROPIC_API_KEY" not in env
    # Contrast with the remediation env builder, which DOES promote.
    from vvaharness.backends.llm.agent_sdk import _sdk_env
    assert _sdk_env()["ANTHROPIC_API_KEY"] == "tok-should-not-be-promoted"


def test_bridge_env_carries_this_routes_tls_settings(monkeypatch):
    monkeypatch.setattr(claude_cli.env, "_tls_extra", {"NODE_EXTRA_CA_CERTS": "/ca.pem"})
    assert cli_mcp._bridge_env()["NODE_EXTRA_CA_CERTS"] == "/ca.pem"


# ── the permission gate ──────────────────────────────────────────────────────
#
# The gate is a PreToolUse hook, not can_use_tool: every tool this session can
# call (native + this bridge's own MCP tools) is a BARE entry in
# `allowed_tools`, which the SDK auto-approves before `can_use_tool` is ever
# consulted (see cli_mcp.py's module docstring and agent_sdk.py's sibling
# gate) — a `can_use_tool` version of this gate would pass every decision
# test below while never actually running in production.

def _gate_of(monkeypatch, **over):
    # A submitted session: one ending unsubmitted fails an open coverage gate before the hook is read
    _install_fake_sdk(monkeypatch, structured_output={"verdict": "ok"})
    _run_bridge(monkeypatch, **over)
    return _FakeClient.captured_options.hooks["PreToolUse"][0].hooks[0]


def _decide(gate, name, args=None):
    input_data = {"tool_name": name, "tool_input": args or {}}
    return asyncio.run(gate(input_data, "tool-use-1", None))


def _permission(result: dict) -> str | None:
    return (result or {}).get("hookSpecificOutput", {}).get("permissionDecision")


def test_installed_sdk_would_shadow_can_use_tool_for_this_allowlist(monkeypatch):
    """Pins WHY the gate must be a PreToolUse hook against the INSTALLED SDK's
    own shadow-detection logic, not just this module's belief about it -- if a
    future SDK upgrade stops shadowing bare `allowed_tools` entries, this
    fails and the mechanism can be reconsidered."""
    from claude_agent_sdk.types import _get_can_use_tool_shadowed_warning

    _install_fake_sdk(monkeypatch)
    _run_bridge(monkeypatch)
    opts = _FakeClient.captured_options
    assert _get_can_use_tool_shadowed_warning("default", opts.allowed_tools) is not None


def test_gate_is_a_pretooluse_hook_not_a_shadowed_can_use_tool(monkeypatch):
    """Pins the MECHANISM: a future revert to `can_use_tool=_gate` would pass
    every decision test below while silently never running."""
    _install_fake_sdk(monkeypatch)
    _run_bridge(monkeypatch)
    opts = _FakeClient.captured_options
    assert getattr(opts, "can_use_tool", None) is None
    assert "PreToolUse" in opts.hooks


def test_gate_allows_the_bridges_own_tools(monkeypatch):
    """Without this arm a deny-by-default gate refuses the tools the bridge exists for."""
    gate = _gate_of(monkeypatch)
    allowed = _decide(gate, cli_mcp.mcp_name("GraphContext"), {"file": "a.py"})
    assert allowed == {}


def test_gate_allows_the_granted_read_tools(monkeypatch):
    gate = _gate_of(monkeypatch)
    assert _decide(gate, "Read", {"file_path": "a.py"}) == {}


def test_gate_denies_read_with_no_resolvable_path_argument(monkeypatch):
    """`Read`'s path argument is MANDATORY. Before this fix, the loop below
    silently `continue`d past every absent/empty key (`file_path`/`path`/
    `notebook_path`) and fell through to `return {}` -- an empty-dict PreToolUse
    result is "no decision," which the bare `allowed_tools` entry then
    auto-approved: a `Read` with no path key reached the model UNCONFINED instead
    of denied. Mirrors `agent_sdk._pre_tool_use_gate`'s write gate, which already
    fails closed on the same shape (`_resolve_within_root(root, None)` is `None`)."""
    gate = _gate_of(monkeypatch)
    denied = _decide(gate, "Read", {})
    assert _permission(denied) == "deny"
    reason = denied["hookSpecificOutput"]["permissionDecisionReason"]
    assert "requires a file path argument" in reason


def test_gate_allows_glob_and_grep_with_no_path_argument(monkeypatch):
    """Glob/Grep legitimately search from `cwd` (already confined to `root`) when
    no path-shaped key is given -- unlike Read, an absent key there is not a gap,
    so this must stay ALLOWED, not swept up by the Read path rule above."""
    gate = _gate_of(monkeypatch)
    assert _decide(gate, "Glob", {}) == {}
    assert _decide(gate, "Grep", {}) == {}


def test_gate_allows_structured_output_tool_when_response_model_set(monkeypatch):
    """The CLI publishes `StructuredOutput` itself whenever `response_model`
    forces a json_schema `output_format` -- it is never in the caller-supplied
    `allowed_tools`, so without this arm the deny-by-default check refused the
    session's own forced submit path on every such run."""
    gate = _gate_of(monkeypatch, response_model=_Reply)
    assert _decide(gate, cli_mcp.CLI_STRUCTURED_OUTPUT_TOOL) == {}


def test_gate_denies_structured_output_tool_without_a_response_model(monkeypatch):
    gate = _gate_of(monkeypatch)
    denied = _decide(gate, cli_mcp.CLI_STRUCTURED_OUTPUT_TOOL)
    assert _permission(denied) == "deny"


def test_gate_denies_structured_output_when_evidence_gate_holds(monkeypatch):
    """The forced-submit arm also enforces the caller's EvidenceGate at the CLI's own
    forced-submit tool -- a session that never called a required tool gets its
    submit denied with the gate's own nudge as the deny reason, rather than the
    verdict being silently accepted."""
    gate = EvidenceGate(required_tools=frozenset({"GraphContext"}), max_rejections=1,
                        counter="cli_mcp_submit_guard_test")
    gate_fn = _gate_of(monkeypatch, response_model=_Reply, parent_middleware=(gate,))
    denied = _decide(gate_fn, cli_mcp.CLI_STRUCTURED_OUTPUT_TOOL)
    assert _permission(denied) == "deny"
    reason = denied["hookSpecificOutput"]["permissionDecisionReason"]
    assert "TraceReach(file, symbol)" in reason
    # Spent its one rejection -- a second attempt must relent, not hold forever.
    assert _decide(gate_fn, cli_mcp.CLI_STRUCTURED_OUTPUT_TOOL) == {}


def test_gate_allows_structured_output_once_the_required_tool_was_called(monkeypatch):
    gate = EvidenceGate(required_tools=frozenset({"GraphContext"}),
                        counter="cli_mcp_submit_guard_ok_test")
    gate_fn = _gate_of(monkeypatch, response_model=_Reply, parent_middleware=(gate,))
    gate.note_call("GraphContext")
    assert _decide(gate_fn, cli_mcp.CLI_STRUCTURED_OUTPUT_TOOL) == {}


def test_structured_output_tool_input_reaches_hold_for_verdict(monkeypatch):
    """A content-inspecting gate (unlike EvidenceGate) must see the raw submitted args,
    since this hook fires pre-validation -- there is no parsed response object yet."""
    seen = []

    class _ContentGate:
        def hold_for_verdict(self, response=None, available=None):
            seen.append(response)

    gate_fn = _gate_of(monkeypatch, response_model=_Reply, parent_middleware=(_ContentGate(),))
    assert _decide(gate_fn, cli_mcp.CLI_STRUCTURED_OUTPUT_TOOL, {"text": "hi"}) == {}
    assert seen == [{"text": "hi"}]


@pytest.mark.parametrize("tool_name", ["Edit", "Write", "NotebookEdit", "Bash",
                                       "WebFetch", "Task"])
def test_gate_denies_everything_unlisted_including_every_write(monkeypatch, tool_name):
    """Detection is read-only on every route: this session has no write arm at all.

    Unlike agent_sdk's remediation gate (cwd-confined Edit/Write allowed), a
    detection session must not be able to modify the scanned repository, so a write
    request is denied like any other unlisted tool rather than path-checked.
    """
    gate = _gate_of(monkeypatch)
    denied = _decide(gate, tool_name, {"file_path": "a.py"})
    assert _permission(denied) == "deny"


def test_gate_admits_bash_only_when_the_caller_granted_it(monkeypatch):
    gate = _gate_of(monkeypatch, allowed_tools=["Read", "Bash"], allow_shell=True)
    assert _decide(gate, "Bash", {"command": "id"}) == {}


def test_gate_denies_git_config_read_even_when_read_is_granted(monkeypatch):
    """The read jail: a Read of `.git/config` is denied even though `Read`
    itself is a granted tool -- the internal-dir exclusion applies within it."""
    gate = _gate_of(monkeypatch)
    denied = _decide(gate, "Read", {"file_path": ".git/config"})
    assert _permission(denied) == "deny"


def test_gate_denies_a_read_that_escapes_the_repo_root(monkeypatch):
    gate = _gate_of(monkeypatch)
    denied = _decide(gate, "Read", {"file_path": "../../etc/passwd"})
    assert _permission(denied) == "deny"


def test_options_deny_read_of_internal_dirs_via_disallowed_tools(monkeypatch):
    """Defence in depth: the static `--disallowedTools` rule denies the same
    dirs the PreToolUse hook path-checks, for the tool (`Read`) whose regex
    form is confirmed against the pinned binary."""
    _install_fake_sdk(monkeypatch)
    _run_bridge(monkeypatch)
    deny = _FakeClient.captured_options.disallowed_tools
    assert all(f"Read(./{d}/**)" in deny for d in _ALWAYS_EXCLUDED_DIRS)


def test_gate_denies_mixed_case_spelling_of_an_internal_dir(monkeypatch):
    """`Path.resolve()` does not case-normalise on a case-insensitive
    filesystem (the default on macOS/Windows) -- a bare string compare of
    `parts[0]` against `_ALWAYS_EXCLUDED_DIRS` would miss `.GIT/config`."""
    gate = _gate_of(monkeypatch)
    denied = _decide(gate, "Read", {"file_path": ".GIT/config"})
    assert _permission(denied) == "deny"


def test_gate_denies_an_hfs_ignorable_spelling_of_an_internal_dir(monkeypatch):
    """HFS+ drops U+200C from a name, so `./.g<U+200C>it/config` opens `.git/config`
    there, and a casefolded compare of `parts[0]` keeps the code point and misses it."""
    gate = _gate_of(monkeypatch)
    denied = _decide(gate, "Read", {"file_path": "./.g\u200cit/config"})
    assert _permission(denied) == "deny"


def test_gate_allows_a_nested_same_named_directory(monkeypatch, tmp_path):
    """Top-level only: the hook leaves a nested same-named directory to the session's
    `./{d}/**` rules, which deny it at any depth."""
    (tmp_path / "sub" / ".git").mkdir(parents=True)
    (tmp_path / "sub" / ".git" / "x").write_text("v", encoding="utf-8")
    gate = _gate_of(monkeypatch, cwd=str(tmp_path))
    allowed = _decide(gate, "Read", {"file_path": "sub/.git/x"})
    assert allowed == {}


def test_gate_denies_a_symlinked_read_target(monkeypatch, tmp_path):
    (tmp_path / "real.py").write_text("v=1\n", encoding="utf-8")
    (tmp_path / "link.py").symlink_to(tmp_path / "real.py")
    gate = _gate_of(monkeypatch, cwd=str(tmp_path))
    denied = _decide(gate, "Read", {"file_path": "link.py"})
    assert _permission(denied) == "deny"


def test_gate_denies_an_absolute_glob_pattern(monkeypatch):
    gate = _gate_of(monkeypatch)
    denied = _decide(gate, "Glob", {"pattern": "/etc/*"})
    assert _permission(denied) == "deny"


def test_gate_denies_a_glob_pattern_that_escapes_the_repo_root(monkeypatch):
    gate = _gate_of(monkeypatch)
    denied = _decide(gate, "Glob", {"pattern": "../../etc/*"})
    assert _permission(denied) == "deny"


def test_gate_allows_a_safe_glob_pattern(monkeypatch):
    gate = _gate_of(monkeypatch)
    assert _decide(gate, "Glob", {"pattern": "**/*.py"}) == {}


def test_gate_denies_a_glob_pattern_reaching_an_internal_dir(monkeypatch):
    """Driven through the bridge exactly like `test_gate_denies_git_config_read_
    even_when_read_is_granted` drives `Read` -- confirms the module header's claim
    that Glob's `pattern` is checked "the same way" as a raw path argument."""
    gate = _gate_of(monkeypatch)
    denied = _decide(gate, "Glob", {"pattern": f"{max(_ALWAYS_EXCLUDED_DIRS)}/**"})
    assert _permission(denied) == "deny"


def test_gate_denies_a_greps_glob_filter_reaching_an_internal_dir(monkeypatch):
    """Grep's `glob` filename filter is path-shaped exactly like Glob's `pattern`
    (`security-scan/**` targets that one subtree just as a raw path would) --
    unlike `pattern` (a content regex, see the test right below), an unchecked
    `glob` would let Grep search file CONTENTS under a dir the Read-jail already
    denies directly. Before the fix this returned `{}` (allowed): only `Glob`'s
    `pattern` was added to the resolved-argument keys, not Grep's `glob`."""
    gate = _gate_of(monkeypatch)
    denied = _decide(gate, "Grep",
                     {"glob": f"{max(_ALWAYS_EXCLUDED_DIRS)}/**"})
    assert _permission(denied) == "deny"


def test_gate_denies_a_greps_glob_filter_that_escapes_the_repo_root(monkeypatch):
    gate = _gate_of(monkeypatch)
    denied = _decide(gate, "Grep", {"glob": "../../etc/*"})
    assert _permission(denied) == "deny"


def test_gate_does_not_path_check_greps_content_pattern(monkeypatch):
    """Grep's `pattern` is a content regex, never a path -- a literal `../`
    inside a legitimate search string must still search, not deny."""
    gate = _gate_of(monkeypatch)
    allowed = _decide(gate, "Grep", {"pattern": "../secret", "path": "."})
    assert allowed == {}


def test_gate_fails_closed_on_an_unexpected_exception(monkeypatch):
    """The gate must deny, never silently allow, if its own logic raises.

    A `tool_input` that is truthy but not a mapping (e.g. a list) makes
    `.get()` raise `AttributeError` inside the hook body -- the wrapping
    try/except must still deny, not propagate or fall through to allow.
    """
    gate = _gate_of(monkeypatch)
    input_data = {"tool_name": "Read", "tool_input": ["not", "a", "dict"]}
    denied = asyncio.run(gate(input_data, "tool-use-1", None))
    assert _permission(denied) == "deny"


# ── budget metering: the caller's own instance ───────────────────────────────

def test_budget_refusal_uses_the_callers_instance_and_counters():
    budget = ToolCallBudget(frozenset({"GraphContext"}), limit=2,
                            counter="s2_graph_tool_budget_exhausted")
    mws = (budget,)
    assert middleware_hooks.refusal_for(mws, "GraphContext") is None
    assert middleware_hooks.refusal_for(mws, "GraphContext") is None
    refusal = middleware_hooks.refusal_for(mws, "GraphContext")
    assert refusal is not None
    assert "budget" in refusal.lower()
    # A name this budget does not meter is always waved through.
    assert middleware_hooks.refusal_for(mws, "CweGuidance") is None


def test_budget_spend_is_shared_with_the_in_loop_path():
    """The relocated meter must draw on the SAME allowance, not a parallel one."""
    budget = ToolCallBudget(frozenset({"GraphContext"}), limit=1,
                            counter="shared_budget_probe")
    assert middleware_hooks.refusal_for((budget,), "GraphContext") is None
    # In-loop call on the same instance now finds the allowance already spent.
    refusal = budget._gate({"name": "GraphContext", "id": "x", "args": {}})
    assert refusal is not None


def test_exhausted_budget_refuses_at_the_tool_server(monkeypatch):
    """A refused call returns an is_error payload and never invokes the tool."""
    calls = {"n": 0}

    @tool
    def Counting(file: str) -> dict:
        """Counts invocations."""
        calls["n"] += 1
        return {"ok": True}

    budget = ToolCallBudget(frozenset({"Counting"}), limit=0,
                            counter="probe_budget_exhausted")
    sdk_tools = cli_mcp._to_sdk_tools([Counting], parent_middleware=(budget,),
                                      called=set())
    out = asyncio.run(sdk_tools[0].handler({"file": "a.py"}))
    assert out["is_error"] is True
    assert calls["n"] == 0


def test_tool_handler_returns_json_text_and_records_the_call():
    called: set[str] = set()
    sdk_tools = cli_mcp._to_sdk_tools([GraphContext], parent_middleware=(),
                                      called=called)
    out = asyncio.run(sdk_tools[0].handler({"file": "a.py", "symbol": "f"}))
    assert "is_error" not in out
    assert json.loads(out["content"][0]["text"])["symbol"] == "f"
    assert called == {"GraphContext"}


def test_tool_handler_logs_name_and_size_per_successful_call(capsys):
    """Name and size, never content, as on the sdk and deepagents routes."""
    sdk_tools = cli_mcp._to_sdk_tools([GraphContext], parent_middleware=(),
                                      called=set(), tag="s4 deepdive")
    out = asyncio.run(sdk_tools[0].handler({"file": "a.py", "symbol": "f"}))
    n = len(out["content"][0]["text"])
    assert (f"[cli-mcp] tool GraphContext -> {n} chars [s4 deepdive]"
            in capsys.readouterr().err)


def test_tool_fault_becomes_an_error_payload_not_a_dead_session():
    @tool
    def Exploding(file: str) -> dict:
        """Always raises."""
        raise RuntimeError("graph query blew up")

    sdk_tools = cli_mcp._to_sdk_tools([Exploding], parent_middleware=(),
                                      called=set())
    out = asyncio.run(sdk_tools[0].handler({"file": "a.py"}))
    assert out["is_error"] is True
    assert "graph query blew up" in out["content"][0]["text"]


# ── evidence-gate degradation (telemetry, never silent equivalence) ──────────

def test_unused_required_tools_bump_a_counter_and_warn(monkeypatch, capsys):
    gate = EvidenceGate(required_tools=frozenset({"GraphContext"}),
                        counter="s2_evidence_gate_rejected")
    middleware_hooks._WARNED.clear()
    before = COUNTERS.snapshot().get(cli_mcp.EVIDENCE_UNENFORCED_COUNTER, 0)

    cli_mcp._report_evidence_degradation((gate,), set(), tag="s2 threatmodel")

    after = COUNTERS.snapshot().get(cli_mcp.EVIDENCE_UNENFORCED_COUNTER, 0)
    assert after == before + 1
    err = capsys.readouterr().err
    assert "GraphContext" in err
    assert "already rejected" in err


def test_a_session_that_used_a_required_tool_is_silent(capsys):
    gate = EvidenceGate(required_tools=frozenset({"GraphContext"}),
                        counter="s2_evidence_gate_rejected")
    middleware_hooks._WARNED.clear()
    cli_mcp._report_evidence_degradation((gate,), {"GraphContext"}, tag="s2")
    assert capsys.readouterr().err == ""


def test_no_evidence_gate_means_nothing_to_report(capsys):
    middleware_hooks._WARNED.clear()
    cli_mcp._report_evidence_degradation((), set(), tag="s2")
    assert capsys.readouterr().err == ""


# ── end-to-end session shape ─────────────────────────────────────────────────

def test_bridge_returns_the_result_text_and_sends_the_prompt(monkeypatch):
    _install_fake_sdk(monkeypatch, result="THE THREAT MODEL")
    assert _run_bridge(monkeypatch) == "THE THREAT MODEL"
    assert _FakeClient.queries == ["go"]


def test_bridge_captures_turns_cost_and_stop_reason(monkeypatch, capsys):
    """The terminal ResultMessage carries num_turns/total_cost_usd/stop_reason off the
    SAME event `.usage` comes from — cli.py's equivalent JSON envelope reads all four
    off its own terminal result event, but this route used to keep only `.usage` and
    drop the other three, so a bridged session's cost/turns never reached TOKENS."""
    import claude_agent_sdk as sdk

    from vvaharness.util.tokens import TOKENS

    _install_fake_sdk(monkeypatch, result="FINAL ANSWER",
                      usage={"input_tokens": 10, "output_tokens": 2})
    _FakeClient.messages[-1] = sdk.ResultMessage(
        subtype="success", duration_ms=1, duration_api_ms=1,
        is_error=False, num_turns=4, session_id="s",
        total_cost_usd=0.42, stop_reason="end_turn",
        usage={"input_tokens": 10, "output_tokens": 2}, result="FINAL ANSWER",
    )
    assert _run_bridge(monkeypatch) == "FINAL ANSWER"
    snap = TOKENS.snapshot()
    assert snap["usd"] == 0.42
    assert snap["turns"] == 4
    assert "stop_reason=end_turn" in capsys.readouterr().err


def test_bridge_falls_back_to_assistant_text_without_a_result(monkeypatch):
    _install_fake_sdk(monkeypatch, result=None, assistant_text="partial answer")
    assert _run_bridge(monkeypatch) == "partial answer"


# ── trusting the session's own terminal result, not just its return value ───
#
# Before this fix, `_run` read `.usage`/`.result`/`.stop_reason` off the terminal
# `ResultMessage` and returned whatever text it carried with no check at all --
# an `is_error` session, or one truncated mid-answer, came back exactly like a
# clean success. sdk.py/openai.py already refuse to trust their own truncated or
# errored final response the same way; this closes the same gap here.

def _set_result(monkeypatch, **over):
    """Install the fake SDK, then replace the terminal ResultMessage's fields."""
    import claude_agent_sdk as sdk

    _install_fake_sdk(monkeypatch)
    kwargs = {
        "subtype": "success", "duration_ms": 1, "duration_api_ms": 1,
        "is_error": False, "num_turns": 1, "session_id": "s",
        "total_cost_usd": 0.0, "result": "FINAL ANSWER",
    }
    kwargs.update(over)
    _FakeClient.messages[-1] = sdk.ResultMessage(**kwargs)


def test_bridge_raises_on_an_errored_session_instead_of_returning_its_text(monkeypatch):
    """`is_error=True` must never be silently treated as a complete result, even
    though `.result` still carries text the model produced before failing."""
    _set_result(monkeypatch, is_error=True, subtype="error_during_execution",
               result="whatever it had so far")
    with pytest.raises(RuntimeError, match="cli MCP bridge failed"):
        _run_bridge(monkeypatch)


def test_bridge_refusal_stop_raises_model_refusal_after_banking(monkeypatch):
    """A refusal is checked before is_error/subtype, so it is typed, not 'bridge failed'."""
    from vvaharness.backends.llm.models import ModelRefusal

    banked = []
    monkeypatch.setattr(type(TOKENS), "add", lambda _self, usage, **kw: banked.append(usage))
    _set_result(monkeypatch, stop_reason="refusal", is_error=True,
                subtype="error_during_execution", result="",
                usage={"input_tokens": 900, "output_tokens": 0})
    with pytest.raises(ModelRefusal) as ei:
        _run_bridge(monkeypatch)
    assert ei.value.route == "cli-mcp"
    assert ei.value.__cause__ is None and ei.value.__context__ is None
    assert banked == [{"input_tokens": 900, "output_tokens": 0}]


@pytest.mark.parametrize("key", ["api_refusal_category", "apiRefusalCategory"])
def test_bridge_refusal_carries_the_category_from_the_system_event(monkeypatch, key):
    """The SDK delivers the refusal category as a system event just before the terminal result."""
    import claude_agent_sdk as sdk

    from vvaharness.backends.llm.models import ModelRefusal

    _set_result(monkeypatch, stop_reason="refusal", is_error=True,
                subtype="error_during_execution", result="")
    _FakeClient.messages.insert(-1, sdk.SystemMessage(
        subtype="model_refusal_no_fallback",
        data={"type": "system", "subtype": "model_refusal_no_fallback", "original_model": "m",
              key: "cyber", "api_refusal_explanation": "blocked", "content": ""}))
    with pytest.raises(ModelRefusal) as ei:
        _run_bridge(monkeypatch)
    assert ei.value.category == "cyber"


def test_bridge_raises_on_a_non_success_subtype_even_without_is_error(monkeypatch):
    """`error_max_turns` (hit the turn cap without finishing) reports `is_error`
    as whatever the CLI build happens to set it to -- the `subtype` itself is
    the authoritative "this did not finish cleanly" signal."""
    _set_result(monkeypatch, is_error=False, subtype="error_max_turns")
    with pytest.raises(RuntimeError, match="cli MCP bridge failed"):
        _run_bridge(monkeypatch)


def test_bridge_raises_the_typed_truncation_error_with_no_useful_retry(monkeypatch, capsys):
    """`stop_reason=max_tokens` with no smaller budget the caller had asked for
    (the ambient `CLAUDE_CODE_MAX_OUTPUT_TOKENS` is unset) leaves nothing to
    double -- same "already at the model output cap" VVAH-E005 raise cli.py's
    own prompt()/agentic() perform in the identical situation."""
    from vvaharness.backends.harness.models import TruncatedResponseError

    monkeypatch.delenv("CLAUDE_CODE_MAX_OUTPUT_TOKENS", raising=False)
    _set_result(monkeypatch, stop_reason="max_tokens", result="cut off mid-")
    with pytest.raises(TruncatedResponseError):
        _run_bridge(monkeypatch)
    assert len(_FakeClient.queries) == 1  # no useful retry, so no second session


def test_bridge_detects_a_cap_hit_reported_as_stop_sequence(monkeypatch):
    """The real CLI reports a cap hit as stop_reason=stop_sequence with prose,
    not stop_reason=max_tokens --
    must still raise the typed truncation error, not a generic RuntimeError."""
    from vvaharness.backends.harness.models import TruncatedResponseError

    monkeypatch.setenv("CLAUDE_CODE_MAX_OUTPUT_TOKENS", "500")
    _set_result(monkeypatch, stop_reason="stop_sequence", is_error=True,
               subtype="error_during_execution",
               result="API Error: Claude's response exceeded the 500 output "
                      "token maximum. To configure this behavior, set the "
                      "CLAUDE_CODE_MAX_OUTPUT_TOKENS environment variable.")
    with pytest.raises(TruncatedResponseError):
        _run_bridge(monkeypatch)
    assert len(_FakeClient.queries) == 2  # had room to double, so it retried once


def test_truncation_retry_budget_prefers_the_actually_sent_value_on_retry():
    """After one retry already happened, the stale pre-retry max_tokens must not
    be reported as what was attempted -- trunc_retried (what was actually sent)
    wins over the caller's original max_tokens."""
    requested, retry_at = cli_mcp._truncation_retry_budget(
        64000, tag=None, max_tokens=32000)
    assert requested == 64000
    assert retry_at is None  # already at the harness ceiling, nothing left to double


def test_bridge_retries_once_at_a_doubled_budget_then_raises_if_still_truncated(
        monkeypatch, capsys):
    """A caller-configured `CLAUDE_CODE_MAX_OUTPUT_TOKENS` gives the retry room to
    double -- mirrors cli.py's own one-doubled-budget-retry-then-raise shape for
    the exact same env var, reusing its `truncation_retry_max`/`_truncation_error`
    rather than a second implementation."""
    from vvaharness.backends.harness.models import TruncatedResponseError

    monkeypatch.setenv("CLAUDE_CODE_MAX_OUTPUT_TOKENS", "500")
    _set_result(monkeypatch, stop_reason="max_tokens", result="cut off mid-")
    with pytest.raises(TruncatedResponseError):
        _run_bridge(monkeypatch)
    # One original session plus exactly one retry -- the same fixture replays a
    # still-truncated ResultMessage on the retry, so the final raise is expected.
    assert len(_FakeClient.queries) == 2
    assert "retrying once" in capsys.readouterr().err


def test_bridge_accepts_a_clean_success_with_no_stop_reason_reported(monkeypatch):
    """Baseline: most CLI builds never set `stop_reason` at all on a normal
    success -- `None` must not be misread as a truncation."""
    _set_result(monkeypatch, stop_reason=None, is_error=False, subtype="success",
               result="ALL GOOD")
    assert _run_bridge(monkeypatch) == "ALL GOOD"


# ── wall-clock timeout ────────────────────────────────────────────────────────
#
# `cli.agentic()`'s own `timeout` bounds the plain via:cli subprocess; this route
# had NOTHING analogous, so a caller-configured ceiling (S2's session timeout,
# S6's `step6_verify.batch_wall_clock_ceiling` -- both intended to stop a session
# from running past the point the outer batch/stage would abandon it anyway) was
# silently dropped whenever the session also carried caller-supplied tools.

class _HangingClient:
    """Stand-in whose `receive_response` never resolves inside a caller's timeout."""

    interrupted = 0
    aexited = False

    def __init__(self, *, options):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        type(self).aexited = True
        return False

    async def query(self, prompt):
        return None

    async def interrupt(self):
        type(self).interrupted += 1

    async def receive_response(self):
        await asyncio.sleep(10)
        if False:  # pragma: no cover -- keeps this an async generator, never reached
            yield None


def _reset_hanging_client():
    _HangingClient.interrupted = 0
    _HangingClient.aexited = False


def _small_grace(monkeypatch):
    """The default 20s grace would make every timeout test here cost 20s+."""
    monkeypatch.setattr(cli_mcp, "TIMEOUT_STOP_GRACE_SECONDS", 0.01)


def test_agentic_with_tools_raises_timeout_error_past_the_configured_ceiling(
        monkeypatch):
    import claude_agent_sdk as sdk

    monkeypatch.setattr(sdk, "ClaudeSDKClient", _HangingClient)
    _small_grace(monkeypatch)
    with pytest.raises(TimeoutError):
        _run_bridge(monkeypatch, timeout=0.01)


def test_agentic_with_tools_timeout_is_not_remapped_to_a_transport_error(
        monkeypatch):
    """A deliberate wall-clock cutoff must surface as `TimeoutError`, not get
    folded into `_reraise_transport`'s generic `RuntimeError` -- the same
    distinction `cli.py`'s own `subprocess.TimeoutExpired` gets against a real
    transport failure, and the shape `is_timeout_failure` already recognises."""
    import claude_agent_sdk as sdk

    from vvaharness.util.response_quality import is_timeout_failure

    monkeypatch.setattr(sdk, "ClaudeSDKClient", _HangingClient)
    _small_grace(monkeypatch)
    with pytest.raises(TimeoutError) as excinfo:
        _run_bridge(monkeypatch, timeout=0.01)
    assert is_timeout_failure(excinfo.value)


def test_agentic_with_tools_timeout_interrupts_then_closes_before_raising(
        monkeypatch):
    """The deadline sits INSIDE the client scope -- on expiry the bridge
    interrupts the session, drains the close path uncancelled, and raises the
    typed VVAH-E008 error, instead of cancelling `async with ClaudeSDKClient`
    from outside (which the SDK's own close() docstring says skips its
    terminate/kill escalation and can leak the subprocess)."""
    import claude_agent_sdk as sdk

    from vvaharness.backends.harness.models import CallTimeoutError

    monkeypatch.setattr(sdk, "ClaudeSDKClient", _HangingClient)
    _small_grace(monkeypatch)
    _reset_hanging_client()

    with pytest.raises(CallTimeoutError):
        _run_bridge(monkeypatch, timeout=0.01)

    assert _HangingClient.interrupted == 1
    assert _HangingClient.aexited is True


def test_build_options_still_carries_verbatim_prompts_true():
    """Regression pin: scanned-repo text in the prompt must never be parsed as an @path
    expansion or a slash command."""
    opts = cli_mcp._build_options(
        model="claude-test", system_prompt=None, allowed_tools=["Read"],
        cwd=".", mcp_tool_names=[], max_turns=None, max_budget_usd=None,
        effort=None, allow_shell=False, server=None, response_model=None,
    )
    assert opts.verbatim_prompts is True


def test_agentic_with_tools_without_a_timeout_is_unbounded(monkeypatch):
    """No caller-configured ceiling: today's behaviour, byte for byte -- a slow
    session is not cut off just because the bridge now knows how to."""
    _install_fake_sdk(monkeypatch, result="TAKES A WHILE BUT FINISHES")
    assert _run_bridge(monkeypatch) == "TAKES A WHILE BUT FINISHES"


@pytest.mark.parametrize("disabled", [0, -1])
def test_agentic_with_tools_non_positive_timeout_means_unbounded(monkeypatch,
                                                                 disabled):
    """`0` / negative is the DOCUMENTED "ceiling disabled" value
    (`step6_verify.batch_wall_clock_ceiling`, `s6_verify.ceiling_secs`) and the
    same falsy-means-unbounded reading `cli.agentic()` gives its own `timeout`.
    Regression: only `None` used to bypass `asyncio.wait_for`, which treats
    `timeout=0`/`-1` as an already-expired deadline and raised `TimeoutError`
    before the session had sent a byte -- every bridged S6 batch hard-failed
    instantly the moment an operator turned the ceiling off."""
    _install_fake_sdk(monkeypatch, result="RAN TO COMPLETION")
    assert _run_bridge(monkeypatch, timeout=disabled) == "RAN TO COMPLETION"


# ── structured output (output_format) + caller-supplied tools together ──────
#
# Before this seam existed, `via: cli` asking for BOTH a response_model AND
# caller-supplied tools warned once and dropped the schema outright (the tools
# "won"), leaving the stage's own text parser + json-repair fallback as the only
# enforcement. The fix reuses the CLI's OWN `--json-schema`/`output_format` seam —
# the same one the plain, unbridged `via: cli` route already composes with a
# restricted `--allowedTools` set — rather than inventing a parallel mechanism.

def test_build_options_sets_output_format_when_response_model_is_given():
    opts = cli_mcp._build_options(
        model="claude-test", system_prompt=None, allowed_tools=["Read"],
        cwd=".", mcp_tool_names=[], max_turns=None, max_budget_usd=None,
        effort=None, allow_shell=False, server=None, response_model=_Reply,
    )
    assert opts.output_format == {
        "type": "json_schema",
        "schema": plain_json_schema(_Reply),
    }
    assert set(opts.output_format["schema"]["properties"]) == {"verdict", "score"}
    assert "title" not in opts.output_format["schema"]
    assert "$schema" not in opts.output_format["schema"]


def test_build_options_omits_output_format_without_a_response_model():
    opts = cli_mcp._build_options(
        model="claude-test", system_prompt=None, allowed_tools=["Read"],
        cwd=".", mcp_tool_names=[], max_turns=None, max_budget_usd=None,
        effort=None, allow_shell=False, server=None, response_model=None,
    )
    assert opts.output_format is None


# ── effort: the bridge resolves an unset per-call tier like the plain leg ────
#
# The plain `via: cli` argv leg falls back to the global `cli.effort` when
# the stage knob is unset; the bridge used to send nothing, so the default-profile
# S6 session (graph_tools on, step6_verify.effort null) ran on the operator's
# interactive /effort instead of the scan-pinned tier.

def _bridge_opts(effort):
    return cli_mcp._build_options(
        model="claude-test", system_prompt=None, allowed_tools=["Read"],
        cwd=".", mcp_tool_names=[], max_turns=None, max_budget_usd=None,
        effort=effort, allow_shell=False, server=None, response_model=None,
    )


def test_build_options_unset_effort_inherits_global_cli_effort(monkeypatch):
    monkeypatch.setitem(claude_cli.env._cfg, "effort", "high")
    assert _bridge_opts(None).effort == "high"


def test_build_options_per_call_effort_overrides_global(monkeypatch):
    monkeypatch.setitem(claude_cli.env._cfg, "effort", "high")
    assert _bridge_opts("low").effort == "low"


def test_build_options_unknown_effort_falls_back_to_global(monkeypatch):
    monkeypatch.setitem(claude_cli.env._cfg, "effort", "high")
    assert _bridge_opts("--dangerously-skip-permissions").effort == "high"


def test_build_options_pin_the_tier_over_the_operators_exported_env(monkeypatch):
    """An exported CLAUDE_CODE_EFFORT_LEVEL overrides `--effort`, so the tier rides in the env."""
    monkeypatch.setenv("CLAUDE_CODE_EFFORT_LEVEL", "low")
    monkeypatch.setitem(claude_cli.env._cfg, "effort", "high")
    monkeypatch.setattr(claude_cli.discovery, "_cli_capabilities", lambda: {"effort": True})
    assert _bridge_opts(None).env["CLAUDE_CODE_EFFORT_LEVEL"] == "high"


def test_bridge_returns_the_structured_output_payload(monkeypatch):
    """Consequence: response_model + tools together now validate via the CLI's
    own `--json-schema` enforcement, never WARN-and-drop."""
    _install_fake_sdk(monkeypatch, result="ignored prose",
                      structured_output={"verdict": "ok", "score": 3})
    out = _run_bridge(monkeypatch, response_model=_Reply)
    assert json.loads(out) == {"verdict": "ok", "score": 3}


def test_bridge_threads_response_model_into_output_format(monkeypatch):
    _install_fake_sdk(monkeypatch)
    _run_bridge(monkeypatch, response_model=_Reply)
    opts = _FakeClient.captured_options
    assert opts.output_format == {
        "type": "json_schema",
        "schema": plain_json_schema(_Reply),
    }


def test_bridge_falls_back_to_text_when_no_structured_output_is_present(monkeypatch):
    """Passing response_model must not change the plain-text fallback path when
    the terminal result carries no `structured_output` — same reply as a session
    with no response_model at all."""
    _install_fake_sdk(monkeypatch, result="THE THREAT MODEL", structured_output=None)
    cli_mcp._WARNED.clear()
    before = COUNTERS.snapshot().get("cli_mcp_structured_output_missing", 0)
    assert _run_bridge(monkeypatch, response_model=_Reply) == "THE THREAT MODEL"
    assert COUNTERS.snapshot().get("cli_mcp_structured_output_missing", 0) == before + 1


def test_a_session_ending_without_a_submit_fails_an_open_coverage_gate(monkeypatch, tmp_path):
    """The ended cli session cannot take a hold, so files left fail S2 with VVAH-E010."""
    _install_fake_sdk(monkeypatch, result="THE THREAT MODEL", structured_output=None)
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    with pytest.raises(CoverageUnmetError, match="ended without submitting"):
        _run_bridge(monkeypatch, response_model=_Reply, parent_middleware=(gate,))


def test_a_session_ending_without_a_submit_passes_a_met_coverage_gate(monkeypatch, tmp_path):
    _install_fake_sdk(monkeypatch, result="THE THREAT MODEL", structured_output=None)
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    gate.note_tool_result("ReadFiles", {}, json.dumps({"files": {"a.py": "x"}}))
    assert _run_bridge(monkeypatch, response_model=_Reply,
                       parent_middleware=(gate,)) == "THE THREAT MODEL"


def test_a_message_that_pairs_a_submit_with_other_tools_holds_their_credits(monkeypatch):
    import claude_agent_sdk as sdk

    _install_fake_sdk(monkeypatch, result="R", structured_output={"verdict": "x", "score": 1})
    _FakeClient.messages.insert(0, sdk.AssistantMessage(content=[
        sdk.ToolUseBlock(id="r1", name="mcp__vvaharness__ReadFiles", input={}),
        sdk.ToolUseBlock(id="s1", name=cli_mcp.CLI_STRUCTURED_OUTPUT_TOOL, input={})], model="m"))
    held = []

    class _Spy:
        def hold_credits(self):
            held.append("hold")

    _run_bridge(monkeypatch, response_model=_Reply, parent_middleware=(_Spy(),))
    assert held == ["hold"]


def test_a_lone_submit_holds_no_credits(monkeypatch):
    import claude_agent_sdk as sdk

    _install_fake_sdk(monkeypatch, result="R", structured_output={"verdict": "x", "score": 1})
    _FakeClient.messages.insert(0, sdk.AssistantMessage(content=[
        sdk.ToolUseBlock(id="s1", name=cli_mcp.CLI_STRUCTURED_OUTPUT_TOOL, input={})], model="m"))
    held = []

    class _Spy:
        def hold_credits(self):
            held.append("hold")

    _run_bridge(monkeypatch, response_model=_Reply, parent_middleware=(_Spy(),))
    assert held == []


def test_results_noted_while_a_submit_is_judged_count_only_after_it_is_held(tmp_path):
    from vvaharness.backends.harness import middleware_hooks

    gate = FileCoverageGate(scope=frozenset({"a.py", "b.py"}), repo_root=str(tmp_path))
    middleware_hooks.hold_credits((gate,))
    gate.note_tool_result("ReadFiles", {}, json.dumps({"files": {"a.py": "x"}}))

    hold = middleware_hooks.hold_for_verdict((gate,), None, offered=frozenset({"ReadFiles"}))

    assert "2 in-scope file(s)" in hold and "b.py" in hold
    assert gate._uncovered() == ["b.py"]


def test_plain_json_schema_strips_title_and_schema_keys():
    schema = plain_json_schema(_Reply)
    assert "title" not in schema
    assert "$schema" not in schema
    assert set(schema["properties"]) == {"verdict", "score"}


def test_bridge_refuses_a_tool_less_session(monkeypatch):
    """Asked for tools the builder cannot produce: fail loudly, never run tool-less.

    The prompt that reaches the model describes those tools, so a silent tool-less
    run is the fabricated-tool-output failure mode this whole gap is about.
    """
    _install_fake_sdk(monkeypatch)
    with pytest.raises(RuntimeError, match="refusing to run a tool-less"):
        _run_bridge(monkeypatch, tool_builder=_builder(),
                    fact_tools=("GraphContext",))


def test_bridge_honours_abort_before_spawning(monkeypatch):
    monkeypatch.setattr(claude_cli.cancel, "_ABORT", _AlwaysSet())
    with pytest.raises(RuntimeError, match="aborted by user"):
        _run_bridge(monkeypatch)


class _AlwaysSet:
    def is_set(self):
        return True


def test_transport_failures_map_to_the_typed_errors():
    """The bridge's subprocess bypasses cli._run_with_retry, so it classifies itself —
    using cli.py's OWN regexes, so the two paths cannot disagree about a 401."""
    from vvaharness.backends.harness.models import AuthenticationError, ProxyError

    with pytest.raises(AuthenticationError):
        cli_mcp._reraise_transport(RuntimeError("401 unauthorized"), tag="t")
    with pytest.raises(ProxyError):
        cli_mcp._reraise_transport(
            RuntimeError("CERTIFICATE_VERIFY_FAILED"), tag="t")
    with pytest.raises(RuntimeError, match="cli MCP bridge failed"):
        cli_mcp._reraise_transport(RuntimeError("something else"), tag="t")


# ── dispatch routing: the knob and the tool condition ────────────────────────

def _cfg(mcp_tools=True):
    return SimpleNamespace(
        sdk=None, openai=None, _data={"_config_dir": "."},
        cli=SimpleNamespace(mcp_tools=mcp_tools),
    )


def _patch_dispatch(monkeypatch):
    """Record which of the two cli paths dispatch_agentic takes."""
    from vvaharness.backends.llm import deepagents as deep

    seen: dict = {}

    class _Registry:
        def agentic(self, user_prompt, **kw):
            seen["route"] = "registry"
            seen["kw"] = kw
            return "registry-result"

    def _bridge(user_prompt, **kw):
        seen["route"] = "bridge"
        seen["kw"] = kw
        return "bridge-result"

    monkeypatch.setattr(deep, "registry", _Registry())
    monkeypatch.setattr(cli_mcp, "agentic_with_tools", _bridge)
    return deep, seen


def test_dispatch_routes_cli_with_tools_to_the_bridge(monkeypatch):
    deep, seen = _patch_dispatch(monkeypatch)
    out = deep.dispatch_agentic(
        "go", model=SimpleNamespace(id="m", via="cli"), cfg=_cfg(),
        cwd=".", tool_builder=_builder(GraphContext),
        fact_tools=("GraphContext",), allowed_tools=["Read"],
        permission_mode="auto", stream_cb=lambda _l: None,
    )
    assert (out, seen["route"]) == ("bridge-result", "bridge")
    assert seen["kw"]["fact_tools"] == ("GraphContext",)
    # cli.py's raw stream-json sink and permission_mode are consumed here: the
    # bridge renders its own trace and its gate owns policy.
    assert "stream_cb" not in seen["kw"]
    assert "permission_mode" not in seen["kw"]


def test_dispatch_skips_the_bridge_when_the_knob_is_off(monkeypatch):
    """Knob off is a real escape hatch: the plain registry path, byte-for-byte."""
    deep, seen = _patch_dispatch(monkeypatch)
    out = deep.dispatch_agentic(
        "go", model=SimpleNamespace(id="m", via="cli"), cfg=_cfg(mcp_tools=False),
        cwd=".", tool_builder=_builder(GraphContext),
        fact_tools=("GraphContext",), allowed_tools=["Read"],
    )
    assert (out, seen["route"]) == ("registry-result", "registry")


def test_dispatch_skips_the_bridge_without_tools(monkeypatch):
    """A tool-less cli agentic call (S1/S6-without-graph-tools) is unchanged."""
    deep, seen = _patch_dispatch(monkeypatch)
    deep.dispatch_agentic("go", model=SimpleNamespace(id="m", via="cli"),
                          cfg=_cfg(), cwd=".", allowed_tools=["Read"])
    assert seen["route"] == "registry"


@pytest.mark.parametrize("via", ["sdk", "openai"])
def test_dispatch_never_bridges_other_vias(monkeypatch, via):
    deep, seen = _patch_dispatch(monkeypatch)
    deep.dispatch_agentic("go", model=SimpleNamespace(id="m", via=via),
                          cfg=_cfg(), cwd=".",
                          tool_builder=_builder(GraphContext),
                          fact_tools=("GraphContext",))
    assert seen["route"] == "registry"


def test_bridge_is_reached_with_the_resolved_model_id(monkeypatch):
    """registry.agentic resolves the node to an id; the bridge needs the same."""
    deep, seen = _patch_dispatch(monkeypatch)
    deep.dispatch_agentic(
        "go", model=SimpleNamespace(id="claude-real-id", via="cli"), cfg=_cfg(),
        cwd=str(Path.cwd()), tool_builder=_builder(GraphContext),
        fact_tools=("GraphContext",))
    assert seen["kw"]["model"] == "claude-real-id"


# ── redaction: repo-derived bytes must not reach the provider unmasked ────────
#
# Three paths carry scanned-repo content outward. All three are masked, and the
# bridge is registered in test_contract_tripwires._REDACTION_CALLERS so the
# redact-before-truncate ordering tripwire parses this file too.

_CARD = "4111111111111111"


def test_bridge_tool_results_are_masked_before_the_model_sees_them():
    """Graph/KB payloads are repo-derived: a sink's source text can carry a secret."""
    @tool
    def Leaky(file: str) -> dict:
        """Returns repo text."""
        return {"snippet": f"card={_CARD}"}

    sdk_tools = cli_mcp._to_sdk_tools([Leaky], parent_middleware=(), called=set())
    text = asyncio.run(sdk_tools[0].handler({"file": "a.py"}))["content"][0]["text"]
    assert _CARD not in text


def test_bridge_tool_faults_are_masked_too():
    """An exception message routinely quotes the offending row verbatim."""
    @tool
    def Boom(file: str) -> dict:
        """Raises with repo content in the message."""
        raise RuntimeError(f"bad row card={_CARD}")

    sdk_tools = cli_mcp._to_sdk_tools([Boom], parent_middleware=(), called=set())
    text = asyncio.run(sdk_tools[0].handler({"file": "a.py"}))["content"][0]["text"]
    assert _CARD not in text


def test_transport_error_text_is_masked_before_it_is_shortened():
    """redact() then [:400] — the other order lets a token straddling the cut survive."""
    from vvaharness.backends.harness.models import AuthenticationError

    with pytest.raises(AuthenticationError) as ei:
        cli_mcp._reraise_transport(
            RuntimeError(f"401 unauthorized for card={_CARD}"), tag="t")
    assert _CARD not in str(ei.value)


def test_native_tool_output_gets_the_same_posttooluse_hook_as_remediation(monkeypatch):
    """Read/Glob/Grep run INSIDE the binary; on this route their output can still be
    masked, because the SDK exposes a PostToolUse seam the raw subprocess does not."""
    _install_fake_sdk(monkeypatch)
    _run_bridge(monkeypatch)
    hooks = _FakeClient.captured_options.hooks
    assert hooks and "PostToolUse" in hooks


def test_each_bridged_tool_keeps_its_own_name_and_description():
    """REGRESSION: a late-bound loop variable gave every tool the LAST one's description.

    Worse than a missing tool: the model acts on the description, so `GraphImpact` would
    have been advertised as whatever came last in the list, with nothing downstream to
    flag the mismatch. Every loop variable the closure reads is bound as a default.
    """
    tools = cli_mcp._to_sdk_tools([GraphContext, CweGuidance],
                                  parent_middleware=(), called=set())
    by_name = {t.name: t for t in tools}
    assert set(by_name) == {"GraphContext", "CweGuidance"}
    assert "Callers and callees" in by_name["GraphContext"].description
    assert "Sanitizers" in by_name["CweGuidance"].description


def test_each_bridged_tool_invokes_its_own_function():
    """The same late-binding trap on the callable: every handler must call ITS tool."""
    tools = cli_mcp._to_sdk_tools([GraphContext, CweGuidance],
                                  parent_middleware=(), called=set())
    by_name = {t.name: t for t in tools}
    cwe = asyncio.run(by_name["CweGuidance"].handler({"cwe_id": "CWE-89"}))
    assert json.loads(cwe["content"][0]["text"]) == {"cwe": "CWE-89"}
    ctx = asyncio.run(by_name["GraphContext"].handler(
        {"file": "a.py", "symbol": "f"}))
    assert json.loads(ctx["content"][0]["text"])["symbol"] == "f"


def test_invalid_args_are_refused_before_the_tool_runs():
    calls = {"n": 0}

    @tool
    def Typed(file: str, line: int) -> dict:
        """Needs an int line."""
        calls["n"] += 1
        return {"ok": True}

    called: set[str] = set()
    sdk_tools = cli_mcp._to_sdk_tools([Typed], parent_middleware=(), called=called)
    out = asyncio.run(sdk_tools[0].handler({"file": "a.py", "line": "not-a-number"}))
    assert out["is_error"] is True
    assert "ValidationError" in out["content"][0]["text"]
    assert calls["n"] == 0
    assert called == set()


def test_an_oversized_tool_result_is_capped_like_every_other_route():
    from vvaharness.backends.llm.tools import TOOL_RESULT_CAP

    @tool
    def Huge(file: str) -> str:
        """Returns too much."""
        return "x" * (TOOL_RESULT_CAP * 2)

    sdk_tools = cli_mcp._to_sdk_tools([Huge], parent_middleware=(), called=set())
    text = asyncio.run(sdk_tools[0].handler({"file": "a.py"}))["content"][0]["text"]
    assert len(text) < TOOL_RESULT_CAP + 500
    assert "truncated" in text


# -- a coverage gate's unmet error reaches the caller as VVAH-E010, never a looping denial ----

class _UnmetGate:
    def hold_for_verdict(self, response=None, available=None):
        raise CoverageUnmetError("1 of 1 in-scope file(s) cannot reach the model",
                                 stage="s2", missing=("a.py",))


def test_gate_lets_the_submit_through_when_a_coverage_gate_is_unmet(monkeypatch):
    gate_fn = _gate_of(monkeypatch, response_model=_Reply, parent_middleware=(_UnmetGate(),))
    assert _decide(gate_fn, cli_mcp.CLI_STRUCTURED_OUTPUT_TOOL) == {}


def test_a_session_whose_coverage_gate_was_unmet_raises_vvah_e010(monkeypatch):
    client = _install_fake_sdk(monkeypatch)
    plain = client.receive_response

    async def submit_then_replay(self):
        hook = type(self).captured_options.hooks["PreToolUse"][0].hooks[0]
        await hook({"tool_name": cli_mcp.CLI_STRUCTURED_OUTPUT_TOOL, "tool_input": {}}, "t1", None)
        async for m in plain(self):
            yield m

    monkeypatch.setattr(client, "receive_response", submit_then_replay)

    with pytest.raises(CoverageUnmetError) as raised:
        _run_bridge(monkeypatch, response_model=_Reply, parent_middleware=(_UnmetGate(),))

    assert "VVAH-E010" in str(raised.value) and raised.value.missing == ("a.py",)


# -- the file gate's hold reaches the model as the PreToolUse denial ------------------------

def _submit(gate_fn):
    return _decide(gate_fn, cli_mcp.CLI_STRUCTURED_OUTPUT_TOOL)


def test_a_denied_submit_lists_the_files_left_with_the_tools_the_session_offers(monkeypatch):
    gate = FileCoverageGate(scope=frozenset({"src/a.py", "src/b.py"}), repo_root=".")
    gate_fn = _gate_of(monkeypatch, response_model=_Reply, parent_middleware=(gate,))

    first = _submit(gate_fn)
    gate.note_tool_result("Read", {"file_path": "src/a.py"}, "1\tx = 1")
    second = _submit(gate_fn)
    gate.note_tool_result("Read", {"file_path": "src/b.py"}, "1\tx = 1")

    reasons = [r["hookSpecificOutput"]["permissionDecisionReason"] for r in (first, second)]
    assert [_permission(r) for r in (first, second)] == ["deny", "deny"]
    assert 'Read("src/a.py")' in reasons[0] and 'Read("src/b.py")' in reasons[0]
    assert "Keep exploring" in reasons[0] and "ReadFiles" not in reasons[0]
    assert 'Read("src/a.py")' not in reasons[1] and 'Read("src/b.py")' in reasons[1]
    assert _submit(gate_fn) == {}


def test_a_cli_session_that_keeps_resubmitting_raises_vvah_e010(monkeypatch):
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=".")
    client = _install_fake_sdk(monkeypatch)
    plain = client.receive_response
    decisions = []

    async def resubmit(self):
        hook = type(self).captured_options.hooks["PreToolUse"][0].hooks[0]
        for _ in range(NO_PROGRESS_HOLDS + 1):
            decisions.append(await hook({"tool_name": cli_mcp.CLI_STRUCTURED_OUTPUT_TOOL,
                                         "tool_input": {}}, "t1", None))
        async for m in plain(self):
            yield m

    monkeypatch.setattr(client, "receive_response", resubmit)

    with pytest.raises(CoverageUnmetError) as raised:
        _run_bridge(monkeypatch, response_model=_Reply, parent_middleware=(gate,))

    assert [_permission(d) for d in decisions] == ["deny"] * NO_PROGRESS_HOLDS + [None]
    assert raised.value.missing == ("a.py",) and "VVAH-E010" in str(raised.value)
