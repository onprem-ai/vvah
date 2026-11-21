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

"""Translate harness option dataclasses into ``ClaudeAgentOptions``."""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal, cast

from claude_agent_sdk import (
    AgentDefinition,
    CanUseTool,
    ClaudeAgentOptions,
    HookMatcher,
    PermissionResultAllow,
    PermissionResultDeny,
    ToolPermissionContext,
)
from claude_agent_sdk.types import SettingSource as SdkSettingSource

from vvaharness.backends.harness.models import (
    EffortLevel,
    OneShotOptions,
    SettingSource,
    StreamingOptions,
    SubagentDefinition,
)
from vvaharness.backends.harness.permissions import PermissionsPolicy
from vvaharness.backends.llm.cli import _NO_REFUSAL_RESEND_ENV
from vvaharness.util import console

# Duplicated, not imported from .facts, to break a cycle; pinned equal by test_claude_fact_mcp
FACT_SERVER_NAME = "facts"
FACT_TOOL_PREFIX = f"mcp__{FACT_SERVER_NAME}__"
SUBAGENT_DISPATCH_TOOLS = ("Agent", "Task")

_SdkEffort = Literal["low", "medium", "high", "xhigh", "max"]


def _to_effort(effort: str | None) -> _SdkEffort | None:
    """Validate an effort string via EffortLevel, returning the SDK literal or None."""
    parsed = EffortLevel.parse(effort)
    return cast(_SdkEffort, parsed.value) if parsed is not None else None


def _to_setting_sources(sources: tuple[str, ...]) -> list[SdkSettingSource]:
    """Validate setting-source strings via SettingSource and return SDK literals."""
    out: list[SdkSettingSource] = []
    for s in sources:
        try:
            member = SettingSource(s)
        except ValueError:
            raise ValueError(f"invalid setting_source: {s!r}") from None
        out.append(cast(SdkSettingSource, member.value))
    return out


def _permissions_callback(policy: PermissionsPolicy) -> CanUseTool:
    """Wrap a PermissionsPolicy as the SDK CanUseTool async callback."""
    async def gate(
        tool_name: str,
        input_data: dict[str, object],
        _context: ToolPermissionContext,
    ) -> PermissionResultAllow | PermissionResultDeny:
        decision = policy.evaluate(tool_name, input_data)
        if decision.allow:
            return PermissionResultAllow(updated_input=input_data)
        return PermissionResultDeny(
            message=decision.reason, interrupt=decision.interrupt,
        )

    return cast(CanUseTool, gate)


def _to_agent_definition(subagent: SubagentDefinition, *,
                         bridged_tools: Sequence[str] = ()) -> AgentDefinition:
    """Convert a SubagentDefinition to the SDK AgentDefinition shape."""
    from vvaharness.backends.harness.claude.facts import (  # noqa: PLC0415 — avoid an import cycle
        SUBMIT_TOOL,
        mcp_name,
        rewrite_tool_names,
    )

    tools = rewrite_tool_names(
        list(subagent.tools) if subagent.tools is not None else None,
        bridged_tools)
    if tools is not None and SUBMIT_TOOL in bridged_tools:
        submit_name = mcp_name(SUBMIT_TOOL)
        if submit_name not in tools:
            tools = [*tools, submit_name]

    return AgentDefinition(
        description=subagent.description,
        prompt=subagent.prompt,
        tools=tools,
        disallowedTools=list(subagent.disallowed_tools)
            if subagent.disallowed_tools is not None else None,
        model=subagent.model,
        skills=list(subagent.skills) if subagent.skills is not None else None,
    )


def _append_pre_tool_use(opts: ClaudeAgentOptions, matcher: str, hook: Any) -> None:
    """Add a PreToolUse *hook* for tools matching *matcher*, after the hooks already set."""
    hooks = dict(opts.hooks or {})
    hooks["PreToolUse"] = [*hooks.get("PreToolUse", []), HookMatcher(matcher=matcher, hooks=[hook])]
    opts.hooks = hooks


def _foreground_subagent_hook(agent_names: Collection[str]) -> Any:
    """PreToolUse hook that runs dispatches of the named subagents in the foreground."""
    names = frozenset(agent_names)

    async def hook(input_data: Any, _tool_use_id: str | None,
                   _context: Any) -> dict[str, Any]:
        tool_input = (input_data or {}).get("tool_input") or {}
        if ((input_data or {}).get("tool_name") not in SUBAGENT_DISPATCH_TOOLS
                or tool_input.get("subagent_type") not in names
                or tool_input.get("run_in_background") is False):
            return {}
        return {"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": {**tool_input, "run_in_background": False},
        }}

    return hook


def _apply_foreground_subagents(opts: ClaudeAgentOptions, options: StreamingOptions,
                                fact_tool_names: Sequence[str]) -> None:
    """Keep persona dispatches blocking when personas report through the submit tool."""
    from vvaharness.backends.harness.claude.facts import (  # noqa: PLC0415
        SUBMIT_TOOL,
        mcp_name,
    )

    if not options.agents or mcp_name(SUBMIT_TOOL) not in fact_tool_names:
        return
    _append_pre_tool_use(opts, "|".join(SUBAGENT_DISPATCH_TOOLS),
                         _foreground_subagent_hook(options.agents))


def _apply_read_jail(opts: ClaudeAgentOptions, options: StreamingOptions) -> None:
    """Attach the post-scan read jail (S11: `.git`/`.hg`/`.svn`/scan/case output) to *opts*.

    S11 never restricts tool availability, and its own `can_use_tool` allows a read with no
    path check (permissions.py), so this is the only confinement a streaming session's reads get.
    """
    from vvaharness.backends.llm import agent_sdk  # noqa: PLC0415

    root = Path(options.cwd).resolve()

    async def gate(input_data: Any, _tool_use_id: str | None, _context: Any) -> dict[str, Any]:
        # The label is a literal: backends must not import validation.constants for it.
        return agent_sdk.post_scan_read_verdict(
            input_data, root, session="a validation session",
            counter="validation_post_scan_read_refused", label="s11")

    _append_pre_tool_use(opts, "|".join(sorted(agent_sdk.READ_TOOLS)), gate)


def _build_output_format(schema: Mapping[str, object]) -> dict[str, object]:
    """Wrap a JSON schema mapping as the SDK output_format dict."""
    return {"type": "json_schema", "schema": dict(schema)}


def _sanitize_schema(schema: Mapping[str, object]) -> dict[str, object]:
    """Copy *schema* without any ``$schema`` dialect declaration."""
    return {key: value for key, value in schema.items() if key != "$schema"}


def _resolve_output_schema(
    options: OneShotOptions | StreamingOptions,
) -> dict[str, object] | None:
    """Pick the JSON schema for structured output, or None when unset."""
    if options.output_schema is not None:
        return _sanitize_schema(options.output_schema)
    dump = getattr(options.response_model, "model_json_schema", None)
    if not callable(dump):
        return None
    # Duck-typed call: confirm the return is really a mapping before handing it to the CLI.
    schema = dump()
    return _sanitize_schema(schema) if isinstance(schema, Mapping) else None


def _base_opts(options: OneShotOptions | StreamingOptions) -> ClaudeAgentOptions:
    """Create SDK options from fields shared by all option types."""
    opts = ClaudeAgentOptions(
        model=options.model,
        cwd=options.cwd,
        # The SDK spreads os.environ beneath this env, so the pins override an ambient "0"
        env={**options.env, **_NO_REFUSAL_RESEND_ENV},
        effort=_to_effort(options.effort),
        # Own pipe: an inherited stderr comes back non-blocking and breaks a merged 2>&1 stdout
        stderr=console.write,
        # Scanned-repo text (code snippets, finding descriptions) reaches this prompt;
        # verbatim keeps it from being parsed as an @path expansion or a slash command.
        verbatim_prompts=True,
    )
    # Pin the claude executable to an absolute path, not a bare name via PATH (CWE-426/427).
    if options.cli_path:
        opts.cli_path = options.cli_path
    if options.system_prompt is not None:
        opts.system_prompt = options.system_prompt
    if options.tool_policy is not None:
        opts.allowed_tools = list(options.tool_policy.allowed_tools)
        opts.disallowed_tools = list(options.tool_policy.disallowed_tools)
    return opts


def _apply_agents(opts: ClaudeAgentOptions, options: StreamingOptions, *,
                  bridged_tools: Sequence[str] = ()) -> None:
    """Attach agent definitions to opts if any are configured."""
    if options.agents:
        opts.agents = {
            name: _to_agent_definition(a, bridged_tools=bridged_tools)
            for name, a in options.agents.items()
        }


def _apply_fact_server(opts: ClaudeAgentOptions, fact_server: object | None,
                       fact_tool_names: Sequence[str]) -> None:
    """Attach the in-process fact MCP server, as this session's ONLY MCP server."""
    if fact_server is None:
        return
    opts.mcp_servers = {FACT_SERVER_NAME: fact_server}
    opts.strict_mcp_config = True
    opts.allowed_tools = [*(opts.allowed_tools or []), *fact_tool_names]


def build_oneshot_sdk_options(options: OneShotOptions) -> ClaudeAgentOptions:
    """Translate OneShotOptions into ClaudeAgentOptions for a single-turn invocation."""
    opts = _base_opts(options)
    opts.max_turns = options.max_turns
    opts.permission_mode = "default"
    opts.setting_sources = None
    schema = _resolve_output_schema(options)
    if schema is not None:
        opts.output_format = _build_output_format(schema)
    return opts


def build_streaming_sdk_options(
    options: StreamingOptions, *,
    fact_server: object | None = None,
    fact_tool_names: Sequence[str] = (),
) -> ClaudeAgentOptions:
    """Translate StreamingOptions into ClaudeAgentOptions for a streaming session.

    Every streaming session gets a read jail rooted at its cwd.
    """
    opts = _base_opts(options)
    if options.max_turns is not None:
        opts.max_turns = options.max_turns
    if options.max_budget_usd is not None:
        opts.max_budget_usd = options.max_budget_usd
    if options.setting_sources is not None:
        opts.setting_sources = _to_setting_sources(options.setting_sources)
    if options.permissions is not None:
        opts.can_use_tool = _permissions_callback(options.permissions)
    # Served via a synthetic StructuredOutput tool that bypasses can_use_tool (CLI 2.1.220).
    schema = _resolve_output_schema(options)
    if schema is not None:
        opts.output_format = _build_output_format(schema)
    _apply_fact_server(opts, fact_server, fact_tool_names)
    _apply_agents(opts, options, bridged_tools=[
        name.removeprefix(FACT_TOOL_PREFIX) for name in fact_tool_names
    ])
    _apply_foreground_subagents(opts, options, fact_tool_names)
    _apply_read_jail(opts, options)
    return opts
