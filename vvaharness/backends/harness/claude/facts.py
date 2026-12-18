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

"""S11's deterministic fact tools for the Claude harness, as in-process MCP tools."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from vvaharness.backends.harness.models import MCP_TOOL_PREFIX

if TYPE_CHECKING:
    from collections.abc import Sequence

    from claude_agent_sdk import SdkMcpTool
    from claude_agent_sdk.types import McpSdkServerConfig

    from vvaharness.backends.harness.models import FactToolSpec

#: MCP server name; tools arrive as ``mcp__facts__X``, admitted via permissions.py MCP_TOOL_PREFIX
SERVER_NAME = "facts"
TOOL_PREFIX = f"{MCP_TOOL_PREFIX}{SERVER_NAME}__"


def mcp_name(bare: str) -> str:
    """The wire name the model sees for a bridged tool."""
    return TOOL_PREFIX + bare


def rewrite_tool_names(names: Sequence[str] | None,
                       bridged: Sequence[str]) -> list[str] | None:
    """Rewrite bare *bridged* names in a tool list to their ``mcp__facts__`` form."""
    # TRAP: a bare grant matches nothing, so the persona loses the tool; None in/out = no override
    if names is None:
        return None
    bridged_set = set(bridged)
    return [mcp_name(n) if n in bridged_set else n for n in names]


def _content(text: str, *, is_error: bool = False) -> dict[str, Any]:
    """An MCP tool result payload."""
    payload: dict[str, Any] = {"content": [{"type": "text", "text": text}]}
    if is_error:
        payload["is_error"] = True
    return payload


def _serialize(result: object) -> str:
    """Render a fact-tool result as text, JSON when structured."""
    if isinstance(result, str):
        return result
    try:
        return json.dumps(result, default=str)
    except (TypeError, ValueError):
        return str(result)


def _fact_tool(spec: FactToolSpec, sdk_tool: Any) -> SdkMcpTool[Any]:
    """Wrap one fact spec as an SDK tool; *sdk_tool* is the SDK's ``tool`` decorator."""
    @sdk_tool(spec.name, spec.description, dict(spec.input_schema))
    async def _handler(args: dict[str, Any]) -> dict[str, Any]:
        try:
            # Off-loop so a large diff cannot stall the event loop draining the CLI's stream.
            import asyncio  # noqa: PLC0415 — local to the handler

            result = await asyncio.to_thread(spec.fn, **dict(args))
        except Exception as exc:
            return _content(f"{type(exc).__name__}: {exc}", is_error=True)
        return _content(_serialize(result))

    return _handler


def build_fact_tools(
    specs: Sequence[FactToolSpec],
) -> tuple[list[SdkMcpTool[Any]], list[str]]:
    """Build the ``SdkMcpTool`` objects for *specs* and their wire names."""
    from claude_agent_sdk import (  # noqa: PLC0415 — lazy: the SDK stays optional
        tool as sdk_tool,
    )

    return [_fact_tool(spec, sdk_tool) for spec in specs], [mcp_name(s.name) for s in specs]


def build_fact_mcp(
    specs: Sequence[FactToolSpec],
) -> tuple[McpSdkServerConfig, list[str]]:
    """Build the in-process MCP server for *specs* and its tools' wire names."""
    from claude_agent_sdk import (  # noqa: PLC0415 — lazy: the SDK stays optional
        create_sdk_mcp_server,
    )

    tools, names = build_fact_tools(specs)
    return create_sdk_mcp_server(SERVER_NAME, tools=tools), names


__all__ = [
    "SERVER_NAME",
    "TOOL_PREFIX",
    "build_fact_mcp",
    "build_fact_tools",
    "mcp_name",
    "rewrite_tool_names",
]
