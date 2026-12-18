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

"""Validation's DeepAgents tool-builder: generic readers + deterministic fact tools."""

from __future__ import annotations

from typing import TYPE_CHECKING

from langchain_core.tools import BaseTool

from vvaharness.backends.harness import StreamingOptions
from vvaharness.backends.harness.deepagents.tools import build_tools as build_reader_tools
from vvaharness.backends.harness.tool_registry import as_langchain_tool
from vvaharness.validation.tools.fact_specs import build_validation_fact_specs

if TYPE_CHECKING:
    from collections.abc import Sequence


def _fact_tools(options: StreamingOptions, allowed: set[str]) -> list[BaseTool]:
    """Build the deterministic fact tools whose names appear in *allowed*, from one declaration."""
    specs = build_validation_fact_specs(options.cwd)
    return [as_langchain_tool(spec) for spec in specs if spec.name in allowed]


def build_validation_tools(
    options: StreamingOptions,
    *,
    allowed_tools: Sequence[str] | None,
) -> list[BaseTool]:
    """Build validation's tool set: generic readers plus the fact tools granted to the session."""
    reader_tools = build_reader_tools(options, allowed_tools=allowed_tools)
    # A persona session's top-level graph passes only its read tools here; its fact tools are
    # granted through ``options.fact_tools``, so honour both.
    allowed = set(allowed_tools if allowed_tools is not None else ()) | set(options.fact_tools)
    return reader_tools + _fact_tools(options, allowed)


__all__ = ["build_validation_tools"]
