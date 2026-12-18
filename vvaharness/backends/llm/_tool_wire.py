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

"""Shared caller-tool wiring for ``tool_adapter.py`` and ``cli_mcp.py``: one schema, two routes."""
from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Sequence


def materialize(tool_builder: Any, *, model: str, cwd: str,
                fact_tools: Sequence[str]) -> list[Any]:
    """Run the caller's ``ToolBuilder`` and keep only its fact tools."""
    from vvaharness.backends.harness import StreamingOptions  # noqa: PLC0415 — lazy

    wanted = set(fact_tools)
    if not wanted:
        return []
    options = StreamingOptions(model=model, cwd=Path(cwd), fact_tools=tuple(fact_tools))
    built = tool_builder(options, allowed_tools=()) or []
    return [t for t in built if getattr(t, "name", None) in wanted]


def tool_schema(langchain_tool: Any) -> dict[str, Any]:
    """The JSON-schema dict for a langchain tool's arguments."""
    args = dict(getattr(langchain_tool, "args", None) or {})
    required = [name for name, spec in args.items()
                if isinstance(spec, dict) and "default" not in spec]
    return {"type": "object", "properties": args, "required": required}


def serialize(result: object) -> str:
    """Render a tool result as text, JSON when it is structured."""
    if isinstance(result, str):
        return result
    try:
        return json.dumps(result, default=str)
    except (TypeError, ValueError):
        return str(result)


__all__ = ["materialize", "serialize", "tool_schema"]
