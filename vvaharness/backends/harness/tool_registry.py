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

"""The one place every model-facing tool is declared and tagged with its family."""
from __future__ import annotations

import functools
import operator
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from langchain_core.tools import BaseTool, StructuredTool
from pydantic import Field, create_model

from vvaharness.backends.harness.models import FactToolSpec

#: JSON schema types -> Python for a generated args model; coarse by design.
_JSON_TO_PY: dict[str, type] = {
    "string": str, "integer": int, "number": float,
    "boolean": bool, "array": list, "object": dict,
}


def py_type(json_type: object) -> Any:
    """The Python type for a JSON Schema ``type``: a list is a union; "null" adds None."""
    names = [n for n in (json_type if isinstance(json_type, list) else [json_type])
             if isinstance(n, str)]
    members = [_JSON_TO_PY.get(n, str) for n in names if n != "null"]
    base = functools.reduce(operator.or_, members or [str])
    return base | None if "null" in names else base


def args_model(name: str, input_schema: dict) -> type:
    """A Pydantic args model built from a plain JSON Schema ``input_schema``."""
    props = input_schema.get("properties", {}) or {}
    required = set(input_schema.get("required", ()) or ())
    fields: dict[str, tuple[Any, Any]] = {}
    for pname, spec in props.items():
        spec = spec or {}
        base = py_type(spec.get("type"))
        desc = spec.get("description", "") or ""
        if pname in required:
            fields[pname] = (base, Field(..., description=desc))
        else:
            fields[pname] = (base | None, Field(default=None, description=desc))
    return create_model(f"{name}_args", **fields)  # type: ignore[call-overload]


def tool_from_schema(schema: dict, dispatch: Callable[[str, dict], str]) -> BaseTool:
    """Wrap one Anthropic-shape tool schema as a LangChain tool backed by ``dispatch``."""
    name = schema["name"]

    def _run(**kwargs: Any) -> str:
        return dispatch(name, {k: v for k, v in kwargs.items() if v is not None})

    return StructuredTool(
        name=name, description=schema.get("description", "") or "",
        args_schema=args_model(name, schema.get("input_schema", {}) or {}), func=_run,
    )


def as_langchain_tool(spec: FactToolSpec) -> BaseTool:
    """*spec* as a real LangChain tool, for routes (native deepagents) that need one."""
    return StructuredTool(name=spec.name, description=spec.description,
                          args_schema=args_model(spec.name, spec.input_schema), func=spec.fn)


@dataclass(frozen=True)
class ToolSpec:
    """One model-facing tool; ``as_langchain``'s calling convention varies by family."""

    name: str
    description: str
    fn: Callable[..., Any] | None = None
    as_langchain: Callable[..., BaseTool] | None = None
    families: frozenset[str] = frozenset()


_REGISTRY: dict[str, ToolSpec] = {}


def register(spec: ToolSpec) -> None:
    """Add *spec* to the shared registry; a duplicate name is a load-time error."""
    if spec.name in _REGISTRY:
        raise ValueError(f"tool already registered: {spec.name}")
    _REGISTRY[spec.name] = spec


def unregister(name: str) -> None:
    """Drop one tool; for tests and plugin re-registration between scans."""
    _REGISTRY.pop(name, None)


def get(name: str) -> ToolSpec | None:
    """The registered spec for *name*, or ``None``."""
    return _REGISTRY.get(name)


def names_for(family: str) -> tuple[str, ...]:
    """Every registered tool name tagged with *family*, in registration order."""
    return tuple(name for name, spec in _REGISTRY.items() if family in spec.families)


__all__ = ["ToolSpec", "args_model", "as_langchain_tool", "get",
           "names_for", "py_type", "register", "tool_from_schema", "unregister"]
