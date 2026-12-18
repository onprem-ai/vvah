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

"""In-process langchain-tool adapter: caller fact tools on `via: sdk` / `via: openai`."""

# In-process is the only transport (live ArcadeDB GraphHandle); todos/subagents stay deepagents-only
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from vvaharness.backends.harness import middleware_hooks
from vvaharness.backends.llm import tools as _localtools
from vvaharness.backends.llm._tool_wire import materialize, serialize, tool_schema
from vvaharness.backends.llm.models import DEFAULT_READ_TOOLS
from vvaharness.report.redact import redact, redact_counts
from vvaharness.util import console
from vvaharness.util.counters import COUNTERS
from vvaharness.util.scan_progress import is_stage_only

#: Bumped when a session shipped a verdict without ever calling a required tool.
EVIDENCE_UNENFORCED_COUNTER = "llm_adapter_evidence_gate_unenforced"

def validation_error(lc_tool: Any, args: dict[str, Any]) -> ValidationError | None:
    """*args* checked against *lc_tool*'s schema, or ``None`` when it has none or passes."""
    schema = getattr(lc_tool, "args_schema", None)
    if not hasattr(schema, "model_validate"):
        return None
    try:
        schema.model_validate(args or {})
    except ValidationError as exc:
        return exc
    return None


def precheck(lc_tool: Any, name: str, args: dict[str, Any],
             parent_middleware: Sequence[Any]) -> tuple[Exception | None, str | None]:
    """``(invalid, refusal)`` for one call: a schema error, or a caller budget's refusal text."""
    invalid = validation_error(lc_tool, args)
    if invalid is not None:
        return invalid, None
    return None, middleware_hooks.refusal_for(parent_middleware, name)


def record_call(called: set[str], parent_middleware: Sequence[Any], name: str) -> None:
    """Mark *name* as called for this session and tell every middleware."""
    called.add(name)
    middleware_hooks.note_call(parent_middleware, name)


def _anthropic_schema(langchain_tool: Any) -> dict[str, Any]:
    """One Anthropic Messages tool schema for a langchain tool."""
    name = str(getattr(langchain_tool, "name", "") or "")
    desc = (getattr(langchain_tool, "description", "") or "").strip()
    return {"name": name, "description": desc or name,
            "input_schema": tool_schema(langchain_tool)}


@dataclass
class ToolStack:
    """The materialised tools for one session, in the shape both agentic loops accept."""

    #: Anthropic-shape tool schemas to pass as ``extra_tools``.
    schemas: list[dict[str, Any]]
    #: Tool names, for the dispatch log line.
    names: tuple[str, ...]
    #: Tools a verdict must be backed by, per the caller's EvidenceGate.
    required: frozenset[str] = frozenset()
    #: The route's own tools the session also offers, such as sdk/openai's Read.
    local: frozenset[str] = frozenset()
    _tools: dict[str, Any] = field(default_factory=dict)
    _middleware: tuple[Any, ...] = ()
    _called: set[str] = field(default_factory=set)

    def _tool_fault(self, name: str, args: dict[str, Any], exc: Exception, *,
                    tag: str | None) -> str:
        """Count, log, and format a tool fault as the adapter's standard error string."""
        COUNTERS.bump(f"llm_adapter_tool_error_{name}")
        err = f"ERROR: {type(exc).__name__}: {redact(str(exc))}"
        self._log_dispatch(name, args, err, tag=tag)
        return err

    def _rejected(self, lc_tool: Any, name: str, args: dict[str, Any], *,
                 tag: str | None) -> str | None:
        """Validation or budget rejection text for this call, or ``None`` to proceed."""
        invalid, refusal = precheck(lc_tool, name, args, self._middleware)
        if invalid is not None:
            return self._tool_fault(name, args, invalid, tag=tag)
        if refusal is not None:
            self._log_dispatch(name, args, f"refused: {refusal}", tag=tag)
            return refusal
        return None

    def dispatch(self, name: str, args: dict[str, Any], *,
                tag: str | None = None) -> str | None:
        """Run one adapted tool, or return ``None`` so the loop's localtools get the name."""
        lc_tool = self._tools.get(name)
        if lc_tool is None:
            return None
        rejection = self._rejected(lc_tool, name, args, tag=tag)
        if rejection is not None:
            return rejection
        record_call(self._called, self._middleware, name)
        try:
            result = lc_tool.invoke(dict(args or {}))
        except Exception as exc:
            return self._tool_fault(name, args, exc, tag=tag)
        masked, _ = redact_counts(serialize(result))
        out = _localtools.cap_tool_result(masked)
        self._log_dispatch(name, args, f"{len(out)} chars", tag=tag)
        return out

    def _log_dispatch(self, name: str, args: dict[str, Any], outcome: str, *,
                      tag: str | None = None) -> None:
        if is_stage_only():
            return
        console.write(f"      [tool-adapter] tool {name}({_localtools.summarize_args(args)}) "
                      f"-> {outcome}{f' [{tag}]' if tag else ''}")

    def exhausted_tools(self) -> frozenset[str]:
        """Union of every metered tool name whose caller-owned budget is now spent."""
        return middleware_hooks.exhausted_tools(self._middleware)

    def submit_guard(self, response: Any = None) -> str | None:
        """Text to hand back as a tool result instead of the verdict, or ``None`` to allow it."""
        return middleware_hooks.hold_for_verdict(self._middleware, response,
                                                 offered=frozenset(self._tools) | self.local)

    def offer_local(self, allowed_tools: Sequence[str] | None) -> None:
        """Record the route's own tools (sdk/openai's Read) that *allowed_tools* also offers."""
        granted = DEFAULT_READ_TOOLS if allowed_tools is None else allowed_tools
        self.local = frozenset(_localtools.supported(list(granted))[0])

    def unshipped_guard(self, *, why: str, can_continue: bool) -> str | None:
        """Hold text for a reply that would end the session uncovered; raises if it cannot go on."""
        return middleware_hooks.hold_unshipped(self._middleware,
                                               offered=frozenset(self._tools) | self.local,
                                               why=why, can_continue=can_continue)

    def report_evidence_degradation(self, *, tag: str, label: str) -> None:
        """Count and announce a verdict that shipped without ever consulting a required tool."""
        middleware_hooks.report_evidence_degradation(
            self._middleware, self._called, tag=tag, label=label,
            counter=EVIDENCE_UNENFORCED_COUNTER)


def build(tool_builder: Any, *, model: str, cwd: str,
          fact_tools: Sequence[str],
          parent_middleware: Sequence[Any] = ()) -> ToolStack | None:
    """Adapt the caller's ``tool_builder`` for one ``sdk``/``openai`` agentic session."""
    # None means "nothing to carry" so the caller withholds the tool paragraph from the prompt
    if tool_builder is None or not fact_tools:
        return None
    lc_tools = materialize(tool_builder, model=model, cwd=cwd,
                            fact_tools=fact_tools)
    if not lc_tools:
        return None
    return ToolStack(
        schemas=[_anthropic_schema(t) for t in lc_tools],
        names=tuple(str(t.name) for t in lc_tools),
        required=middleware_hooks.required_tools(parent_middleware),
        _tools={str(t.name): t for t in lc_tools},
        _middleware=tuple(parent_middleware or ()),
    )


__all__ = [
    "EVIDENCE_UNENFORCED_COUNTER",
    "ToolStack",
    "build",
    "precheck",
    "record_call",
    "validation_error",
]
