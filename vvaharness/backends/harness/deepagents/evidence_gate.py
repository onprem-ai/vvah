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

"""Reject a session's structured verdict until every todo on its plan is completed."""

from __future__ import annotations

import threading
from collections.abc import Awaitable, Callable, Iterable
from typing import Any

from langchain.agents.middleware.types import (
    AgentMiddleware,
    ModelRequest,
    ModelResponse,
    ToolCallRequest,
)
from langchain_core.messages import HumanMessage, ToolMessage
from langgraph.types import Command

from vvaharness.backends.harness.models import GRAPH_TOOL_NAME_NOTE
from vvaharness.util.counters import COUNTERS
from vvaharness.util.warn_once import stage_label, warn_once

_DONE = frozenset({"completed"})
_GRAPH_HINT = (
    "FindSources and FindSinks map the untrusted inputs, dangerous calls and weakness sites "
    "under a path; TraceReach(file, symbol) shows whether an entry point reaches a function, "
    "InspectCode(file, symbol) its callers, callees and dangerous calls, and TraceImpact(file, "
    "symbol) everything it ends up running. Each answers in one deterministic call what a file "
    "sweep answers badly. " + GRAPH_TOOL_NAME_NOTE)

_SKILL_PATH_MARK = "/.vvaharness/"

_PLAN_TOOL = "write_todos"

#: What a relent shipped without, keyed by the suffix of its ``{counter}_relented_missing_*``.
_REASONS: dict[str, str] = {
    "graph": "graph-tool evidence",
    "plan": "a finished plan",
    "tool_call": "a tool call",
    "record_threat": "a recorded threat",
}

_WARNED_RELENTED: set[str] = set()


def _listed(required: frozenset[str]) -> str:
    """*required* as the one list every gate message uses."""
    return ", ".join(sorted(required))


def _reason_text(kinds: list[str]) -> str:
    """*kinds* as one phrase, e.g. "graph-tool evidence and a finished plan"."""
    parts = [_REASONS[k] for k in _REASONS if k in kinds]
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]


def _relent_warning(counter: str, max_rejections: int, kinds: list[str]) -> str:
    """The once-per-(stage family, run) WARN line for the first relent on *counter*."""
    return (
        f"WARN {stage_label(counter)}: the evidence gate rejected a verdict "
        f"{max_rejections} time(s), then relented -- this stage's output shipped without "
        f"{_reason_text(kinds)}. Count in {counter}_relented. Raise this stage's "
        "rejection limit in the scan config, or review this run's output by hand."
    )


def _unsatisfiable_warning(counter: str, kinds: list[str]) -> str:
    """The once-per-(stage family, run) WARN line for a relent no rejection could have fixed."""
    return (
        f"WARN {stage_label(counter)}: the verdict lacked {_reason_text(kinds)}, but the "
        "tools that would supply it were withdrawn (a spent model-call or tool budget), so "
        "the evidence gate accepted it without rejecting -- this stage's output shipped "
        f"without that evidence. Count in {counter}_relented_unsatisfiable. Raise this "
        "stage's model-call or tool budget in the scan config, or review this run's output "
        "by hand."
    )


def _bound_tools(request: ModelRequest) -> set[str]:
    """Names of the tools bound on *request*."""
    names: set[str] = set()
    for t in getattr(request, "tools", None) or []:
        name = t.get("name") if isinstance(t, dict) else getattr(t, "name", None)
        if isinstance(name, str):
            names.add(name)
    return names


def _todos(state: object) -> list[dict[str, Any]]:
    """The live todo list from agent state, or [] when planning is not in play."""
    try:
        raw = state.get("todos") if hasattr(state, "get") else getattr(state, "todos", None)
    except (AttributeError, TypeError):
        return []
    return [t for t in (raw or []) if isinstance(t, dict)]


def _outstanding(todos: list[dict[str, Any]]) -> list[str]:
    """Contents of every todo not yet completed, in order."""
    return [str(t.get("content", "?")) for t in todos if t.get("status") not in _DONE]


def _nudge(outstanding: list[str], *, planned: bool = False) -> HumanMessage:
    """The turn handed back to the model in place of its premature outcome."""
    if planned:
        return _plan_nudge(outstanding)
    listed = "\n".join(f"  - {c}" for c in outstanding)
    return HumanMessage(content=(
        f"HOLD. Before this outcome can be recorded:\n{listed}\n\n"
        "It is rejected and has not been recorded. Do that now with the tools you have, then "
        "report the outcome again with what you found. Do not resend the same outcome without "
        "new evidence."
    ))


def _plan_nudge(outstanding: list[str]) -> HumanMessage:
    """The hold for a session that keeps a todo plan: finish the plan, then report."""
    listed = "\n".join(f"  - {c}" for c in outstanding)
    return HumanMessage(content=(
        f"HOLD. You tried to report an outcome, but {len(outstanding)} item(s) are outstanding:"
        f"\n{listed}\n\n"
        "That outcome is rejected and has not been recorded. Do the outstanding work now — read "
        "the code each todo names (to the END of the file; continue any paginated Read), load the "
        "skill it calls for, grep for the sibling sites, enumerate the places a missing control "
        "belongs. Then mark each todo completed with `write_todos` and report.\n\n"
        "If a todo genuinely does not apply, mark it completed and say why in your rationale. Do "
        "not resend the same outcome without new evidence."
    ))


def _ran(request: ToolCallRequest, result: ToolMessage | Command[Any]) -> bool:
    """Whether the call executed and read target code: not refused, not a skill file."""
    if isinstance(result, ToolMessage) and getattr(result, "status", None) == "error":
        return False
    args = request.tool_call.get("args") or {}
    path = args.get("file_path") or args.get("path") or ""
    return not (isinstance(path, str) and _SKILL_PATH_MARK in f"/{path.lstrip('/')}")


class EvidenceGate(AgentMiddleware):
    """Reject a structured verdict while any todo is still outstanding."""
    # Must sit INSIDE the session's ModelCallBudget (later in the middleware list): it then sees
    # the final turn as a request whose tools are gone, and accepts instead of re-asking

    def __init__(self, *, max_rejections: int = 3,  # noqa: PLR0913
                 counter: str = "evidence_gate_rejected",
                 required_tools: frozenset[str] = frozenset(),
                 require_tool_call: bool = False,
                 ignored_tools: frozenset[str] = frozenset(),
                 kind: str = "graph", hint: str = _GRAPH_HINT) -> None:
        """Reject premature verdicts up to *max_rejections* times, then relent."""
        super().__init__()
        self._max = max_rejections
        self._counter = counter
        self._required = required_tools
        self._require_tool_call = require_tool_call
        self._ignored = ignored_tools
        self._kind = kind
        self._hint = hint
        self._called: set[str] = set()
        # Every tool name any request offered; a wanted tool seen here but absent now was withdrawn
        self._offered: set[str] = set()
        self._rejected = 0
        self._lock = threading.Lock()

    def wrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], ToolMessage | Command[Any]],
    ) -> ToolMessage | Command[Any]:
        """Execute, then record the tool as used only when it actually ran on target code."""
        result = handler(request)
        if _ran(request, result):
            self._called.add(request.tool_call["name"])
        return result

    async def awrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], Awaitable[ToolMessage | Command[Any]]],
    ) -> ToolMessage | Command[Any]:
        """Async counterpart of :meth:`wrap_tool_call`."""
        result = await handler(request)
        if _ran(request, result):
            self._called.add(request.tool_call["name"])
        return result

    @property
    def name(self) -> str:
        """Per-instance name; langchain asserts middleware names are unique per agent."""
        return f"{self.__class__.__name__}[{self._counter}]"

    @property
    def required_tools(self) -> frozenset[str]:
        """The tools a verdict must be backed by, readable by a non-langchain backend."""
        # For sdk/openai/cli, which lack wrap_model_call; after max_rejections it relents to WARN
        return self._required

    def pending_tools(self) -> frozenset[str]:
        """The required tools while none has been called yet, else an empty set."""
        with self._lock:
            return frozenset() if self._required & self._called else self._required

    def _claim(self) -> bool:
        """Record a rejection, returning whether the gate may still reject."""
        with self._lock:
            if self._rejected >= self._max:
                return False
            self._rejected += 1
            return True

    def note_call(self, name: str) -> None:
        """Record a tool call made OUT OF LOOP, on a route with no ``wrap_tool_call`` seam."""
        # The adapter MUST feed this, or hold_for_verdict refuses every sdk/openai/cli submit
        with self._lock:
            self._called.add(name)

    def note_offered(self, names: Iterable[str]) -> None:
        """Record the tools an OUT-OF-LOOP route binds, so a later absence reads as a withdrawal."""
        with self._lock:
            self._offered |= set(names)

    def hold_for_verdict(self, response: Any = None,  # noqa: ARG002 — never needs content
                         available: frozenset[str] | None = None) -> str | None:
        """The out-of-loop form of the verdict rejection, mirroring ``ToolCallBudget.refusal_for``."""
        # *available* is what the route still binds; without it no tool counts as withdrawn
        if not self._required or (self._required & self._called):
            return None
        if available is not None and self._withdrawn(set(self._required), set(available)):
            self._relent([self._kind], unsatisfiable=True)
            return None
        if not self._claim():
            self._relent([self._kind])
            return None
        COUNTERS.bump(self._counter)
        kind_label = "the graph tools " if self._kind == "graph" else ""
        return (
            "Rejected: you have not called any of " + kind_label + "("
            + _listed(self._required)
            + ") before submitting this outcome. " + self._hint + " Call the ones your "
            "outcome depends on, then resend it with that evidence."
        )

    def _relent(self, kinds: list[str], *, unsatisfiable: bool = False) -> None:
        """Count and warn for a verdict accepted without the evidence *kinds* name."""
        COUNTERS.bump(f"{self._counter}_relented")
        for kind in kinds:
            COUNTERS.bump(f"{self._counter}_relented_missing_{kind}")
        if unsatisfiable:
            COUNTERS.bump(f"{self._counter}_relented_unsatisfiable")
            warn_once(_WARNED_RELENTED, f"{self._counter}:unsatisfiable",
                      _unsatisfiable_warning(self._counter, kinds))
        else:
            warn_once(_WARNED_RELENTED, self._counter,
                      _relent_warning(self._counter, self._max, kinds))

    def _outstanding_items(self, request: ModelRequest) -> list[tuple[str, str, set[str]]]:
        """(kind, nudge text, tools that can satisfy it) for each unmet requirement."""
        items = [("plan", c, {_PLAN_TOOL}) for c in _outstanding(_todos(request.state))]
        if self._required and not (self._required & self._called):
            items.append((self._kind, "you have not called any of "
                          + _listed(self._required) + ". " + self._hint, set(self._required)))
        if self._require_tool_call and not (self._called - self._ignored):
            items.append(("tool_call", "read the code with a tool before you report",
                          self._offered - self._ignored))
        return items

    def _withdrawn(self, satisfiers: set[str], available: set[str]) -> bool:
        """Whether every tool that could satisfy an item was offered earlier and is gone now."""
        # Never offered (a hand-built request, a test) is not evidence of withdrawal
        return bool(satisfiers & self._offered) and not (satisfiers & available)

    def _premature(self, request: ModelRequest, response: ModelResponse) -> list[str]:
        """Items still outstanding when *response* carries an outcome prematurely, else []."""
        items = ([] if getattr(response, "structured_response", None) is None
                 else self._outstanding_items(request))
        if not items:
            return []
        kinds = list(dict.fromkeys(kind for kind, _, _ in items))
        available = _bound_tools(request)
        open_items = [text for _, text, tools in items if not self._withdrawn(tools, available)]
        # Nothing left open: a re-ask cannot succeed with the tools withdrawn, it only burns calls
        if open_items and self._claim():
            COUNTERS.bump(self._counter)
            return open_items
        self._relent(kinds, unsatisfiable=not open_items)
        return []

    def _retry_request(self, request: ModelRequest, outstanding: list[str]) -> ModelRequest:
        """*request* with the hold message appended, worded for a plan when todos remain."""
        # Rejected reply deliberately dropped: Anthropic 400s on a tool_use with no tool_result
        planned = bool(_outstanding(_todos(request.state)))
        return request.override(messages=[*request.messages, _nudge(outstanding, planned=planned)])

    def wrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], ModelResponse],
    ) -> ModelResponse:
        """Call the model, re-asking while it reports a verdict on an unworked plan."""
        self._offered |= _bound_tools(request)
        response = handler(request)
        while (outstanding := self._premature(request, response)):
            request = self._retry_request(request, outstanding)
            response = handler(request)
        return response

    async def awrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], Awaitable[ModelResponse]],
    ) -> ModelResponse:
        """Async counterpart of :meth:`wrap_model_call`."""
        self._offered |= _bound_tools(request)
        response = await handler(request)
        while (outstanding := self._premature(request, response)):
            request = self._retry_request(request, outstanding)
            response = await handler(request)
        return response


def gate_rule(middleware: Iterable[object]) -> str:
    """What a stage's first prompt says of the gates in *middleware*; '' if none requires a tool."""
    gates = (m for m in middleware if isinstance(m, EvidenceGate))
    required = frozenset().union(*(g.required_tools for g in gates))
    if not required:
        return ""
    return (f"Before you send your outcome, call at least one of the graph tools "
            f"({_listed(required)}); an outcome sent first is sent back.")


__all__ = ["EvidenceGate", "gate_rule"]
