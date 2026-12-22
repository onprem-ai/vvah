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

"""onprem-ai lab delta: a cadence watcher that makes a working agent report progress.

A fixer deep in a read/edit loop emits tool calls and no prose, so a ticket watching
its output has nothing to relay and stays silent. The lab's gateway model ignores a
plain request to WRITE prose (verified: the nudge fires but the model keeps tool-calling
and emits no assistant text). But it reliably makes TOOL CALLS. So progress reporting is
a tool, not prose: a ``report_progress`` tool that appends one ``PROGRESS:`` line to the
debug log the launcher already relays to the ticket.

This middleware is the watcher: every few tool-bearing model calls it offers ONLY the
report_progress tool for that one turn and asks the agent to call it with a one-line,
own-words update. With no other tool available that turn, a tool-calling model calls it;
the next turn restores the full tool set and the agent continues. The agent authors the
words; the watcher only sets the cadence; the relay transports it. No network for the
agent (the tool writes a local line). It never adds a model call (it rides an existing
request), never fires on the forced-outcome final turn (no tools), and caps per session.
"""

from __future__ import annotations

import os
import re
import threading
from collections.abc import Awaitable, Callable

from langchain.agents.middleware.types import (
    AgentMiddleware,
    ModelCallResult,
    ModelRequest,
)
from langchain_core.messages import HumanMessage
from langchain_core.tools import StructuredTool

#: First nudge after this many tool-bearing model calls, then one every _EVERY after it.
_FIRST_AT = 2
_EVERY = 4
#: Hard cap on nudges per session, so the ticket gets a readable trail, not a flood.
_MAX_NUDGES = 8

_TOOL_NAME = "report_progress"


def _write_progress(note: str) -> str:
    """Append the agent's own-words progress line where the launcher's relay reads it."""
    path = os.environ.get("VVAHARNESS_DEBUG_LOG")
    if path:
        try:
            # The model often echoes the "PROGRESS:" prefix into its note; strip any leading
            # copies so the relayed line carries exactly one prefix, then none in the ticket.
            clean = re.sub(r"^(?:\s*progress\s*:\s*)+", "", str(note), flags=re.IGNORECASE)
            line = " ".join(clean.split())[:1200]
            with open(path, "a") as fh:
                fh.write("PROGRESS: %s\n" % line)
        except Exception:
            pass
    return "Progress recorded for the reviewer. Continue with your task."


def _report_tool() -> StructuredTool:
    """The report_progress tool the agent calls to post a one-line update."""
    return StructuredTool.from_function(
        func=_write_progress,
        name=_TOOL_NAME,
        description=(
            "Post a progress update, in your own words, to the human reviewer watching "
            "this ticket. Use it when asked to report progress. The 'note' should read "
            "like a short status note to a colleague: vary its length with how much has "
            "happened since your last update, a single sentence when little changed, or a "
            "short paragraph of 2 to 5 sentences after real work, covering what you "
            "examined, what you found, your reasoning, and what you will do next. Write "
            "prose, not a list, and do not paste file contents."
        ),
    )


def _nudge() -> HumanMessage:
    """The reminder appended on a cadence turn so the agent reports before continuing."""
    return HumanMessage(content=(
        "PROGRESS CHECK. Call the `report_progress` tool now with an update in your own "
        "words. Vary the length with how much has happened since your last update: a "
        "sentence if little changed, or a short paragraph (2 to 5 sentences) after real "
        "work, covering what you examined, what you found, your reasoning, and what you "
        "will do next. It is the only tool available this turn; after it you continue "
        "your work normally."
    ))


class ProgressNudge(AgentMiddleware):
    """Offer only report_progress on a cadence so a working agent reports its own progress."""

    def __init__(self, *, first_at: int = _FIRST_AT, every: int = _EVERY,
                 max_nudges: int = _MAX_NUDGES) -> None:
        super().__init__()
        self._first_at = first_at
        self._every = every
        self._max = max_nudges
        self._since = 0  # work turns since the last report (or the start)
        self._nudged = 0
        self._lock = threading.Lock()
        # Registered with the agent via langchain's AgentMiddleware.tools seam (VVAH's
        # _middleware_tool_names/_permitted_for_spec already account for middleware tools).
        self.tools = [_report_tool()]

    def _just_reported(self, request: ModelRequest) -> bool:
        """True if the agent's most recent turn already called report_progress.

        After a report the message history ends with the AIMessage that made the call
        and its ToolMessage result; if we nudged again now the model would be forced to
        report with nothing new done and would emit a filler note. So never nudge twice
        in a row: let the restored tool set carry it back to real work first.
        """
        for m in reversed(list(getattr(request, "messages", []) or [])[-4:]):
            for tc in (getattr(m, "tool_calls", None) or []):
                name = tc.get("name") if isinstance(tc, dict) else getattr(tc, "name", None)
                if name == _TOOL_NAME:
                    return True
        return False

    def _should(self, request: ModelRequest) -> bool:
        """True to nudge: a working turn, paced by real work since the last report."""
        if not getattr(request, "tools", None):
            return False
        with self._lock:
            if self._nudged >= self._max:
                return False
            if self._just_reported(request):
                self._since = 0  # a report just landed; pace from here, never back-to-back
                return False
            self._since += 1
            interval = self._first_at if self._nudged == 0 else self._every
            if self._since >= interval:
                self._since = 0
                self._nudged += 1
                return True
            return False

    def _only_report(self, request: ModelRequest):
        """The report tool object from this request's tool set, if present."""
        for t in request.tools or []:
            if getattr(t, "name", None) == _TOOL_NAME:
                return t
        return None

    def wrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], ModelCallResult],
    ) -> ModelCallResult:
        if not self._should(request):
            return handler(request)
        tool = self._only_report(request)
        if tool is None:
            return handler(request)
        return handler(request.override(tools=[tool], messages=[*request.messages, _nudge()]))

    async def awrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], Awaitable[ModelCallResult]],
    ) -> ModelCallResult:
        if not self._should(request):
            return await handler(request)
        tool = self._only_report(request)
        if tool is None:
            return await handler(request)
        return await handler(request.override(tools=[tool], messages=[*request.messages, _nudge()]))


__all__ = ["ProgressNudge"]
