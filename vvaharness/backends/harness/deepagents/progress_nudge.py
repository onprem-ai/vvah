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

"""onprem-ai lab delta: a cadence watcher that reminds a working subagent to narrate.

A fixer deep in a read/edit loop emits tool calls and no prose, so a ticket watching
its ASSISTANT_TEXT stream sees nothing to relay and stays silent. A prompt line asking
the agent to self-pace is ignored once it is mid-loop. This middleware is the watcher
instead: every few model calls it injects one HumanMessage asking the agent to state,
in its own words, what it has done and what it will do next, prefixed "PROGRESS: ", then
carry on in the same turn. The agent writes the words; this only sets the cadence. The
line surfaces as assistant text, which the launcher relays verbatim to the ticket.

It never adds a model call (it rides an existing request), never nudges a turn whose
tools have already been withdrawn (the forced-outcome final turn), and stops after a
small cap so a long remediation cannot turn into a wall of updates.
"""

from __future__ import annotations

import threading
from collections.abc import Awaitable, Callable

from langchain.agents.middleware.types import (
    AgentMiddleware,
    ModelCallResult,
    ModelRequest,
)
from langchain_core.messages import HumanMessage

#: First nudge after this many tool-bearing model calls, then one every _EVERY after it.
_FIRST_AT = 2
_EVERY = 4
#: Hard cap on nudges per session, so the ticket gets a readable trail, not a flood.
_MAX_NUDGES = 8


def _nudge() -> HumanMessage:
    """The reminder appended to a working turn so the agent narrates before continuing."""
    return HumanMessage(content=(
        "PROGRESS CHECK (for the human reviewer watching this ticket). Begin your reply "
        "with ONE short line starting exactly \"PROGRESS: \" that says, in your own words, "
        "what you have examined so far and what you will do next. Keep it under 200 "
        "characters, no file contents or lists. Then continue your work as normal in the "
        "same turn. Do not stop or wait for a reply."
    ))


class ProgressNudge(AgentMiddleware):
    """Inject a self-narration reminder on a cadence while a subagent is working."""

    def __init__(self, *, first_at: int = _FIRST_AT, every: int = _EVERY,
                 max_nudges: int = _MAX_NUDGES) -> None:
        super().__init__()
        self._first_at = first_at
        self._every = every
        self._max = max_nudges
        self._calls = 0
        self._nudged = 0
        self._lock = threading.Lock()

    def _should(self, request: ModelRequest) -> bool:
        """True to nudge this turn: it is a working turn and we are at a cadence point."""
        # No regular tools means the outcome-only final turn (ModelCallBudget / ForceVerdictOnly);
        # never nudge there, it would compete with the forced verdict.
        if not getattr(request, "tools", None):
            return False
        with self._lock:
            if self._nudged >= self._max:
                return False
            self._calls += 1
            due = (self._calls == self._first_at
                   or (self._calls > self._first_at
                       and (self._calls - self._first_at) % self._every == 0))
            if due:
                self._nudged += 1
            return due

    def wrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], ModelCallResult],
    ) -> ModelCallResult:
        if not self._should(request):
            return handler(request)
        return handler(request.override(messages=[*request.messages, _nudge()]))

    async def awrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], Awaitable[ModelCallResult]],
    ) -> ModelCallResult:
        if not self._should(request):
            return await handler(request)
        return await handler(request.override(messages=[*request.messages, _nudge()]))


__all__ = ["ProgressNudge"]
