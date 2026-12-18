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

"""Re-ask with the caller's check text, a bounded number of times, while it rejects the outcome."""

from __future__ import annotations

import threading
from collections.abc import Awaitable, Callable
from typing import Any

from langchain.agents.middleware.types import AgentMiddleware, ModelRequest, ModelResponse
from langchain_core.messages import HumanMessage
from pydantic import BaseModel

from vvaharness.util.counters import COUNTERS


def _as_dict(response: Any) -> dict:
    """*response* as a plain mapping: a model's dump, a dict as given, anything else empty."""
    if isinstance(response, BaseModel):
        return response.model_dump()
    return response if isinstance(response, dict) else {}


class OutcomeCheck(AgentMiddleware):
    """Re-ask with the check's text while it rejects the outcome, then relent."""

    def __init__(self, check: Callable[[dict], str | None], *, counter: str,
                 max_rejections: int = 1, stand_down: Callable[[], bool] | None = None) -> None:
        """Hold an outcome *check* rejects, up to *max_rejections* times, unless *stand_down*."""
        super().__init__()
        self._check = check
        self._counter = counter
        self._max = max_rejections
        self._stand_down = stand_down
        self._rejected = 0
        self._lock = threading.Lock()

    @property
    def name(self) -> str:
        """Per-instance name; langchain asserts middleware names are unique per agent."""
        return f"{self.__class__.__name__}[{self._counter}]"

    def _claim(self) -> bool:
        """Record a rejection, returning whether the check may still reject."""
        with self._lock:
            if self._rejected >= self._max:
                return False
            self._rejected += 1
            return True

    def _hold(self, response: Any) -> str | None:
        """The re-ask text for an incomplete *response*, or None to let it through."""
        if response is None:
            return None
        text = self._check(_as_dict(response))
        if not text:
            return None
        if self._stand_down is not None and self._stand_down():
            COUNTERS.bump(f"{self._counter}_stood_down")
            return None
        if not self._claim():
            COUNTERS.bump(f"{self._counter}_relented")
            return None
        COUNTERS.bump(self._counter)
        return text

    def hold_for_verdict(self, response: Any = None,
                         available: frozenset[str] | None = None) -> str | None:  # noqa: ARG002
        """The out-of-loop form, for routes that submit the outcome as a tool call."""
        # *available* is unused: the site check needs no tool, so a withdrawal cannot block it
        return self._hold(response)

    def wrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], ModelResponse],
    ) -> ModelResponse:
        """Call the model, re-asking while the check rejects its outcome."""
        response = handler(request)
        while (text := self._hold(getattr(response, "structured_response", None))):
            request = request.override(messages=[*request.messages, HumanMessage(content=text)])
            response = handler(request)
        return response

    async def awrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], Awaitable[ModelResponse]],
    ) -> ModelResponse:
        """Async counterpart of :meth:`wrap_model_call`."""
        response = await handler(request)
        while (text := self._hold(getattr(response, "structured_response", None))):
            request = request.override(messages=[*request.messages, HumanMessage(content=text)])
            response = await handler(request)
        return response


__all__ = ["OutcomeCheck"]
