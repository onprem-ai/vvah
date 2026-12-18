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

"""Middleware that advertises a session's graph tools ahead of its file tools."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from langchain.agents.middleware.types import AgentMiddleware, ModelCallResult, ModelRequest

from vvaharness.backends.harness.deepagents.exclude_tools import _tool_name


class GraphToolsFirst(AgentMiddleware):
    """List the named tools first in every model request, each group keeping its own order."""

    def __init__(self, first: frozenset[str]) -> None:
        """Lead every request's tool list with the tools named in *first*."""
        super().__init__()
        self._first = first

    def _ordered(self, request: ModelRequest) -> ModelRequest:
        """*request* with the named tools moved to the front, or unchanged when none is present."""
        tools = list(request.tools or [])
        head = [tool for tool in tools if _tool_name(tool) in self._first]
        if not head or tools[:len(head)] == head:
            return request
        rest = [tool for tool in tools if _tool_name(tool) not in self._first]
        return request.override(tools=head + rest)

    def wrap_model_call(
        self, request: ModelRequest, handler: Callable[[ModelRequest], ModelCallResult]
    ) -> ModelCallResult:
        """Call the model with the graph tools listed first."""
        return handler(self._ordered(request))

    async def awrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], Awaitable[ModelCallResult]],
    ) -> ModelCallResult:
        """Async counterpart of :meth:`wrap_model_call`."""
        return await handler(self._ordered(request))


__all__ = ["GraphToolsFirst"]
