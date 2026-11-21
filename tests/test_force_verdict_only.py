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

"""Unit tests for ForceVerdictOnly, by direct invocation, plus its S10/S11 wiring."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from langchain.agents.middleware.types import ModelRequest, ModelResponse
from langchain.agents.structured_output import ToolStrategy
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import tool
from pydantic import BaseModel

from vvaharness.backends.harness.deepagents import (
    force_verdict_only,
    tool_choice_rejection,
)
from vvaharness.backends.harness.deepagents.force_verdict_only import (
    FORCED_VERDICT_COUNTER,
    ForceVerdictOnly,
)
from vvaharness.backends.harness.deepagents.options.forcing import ForcingChatAnthropic
from vvaharness.backends.harness.deepagents.options.subagents import _spec_middleware
from vvaharness.util.counters import COUNTERS


class Verdict(BaseModel):
    """The structured outcome."""

    verdict: str


@tool
def read_file(file_path: str) -> str:
    """A regular tool the session works with."""
    return file_path


_MODEL = ForcingChatAnthropic(model="claude-test", api_key="test-key")


def _request(response_format: object = None, tools: list | None = None,
             model: object = _MODEL) -> ModelRequest:
    if response_format is None:
        response_format = ToolStrategy(schema=Verdict)
    return ModelRequest(
        model=model, messages=[HumanMessage(content="go")], system_message=None,
        tool_choice=None, tools=[read_file] if tools is None else tools, state={},
        runtime=None, response_format=response_format,
    )


class _Recorder:
    """A handler that records each request and replays the queued replies."""

    def __init__(self, *replies: AIMessage) -> None:
        self.requests: list[ModelRequest] = []
        self._replies = list(replies)

    def __call__(self, request: ModelRequest) -> ModelResponse:
        self.requests.append(request)
        return ModelResponse(result=[self._replies.pop(0)])


def _tool_call(name: str) -> AIMessage:
    return AIMessage(content="", tool_calls=[{"name": name, "args": {}, "id": "c1"}])


def _forced_choice(model: ForcingChatAnthropic) -> object:
    """The tool_choice *model* binds when langchain's ToolStrategy asks for "any"."""
    return model.bind_tools([read_file, Verdict], tool_choice="any").kwargs.get("tool_choice")


def test_the_auto_copy_binds_auto_and_the_original_still_forces():
    auto = ForceVerdictOnly()._auto_model(_MODEL)
    assert _forced_choice(auto) is None
    assert _forced_choice(_MODEL) == {"type": "any"}
    assert ForceVerdictOnly()._auto_model(_MODEL) is not _MODEL


def test_a_working_call_keeps_the_outcome_tool_offered_on_auto():
    """Same ToolStrategy (so langchain still parses an outcome call), on the auto copy."""
    handler = _Recorder(_tool_call("Verdict"))
    request = _request()
    out = ForceVerdictOnly().wrap_model_call(request, handler)
    assert len(handler.requests) == 1
    sent = handler.requests[0]
    assert sent.response_format is request.response_format
    assert sent.tools == request.tools
    assert sent.model.force_tool_choice is False
    assert out.result[0].tool_calls[0]["name"] == "Verdict"


def test_a_call_that_ends_the_session_is_reissued_with_only_the_forced_outcome():
    """A reply with no tool call is the model stopping; the outcome must still be forced."""
    before = COUNTERS.get(FORCED_VERDICT_COUNTER)
    done = AIMessage(content="The fix holds; verdict Fixed.")
    handler = _Recorder(done, _tool_call("Verdict"))
    request = _request()
    out = ForceVerdictOnly().wrap_model_call(request, handler)
    assert len(handler.requests) == 2
    forced = handler.requests[1]
    assert forced.model is _MODEL
    assert forced.response_format is request.response_format
    assert forced.tools == []
    assert forced.messages[-2] is done
    assert "`Verdict`" in forced.messages[-1].content
    assert out.result[0].tool_calls[0]["name"] == "Verdict"
    assert COUNTERS.get(FORCED_VERDICT_COUNTER) == before + 1


def test_the_budget_final_turn_unforced_formats_and_other_models_pass_straight_through():
    """No regular tools, a bare schema, or a model without the auto switch: passed through."""
    for request in (_request(tools=[]), _request(response_format=Verdict),
                    _request(model=SimpleNamespace())):
        handler = _Recorder(AIMessage(content="x"))
        ForceVerdictOnly().wrap_model_call(request, handler)
        assert handler.requests == [request]


def test_async_matches_sync():
    async def handler(request: ModelRequest) -> ModelResponse:
        sync.requests.append(request)
        return ModelResponse(result=[sync._replies.pop(0)])

    sync = _Recorder(AIMessage(content="done"), _tool_call("Verdict"))
    asyncio.run(ForceVerdictOnly().awrap_model_call(_request(), handler))
    assert [r.model.force_tool_choice for r in sync.requests] == [False, True]
    assert sync.requests[1].tools == []


def test_subagent_specs_get_the_full_middleware_only_when_the_session_opts_in():
    """Otherwise a spec with an outcome gets one that acts only for a forcing rejecter."""
    for opted_in in (False, True):
        options = SimpleNamespace(force_verdict_only=opted_in)
        stack = _spec_middleware(("read_file",), [read_file], options, has_outcome=True)
        [ours] = [m for m in stack if isinstance(m, ForceVerdictOnly)]
        assert ours._unforceable_only is not opted_in
        stack = _spec_middleware(("read_file",), [read_file], options)
        assert any(isinstance(m, ForceVerdictOnly) for m in stack) is opted_in


def test_unforceable_only_passes_a_forceable_model_straight_through(monkeypatch):
    _learned_set(monkeypatch)
    for request in (_request(), _request(tools=[])):
        handler = _Recorder(AIMessage(content="x"))
        ForceVerdictOnly(unforceable_only=True).wrap_model_call(request, handler)
        assert handler.requests == [request]


def test_unforceable_only_reasks_a_rejecter_that_stops_on_prose(monkeypatch):
    _learned_set(monkeypatch).add("claude-test")
    handler = _Recorder(AIMessage(content="done"), _tool_call("Verdict"))
    out = ForceVerdictOnly(unforceable_only=True).wrap_model_call(_request(), handler)
    assert [r.model.force_tool_choice for r in handler.requests] == [False, False]
    assert handler.requests[1].tools == []
    assert out.result[0].tool_calls[0]["name"] == "Verdict"


def test_a_rejecter_outcome_only_call_is_reasked_up_to_the_cap_on_prose(monkeypatch):
    """No regular tools (a one-shot, or the budget's final turn): auto cannot force, so ask again."""
    _learned_set(monkeypatch).add("claude-test")
    for prose_replies in (1, 2):
        replies = [AIMessage(content="done")] * prose_replies + [_tool_call("Verdict")]
        handler = _Recorder(*replies)
        before = COUNTERS.get(force_verdict_only.DECLINED_AFTER_REASKS_COUNTER)
        out = ForceVerdictOnly(unforceable_only=True).wrap_model_call(
            _request(tools=[]), handler)
        assert len(handler.requests) == 1 + prose_replies
        assert all(r.model.force_tool_choice is False for r in handler.requests)
        assert "`Verdict`" in handler.requests[-1].messages[-1].content
        assert out.result[0].tool_calls[0]["name"] == "Verdict"
        assert COUNTERS.get(force_verdict_only.DECLINED_AFTER_REASKS_COUNTER) == before


def test_a_rejecter_still_ends_the_session_past_the_reask_cap_instead_of_looping(monkeypatch):
    """Bounded: exhausting every re-ask ends the session rather than looping forever."""
    _learned_set(monkeypatch).add("claude-test")
    before = COUNTERS.get(force_verdict_only.DECLINED_AFTER_REASKS_COUNTER)
    # One more prose reply than the cap tolerates; the trailing tool call is never reached
    replies = [AIMessage(content="done")] * (force_verdict_only._MAX_OUTCOME_REASKS + 1)
    handler = _Recorder(*replies, *[_tool_call("Verdict")])
    out = ForceVerdictOnly(unforceable_only=True).wrap_model_call(_request(tools=[]), handler)
    assert len(handler.requests) == force_verdict_only._MAX_OUTCOME_REASKS + 1
    assert not out.result[0].tool_calls
    assert "last chance" in handler.requests[-1].messages[-1].content
    assert COUNTERS.get(force_verdict_only.DECLINED_AFTER_REASKS_COUNTER) == before + 1


class _Rejection(Exception):
    """The gateway's 400 for a forced tool_choice, shaped like anthropic's BadRequestError."""

    status_code = 400
    message = 'tool_choice: type "tool" and "any" are not supported for this model.'


def _rejecting(*replies: AIMessage) -> _Recorder:
    """A recorder whose forced calls raise the 400 and whose auto calls reply."""
    class _Handler(_Recorder):
        def __call__(self, request: ModelRequest) -> ModelResponse:
            if request.model.force_tool_choice:
                self.requests.append(request)
                raise _Rejection(_Rejection.message)
            return super().__call__(request)
    return _Handler(*replies)


def _learned_set(monkeypatch) -> set[str]:
    fresh: set[str] = set()
    monkeypatch.setattr(tool_choice_rejection, "UNSUPPORTED_MODELS", fresh)
    monkeypatch.setattr(force_verdict_only, "UNSUPPORTED_MODELS", fresh)
    return fresh


def test_a_rejected_forced_outcome_is_learned_and_reissued_on_auto_in_session(monkeypatch):
    """No whole-session re-run: the outcome call alone goes again, unforced, outcome-only."""
    learned = _learned_set(monkeypatch)
    handler = _rejecting(AIMessage(content="done"), _tool_call("Verdict"))
    out = ForceVerdictOnly().wrap_model_call(_request(), handler)
    assert [r.model.force_tool_choice for r in handler.requests] == [False, True, False]
    assert handler.requests[-1].tools == []
    assert out.result[0].tool_calls[0]["name"] == "Verdict"
    assert learned == {"claude-test"}


def test_a_learned_model_is_never_sent_the_forced_call(monkeypatch):
    _learned_set(monkeypatch).add("claude-test")
    handler = _rejecting(AIMessage(content="done"), _tool_call("Verdict"))
    ForceVerdictOnly().wrap_model_call(_request(), handler)
    assert [r.model.force_tool_choice for r in handler.requests] == [False, False]


def test_the_budget_final_turn_also_falls_back_when_forcing_is_rejected(monkeypatch):
    _learned_set(monkeypatch)
    handler = _rejecting(_tool_call("Verdict"))
    asyncio.run(_async_call(ForceVerdictOnly(), _request(tools=[]), handler))
    assert [r.model.force_tool_choice for r in handler.requests] == [True, False]
    assert handler.requests[-1].tools == []


def test_any_other_error_on_the_forced_call_propagates(monkeypatch):
    learned = _learned_set(monkeypatch)

    def handler(request: ModelRequest) -> ModelResponse:
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        ForceVerdictOnly().wrap_model_call(_request(tools=[]), handler)
    assert learned == set()


async def _async_call(middleware: ForceVerdictOnly, request: ModelRequest,
                      handler: _Recorder) -> object:
    async def ahandler(req: ModelRequest) -> ModelResponse:
        return handler(req)
    return await middleware.awrap_model_call(request, ahandler)
