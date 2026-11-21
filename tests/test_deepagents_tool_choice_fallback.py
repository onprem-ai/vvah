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


"""The forced tool_choice fallback learns the subagent model that rejected it, not just the parent."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from langchain.agents.structured_output import ToolStrategy
from pydantic import BaseModel

from vvaharness.backends.harness.deepagents import client, tool_choice_rejection
from vvaharness.backends.harness.deepagents.options import (
    model_building,
    response_format,
)
from vvaharness.backends.harness.deepagents.options.forcing import ForcingChatAnthropic
from vvaharness.backends.harness.deepagents.options.response_format import _strategy_for

_GATEWAY_STDERR = (
    "Error code: 400 - {'error': {'code': 400, 'message': 'tool_choice: type \"tool\" and "
    "\"any\" are not supported for this model.', 'param': None, 'type': "
    "'invalid_request_error'}}")


class _Report(BaseModel):
    verdict: str


@pytest.fixture
def learned(monkeypatch):
    """A private copy of the learned set, seeded as shipped, restored afterwards."""
    fresh = set(tool_choice_rejection.KNOWN_UNSUPPORTED)
    monkeypatch.setattr(tool_choice_rejection, "UNSUPPORTED_MODELS", fresh)
    for module in (model_building, client):
        monkeypatch.setattr(module, "_FORCED_TOOL_CHOICE_UNSUPPORTED_MODELS", fresh)
    monkeypatch.setattr(response_format, "_FORCED_TOOL_CHOICE_UNSUPPORTED_MODELS", fresh)
    return fresh


def _options(parent: str, *personas: str | None, provider: str | None = "anthropic"):
    agents = {f"p{i}": SimpleNamespace(model=m) for i, m in enumerate(personas)}
    return SimpleNamespace(model=parent, model_provider=provider, agents=agents)


def _rejection() -> Exception:
    exc = RuntimeError("DeepAgents stream failed")
    exc.stderr = _GATEWAY_STDERR  # type: ignore[attr-defined]
    return exc


def _bound_choice(model_id: str) -> object:
    """The tool_choice *model_id* binds when langchain's ToolStrategy asks for "any"."""
    chat = ForcingChatAnthropic(model=model_id, api_key="test-key")
    return chat.bind_tools([_Report], tool_choice="any").kwargs.get("tool_choice")


def test_known_rejecting_model_keeps_the_outcome_tool_but_is_never_forced(learned):
    """A bare schema would become output_config.format, which the gateway can hold for minutes."""
    assert "claude-opus-5-5" in learned
    for model_id in ("claude-opus-5-5", "claude-opus-5"):
        assert isinstance(_strategy_for(_Report, model_id, "anthropic"), ToolStrategy)
    assert _bound_choice("claude-opus-5-5") is None
    assert _bound_choice("claude-opus-5") == {"type": "any"}


def test_a_rejection_learned_mid_run_unforces_the_next_bind(learned):
    learned.discard("claude-opus-5-5")
    assert _bound_choice("claude-opus-5-5") == {"type": "any"}
    tool_choice_rejection.learn_tool_choice_unsupported("claude-opus-5-5")
    assert _bound_choice("claude-opus-5-5") is None


def test_non_anthropic_routes_keep_the_bare_schema(learned):
    assert _strategy_for(_Report, "gpt-5.5", "openai") is _Report


def test_candidates_cover_every_subagent_model_and_skip_learned_or_non_anthropic(learned):
    learned.discard("claude-opus-5-5")
    options = _options("claude-opus-5", "claude-opus-5-5", None, "claude-opus-5-5")
    assert client._forcing_candidates(options) == ("claude-opus-5", "claude-opus-5-5")

    learned.add("claude-opus-5-5")
    assert client._forcing_candidates(options) == ("claude-opus-5",)
    assert client._forcing_candidates(_options("gpt-5.5", "gpt-5.5", provider="openai")) == ()


def test_gateway_rejection_text_is_recognised():
    assert tool_choice_rejection.is_tool_choice_unsupported_rejection(_rejection())


def test_a_subagent_rejection_learns_the_subagent_model_and_retries_once(learned):
    """S11's orchestrator accepts forcing; its personas' model does not."""
    learned.discard("claude-opus-5-5")
    options = _options("claude-opus-5", "claude-opus-5-5", "claude-opus-5-5")
    retries = []

    class FakeHarness:
        async def run_oneshot(self, prompt, opts):
            retries.append(opts)
            return "retried"

    result = asyncio.run(client._recover_oneshot_exception(
        FakeHarness(), "p", options, None, _rejection()))  # type: ignore[arg-type]

    assert result == "retried"
    assert len(retries) == 1
    assert "claude-opus-5-5" in learned
    # Bounded: nothing is left to force, so a second rejection cannot loop.
    assert client._forcing_candidates(options) == ()


def _rejection_naming(model: str) -> Exception:
    """The 400 as anthropic raises it: the httpx request body still names the model sent."""
    exc = _rejection()
    exc.request = SimpleNamespace(  # type: ignore[attr-defined]
        content=f'{{"model": "{model}", "tool_choice": {{"type": "any"}}}}'.encode())
    return exc


def test_the_rejecting_model_is_read_from_the_request_and_learned_alone(learned):
    """A persona's 400 must not also demote the orchestrator, which accepts forcing."""
    learned.discard("claude-opus-5-5")
    options = _options("claude-opus-5", "claude-opus-5-5")
    assert tool_choice_rejection.rejected_model(_rejection_naming("claude-opus-5-5")) == (
        "claude-opus-5-5")
    assert client._rejecting_models(_rejection_naming("claude-opus-5-5"), options) == (
        "claude-opus-5-5",)
    # Unknown or missing request model: every candidate is learned, as before
    assert client._rejecting_models(_rejection(), options) == (
        "claude-opus-5", "claude-opus-5-5")
    assert client._rejecting_models(RuntimeError("other"), options) == ()
