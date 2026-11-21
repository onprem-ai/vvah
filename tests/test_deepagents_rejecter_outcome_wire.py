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

"""What the deepagents Anthropic arm puts on the wire for the S4/S6 outcome, per model.

The real one-shot graph and ChatAnthropic run against a recording HTTP transport. A model that
rejects a forced tool_choice must still get its outcome as a tool, on auto, and never as
``output_config.format``: the gateway compiles that schema before answering and has held the
S6 shape for minutes.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import anthropic
import httpx2
import pytest
from fixtures.deepagents_scaffolding import oneshot_options, patch_models
from langchain_core.messages import HumanMessage
from pydantic import BaseModel

from vvaharness.backends.harness.deepagents import (
    force_verdict_only,
    tool_choice_rejection,
)
from vvaharness.backends.harness.deepagents.options import (
    build_oneshot_options,
    model_building,
    response_format,
)
from vvaharness.backends.harness.deepagents.options.forcing import ForcingChatAnthropic
from vvaharness.pipeline.stages.s4.outcomes import InvestigationOutcomes
from vvaharness.pipeline.stages.s6.outcomes import VerificationOutcomes

_REJECTERS = ("claude-opus-5-5", "claude-sonnet-5-5", "claude-fable-5-1", "claude-mythos-5-1")
_FORCEABLE = "claude-opus-4-7"


def _message(model: str, content: list[dict], stop_reason: str) -> dict:
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": model,
            "content": content, "stop_reason": stop_reason, "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1}}


def _outcome_call(model: str, schema: type[BaseModel]) -> dict:
    return _message(model, [{"type": "tool_use", "id": "toolu_1", "name": schema.__name__,
                             "input": {"outcomes": []}}], "tool_use")


def _prose(model: str) -> dict:
    return _message(model, [{"type": "text", "text": "All findings judged."}], "end_turn")


def _recording_model(model_id: str, replies: list[dict]) -> tuple[ForcingChatAnthropic, list]:
    """A real ForcingChatAnthropic whose HTTP calls are recorded and answered from *replies*."""
    sent: list[dict] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        sent.append(json.loads(request.content))
        # Out of script: end the turn in prose, so a shape assertion fails rather than the client
        return httpx2.Response(200, json=replies.pop(0) if replies else _prose(model_id))

    chat = ForcingChatAnthropic(model=model_id, api_key="test-key")
    chat.__dict__["_client"] = anthropic.Client(
        api_key="test-key", base_url="http://gateway.test", max_retries=0, timeout=30,
        http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(handle)))
    return chat, sent


def _run(monkeypatch, tmp_path: Path, model_id: str, schema: type[BaseModel],
         replies: list[dict]) -> tuple[dict, list[dict]]:
    chat, sent = _recording_model(model_id, replies)
    patch_models(monkeypatch, chat)
    options = dataclasses.replace(oneshot_options(tmp_path), model=model_id,
                                  model_provider="anthropic", response_model=schema)
    compiled = build_oneshot_options(options)
    state = compiled.graph.invoke({"messages": [HumanMessage(content="Verify.")]},
                                  config=compiled.config)
    return state, sent


@pytest.fixture
def seeded(monkeypatch):
    """The shipped rejecter set, private to the test."""
    fresh = set(tool_choice_rejection.KNOWN_UNSUPPORTED)
    monkeypatch.setattr(tool_choice_rejection, "UNSUPPORTED_MODELS", fresh)
    monkeypatch.setattr(force_verdict_only, "UNSUPPORTED_MODELS", fresh)
    monkeypatch.setattr(model_building, "_FORCED_TOOL_CHOICE_UNSUPPORTED_MODELS", fresh)
    monkeypatch.setattr(response_format, "_FORCED_TOOL_CHOICE_UNSUPPORTED_MODELS", fresh)
    return fresh


def _system_text(payload: dict) -> str:
    system = payload.get("system") or ""
    return system if isinstance(system, str) else " ".join(b.get("text", "") for b in system)


@pytest.mark.parametrize("rejecter", _REJECTERS)
@pytest.mark.parametrize("schema", [VerificationOutcomes, InvestigationOutcomes])
def test_a_rejecter_sends_the_outcome_as_an_auto_tool_never_output_config(
        monkeypatch, tmp_path, seeded, schema, rejecter):
    assert rejecter in seeded
    state, sent = _run(monkeypatch, tmp_path, rejecter, schema,
                       [_outcome_call(rejecter, schema)])
    payload = sent[0]
    assert "output_config" not in payload
    assert payload.get("tool_choice", {"type": "auto"}) == {"type": "auto"}
    assert schema.__name__ in [t["name"] for t in payload.get("tools", [])]
    assert schema.__name__ in _system_text(payload)
    assert len(sent) == 1
    assert isinstance(state["structured_response"], schema)


@pytest.mark.parametrize("schema", [VerificationOutcomes, InvestigationOutcomes])
def test_a_forceable_model_is_still_forced_with_one_call(monkeypatch, tmp_path, seeded, schema):
    state, sent = _run(monkeypatch, tmp_path, _FORCEABLE, schema,
                       [_outcome_call(_FORCEABLE, schema)])
    payload = sent[0]
    assert len(sent) == 1
    assert "output_config" not in payload
    assert payload["tool_choice"] == {"type": "any"}
    assert schema.__name__ not in _system_text(payload)
    assert isinstance(state["structured_response"], schema)


@pytest.mark.parametrize("rejecter", _REJECTERS)
def test_a_rejecter_that_answers_in_prose_is_asked_once_more_for_the_outcome(
        monkeypatch, tmp_path, seeded, rejecter):
    state, sent = _run(monkeypatch, tmp_path, rejecter, VerificationOutcomes,
                       [_prose(rejecter), _outcome_call(rejecter, VerificationOutcomes)])
    assert len(sent) == 2
    assert all("output_config" not in p for p in sent)
    assert all(p.get("tool_choice", {"type": "auto"}) == {"type": "auto"} for p in sent)
    assert "VerificationOutcomes" in json.dumps(sent[1]["messages"][-1])
    assert isinstance(state["structured_response"], VerificationOutcomes)
