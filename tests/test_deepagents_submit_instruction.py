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

"""via:deepagents' counterpart to the sdk fix: langchain-anthropic drops a forced
``tool_choice`` under thinking on every effort-bearing Anthropic call, silently and
with no exception. ``_create_agent`` now appends a submit instruction naming the
``ToolStrategy``'s own tool (not sdk's shared ``RESPONSE_MODEL_TOOL_NAME``) whenever
that drop will happen, so the model still knows to call the tool despite not being
forced to.
"""

from __future__ import annotations

import types

from langchain.agents.structured_output import ToolStrategy
from pydantic import BaseModel

from vvaharness.backends.harness.deepagents.options import graph_builder as gb
from vvaharness.backends.harness.deepagents.options.forcing import ForcingChatAnthropic
from vvaharness.util.counters import COUNTERS


class _Verdict(BaseModel):
    verdict: str


def _stub_model(thinking: dict | None):
    return types.SimpleNamespace(thinking=thinking)


def _spy_create(monkeypatch, sink: dict, *, thinking: dict | None) -> None:
    def spy(**kwargs):
        sink["kwargs"] = kwargs
        return object()

    monkeypatch.setattr(gb, "create_deep_agent", spy)
    monkeypatch.setattr(gb, "build_model_cached", lambda *a, **k: _stub_model(thinking))  # noqa: ARG005


def _build(response_model, response_format):
    return gb._create_agent(
        model_id="claude-test",
        env={},
        system_prompt="sys",
        tools=[],
        name="t",
        skills=None,
        permissions=[],
        response_model=response_model,
        response_format=response_format,
    )


def test_adaptive_thinking_plus_tool_strategy_gets_the_submit_instruction(monkeypatch):
    sink: dict = {}
    _spy_create(monkeypatch, sink, thinking={"type": "adaptive"})
    before = COUNTERS.get("deepagents_tool_choice_dropped", 0)

    _build(_Verdict, ToolStrategy(schema=_Verdict))

    system_prompt = sink["kwargs"]["system_prompt"]
    assert "sys" in system_prompt
    assert "`_Verdict`" in system_prompt
    assert "`emit_structured_response`" not in system_prompt
    assert COUNTERS.get("deepagents_tool_choice_dropped", 0) == before + 1


def test_manual_thinking_also_gets_the_submit_instruction(monkeypatch):
    """langchain-anthropic drops forcing for `enabled` thinking too, not just `adaptive`."""
    sink: dict = {}
    _spy_create(monkeypatch, sink, thinking={"type": "enabled"})

    _build(_Verdict, ToolStrategy(schema=_Verdict))

    assert "`_Verdict`" in sink["kwargs"]["system_prompt"]


def test_no_thinking_leaves_the_prompt_unchanged(monkeypatch):
    sink: dict = {}
    _spy_create(monkeypatch, sink, thinking=None)
    before = COUNTERS.get("deepagents_tool_choice_dropped", 0)

    _build(_Verdict, ToolStrategy(schema=_Verdict))

    assert sink["kwargs"]["system_prompt"] == "sys"
    assert COUNTERS.get("deepagents_tool_choice_dropped", 0) == before


def test_no_response_model_leaves_the_prompt_unchanged(monkeypatch):
    sink: dict = {}
    _spy_create(monkeypatch, sink, thinking={"type": "adaptive"})

    _build(None, ToolStrategy(schema=_Verdict))

    assert sink["kwargs"]["system_prompt"] == "sys"


def test_a_bare_schema_openai_shape_leaves_the_prompt_unchanged(monkeypatch):
    """Non-Anthropic routes get the bare class from `_strategy_for`, not a `ToolStrategy`."""
    sink: dict = {}
    _spy_create(monkeypatch, sink, thinking={"type": "adaptive"})

    _build(_Verdict, _Verdict)

    assert sink["kwargs"]["system_prompt"] == "sys"


def test_a_model_with_no_thinking_attribute_leaves_the_prompt_unchanged(monkeypatch):
    """A non-Anthropic chat model (e.g. ChatOpenAI) has no `.thinking` at all."""
    sink: dict = {}

    def spy(**kwargs):
        sink["kwargs"] = kwargs
        return object()

    monkeypatch.setattr(gb, "create_deep_agent", spy)
    monkeypatch.setattr(gb, "build_model_cached", lambda *a, **k: object())  # noqa: ARG005

    _build(_Verdict, ToolStrategy(schema=_Verdict))

    assert sink["kwargs"]["system_prompt"] == "sys"


_TOOL = [{"name": "t", "description": "d", "input_schema": {"type": "object", "properties": {}}}]


def test_plain_chat_anthropic_drops_forced_tool_choice_under_adaptive_thinking():
    """The real upstream class drops forced tool_choice; if not, ForcingChatAnthropic is moot."""
    from langchain_anthropic import ChatAnthropic

    chat = ChatAnthropic(model="claude-test", api_key="sk-ant-test-key", thinking={"type": "adaptive"})
    assert "tool_choice" not in chat.bind_tools(_TOOL, tool_choice="any").kwargs


def test_the_tool_choice_drop_warns_once_on_the_console(monkeypatch, capsys):
    """sdk already prints a console WARN when its own forcing is dropped; deepagents must too."""
    from vvaharness.backends.harness.deepagents.options import response_format as rf
    rf._WARNED_DROPS.clear()
    sink: dict = {}
    _spy_create(monkeypatch, sink, thinking={"type": "adaptive"})

    _build(_Verdict, ToolStrategy(schema=_Verdict))
    err = capsys.readouterr().err
    assert err.count("WARN [deepagents]:") == 1
    assert "forced tool_choice" in err

    sink.clear()
    _build(_Verdict, ToolStrategy(schema=_Verdict))
    assert capsys.readouterr().err == ""


def test_the_harness_model_keeps_forced_tool_choice_under_adaptive_thinking():
    """build_model returns ForcingChatAnthropic, which restores the forcing."""
    from vvaharness.backends.harness.deepagents.options.forcing import ForcingChatAnthropic
    from vvaharness.backends.harness.deepagents.options.model_building import build_model

    chat = build_model("claude-test", {"ANTHROPIC_API_KEY": "sk-ant-test-key"},
                       "anthropic", effort="high")
    assert isinstance(chat, ForcingChatAnthropic)
    assert chat.thinking == {"type": "adaptive"}
    assert chat.bind_tools(_TOOL, tool_choice="any").kwargs["tool_choice"] == {"type": "any"}


def _spy_create_with(monkeypatch, sink: dict, model: object) -> None:
    def spy(**kwargs):
        sink["kwargs"] = kwargs
        return object()

    monkeypatch.setattr(gb, "create_deep_agent", spy)
    monkeypatch.setattr(gb, "build_model_cached", lambda *a, **k: model)


def _harness_model(model_id: str, thinking_type: str) -> ForcingChatAnthropic:
    return ForcingChatAnthropic(model_name=model_id, api_key="sk-ant-test-key",  # type: ignore[arg-type]
                                timeout=None, stop=None, thinking={"type": thinking_type})


def test_restored_adaptive_forcing_keeps_the_prompt_but_is_not_reported_as_dropped(
        monkeypatch, capsys):
    """ForcingChatAnthropic re-forces under adaptive thinking: no drop to warn about or count."""
    from vvaharness.backends.harness.deepagents.options import response_format as rf
    rf._WARNED_DROPS.clear()
    sink: dict = {}
    _spy_create_with(monkeypatch, sink, _harness_model("claude-test", "adaptive"))
    before = COUNTERS.get("deepagents_tool_choice_dropped", 0)

    _build(_Verdict, ToolStrategy(schema=_Verdict))

    assert "`_Verdict`" in sink["kwargs"]["system_prompt"]
    assert COUNTERS.get("deepagents_tool_choice_dropped", 0) == before
    assert "WARN [deepagents]" not in capsys.readouterr().err


def test_a_real_drop_warns_with_its_thinking_type_and_promises_no_gate(monkeypatch, capsys):
    from vvaharness.backends.harness.deepagents.options import response_format as rf
    rf._WARNED_DROPS.clear()
    sink: dict = {}
    _spy_create_with(monkeypatch, sink, _harness_model("claude-test", "enabled"))
    before = COUNTERS.get("deepagents_tool_choice_dropped", 0)

    _build(_Verdict, ToolStrategy(schema=_Verdict))

    err = capsys.readouterr().err
    assert "`enabled` thinking" in err
    assert "evidence or plan gate" not in err
    assert "nothing forces it" in err
    assert COUNTERS.get("deepagents_tool_choice_dropped", 0) == before + 1


def test_a_forcing_rejecter_with_adaptive_thinking_gets_the_rejecter_warning(
        monkeypatch, capsys):
    """Its outcome is unforced because it rejects forcing, not because of its thinking."""
    from vvaharness.backends.harness.deepagents import tool_choice_rejection
    from vvaharness.backends.harness.deepagents.options import response_format as rf
    fresh = set(tool_choice_rejection.KNOWN_UNSUPPORTED)
    monkeypatch.setattr(rf, "_FORCED_TOOL_CHOICE_UNSUPPORTED_MODELS", fresh)
    rf._WARNED_DROPS.clear()
    rf._WARNED_UNSUPPORTED.clear()
    sink: dict = {}
    _spy_create_with(monkeypatch, sink, _harness_model("claude-opus-5-5", "adaptive"))

    _build(_Verdict, ToolStrategy(schema=_Verdict))

    err = capsys.readouterr().err
    assert "rejects a forced tool_choice" in err
    assert "thinking, so langchain drops" not in err
    assert "`_Verdict`" in sink["kwargs"]["system_prompt"]
