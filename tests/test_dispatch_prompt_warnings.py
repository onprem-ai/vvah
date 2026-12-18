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
"""Pinning tests: dispatch_prompt's one-shot leg has no tool seam on any route but
deepagents, route_carries_tools must say so, and the plain cli leg must warn when a
caller sets skill_root/allow_shell it cannot forward."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from langchain_core.tools import tool

from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
from vvaharness.backends.llm import cli_mcp
from vvaharness.backends.llm import deepagents as deep
from vvaharness.pipeline.stages.replay import RecordTranscript, Transcript


@tool
def Probe(file: str) -> dict:
    """Probe docstring reaching the model."""
    return {"file": file}


def _builder(*tools):
    """A ToolBuilder with the shipped contract: readers first, then the named fact tools."""
    def _build(options, *, allowed_tools=None):
        wanted = set(options.fact_tools)
        return [t for t in tools if t.name in wanted]
    return _build


class _FakeRegistry:
    """Stand-in for backends.llm.registry recording prompt()/agentic() calls."""

    def __init__(self, result="legacy-result"):
        self.result = result
        self.prompt_calls = []
        self.agentic_calls = []

    def prompt(self, user_prompt, **kw):
        self.prompt_calls.append((user_prompt, kw))
        return self.result

    def agentic(self, user_prompt, **kw):
        self.agentic_calls.append((user_prompt, kw))
        return self.result


def _cfg_node(tmp_path, **extra):
    return SimpleNamespace(
        sdk=SimpleNamespace(api_key="sk-ant", base_url="https://gw.example/"),
        openai=None,
        _data={"_config_dir": str(tmp_path)},
        **extra,
    )


def test_dispatch_prompt_warns_once_when_tools_requested_off_deepagents(
    monkeypatch, tmp_path, capsys,
):
    monkeypatch.setattr(deep, "registry", _FakeRegistry())
    deep._WARNED_LEGACY_KW.clear()

    deep.dispatch_prompt(
        "ask", model=SimpleNamespace(id="m", via="sdk"), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path), tool_builder=lambda **_: None, fact_tools=("GraphContext",),
    )
    err = capsys.readouterr().err
    assert "WARN [sdk]: dispatch_prompt has no tool seam" in err

    deep.dispatch_prompt(
        "ask again", model=SimpleNamespace(id="m", via="sdk"), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path), tool_builder=lambda **_: None, fact_tools=("GraphContext",),
    )
    assert capsys.readouterr().err == ""  # warn_once: no second line


def test_dispatch_prompt_no_warning_without_tools(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(deep, "registry", _FakeRegistry())
    deep._WARNED_LEGACY_KW.clear()

    deep.dispatch_prompt(
        "ask", model=SimpleNamespace(id="m", via="sdk"), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path),
    )
    assert "has no tool seam" not in capsys.readouterr().err


def test_route_carries_tools_prompt_leg_false_off_deepagents(tmp_path):
    cfg = _cfg_node(tmp_path)
    for via in ("sdk", "openai", "cli"):
        assert deep.route_carries_tools(cfg, via, agentic=False) == (
            False, "dispatch_prompt has no tool seam on this route")


def test_route_carries_tools_prompt_leg_true_on_deepagents(tmp_path):
    cfg = _cfg_node(tmp_path)
    assert deep.route_carries_tools(cfg, "deepagents", agentic=False) == (True, "")


def test_route_carries_tools_agentic_leg_unchanged(tmp_path):
    cfg = _cfg_node(tmp_path)
    assert deep.route_carries_tools(cfg, "sdk", agentic=True) == (True, "")


def test_dispatch_agentic_plain_cli_warns_once_on_skill_root_or_allow_shell(
    monkeypatch, tmp_path, capsys,
):
    monkeypatch.setattr(deep, "registry", _FakeRegistry())
    deep._WARNED_LEGACY_KW.clear()

    deep.dispatch_agentic(
        "go", model=SimpleNamespace(id="m", via="cli"), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path), skill_root=tmp_path,
    )
    err = capsys.readouterr().err
    assert "WARN [cli]:" in err and "skill_root/allow_shell" in err

    deep.dispatch_agentic(
        "go again", model=SimpleNamespace(id="m", via="cli"), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path), allow_shell=True,
    )
    assert capsys.readouterr().err == ""  # warn_once: no second line


def test_dispatch_agentic_plain_cli_no_warning_without_skill_root_or_allow_shell(
    monkeypatch, tmp_path, capsys,
):
    monkeypatch.setattr(deep, "registry", _FakeRegistry())
    deep._WARNED_LEGACY_KW.clear()

    deep.dispatch_agentic(
        "go", model=SimpleNamespace(id="m", via="cli"), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path),
    )
    assert "skill_root/allow_shell" not in capsys.readouterr().err


def test_dispatch_agentic_plain_cli_forwards_max_output_tokens(
    monkeypatch, tmp_path, capsys,
):
    """The plain cli leg used to warn-and-drop a configured output-token
    ceiling instead of forwarding it; it must now reach registry.agentic() as
    max_tokens with no warning."""
    registry = _FakeRegistry()
    monkeypatch.setattr(deep, "registry", registry)
    deep._WARNED_LEGACY_KW.clear()

    deep.dispatch_agentic(
        "go", model=SimpleNamespace(id="m", via="cli"), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path), max_output_tokens=64000,
    )
    assert "configured a max output-token" not in capsys.readouterr().err
    assert registry.agentic_calls[0][1]["max_tokens"] == 64000


def test_dispatch_agentic_plain_cli_clamps_to_the_models_declared_cap(
    monkeypatch, tmp_path,
):
    """The model's own declared cap must still win now that cli.agentic() gets a
    real ceiling to clamp (previously nothing reached cli.agentic() to clamp)."""
    registry = _FakeRegistry()
    monkeypatch.setattr(deep, "registry", registry)
    deep._WARNED_LEGACY_KW.clear()

    deep.dispatch_agentic(
        "go", model=SimpleNamespace(id="m", via="cli", max_tokens=20000),
        cfg=_cfg_node(tmp_path), cwd=str(tmp_path), max_output_tokens=64000,
    )
    assert registry.agentic_calls[0][1]["max_tokens"] == 20000


def test_dispatch_agentic_warns_once_for_a_dropped_budget_but_not_a_lone_transcript(
    monkeypatch, tmp_path, capsys,
):
    monkeypatch.setattr(deep, "registry", _FakeRegistry())
    deep._WARNED_LEGACY_KW.clear()

    budget = ModelCallBudget(limit=1, outcome_tools=frozenset())
    deep.dispatch_agentic(
        "go", model=SimpleNamespace(id="m", via="sdk"), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path), parent_middleware=(budget,),
    )
    err = capsys.readouterr().err
    assert "WARN [sdk]:" in err and "ModelCallBudget" in err
    # The tail must name what is actually true of a ModelCallBudget drop, not a
    # blanket "the evidence gate does not apply here" (no gate was ever built here).
    assert "max_turns" in err
    assert "evidence gate" not in err

    deep._WARNED_LEGACY_KW.clear()
    deep.dispatch_agentic(
        "go", model=SimpleNamespace(id="m", via="sdk"), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path), parent_middleware=(RecordTranscript(Transcript()),),
    )
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("via", ["openai", "sdk", "cli"])
def test_dispatch_agentic_warns_once_per_stage_that_the_budget_is_not_metered_with_a_tool_stack(
    monkeypatch, tmp_path, capsys, via,
):
    """A tool stack meters EvidenceGate through the adapter's own hooks, but
    ModelCallBudget implements no such hook — it stays unmetered even with a
    tool stack. Today's WARN fires only on the no-stack leg, so this drop is
    silent on sdk/openai and on the cli MCP bridge whenever a stage builds a stack (s2, s4, s6)."""
    monkeypatch.setattr(cli_mcp, "agentic_with_tools", lambda user_prompt, **kw: "bridged")
    monkeypatch.setattr(deep, "registry", _FakeRegistry())
    deep._WARNED_LEGACY_KW.clear()

    budget = ModelCallBudget(limit=4, outcome_tools=frozenset())
    deep.dispatch_agentic(
        "go", model=SimpleNamespace(id="m", via=via), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path), tool_builder=_builder(Probe), fact_tools=("Probe",),
        parent_middleware=(budget,), tag="s2 threatmodel",
    )
    err = capsys.readouterr().err
    assert f"WARN [{via}]:" in err
    assert "ModelCallBudget" in err
    assert "max_turns" in err

    deep.dispatch_agentic(
        "go again", model=SimpleNamespace(id="m", via=via), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path), tool_builder=_builder(Probe), fact_tools=("Probe",),
        parent_middleware=(budget,), tag="s2 threatmodel",
    )
    assert capsys.readouterr().err == ""  # warn_once: no second line for the same stage


def test_dispatch_agentic_mcp_bridged_cli_forwards_max_output_tokens(
    monkeypatch, tmp_path, capsys,
):
    """The MCP-bridged cli leg used to warn-and-drop a configured
    output-token ceiling too; it must now reach agentic_with_tools() as
    max_tokens with no warning."""
    from vvaharness.backends.llm import cli_mcp

    seen = {}
    monkeypatch.setattr(deep, "registry", _FakeRegistry())
    monkeypatch.setattr(cli_mcp, "agentic_with_tools",
                        lambda user_prompt, **kw: (seen.update(kw), "bridged")[1])
    deep._WARNED_LEGACY_KW.clear()

    deep.dispatch_agentic(
        "go", model=SimpleNamespace(id="m", via="cli"), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path), tool_builder=lambda **_: None,
        fact_tools=("GraphProbe",), max_output_tokens=64000,
    )
    assert "configured a max output-token" not in capsys.readouterr().err
    assert seen["max_tokens"] == 64000
