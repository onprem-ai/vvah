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

"""S2/S4/S6 on deepagents ask the graph first: suffix, tool wording, exclusions, order, skills and gate."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest
from deepagents.profiles.harness.harness_profiles import (
    _HARNESS_PROFILES,
    _ensure_harness_profiles_loaded,
    _get_harness_profile,
)
from fixtures.deepagents_scaffolding import patch_models
from langchain.agents.middleware.types import ModelRequest, ModelResponse
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from vvaharness.backends.harness.deepagents import profiles as prof
from vvaharness.backends.harness.deepagents.evidence_gate import EvidenceGate, _nudge
from vvaharness.backends.harness.deepagents.model_call_budget import _final_turn_notice
from vvaharness.backends.harness.deepagents.options import streaming
from vvaharness.backends.harness.deepagents.options.graph_builder import (
    _restaged_harness_profiles,
)
from vvaharness.backends.harness.deepagents.skills_listing import (
    DETECTION_SKILLS_PROMPT,
    ListedSkills,
)
from vvaharness.backends.harness.deepagents.tool_order import GraphToolsFirst
from vvaharness.backends.harness.models import StreamingOptions, ToolPolicy

_OPUS = "anthropic:claude-opus-4-7"
_GRAPH_STAGES = ("s2-threatmodel", "s4-deepdive", "s6-verify", "s8-chain")
_OTHER_STAGES = ("s1-autoexclude", "s7-dedup", "agent", None)
_NATIVE_READS = frozenset({"read_file", "grep", "glob", "ls"})
_GRAPH_TOOLS = frozenset({"FindSources", "FindSinks", "TraceReach", "InspectCode", "TraceImpact"})


@pytest.fixture(autouse=True)
def _registered():
    prof.register_vvah_harness_profiles()
    _ensure_harness_profiles_loaded()
    saved = dict(_HARNESS_PROFILES)
    yield
    _HARNESS_PROFILES.clear()
    _HARNESS_PROFILES.update(saved)


def _shipped_model(captured: dict):
    """A fake that resolves to the shipped profile's model and records its system text and bound tools."""

    class _Opus(GenericFakeChatModel):
        model_name: str = "claude-opus-4-7"

        def _get_ls_params(self, stop=None, **kwargs):
            return {"ls_provider": "anthropic", "ls_model_name": self.model_name}

        def bind_tools(self, tools, **_kwargs):
            captured.setdefault("tools", []).append([getattr(t, "name", None) or t.get("name") for t in tools])
            return self

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            captured.setdefault("messages", []).append(messages)
            return super()._generate(messages, stop=stop, run_manager=run_manager)

    return _Opus(messages=iter([AIMessage(content="ok")] * 4))


def _system_text(captured: dict) -> str:
    """The first model call's system message, flattened to one string."""
    content = captured["messages"][0][0].content
    if isinstance(content, str):
        return content
    return "".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in content)


def _skill_root(tmp_path: Path) -> Path:
    """Three skills under the session cwd, one of which S2 already inlines."""
    root = tmp_path / ".vvaharness" / "skills"
    for name in ("threat-modeling", "injection", "ssrf"):
        (root / name).mkdir(parents=True)
        (root / name / "SKILL.md").write_text(f"---\nname: {name}\ndescription: the {name} lens\n---\n\nbody\n")
    return root


def _run(monkeypatch, tmp_path: Path, graph_name: str, **overrides: object) -> dict:
    """Compile and invoke the real streaming graph under *graph_name* and return what the model saw."""
    captured: dict = {}
    patch_models(monkeypatch, _shipped_model(captured))
    options = StreamingOptions(model="claude-opus-4-7", cwd=tmp_path, system_prompt="SYS",
                               tool_policy=ToolPolicy(allowed_tools=("Read", "Grep", "Glob")),
                               graph_name=graph_name, permitted_tool_calls=_NATIVE_READS, **overrides)
    graph, config = streaming.build_streaming_agent(options)
    asyncio.run(graph.ainvoke({"messages": [HumanMessage(content="hi")]}, config=config))
    return captured


@pytest.mark.parametrize("stage", _GRAPH_STAGES)
def test_graph_first_stages_replace_the_vendor_suffix(stage):
    with _restaged_harness_profiles(stage, blank=False):
        suffix = _get_harness_profile(_OPUS).system_prompt_suffix
    assert "<investigate_with_the_graph>" in suffix
    assert "MUST read the file" not in suffix


@pytest.mark.parametrize("stage", _OTHER_STAGES)
def test_other_stages_keep_the_vendor_suffix_byte_for_byte(stage):
    vendor = _get_harness_profile(_OPUS).system_prompt_suffix
    with _restaged_harness_profiles(stage, blank=False):
        assert _get_harness_profile(_OPUS).system_prompt_suffix == vendor


def test_registration_never_overwrites_a_shipped_vendor_profile_with_the_floor():
    for key, profile in _HARNESS_PROFILES.items():
        if key not in prof.PROFILED_PROVIDERS:
            assert profile.system_prompt_suffix != prof._INVESTIGATION_FLOOR


def test_each_stage_line_names_its_own_job():
    assert "FindSources(path=\"\")" in prof._graph_first_suffix("s2-threatmodel")
    assert "TraceReach" in prof._graph_first_suffix("s4-deepdive")
    assert "TraceReach" in prof._graph_first_suffix("s6-verify")
    assert "TraceImpact to decide whether" in prof._graph_first_suffix("s8-chain")


def test_the_s8_suffix_names_only_the_graph_tools_s8_has():
    suffix = prof._graph_first_suffix("s8-chain")
    assert "InspectCode" in suffix and "TraceImpact" in suffix
    assert not any(name in suffix for name in ("FindSources", "FindSinks", "TraceReach"))


@pytest.mark.parametrize("stage", _GRAPH_STAGES)
def test_graph_first_stages_rewrite_read_file_and_grep(stage):
    with _restaged_harness_profiles(stage, blank=False):
        overrides = _get_harness_profile(_OPUS).tool_description_overrides
    assert "graph tools instead" in overrides["read_file"]
    assert "graph tools instead" in overrides["grep"]


@pytest.mark.parametrize("stage", _OTHER_STAGES)
def test_other_stages_keep_the_native_tool_descriptions(stage):
    before = dict(_get_harness_profile(_OPUS).tool_description_overrides)
    with _restaged_harness_profiles(stage, blank=False):
        assert dict(_get_harness_profile(_OPUS).tool_description_overrides) == before


@pytest.mark.parametrize(("stage", "has_ls"), [("s2-threatmodel", False), ("s6-verify", False),
                                               ("s8-chain", False), ("s4-deepdive", True),
                                               ("agent", True)])
def test_ls_is_dropped_from_permit_and_advertising_together(tmp_path, stage, has_ls):
    options = StreamingOptions(model="m", cwd=tmp_path, graph_name=stage, permitted_tool_calls=_NATIVE_READS)
    options.permitted_tool_calls = streaming._permitted_tool_calls(options, [])
    assert ("ls" in options.permitted_tool_calls) is has_ls
    assert ("ls" in streaming._extra_excluded_tools(options)) is not has_ls


def test_s2_build_advertises_no_ls_and_the_graph_first_suffix(monkeypatch, tmp_path):
    captured = _run(monkeypatch, tmp_path, "s2-threatmodel")
    assert "ls" not in captured["tools"][0]
    assert "<investigate_with_the_graph>" in _system_text(captured)


def test_s4_build_keeps_ls_and_a_non_stage_build_keeps_the_vendor_suffix(monkeypatch, tmp_path):
    assert "ls" in _run(monkeypatch, tmp_path, "s4-deepdive")["tools"][0]
    assert "<investigate_with_the_graph>" not in _system_text(_run(monkeypatch, tmp_path, "agent"))


def _tool(name: str) -> dict:
    return {"name": name, "description": name, "parameters": {}}


def _ordered_names(first: frozenset[str], names: list[str]) -> list[str]:
    seen: list = []
    request = ModelRequest(model=None, messages=[], tools=[_tool(n) for n in names])
    GraphToolsFirst(first).wrap_model_call(request, lambda r: seen.extend(t["name"] for t in r.tools))
    return seen


def test_graph_tools_lead_the_tool_list_and_each_group_keeps_its_order():
    names = ["read_file", "grep", "TraceReach", "glob", "FindSinks"]
    assert _ordered_names(_GRAPH_TOOLS, names) == ["TraceReach", "FindSinks", "read_file", "grep", "glob"]


def test_a_request_without_graph_tools_is_left_alone():
    assert _ordered_names(_GRAPH_TOOLS, ["read_file", "grep"]) == ["read_file", "grep"]


def test_graph_tools_first_is_wired_only_when_the_session_has_fact_tools(tmp_path):
    bare = StreamingOptions(model="m", cwd=tmp_path)
    graphed = StreamingOptions(model="m", cwd=tmp_path, fact_tools=("TraceReach",))
    assert not any(isinstance(m, GraphToolsFirst) for m in streaming._parent_middleware(bare))
    assert any(isinstance(m, GraphToolsFirst) for m in streaming._parent_middleware(graphed))


def test_a_graph_first_stage_without_skills_passes_none(tmp_path):
    assert streaming._skills(StreamingOptions(model="m", cwd=tmp_path, graph_name="s4-deepdive")) is None
    assert streaming._skills(StreamingOptions(model="m", cwd=tmp_path, graph_name="agent")) == []


def test_s2_build_without_skills_shows_no_dead_skills_block(monkeypatch, tmp_path):
    assert "## Skills System" not in _system_text(_run(monkeypatch, tmp_path, "s2-threatmodel"))


def test_s2_build_lists_further_skills_minus_the_inlined_ones(monkeypatch, tmp_path):
    text = _system_text(_run(monkeypatch, tmp_path, "s2-threatmodel", skill_root=_skill_root(tmp_path)))
    assert "## Further skills" in text and "## Skills System" not in text
    assert "injection" in text and "ssrf" in text
    assert "threat-modeling" not in text


def test_caller_skills_prompt_and_exclude_win(monkeypatch, tmp_path):
    text = _system_text(_run(monkeypatch, tmp_path, "agent", skill_root=_skill_root(tmp_path),
                             skills_prompt="## Mine\n{skills_locations}{skills_load_warnings}\n{skills_list}",
                             skills_exclude=frozenset({"ssrf"})))
    assert "## Mine" in text and "injection" in text and "ssrf" not in text


def test_a_non_stage_build_keeps_the_vendor_skills_wording(monkeypatch, tmp_path):
    text = _system_text(_run(monkeypatch, tmp_path, "agent", skill_root=_skill_root(tmp_path)))
    assert "## Skills System" in text and "threat-modeling" in text


def test_listed_skills_takes_the_default_slot():
    mw = ListedSkills(backend=None, sources=["/s"], exclude=frozenset({"a"}))
    assert mw.name == "SkillsMiddleware"
    listed = mw._format_skills_list([{"name": "a", "description": "x", "path": "/s/a/SKILL.md", "allowed_tools": []},
                                     {"name": "b", "description": "y", "path": "/s/b/SKILL.md", "allowed_tools": []}])
    assert "/s/b/SKILL.md" in listed and "/s/a/SKILL.md" not in listed


def test_detection_skills_prompt_keeps_every_slot():
    for slot in ("{skills_locations}", "{skills_load_warnings}", "{skills_list}"):
        assert slot in DETECTION_SKILLS_PROMPT


def _request(name: str, **args: object) -> SimpleNamespace:
    return SimpleNamespace(tool_call={"name": name, "args": args, "id": "1"})


def _premature(gate: EvidenceGate, todos: list | None = None) -> list[str]:
    request = ModelRequest(model=None, messages=[], state={"todos": todos or []})
    response = ModelResponse(result=[AIMessage(content="")], structured_response=object())
    return gate._premature(request, response)


def test_the_hold_without_a_plan_never_mentions_write_todos():
    gate = EvidenceGate(required_tools=_GRAPH_TOOLS)
    outstanding = _premature(gate)
    assert "write_todos" not in _nudge(outstanding).content
    assert "write_todos" in _nudge(outstanding, planned=True).content


def test_the_retry_request_is_worded_for_a_plan_only_when_todos_are_outstanding():
    gate = EvidenceGate(required_tools=_GRAPH_TOOLS)
    bare = ModelRequest(model=None, messages=[], state={"todos": []})
    planned = ModelRequest(model=None, messages=[], state={"todos": [{"content": "t", "status": "pending"}]})
    assert "write_todos" not in gate._retry_request(bare, ["x"]).messages[-1].content
    assert "write_todos" in gate._retry_request(planned, ["x"]).messages[-1].content


def test_the_graph_hold_names_the_graph_tools():
    item = " ".join(_premature(EvidenceGate(required_tools=_GRAPH_TOOLS)))
    assert all(name in item for name in _GRAPH_TOOLS)
    message = EvidenceGate(required_tools=_GRAPH_TOOLS).hold_for_verdict()
    assert "graph tools" in message and "FindSinks" in message


def test_a_refused_tool_call_does_not_count_as_evidence():
    gate = EvidenceGate(required_tools=frozenset({"TraceReach"}))
    refused = ToolMessage(content="refused", tool_call_id="1", status="error")
    gate.wrap_tool_call(_request("TraceReach"), lambda r: refused)
    assert _premature(gate)
    gate.wrap_tool_call(_request("TraceReach"), lambda r: ToolMessage(content="ok", tool_call_id="1"))
    assert _premature(gate) == []


def test_reading_a_skill_file_does_not_count_as_reading_code():
    gate = EvidenceGate(require_tool_call=True)
    ok = ToolMessage(content="body", tool_call_id="1")
    gate.wrap_tool_call(_request("read_file", file_path="/.vvaharness/skills/ssrf/SKILL.md"), lambda r: ok)
    assert _premature(gate)
    gate.wrap_tool_call(_request("read_file", file_path="/app/views.py"), lambda r: ok)
    assert _premature(gate) == []


def test_async_tool_calls_count_the_same_way():
    gate = EvidenceGate(required_tools=frozenset({"TraceReach"}))

    async def _refused(_r):
        return ToolMessage(content="refused", tool_call_id="1", status="error")

    asyncio.run(gate.awrap_tool_call(_request("TraceReach"), _refused))
    assert _premature(gate)


def test_the_final_turn_notice_is_stage_neutral():
    notice = _final_turn_notice(20).content.lower()
    assert "final turn" in notice and "20" in notice
    for word in ("this unit", "verdict", "inconclusive", "execute"):
        assert word not in notice
