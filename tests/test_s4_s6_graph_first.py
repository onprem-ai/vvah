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

"""S4/S6 graph-first wiring: gates without planning, batch budgets and lenses, accurate prompts."""

from __future__ import annotations

from types import SimpleNamespace as NS

import pytest
from deepagents.profiles.harness.harness_profiles import (
    _ensure_harness_profiles_loaded,
    _get_harness_profile,
)
from langchain.agents.middleware.types import ModelResponse
from langchain_core.messages import AIMessage

from vvaharness.backends.harness.deepagents import profiles as prof
from vvaharness.backends.harness.deepagents.evidence_gate import EvidenceGate
from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
from vvaharness.backends.harness.deepagents.options.graph_builder import (
    _restaged_harness_profiles,
)
from vvaharness.backends.harness.deepagents.tool_budget import ToolCallBudget
from vvaharness.codegraph.security.view import IMPACT_DEPTH
from vvaharness.codegraph.tools import (
    _LIST_CAP,
    _SINK_CAP,
    GRAPH_EVIDENCE_TOOL_NAMES,
    GRAPH_TOOL_NAMES,
    GRAPH_TOOLS,
    GraphToolContext,
)
from vvaharness.models import InvestigationUnit
from vvaharness.pipeline.stages.s2 import prompts as s2p
from vvaharness.pipeline.stages.s2.prompts import _AGENTIC_SYSTEM_LINE, agentic_system
from vvaharness.pipeline.stages.s4 import prompts as s4p
from vvaharness.pipeline.stages.s4 import session as s4s
from vvaharness.pipeline.stages.s6 import prompts as s6p
from vvaharness.pipeline.stages.s6 import session as s6s
from vvaharness.pipeline.stages.s8 import prompts as s8p
from vvaharness.skills import skill_body, skill_cards
from vvaharness.util.config import registered_default
from vvaharness.util.counters import COUNTERS

_HEALTHY = NS(node_count=50, edge_count=100)


def _s4(**kw):
    return NS(step4=NS(**{"planning": False, "evidence_gate": True, "require_graph": True,
                          "cwe_tools": True, **kw}))


def _unit(uid: str, cwes: list[str]) -> InvestigationUnit:
    return InvestigationUnit(id=uid, threat=f"t {uid}", files=["app.py"], cwes=cwes,
                             surface="s", actor="remote_unauth", asset="a",
                             impact="high", likelihood="likely")


def _of(middleware, cls):
    return [m for m in middleware if isinstance(m, cls)]


def _structured() -> ModelResponse:
    return ModelResponse(result=[AIMessage(content="")], structured_response=object())


def test_s4_gate_requires_graph_tools_with_planning_off():
    _, _, middleware = s4s._tool_setup(NS(graph_handle=_HEALTHY), _s4())
    (gate,) = _of(middleware, EvidenceGate)
    assert gate.required_tools == frozenset(GRAPH_EVIDENCE_TOOL_NAMES)


def _offer_graph_tools(gate: EvidenceGate) -> None:
    """One working call that binds the graph tools, as every call before the final turn does."""
    gate.wrap_model_call(NS(state={}, tools=[{"name": n} for n in GRAPH_TOOL_NAMES]),
                         lambda r: ModelResponse(result=[AIMessage(content="")]))


def test_s4_gate_rejects_an_ungrounded_verdict_then_accepts_on_the_final_turn():
    COUNTERS.reset_all()
    _, _, middleware = s4s._tool_setup(NS(graph_handle=_HEALTHY), _s4())
    (gate,) = _of(middleware, EvidenceGate)
    _offer_graph_tools(gate)
    assert gate._premature(NS(state={}, tools=[{"name": n} for n in GRAPH_TOOL_NAMES]),
                           _structured())
    final = NS(state={}, tools=[{"name": "InvestigationOutcome"}])
    assert gate._premature(final, _structured()) == []
    assert COUNTERS.get("s4_evidence_gate_rejected_relented_unsatisfiable") == 1


def test_s4_no_gate_when_planning_and_require_graph_are_both_off():
    _, _, middleware = s4s._tool_setup(NS(graph_handle=_HEALTHY), _s4(require_graph=False))
    assert not _of(middleware, EvidenceGate)


def test_s4_degenerate_graph_installs_no_gate_and_names_no_graph_tools():
    degenerate = NS(node_count=50, edge_count=0)
    _, _, middleware = s4s._tool_setup(NS(graph_handle=degenerate), _s4())
    assert not _of(middleware, EvidenceGate)
    assert s4s._graph_tools_registered(NS(graph_handle=degenerate)) is False
    assert s4s._graph_tools_registered(NS(graph_handle=_HEALTHY)) is True


def test_s4_batch_budgets_scale_with_members():
    cfg = _s4()
    _, _, middleware = s4s._tool_setup(NS(graph_handle=_HEALTHY), cfg, "InvestigationOutcomes", 4)
    limits = sorted(b._limit for b in _of(middleware, ToolCallBudget))
    assert limits == [registered_default("step4.cwe_tool_budget") + 6,
                      registered_default("step4.graph_tool_budget") + 12]
    (budget,) = _of(middleware, ModelCallBudget)
    assert budget._limit == s4s.session_call_budget(cfg, 4) == (
        registered_default("step4.max_model_calls") + 3)


def test_s4_tool_budgets_come_from_the_step4_config():
    cfg = _s4(graph_tool_budget=30, cwe_tool_budget=9)
    _, _, middleware = s4s._tool_setup(NS(graph_handle=_HEALTHY), cfg)
    assert sorted(b._limit for b in _of(middleware, ToolCallBudget)) == [9, 30]


def test_s4_batch_prompt_states_the_session_budget():
    units = [_unit("u1", ["CWE-89"]), _unit("u2", ["CWE-307"])]
    text = s4p.build_batch_prompt(units, None, 1, s4s.session_call_budget(_s4(), 2))
    calls = registered_default("step4.max_model_calls") + 1
    assert f"YOU HAVE {calls} MODEL CALLS FOR THIS SESSION" in text


def test_batch_lenses_are_taken_per_unit_not_from_pooled_cwes():
    units = [_unit("u1", ["CWE-918", "CWE-79"]), _unit("u2", ["CWE-89", "CWE-307"])]
    names = s4p.batch_lens_names(units)
    assert "missing-controls" in names and "ssrf" in names
    assert len(names) <= s4p._MAX_BATCH_LENSES


@pytest.mark.parametrize("name", sorted(skill_cards()))
def test_no_skill_tells_the_agent_to_run_a_probe(name):
    assert "probe.sh" not in skill_body(name)


def test_system_prompt_drops_cwe_guidance_duty_without_the_tool():
    assert "CweGuidance" in s4p.build_system_prompt(cwe_tool=True)
    assert "Call `CweGuidance`" not in s4p.build_system_prompt(cwe_tool=False)


def test_read_clause_is_true_whether_or_not_source_was_inlined():
    clause = s4p._READ_COMPLETELY_CLAUSE
    assert "When there is no SOURCE CODE block" in clause
    assert "carries every file in FILES, whole" in clause


def test_s4_prompt_counts_six_graph_tools():
    assert len(GRAPH_TOOL_NAMES) == 6
    assert "as callable as the six above" in s4p._PLUGIN_TOOL_DUTY_HEAD


def _s6_cfg():
    return NS(models=NS(verify=NS(id="m", via="deepagents")), cli=NS(mcp_tools=True),
              step6_verify=NS(graph_tools=True, require_graph=True))


def test_s6_gate_accepts_on_the_final_turn():
    COUNTERS.reset_all()
    cfg = _s6_cfg()
    _, _, middleware = s6s._tool_setup(NS(graph_handle=_HEALTHY), cfg, 1)
    (gate,) = _of(middleware, EvidenceGate)
    assert gate.required_tools == frozenset(GRAPH_EVIDENCE_TOOL_NAMES)
    _offer_graph_tools(gate)
    final = NS(state={}, tools=[{"name": "VerificationOutcomes"}])
    assert gate._premature(final, _structured()) == []
    assert COUNTERS.get("s6_evidence_gate_rejected_relented_unsatisfiable") == 1


def test_s6_prompt_walks_callers_through_the_graph_and_names_every_tool():
    text = s6p.build_system_prompt(graph=True)
    assert "Glob" not in text
    assert "Open the cited file" not in text
    assert "not by reading caller files" in text
    for name in GRAPH_TOOL_NAMES:
        assert f"`{name}`" in text


def test_s6_first_calls_hint_is_explicit():
    finding = NS(file="app.py", line_start=12, category="injection-sink", cwe="CWE-89")
    hint = s6p._tool_calls(finding, True)
    assert hint.startswith("First calls for this finding")
    assert "TraceReach" in hint and "InspectCode" in hint


def test_s6_source_section_names_read_by_role():
    """The File tools section maps Read to read_file on deepagents, so the role name holds on every route."""
    assert "Read each cited file" in s6p._source_section(None, 1)
    assert "Calling Read on a path shown here" in s6p._source_section("x", 1)


def test_parents_of_returns_empty_on_a_broken_reference_db(tmp_path, monkeypatch):
    from vvaharness.orchestrator.store import cwe_relationships, reference

    def broken():
        raise __import__("sqlite3").IntegrityError("UNIQUE constraint failed")

    caches = (cwe_relationships._edges, cwe_relationships._entries, cwe_relationships._child_counts)
    for cached in caches:
        cached.cache_clear()
    monkeypatch.setattr(reference, "connect_reference", broken)
    try:
        assert cwe_relationships.parents_of("CWE-89") == []
        assert cwe_relationships.related("CWE-89") == []
        assert cwe_relationships.is_broad("CWE-20") is False
    finally:
        for cached in caches:
            cached.cache_clear()


@pytest.mark.parametrize(("cwe", "skill"), [("CWE-287", "access-control"),
                                            ("CWE-915", "access-control"),
                                            ("CWE-521", "missing-controls"),
                                            ("CWE-434", "injection")])
def test_gap_cwes_resolve_to_a_lens(cwe, skill):
    from vvaharness.skills import skills_for
    assert skill in skills_for([cwe])


def test_failed_skill_injection_warns_and_counts(tmp_path, capsys):
    from vvaharness import skills
    COUNTERS.reset_all()
    (tmp_path / ".vvaharness" / "skills").mkdir(parents=True)
    assert skills.inject_skills(tmp_path) is None
    assert COUNTERS.get("skills_inject_failed") == 1
    assert "could not copy the packaged skills" in capsys.readouterr().err


def test_manifest_reports_the_plan_gate_off_when_planning_is_off():
    from vvaharness.manifest import _s4_controls
    assert _s4_controls(NS(step4=NS(planning=False, evidence_gate=True)))["evidence_gate"] is False
    assert _s4_controls(NS(step4=NS(planning=True, evidence_gate=True)))["evidence_gate"] is True


def _harness_text(stage: str) -> str:
    """The suffix and tool descriptions both providers' profiles carry for *stage* with no graph."""
    prof.register_vvah_harness_profiles()
    _ensure_harness_profiles_loaded()
    texts: list[str] = []
    with _restaged_harness_profiles(stage, blank=False, graph_first=False):
        for provider in prof.GRAPH_FIRST_PROVIDERS:
            profile = _get_harness_profile(f"{provider}:any-unshipped-id")
            texts += [profile.system_prompt_suffix or "", *profile.tool_description_overrides.values()]
    return "\n".join(texts)


def _s2_planner_without_graph() -> str:
    from vvaharness.pipeline.stages.s2_planning import build_plan_system_prompt
    return build_plan_system_prompt(False)


@pytest.mark.parametrize("build", [
    *(pytest.param(lambda stage=stage: _harness_text(stage), id=f"harness-{stage}")
      for stage in prof.GRAPH_FIRST_STAGES),
    pytest.param(lambda: agentic_system(True, graph=False) + _AGENTIC_SYSTEM_LINE, id="s2-system"),
    pytest.param(_s2_planner_without_graph, id="s2-planner"),
])
def test_no_text_steers_to_the_graph_when_it_cannot_answer(build):
    text = build()
    assert text
    assert [name for name in GRAPH_TOOL_NAMES if name in text] == []
    assert "code graph" not in text and "<investigate_with_the_graph>" not in text


_FALSE_ON_SOME_ROUTE = (
    "(`pat1|pat2|pat3`)", "ends with a marker", "results show line numbers", "limit=2000",
    "cat -n", "at 500 hits", "dotfiles included", "at most 40 rows", "every untrusted input",
    "covers every input", "`md5(`", "`set_cookie(`", "render_template('", "read-only POSIX shell",
)


def _graph_tool_text() -> str:
    gtx = GraphToolContext(handle=_HEALTHY, ctx=NS())
    return "\n".join(build(gtx).description for build in GRAPH_TOOLS.values())


def _s4_system_on(via: str, tools: tuple[str, ...] = ("Read", "Glob", "Grep")) -> str:
    cfg = NS(models=NS(deepdive=NS(id="m", via=via)), step4=NS(bash=True))
    return s4s._system_prompt(cfg, True, tools)


def _s2_system() -> str:
    return (s2p.agentic_system(True, graph=True) + s2p._AGENTIC_SYSTEM_LINE
            + s2p._GRAPH_TOOLS_SYSTEM_LINE + s2p._FILE_TOOLS_SYSTEM_LINE
            + s2p._shell_system_line("execute"))


def _deepagents_profile_text() -> str:
    return (prof._READ_FILE_DESCRIPTION + prof._FILE_TOOL_DESCRIPTIONS["read_file"]
            + prof._STAGE_LINE["s2-threatmodel"])


@pytest.mark.parametrize(("text", "banned", "required"), [
    pytest.param(lambda: s4p.build_system_prompt(shell=True, graph=True), (),
                 ("## File tools",), id="s4-system"),
    pytest.param(lambda: s4p.build_initial_prompt(_unit("u1", ["CWE-89"]), None, call_budget=20),
                 (), ("one repo-wide Grep for each",), id="s4-budgeted"),
    pytest.param(lambda: s4p.build_initial_prompt(_unit("u1", ["CWE-89"]), None), (),
                 ("one repo-wide Grep for each",), id="s4-breadth"),
    pytest.param(_s2_system, ("read_file only",), ("## File tools",), id="s2-system"),
    pytest.param(lambda: s6p.build_system_prompt(graph=True), (), ("## File tools",),
                 id="s6-system"),
    pytest.param(_deepagents_profile_text, (), ("next offset",), id="deepagents-profile"),
    pytest.param(lambda: skill_body("code-exploration"), (), ("**/.*/**/*",),
                 id="code-exploration"),
    pytest.param(lambda: skill_body("sibling-instances") + skill_body("templates"), (),
                 ("one Grep each",), id="search-skills"),
    pytest.param(lambda: skill_body("threat-modeling"), (), ('FindSinks(path="")',),
                 id="threat-modeling"),
    pytest.param(_graph_tool_text, (),
                 (f"at most {_LIST_CAP}", f"at most {_SINK_CAP}", f"{IMPACT_DEPTH} calls deep"),
                 id="graph-caps"),
    pytest.param(lambda: _s4_system_on("sdk"), ("## `execute`", "## `Bash`"), (),
                 id="shell-sdk"),
    pytest.param(lambda: _s4_system_on("deepagents"), (), ("## `execute`",),
                 id="shell-deepagents"),
    pytest.param(lambda: _s4_system_on("cli", ("Read", "Glob", "Grep", "Bash")),
                 ("## `execute`",), ("## `Bash`",), id="shell-cli-bash"),
    pytest.param(lambda: _s4_system_on("cli"), ("## `execute`", "## `Bash`"), (),
                 id="shell-cli-no-bash"),
    pytest.param(lambda: s8p.build_chain_system(True) + s8p.build_chain_system(False),
                 ("Use read_file and grep", "Tools: read_file and grep", "can call into."),
                 ("## File tools",), id="s8-system"),
])
def test_model_text_states_only_tool_facts_true_on_every_route(text, banned, required):
    body = text()
    assert [c for c in (*_FALSE_ON_SOME_ROUTE, *banned) if c in body] == []
    assert [r for r in required if r not in body] == []
