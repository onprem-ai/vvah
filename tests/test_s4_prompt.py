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

"""Agentic s4 prompts: SYSTEM (scan-constant) and INITIAL (per-unit) formatting."""
from __future__ import annotations

import pytest

from vvaharness.codegraph.tools import (
    GRAPH_TOOL_NAMES,
    clear_plugin_graph_tools,
    graph_tool_names,
    register_graph_tools,
)
from vvaharness.models.scan.surface import EntryPoint, Sink
from vvaharness.models.scan.work import InvestigationUnit, UnitSize
from vvaharness.pipeline.stages.s4.prompts import (
    _BREADTH_CLAUSE,
    _CWE_CLAUSE,
    _CWE_PAIRS,
    _OUTPUT_EXAMPLE,
    build_batch_prompt,
    build_initial_prompt,
    build_plan_system_prompt,
    build_system_prompt,
)

# Every graph tool is bound (s4/session.py uses GRAPH_TOOL_NAMES); the
# prompt must advertise every one — the same drift the S2 prompt guards against.
_BUILT_TOOL_NAMES = {"CweGuidance", *GRAPH_TOOL_NAMES}
_OTHER_DESIGN_TOOL_NAMES = (
    "TraceLocalFlow", "SubgraphSchema", "FindFunction",
)


def _assert_names_no_graph_tool(text: str) -> None:
    """With no graph registered (graph_tools.py's `_graph_tools` builds `[]`), no prompt
    may tell the model to call a graph tool it does not have."""
    for name in GRAPH_TOOL_NAMES:
        assert name not in text, f"named graph tool {name} with no graph registered"


def _full_unit(size: UnitSize = UnitSize.SMALL) -> InvestigationUnit:
    return InvestigationUnit(
        id="threat-t3", threat="A single shared API token grants full access.",
        surface="routers/admin.py token-guarded routes",
        actor="remote_unauth", asset="admin API tokens",
        impact="critical", likelihood="possible",
        controls="HTTPBearer scheme; token loaded from .env; 503 if unset.",
        evidence="core/config.py Settings.admin_token is a single Optional[str].",
        file_ids=["routers/admin.py", "core/config.py"],
        sinks=[Sink(file="core/config.py", line=12, function="getenv",
                     snippet="token = os.getenv('TOKEN')", cwe=["CWE-306"])],
        entry_points=[EntryPoint(file="routers/admin.py", function="list_tokens",
                                  kind="network", reachable_from_unauth=True)],
        related_cves=["CVE-2024-0001"],
        cwes=["CWE-306"], communities=["auth"], risk_rank=1, size=size,
        languages=["python"],
    )


def _bare_unit(size: UnitSize = UnitSize.SMALL) -> InvestigationUnit:
    return InvestigationUnit(
        id="threat-t7", threat="Login timing leaks account existence.",
        surface="auth/login.py", actor="remote_unauth", asset="user accounts",
        impact="low", likelihood="unlikely", file_ids=["auth/login.py"], size=size,
    )


# ── SYSTEM prompt ────────────────────────────────────────────────────────────

def test_system_prompt_names_the_three_verdicts():
    p = build_system_prompt()
    assert "confirmed" in p and "refuted" in p and "inconclusive" in p
    assert "first-class" in p or "not a fallback" in p


def test_output_example_carries_the_required_vuln_class_and_no_measurement():
    assert '"vuln_class"' in _OUTPUT_EXAMPLE and "ms across" not in _OUTPUT_EXAMPLE


def test_unit_block_promises_no_graph_calls_when_none_follow():
    assert "graph calls below" not in build_initial_prompt(_full_unit(), code="pass", graph=False)


def test_system_prompt_carries_breadth_and_cwe_clauses():
    p = build_system_prompt()
    assert _BREADTH_CLAUSE in p
    assert _CWE_CLAUSE in p


def test_the_prompt_asks_for_alias_cwes_and_separate_entries_as_the_schema_does():
    assert "`alias_cwes`" in _CWE_PAIRS and "`alias_cwes`" in _BREADTH_CLAUSE
    assert "also_cwes" not in build_system_prompt()


def test_cwe_pairs_give_the_downstream_reason_for_the_most_specific_id():
    p = build_system_prompt()
    assert "grader" not in p
    assert "files the finding under a broader rule" in p


def test_system_prompt_carries_the_cwe_tool_duty():
    p = build_system_prompt()
    assert "CweGuidance" in p
    assert "attack-pattern" in p or "mitigations" in p


def test_system_prompt_demonstrates_the_empty_findings_case():
    p = build_system_prompt()
    assert '"verdict": "refuted"' in p
    assert '"findings": []' in p


def test_system_prompt_mentions_only_built_tools():
    p = build_system_prompt()
    for name in _BUILT_TOOL_NAMES:
        assert name in p, f"expected tool {name} to be named"
    for name in _OTHER_DESIGN_TOOL_NAMES:
        assert name not in p, f"leaked a tool name from a different design: {name}"


def test_system_prompt_omits_graph_tool_duty_when_graph_is_absent():
    """No graph handle -> zero graph tools are registered (graph_tools.py's
    `_graph_tools`), so the prompt must not claim the model has four of them."""
    p = build_system_prompt(graph=False)
    assert "You have five graph tools" not in p
    _assert_names_no_graph_tool(p)


def test_system_prompt_carries_graph_tool_duty_when_graph_is_present():
    p = build_system_prompt(graph=True)
    assert "You have five graph tools" in p
    for name in GRAPH_TOOL_NAMES:
        assert name in p


def test_system_prompt_tells_the_model_to_call_a_graph_tool_by_the_name_its_tool_list_shows():
    assert "call each one by the name your tool list shows" in build_system_prompt(graph=True)
    assert "call each one by the name your tool list shows" not in build_system_prompt(graph=False)


def test_graph_tool_duty_points_reachability_at_trace_reach():
    """The duty must send the reachability question to the tool that answers it."""
    p = build_system_prompt(graph=True)
    assert "Use `TraceReach` to check whether an entry point actually reaches a function" in p


def test_shell_duty_hands_off_to_graph_tools_only_when_graph_is_present():
    """The shell duty's "your verdict is held until a graph tool has run" paragraph is
    false with zero graph tools; the rest of the `execute` duty must still appear."""
    without = build_system_prompt(shell=True, graph=False)
    assert "## `execute`" in without and "grep exits 1" in without
    assert "graph to prove reachable" not in without
    _assert_names_no_graph_tool(without)
    with_graph = build_system_prompt(shell=True, graph=True)
    assert "## `execute`" in with_graph and "grep exits 1" in with_graph
    assert "Grep to locate, graph to prove reachable" in with_graph


def test_system_prompt_points_exploit_scenario_at_its_schema_description():
    p = build_system_prompt()
    assert "preconditions and exploit_scenario are likewise governed" in p
    assert "reach only consequences the code you read supports" in p


# ── PLAN prompt ──────────────────────────────────────────────────────────────

def test_plan_prompt_mandates_a_graph_reachability_step_only_when_graph_is_present():
    """`TodoListMiddleware` injects this whenever step4.planning is on, so its step 3
    must not mandate a `TraceReach`/`InspectCode` call the session cannot make."""
    with_graph = build_plan_system_prompt(graph=True)
    assert "TraceReach" in with_graph and "InspectCode" in with_graph
    without = build_plan_system_prompt(graph=False)
    _assert_names_no_graph_tool(without)
    for text in (with_graph, without):
        assert "## Planning is mandatory here" in text
        assert "3. Establish REACHABILITY" in text  # the step survives; its tool changes
        assert "The outcome tool is GATED on this list" in text


# ── INITIAL prompt ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("call_budget", [0, 3])  # the breadth and the budgeted sweep
@pytest.mark.parametrize("code", ["pass", None])
def test_initial_prompt_names_no_graph_tool_when_graph_is_absent(code, call_budget):
    p = build_initial_prompt(_full_unit(), code=code, call_budget=call_budget, graph=False)
    _assert_names_no_graph_tool(p)
    assert "REACHABILITY" in p  # the pass survives; only its tool changes
    assert "CALL-GRAPH NEIGHBOURHOODS:\n  auth\n" in p  # the names stay as context


@pytest.mark.parametrize("call_budget", [0, 3])
@pytest.mark.parametrize("code", ["pass", None])
def test_initial_prompt_names_graph_tools_when_graph_is_present(code, call_budget):
    p = build_initial_prompt(_full_unit(), code=code, call_budget=call_budget, graph=True)
    assert "TraceReach" in p
    assert "FindSinks" in p


@pytest.mark.parametrize("call_budget", [0, 3])
@pytest.mark.parametrize("code", ["pass", None])
def test_batch_prompt_names_graph_tools_only_when_graph_is_present(code, call_budget):
    units = [_full_unit(), _bare_unit()]
    without = build_batch_prompt(units, code, 3, call_budget=call_budget, graph=False)
    _assert_names_no_graph_tool(without)
    assert "REACHABILITY" in without
    assert "CALL-GRAPH NEIGHBOURHOODS:\n  auth\n" in without
    with_graph = build_batch_prompt(units, code, 3, call_budget=call_budget, graph=True)
    assert "TraceReach" in with_graph and "FindSinks" in with_graph

def test_initial_prompt_renders_every_populated_field():
    p = build_initial_prompt(_full_unit(), code="def f(): pass")
    assert "threat-t3" in p
    assert "remote_unauth" in p
    assert "A single shared API token grants full access." in p
    assert "routers/admin.py token-guarded routes" in p
    assert "admin API tokens" in p
    assert "ALREADY IN PLACE: HTTPBearer scheme" in p
    assert "WHERE S2 SAW IT: core/config.py" in p
    assert "SITES TO ANSWER" in p and "CWE-306" in p
    assert "ENTRY POINTS:" in p and "[unauth]" in p and "list_tokens" in p
    assert "KNOWN CVEs" in p and "CVE-2024-0001" in p
    assert "SOURCE CODE:" in p and "def f(): pass" in p
    assert "CALL-GRAPH NEIGHBOURHOODS" in p and "auth" in p
    assert "WEAKNESS CLASS FOR THIS UNIT" in p
    assert "RISK: critical/possible" in p


def test_chain_resolved_unit_gets_the_strong_lead_tier_line():
    unit = _full_unit()
    unit.chain_resolved = True
    unit.reach_resolved = True
    p = build_initial_prompt(unit, code="pass")
    assert "a call path the graph traced" in p


def test_broad_fallback_unit_gets_the_unconfirmed_tier_line():
    unit = _full_unit()
    assert unit.reach_resolved is False and unit.chain_resolved is False
    p = build_initial_prompt(unit, code="pass")
    assert "not graph-confirmed" in p


def test_narrow_reach_resolved_unit_gets_no_tier_line():
    unit = _full_unit()
    unit.reach_resolved = True
    p = build_initial_prompt(unit, code="pass")
    assert "TIER:" not in p


def test_a_unit_with_several_ids_names_the_first_as_its_class():
    unit = _full_unit()
    unit.cwes = ["CWE-79", "CWE-1336"]
    p = build_initial_prompt(unit, code="pass")
    assert "WEAKNESS CLASSES FOR THIS UNIT: CWE-79, CWE-1336" in p
    assert "The first is the class this unit asks about" in p
    assert "missing control" in p


def test_unit_prompt_inlines_the_lens_for_its_cwes():
    unit = _full_unit()
    unit.cwes = ["CWE-307"]
    p = build_initial_prompt(unit, code="pass")
    assert "### Lens: missing-controls" in p


def test_system_prompt_carries_the_sibling_sweep_and_no_load_at_most_one_rule():
    from vvaharness.pipeline.stages.s4.prompts import build_system_prompt
    s = build_system_prompt()
    assert "Sibling-Instance Sweep" in s
    assert "AT MOST ONE" not in s


def test_initial_prompt_omits_empty_optional_sections():
    p = build_initial_prompt(_bare_unit(), code="x = 1")
    assert "ALREADY IN PLACE" not in p
    assert "WHERE S2 SAW IT" not in p
    assert "KNOWN SINKS" not in p
    assert "ENTRY POINTS" not in p
    assert "KNOWN CVEs" not in p
    assert "CALL-GRAPH NEIGHBOURHOODS" not in p
    assert "DETERMINISTIC SCANNER" not in p


def test_large_unit_gets_no_inlined_source():
    unit = _full_unit(size=UnitSize.LARGE)
    p = build_initial_prompt(unit, code=None)
    assert "SOURCE CODE:" not in p
    assert "FILES (2):" in p
    assert "routers/admin.py" in p and "core/config.py" in p
    assert "Read every path" in p
    assert "no source was inlined" in p
    assert "[lines" not in p


def test_small_unit_inlines_the_given_code():
    unit = _full_unit(size=UnitSize.SMALL)
    p = build_initial_prompt(unit, code="SOURCE_MARKER_XYZ")
    assert "SOURCE CODE:" in p
    assert "SOURCE_MARKER_XYZ" in p
    assert "[lines" not in p


def test_initial_prompt_golden_snapshot():
    p = build_initial_prompt(_bare_unit(), code="pass")
    assert p == """UNIT: threat-t7  SIZE: small  RISK: low/unlikely
ACTOR: remote_unauth
CLAIM: Login timing leaks account existence.
SURFACE (prose, from the threat model): auth/login.py
ASSET: user accounts

TOOL CALLS FOR THIS UNIT:
  FindSinks(path="auth")  — the other sites around these files

SOURCE CODE:
pass


FOUR PASSES, in this order, before you report. You have no sub-agents: every pass is yours, and the todo list is what proves you made them.
  1. SURFACE — the source above already carries this unit's files. Work from it. Call Read only for a path that is NOT shown there, or for one the block marks as clipped. Re-reading a file you were already given spends a turn for bytes you hold, and the duplicate is re-sent on every later turn.
  2. REACHABILITY — one `TraceReach` call on the implicated function returns the entry point and call path that reach it. Prefer it over several Reads. An unreachable sink is not a finding; a caller you never looked for is how a real one is missed.
  3. CO-LOCATED CLASSES — having settled the claim, walk the same location for everything ELSE wrong with it: injection, authorization, crypto and randomness, secrets, deserialization, sensitive data in responses and logs, request forgery, cookie and transport flags, resource exhaustion, logic flaws on amounts and identifiers. You are anchored on your claim and will not see these unless you look deliberately.
  4. SIBLINGS — for anything you confirm, issue one repo-wide Grep for each of two or three phrasings of the same pattern, all in one turn, and judge each hit on its own evidence. A weak hash in one function is usually the same weak hash in three. Each site is its own finding with its own cwe, file and line_start.
A session that confirms one weakness and makes none of these passes has reported a fraction of what is there. Make them even when the claim looks narrow and obvious — that is exactly the case where the rest of the surface goes unexamined.

Work your plan, make all four passes, then report the outcome object."""


def test_prompt_names_no_tool_the_session_cannot_execute() -> None:
    """The absent-tool guard: naming an absent tool instructs the model to call nothing."""
    clear_plugin_graph_tools()
    assert "GraphSemgrep" not in build_system_prompt(graph=True)


def test_prompt_names_every_plugin_tool_the_session_does_advertise() -> None:
    """The inverse: a plugin tool that is advertised but never named in the prompt draws no calls."""
    clear_plugin_graph_tools()
    register_graph_tools({"GraphThingOne": lambda gtx: None, "GraphThingTwo": lambda gtx: None})
    try:
        prompt = build_system_prompt(graph=True)
        for name in ("GraphThingOne", "GraphThingTwo"):
            assert f"`{name}`" in prompt, f"{name} is advertised but never named in the prompt"
    finally:
        clear_plugin_graph_tools()


def test_every_advertised_graph_tool_is_named_in_the_prompt() -> None:
    """One assertion over the whole advertised set, so a new tool cannot be added unmentioned."""
    clear_plugin_graph_tools()
    register_graph_tools({"GraphPluginProbe": lambda gtx: None})
    try:
        prompt = build_system_prompt(graph=True)
        unnamed = [n for n in graph_tool_names() if f"`{n}`" not in prompt]
        assert not unnamed, f"advertised but unmentioned in the S4 system prompt: {unnamed}"
    finally:
        clear_plugin_graph_tools()


def test_plugin_clause_is_absent_when_the_session_has_no_graph() -> None:
    """graph=False means no graph tools at all, so the plugin clause must not appear either."""
    clear_plugin_graph_tools()
    register_graph_tools({"GraphPluginProbe": lambda gtx: None})
    try:
        assert "GraphPluginProbe" not in build_system_prompt(graph=False)
    finally:
        clear_plugin_graph_tools()


def test_the_initial_prompt_names_calls_aimed_at_this_units_own_sinks():
    """The system prompt says what each tool is for; the first turn says what to ask of it here."""
    p = build_initial_prompt(_full_unit(), code="pass", graph=True)
    block = p.split("TOOL CALLS FOR THIS UNIT:\n", 1)[1].split("\n\n", 1)[0]
    unit = _full_unit()
    for sink in unit.sinks[:3]:
        assert f'TraceReach(file="{sink.file}", line={sink.line})' in block
    assert "FindSinks(path=" in block


def test_initial_prompt_names_one_class_and_its_graph_calls():
    unit = _bare_unit()
    unit.cwes = ["CWE-89"]

    p = build_initial_prompt(unit, code="pass", graph=True)

    assert "WEAKNESS CLASS FOR THIS UNIT: CWE-89" in p
    assert "pattern hits" not in p
    assert 'FindSinks(path="auth", kind="sql")' in p
    assert 'FindSources(path="auth")' in p


def test_no_tool_call_is_named_for_a_unit_with_no_graph() -> None:
    assert "TOOL CALLS FOR THIS UNIT" not in build_initial_prompt(
        _full_unit(), code="pass", graph=False)


def test_each_unit_in_a_batch_gets_its_own_tool_calls():
    p = build_batch_prompt([_full_unit(), _bare_unit()], "pass", 3, graph=True)
    assert p.count("TOOL CALLS FOR THIS UNIT:") == 2
