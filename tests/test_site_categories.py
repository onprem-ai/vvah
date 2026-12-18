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

"""Site categories: the family map, and the category carried and acted on at every stage."""
from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace

import pytest
from fixtures.ctx_builders import make_ctx

from vvaharness.backends.harness.deepagents.outcome_check import OutcomeCheck
from vvaharness.codegraph.security.categories import (
    _CWE_CATEGORY,
    CATEGORIES,
    CATEGORY_OF_FAMILY,
    category_for_cwe,
    category_of,
    site_category,
)
from vvaharness.codegraph.security.ruleset import FAMILIES, cwe_family_index, load_rules
from vvaharness.codegraph.security.view import Sink as ViewSink
from vvaharness.evidence.gather import _Caps, _gather_with_caps
from vvaharness.models import (
    ContextPackage,
    Finding,
    InvestigationUnit,
    Sink,
    TaskManifest,
    Threat,
    ThreatModel,
    VulnClass,
)
from vvaharness.orchestrator import checkpoints as ck
from vvaharness.pipeline.stages import s2, s3_decompose
from vvaharness.pipeline.stages.s0_seed import SeedPackage
from vvaharness.pipeline.stages.s2.outcomes import _finalize_threats
from vvaharness.pipeline.stages.s4.outcomes import (
    InvestigatedFinding,
    fan_out,
    reduce_outcomes,
    site_hold,
    unanswered_sites,
)
from vvaharness.pipeline.stages.s4.prompts import (
    build_batch_prompt,
    build_initial_prompt,
)
from vvaharness.pipeline.stages.s5.dedup import prefilter
from vvaharness.pipeline.stages.s6 import prompts as s6p
from vvaharness.util.counters import COUNTERS

_NAMES = {c.name for c in CATEGORIES}


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    monkeypatch.setattr(s3_decompose, "_LOC_CACHE", {}, raising=True)
    COUNTERS.reset()
    ck._PRUNED.clear()
    yield
    COUNTERS.reset()


def _site(file: str, line: int, family: str, cwe: str, function: str = "call") -> Sink:
    return Sink(file=file, line=line, function=function, cwe=[cwe], family=family,
                category=category_of(family))


def _threat(**kw) -> Threat:
    base = {
        "threat": "t", "cwe": "CWE-352", "actor": "remote_unauth", "surface": "POST /transfer",
        "surface_files": ["app/views.py"], "asset": "accounts", "impact": "high",
        "likelihood": "likely",
    }
    return Threat(**{**base, **kw})


def test_every_family_has_exactly_one_known_category():
    assert set(CATEGORY_OF_FAMILY) == set(FAMILIES)
    assert set(CATEGORY_OF_FAMILY.values()) <= _NAMES
    assert len(CATEGORIES) == 8 and len(_NAMES) == 8
    assert "other-weakness" not in set(CATEGORY_OF_FAMILY.values())


def test_template_is_split_into_injection_and_unescaped_output():
    by_id = {r.id: r for r in load_rules()}
    assert by_id["py.template.render-string"].family == "template-injection"
    assert by_id["js.template.engine-compile"].family == "template-injection"
    assert category_of("template-injection") == "injection-sink"
    templates = [r for r in load_rules() if r.family == "template"]
    assert templates and {r.cwe for r in templates} == {"CWE-79"}
    assert category_of("template") == "injection-sink"


def test_no_category_anchor_repeats_a_rule_family_cwe():
    assert sorted(set(_CWE_CATEGORY) & set(cwe_family_index())) == []


def test_every_rule_cwe_resolves_to_its_own_family_category():
    for rule in load_rules():
        if rule.cwe:
            assert category_for_cwe(rule.cwe) == category_of(rule.family), rule.id


@pytest.mark.parametrize(("cwe", "category"), [
    ("CWE-306", "missing-control"), ("CWE-862", "missing-control"), ("CWE-200", "data-exposure"),
    ("CWE-328", "weak-crypto"), ("CWE-95", "injection-sink"), ("CWE-564", "injection-sink"),
    ("", "other-weakness"), (None, "other-weakness"), ("not-a-cwe", "other-weakness"),
])
def test_cwe_resolver_reads_rules_then_its_table_then_mitre_ancestors(cwe, category):
    assert category_for_cwe(cwe) == category


def test_every_category_carries_its_question_and_where_to_report():
    for c in CATEGORIES:
        assert c.question.endswith("?") and c.report_at
    assert [c.name for c in CATEGORIES if c.reach] == ["source", "injection-sink"]


def test_a_graph_sink_carries_family_and_category_into_the_pipeline_sink():
    view_sink = ViewSink(path="app/views.py", line=7, callee="csrf_exempt", family="csrf",
                         construction="", symbol_id="s1", status="reached", entry="e",
                         cwe="CWE-352")
    sink = view_sink.as_model(snippet=True)
    assert (sink.family, sink.category, sink.cwe) == ("csrf", "missing-control", ["CWE-352"])


def test_sink_family_and_category_survive_the_checkpoint(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    seed = SeedPackage(unsafe_sinks=[_site("app/views.py", 7, "csrf", "CWE-352")])
    ck.save_ckpt(tmp_path, "run1", "s0", seed)
    ctx = make_ctx(all_files=["app/views.py"], unsafe_sinks=seed.unsafe_sinks)
    ck.save_ckpt(tmp_path, "run1", "s1", ctx)
    for step in ("s0", "s1"):
        loaded = ck.load_ckpt(tmp_path, "run1", step)
        assert [(s.family, s.category) for s in loaded.unsafe_sinks] == [("csrf", "missing-control")]


def test_a_sink_from_before_categories_loads_with_the_defaults():
    old = Sink.model_validate_json(json.dumps({"file": "a.py", "line": 3, "function": "execute",
                                               "cwe": ["CWE-89"]}))
    assert (old.family, old.category) == ("", "injection-sink")
    assert Finding.model_validate({"title": "x", "file": "a.py", "line_start": 1,
                                   "vuln_class": "OTHER"}).category == ""


def test_the_s1_merge_keeps_family_and_category():
    sink = _site("app/views.py", 7, "csrf", "CWE-352")
    assert Sink.model_validate(dict(sink.model_dump(), file="app/views.py")).category == \
        "missing-control"


def test_s2_prompt_has_one_block_per_category_in_table_order(tmp_path):
    ctx = ContextPackage(
        repo_root="/repo", language="python", all_files=["a.py", "b.py", ".env"],
        unsafe_sinks=[_site("a.py", 4, "sql", "CWE-89"), _site("b.py", 9, "csrf", "CWE-352"),
                      _site(".env", 1, "hardcoded-secret", "CWE-798")])
    ev = _gather_with_caps(str(tmp_path), ctx, _Caps())
    text = s2._build_user_prompt("repo", ev, [], [])
    block = text.split("KNOWN SITES")[1].split("KNOWN SOURCE")[0]
    titles = ["INJECTION SINKS", "MISSING CONTROLS", "SECRETS"]
    assert [block.index(t) for t in titles] == sorted(block.index(t) for t in titles)
    assert "Is the control truly absent on this route?" in block
    assert "supplied centrally (middleware, decorator, base class, framework default)" in block
    assert "b.py:9::call" in block.split("MISSING CONTROLS")[1].split("SECRETS")[0]


def test_s2_cap_gives_every_category_a_share_before_repeats(tmp_path):
    noisy = [_site(f"t{n}.html", 1, "template", "CWE-79") for n in range(30)]
    ctx = ContextPackage(
        repo_root="/repo", language="python",
        all_files=[f"t{n}.html" for n in range(30)] + ["views.py", "settings.py"],
        unsafe_sinks=[*noisy, _site("views.py", 3, "csrf", "CWE-352"),
                      _site("settings.py", 2, "debug-mode", "CWE-489")])
    ev = _gather_with_caps(str(tmp_path), ctx, replace(_Caps(), max_sinks_prompt=4))
    assert {row[0] for row in ev.sinks} == {"injection-sink", "missing-control", "insecure-setting"}
    assert ev.sinks_truncated


def test_s2_stamps_a_threat_from_its_cited_site_else_from_its_cwe():
    ctx = make_ctx(all_files=["app/views.py"],
                   unsafe_sinks=[_site("app/views.py", 7, "csrf", "CWE-352")])
    tm = ThreatModel(threats=[_threat(related_sinks=[("app/views.py", 7)], cwe="CWE-862"),
                              _threat(cwe="CWE-798"), _threat(cwe="CWE-89")])
    _finalize_threats(tm, ctx)
    assert [t.category for t in tm.threats] == ["missing-control", "secret", "injection-sink"]
    assert "category" not in Threat.model_json_schema()["properties"]


def test_two_sites_on_one_line_each_keep_their_own_category(tmp_path):
    sinks = [_site("app/notes.js", 9, "nosql", "CWE-943"),
             _site("app/notes.js", 9, "object-ownership", "CWE-639")]
    ctx = make_ctx(all_files=["app/notes.js"], unsafe_sinks=sinks)
    tm = ThreatModel(threats=[_threat(cwe=c, related_sinks=[("app/notes.js", 9)])
                              for c in ("CWE-639", "CWE-943")])
    _finalize_threats(tm, ctx)
    assert [t.category for t in tm.threats] == ["missing-control", "injection-sink"]
    base = {
        "file": "app/notes.js", "line_start": 9, "line_end": 9, "vuln_class": VulnClass.OTHER,
        "title": "t", "severity": "high", "description": "d", "exploit_scenario": "e",
        "recommendation": "r",
    }
    for cwe, category in (("CWE-639", "missing-control"), ("CWE-943", "injection-sink")):
        out = fan_out(InvestigatedFinding(cwe=cwe, **base), "threat-t1", repo_root=str(tmp_path),
                      inventory={"app/notes.js"}, sinks=sinks)
        assert [x.category for x in out] == [category]


def _unit(sinks: list[Sink], categories: list[str], **kw) -> InvestigationUnit:
    base = {
        "id": "threat-t1", "threat": "t", "surface": "s", "actor": "remote_unauth", "asset": "a",
        "impact": "high", "likelihood": "likely", "file_ids": ["app/views.py"], "sinks": sinks,
        "cwes": [c for s in sinks for c in s.cwe], "categories": categories,
    }
    return InvestigationUnit(**{**base, **kw})


def test_s4_groups_sites_by_category_with_each_question():
    unit = _unit([_site("app/views.py", 30, "sql", "CWE-89"),
                  _site("app/views.py", 7, "csrf", "CWE-352")],
                 ["missing-control", "injection-sink"])
    p = build_initial_prompt(unit, code=None, call_budget=20, graph=True)
    sites = p.split("SITES TO ANSWER")[1]
    assert sites.index("INJECTION SINKS") < sites.index("MISSING CONTROLS")
    assert "Does untrusted input reach it without a working defence? Report at the sink line." in p
    assert "Is the control truly absent on this route? Report at the handler or route line." in p
    assert 'TraceReach(file="app/views.py", line=30)' in p
    assert 'TraceReach(file="app/views.py", line=7)' not in p
    assert 'InspectCode(file="app/views.py", line=7)' in p


def test_a_missing_control_unit_is_never_told_to_trace_reach():
    unit = _unit([_site("app/views.py", 7, "csrf", "CWE-352")], ["missing-control"])
    for budget in (0, 20):
        p = build_initial_prompt(unit, code=None, call_budget=budget, graph=True)
        assert "TraceReach" not in p and "TIER:" not in p
        assert "EACH SITE'S QUESTION" in p and "REACHABILITY" not in p
        assert 'FindSinks(path="", kind="csrf")' in p
    batch = build_batch_prompt([unit], None, 1, call_budget=20, graph=True)
    assert "TraceReach" not in batch and "MISSING CONTROLS" in batch


def test_s4_finding_takes_its_anchor_site_category_else_its_cwe(tmp_path):
    sinks = [_site("app/views.py", 7, "csrf", "CWE-352")]
    f = InvestigatedFinding(cwe="CWE-352", file="app/views.py", line_start=7, line_end=12,
                            alias_cwes=["CWE-200"], vuln_class=VulnClass.OTHER, title="t",
                            severity="high", description="d", exploit_scenario="e",
                            recommendation="r")
    out = fan_out(f, "threat-t1", repo_root=str(tmp_path), inventory={"app/views.py"},
                  sinks=sinks)
    assert [(x.cwe, x.category) for x in out] == [("CWE-352", "missing-control"),
                                                  ("CWE-200", "data-exposure")]
    elsewhere = fan_out(f.model_copy(update={"line_start": 90, "line_end": 91, "alias_cwes": []}),
                        "threat-t1", repo_root=str(tmp_path), inventory={"app/views.py"},
                        sinks=sinks)
    assert elsewhere[0].category == "missing-control"


def _finding(**kw) -> Finding:
    base = {
        "title": "t", "file": "app/views.py", "line_start": 7, "line_end": 12,
        "vuln_class": VulnClass.OTHER, "cwe": "CWE-352", "category": "missing-control",
    }
    return Finding(**{**base, **kw})


def test_dedup_keeps_the_survivor_category():
    keep, dropped = prefilter([_finding(), _finding(line_end=9)])
    assert len(keep) == 1 and dropped
    assert keep[0].category == "missing-control"


def test_s6_judges_each_finding_on_its_category_criterion():
    ctx = make_ctx(all_files=["app/views.py"])
    p = s6p.build_verify_prompt([("f1", _finding()), ("f2", _finding(cwe="CWE-89", category="",
                                                                       line_start=40))],
                                ctx, graph=True)
    f1, f2 = p.split("FINDING f1")[1].split("FINDING f2")
    assert "category: missing-control — Is the control truly absent on this route?" in f1
    assert "judge on: There is no dangerous call or taint path to find." in f1
    assert "TraceReach" not in f1 and "InspectCode" in f1
    assert "category: injection-sink" in f2 and "TraceReach" in f2
    system = s6p.build_system_prompt(graph=True)
    assert "never refuted merely because no tainted input reaches a dangerous call" in system
    assert "For an injection sink or unescaped output," in system


def test_category_flows_from_a_sink_through_every_stage(tmp_path):
    """One csrf site: S2 render, S3 unit, S4 render, S4 finding, S6 render each show its category."""
    family = "csrf"
    category = site_category(category_of(family))
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "views.py").write_text("def transfer():\n    pass\n" * 10)
    site = _site("app/views.py", 7, family, "CWE-352", function="transfer")
    ctx = make_ctx(repo_root=str(tmp_path), all_files=["app/views.py"], unsafe_sinks=[site])

    ev = _gather_with_caps(str(tmp_path), ctx, _Caps())
    s2_text = s2._build_user_prompt("repo", ev, [], [])
    assert f"{category.title} ({category.question}" in s2_text
    tm = ThreatModel(threats=[_threat(related_sinks=[("app/views.py", 7)])])
    _finalize_threats(tm, ctx)
    assert tm.threats[0].category == category.name

    ctx = ctx.model_copy(update={"threat_model": tm})
    manifest = TaskManifest(units=[])
    s3_decompose._investigation_units(manifest, ctx)
    unit = manifest.units[0]
    assert unit.categories == [category.name]
    assert [(s.family, s.category) for s in unit.sinks] == [(family, category.name)]

    s4_text = build_initial_prompt(unit, code=None, call_budget=20, graph=True)
    assert f"{category.title} — {category.question}" in s4_text

    reply = json.dumps({"unit_id": unit.id, "verdict": "confirmed", "rationale": "r",
                        "findings": [{"cwe": "CWE-352", "file": "app/views.py", "line_start": 7,
                                      "line_end": 9, "vuln_class": "OTHER", "title": "t",
                                      "severity": "high", "description": "d",
                                      "exploit_scenario": "e", "recommendation": "r"}]})
    findings, _ = reduce_outcomes([unit], {unit.id: reply}, repo_root=str(tmp_path),
                                  inventory={"app/views.py"}, sinks=unit.sinks)
    assert [f.category for f in findings] == [category.name]

    s6_text = s6p.build_verify_prompt([("f1", findings[0])], ctx, graph=True)
    assert f"category: {category.name} — {category.question}" in s6_text
    assert f"judge on: {category.verify}" in s6_text


def test_every_listed_site_needs_a_finding_or_a_clearance():
    unit = _unit([_site("app/views.py", 7, "csrf", "CWE-352"),
                  _site("app/db.py", 30, "sql", "CWE-89")], ["missing-control"])
    finding = {"file": "./app/views.py", "line_start": 6, "line_end": 9}
    assert unanswered_sites([unit], {"findings": [finding]}) == ["app/db.py:30"]
    cleared = {"findings": [finding],
               "cleared_sites": [{"site": "app/db.py:30", "reason": "bound parameter"}]}
    assert unanswered_sites([unit], cleared) == []
    other = unit.model_copy(update={"id": "threat-t2"})
    batch = {"outcomes": [{"unit_id": "threat-t1", **cleared}, {"unit_id": "threat-t2"}]}
    assert unanswered_sites([unit, other], batch) == ["threat-t2: app/views.py:7",
                                                      "threat-t2: app/db.py:30"]


class _Request:
    def __init__(self, messages):
        self.messages = messages

    def override(self, *, messages):
        return _Request(messages)


def test_the_site_check_re_asks_once_then_relents():
    unit = _unit([_site("app/db.py", 30, "sql", "CWE-89")], ["injection-sink"])
    gate = OutcomeCheck(site_hold([unit]), counter="s4_site_check_rejected")
    seen = []

    def handler(request):
        seen.append(len(request.messages))
        return SimpleNamespace(structured_response={"unit_id": unit.id, "findings": []})

    gate.wrap_model_call(_Request([]), handler)
    assert seen == [0, 1]
    assert COUNTERS.get("s4_site_check_rejected") == 1
    assert COUNTERS.get("s4_site_check_rejected_relented") == 1
    held = OutcomeCheck(site_hold([unit]), counter="c").hold_for_verdict({"findings": []})
    assert held and "app/db.py:30" in held and "cleared_sites" in held


def test_the_site_check_stands_down_on_the_final_turn():
    unit = _unit([_site("app/db.py", 30, "sql", "CWE-89")], ["injection-sink"])
    gate = OutcomeCheck(site_hold([unit]), counter="c", stand_down=lambda: True)
    assert gate.hold_for_verdict({"findings": []}) is None
    assert COUNTERS.get("c_stood_down") == 1


def test_an_unanswered_site_is_counted_after_the_session(tmp_path):
    unit = _unit([_site("app/db.py", 30, "sql", "CWE-89")], ["injection-sink"])
    reply = json.dumps({"unit_id": unit.id, "verdict": "refuted", "rationale": "r"})
    reduce_outcomes([unit], {unit.id: reply}, repo_root=str(tmp_path), inventory=set(),
                    sinks=unit.sinks)
    assert COUNTERS.get("s4_site_unanswered") == 1


@pytest.mark.parametrize("cwe", ["CWE-089", "cwe-89", "89"])
def test_a_threat_cwe_in_another_spelling_still_picks_its_own_site(cwe):
    from vvaharness.pipeline.stages.s2.outcomes import _stamp_categories
    sites = [_site("app.py", 5, "csrf", "CWE-352"), _site("app.py", 5, "sql", "CWE-89")]
    tm = ThreatModel(threats=[_threat(cwe=cwe, related_sinks=[["app.py", 5]])])
    _stamp_categories(tm, make_ctx(unsafe_sinks=sites))
    assert tm.threats[0].category == category_of("sql")
