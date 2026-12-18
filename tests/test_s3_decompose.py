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

"""Behavioral tests for s3_decompose: the one-InvestigationUnit-per-threat
producer and the deterministic joins it performs. This stage has exactly one
producer — a threat with no validated surface file gets no unit, by design.
"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Literal

import pytest
from fixtures.ctx_builders import make_ctx

from vvaharness.codegraph.security.reach import CodeIndex, Symbol
from vvaharness.codegraph.security.view import EntryPointNode, SecurityView
from vvaharness.codegraph.security.view import Sink as ViewSink
from vvaharness.codegraph.security.view import Source as ViewSource
from vvaharness.models import (
    CVE,
    EntryPoint,
    ModuleInfo,
    Sink,
    TaskManifest,
    Threat,
    ThreatModel,
    UnitSize,
)
from vvaharness.pipeline.stages import s3_decompose
from vvaharness.util.counters import COUNTERS


# Global-state isolation: _count_loc consults a module-level byte cache
# (_LOC_CACHE) and tasks read process-wide COUNTERS; reset both.
@pytest.fixture(autouse=True)
def _reset_module_state(monkeypatch):
    monkeypatch.setattr(s3_decompose, "_LOC_CACHE", {}, raising=True)
    COUNTERS.reset()
    yield
    COUNTERS.reset()


def _threat(tid: str, surface: str, surface_files: list[str], *, cwe: str = "",
           impact: Literal["low", "medium", "high", "critical", "existential"] = "high",
           likelihood: Literal["very_rare", "rare", "possible", "likely",
                               "almost_certain"] = "likely") -> Threat:
    return Threat(
        id=tid,
        threat=f"threat {tid}",
        actor="remote_unauth",
        surface=surface,
        surface_files=surface_files,
        asset="user-data",
        impact=impact,
        likelihood=likelihood,
        cwe=cwe,
    )


# ═════════════════════════════════════════════════════════════════════════════
# _investigation_units: one unit per threat, carrying the whole validated
# surface uncut — never split by community.
# ═════════════════════════════════════════════════════════════════════════════

def test_single_community_threat_yields_one_unit():
    ctx = make_ctx(
        all_files=["app/login.py", "app/session.py", "app/db.py"],
        entry_points=[EntryPoint(file="app/login.py", function="handle_login",
                                 kind="network", reachable_from_unauth=True)],
        modules=[ModuleInfo(name="auth",
                            files=["app/login.py", "app/session.py", "app/db.py"])],
        threat_model=ThreatModel(threats=[
            _threat("T1", "handle_login", ["app/login.py", "app/session.py"]),
        ]),
    )
    manifest = TaskManifest(units=[])

    n = s3_decompose._investigation_units(manifest, ctx)

    assert n == 1
    unit = manifest.units[0]
    assert unit.id == "threat-t1"
    assert set(unit.files) == {"app/login.py", "app/session.py"}
    assert unit.entry_points[0].function == "handle_login"
    assert unit.related_cves == []


def test_threat_resolved_against_a_matching_entry_point_gets_reach_narrowed_sinks():
    """A threat whose surface names a specific entry point gets only the sinks the graph's
    reach-walk says that entry point can actually reach -- not every sink in the file."""
    view = SecurityView(
        entry_points={"sym1": EntryPointNode(label="handle_login", kind="network",
                                             path="app/login.py", line1=10, end1=20)},
        sinks=[
            ViewSink(path="app/login.py", line=15, callee="execute", family="sql",
                     construction="", symbol_id="sym1", status="reached", entry="handle_login",
                     cwe="CWE-89"),
            # A different sink in the same file, reached from a DIFFERENT entry -- must be
            # excluded from this threat's unit even though it shares the file.
            ViewSink(path="app/login.py", line=99, callee="eval", family="code-eval",
                     construction="", symbol_id="sym2", status="reached", entry="other_handler",
                     cwe="CWE-94"),
        ],
    )
    ctx = make_ctx(
        all_files=["app/login.py", "app/session.py"],
        unsafe_sinks=[Sink(file="app/login.py", line=15, function="execute", cwe=["CWE-89"]),
                     Sink(file="app/login.py", line=99, function="eval", cwe=["CWE-94"])],
        threat_model=ThreatModel(threats=[
            _threat("T1", "handle_login", ["app/login.py", "app/session.py"], cwe="CWE-89"),
        ]),
        graph_handle=SimpleNamespace(security_view=view),
    )
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    unit = manifest.units[0]
    assert unit.reach_resolved is True
    assert [(s.file, s.line, s.function) for s in unit.sinks] == [("app/login.py", 15, "execute")]
    assert unit.sinks[0].cwe == ["CWE-89"]


@pytest.mark.parametrize(("cwe", "expected"), [
    ("CWE-89", [("app/login.py", 15)]),
    ("CWE-307", [("app/login.py", 40)]),
    ("CWE-79", [("app/session.py", 3)]),
])
def test_reach_narrowing_keeps_the_unit_files_weakness_and_template_sites_of_its_class(cwe, expected):
    view = SecurityView(
        entry_points={"sym1": EntryPointNode(label="handle_login", kind="network",
                                             path="app/login.py", line1=10, end1=20)},
        sinks=[
            ViewSink(path="app/login.py", line=15, callee="execute", family="sql",
                     construction="", symbol_id="sym1", status="reached", entry="handle_login",
                     cwe="CWE-89"),
            ViewSink(path="app/login.py", line=40, callee="credential check", family="auth-throttle",
                     construction="", symbol_id="sym2", status="internal", entry="", cwe="CWE-307"),
            ViewSink(path="app/session.py", line=3, callee="unescaped output", family="template",
                     construction="", symbol_id="", status="import", entry="", cwe="CWE-79"),
            ViewSink(path="app/other.py", line=5, callee="csrf", family="csrf",
                     construction="", symbol_id="", status="import", entry="", cwe="CWE-352"),
        ],
    )
    ctx = make_ctx(
        all_files=["app/login.py", "app/session.py", "app/other.py"],
        unsafe_sinks=[Sink(file="app/login.py", line=15, function="execute", cwe=["CWE-89"])],
        threat_model=ThreatModel(threats=[
            _threat("T1", "handle_login", ["app/login.py", "app/session.py"], cwe=cwe),
        ]),
        graph_handle=SimpleNamespace(security_view=view),
    )
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    assert [(s.file, s.line) for s in manifest.units[0].sinks] == expected


def test_threat_naming_a_chain_confirmed_sink_resolves_via_chain_and_wins():
    """A threat naming a sink in `related_sinks` that the graph also confirms a source reaches
    resolves via `_resolve_chain` -- sets chain_resolved (and reach_resolved) -- even when a
    matching entry point would also resolve the narrow path, since the chain is checked first."""
    index = CodeIndex(symbols={
        "sym1": Symbol(id="sym1", name="handle_login", path="app/login.py", start=10, end=20,
                       body=""),
    })
    view = SecurityView(
        index=index,
        entry_points={"sym1": EntryPointNode(label="handle_login", kind="network",
                                             path="app/login.py", line1=10, end1=20)},
        sinks=[
            ViewSink(path="app/login.py", line=15, callee="execute", family="sql",
                     construction="", symbol_id="sym1", status="reached", entry="handle_login",
                     cwe="CWE-89"),
        ],
        sources=[ViewSource(path="app/login.py", line=11, name="request.form", symbol_id="sym1")],
    )
    ctx = make_ctx(
        all_files=["app/login.py", "app/session.py"],
        unsafe_sinks=[Sink(file="app/login.py", line=15, function="execute", cwe=["CWE-89"])],
        threat_model=ThreatModel(threats=[
            Threat(id="T1", threat="t1", actor="remote_unauth", surface="handle_login",
                   surface_files=["app/login.py", "app/session.py"], asset="user-data",
                   impact="high", likelihood="likely",
                   related_sinks=[("app/login.py", 15)]),
        ]),
        graph_handle=SimpleNamespace(security_view=view),
    )
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    unit = manifest.units[0]
    assert unit.chain_resolved is True
    assert unit.reach_resolved is True
    assert [(s.file, s.line, s.function) for s in unit.sinks] == [("app/login.py", 15, "execute")]


def test_reach_join_lists_a_shared_helpers_sink_for_every_route_that_calls_it():
    """A helper two routes call holds a sink: both routes' units list it, whatever entry label the walk stored."""
    index = CodeIndex(
        symbols={"h1": Symbol(id="h1", name="list_users", path="app/api.py", start=10, end=20, body=""),
                 "h2": Symbol(id="h2", name="more_users", path="app/api.py", start=22, end=30, body=""),
                 "q": Symbol(id="q", name="run_query", path="app/db.py", start=1, end=8, body="")},
        calls={"h1": {"q"}, "h2": {"q"}})
    view = SecurityView(
        index=index,
        entry_points={
            "h1": EntryPointNode(label="route /users", kind="http-route", path="app/api.py",
                                 line1=10, end1=20),
            "h2": EntryPointNode(label="route /more", kind="http-route", path="app/api.py",
                                 line1=22, end1=30)},
        # The walk stored the flow label of the first handler that reached the helper
        sinks=[ViewSink(path="app/db.py", line=5, callee="execute", family="sql", construction="",
                        symbol_id="q", status="reached", entry="flow list_users", cwe="CWE-89")],
    )
    ctx = make_ctx(
        all_files=["app/api.py", "app/db.py"],
        threat_model=ThreatModel(threats=[
            _threat("T1", "route /users handler", ["app/api.py", "app/db.py"], cwe="CWE-89"),
            _threat("T2", "route /more handler", ["app/api.py", "app/db.py"], cwe="CWE-89"),
        ]),
        graph_handle=SimpleNamespace(security_view=view),
    )
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    assert [[(s.file, s.line) for s in u.sinks] for u in manifest.units] == [
        [("app/db.py", 5)], [("app/db.py", 5)]]


def test_threat_with_no_resolvable_entry_point_falls_back_to_the_broad_file_join():
    """No entry point in this threat's own files plausibly matches its surface wording --
    falls back to today's broad file-level sink join, unchanged."""
    view = SecurityView(
        entry_points={"sym1": EntryPointNode(label="totally_unrelated_name", kind="network",
                                             path="app/login.py", line1=10, end1=20)},
        sinks=[],
    )
    ctx = make_ctx(
        all_files=["app/login.py"],
        unsafe_sinks=[Sink(file="app/login.py", line=15, function="execute", cwe=["CWE-89"])],
        threat_model=ThreatModel(threats=[
            _threat("T1", "nothing-like-the-entry-point-label", ["app/login.py"], cwe="CWE-89"),
        ]),
        graph_handle=SimpleNamespace(security_view=view),
    )
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    unit = manifest.units[0]
    assert unit.reach_resolved is False
    assert [(s.file, s.line, s.function) for s in unit.sinks] == [("app/login.py", 15, "execute")]


def test_threat_spanning_many_communities_yields_one_unit_not_many():
    """A threat whose surface crosses N Leiden communities still yields
    exactly ONE unit, whose `communities` field lists all N module names —
    the community label is an annotation, never a splitter."""
    ctx = make_ctx(
        all_files=["a/x.py", "b/y.py", "c/z.py"],
        modules=[
            ModuleInfo(name="mod-a", files=["a/x.py"]),
            ModuleInfo(name="mod-b", files=["b/y.py"]),
            ModuleInfo(name="mod-c", files=["c/z.py"]),
        ],
        threat_model=ThreatModel(threats=[
            _threat("T1", "cross-module threat", ["a/x.py", "b/y.py", "c/z.py"]),
        ]),
    )
    manifest = TaskManifest(units=[])

    n = s3_decompose._investigation_units(manifest, ctx)

    assert n == 1
    unit = manifest.units[0]
    assert set(unit.files) == {"a/x.py", "b/y.py", "c/z.py"}
    assert unit.communities == ["mod-a", "mod-b", "mod-c"]


def test_file_in_no_module_gets_a_synthetic_community_label():
    ctx = make_ctx(
        all_files=["orphan.py", "mod/a.py"],
        modules=[ModuleInfo(name="mod", files=["mod/a.py"])],
        threat_model=ThreatModel(threats=[
            _threat("T1", "t", ["orphan.py", "mod/a.py"]),
        ]),
    )
    manifest = TaskManifest(units=[])

    n = s3_decompose._investigation_units(manifest, ctx)

    assert n == 1
    unit = manifest.units[0]
    assert set(unit.files) == {"orphan.py", "mod/a.py"}
    assert unit.communities == ["file:orphan.py", "mod"]


def test_empty_surface_files_yields_no_unit():
    ctx = make_ctx(
        all_files=["a.py"],
        threat_model=ThreatModel(threats=[_threat("T1", "t", [])]),
    )
    manifest = TaskManifest(units=[])

    n = s3_decompose._investigation_units(manifest, ctx)

    assert n == 0
    assert manifest.units == []
    # Deliberately NOT a COUNTERS bump (see manifest.threats_without_unit's
    # precedent, unreachable_files, and its docstring in this same function):
    # a bump-based counter resets on --resume past s3, so the dropped threat
    # is recorded on the checkpointed manifest field instead.
    assert manifest.threats_without_unit == ["T1"]
    assert "s3_unit_no_validated_surface" not in COUNTERS.snapshot()


def test_s3_derived_list_matches_the_recorded_one_on_a_fresh_run():
    """The list reconciled from the minted units equals s3's own record on a fresh run."""
    tm = ThreatModel(threats=[_threat("T1", "t", ["a.py"]), _threat("T2", "t", []),
                              _threat("T3", "t", ["zzz.py"]), _threat("T4", "t", ["b.py"])])
    ctx = make_ctx(all_files=["a.py", "b.py"], threat_model=tm)
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    assert [u.id for u in manifest.units] == ["threat-t1", "threat-t4"]
    assert manifest.threats_without_unit == ["T2", "T3"]
    assert manifest.threats_without_unit_for(tm) == manifest.threats_without_unit


def test_surface_file_not_in_all_files_is_dropped():
    ctx = make_ctx(
        all_files=["a.py"],
        threat_model=ThreatModel(threats=[_threat("T1", "t", ["a.py", "hallucinated.py"])]),
    )
    manifest = TaskManifest(units=[])

    n = s3_decompose._investigation_units(manifest, ctx)

    assert n == 1
    assert manifest.units[0].files == ["a.py"]


def test_unit_count_is_uncapped_across_many_threats():
    all_files = [f"m{i}/f.py" for i in range(40)]
    modules = [ModuleInfo(name=f"m{i}", files=[f"m{i}/f.py"]) for i in range(40)]
    threats = [_threat(f"T{i}", f"t{i}", [f"m{i}/f.py"]) for i in range(40)]
    ctx = make_ctx(all_files=all_files, modules=modules,
                   threat_model=ThreatModel(threats=threats))
    manifest = TaskManifest(units=[])

    n = s3_decompose._investigation_units(manifest, ctx)

    assert n == 40


def test_threat_id_falls_back_to_list_position_when_unset():
    t = Threat(threat="t", actor="remote_unauth", surface="s",
              surface_files=["a.py"], asset="x", impact="high", likelihood="likely")
    assert t.id == ""
    ctx = make_ctx(all_files=["a.py"], threat_model=ThreatModel(threats=[t]))
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    assert manifest.units[0].id == "threat-t1"


def test_id_collision_gets_a_numeric_suffix():
    """Two threats whose ids fold to the same slug (case-insensitive) must
    not silently overwrite one unit with another."""
    ctx = make_ctx(
        all_files=["a.py", "b.py"],
        threat_model=ThreatModel(threats=[
            _threat("T1", "first", ["a.py"]),
            _threat("t1", "second", ["b.py"]),
        ]),
    )
    manifest = TaskManifest(units=[])

    n = s3_decompose._investigation_units(manifest, ctx)

    assert n == 2
    ids = {u.id for u in manifest.units}
    assert ids == {"threat-t1", "threat-t1-2"}


def test_each_unit_maps_to_its_own_threat_when_ids_fold_together():
    tm = ThreatModel(threats=[_threat("T1", "first", ["a.py"]), _threat("t1", "second", ["b.py"]),
                              _threat("T3", "third", ["a.py"]), _threat("t3", "fourth", [])])
    ctx = make_ctx(all_files=["a.py", "b.py"], threat_model=tm)
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    assert (manifest.threats_by_unit(tm), manifest.threats_without_unit_for(tm)) == (
        {"threat-t1": ("T1",), "threat-t1-2": ("t1",), "threat-t3": ("T3",)}, ["t3"])


def test_risk_rank_orders_by_impact_and_likelihood():
    ctx = make_ctx(
        all_files=["a.py", "b.py"],
        threat_model=ThreatModel(threats=[
            _threat("T1", "low urgency", ["a.py"], impact="low", likelihood="very_rare"),
            _threat("T2", "high urgency", ["b.py"], impact="existential",
                   likelihood="almost_certain"),
        ]),
    )
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    by_id = {u.id: u.risk_rank for u in manifest.units}
    assert by_id["threat-t2"] < by_id["threat-t1"]  # lower number = higher priority


def test_no_threat_model_yields_no_units():
    ctx = make_ctx(all_files=["a.py"])
    manifest = TaskManifest(units=[])

    n = s3_decompose._investigation_units(manifest, ctx)

    assert n == 0


def test_sinks_and_entry_points_join_on_files_membership():
    ctx = make_ctx(
        all_files=["app/login.py", "app/db.py", "other/x.py"],
        entry_points=[
            EntryPoint(file="app/login.py", function="handle_login",
                      kind="network", reachable_from_unauth=True),
            EntryPoint(file="other/x.py", function="unrelated",
                      kind="network", reachable_from_unauth=True),
        ],
        unsafe_sinks=[
            Sink(file="app/db.py", line=10, function="run_query", cwe=["CWE-89"]),
            Sink(file="other/x.py", line=1, function="unrelated_sink", cwe=["CWE-1"]),
        ],
        threat_model=ThreatModel(threats=[
            _threat("T1", "handle_login", ["app/login.py", "app/db.py"], cwe="CWE-89"),
        ]),
    )
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    unit = manifest.units[0]
    assert [s.file for s in unit.sinks] == ["app/db.py"]
    assert [e.function for e in unit.entry_points] == ["handle_login"]
    assert unit.cwes == ["CWE-89"]


def _classed_sinks() -> list[Sink]:
    return [
        Sink(file="app/db.py", line=10, function="execute", cwe=["CWE-89"],
             family="sql", category="injection-sink"),
        Sink(file="app/db.py", line=20, function="system", cwe=["CWE-78"],
             family="command", category="injection-sink"),
        Sink(file="app/db.py", line=30, function="md5", cwe=["CWE-328"],
             family="weak-password-hash", category="weak-crypto"),
    ]


def test_unit_carries_only_the_threats_class():
    ctx = make_ctx(
        all_files=["app/db.py"],
        unsafe_sinks=_classed_sinks(),
        threat_model=ThreatModel(threats=[_threat("T1", "db", ["app/db.py"], cwe="cwe_89")]),
    )
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    unit = manifest.units[0]
    assert unit.cwes == ["CWE-89"]
    assert unit.categories == ["injection-sink"]
    assert [(s.line, s.family) for s in unit.sinks] == [(10, "sql")]


def test_threat_over_files_holding_no_site_of_its_class_lists_no_site():
    ctx = make_ctx(
        all_files=["app/db.py"],
        unsafe_sinks=_classed_sinks(),
        threat_model=ThreatModel(threats=[_threat("T1", "db", ["app/db.py"], cwe="CWE-307")]),
    )
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    assert manifest.units[0].cwes == ["CWE-307"]
    assert manifest.units[0].sinks == []


@pytest.mark.parametrize("label", ["", "CWE-20"])
def test_threat_with_no_specific_cwe_takes_the_commonest_class_of_the_sites_it_cites(label):
    threat = _threat("T1", "db", ["app/db.py"], cwe=label)
    threat.related_sinks = [("app/db.py", 10), ("app/db.py", 20)]
    sinks = _classed_sinks()
    sinks.append(Sink(file="app/db.py", line=20, function="popen", cwe=["CWE-78"],
                      family="command", category="injection-sink"))
    ctx = make_ctx(all_files=["app/db.py"], unsafe_sinks=sinks,
                   threat_model=ThreatModel(threats=[threat]))
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    unit = manifest.units[0]
    assert unit.cwes == ["CWE-78"]
    assert {s.line for s in unit.sinks} == {10, 20}


def test_threat_with_no_class_owns_only_the_sites_it_cites():
    threat = _threat("T1", "db", ["app/db.py"])
    threat.category = "weak-crypto"
    threat.related_sinks = [("app/db.py", 30)]
    sinks = _classed_sinks()
    sinks[2].cwe = []
    ctx = make_ctx(all_files=["app/db.py"], unsafe_sinks=sinks,
                   threat_model=ThreatModel(threats=[threat]))
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    unit = manifest.units[0]
    assert unit.cwes == []
    assert unit.categories == ["weak-crypto"]
    assert [s.line for s in unit.sinks] == [30]


def test_related_cves_join_on_affected_files_intersection():
    ctx = make_ctx(
        all_files=["a.py", "b.py"],
        known_cves=[
            CVE(id="CVE-2024-1", summary="hit", affected_files=["a.py"]),
            CVE(id="CVE-2024-2", summary="miss", affected_files=["z.py"]),
        ],
        threat_model=ThreatModel(threats=[_threat("T1", "t", ["a.py"])]),
    )
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    assert manifest.units[0].related_cves == ["CVE-2024-1"]


def test_base_rank_offsets_a_second_call_on_the_same_manifest():
    """`_investigation_units` may run more than once against a growing
    manifest — the risk_rank of a later batch must be offset past the
    highest rank already present, not restart at 1."""
    ctx1 = make_ctx(all_files=["a.py"],
                    threat_model=ThreatModel(threats=[_threat("T1", "t", ["a.py"])]))
    manifest = TaskManifest(units=[])
    s3_decompose._investigation_units(manifest, ctx1)
    first_rank = manifest.units[0].risk_rank

    ctx2 = make_ctx(all_files=["b.py"],
                    threat_model=ThreatModel(threats=[_threat("T2", "t", ["b.py"])]))
    s3_decompose._investigation_units(manifest, ctx2)

    assert manifest.units[1].risk_rank > first_rank


# ═════════════════════════════════════════════════════════════════════════════
# _size_for: UnitSize.SMALL/MEDIUM/LARGE from summed LOC, strict `<` at both
# boundaries.
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize("loc,expected", [
    (0, UnitSize.SMALL),
    (1_999, UnitSize.SMALL),
    (2_000, UnitSize.MEDIUM),
    (7_999, UnitSize.MEDIUM),
    (8_000, UnitSize.LARGE),
    (50_000, UnitSize.LARGE),
])
def test_size_for_boundaries(loc, expected):
    assert s3_decompose._size_for(loc) == expected


# ═════════════════════════════════════════════════════════════════════════════
# _coverage_report: files named by no unit at all.
# ═════════════════════════════════════════════════════════════════════════════

def test_coverage_report_lists_files_no_unit_covers():
    ctx = make_ctx(all_files=["a.py", "b.py", "c.py"])
    manifest = TaskManifest(units=[])
    s3_decompose._investigation_units(
        manifest,
        make_ctx(all_files=["a.py", "b.py", "c.py"],
                threat_model=ThreatModel(threats=[_threat("T1", "t", ["a.py"])])),
    )

    unreachable = s3_decompose._coverage_report(manifest, ctx)

    assert unreachable == ["b.py", "c.py"]
    # Deliberately NOT a COUNTERS bump here (see the function's own
    # docstring): util.metrics.build() reads this same list back off
    # TaskManifest.unreachable_files, the resume-safe source, since this
    # function never re-runs on a --resume past s3.
    assert "s3_unreachable_files" not in COUNTERS.snapshot()


def test_coverage_report_empty_when_every_file_is_covered():
    ctx = make_ctx(all_files=["a.py"])
    manifest = TaskManifest(units=[])
    s3_decompose._investigation_units(
        manifest,
        make_ctx(all_files=["a.py"],
                threat_model=ThreatModel(threats=[_threat("T1", "t", ["a.py"])])),
    )

    assert s3_decompose._coverage_report(manifest, ctx) == []
    assert "s3_unreachable_files" not in COUNTERS.snapshot()


# ═════════════════════════════════════════════════════════════════════════════
# _count_loc is memoized.
# ═════════════════════════════════════════════════════════════════════════════

def test_count_loc_reads_the_file_at_most_once(tmp_path, monkeypatch):
    p = tmp_path / "f.py"
    p.write_text("a\nb\nc\n", encoding="utf-8")
    real_open = Path.open
    opens: list[Path] = []

    def counting_open(self, *a, **kw):
        opens.append(self)
        return real_open(self, *a, **kw)

    monkeypatch.setattr(Path, "open", counting_open)

    first = s3_decompose._count_loc(p)
    second = s3_decompose._count_loc(p)

    assert first == second == 3
    assert opens.count(p) == 1


# ═════════════════════════════════════════════════════════════════════════════
# run(): threats -> units, tag languages, report coverage, return.
# ═════════════════════════════════════════════════════════════════════════════

def _sql_sink(line: int = 4) -> Sink:
    return Sink(file="app.py", line=line, function="execute", cwe=["CWE-89"],
                family="sql", category="injection-sink")


def test_two_threats_of_one_class_over_the_same_sites_fold_into_one_unit(tmp_path):
    (tmp_path / "app.py").write_text("def f(name):\n    pass\n", encoding="utf-8")
    ctx = make_ctx(
        repo_root=str(tmp_path),
        all_files=["app.py"],
        unsafe_sinks=[_sql_sink()],
        threat_model=ThreatModel(threats=[
            _threat("T1", "do_GET", ["app.py"], cwe="CWE-89"),
            _threat("T2", "unrelated", ["app.py"], cwe="CWE-89"),
        ]),
    )

    manifest = s3_decompose.run(ctx, SimpleNamespace(step3=SimpleNamespace()))

    (unit,) = manifest.units
    assert [unit.threat_id, *unit.merged_threat_ids] == ["T1", "T2"]
    assert unit.merged_claims == ["threat-t2: threat T2"]
    assert unit.cwes == ["CWE-89"]


def test_two_threats_of_different_classes_over_the_same_site_stay_two_units(tmp_path):
    (tmp_path / "app.py").write_text("def f(name):\n    pass\n", encoding="utf-8")
    ctx = make_ctx(
        repo_root=str(tmp_path),
        all_files=["app.py"],
        unsafe_sinks=[_sql_sink()],
        threat_model=ThreatModel(threats=[
            _threat("T1", "do_GET", ["app.py"], cwe="CWE-89"),
            _threat("T2", "do_GET", ["app.py"], cwe="CWE-79"),
        ]),
    )
    threat = ctx.threat_model.threats[1]
    threat.related_sinks = [("app.py", 4)]

    manifest = s3_decompose.run(ctx, SimpleNamespace(step3=SimpleNamespace()))

    assert [(u.id, u.cwes, u.merged_threat_ids) for u in manifest.units] == [
        ("threat-t1", ["CWE-89"], []), ("threat-t2", ["CWE-79"], [])]


def test_a_merged_threats_own_files_stay_in_the_host_units_scope(tmp_path):
    (tmp_path / "app.py").write_text("def f(name):\n    pass\n", encoding="utf-8")
    (tmp_path / "comments.html").write_text("<p>{{ name }}</p>\n", encoding="utf-8")
    ctx = make_ctx(
        repo_root=str(tmp_path),
        all_files=["app.py", "comments.html"],
        unsafe_sinks=[_sql_sink()],
        threat_model=ThreatModel(threats=[
            _threat("T1", "do_GET", ["app.py"], cwe="CWE-89"),
            _threat("T2", "stored xss", ["app.py", "comments.html"], cwe="CWE-89"),
        ]),
    )
    manifest = s3_decompose.run(ctx, SimpleNamespace(step3=SimpleNamespace()))
    assert len(manifest.units) == 1
    assert "comments.html" in manifest.units[0].files
    assert manifest.threats_without_unit_for(ctx.threat_model) == []


def test_a_merged_threats_files_bring_their_entry_points_cves_communities_and_size(tmp_path):
    (tmp_path / "app.py").write_text("def f(name):\n    pass\n", encoding="utf-8")
    (tmp_path / "views.py").write_text("x = 1\n" * 2_500, encoding="utf-8")
    ctx = make_ctx(
        repo_root=str(tmp_path),
        all_files=["app.py", "views.py"],
        unsafe_sinks=[_sql_sink()],
        entry_points=[EntryPoint(file="views.py", function="show", kind="network",
                                 reachable_from_unauth=True)],
        known_cves=[CVE(id="CVE-2024-9", summary="s", affected_files=["views.py"])],
        modules=[ModuleInfo(name="web", files=["views.py"])],
        threat_model=ThreatModel(threats=[
            _threat("T1", "do_GET", ["app.py"], cwe="CWE-89"),
            _threat("T2", "stored xss", ["app.py", "views.py"], cwe="CWE-89"),
        ]),
    )
    manifest = s3_decompose.run(ctx, SimpleNamespace(step3=SimpleNamespace()))
    (unit,) = manifest.units
    assert [e.function for e in unit.entry_points] == ["show"]
    assert unit.related_cves == ["CVE-2024-9"]
    assert "web" in unit.communities
    assert unit.size == UnitSize.MEDIUM


def test_run_keeps_two_threats_with_disjoint_sinks_separate(tmp_path):
    (tmp_path / "app.py").write_text("def f(name):\n    pass\n", encoding="utf-8")
    ctx = make_ctx(
        repo_root=str(tmp_path),
        all_files=["app.py", "other.py"],
        unsafe_sinks=[Sink(file="app.py", line=4, function="execute", cwe=["CWE-89"])],
        threat_model=ThreatModel(threats=[
            _threat("T1", "do_GET", ["app.py"], cwe="CWE-89"),
            _threat("T2", "other", ["other.py"], cwe="CWE-89"),
        ]),
    )
    cfg = SimpleNamespace(step3=SimpleNamespace())

    manifest = s3_decompose.run(ctx, cfg)

    assert len(manifest.units) == 2
    assert all(u.merged_threat_ids == [] for u in manifest.units)


def test_run_caps_merges_at_three_then_starts_a_new_unit(tmp_path):
    (tmp_path / "app.py").write_text("def f(name):\n    pass\n", encoding="utf-8")
    ctx = make_ctx(
        repo_root=str(tmp_path),
        all_files=["app.py"],
        unsafe_sinks=[_sql_sink()],
        threat_model=ThreatModel(threats=[
            _threat(f"T{n}", "do_GET", ["app.py"], cwe="CWE-89") for n in range(1, 6)
        ]),
    )

    manifest = s3_decompose.run(ctx, SimpleNamespace(step3=SimpleNamespace()))

    # T1 absorbs T2+T3 (cap 3 total); T4 starts a second unit and absorbs T5.
    assert sorted(len(u.merged_threat_ids) for u in manifest.units) == [1, 2]


def test_run_yields_no_units_when_no_threat_names_any_file():
    ctx = make_ctx(all_files=["a.py", "b.py"], threat_model=ThreatModel(threats=[]))
    cfg = SimpleNamespace(step3=SimpleNamespace())

    manifest = s3_decompose.run(ctx, cfg)

    assert manifest.units == [], (
        "a threat with no validated surface file gets no unit — that is "
        "the intended, accepted behaviour, not a bug"
    )
    assert manifest.unreachable_files == ["a.py", "b.py"]


def test_run_produces_a_unit_per_threat_with_languages_tagged(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "authz.py").write_text(
        "def allow(user):\n    return True\n", encoding="utf-8")
    ctx = make_ctx(
        repo_root=str(tmp_path),
        all_files=["src/authz.py"],
        threat_model=ThreatModel(threats=[
            _threat("T7", "rbac policy", ["src/authz.py"]),
        ]),
    )
    cfg = SimpleNamespace(step3=SimpleNamespace())

    manifest = s3_decompose.run(ctx, cfg)

    assert len(manifest.units) == 1
    unit = manifest.units[0]
    assert unit.id == "threat-t7"
    assert unit.languages == ["python"]
    assert manifest.unreachable_files == []


def test_run_sorted_units_puts_the_highest_risk_first(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("x = 1\n", encoding="utf-8")
    ctx = make_ctx(
        repo_root=str(tmp_path),
        all_files=["a.py", "b.py"],
        threat_model=ThreatModel(threats=[
            _threat("T1", "low", ["a.py"], impact="low", likelihood="very_rare"),
            _threat("T2", "high", ["b.py"], impact="existential",
                   likelihood="almost_certain"),
        ]),
    )
    cfg = SimpleNamespace(step3=SimpleNamespace())

    manifest = s3_decompose.run(ctx, cfg)

    assert manifest.sorted_units()[0].id == "threat-t2"


def test_investigation_units_prints_the_coverage_summary_when_nothing_was_minted(capsys):
    # The zero-unit case used to skip the stage total, so a whole-scan wipe printed only
    # per-threat lines and no "0 unit(s) from 0/N" signature.
    ctx = make_ctx(
        all_files=["a.py"],
        threat_model=ThreatModel(threats=[_threat("T1", "t", [])]),
    )
    s3_decompose._investigation_units(TaskManifest(units=[]), ctx)
    assert ("[s3] threats: 0 unit(s) from 0/1 threat(s) with a validated surface"
            in capsys.readouterr().err)


def test_unclaimed_site_becomes_one_sweep_unit_and_ledger_entry(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "db.py").write_text("x = 1\n", encoding="utf-8")
    ctx = make_ctx(
        repo_root=str(tmp_path),
        all_files=["app/db.py"],
        unsafe_sinks=_classed_sinks(),
        threat_model=ThreatModel(threats=[_threat("T1", "db", ["app/db.py"], cwe="CWE-89")]),
    )

    manifest = s3_decompose.run(ctx, SimpleNamespace(step3=SimpleNamespace(sweep_max_sites=1)))

    threat, *sweeps = manifest.sorted_units()
    assert threat.id == "threat-t1"
    assert [(u.id, u.threat_id, [s.line for s in u.sinks]) for u in sweeps] == [
        ("sweep-command-1", "", [20]), ("sweep-cwe-328-1", "", [30])]
    assert all(u.risk_rank > threat.risk_rank and len(u.cwes) == 1 for u in sweeps)
    assert [(d.site_key, d.state, d.owner_unit_id) for d in manifest.site_ledger] == [
        ("app/db.py:10:execute", "claimed", "threat-t1"),
        ("app/db.py:20:system", "swept", "sweep-command-1"),
        ("app/db.py:30:md5", "swept", "sweep-cwe-328-1")]


def test_sweep_units_beyond_the_unit_cap_leave_their_sites_unclaimed(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "db.py").write_text("x = 1\n", encoding="utf-8")
    ctx = make_ctx(
        repo_root=str(tmp_path),
        all_files=["app/db.py"],
        unsafe_sinks=_classed_sinks(),
        threat_model=ThreatModel(threats=[_threat("T1", "db", ["app/db.py"], cwe="CWE-89")]),
    )

    manifest = s3_decompose.run(
        ctx, SimpleNamespace(step3=SimpleNamespace(sweep_max_sites=1, sweep_max_units=1)))

    assert [u.id for u in manifest.units] == ["threat-t1", "sweep-command-1"]
    assert [(d.site_key, d.state) for d in manifest.site_ledger] == [
        ("app/db.py:10:execute", "claimed"), ("app/db.py:20:system", "swept"),
        ("app/db.py:30:md5", "unclaimed")]


def test_sweep_groups_hold_one_class_and_at_most_the_site_cap():
    from vvaharness.pipeline.stages.s3.ledger import sweep_groups

    sites = [Sink(file="b.py", line=n, function="execute", cwe=["CWE-89"], family="sql")
             for n in (3, 1, 2)]
    sites.append(Sink(file="a.py", line=9, function="system", cwe=["CWE-78"], family="command"))

    groups = sweep_groups(sites, 2)

    assert [(cls, [(s.file, s.line) for s in g]) for cls, g in groups] == [
        ("command", [("a.py", 9)]), ("sql", [("b.py", 1), ("b.py", 2)]), ("sql", [("b.py", 3)])]


def test_sweep_of_sites_without_a_cwe_takes_the_rule_familys_cwe(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    ctx = make_ctx(
        repo_root=str(tmp_path),
        all_files=["a.py"],
        unsafe_sinks=[Sink(file="a.py", line=1, function="csrf", family="csrf",
                           category="missing-control")],
        threat_model=ThreatModel(threats=[_threat("T1", "a", ["a.py"], cwe="CWE-89")]),
    )

    manifest = s3_decompose.run(ctx, SimpleNamespace(step3=SimpleNamespace()))

    sweep = next(u for u in manifest.units if u.id.startswith("sweep-"))
    assert sweep.cwes == ["CWE-352"]


def test_vague_label_with_no_cited_class_keeps_the_category_s2_stamped():
    threat = _threat("T1", "db", ["app/db.py"], cwe="CWE-20")
    threat.category = "weak-crypto"
    ctx = make_ctx(all_files=["app/db.py"], threat_model=ThreatModel(threats=[threat]))
    manifest = TaskManifest(units=[])

    s3_decompose._investigation_units(manifest, ctx)

    assert manifest.units[0].categories == ["weak-crypto"]


def test_cluster_sibling_cwes_share_one_class_label():
    from vvaharness.codegraph.security.categories import weakness_class

    assert weakness_class("CWE-564") == weakness_class("CWE-89") == "sql"
    assert weakness_class("CWE-23") == weakness_class("CWE-22") == "path"
