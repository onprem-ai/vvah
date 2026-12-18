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

"""S8's deterministic chain builder: capability classes, link rules, the reach gate, the cap, the text."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from vvaharness.codegraph.security import reach as _reach
from vvaharness.codegraph.security.view import UNREACHED
from vvaharness.models import ContextPackage, Finding, Severity, VulnClass
from vvaharness.models.scan.surface import EntryPoint
from vvaharness.models.scan.threat import Threat, ThreatModel
from vvaharness.pipeline.stages import s8_chain
from vvaharness.pipeline.stages.s8 import links as L


def _f(file: str, line: int, cwe: str, title: str = "", chunk: str = "chunk",
       severity: Severity = Severity.HIGH, **over) -> Finding:
    return Finding(file=file, line_start=line, line_end=line, cwe=cwe,
                   title=title or f"{cwe} at {file}:{line}", vuln_class=VulnClass.OTHER,
                   chunk_id=chunk, severity=severity, **over)


class _View:
    """A SecurityView stand-in: functions by (file, span), entry labels, call edges."""

    def __init__(self, funcs, entries=None, calls=None):
        self.funcs = funcs
        self.entries = entries or {}
        self.calls = calls or {}
        self.index = SimpleNamespace(symbols={sid: sid for sid, *_ in funcs})

    def resolve(self, file, symbol, line):
        hit = next((sid for sid, f, lo, hi in self.funcs if f == file and lo <= line <= hi), None)
        return SimpleNamespace(symbol_id=hit)

    def reach_of(self, sid):
        label = self.entries.get(sid)
        if label:
            return _reach.Reach(_reach.STATUS_REACHED, label)
        return _reach.Reach(_reach.STATUS_UNRESOLVED)

    def impact(self, sid, downstream):
        return [(s, 1) for s in self.calls.get(sid, ())]


def _ctx(repo_root=".", view=None, entry_files=(), threats=None) -> ContextPackage:
    ctx = ContextPackage(repo_root=str(repo_root), language="python",
                         entry_points=[EntryPoint(file=f, function="h", kind="network")
                                       for f in entry_files])
    if view is not None:
        ctx.graph_handle = SimpleNamespace(security_view=view)
    if threats is not None:
        ctx.threat_model = ThreatModel(threats=threats)
    return ctx


def _threat(tid: str, enables=()) -> Threat:
    return Threat(id=tid, threat="t", actor="remote_unauth", surface="s", surface_files=[],
                  asset="a", impact="high", likelihood="likely", enables=tuple(enables))


@pytest.mark.parametrize(("cwe", "want"), [
    ("CWE-78", {L.EXEC}), ("CWE-502", {L.EXEC}), ("CWE-1336", {L.EXEC}), ("CWE-89", {L.QUERY}),
    ("CWE-22", {L.FILE}), ("CWE-611", {L.FILE}), ("CWE-918", {L.FILE}),
    ("CWE-798", {L.SECRET}), ("CWE-916", {L.STORE}), ("CWE-256", {L.STORE}),
    ("CWE-287", {L.AUTHB}), ("CWE-863", {L.AUTHB}), ("CWE-347", {L.AUTHB}),
    ("CWE-915", set()), ("CWE-1321", set()), ("CWE-732", set()), ("CWE-276", set()),
    ("CWE-306", set()), ("CWE-862", set()), ("CWE-327", set()), ("CWE-330", set()),
    ("CWE-79", set()), ("CWE-209", set()),
    ("CWE-352", set()), ("CWE-307", set()), ("CWE-601", set()), ("CWE-1004", set()),
    ("CWE-614", set()), ("CWE-1275", set()), ("CWE-384", set()), ("CWE-613", set()),
    ("CWE-400", set()), (None, set()), ("not-a-cwe", set()),
])
def test_capability_comes_from_the_nearest_mitre_ancestor(cwe, want):
    assert L.capabilities_of(cwe) == frozenset(want)


@pytest.mark.parametrize("over", [{"channel": "posture"}, {"control_absence": True},
                                  {"category": "missing-control"},
                                  {"category": "insecure-setting"}])
def test_context_findings_carry_no_capability_and_never_link(over):
    context = _f("app.py", 10, "CWE-798", **over)
    assert L.contextual(context) and L.classes_of(context) == frozenset()
    findings = [_f("app.py", 30, "CWE-22"), context]
    reach = L._Reach(None, findings, frozenset())
    assert L.link_for(0, 1, findings, reach) is None
    assert L.link_for(1, 0, findings, reach) is None


@pytest.mark.parametrize(("cwe", "code", "want"), [
    ("CWE-22", "blob = open(os.path.join(root, key), 'rb').read()", {L.FILE}),
    ("CWE-22", "target.write_bytes(request.body)", {L.WRITE}),
    ("CWE-22", "with open(path, 'w') as fh:\n    fh.write(body)", {L.WRITE}),
    ("CWE-22", "<input name=\"lastName\" value=\"{{lastName}}\">", set()),
    ("CWE-22", "", {L.FILE}),
    ("CWE-918", "body = urllib.request.urlopen(url).read()", {L.FILE}),
    ("CWE-918", "r = requests.get('http://svc/' + name)", set()),
    ("CWE-611", "doc = etree.fromstring(body, parser)", {L.FILE}),
])
def test_file_access_is_read_off_the_cited_code(cwe, code, want):
    assert L.classes_of(_f("app.py", 10, cwe), code) == frozenset(want)


def test_reach_reads_the_window_below_the_finding(tmp_path):
    (tmp_path / "h.py").write_text("def handler(request):\n    x = 1\n"
                                   "    target.write_text(body)\n", encoding="utf-8")
    findings = [_f("h.py", 1, "CWE-22")]
    assert L._Reach(None, findings, frozenset(), str(tmp_path)).classes(0) == {L.WRITE}


def test_a_path_without_a_real_capability_hop_is_no_chain():
    findings = [_f("app.py", 10, "CWE-184"), _f("app.py", 30, "CWE-78")]
    reach = L._Reach(_View([("app.h", "app.py", 5, 40)], entries={"app.h": "GET /"}), findings,
                     frozenset())
    assert L.link_for(0, 1, findings, reach).precedence == L.PRECEDENCE_MITRE
    assert L.best_paths(findings, reach) == []


def test_can_precede_walks_ancestors():
    assert L.can_precede("CWE-113", "CWE-79")
    assert L.can_precede("CWE-113", "CWE-80")
    assert not L.can_precede("CWE-79", "CWE-113")
    assert not L.can_precede(None, "CWE-79")


def test_a_threat_model_enables_edge_alone_is_no_link():
    findings = [_f("a.py", 10, "CWE-400", chunk="threat-t1"),
                _f("b.py", 10, "CWE-400", chunk="threat-t2-2")]
    ctx = _ctx(threats=[_threat("T1", ["T2"]), _threat("T2")])
    assert L.chain_paths(findings, ctx)[1] == []
    assert L.link_for(0, 1, findings, L._Reach(None, findings, frozenset())) is None


def test_near_link_in_the_same_file_without_a_graph():
    findings = [_f("app.py", 10, "CWE-89"), _f("app.py", 40, "CWE-256")]
    reach = L._Reach(None, findings, frozenset())
    link = L.link_for(0, 1, findings, reach)
    assert link.precedence == L.PRECEDENCE_NEAR
    assert link.text("#1", "#2") == ("#1 reads the credential rows that #2 stores weakly, "
                                     "in the same code path.")


def test_no_graph_falls_back_to_near_and_enables_only():
    findings = [_f("a.py", 10, "CWE-89"), _f("b.py", 10, "CWE-256")]
    reach = L._Reach(None, findings, frozenset())
    assert L.link_for(0, 1, findings, reach) is None


def test_a_file_read_hands_over_any_committed_secret_outside_build_files():
    findings = [_f("app/views.py", 10, "CWE-22"), _f("app/settings.py", 3, "CWE-798"),
                _f("other/keys.py", 3, "CWE-798"), _f(".github/workflows/ci.yml", 3, "CWE-798")]
    reach = L._Reach(None, findings, frozenset())
    assert L.link_for(0, 1, findings, reach).precedence == L.PRECEDENCE_HANDOFF + 1
    assert L.link_for(0, 2, findings, reach).precedence == L.PRECEDENCE_HANDOFF + 2
    assert L.link_for(0, 3, findings, reach) is None
    assert L.link_for(0, 1, findings, reach).text("#1", "#2") == (
        "#1 reads the file that holds the secret #2 commits.")


def test_code_execution_hands_no_link_to_a_committed_secret():
    findings = [_f("app/run.py", 10, "CWE-78"), _f("app/settings.py", 3, "CWE-798"),
                _f("app/views.py", 10, "CWE-22")]
    reach = L._Reach(None, findings, frozenset({"app/run.py", "app/views.py"}))
    assert L.link_for(0, 1, findings, reach) is None
    assert [L.path_steps(p) for p in L.best_paths(findings, reach)] == [[2, 1]]


def test_a_target_outside_any_graph_function_gets_no_application_wide_link():
    findings = [_f("views.py", 10, "CWE-89"), _f("models.py", 3, "CWE-256")]
    view = _View([("views.search", "views.py", 5, 20)], entries={"views.search": "GET /s"})
    assert L.link_for(0, 1, findings, L._Reach(view, findings, frozenset())) is None


def test_same_location_is_never_a_link():
    findings = [_f("app.py", 10, "CWE-22"), _f("app.py", 10, "CWE-798")]
    assert L.link_for(0, 1, findings, L._Reach(None, findings, frozenset())) is None


def _graph_pair(calls):
    findings = [_f("views.py", 10, "CWE-89"), _f("store.py", 50, "CWE-256")]
    view = _View([("views.search", "views.py", 5, 20), ("store.save", "store.py", 40, 60)],
                 entries={"views.search": "GET /search"}, calls=calls)
    return findings, L._Reach(view, findings, frozenset())


def test_duplicates_are_one_location_or_one_class_close_by():
    findings = [_f("app.py", 10, "CWE-22"), _f("app.py", 14, "CWE-23"), _f("app.py", 16, "CWE-22"),
                _f("app.py", 12, "CWE-798"), _f("app.py", 10, "CWE-798")]
    reach = L._Reach(None, findings, frozenset())
    assert L.duplicates(0, 1, findings, reach)
    assert not L.duplicates(0, 2, findings, reach)
    assert not L.duplicates(0, 3, findings, reach)
    assert L.duplicates(0, 4, findings, reach)


def test_near_duplicate_chains_merge_into_one():
    findings = [_f("app.py", 10, "CWE-22"), _f("app.py", 11, "CWE-98"),
                _f("cfg.py", 3, "CWE-798")]
    paths = L.best_paths(findings, L._Reach(None, findings, frozenset()))
    assert [[lk.src, lk.dst] for lk in paths[0]] == [[0, 2]]
    assert len(paths) == 1


def test_two_chains_over_the_same_locations_merge_into_one():
    findings = [_f("lib.py", 12, "CWE-89"), _f("lib.py", 25, "CWE-256"),
                _f("lib.py", 25, "CWE-89"), _f("lib.py", 12, "CWE-256")]
    assert len(L.best_paths(findings, L._Reach(None, findings, frozenset()))) == 1


def test_capability_link_is_gated_on_graph_reach():
    findings, reach = _graph_pair({"views.search": {"store.save"}})
    link = L.link_for(0, 1, findings, reach)
    assert link.precedence == L.PRECEDENCE_CAPABILITY
    findings, reach = _graph_pair({})
    assert L.link_for(0, 1, findings, reach) is None


def test_an_entry_reached_target_is_not_a_shared_flow():
    findings = [_f("config.py", 3, "CWE-798"), _f("admin.py", 30, "CWE-78")]
    view = _View([("config.load", "config.py", 1, 10), ("admin.run", "admin.py", 20, 40)],
                 entries={"admin.run": "POST /admin/run"})
    reach = L._Reach(view, findings, frozenset())
    assert L.link_for(0, 1, findings, reach) is None


def test_mitre_link_needs_reach_and_a_can_precede():
    findings = [_f("h.py", 10, "CWE-113"), _f("t.py", 50, "CWE-80")]
    view = _View([("h.respond", "h.py", 5, 20), ("t.render", "t.py", 40, 60)],
                 entries={"h.respond": "GET /"}, calls={"h.respond": {"t.render"}})
    link = L.link_for(0, 1, findings, L._Reach(view, findings, frozenset()))
    assert link.precedence == L.PRECEDENCE_MITRE
    assert link.text("#4", "#2") == ("MITRE lists CWE-113 as a weakness that can precede "
                                     "CWE-80, linking #4 to #2.")


def test_paths_start_at_an_entry_point_and_end_at_a_terminal():
    findings = [_f("app.py", 10, "CWE-22"), _f("app.py", 30, "CWE-798")]
    paths = L.best_paths(findings, L._Reach(None, findings, frozenset({"app.py"})))
    assert [[lk.src, lk.dst] for lk in paths[0]] == [[0, 1]]
    assert len(paths) == 1


def test_an_auth_flaw_grants_access_only_along_a_shared_flow():
    findings = [_f("auth.py", 10, "CWE-287"), _f("admin.py", 30, "CWE-78")]
    assert L.best_paths(findings, L._Reach(None, findings, frozenset())) == []
    view = _View([("auth.login", "auth.py", 5, 20), ("admin.run", "admin.py", 20, 40)],
                 entries={"auth.login": "POST /admin", "admin.run": "POST /admin"})
    (path,) = L.best_paths(findings, L._Reach(view, findings, frozenset()))
    assert [(lk.src, lk.dst, lk.precedence) for lk in path] == [(0, 1, L.PRECEDENCE_CAPABILITY)]


def test_chains_are_capped_one_per_terminal():
    findings = []
    for k in range(L.MAX_CHAINS + 5):
        findings += [_f(f"m{k}.py", 10, "CWE-22"), _f(f"m{k}.py", 30, "CWE-798")]
    paths = L.best_paths(findings, L._Reach(None, findings, frozenset()))
    assert len(paths) == L.MAX_CHAINS
    ends = [p[-1].dst for p in paths]
    assert len(set(ends)) == len(ends)


def test_stronger_paths_rank_first():
    findings = [_f("a.py", 10, "CWE-22", severity=Severity.LOW),
                _f("a.py", 30, "CWE-798", severity=Severity.LOW),
                _f("b.py", 10, "CWE-22", severity=Severity.CRITICAL),
                _f("b.py", 30, "CWE-798", severity=Severity.HIGH)]
    paths = L.best_paths(findings, L._Reach(None, findings, frozenset()))
    assert paths[0][0].src == 2


def test_empty_findings_have_no_paths():
    _, paths = L.chain_paths([], _ctx())
    assert paths == []


def test_chain_text_is_templated_from_the_findings():
    findings = [_f("app.py", 10, "CWE-22", title="Path traversal in download",
                   preconditions=["victim clicks a link"]),
                _f("app.py", 30, "CWE-798", title="Hardcoded API key")]
    reach, (path,) = L.chain_paths(findings, _ctx(entry_files=("app.py",)))
    chain = L.chain_of(path, findings, reach, {0: 4, 1: 0})
    assert chain.title == "Path traversal in download → Hardcoded API key"
    assert chain.steps == [4, 0]
    assert chain.severity is Severity.HIGH
    assert "secret disclosure at #1" in chain.narrative
    assert chain.link_evidence[0].file == "app.py" and chain.link_evidence[0].line == 30
    assert chain.entry_reachability == "#5 sits in app.py, which declares an entry point"
    assert chain.preconditions == ["victim clicks a link"]


def test_a_path_never_returns_to_a_location_it_visited():
    findings = [_f("app.py", 10, "CWE-613"), _f("auth.py", 30, "CWE-287"),
                _f("app.py", 10, "CWE-78"), _f("db.py", 50, "CWE-89")]
    view = _View([("app.h", "app.py", 5, 20), ("auth.check", "auth.py", 20, 40),
                  ("db.q", "db.py", 40, 60)], entries={"app.h": "GET /"},
                 calls={"app.h": {"auth.check"}, "auth.check": {"app.h", "db.q"}})
    reach = L._Reach(view, findings, frozenset())
    (path,) = L.best_paths(findings, reach)
    chain = L.chain_of(path, findings, reach, {i: i for i in range(len(findings))})
    assert chain.steps == [0, 1, 3]
    assert chain.title == "CWE-613 at app.py:10 → CWE-287 at auth.py:30 → CWE-89 at db.py:50"
    assert chain.narrative.endswith("ends with data access at #4.")


def test_a_path_that_ends_a_longer_shipped_path_is_dropped():
    findings = [_f("app.py", 10, "CWE-613"), _f("auth.py", 30, "CWE-287"),
                _f("admin.py", 50, "CWE-78")]
    view = _View([("app.h", "app.py", 5, 20), ("auth.check", "auth.py", 20, 40),
                  ("admin.run", "admin.py", 40, 60)],
                 calls={"app.h": {"auth.check"}, "auth.check": {"admin.run"}})
    paths = L.best_paths(findings, L._Reach(view, findings, frozenset()))
    assert [L.path_steps(p) for p in paths] == [[0, 1, 2]]


def test_reach_status_says_why_the_graph_found_no_path():
    findings = [_f("app.py", 5, "CWE-78")]
    reach = L._Reach(_View([("app.h", "app.py", 1, 40)]), findings, frozenset())
    assert reach.status(0) == f"dispatch-unresolved ({UNREACHED[_reach.STATUS_UNRESOLVED]})"


def test_stage_ships_cited_chains_with_report_ids(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n" * 50, encoding="utf-8")
    findings = [_f("app.py", 10, "CWE-22", title="Path traversal",
                   code_snippet="open(name).read()"),
                _f("app.py", 30, "CWE-798", title="Hardcoded API key")]
    rep = s8_chain.run(findings, _ctx(tmp_path, entry_files=("app.py",)), SimpleNamespace())
    assert rep.degraded is False
    (chain,) = rep.chains
    assert chain.link_coverage == "1/1"
    assert chain.quality_notes == []
    assert "f0" not in chain.narrative and "#" in chain.narrative
    assert "1 attack chain(s)" in rep.summary


def test_stage_without_links_ships_no_chains(tmp_path):
    findings = [_f("a.py", 10, "CWE-400"), _f("b.py", 10, "CWE-400")]
    rep = s8_chain.run(findings, _ctx(tmp_path), SimpleNamespace())
    assert rep.chains == [] and rep.degraded is False
    assert rep.summary == "2 verified finding(s): 2 high."


def test_builder_failure_degrades_to_the_ranked_floor(monkeypatch, tmp_path):
    def boom(findings, ctx):
        raise RuntimeError("graph unreadable")
    monkeypatch.setattr(s8_chain, "chain_paths", boom)
    rep = s8_chain.run([_f("a.py", 10, "CWE-22")], _ctx(tmp_path), SimpleNamespace())
    assert rep.degraded is True
    assert "chain building failed (graph unreadable)" in rep.degraded_reason
    assert len(rep.findings) == 1
