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

"""Anchoring: the statement a finding is keyed by, and the grouping that follows from it."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from vvaharness.codegraph.security.reach import CodeIndex, Symbol
from vvaharness.codegraph.security.view import SecurityView
from vvaharness.codegraph.security.view import Sink as ViewSink
from vvaharness.models import ContextPackage, Finding, VulnClass
from vvaharness.models.scan.surface import Sink
from vvaharness.pipeline.reconcile import TIER_CALL, TIER_KEYED, TIER_LINE, TIER_SINK
from vvaharness.pipeline.stages import s5
from vvaharness.pipeline.stages.s5 import anchor, collapse, reanchor
from vvaharness.pipeline.stages.s5.enrich import FileCache
from vvaharness.util.counters import COUNTERS

_FILE = "views.py"
_SRC = (
    "def search(db, name, order):\n"
    "    db.execute(\"SELECT * FROM u WHERE n = '%s'\" % name)\n"
    "    db.execute(\"SELECT * FROM o WHERE id = \" + order)\n"
    "\n"
    "\n"
    "def run(db, user):\n"
    "    db.query(q) \\\n"
    "      .filter(user) \\\n"
    "      .execute(user)\n"
)


def _handle(*sink_lines):
    owner = {2: "search", 3: "search"}
    view = SecurityView(
        index=CodeIndex(symbols={"search": Symbol("search", "search", _FILE, 1, 3, ""),
                                 "run": Symbol("run", "run", _FILE, 6, 9, "")}),
        sinks=[ViewSink(_FILE, n, "db.execute", "sql", "", owner[n], "reached", "", "CWE-89")
               for n in sink_lines])
    return SimpleNamespace(security_view=view)


def _finding(line, *, cwe="CWE-89", sink_line=0, **kw):
    base = {"title": "SQL injection", "file": _FILE, "line_start": line, "line_end": line,
            "vuln_class": VulnClass.INJECTION, "cwe": cwe, "chunk_id": "u1",
            "sink_ref": f"{_FILE}:{sink_line}" if sink_line else None}
    return Finding(**{**base, **kw})


@pytest.fixture
def repo(tmp_path):
    (tmp_path / _FILE).write_text(_SRC, encoding="utf-8")
    return str(tmp_path)


def _sinks(*sink_lines):
    return [Sink(file=_FILE, line=n, function="db.execute", cwe=["CWE-89"], family="sql")
            for n in sink_lines]


def _index(repo, *sink_lines):
    return anchor.anchor_index(repo, _handle(*sink_lines), _sinks(*sink_lines))


def test_a_sink_exactly_at_the_named_statement_anchors_at_that_sink(repo):
    idx = _index(repo, 2, 3)
    got = anchor.anchor_of(_finding(1, sink_line=3), idx)
    assert got == (TIER_SINK, f"{_FILE}:3:db.execute", 3)


def test_two_sinks_in_scope_and_no_exact_hit_give_no_sink_anchor(repo):
    idx = _index(repo, 2, 3)
    # Line 1 is the function header; with two sinks inside, picking one would merge distinct sinks
    assert anchor.anchor_of(_finding(1), idx).tier != TIER_SINK


def test_one_sink_in_scope_anchors_a_header_finding_at_it(repo):
    idx = _index(repo, 2)
    assert anchor.anchor_of(_finding(1), idx) == (TIER_SINK, f"{_FILE}:2:db.execute", 2)


def test_each_link_of_a_call_chain_has_its_own_anchor(repo):
    idx = _index(repo)
    anchor.load_call_sites(idx, [_FILE])
    lines = {n: anchor.anchor_of(_finding(n, cwe="CWE-79", vuln_class=VulnClass.INJECTION), idx)
             for n in (7, 8, 9)}
    assert {n: (a.tier, a.line) for n, a in lines.items()} == {
        7: (TIER_CALL, 7), 8: (TIER_CALL, 8), 9: (TIER_CALL, 9)}
    assert lines[8].site_key == f"{_FILE}:8:CWE-79"


def test_a_line_with_no_call_keeps_the_model_line(repo):
    idx = _index(repo)
    anchor.load_call_sites(idx, [_FILE])
    got = anchor.anchor_of(_finding(5, cwe="CWE-79"), idx)
    assert (got.tier, got.line) == (TIER_LINE, 5)


def test_anchoring_an_anchored_finding_changes_nothing(repo):
    idx = _index(repo, 2, 3)
    once, tier = anchor.anchored(_finding(1, sink_line=3), idx)
    twice, again = anchor.anchored(once, idx)
    assert (once, tier) == (twice, again)
    assert once.line_start == 3 and once.pre_anchor_line == 1
    # A finding that the header re-anchor moved is not moved back
    moved = _finding(9, pre_anchor_line=5, line_end=12, sink_line=9, cwe="CWE-79",
                     site_key=f"{_FILE}:9:CWE-79")
    again = anchor.anchored(moved, idx)[0]
    assert again.anchor_tier and again.model_copy(update={"anchor_tier": ""}) == moved


def test_s5_anchors_findings_from_an_old_checkpoint(repo):
    """A finding that never passed through an anchoring fan_out gets its anchor from S5 alone."""
    old = _finding(1, sink_line=3, site_key=f"{_FILE}:1:injection")
    ctx = ContextPackage(repo_root=repo, language="python", all_files=[_FILE],
                         graph_handle=_handle(2, 3), unsafe_sinks=_sinks(2, 3))
    cfg = SimpleNamespace(step5_prefilter=SimpleNamespace(sink_reanchor=False,
                                                          sink_reanchor_max_move_lines=40))
    kept, _ = s5.run([old], ctx, cfg)
    assert [(f.line_start, f.site_key) for f in kept] == [(3, f"{_FILE}:3:db.execute")]


def _call_finding(line, cwe, vuln_class):
    return _finding(line, cwe=cwe, vuln_class=vuln_class, site_key=f"{_FILE}:{line}:{cwe}")


def test_a_general_and_a_specific_cwe_stay_two_findings_on_every_tier_and_route_key():
    """Two weakness families never merge in S5; S6 and S7 judge whether they name one control."""
    cases = [
        ([_call_finding(9, "CWE-74", VulnClass.INJECTION),
          _call_finding(9, "CWE-89", VulnClass.INJECTION)], [TIER_CALL, TIER_CALL]),
        ([_finding(50, cwe="CWE-798", chunk_id="u1"), _finding(50, cwe="CWE-259", chunk_id="u2")],
         [TIER_SINK, TIER_LINE]),
        ([_finding(22, cwe="CWE-522", chunk_id="u3", site_key="a.py:0:signup"),
          _finding(30, cwe="CWE-256", chunk_id="u4", site_key="a.py:0:signup")],
         [TIER_KEYED, TIER_KEYED]),
        ([_finding(40, cwe="CWE-287", chunk_id="u1"), _finding(40, cwe="CWE-307", chunk_id="u2"),
          _finding(40, cwe="CWE-521", chunk_id="u3")], [TIER_CALL, TIER_SINK, TIER_CALL]),
    ]
    for findings, tiers in cases:
        assert collapse.collapse_trivial(findings, tiers) == {}


def test_findings_on_one_line_merge_across_tiers():
    sink = _finding(40, chunk_id="u1")
    line = _finding(40, chunk_id="u2")
    assert collapse.collapse_trivial([sink, line], [TIER_SINK, TIER_LINE]) == {1: 0}


def test_a_finding_in_a_file_with_no_function_keeps_its_line_in_its_key():
    idx = anchor.AnchorIndex(repo_root="/repo")
    got = anchor.anchor_of(_finding(60, cwe="CWE-798", file="deploy/ci.yml"), idx)
    assert got == (TIER_LINE, "deploy/ci.yml:60:CWE-798", 60)


@pytest.mark.parametrize("ref", [f"{_FILE}:\u00b2", f"{_FILE}:" + "9" * 5000, f"{_FILE}:"])
def test_a_malformed_sink_ref_is_ignored_not_fatal(repo, ref):
    idx = _index(repo, 2)
    got = anchor.anchor_of(_finding(1, sink_ref=ref), idx)
    assert got == (TIER_SINK, f"{_FILE}:2:db.execute", 2)
    assert reanchor.Reanchorer(FileCache(repo, 64), {}, 40)._own_sink_line(
        _finding(1, sink_ref=ref)) is None


def test_a_call_around_a_handler_body_is_not_the_anchor_of_its_lines():
    idx = anchor.AnchorIndex(repo_root="/repo", spans={"app.js": [(3, 7)]},
                             call_sites={"app.js": ((2, 6, 120, 2),)})
    got = anchor.anchor_of(_finding(5, cwe="CWE-79", file="app.js"), idx)
    assert got == (TIER_LINE, "app.js:5:CWE-79", 5)


def test_a_sink_in_a_nested_function_is_not_the_outer_scope_sink():
    idx = anchor.AnchorIndex(repo_root="/repo", spans={"v.py": [(1, 5), (2, 3)]},
                             by_family={("v.py", "sql"): [3]},
                             key_at={("v.py", 3): "v.py:3:db.execute"}, call_sites={"v.py": ()})
    got = anchor.anchor_of(_finding(4, file="v.py"), idx)
    assert (got.tier, got.line) == (TIER_LINE, 4)


def test_a_sink_ref_does_not_rescue_a_line_outside_the_file(repo):
    ctx = ContextPackage(repo_root=repo, language="python", all_files=[_FILE],
                         graph_handle=_handle(2), unsafe_sinks=_sinks(2))
    cfg = SimpleNamespace(step5_prefilter=SimpleNamespace(sink_reanchor=False,
                                                          sink_reanchor_max_move_lines=40))
    kept, dropped = s5.run([_finding(9999, sink_line=2)], ctx, cfg)
    assert not kept
    assert "line 9999 outside" in dropped[0].detail


def test_a_failed_call_site_pool_falls_back_to_the_model_line(repo, monkeypatch):
    def fail(*_args, **_kwargs):
        raise RuntimeError("worker standard streams were not created")

    monkeypatch.setattr(anchor, "run_bounded", fail)
    got, tier = anchor.anchored(_finding(3), _index(repo))
    assert (tier, got.line_start) == (TIER_LINE, 3)
    assert COUNTERS.get("s5_anchor_call_sites_failed") == 1


def test_a_general_finding_holding_sql_injection_never_merges_into_ldap_injection():
    query = _finding(9, cwe="CWE-943", chunk_id="u1", site_key=f"{_FILE}:9:x")
    sqli = _finding(9, cwe="CWE-89", chunk_id="u2", site_key=f"{_FILE}:9:x")
    ldap = _finding(9, cwe="CWE-90", chunk_id="u3", site_key=f"{_FILE}:9:x")
    assert collapse.collapse_trivial([query, sqli, ldap], [TIER_CALL] * 3) == {1: 0}


def test_a_generic_cwe_shared_across_two_classes_keeps_both_findings():
    redirect = _finding(40, cwe="CWE-20", vuln_class=VulnClass.INJECTION, chunk_id="u1")
    amount = _finding(40, cwe="CWE-20", vuln_class=VulnClass.LOGIC, chunk_id="u2")
    assert collapse.collapse_trivial([redirect, amount], [TIER_LINE, TIER_LINE]) == {}


def test_two_secrets_of_one_config_file_stay_two_findings(repo, tmp_path):
    """A file with no function in the code graph keeps each finding's line in its key."""
    (tmp_path / "config.yaml").write_text("a: 1\nb: 2\ntoken: x1\nc: 3\nd: 4\ne: 5\nkey: y2\n",
                                          encoding="utf-8")
    secrets = [_finding(n, cwe="CWE-798", file="config.yaml", vuln_class=VulnClass.INFO_LEAK,
                        title=f"Hard-coded secret {n}") for n in (3, 7)]
    ctx = ContextPackage(repo_root=repo, language="python", all_files=[_FILE, "config.yaml"],
                         graph_handle=_handle(2), unsafe_sinks=_sinks(2))
    cfg = SimpleNamespace(step5_prefilter=SimpleNamespace(sink_reanchor=False,
                                                          sink_reanchor_max_move_lines=40))
    kept, _ = s5.run(secrets, ctx, cfg)
    assert sorted(f.site_key for f in kept) == ["config.yaml:3:CWE-798", "config.yaml:7:CWE-798"]


def test_two_reports_that_name_one_statement_anchor_on_it():
    idx = anchor.AnchorIndex(repo_root="/repo")
    spanned = anchor.anchor_of(_finding(35, line_end=36, sink_line=36, cwe="CWE-79"), idx)
    on_line = anchor.anchor_of(_finding(36, cwe="CWE-79"), idx)
    assert spanned == on_line == (TIER_LINE, f"{_FILE}:36:CWE-79", 36)


@pytest.mark.parametrize(("kw", "counter"), [
    ({"line_end": 20, "sink_line": 25}, "s5_anchor_line_kept_outside_span"),
    ({"line_end": 20, "sink_line": 12}, "s5_anchor_line_kept_outside_span"),
    ({"line_end": 49, "sink_line": 49, "repeat_site_lines": [17, 46]},
     "s5_anchor_line_kept_repeat_site"),
    ({"sink_line": 30}, "s5_anchor_line_no_span"),
    ({"line_end": 20}, None),
])
def test_a_line_tier_finding_stays_on_its_line_unless_it_names_a_statement_in_its_span(
        repo, kw, counter):
    f, _ = anchor.anchored(_finding(14, cwe="CWE-79", **kw), anchor.AnchorIndex(repo_root=repo))
    assert (f.line_start, f.site_key) == (14, f"{_FILE}:14:CWE-79")
    assert COUNTERS.get("s5_anchor_line_moved") == 0
    if counter:
        assert COUNTERS.get(counter) == 1


def test_a_finding_in_a_config_file_moves_onto_its_named_statement(repo):
    f, _ = anchor.anchored(_finding(3, line_end=9, cwe="CWE-798", file="deploy/ci.yml",
                                    sink_ref="deploy/ci.yml:7"), anchor.AnchorIndex(repo_root=repo))
    assert (f.line_start, f.pre_anchor_line, f.site_key) == (7, 3, "deploy/ci.yml:7:CWE-798")
    assert (COUNTERS.get("s5_anchor_line_moved"), COUNTERS.get("s5_anchor_moved")) == (1, 0)


def test_a_named_line_past_the_end_of_the_file_keeps_the_finding_on_its_line(repo):
    f = _finding(5, line_end=200, sink_line=150, cwe="CWE-79")
    ctx = ContextPackage(repo_root=repo, language="python", all_files=[_FILE])
    cfg = SimpleNamespace(step5_prefilter=SimpleNamespace(sink_reanchor=False,
                                                          sink_reanchor_max_move_lines=40))
    kept, _ = s5.run([f], ctx, cfg)
    assert [(k.line_start, k.site_key) for k in kept] == [(5, f"{_FILE}:5:CWE-79")]


def test_an_alias_finding_takes_the_place_of_its_main_finding(repo):
    """The main anchors on a graph sink two lines below its named line; its alias follows it there."""
    main = _finding(1, sink_line=1, source_ref=f"{_FILE}:1")
    alias = _finding(1, cwe="CWE-209", sink_line=1, alias_of="CWE-89")
    ctx = ContextPackage(repo_root=repo, language="python", all_files=[_FILE],
                         graph_handle=_handle(3), unsafe_sinks=_sinks(3))
    cfg = SimpleNamespace(step5_prefilter=SimpleNamespace(sink_reanchor=False,
                                                          sink_reanchor_max_move_lines=40))
    kept, _ = s5.run([main, alias], ctx, cfg)
    by_cwe = {f.cwe: f for f in kept}
    assert by_cwe["CWE-89"].line_start == by_cwe["CWE-209"].line_start == 3
    assert by_cwe["CWE-209"].site_key == by_cwe["CWE-89"].site_key == f"{_FILE}:3:db.execute"
    assert (by_cwe["CWE-209"].sink_ref, by_cwe["CWE-209"].source_ref) == (
        by_cwe["CWE-89"].sink_ref, by_cwe["CWE-89"].source_ref)
    assert by_cwe["CWE-209"].alias_of == "CWE-89"
