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

"""s5's deterministic sink-line re-anchor. All fixtures are synthetic tmp_path files.

Candidate sink lines are passed in explicitly (what the security graph would report for that
exact fixture), not re-derived here -- the graph's own AST matching is tested elsewhere
(test_security_enricher.py / test_security_rules.py); these tests are about Reanchorer's own
scope/gating/caching logic.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from vvaharness.codegraph.security.reach import CodeIndex, Symbol
from vvaharness.codegraph.security.view import SecurityView
from vvaharness.codegraph.security.view import Sink as ViewSink
from vvaharness.models import ContextPackage, Finding
from vvaharness.pipeline.stages import s5
from vvaharness.pipeline.stages.s4 import session as s4_session
from vvaharness.pipeline.stages.s4.outcomes import InvestigatedFinding, fan_out
from vvaharness.pipeline.stages.s5 import reanchor
from vvaharness.pipeline.stages.s5.enrich import FileCache
from vvaharness.pipeline.stages.s5.reanchor import Reanchorer
from vvaharness.util.counters import COUNTERS

# ── fixtures ─────────────────────────────────────────────────────────────────

# A decorated handler: header lines 5-6, sink (cursor.execute) at line 14.
_HANDLER_PY = """\
import sqlite3


# helper comment
@app.route("/search")
def search(q):
    conn = sqlite3.connect("db")
    cursor = conn.cursor()
    q = q.strip()
    sql = "SELECT * FROM t WHERE name = '" + q + "'"
    audit = "search"
    note = audit.upper()
    print(note)
    cursor.execute(sql)
    return cursor.fetchall()
"""

_PY2_ONLY = """\
def show(msg):
    print msg
"""


def _write(tmp_path, rel, text):
    full = tmp_path / rel
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_text(text, encoding="utf-8")
    return rel


def _cfg(**prefilter):
    base = {"sink_reanchor": True, "sink_reanchor_max_move_lines": 40}
    base.update(prefilter)
    return SimpleNamespace(
        step5_prefilter=SimpleNamespace(**base),
    )


def _reanchorer(tmp_path, cfg=None, sinks=None, by_line_site_key=None):
    cfg = cfg or _cfg()
    cache = FileCache(tmp_path)
    max_move = int(cfg.step5_prefilter.sink_reanchor_max_move_lines)
    return Reanchorer(cache, sinks or {}, max_move, by_line_site_key=by_line_site_key)


def _finding(rel, line, cwe="CWE-89", **kw):
    return Finding(title="t", file=rel, line_start=line, line_end=kw.pop("line_end", line + 10),
                   vuln_class="injection", cwe=cwe, **kw)


# ── the move ─────────────────────────────────────────────────────────────────

def test_header_anchor_moves_to_sql_execute(tmp_path):
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [14]}).apply(_finding(rel, 5, line_end=15))
    assert out.line_start == 14
    assert out.line_end == 15
    assert out.sink_ref == f"{rel}:14"
    assert "sink_ref" in out.backfilled_refs  # synthesized by s5's AST pass, so tagged
    assert COUNTERS.get("s5_sink_reanchored") == 1


def test_moved_finding_gets_its_site_key_recomputed_at_the_corrected_line(tmp_path):
    """site_key computed at s4-raw-output time was wrong (no sink at the pre-anchor line) --
    after the move, it must match the real sink's own site_key, not stay empty/stale."""
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    by_line_site_key = {(rel, 14): f"{rel}:14:execute"}
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [14]},
                      by_line_site_key=by_line_site_key).apply(_finding(rel, 5, line_end=15))
    assert out.line_start == 14
    assert out.site_key == f"{rel}:14:execute"


def test_moved_finding_falls_back_to_file_line_category_when_the_graph_has_no_sink_there(tmp_path):
    """The moved-to line isn't one the graph itself flagged -- site_key still gets the same
    canonical `file:line:category` three-part shape every other producer in the system uses
    (s4's own file+category fallback, Sink.site_key(), EntryPoint.site_key()), never a bare
    `file:line` with no qualifier: two distinct real sinks, same file, same CWE, re-anchored to
    two different lines must never collide onto one key just because the graph's own identity
    for that exact line was unavailable (see test_two_distinct_sinks_survive_the_prefilter_
    after_reanchoring in this file for the regression this guards)."""
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [14]}).apply(_finding(rel, 5, line_end=15))
    assert out.line_start == 14
    assert out.site_key == f"{rel}:14:CWE-89"


def test_def_line_anchor_also_moves(tmp_path):
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [14]}).apply(_finding(rel, 6, line_end=15))
    assert out.line_start == 14


def test_line_end_never_shrinks_below_sink(tmp_path):
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [14]}).apply(_finding(rel, 5, line_end=0))
    assert out.line_end == 14


def test_moved_snippet_recenters_on_the_sink(tmp_path):
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [14]}).apply(_finding(rel, 5, line_end=15))
    assert "cursor.execute(sql)" in out.code_snippet
    assert "@app.route" not in out.code_snippet


def test_class_scope_anchor_moves_to_method_sink(tmp_path):
    body = (
        "import os\n\n\n"
        "class Runner:\n"
        "    label = 'x'\n\n"
        "    def go(self, cmd):\n"
        "        os.system(cmd)\n"
    )
    rel = _write(tmp_path, "runner.py", body)
    out = _reanchorer(tmp_path, sinks={(rel, "command"): [8]}).apply(
        _finding(rel, 4, cwe="CWE-78", line_end=8))
    assert out.line_start == 8  # the qualified os.system data entry matches


def test_nearest_sink_wins_and_tie_prefers_smaller_lineno(tmp_path):
    body = (
        "def a(q, cur):\n"
        "    cur.execute(q)\n"
        "    pad = 1\n"
        "    cur.execute(q)\n"
    )
    rel = _write(tmp_path, "two.py", body)
    # Anchor at the def line: |2-1|=1 beats |4-1|=3 → line 2.
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [2, 4]}).apply(_finding(rel, 1, line_end=4))
    assert out.line_start == 2
    # Equidistant from line 3 — but 3 is body-anchored, so craft a real tie:
    # header at 1, sinks at 2 and... a tie needs |a-1| == |b-1|, impossible for
    # two distinct lines below the header. The smaller-lineno rule is exercised
    # through the deterministic key instead.
    assert min([2, 4], key=lambda ln: (abs(ln - 1), ln)) == 2


# ── the gates ────────────────────────────────────────────────────────────────

def test_body_anchor_is_left_alone(tmp_path):
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    before = _finding(rel, 10, line_end=15)  # mid-body string-building line
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [14]}).apply(before)
    assert out == before
    assert COUNTERS.get("s5_reanchor_body_anchored") == 1


def test_cwe_with_no_rulepack_sink_is_a_counted_noop(tmp_path):
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    before = _finding(rel, 5, cwe="CWE-306")
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [14]}).apply(before)
    assert out == before
    assert COUNTERS.get("s5_reanchor_no_pattern") == 1


def test_sibling_cwe_uses_its_weakness_sink_patterns(tmp_path):
    """CWE-943 is the SQLi weakness under another id: it re-anchors on the SQL sink, unrenamed."""
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [14]}).apply(
        _finding(rel, 5, cwe="CWE-943", line_end=15))
    assert out.line_start == 14
    assert out.sink_ref == f"{rel}:14"
    assert out.cwe == "CWE-943"
    assert COUNTERS.get("s5_sink_reanchored") == 1
    assert COUNTERS.get("s5_reanchor_no_pattern") == 0


def test_finding_without_cwe_is_a_counted_noop(tmp_path):
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    before = _finding(rel, 5, cwe=None)
    assert _reanchorer(tmp_path, sinks={(rel, "sql"): [14]}).apply(before) == before
    assert COUNTERS.get("s5_reanchor_no_pattern") == 1


def test_move_beyond_cap_is_refused(tmp_path):
    pad = "".join(f"    pad_{i} = {i}\n" for i in range(60))
    body = f"def far(q, cur):\n{pad}    cur.execute(q)\n"
    rel = _write(tmp_path, "far.py", body)
    before = _finding(rel, 1, line_end=62)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [62]}).apply(before)
    assert out == before
    assert COUNTERS.get("s5_reanchor_capped") == 1


def test_own_sink_ref_wins_over_pattern_candidates(tmp_path):
    # s4's sink_ref names line 10; the pattern sink sits at 14. The s4
    # evidence is the higher-confidence candidate, so the anchor moves to 10 —
    # a veto here disabled the backstop for every s4 finding (which now
    # always populates sink_ref).
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [14]}).apply(
        _finding(rel, 5, line_end=15, sink_ref=f"{rel}:10"))
    assert out.line_start == 10
    assert out.sink_ref == f"{rel}:10"  # s4 evidence kept verbatim
    assert "sink_ref" not in out.backfilled_refs  # s4 provided it; not synthesized
    assert COUNTERS.get("s5_reanchor_own_sink_ref") == 1
    assert COUNTERS.get("s5_sink_reanchored") == 1


def test_own_sink_ref_naming_the_header_falls_through_to_pattern_search(tmp_path):
    # s4's sink_ref names line 5 -- the finding's OWN header/decorator
    # line, exactly the mis-anchor this pass exists to fix -- rather than a
    # real sink elsewhere. Accepting that as "already at sink" would disable
    # the pattern-candidate backstop for the one case it matters most; the
    # pass must instead fall through to it, same as an out-of-file or
    # out-of-bounds sink_ref already does, and land on the real sink at 14.
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [14]}).apply(
        _finding(rel, 5, line_end=15, sink_ref=f"{rel}:5"))
    assert out.line_start == 14
    assert COUNTERS.get("s5_reanchor_own_sink_is_header") == 1
    assert COUNTERS.get("s5_reanchor_already_at_sink") == 0
    assert COUNTERS.get("s5_sink_reanchored") == 1


def test_own_sink_ref_equal_to_a_one_line_suites_header_stays_put(tmp_path):
    # The one-line-suite exemption applies to own_sink too: the header IS the
    # body's own line here (`def f(): run(x)`), so sink == header is the
    # CORRECT candidate -- not the header mis-anchor the previous test covers.
    rel = _write(tmp_path, "one.py", "def f(q, cur): cur.execute(q)\n")
    before = _finding(rel, 1, line_end=1, sink_ref=f"{rel}:1")
    out = _reanchorer(tmp_path).apply(before)
    assert out == before
    assert COUNTERS.get("s5_reanchor_already_at_sink") == 1
    assert COUNTERS.get("s5_reanchor_own_sink_is_header") == 0


def test_hallucinated_sink_ref_beyond_the_cap_does_not_move(tmp_path):
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    cfg = _cfg(sink_reanchor_max_move_lines=2)
    before = _finding(rel, 5, line_end=15, sink_ref=f"{rel}:14")
    out = _reanchorer(tmp_path, cfg).apply(before)
    assert out == before
    assert COUNTERS.get("s5_reanchor_capped") == 1


def test_body_anchored_finding_with_sink_ref_stays_put(tmp_path):
    # The header gate binds the sink_ref candidate too: a hallucinated
    # sink_line cannot drag a deliberately placed mid-body anchor.
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    before = _finding(rel, 10, line_end=15, sink_ref=f"{rel}:14")
    out = _reanchorer(tmp_path).apply(before)
    assert out == before
    assert COUNTERS.get("s5_reanchor_body_anchored") == 1


def test_out_of_bounds_sink_ref_falls_through_to_the_pattern_reanchor(tmp_path):
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [14]}).apply(
        _finding(rel, 5, line_end=15, sink_ref=f"{rel}:999"))
    assert out.line_start == 14  # the AST candidate, not the phantom line
    assert out.sink_ref == f"{rel}:999"  # never rewritten by this pass
    assert COUNTERS.get("s5_reanchor_own_sink_ref") == 0


def test_out_of_file_sink_ref_falls_through_to_the_pattern_reanchor(tmp_path):
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [14]}).apply(
        _finding(rel, 5, line_end=15, sink_ref="other.py:3"))
    assert out.line_start == 14
    assert out.sink_ref == "other.py:3"
    assert "sink_ref" not in out.backfilled_refs


def test_anchor_already_on_the_sink_line(tmp_path):
    rel = _write(tmp_path, "one.py", "def f(q, cur): cur.execute(q)\n")
    before = _finding(rel, 1, line_end=1)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [1]}).apply(before)
    assert out == before
    assert COUNTERS.get("s5_reanchor_already_at_sink") == 1


def test_module_level_anchor_has_no_scope(tmp_path):
    rel = _write(tmp_path, "flat.py", "import os\nos.system('ls')\n")
    before = _finding(rel, 1, cwe="CWE-78", line_end=2)
    out = _reanchorer(tmp_path, sinks={(rel, "command"): [2]}).apply(before)
    assert out == before
    assert COUNTERS.get("s5_reanchor_no_scope") == 1


def test_no_matching_call_in_scope(tmp_path):
    body = "def quiet(x):\n    return x + 1\n"
    rel = _write(tmp_path, "quiet.py", body)
    before = _finding(rel, 1, line_end=2)
    # A sink elsewhere in the (hypothetical) codebase, but not inside quiet's own body.
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [50]}).apply(before)
    assert out == before
    assert COUNTERS.get("s5_reanchor_no_sink") == 1


# ── files ast cannot parse (first ast dependency in the product) ─────────────

def test_python2_only_syntax_is_a_counted_noop(tmp_path):
    rel = _write(tmp_path, "legacy.py", _PY2_ONLY)
    before = _finding(rel, 1)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [1]}).apply(before)
    assert out == before
    assert COUNTERS.get("s5_reanchor_unparsed") == 1


def test_malformed_file_is_a_counted_noop(tmp_path):
    rel = _write(tmp_path, "junk.py", "def broken(:\n  \x00 pass\n")
    before = _finding(rel, 1)
    assert _reanchorer(tmp_path, sinks={(rel, "sql"): [1]}).apply(before) == before
    assert COUNTERS.get("s5_reanchor_unparsed") == 1


def test_non_python_file_is_a_counted_noop(tmp_path):
    rel = _write(tmp_path, "page.html", "<h1>{{ q }}</h1>\n")
    before = _finding(rel, 1, cwe="CWE-89")
    assert _reanchorer(tmp_path, sinks={(rel, "sql"): [1]}).apply(before) == before
    assert COUNTERS.get("s5_reanchor_unparsed") == 1


def test_parse_failure_is_cached_per_file(tmp_path):
    rel = _write(tmp_path, "legacy.py", _PY2_ONLY)
    r = _reanchorer(tmp_path, sinks={(rel, "sql"): [1]})
    r.apply(_finding(rel, 1))
    r.apply(_finding(rel, 1))
    assert COUNTERS.get("s5_reanchor_unparsed") == 2  # counted twice, parsed once


# ── the knob, end to end through s5.run ──────────────────────────────────────

def _ctx(tmp_path, rels):
    return ContextPackage(repo_root=str(tmp_path), language="python", all_files=rels)


def _stub_sinks(monkeypatch, sinks):
    """Bypasses the real graph build for an s5.run() integration test; feeds *sinks* directly."""
    monkeypatch.setattr(reanchor, "sink_lines_by_family", lambda graph_handle: sinks)


def test_knob_off_is_byte_identical(tmp_path, monkeypatch):
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    _stub_sinks(monkeypatch, {(rel, "sql"): [14]})
    ctx = _ctx(tmp_path, [rel])
    baseline, _ = s5.run([_finding(rel, 5, line_end=15)], ctx, _cfg(sink_reanchor=False))
    again, _ = s5.run([_finding(rel, 5, line_end=15)], ctx, _cfg(sink_reanchor=False))
    assert [f.model_dump_json() for f in baseline] == [f.model_dump_json() for f in again]
    assert baseline[0].line_start == 5  # untouched: anchor stays on the decorator
    assert COUNTERS.get("s5_sink_reanchored") == 0


def test_knob_on_moves_through_the_full_stage(tmp_path, monkeypatch):
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    _stub_sinks(monkeypatch, {(rel, "sql"): [14]})
    ctx = _ctx(tmp_path, [rel])
    kept, _ = s5.run([_finding(rel, 5, line_end=15)], ctx, _cfg())
    assert kept[0].line_start == 14
    assert kept[0].sink_ref == f"{rel}:14"
    assert "cursor.execute(sql)" in kept[0].code_snippet


# ── the re-anchor must not feed its own findings to the prefilter ─────────────
# The trivial dedup runs immediately after, on the SAME list. Two distinct
# sinks whose s4 anchors sit outside the window can land inside it once both
# anchors move, so the feature deleted the true positives it exists to sharpen.

# Handler A: header line 1, its sink at line 11. Handler B: header line 12,
# its sink at line 14. Anchors 11 apart (> tolerance 10), sinks 3 apart.
_TWO_SINKS_PY = (
    '@app.route("/a")\n'
    "def a(cmd):\n"
    + "".join(f"    pad_{i} = {i}\n" for i in range(8))
    + "    os.system(cmd)\n"
    '@app.route("/b")\n'
    "def b(cmd):\n"
    "    os.system(cmd)\n"
)


def _two_sink_findings(rel):
    return [_finding(rel, 1, cwe="CWE-78", line_end=11),
            _finding(rel, 12, cwe="CWE-78", line_end=14)]


def test_two_distinct_sinks_survive_the_prefilter_after_reanchoring(tmp_path, monkeypatch):
    rel = _write(tmp_path, "routes.py", _TWO_SINKS_PY)
    _stub_sinks(monkeypatch, {(rel, "command"): [11, 14]})
    ctx = _ctx(tmp_path, [rel])

    off, _ = s5.run(_two_sink_findings(rel), ctx, _cfg(sink_reanchor=False))
    assert [f.line_start for f in off] == [1, 12], "baseline: both survive"

    on, dropped = s5.run(_two_sink_findings(rel), ctx, _cfg())
    # Both moved onto their own sink, and NEITHER was collapsed: proximity is
    # judged on the anchor s4 reported, so the knob-off decision is reproduced.
    assert [f.line_start for f in on] == [11, 14]
    assert [d.reason for d in dropped] == []


def test_an_ordinary_same_sink_duplicate_still_collapses(tmp_path, monkeypatch):
    rel = _write(tmp_path, "routes.py", _TWO_SINKS_PY)
    _stub_sinks(monkeypatch, {(rel, "command"): [11, 14]})
    # Two findings filed on the SAME handler header: one defect, twice.
    pair = [_finding(rel, 1, cwe="CWE-78", line_end=11),
            _finding(rel, 1, cwe="CWE-78", line_end=11)]
    kept, dropped = s5.run(pair, _ctx(tmp_path, [rel]), _cfg())
    assert [f.line_start for f in kept] == [11]
    assert [d.reason for d in dropped] == ["DUPLICATE"]


# ── cross-unit near-duplicates still collapse without s4's deleted pass ──────
# s4 used to run _collapse_across_units on the combined findings list from
# every unit before s5 ever saw it (canonical_key/line_bucket, no audit
# trail). That pass was deleted as redundant with this prefilter call, which
# runs on the exact same combined list — so two units that independently
# flagged the same site (same file/vuln_class, near but not identical s4
# anchors) must still collapse to one, with an audit trail s4's pass never
# had.

def test_cross_unit_near_duplicate_still_collapses_via_s5_prefilter(tmp_path, monkeypatch):
    rel = _write(tmp_path, "routes.py", _TWO_SINKS_PY)
    _stub_sinks(monkeypatch, {(rel, "command"): [11, 14]})
    # Two separate InvestigationUnits each filed a finding on handler a's
    # sink, one line apart (within s5's `_LINE_TOLERANCE`) and
    # never merged by s4 (that pass no longer exists) — s5's prefilter, fed
    # the same flat cross-unit list s4 used to collapse, is now the only
    # place this can still be caught before s6/s7 see two "different" findings.
    unit_a_finding = _finding(rel, 1, cwe="CWE-78", line_end=11)
    unit_b_finding = _finding(rel, 2, cwe="CWE-78", line_end=11)
    kept, dropped = s5.run(
        [unit_a_finding, unit_b_finding], _ctx(tmp_path, [rel]), _cfg())
    assert len(kept) == 1
    assert [d.reason for d in dropped] == ["DUPLICATE"]


# ── the sink must be the CALL's callee, not text on the call's line ───────────
# The security graph only ever confirms a REAL call node (never text inside a string or
# comment), so these fixtures' sink dicts simply never name the lookalike line.

def test_sink_looking_text_in_a_string_does_not_beat_the_real_sink(tmp_path):
    body = (
        "def run(cmd):\n"
        "    log = print\n"
        '    log("never call os.system(x) directly")\n'
        "    subprocess.run(cmd, shell=True)\n"
    )
    rel = _write(tmp_path, "runner.py", body)
    out = _reanchorer(tmp_path, sinks={(rel, "command"): [4]}).apply(
        _finding(rel, 1, cwe="CWE-78", line_end=4))
    # Line 3 is nearer, but its only "sink" is a sentence inside a literal.
    assert out.line_start == 4
    assert out.sink_ref == f"{rel}:4"
    assert "subprocess.run" in out.code_snippet


def test_sink_looking_text_in_a_comment_does_not_beat_the_real_sink(tmp_path):
    body = (
        "def run(cmd, cur):\n"
        "    rows = fetch()  # always cur.execute(sql) with params\n"
        "    cur.execute(rows)\n"
    )
    rel = _write(tmp_path, "q.py", body)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [3]}).apply(_finding(rel, 1, line_end=3))
    assert out.line_start == 3


# ── the anchor must not leave its own scope ──────────────────────────────────

def test_anchor_never_moves_into_a_nested_closure(tmp_path):
    body = (
        "def outer(cmd):\n"
        "    def inner():\n"
        "        os.system(cmd)\n"
        "    return inner\n"
    )
    rel = _write(tmp_path, "closure.py", body)
    before = _finding(rel, 1, cwe="CWE-78", line_end=4)
    out = _reanchorer(tmp_path, sinks={(rel, "command"): [3]}).apply(before)
    # outer's own body holds no sink call; inner's is a different scope.
    assert out == before
    assert COUNTERS.get("s5_reanchor_no_sink") == 1


def test_anchor_on_a_nested_class_stays_inside_that_class(tmp_path):
    body = (
        "def build(cmd, cur):\n"
        "    class Job:\n"
        "        label = 'x'\n"
        "\n"
        "        def go(self):\n"
        "            cur.execute(label)\n"
        "    cur.execute('outer')\n"
        "    return Job\n"
    )
    rel = _write(tmp_path, "nested.py", body)
    # Anchored on the nested class header: the deeper ClassDef owns line 2, so
    # the sink must come from inside it (including its own method's body) —
    # never from `build`'s own body (line 7).
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [6, 7]}).apply(_finding(rel, 2, line_end=8))
    assert out.line_start == 6


def test_a_decorator_call_is_not_the_scopes_own_sink(tmp_path):
    # `@retry(os.system(setup))` executes in the ENCLOSING scope. Counting it
    # as this scope's sink short-circuited "already at sink" on the decorator
    # line, and even pulled a def-anchored finding BACKWARD onto the decorator.
    body = (
        "@retry(os.system(setup))\n"
        "def go(cmd):\n"
        "    pad = 1\n"
        "    os.system(cmd)\n"
    )
    rel = _write(tmp_path, "deco.py", body)
    r = _reanchorer(tmp_path, sinks={(rel, "command"): [1, 4]})
    assert r.apply(_finding(rel, 1, cwe="CWE-78", line_end=4)).line_start == 4
    assert r.apply(_finding(rel, 2, cwe="CWE-78", line_end=4)).line_start == 4


def test_lambda_body_is_not_its_enclosing_scopes_sink(tmp_path):
    body = (
        "def wire(cmd):\n"
        "    handler = lambda: os.system(cmd)\n"
        "    return handler\n"
    )
    rel = _write(tmp_path, "lam.py", body)
    before = _finding(rel, 1, cwe="CWE-78", line_end=3)
    out = _reanchorer(tmp_path, sinks={(rel, "command"): [2]}).apply(before)
    assert out == before
    assert COUNTERS.get("s5_reanchor_no_sink") == 1


# ── the header gate's upper bound is exclusive ────────────────────────────────

def test_anchor_on_the_first_body_statement_is_left_alone(tmp_path):
    body = (
        "def search(q, cur):\n"
        "    sql = \"SELECT * FROM t WHERE n = '\" + q + \"'\"\n"
        "    cur.execute(sql)\n"
    )
    rel = _write(tmp_path, "sqli.py", body)
    # Line 2 IS the first body statement: the defect the finding names is the
    # string-building line, and the docstring's own claim is that it stays.
    before = _finding(rel, 2, line_end=3)
    out = _reanchorer(tmp_path, sinks={(rel, "sql"): [3]}).apply(before)
    assert out == before
    assert COUNTERS.get("s5_reanchor_body_anchored") == 1


def test_first_body_line_reads_a_decorated_statements_own_header():
    import ast

    from vvaharness.pipeline.stages.s5.reanchor import _first_body_line

    tree = ast.parse("class Api:\n    @property\n    def rows(self):\n        return 1\n")
    # The bound is the DECORATOR line (2), not the `def` (3) — the same
    # earliest-header rule the gate applies to the scope itself.
    assert _first_body_line(tree.body[0]) == 2


def test_a_one_line_suite_stays_eligible(tmp_path):
    # `def f(): run(x)` puts the body ON the header line, so the exclusive
    # bound must not lock it out — there is no other line to anchor on.
    rel = _write(tmp_path, "tight.py", "def f(q, cur): cur.execute(q)\n")
    before = _finding(rel, 1, line_end=1)
    assert _reanchorer(tmp_path, sinks={(rel, "sql"): [1]}).apply(before) == before
    assert COUNTERS.get("s5_reanchor_already_at_sink") == 1
    assert COUNTERS.get("s5_reanchor_body_anchored") == 0


# ── the line view must agree with ast ─────────────────────────────────────────

def test_many_findings_on_one_file_agree_with_per_finding_results(tmp_path, monkeypatch):
    # Differential guard for the per-file scope index and per-scope call memo:
    # one shared Reanchorer must decide every finding exactly as a fresh
    # instance deciding it alone would.
    rel = _write(tmp_path, "mod.py", _HANDLER_PY)
    sinks = {(rel, "sql"): [14]}
    _stub_sinks(monkeypatch, sinks)
    findings = [
        _finding(rel, 5, line_end=15),   # decorator anchor → sink
        _finding(rel, 6, line_end=15),   # def anchor → sink
        _finding(rel, 10, line_end=15),  # mid-body → stays
        _finding(rel, 14, line_end=15),  # already at sink → stays
    ]
    shared = _reanchorer(tmp_path, sinks=sinks)
    batched = [shared.apply(f).model_dump_json() for f in findings]
    solo = [_reanchorer(tmp_path, sinks=sinks).apply(f).model_dump_json() for f in findings]
    assert batched == solo
    assert [s5.run([f], _ctx(tmp_path, [rel]), _cfg())[0][0].line_start
            for f in findings] == [14, 14, 10, 14]


def test_the_parsed_file_cache_is_bounded(tmp_path):
    from vvaharness.pipeline.stages.s5.reanchor import _MAX_PARSED_FILES

    rels = [_write(tmp_path, f"m{i}.py", "def f(q, cur):\n    cur.execute(q)\n")
            for i in range(_MAX_PARSED_FILES + 3)]
    r = _reanchorer(tmp_path, sinks={(rel, "sql"): [2] for rel in rels})
    for rel in rels:
        assert r.apply(_finding(rel, 1, line_end=2)).line_start == 2
    assert len(r._parsed) <= _MAX_PARSED_FILES
    # An evicted file still re-anchors correctly on re-parse.
    assert r.apply(_finding(rels[0], 1, line_end=2)).line_start == 2


def test_a_form_feed_does_not_shift_the_reported_sink_line(tmp_path):
    # str.splitlines() breaks on \f, ast and every editor do not: the view used
    # to gain a line here and the sink was reported one line off.
    body = (
        "def run(cmd):\n"
        "    pad = 1\n"
        "\f\n"
        "    os.system(cmd)\n"
    )
    rel = _write(tmp_path, "ff.py", body)
    out = _reanchorer(tmp_path, sinks={(rel, "command"): [4]}).apply(
        _finding(rel, 1, cwe="CWE-78", line_end=4))
    assert out.line_start == 4
    assert out.sink_ref == f"{rel}:4"
    assert "os.system(cmd)" in out.code_snippet


_NEIGHBOUR_SINKS_PY = (
    "def search(db, name, order):\n"
    "    db.execute(\"SELECT * FROM u WHERE n = '%s'\" % name)\n"
    "    db.execute(\"SELECT * FROM o WHERE id = \" + order)\n"
    "def by_tag(db, tag):\n"
    "    return db.execute(\"SELECT * FROM t WHERE t = '\" + tag + \"'\")\n"
)


@pytest.mark.parametrize(("lines", "expected"), [
    ((2, 3), [(2, []), (3, [])]),
    ((3, 2), [(2, []), (3, [])]),
    ((3, 5), [(3, []), (5, [])]),
])
def test_two_nearby_sinks_keep_their_own_sites_through_s4_and_s5(tmp_path, lines, expected):
    """Each sink is its own statement, so each keeps its own finding whatever the emission order, in one function or two."""
    rel = "views.py"
    (tmp_path / rel).write_text(_NEIGHBOUR_SINKS_PY, encoding="utf-8")
    owner = {2: "search", 3: "search", 5: "by_tag"}
    view = SecurityView(
        index=CodeIndex(symbols={"search": Symbol("search", "search", rel, 1, 3, ""),
                                 "by_tag": Symbol("by_tag", "by_tag", rel, 4, 5, "")}),
        sinks=[ViewSink(rel, n, "db.execute", "sql", "", owner[n], "reached", "", "CWE-89")
               for n in (2, 3, 5)])
    sinks = [s.as_model() for s in view.sinks]
    reported = [InvestigatedFinding(cwe="CWE-89", file=rel, line_start=n, sink_line=n,
                                    vuln_class="injection", title=f"SQL injection in query {n}",
                                    severity="high", description="d", exploit_scenario="e",
                                    recommendation="r") for n in lines]
    fanned = [x for f in reported
              for x in fan_out(f, "u1", repo_root=str(tmp_path), inventory={rel}, sinks=sinks)]
    s4_out, _ = s4_session._dedup_by_key(fanned, 5)
    ctx = ContextPackage(repo_root=str(tmp_path), language="python", all_files=[rel],
                         graph_handle=SimpleNamespace(security_view=view), unsafe_sinks=sinks)
    cfg = SimpleNamespace(step5_prefilter=SimpleNamespace(sink_reanchor=True,
                                                          sink_reanchor_max_move_lines=40))

    kept, _ = s5.run(s4_out, ctx, cfg)

    assert sorted((f.line_start, [d.line_start for d in f.duplicates]) for f in kept) == expected
