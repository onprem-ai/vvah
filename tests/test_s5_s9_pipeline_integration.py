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

"""S5→S9 integration for the current stage layout: S5 enrich/re-anchor,
S6 batched typed verify, S7 dedup, S8 chains, S9 typed SARIF.

Runs one planted, header-anchored finding through all five stages and
checks it survives to the final SARIF with the right CWE, the right
(post-re-anchor) file:line, and its provenance intact (the ``description``
text a marker string round-trips through, plus the ``origin`` property
S9 stamps straight from ``Finding.origin``).

Deterministic and offline throughout: S5, S7, S8 and S9 make no model call at all; S6 is
stubbed at the exact seam its own targeted tests use — ``registry.agentic``
(see test_s6_verify.py's ``fake_agentic`` convention) — so no real
subprocess or provider call is ever made.
"""
from __future__ import annotations

import json
import re
from types import SimpleNamespace

from vvaharness.backends.llm import registry
from vvaharness.codegraph.build import build_graph
from vvaharness.codegraph.security import SecurityEnricher
from vvaharness.models import ContextPackage, Finding, VulnClass
from vvaharness.pipeline.stages import s5 as s5_stage
from vvaharness.pipeline.stages import s6_verify, s7_dedup, s8_chain, s9_sarif
from vvaharness.util.counters import COUNTERS


def _real_graph_handle(tmp_path, repo):
    """A real security graph over *repo*, so S5's re-anchor runs against actual SecuritySink
    nodes -- same build this file's docstring promises ("exercised for real, no stub")."""
    return build_graph(str(repo), "s5-s9-fixture", tmp_path / "graph-ws",
                       enrichers=(SecurityEnricher(),))

# Provenance marker, planted so it survives every hop and rides in from
# S4/S5 untouched by any stage.
_MARKER_DESC = "PLANTED-INTEGRATION-MARKER: string-concatenated SQL reaches cursor.execute"
_GOOD_CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

# Same decorated-handler shape test_s5_reanchor.py's fixtures use: header at
# lines 5-6, the real sink (cursor.execute) at line 14. S5's re-anchor is
# exercised for real here (no stub), and is expected to move the planted
# finding's coordinates off the header and onto it.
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


def _cfg(**over) -> SimpleNamespace:
    """One config tree spanning S5-S9, built the same way each stage's own test
    module builds its local ``_cfg()`` (test_s5_reanchor.py,
    test_s6_verify.py) — reused here rather than a
    new shape invented for this file.
    """
    base = dict(
        step5_prefilter=SimpleNamespace(sink_reanchor=True,
                                        sink_reanchor_max_move_lines=40),
        step6_verify=SimpleNamespace(parallel=1, allowed_tools=["Read", "Grep"],
                                     max_turns=None, graph_tools=False),
        step8=SimpleNamespace(),
        step9=SimpleNamespace(duplicate_result_guard=True),
        output=SimpleNamespace(posture_channel=True),
        models=SimpleNamespace(verify="model-verify-test", dedup="model-dedup"),
    )
    base.update(over)
    return SimpleNamespace(**base)


def _fid(user_prompt: str) -> str:
    """The batch label of the (single) finding a verify session's prompt
    carries — the same extraction test_s6_verify.py's ``_fid`` helper uses.
    """
    return re.search(r"FINDING (f\d+)", user_prompt).group(1)


def test_planted_sqli_survives_s5_through_s9(tmp_path, monkeypatch):
    # ── fixture repo: one file, one real sink ───────────────────────────────
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text(_HANDLER_PY, encoding="utf-8")
    handle = _real_graph_handle(tmp_path, repo)
    ctx = ContextPackage(repo_root=str(repo), language="python",
                         all_files=["app/db.py"], graph_handle=handle)
    cfg = _cfg()

    # ── plant S4's output: a header-anchored finding S5 must re-anchor ──────
    planted = Finding(
        title="SQL injection in search handler",
        file="app/db.py", line_start=5, line_end=15,
        vuln_class=VulnClass.INJECTION, cwe="CWE-89",
        description=_MARKER_DESC, chunk_id="chunk-planted-1",
        origin="detector",
    )

    # ── S5: enrich + re-anchor (deterministic, no model call) ──────────────
    enriched, s5_dropped = s5_stage.run([planted], ctx, cfg)
    assert s5_dropped == []
    assert len(enriched) == 1
    f5 = enriched[0]
    assert f5.line_start == 14           # moved off the header onto cursor.execute(...)
    assert f5.line_end == 15
    assert f5.pre_anchor_line == 5       # s4's original anchor, kept for s7's proximity test
    assert f5.sink_ref == "app/db.py:14"
    assert f5.cwe == "CWE-89"
    assert f5.origin == "detector"       # provenance carried through enrichment untouched

    # ── S6: batched typed verify (mocked model seam only) ───────────────────
    def fake_agentic(user, **kw):
        outcome = {"finding_id": _fid(user), "verdict": "TRUE_POSITIVE",
                   "confidence": 9, "reason": "reachable from the /search route",
                   "cvss_vector": _GOOD_CVSS}
        return json.dumps({"outcomes": [outcome]})
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    verified, s6_dropped = s6_verify.run(enriched, ctx, cfg)
    assert s6_dropped == []
    assert len(verified) == 1
    f6 = verified[0]
    assert f6.verdict == "TRUE_POSITIVE"
    assert f6.line_start == 14           # S6 sent no correction; S5's anchor stands
    assert f6.cwe == "CWE-89"            # S6 sent no correction; S4/S5's CWE stands
    assert f6.cvss_score == 9.8

    # ── S7: dedup (single survivor short-circuits before the model call) ────
    canonical, s7_dropped = s7_dedup.run(verified, cfg, ctx=ctx)
    assert s7_dropped == []
    assert len(canonical) == 1
    assert canonical[0].cwe == "CWE-89"
    assert canonical[0].line_start == 14

    # ── S8: deterministic ranking and chains (no model call) ────────────────
    report = s8_chain.run(canonical, ctx, cfg, dropped=[], raw_findings_count=1)
    assert len(report.findings) == 1
    assert report.chains == []
    rf = report.findings[0]
    assert rf.finding.cwe == "CWE-89"
    assert rf.finding.line_start == 14

    # ── S9: typed SARIF ──────────────────────────────────────────────────────
    sarif_path = tmp_path / "out.sarif"
    s9_sarif.run(report, sarif_path, cfg=cfg)
    doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    results = doc["runs"][0]["results"]
    assert len(results) == 1
    result = results[0]

    loc = result["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "app/db.py"
    assert loc["region"]["startLine"] == 14

    props = result["properties"]
    assert props["cweId"] == "CWE-89"
    # Provenance: the S5-carried origin stamp, straight through to S9's property.
    assert props["origin"] == "detector"
    # Provenance: the S4/S5 description marker round-trips into the SARIF description untouched.
    assert _MARKER_DESC in props["description"]
    assert any(t["id"] == "CWE-89" for t in result["taxa"])
    handle.workspace.close()


def test_s5_prefilter_collapses_same_weakness_siblings_across_units(tmp_path):
    """Two units filing one SQLi sink as CWE-943 and CWE-89 ship as ONE finding, on the sink."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text(_HANDLER_PY, encoding="utf-8")
    handle = _real_graph_handle(tmp_path, repo)
    ctx = ContextPackage(repo_root=str(repo), language="python",
                         all_files=["app/db.py"], graph_handle=handle)
    planted = [
        Finding(title="SQLi", file="app/db.py", line_start=5, line_end=15,
                vuln_class=VulnClass.INJECTION, cwe=cwe, description="d", chunk_id=unit)
        for cwe, unit in (("CWE-943", "unit-a"), ("CWE-89", "unit-b"))
    ]

    enriched, dropped = s5_stage.run(planted, ctx, _cfg())

    assert len(enriched) == 1
    f5 = enriched[0]
    # Both members tie on line, site key and weakness group, so the survivor key falls to the unit
    # and unit-a survives; CWE-943 and CWE-89 share one key, so the root inherits the cluster head.
    assert (f5.cwe, f5.chunk_id) == ("CWE-89", "unit-a")
    assert (f5.line_start, f5.line_end, f5.sink_ref) == (14, 15, "app/db.py:14")
    assert f5.pre_anchor_line == 5
    assert [(d.reason, d.chunk_id, d.line) for d in dropped] == [("DUPLICATE", "unit-b", 14)]
    assert COUNTERS.get("s7_dedup_cwe_inherited") == 1
    handle.workspace.close()


def test_s5_keeps_one_finding_per_template_expression(tmp_path):
    """Five reports of three unescaped expressions, from two units, ship as three findings."""
    repo = tmp_path / "repo"
    (repo / "templates").mkdir(parents=True)
    (repo / "templates" / "page.html").write_text(
        "<div>\n{{ name|safe }}\n<p>\n{{ bio|safe }}\n<p>\n{{ note|safe }}\n</div>\n",
        encoding="utf-8")
    ctx = ContextPackage(repo_root=str(repo), language="python", all_files=["templates/page.html"])
    reports = [(2, 6, "unit-a"), (4, 4, "unit-a"), (2, 2, "unit-b"), (4, 4, "unit-b"),
               (6, 6, "unit-b")]
    planted = [Finding(title=f"Unescaped output at line {ls}", file="templates/page.html",
                       line_start=ls, line_end=le, vuln_class=VulnClass.INJECTION, cwe="CWE-79",
                       description="d", chunk_id=unit) for ls, le, unit in reports]

    kept, dropped = s5_stage.run(planted, ctx, _cfg())

    assert sorted(f.line_start for f in kept) == [2, 4, 6]
    assert [d.merge_rule for d in dropped] == ["same_key", "same_key"]
