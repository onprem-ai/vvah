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

"""
Deep-dive stage wiring tests that are NOT specific to the agentic session's
own prompt shape (that lives in `s4/prompts.py`, covered by
`tests/test_s4_prompt.py`):

  - an empty chunk never reaches the model;
  - the max_findings_per_run clip counts every finding it discards instead of
    dropping them silently.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from vvaharness.backends.harness.models import TruncatedResponseError
from vvaharness.models import ContextPackage, InvestigationUnit
from vvaharness.pipeline.stages import s4_deepdive as s4
from vvaharness.pipeline.stages.s4 import session as s4_session
from vvaharness.util.counters import COUNTERS


def _ctx(**overrides) -> ContextPackage:
    defaults = dict(repo_root="/nonexistent-repo", language="python",
                     all_files=[], entry_points=[], unsafe_sinks=[])
    defaults.update(overrides)
    return ContextPackage(**defaults)


def _cfg() -> SimpleNamespace:
    return SimpleNamespace(
        step4=SimpleNamespace(parallel=1, line_bucket=10,
                              planning=False, cwe_tools=False),
        models=SimpleNamespace(deepdive=SimpleNamespace(id="claude-sonnet-4-6", via="sdk")),
    )


def _unit(uid: str, **overrides) -> InvestigationUnit:
    base = dict(threat="x", surface="s", actor="remote_unauth", asset="a",
               impact="high", likelihood="likely", files=["a.py"])
    base.update(overrides)
    return InvestigationUnit(id=uid, **base)


# ─────────────────────────────────────────────────────────────────────────────
# Empty-unit guard
# ─────────────────────────────────────────────────────────────────────────────

def test_empty_chunk_causes_zero_model_calls(monkeypatch):
    calls = []
    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic",
                        lambda *_a, **_k: (calls.append(1) or
                                          json.dumps({"unit_id": "chunk-empty",
                                                      "verdict": "refuted",
                                                      "rationale": "r", "findings": []})))
    ctx = _ctx()
    empty_unit = _unit("chunk-empty", files=[])
    findings, outcomes = s4.run([empty_unit], ctx, _cfg())
    assert calls == []
    assert findings == []
    assert outcomes["chunk-empty"] == "skipped"


def test_empty_chunk_guard_leaves_non_empty_chunks_processed(monkeypatch):
    calls = []

    def fake_dispatch_agentic(_user_prompt, **kw):
        calls.append(1)
        unit_id = "chunk-real"
        return json.dumps({"unit_id": unit_id, "verdict": "refuted",
                           "rationale": "r", "findings": []})

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    ctx = _ctx()
    empty_unit = _unit("chunk-empty", files=[])
    real_unit = _unit("chunk-real")
    _, outcomes = s4.run([empty_unit, real_unit], ctx, _cfg())
    assert len(calls) == 1
    assert outcomes["chunk-empty"] == "skipped"
    assert outcomes["chunk-real"] == "completed"


def test_the_first_turn_states_the_graph_rule_only_when_the_session_gate_holds_on_it(monkeypatch):
    prompts = []

    def fake_dispatch_agentic(user_prompt, **kw):
        prompts.append(user_prompt)
        return json.dumps({"unit_id": "chunk-real", "verdict": "refuted",
                           "rationale": "r", "findings": []})

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    ctx = _ctx(graph_handle=SimpleNamespace(node_count=50, edge_count=100))
    cfg = _cfg()
    s4.run([_unit("chunk-real")], ctx, cfg)
    cfg.step4.require_graph = False
    s4.run([_unit("chunk-real")], ctx, cfg)

    armed, off = prompts
    assert "call at least one of the graph tools (FindSinks, FindSources" in armed
    assert "call at least one of the graph tools" not in off


def test_the_first_turn_reserves_the_last_call_only_on_a_route_that_meters_model_calls(monkeypatch):
    prompts = []

    def fake_dispatch_agentic(user_prompt, **kw):
        prompts.append(user_prompt)
        return json.dumps({"unit_id": "chunk-real", "verdict": "refuted",
                           "rationale": "r", "findings": []})

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    cfg = _cfg()
    s4.run([_unit("chunk-real")], _ctx(), cfg)
    cfg.models.deepdive.via = "deepagents"
    s4.run([_unit("chunk-real")], _ctx(), cfg)

    unmetered, metered = prompts
    assert "MODEL CALLS FOR THIS UNIT" in unmetered
    assert "the last one is reserved" not in unmetered
    assert "the last one is reserved" in metered


# ─────────────────────────────────────────────────────────────────────────────
# A schema rejection raised BY THE STREAM must not lose the unit
# ─────────────────────────────────────────────────────────────────────────────

def test_a_stream_schema_rejection_retries_once_without_thinking(monkeypatch):
    """The retry has to change the contract, not repeat it.

    `effort` can leave the outcome tool unforced (via: deepagents drops forcing
    under thinking; a via: sdk model may reject it), so the session can end on prose. That raises out of the
    stream BEFORE reduce_outcomes, so the json-repair path never runs and the unit
    is lost outright.
    """
    efforts = []

    def fake_dispatch_agentic(_user_prompt, **kw):
        efforts.append(kw.get("effort"))
        if len(efforts) == 1:
            raise RuntimeError("DeepAgents stream failed: StructuredOutputValidationError")
        return json.dumps({"unit_id": "chunk-real", "verdict": "refuted",
                           "rationale": "r", "findings": []})

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    cfg = _cfg()
    cfg.step4.effort = "high"
    _, outcomes = s4.run([_unit("chunk-real")], _ctx(), cfg)

    assert outcomes["chunk-real"] == "completed"       # not lost
    assert efforts == ["high", None]                   # primary thinks, retry does not
    assert COUNTERS.get("s4_structured_retry_recovered") == 1


def test_the_batch_path_gets_the_same_retry(monkeypatch):
    """Two units in one run route through investigate_batch, a separate dispatch site.

    The batch size is a module constant (`_BATCH_SIZE`, above 1), so this -- not the
    single-unit path -- is where most sessions actually go.
    """
    efforts = []

    def fake_dispatch_agentic(_user_prompt, **kw):
        efforts.append(kw.get("effort"))
        if len(efforts) == 1:
            raise RuntimeError("DeepAgents stream failed: StructuredOutputValidationError")
        return json.dumps({"outcomes": [
            {"unit_id": u, "verdict": "refuted", "rationale": "r", "findings": []}
            for u in ("u1", "u2")]})

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    cfg = _cfg()
    cfg.step4.effort = "high"
    cfg.step4.parallel = 2
    _, outcomes = s4.run([_unit("u1"), _unit("u2")], _ctx(), cfg)

    assert efforts == ["high", None]
    assert outcomes["u1"] == "completed" and outcomes["u2"] == "completed"


def test_a_non_schema_failure_is_not_retried(monkeypatch):
    """A provider error must reach the stage's own errlog, not buy a second pass."""
    calls = []

    def fake_dispatch_agentic(_user_prompt, **kw):
        calls.append(1)
        raise RuntimeError("provider exploded")

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    cfg = _cfg()
    cfg.step4.effort = "high"
    _, outcomes = s4.run([_unit("chunk-real")], _ctx(), cfg)

    assert len(calls) == 1                             # no retry
    assert outcomes["chunk-real"] == "error"


# ─────────────────────────────────────────────────────────────────────────────
# max_findings_per_run clip: the discard is counted, never silent
# ─────────────────────────────────────────────────────────────────────────────

def _finding_item(i: int, confidence: float) -> dict:
    return {
        "cwe": "CWE-89", "file": "a.py", "line_start": i * 20 + 1,
        "sink_line": i * 20 + 1, "vuln_class": "injection",
        "title": f"finding {i}", "severity": "medium",
        "description": "d", "exploit_scenario": "e", "recommendation": "r",
    }


def _outcome_with_findings(unit_id: str, n: int) -> str:
    # confidence isn't a schema field on InvestigatedFinding, so every reduced
    # Finding here carries the same 0.5 default and the cap in
    # investigate_unit keeps the first `cap` in emission order --
    # asserted below via that order.
    return json.dumps({"unit_id": unit_id, "verdict": "confirmed", "rationale": "r",
                       "findings": [_finding_item(i, 0.5) for i in range(n)]})


def test_over_cap_call_bumps_truncation_counter_by_number_discarded(monkeypatch):
    unit = _unit("chunk-01")
    monkeypatch.setattr(s4_session, "_MAX_FINDINGS_PER_RUN", 3)
    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic",
                        lambda *_a, **_k: _outcome_with_findings(unit.id, 5))

    out = s4_session.investigate_unit(unit, _ctx(), Path("/nonexistent-repo"), _cfg())

    assert len(out) == 3
    # The survivors are items 0/1/2 (line_start 1/21/41), not just any 3 --
    # confirms the clip keeps the first `cap` in emission order.
    assert sorted(f.line_start for f in out) == [1, 21, 41]
    assert COUNTERS.get("s4_findings_truncated") == 2


def test_each_finding_over_the_cap_becomes_an_excluded_row_naming_the_cap_and_unit(monkeypatch):
    unit = _unit("chunk-01")
    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic",
                        lambda *_a, **_k: _outcome_with_findings(unit.id, 52))
    stats: dict = {}

    out = s4_session.investigate_unit(unit, _ctx(), Path("/nonexistent-repo"), _cfg(), stats=stats)

    assert len(out) == 50
    rows = stats["dropped"]
    assert [(r.reason, r.title) for r in rows] == [("EXCLUDED", "finding 50"), ("EXCLUDED", "finding 51")]
    assert all(r.detail.startswith("investigation cap") and "chunk-01" in r.detail
               and "50" in r.detail for r in rows)
    assert COUNTERS.get("s4_findings_truncated") == len(rows)


def test_under_cap_call_bumps_nothing(monkeypatch):
    unit = _unit("chunk-01")
    monkeypatch.setattr(s4_session, "_MAX_FINDINGS_PER_RUN", 3)
    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic",
                        lambda *_a, **_k: _outcome_with_findings(unit.id, 3))

    out = s4_session.investigate_unit(unit, _ctx(), Path("/nonexistent-repo"), _cfg())

    assert len(out) == 3
    # at (not over) the cap nothing is discarded, so the key must be absent
    # entirely -- "never truncated" and "truncated zero" render the same, but
    # the counter sink still must not invent the event
    assert "s4_findings_truncated" not in COUNTERS.snapshot()


def test_the_cap_keeps_each_first_site_before_any_repeat_site_copy(monkeypatch):
    unit = _unit("chunk-01")
    monkeypatch.setattr(s4_session, "_MAX_FINDINGS_PER_RUN", 3)
    reply = {"unit_id": unit.id, "verdict": "confirmed", "rationale": "r",
             "findings": [{**_finding_item(0, 0.5), "repeat_lines": [101, 121, 141]},
                          _finding_item(1, 0.5)]}
    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic",
                        lambda *_a, **_k: json.dumps(reply))
    stats: dict = {}

    out = s4_session.investigate_unit(unit, _ctx(), Path("/nonexistent-repo"), _cfg(), stats=stats)

    # The second finding keeps its first site; the kept findings stay in reported order
    assert [(f.line_start, f.is_repeat_clone) for f in out] == [(1, False), (101, True), (21, False)]
    assert [r.line for r in stats["dropped"]] == [121, 141]


# ─────────────────────────────────────────────────────────────────────────────
# The batch path applies the same same-site dedup and max_findings_per_run
# cap as the single-unit path, per member
# ─────────────────────────────────────────────────────────────────────────────

def test_batch_path_dedups_same_site_findings_per_member(monkeypatch):
    dup_a = _finding_item(0, 0.5)
    dup_b = dict(dup_a)

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic",
                        lambda *_a, **_k: json.dumps({"outcomes": [
                            {"unit_id": "u1", "verdict": "confirmed", "rationale": "r",
                             "findings": [dup_a, dup_b]},
                            {"unit_id": "u2", "verdict": "confirmed", "rationale": "r",
                             "findings": []},
                        ]}))
    cfg = _cfg()
    cfg.step4.parallel = 2
    findings, outcomes = s4.run([_unit("u1"), _unit("u2")], _ctx(), cfg)

    assert outcomes["u1"] == "completed" and outcomes["u2"] == "completed"
    assert len([f for f in findings if f.chunk_id == "u1"]) == 1
    assert COUNTERS.get("s4_unit_key_deduped") == 1


def test_batch_path_caps_findings_over_max_findings_per_run(monkeypatch):
    monkeypatch.setattr(s4_session, "_MAX_FINDINGS_PER_RUN", 3)
    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic",
                        lambda *_a, **_k: json.dumps({"outcomes": [
                            {"unit_id": "u1", "verdict": "confirmed", "rationale": "r",
                             "findings": [_finding_item(i, 0.5) for i in range(5)]},
                            {"unit_id": "u2", "verdict": "confirmed", "rationale": "r",
                             "findings": []},
                        ]}))
    cfg = _cfg()
    cfg.step4.parallel = 2
    findings, outcomes = s4.run([_unit("u1"), _unit("u2")], _ctx(), cfg)

    assert outcomes["u1"] == "completed" and outcomes["u2"] == "completed"
    assert len([f for f in findings if f.chunk_id == "u1"]) == 3
    assert COUNTERS.get("s4_findings_truncated") == 2


# ─────────────────────────────────────────────────────────────────────────────
# A reply clipped at a budget the route could not grow (the stage's output-token
# budget sits AT the 64000 ceiling) gets the same one resend without the tier
# ─────────────────────────────────────────────────────────────────────────────

def test_an_at_cap_truncation_retries_once_without_the_tier(monkeypatch):
    efforts = []

    def fake_dispatch_agentic(_user_prompt, **kw):
        efforts.append(kw.get("effort"))
        if len(efforts) == 1:
            raise TruncatedResponseError("at cap", stage="s4 chunk-real", requested=64000)
        return json.dumps({"unit_id": "chunk-real", "verdict": "refuted",
                           "rationale": "r", "findings": []})

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    cfg = _cfg()
    cfg.step4.effort = "high"
    _, outcomes = s4.run([_unit("chunk-real")], _ctx(), cfg)

    assert outcomes["chunk-real"] == "completed"
    assert efforts == ["high", None]
    assert COUNTERS.get("s4_truncated_retry_recovered") == 1


def test_the_batch_path_gets_the_same_truncation_retry(monkeypatch):
    efforts = []

    def fake_dispatch_agentic(_user_prompt, **kw):
        efforts.append(kw.get("effort"))
        if len(efforts) == 1:
            raise TruncatedResponseError("at cap", stage="s4 batch", requested=64000)
        return json.dumps({"outcomes": [
            {"unit_id": u, "verdict": "refuted", "rationale": "r", "findings": []}
            for u in ("u1", "u2")]})

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    cfg = _cfg()
    cfg.step4.effort = "high"
    cfg.step4.parallel = 2
    _, outcomes = s4.run([_unit("u1"), _unit("u2")], _ctx(), cfg)

    assert efforts == ["high", None]
    assert outcomes["u1"] == "completed" and outcomes["u2"] == "completed"
    assert COUNTERS.get("s4_truncated_retry_recovered") == 1


def test_s4_with_no_effort_still_resamples_a_schema_rejection_once(monkeypatch):
    """S4, like S2, re-samples once even with no tier to drop.

    A rejection raised BY THE STREAM bypasses reduce_outcomes and the json-repair, so
    S4 has no fallback and the unit would be lost outright. S6/S7/S8 gate their retry
    on `effort` because each has a fallback (split_retry, no-collapse, unranked).
    """
    efforts = []

    def fake_dispatch_agentic(_user_prompt, **kw):
        efforts.append(kw.get("effort"))
        if len(efforts) == 1:
            raise RuntimeError("DeepAgents stream failed: StructuredOutputValidationError")
        return json.dumps({"unit_id": "chunk-real", "verdict": "refuted",
                           "rationale": "r", "findings": []})

    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    cfg = _cfg()
    cfg.step4.effort = None
    _, outcomes = s4.run([_unit("chunk-real")], _ctx(), cfg)

    assert efforts == [None, None]
    assert outcomes["chunk-real"] == "completed"
    assert COUNTERS.get("s4_structured_retry_recovered") == 1


def test_a_units_own_finding_outranks_its_alias_proposal_of_one_cwe(monkeypatch):
    unit = _unit("chunk-01")
    cookie = {**_finding_item(0, 0.5), "cwe": "CWE-1004", "alias_cwes": ["CWE-614"]}
    own = {**_finding_item(0, 0.5), "cwe": "CWE-614", "title": "cookie without Secure"}
    reply = json.dumps({"unit_id": unit.id, "verdict": "confirmed", "rationale": "r",
                        "findings": [cookie, own]})
    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", lambda *_a, **_k: reply)
    out = s4_session.investigate_unit(unit, _ctx(), Path("/nonexistent-repo"), _cfg())
    assert sorted((f.cwe, f.alias_of, f.title) for f in out) == [
        ("CWE-1004", "", "finding 0"), ("CWE-614", "", "cookie without Secure")]


def test_the_cap_counts_distinct_findings_after_the_same_site_merge(monkeypatch):
    unit = _unit("chunk-01")
    items = [_finding_item(0, 0.5), _finding_item(0, 0.5), _finding_item(1, 0.5),
             _finding_item(2, 0.5), _finding_item(3, 0.5)]
    reply = json.dumps({"unit_id": unit.id, "verdict": "confirmed", "rationale": "r",
                        "findings": items})
    monkeypatch.setattr(s4_session, "_MAX_FINDINGS_PER_RUN", 3)
    monkeypatch.setattr(s4_session._deepagents, "dispatch_agentic", lambda *_a, **_k: reply)
    out = s4_session.investigate_unit(unit, _ctx(), Path("/nonexistent-repo"), _cfg())
    assert [f.line_start for f in out] == [1, 21, 41]
    assert COUNTERS.get("s4_findings_truncated") == 1
    assert COUNTERS.get("s4_unit_key_deduped") == 1
