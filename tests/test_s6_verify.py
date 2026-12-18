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

"""Unit tests for vvaharness.pipeline.stages.s6_verify and the s6 package.

Offline + deterministic: the agentic LLM call is monkeypatched at the same
seam the stage's cli route uses (registry.agentic, plus registry.prompt for
the JSON-repair re-ask), no real `claude` subprocess is ever spawned, and the
cooperative-abort global plus errlog file path are reset in an autouse fixture
so the full suite is order independent.

The stage's output contract is structured (VerificationOutcomes JSON, parsed
in s6/outcomes.py), so the fakes reply with JSON where the old monolithic
stage's fakes replied with VERDICT/CVSS footer lines.
"""
from __future__ import annotations

import json
import re
from types import SimpleNamespace

import pytest

from vvaharness.backends.harness.models import TruncatedResponseError
from vvaharness.backends.llm import cli, registry
from vvaharness.backends.llm.cli import GuardrailBlocked
from vvaharness.models import ContextPackage, Finding, VulnClass
from vvaharness.pipeline.stages import s6_verify
from vvaharness.pipeline.stages.s4.outcomes import (
    split_batch_reply as s4_split_batch_reply,
)
from vvaharness.pipeline.stages.s6 import batching as s6_batching
from vvaharness.pipeline.stages.s6 import session as s6_session
from vvaharness.pipeline.stages.s6.outcomes import (
    VerificationOutcome,
    VerificationOutcomes,
    apply_outcome,
    parse_outcomes,
    split_batch_reply,
)

# Global-state isolation (the full suite runs every file together).

@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    # cli._ABORT is a process-global Event; a prior test (or run()'s abort
    # path) may leave it set, which would poison later sessions with
    # "aborted by user". Clear before and after every test. (errlog._path is
    # redirected by the shared tests/conftest.py fixture.)
    # Most tests assume one session per finding and a floor of 7; _cfg can change
    # either, and monkeypatch restores the shipped constants after every test.
    # A doctor or preflight run in an earlier test sets the global cli.effort from the profile; at
    # xhigh it scales a 1 s ceiling to 2 s, so pin it.
    monkeypatch.setitem(cli.env._cfg, "effort", "high")
    monkeypatch.setattr(s6_verify, "_BATCH_SIZE", 1)
    monkeypatch.setattr(s6_verify, "_MIN_CONFIDENCE", 7)
    cli.reset_abort()
    yield
    cli.reset_abort()


@pytest.fixture
def no_sweep_grace(monkeypatch):
    # Ceiling-mechanics tests run on a 1 s ceiling; the stop grace is pinned on its own below.
    monkeypatch.setattr(s6_batching, "TIMEOUT_STOP_GRACE_SECONDS", 0)


# Builders

def _finding(**kw) -> Finding:
    base = dict(
        chunk_id="chunk-01",
        file="src/app.py",
        line_start=10,
        line_end=12,
        vuln_class=VulnClass.INJECTION,
        title="SQL injection in handler",
        description="user input flows into a raw query",
        code_snippet="cur.execute('SELECT ' + user_in)",
        )
    base.update(kw)
    return Finding(**base)


def _ctx(**kw) -> ContextPackage:
    base = dict(repo_root="/tmp/repo", language="python")
    base.update(kw)
    return ContextPackage(**base)


def _cfg(via: str | None = None, **step6) -> SimpleNamespace:
    # A bare-string model resolves to the default via ("cli"); pass `via=` to
    # pin the verifier role to sdk/openai for the allowlist-guard tests.
    verify_model = ("model-verify-test" if via is None
                    else SimpleNamespace(id="model-verify-test", via=via))
    # batch_size and min_confidence are module constants now; a test passing either
    # sets it for that test only (the autouse fixture restores the shipped value).
    if "batch_size" in step6:
        s6_verify._BATCH_SIZE = step6.pop("batch_size")
    if "min_confidence" in step6:
        s6_verify._MIN_CONFIDENCE = step6.pop("min_confidence")
    step6_defaults = dict(parallel=2, allowed_tools=["Read", "Grep"], max_turns=None,
                          graph_tools=False, inline_source=False, effort=None)
    step6_defaults.update(step6)
    return SimpleNamespace(
        step6_verify=SimpleNamespace(**step6_defaults),
        models=SimpleNamespace(verify=verify_model),
    )


def _outcome_json(fid: str = "f0", verdict: str = "TRUE_POSITIVE",
                  confidence: int = 9, reason: str = "reachable",
                  cvss: str = "", **extra) -> dict:
    o = dict(finding_id=fid, verdict=verdict, confidence=confidence,
             reason=reason, cvss_vector=cvss)
    o.update(extra)
    return o


def _reply(*outcomes: dict) -> str:
    """A conforming VerificationOutcomes reply, as the structured stage expects."""
    return json.dumps({"outcomes": list(outcomes)})


def _fid(user_prompt: str) -> str:
    """The batch label of the (single) finding this prompt carries."""
    return re.search(r"FINDING (f\d+)", user_prompt).group(1)


def _voutcome(**kw) -> VerificationOutcome:
    base = dict(finding_id="f0", verdict="TRUE_POSITIVE", confidence=9, reason="ok")
    base.update(kw)
    return VerificationOutcome(**base)


def test_s6_progress_file_records_each_verification(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    cfg = _cfg(progress_file=True)
    progress = s6_verify._S6Progress(2, cfg, "run/with unsafe id")

    progress.record("FALSE_POSITIVE")
    path = tmp_path / "s6_progress" / "run_with_unsafe_id" / "s6_progress.json"
    assert json.loads(path.read_text()) == {
        "status": "running",
        "total": 2,
        "completed": 1,
        "remaining": 1,
        "outcomes": {"FALSE_POSITIVE": 1},
        "updated_at": json.loads(path.read_text())["updated_at"],
    }

    progress.record("VERIFY_ERROR")
    payload = json.loads(path.read_text())
    assert payload["status"] == "completed"
    assert payload["completed"] == payload["total"] == 2
    assert payload["remaining"] == 0
    assert payload["outcomes"] == {"FALSE_POSITIVE": 1, "VERIFY_ERROR": 1}


def test_s6_progress_file_disabled_does_not_write(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    progress = s6_verify._S6Progress(1, _cfg(), "run-id")
    progress.record("FALSE_POSITIVE")
    assert not list(tmp_path.rglob("s6_progress.json"))


_GOOD_CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


# cvss_vector validation — apply_outcome scores 3.0 and 3.1, refuses 2.0.
# The old stage's _CVSS_RE gated the vector at parse time; the structured
# stage stores the verifier's string verbatim and the score/rating pair is
# what accepts or rejects it (report.cvss.score returns None off-grammar).

def test_apply_outcome_scores_a_31_vector():
    f = apply_outcome(_finding(), _voutcome(cvss_vector=_GOOD_CVSS))
    assert f.cvss_vector == _GOOD_CVSS
    # CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H → base score 9.8 → Critical
    assert f.cvss_score == 9.8
    assert f.cvss_rating == "Critical"


def test_apply_outcome_withholds_a_zero_impact_vector_on_a_true_positive():
    from vvaharness.util.counters import COUNTERS

    # Every impact metric N: base score 0.0. A real weakness must not ship ranked
    # last by that score, so the vector/score/rating are withheld, not shipped as 0.0.
    f = apply_outcome(_finding(), _voutcome(
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"))
    assert f.cvss_score is None
    assert f.cvss_vector is None
    assert f.cvss_rating is None
    assert COUNTERS.get("s6_cvss_zero_impact_on_tp") == 1


def test_apply_outcome_scores_a_30_vector():
    v30 = "CVSS:3.0/AV:L/AC:H/PR:L/UI:R/S:C/C:L/I:N/A:H"
    f = apply_outcome(_finding(), _voutcome(cvss_vector=v30))
    assert f.cvss_vector == v30
    assert f.cvss_score is not None


def test_apply_outcome_refuses_a_20_vector():
    # A CVSS 2.0 style vector has no "3.[01]" prefix → must not score.
    f = apply_outcome(_finding(), _voutcome(
        cvss_vector="CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P"))
    assert f.cvss_score is None
    assert f.cvss_rating is None
    # Even a 3.x-shaped vector mislabelled as 2.0 must be rejected.
    f = apply_outcome(_finding(), _voutcome(
        cvss_vector="CVSS:2.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
    assert f.cvss_score is None


def test_apply_outcome_refuses_a_malformed_metric():
    # X is not a valid AV value.
    f = apply_outcome(_finding(), _voutcome(
        cvss_vector="CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
    assert f.cvss_score is None


# parse_outcomes / split_batch_reply — the structured successor of the old
# regex verdict parser: verdict/confidence/reason/cvss extraction per finding.

def test_split_batch_reply_true_positive_with_cvss():
    raw = _reply(_outcome_json(reason="reachable from unauth route",
                               cvss=_GOOD_CVSS))
    out = split_batch_reply(raw, ["f0"])
    o = out["f0"]
    assert o.verdict == "TRUE_POSITIVE"
    assert o.confidence == 9
    assert o.reason == "reachable from unauth route"
    assert o.cvss_vector == _GOOD_CVSS


def test_split_batch_reply_false_positive():
    raw = _reply(_outcome_json(
        verdict="FALSE_POSITIVE", confidence=8,
        reason="upstream allow-list neutralises input", cvss=_GOOD_CVSS))
    o = split_batch_reply(raw, ["f0"])["f0"]
    assert o.verdict == "FALSE_POSITIVE"
    assert o.confidence == 8
    assert o.reason == "upstream allow-list neutralises input"


def test_parse_outcomes_unparseable_returns_none_never_a_verdict():
    # The old parser DEFAULTED an unparseable reply to FALSE_POSITIVE — the
    # one outcome that silently deletes a finding. The structured parser must
    # instead return None so the caller routes it to repair, then VERIFY_ERROR.
    raw = "The model rambled and never emitted any JSON.\n"
    assert parse_outcomes(raw) is None
    assert split_batch_reply(raw, ["f0"]) == {}


def test_split_batch_reply_last_duplicate_entry_wins():
    # Two entries echoing the same id: the reducer keeps the LAST one — the
    # structured successor of the old "final VERDICT line wins" rule.
    raw = _reply(_outcome_json(verdict="FALSE_POSITIVE", confidence=3,
                               reason="early draft"),
                 _outcome_json(confidence=10, reason="final answer"))
    o = split_batch_reply(raw, ["f0"])["f0"]
    assert o.verdict == "TRUE_POSITIVE"
    assert o.confidence == 10
    assert o.reason == "final answer"


def test_parse_outcomes_salvages_json_embedded_in_prose():
    # Verifiers narrate; the parser must recover a fenced/embedded object
    # rather than dropping the whole session on surrounding text.
    raw = ("I traced the callers first.\n```json\n"
           + _reply(_outcome_json(cvss=_GOOD_CVSS))
           + "\n```\nThat concludes the review.")
    parsed = parse_outcomes(raw)
    assert parsed is not None
    assert parsed.outcomes[0].verdict == "TRUE_POSITIVE"
    assert parsed.outcomes[0].cvss_vector == _GOOD_CVSS


def test_parse_outcomes_accepts_a_bare_single_outcome():
    # A single-finding session may answer with the outcome object itself
    # rather than the {"outcomes": [...]} wrapper.
    raw = json.dumps(_outcome_json(reason="confirmed"))
    parsed = parse_outcomes(raw)
    assert parsed is not None
    assert [o.finding_id for o in parsed.outcomes] == ["f0"]


def test_split_batch_reply_drops_invented_finding_ids():
    # An id this session was never asked about must not cross-contaminate the
    # stage's routing.
    raw = _reply(_outcome_json(fid="f0"), _outcome_json(fid="f9"))
    assert set(split_batch_reply(raw, ["f0"])) == {"f0"}


@pytest.mark.parametrize(("split", "raw", "asked", "counter"), [
    (s4_split_batch_reply,
     json.dumps({"outcomes": [{"unit_id": "u9", "verdict": "refuted", "rationale": "r"}]}),
     ["u0"], "s4_batch_unit_id_invented"),
    (split_batch_reply, _reply(_outcome_json(fid="f9")), ["f0"], "s6_batch_finding_id_invented"),
])
def test_a_batch_answer_for_an_id_not_asked_is_counted(split, raw, asked, counter):
    from vvaharness.util.counters import COUNTERS

    assert split(raw, asked) == {}
    assert COUNTERS.get(counter) == 1


# run() — empty short-circuit

def test_run_empty_returns_empty():
    verified, dropped = s6_verify.run([], _ctx(), _cfg())
    assert verified == []
    assert dropped == []


# run() — happy path: TP above gate is verified; CVSS scored

def test_run_true_positive_above_gate(monkeypatch):
    def fake_agentic(user, **kw):
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg(min_confidence=7))
    assert len(verified) == 1
    assert dropped == []
    f = verified[0]
    assert f.verdict == "TRUE_POSITIVE"
    assert f.verdict_confidence == 9
    assert f.verdict_reason == "reachable"
    # contract has no pre-verdict prose, so the outcome reason populates it.
    assert f.cvss_vector == _GOOD_CVSS
    # CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H → base score 9.8 → Critical
    assert f.cvss_score == 9.8
    assert f.cvss_rating == "Critical"


# run() — a TRUE_POSITIVE with a zero-impact vector ships unscored, never ranked last by a 0.0;
# the display rule itself (0.0 prints as "0.0", never "-") still holds and is pinned below on
# a FALSE_POSITIVE, where the vector is never withheld.

def test_run_true_positive_zero_cvss_withholds_the_vector(monkeypatch, capsys):
    zero_cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"

    def fake_agentic(user, **kw):
        return _reply(_outcome_json(fid=_fid(user), cvss=zero_cvss))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg(min_confidence=7))
    assert dropped == []
    f = verified[0]
    assert f.cvss_score is None
    assert f.cvss_vector is None
    err = capsys.readouterr().err
    assert "cvss=-" in err
    assert "cvss=0.0" not in err


def test_run_false_positive_zero_cvss_prints_as_zero_not_dash(monkeypatch, capsys):
    zero_cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"

    def fake_agentic(user, **kw):
        return _reply(_outcome_json(fid=_fid(user), verdict="FALSE_POSITIVE",
                                    reason="no real impact", cvss=zero_cvss))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg(min_confidence=7))
    assert verified == []
    assert len(dropped) == 1
    err = capsys.readouterr().err
    assert "cvss=0.0" in err
    assert "cvss=-" not in err


# run() — TP below the confidence gate is dropped as UNCONFIRMED

def test_run_true_positive_below_gate_is_unconfirmed(monkeypatch):
    def fake_agentic(user, **kw):
        return _reply(_outcome_json(fid=_fid(user), confidence=4, reason="weak"))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg(min_confidence=7))
    assert verified == []
    assert len(dropped) == 1
    assert dropped[0].reason == "UNCONFIRMED"
    assert "below gate 7" in dropped[0].detail


# run() — FALSE_POSITIVE is dropped with the verdict reason

def test_run_false_positive_dropped(monkeypatch):
    def fake_agentic(user, **kw):
        return _reply(_outcome_json(fid=_fid(user), verdict="FALSE_POSITIVE",
                                    reason="input is sanitised"))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg())
    assert verified == []
    assert len(dropped) == 1
    assert dropped[0].reason == "FALSE_POSITIVE"
    assert dropped[0].detail == "input is sanitised"


# run() — the verdict is binary: INCONCLUSIVE is not an answer, and a reply that only says it is
# undetermined (VERIFY_ERROR), never laundered into a refutation or a confirmation.

def test_run_inconclusive_is_not_a_verdict(monkeypatch):
    def fake_agentic(user, **kw):
        return _reply(_outcome_json(fid=_fid(user), verdict="INCONCLUSIVE",
                                    confidence=2, reason="file unavailable"))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg())
    assert verified == []
    assert [d.reason for d in dropped] == ["UNCONFIRMED"]


def test_one_unknown_verdict_is_held_and_costs_the_batch_nothing():
    from vvaharness.pipeline.stages.s6.outcomes import parse_outcomes
    from vvaharness.util.counters import COUNTERS
    before = COUNTERS.get("s6_verdict_unknown")
    raw = ('{"outcomes": [{"finding_id": "f1", "verdict": "INCONCLUSIVE", "confidence": 9, "reason": "r"},'
           ' {"finding_id": "f2", "verdict": "FALSE_POSITIVE", "confidence": 8, "reason": "r"}]}')
    parsed = parse_outcomes(raw)
    assert [(o.verdict, o.confidence) for o in parsed.outcomes] == [("TRUE_POSITIVE", 0), ("FALSE_POSITIVE", 8)]
    assert COUNTERS.get("s6_verdict_unknown") == before + 1


def test_a_verdict_in_another_spelling_keeps_its_meaning_and_a_batch_is_not_counted():
    from vvaharness.pipeline.stages.s6.outcomes import VerificationOutcome, parse_outcomes
    from vvaharness.util.counters import COUNTERS
    before = COUNTERS.get("s6_verdict_unknown")
    raw = ('{"outcomes": [{"finding_id": "f1", "verdict": "false_positive", "confidence": 9, "reason": "r"},'
           ' {"finding_id": "f2", "verdict": "True Positive ", "confidence": 8, "reason": "r"}]}')
    parsed = parse_outcomes(raw)
    assert [(o.verdict, o.confidence) for o in parsed.outcomes] == [("FALSE_POSITIVE", 9), ("TRUE_POSITIVE", 8)]
    with pytest.raises(ValueError):
        VerificationOutcome.model_validate({"outcomes": []})
    assert COUNTERS.get("s6_verdict_unknown") == before


def test_the_replay_prompt_offers_two_verdicts_and_no_inconclusive():
    from vvaharness.pipeline.stages.replay import S6_REPLAY_INSTRUCTION
    assert "inconclusive" not in S6_REPLAY_INSTRUCTION.lower()


def test_the_outcome_schema_offers_two_verdicts_and_no_new_findings():
    schema = VerificationOutcomes.model_json_schema()
    outcome = schema["$defs"]["VerificationOutcome"]["properties"]
    assert outcome["verdict"]["enum"] == ["TRUE_POSITIVE", "FALSE_POSITIVE"]
    assert "additional_findings" not in outcome


# run() — an UNPARSEABLE verifier reply (primary AND repair) is UNDETERMINED
# and must be recorded as VERIFY_ERROR, never laundered into the
# FALSE_POSITIVE tally (which would hide a possibly-real finding as
# "verified clean").

def test_run_unparseable_reply_is_verify_error_not_false_positive(monkeypatch):
    def fake_agentic(user, **kw):
        # Carries a verdict token (a verdict-free primary is not
        # repairable at all) but never parses as VerificationOutcomes.
        return "TRUE_POSITIVE, I believe — but I cannot shape this as JSON.\n"
    monkeypatch.setattr(registry, "agentic", fake_agentic)
    # The parse failure triggers the one bounded repair re-ask
    # (dispatch_prompt → registry.prompt on the cli route); still no JSON.
    repair_calls = []

    def fake_prompt(user, **kw):
        repair_calls.append(user)
        return "still not JSON"
    monkeypatch.setattr(registry, "prompt", fake_prompt)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg())
    assert verified == []
    assert len(dropped) == 1
    assert dropped[0].reason == "VERIFY_ERROR"
    assert dropped[0].reason != "FALSE_POSITIVE"
    assert "no verdict" in dropped[0].detail
    assert repair_calls and repair_calls[0].startswith("REPAIR TASK:")


# run() — every member a batched reply never judged, including the whole batch, is resubmitted
# as a fresh singleton judgement, not a restatement, while any batchmates' verdicts still land.
# A singleton can never split again, so an empty reply there stays undetermined.

def test_members_omitted_from_a_batch_reply_are_resubmitted_as_singletons(monkeypatch):
    from vvaharness.util.counters import COUNTERS
    calls = []

    def fake_agentic(user, **kw):
        calls.append(user)
        # The reply judges neither finding of the pair: a fresh split, not a restatement
        if len(re.findall(r"FINDING (f\d+)", user)) == 2:
            return _reply()
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    findings = [_finding(line_start=10), _finding(line_start=20)]
    verified, dropped = s6_verify.run(findings, _ctx(), _cfg(batch_size=2))
    assert len(calls) == 3
    assert dropped == []
    assert sorted(f.line_start for f in verified) == [10, 20]
    assert all(f.verdict == "TRUE_POSITIVE" for f in verified)
    assert COUNTERS.get("s6_outcome_members_resubmitted") == 2
    assert COUNTERS.get("s6_outcome_members_recovered") == 2

    COUNTERS.reset_all()
    calls.clear()
    monkeypatch.setattr(registry, "agentic", lambda user, **kw: calls.append(user) or "")
    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg())
    assert len(calls) == 1
    assert verified == []
    assert [d.reason for d in dropped] == ["VERIFY_ERROR"]
    assert COUNTERS.get("s6_outcome_members_resubmitted") == 0


def test_a_verdict_below_the_gate_is_held_unconfirmed_whichever_way_it_points():
    from vvaharness.pipeline.stages.s6.outcomes import classify
    from vvaharness.util.counters import COUNTERS
    held = _voutcome(verdict="FALSE_POSITIVE", confidence=0, replayed=True)
    assert classify(held, 7) == "UNCONFIRMED"
    assert classify(_voutcome(verdict="FALSE_POSITIVE", confidence=0), 7) == "UNCONFIRMED"
    assert classify(_voutcome(verdict="TRUE_POSITIVE", confidence=0), 7) == "UNCONFIRMED"
    assert classify(_voutcome(verdict="FALSE_POSITIVE", confidence=9), 7) == "FALSE_POSITIVE"

    verified, dropped = [], []
    sink = s6_verify._Sink(verified, dropped, s6_verify._S6Progress(2, _cfg(), "run"), 7,
                           repo_root="/tmp/repo")
    sink._judged(_finding(line_start=10), _voutcome(confidence=9, replayed=True,
                                                    reason="reachable"))
    sink._judged(_finding(line_start=20), held)
    assert [f.verdict_reason for f in verified] == ["[replayed] reachable"]
    assert COUNTERS.get("s6_replayed_tp_shipped") == 1
    assert [(d.reason, d.detail) for d in dropped] == [
        ("UNCONFIRMED", f"[replayed] FALSE_POSITIVE at confidence 0/10, below gate 7: {held.reason}")]


# A FALSE_POSITIVE whose own reason the finding's file contradicts is held UNCONFIRMED, not
# deleted; a reason naming no module is left exactly as classify() judged it.

@pytest.mark.parametrize("reason", [
    "pkg.server never reaches the sink: sqlite3 is not imported",
    # Backticked/quoted module name: the quote must not be swept into the captured token.
    "pkg.server never reaches the sink: `sqlite3` is not imported in this file",
    # "the X module is ..." must capture the module, not the word "module".
    "pkg.server never reaches the sink: the sqlite3 module is not imported in this file",
    # "isn't"/"never" alternate negations.
    "pkg.server never reaches the sink: sqlite3 isn't imported",
    "pkg.server never reaches the sink: sqlite3 is never imported",
])
def test_a_false_positive_contradicted_by_an_import_is_held_unconfirmed(tmp_path, reason):
    from vvaharness.pipeline.stages.s5.enrich import FileCache
    from vvaharness.util.counters import COUNTERS

    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "server.py").write_text("import sqlite3\n", encoding="utf-8")
    cache = FileCache(str(tmp_path))

    verified, dropped = [], []
    sink = s6_verify._Sink(verified, dropped, s6_verify._S6Progress(1, _cfg(), "run"), 7,
                           repo_root=str(tmp_path),
                           inventory={"pkg/server.py"}, read_lines=cache.lines)
    sink._judged(_finding(file="pkg/server.py"),
                _voutcome(verdict="FALSE_POSITIVE", confidence=8, reason=reason))
    assert [d.reason for d in dropped] == ["UNCONFIRMED"]
    assert COUNTERS.get("s6_fp_premise_contradicted") == 1
    (detail,) = [d.detail for d in dropped]
    assert "premise is contradicted" in detail and reason in detail


@pytest.mark.parametrize("reason, file_text", [
    ("httpd may be unbound", "import sqlite3\n"),
    # A bare "from json" / "import json" names no NEGATION claim: a reason that merely
    # mentions a module the file DOES import must not read as a contradiction of it.
    ("the input is parsed from json and validated", "import json\n"),
    # "X is not defined" is a NAME claim: `from db import conn` binds only `conn`, not
    # `db` itself, so it does not refute "db is not defined" — unlike a MODULE claim
    # ("db is not imported"), which `from db import conn` would refute.
    ("db is not defined in this scope; the handler uses conn directly",
     "from db import conn\n"),
])
def test_a_false_positive_naming_no_module_stays_false_positive(tmp_path, reason, file_text):
    from vvaharness.pipeline.stages.s5.enrich import FileCache
    from vvaharness.util.counters import COUNTERS

    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "server.py").write_text(file_text, encoding="utf-8")
    cache = FileCache(str(tmp_path))

    verified, dropped = [], []
    sink = s6_verify._Sink(verified, dropped, s6_verify._S6Progress(1, _cfg(), "run"), 7,
                           repo_root=str(tmp_path),
                           inventory={"pkg/server.py"}, read_lines=cache.lines)
    sink._judged(_finding(file="pkg/server.py"),
                _voutcome(verdict="FALSE_POSITIVE", confidence=8, reason=reason))
    assert [d.reason for d in dropped] == ["FALSE_POSITIVE"]
    assert COUNTERS.get("s6_fp_premise_contradicted") == 0


# A batched session's `reason` can cite a SIBLING finding by its
# batch-local id ("same root cause as f1"); shipped verbatim as
# Finding.verdict_reason, that id means nothing to a report reader who never
# saw the batch. It must resolve to that sibling's file:line instead.

def test_verdict_reason_batch_local_id_remapped_to_file_line(monkeypatch):
    def fake_agentic(user, **kw):
        return _reply(
            _outcome_json(fid="f0", cvss=_GOOD_CVSS,
                         reason="same root cause as f1"),
            _outcome_json(fid="f1", cvss=_GOOD_CVSS, reason="reachable"),
        )
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    findings = [_finding(line_start=10), _finding(line_start=20)]
    verified, dropped = s6_verify.run(findings, _ctx(), _cfg(batch_size=2))

    assert dropped == []
    by_line = {f.line_start: f for f in verified}
    assert by_line[10].verdict_reason == "same root cause as src/app.py:20"
    # A reason that cites no sibling must not be disturbed by a report-rendering concern.
    assert by_line[20].verdict_reason == "reachable"


# run() — VVAH-E003 floors on the PRIMARY dispatch. A minimal conforming
# structured reply (~100-130 chars) sits under the global 150-char / 30-token
# defaults, so without a stage_floors scope keyed on the per-session tag a
# fully conforming verdict logs as a degenerate response. The fake backend
# below mimics the ONE route that actually runs the gate on the agentic path —
# deepagents' agentic() calls check_response_quality(stage=tag) inside the
# dispatch; sdk/openai/cli agentic() skip it — so the scope must already be
# installed when the (stubbed) backend fires.

def test_primary_conforming_verdict_not_flagged_degenerate(monkeypatch, capsys):
    from vvaharness.util import response_quality

    response_quality.reset_counters()
    reply = _reply(_outcome_json(reason="direct unauth path"))
    # Fixture guards: the reply must sit in the trap band — at/above the
    # stage floors (else the fix under test would flag it too) and under the
    # global defaults (else this test could not observe the fix's absence).
    assert s6_session._PRIMARY_MIN_CHARS <= len(reply.strip()) < 150
    tokens = 28  # plausible minimal-object count: >= the 10-token floor, < 30
    assert s6_session._PRIMARY_MIN_TOKENS <= tokens < 30

    seen = []

    def fake_agentic(user, **kw):
        seen.append({"tag": kw.get("tag"),
                     "floors_installed_for_tag":
                         kw.get("tag") in response_quality._stage_floors})
        response_quality.check_response_quality(
            reply.strip(), stage=kw.get("tag") or "", output_tokens=tokens)
        return reply
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg())

    # The floors must be keyed on the exact tag the backend received —
    # stage_floors keyed on any other string would be a silent no-op here.
    assert [c["tag"] for c in seen] == ["s6 verify[1] f0"]
    assert seen[0]["floors_installed_for_tag"], \
        "stage_floors must be keyed on the exact per-session tag"
    assert len(verified) == 1 and verified[0].verdict == "TRUE_POSITIVE"
    assert dropped == []
    err = capsys.readouterr().err
    assert "VVAH-E003" not in err, "conforming verdict flagged as degenerate"
    # The scope must not outlive the dispatch (save/restore, not a leak).
    assert "s6 verify[1] f0" not in response_quality._stage_floors


def test_primary_near_empty_reply_still_flagged_at_stage_floor(monkeypatch, capsys):
    # The lowered floor must still catch the degenerate archetypes it exists
    # for. "ok" is the one-word-acknowledgement archetype (2 chars, ~1-2
    # tokens) — below 40/10 as well as the defaults.
    from vvaharness.util import response_quality

    response_quality.reset_counters()

    def fake_agentic(user, **kw):
        reply = "ok"
        response_quality.check_response_quality(
            reply, stage=kw.get("tag") or "", output_tokens=2)
        return reply
    monkeypatch.setattr(registry, "agentic", fake_agentic)
    # The verdict-free "ok" rides the repair re-ask, which also yields no JSON.
    monkeypatch.setattr(registry, "prompt", lambda user, **kw: "still not JSON")

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg())

    err = capsys.readouterr().err
    assert "error_code=VVAH-E003" in err and "stage=s6 verify[1] f0" in err
    # The WARN must cite the STAGE floor, proving the override was active for
    # this tag when the check ran (threshold=150 would mean the scope never
    # applied and the archetype was only caught by the default by luck).
    assert f"threshold={s6_session._PRIMARY_MIN_CHARS}" in err
    # And a verdict-free reply still lands in the visible VERIFY_ERROR bucket
    # via the structural check (parse_outcomes + _Sink._undetermined) — never
    # a silent FALSE_POSITIVE.
    assert verified == []
    assert dropped and dropped[0].reason == "VERIFY_ERROR"


# run() — a raised Exception is captured as VERIFY_ERROR, not propagated

def test_run_verify_error_captured(monkeypatch):
    def boom(user, **kw):
        raise ValueError("backend exploded")
    monkeypatch.setattr(registry, "agentic", boom)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg())
    assert verified == []
    assert len(dropped) == 1
    assert dropped[0].reason == "VERIFY_ERROR"
    assert "backend exploded" in dropped[0].detail


# run() — the VERIFY_ERROR detail is str(e)[:200] and ships in the report's
# Dropped Findings table. The report's write-boundary redact() cannot re-match
# a key that slice already bisected, so the detail must be redact()ed while
# whole and only then cut. The key straddles the [:200] cut — one entirely
# inside the window is masked under both orderings and proves nothing.

def test_verify_error_detail_redacts_a_key_straddling_the_cut(monkeypatch):
    from vvaharness.report.redact import redact

    secret = "AKIATESTKEYLEAK00042"          # canonical 20-char AWS key id
    assert len(secret) == 20 and secret not in redact(secret)
    cut, before = 200, 14
    start = cut - before
    # Space-separated: glued padding defeats the pattern's word boundary.
    msg = "x" * (start - 1) + " " + secret + " " + "y" * 40
    assert msg.index(secret) == start
    assert start < cut < start + len(secret) and cut - start >= 12  # straddles

    def boom(user, **kw):
        raise ValueError(msg)
    monkeypatch.setattr(registry, "agentic", boom)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg())
    assert dropped and dropped[0].reason == "VERIFY_ERROR"
    for i in range(len(secret) - 11):
        w = secret[i:i + 12]
        assert w not in dropped[0].detail, (
            f"key fragment {w!r} reached the report-bound drop detail")


# run() — a truncated multi-finding batch retries as one-finding batches
# instead of dropping every member as VERIFY_ERROR (split_retry, default ON)

def test_truncated_batch_retries_as_singletons(monkeypatch):
    calls: list[list[str]] = []

    def fake_agentic(user, **kw):
        ids = re.findall(r"FINDING (f\d+)", user)
        calls.append(ids)
        if len(ids) > 1:
            raise TruncatedResponseError("cut off")
        return _reply(_outcome_json(fid=ids[0]))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    findings = [_finding(chunk_id=f"chunk-{i}") for i in range(3)]
    verified, dropped = s6_verify.run(findings, _ctx(), _cfg(batch_size=3))
    assert len(verified) == 3
    assert dropped == []
    # The first call is the whole batch (3 ids); it truncates and each
    # finding is retried alone (3 further single-id calls) — never re-batched.
    assert len(calls[0]) == 3
    assert sorted(calls[1:]) == [["f0"], ["f1"], ["f2"]]


def test_truncated_singleton_is_verify_error_not_split_again(monkeypatch):
    # A one-finding batch has nothing left to split — it must fail exactly
    # like any other truncation, not loop or re-submit itself.
    def boom(user, **kw):
        raise TruncatedResponseError("cut off", requested=32000)
    monkeypatch.setattr(registry, "agentic", boom)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg())
    assert verified == []
    assert len(dropped) == 1
    assert dropped[0].reason == "VERIFY_ERROR"
    assert "cut off" in dropped[0].detail


def test_structured_output_failure_retries_as_singletons(monkeypatch):
    """A structured-output validation failure ("extra data after a valid
    JSON object", the same defect s2 already recovers with one bounded
    re-invocation) is a batch-shape failure the truncation split ALSO cures
    -- it must not fall straight through to VERIFY_ERROR for every member."""
    from vvaharness.util.counters import COUNTERS

    calls: list[list[str]] = []

    def fake_agentic(user, **kw):
        ids = re.findall(r"FINDING (f\d+)", user)
        calls.append(ids)
        if len(ids) > 1:
            raise RuntimeError(
                "StructuredOutputValidationError: extra data after a valid "
                "JSON object")
        return _reply(_outcome_json(fid=ids[0]))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    findings = [_finding(chunk_id=f"chunk-{i}") for i in range(3)]
    verified, dropped = s6_verify.run(findings, _ctx(), _cfg(batch_size=3))
    assert len(verified) == 3
    assert dropped == []
    assert len(calls[0]) == 3
    assert sorted(calls[1:]) == [["f0"], ["f1"], ["f2"]]
    snap = COUNTERS.snapshot()
    assert snap.get("s6_batch_structured_split", 0) == 1
    # One retry attempt per singleton child, not per split event -- so
    # `recovered` (below) can never exceed `attempted`.
    assert snap.get("s6_structured_retry_attempted", 0) == 3
    # All 3 singleton retries landed a usable reply.
    assert snap.get("s6_structured_retry_recovered", 0) == 3


def test_structured_output_singleton_gets_one_bounded_reask_then_verify_error(
    monkeypatch
):
    # A one-finding batch has nothing left to SPLIT, but it still gets one
    # bounded re-dispatch of the singleton itself
    # (mirroring a multi-finding batch's per-child retry) before giving up
    # — it must not loop past that one re-ask.
    from vvaharness.util.counters import COUNTERS

    calls = 0

    def boom(user, **kw):
        nonlocal calls
        calls += 1
        raise RuntimeError(
            "StructuredOutputValidationError: extra data after a valid "
            "JSON object")
    monkeypatch.setattr(registry, "agentic", boom)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg())
    assert verified == []
    assert len(dropped) == 1
    assert dropped[0].reason == "VERIFY_ERROR"
    assert calls == 2  # the original attempt + exactly one bounded re-ask
    snap = COUNTERS.snapshot()
    assert snap.get("s6_structured_retry_attempted", 0) == 1
    assert snap.get("s6_structured_retry_recovered", 0) == 0


def test_structured_output_singleton_reask_recovers(monkeypatch):
    # Same shape as above, but the one re-ask lands a usable reply.
    from vvaharness.util.counters import COUNTERS

    calls = 0

    def fake_agentic(user, **kw):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError(
                "StructuredOutputValidationError: extra data after a valid "
                "JSON object")
        ids = re.findall(r"FINDING (f\d+)", user)
        return _reply(_outcome_json(fid=ids[0]))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg())
    assert len(verified) == 1
    assert dropped == []
    assert calls == 2
    snap = COUNTERS.snapshot()
    assert snap.get("s6_structured_retry_attempted", 0) == 1
    assert snap.get("s6_structured_retry_recovered", 0) == 1


def test_split_retry_disabled_drops_the_whole_truncated_batch(monkeypatch):
    def fake_agentic(user, **kw):
        ids = re.findall(r"FINDING (f\d+)", user)
        if len(ids) > 1:
            raise TruncatedResponseError("cut off")
        return _reply(_outcome_json(fid=ids[0]))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    findings = [_finding(chunk_id=f"chunk-{i}") for i in range(3)]
    verified, dropped = s6_verify.run(
        findings, _ctx(), _cfg(batch_size=3, split_retry=False))
    assert verified == []
    assert len(dropped) == 3
    assert all(d.reason == "VERIFY_ERROR" for d in dropped)


# run() — a TIMED-OUT multi-finding batch (the call raising a timeout, or
# the wall-clock ceiling expiring) gets the same one-per-finding split-retry
# as a truncated one, instead of failing every member as VERIFY_ERROR.

def _timeout_on_multi(exc_factory, calls):
    def fake_agentic(user, **kw):
        ids = re.findall(r"FINDING (f\d+)", user)
        calls.append(ids)
        if len(ids) > 1:
            raise exc_factory()
        return _reply(_outcome_json(fid=ids[0]))
    return fake_agentic


@pytest.mark.usefixtures("no_sweep_grace")
def test_a_batch_past_the_ceiling_splits_into_singletons(monkeypatch):
    import threading
    import time as _t

    from vvaharness.util.counters import COUNTERS

    monkeypatch.setattr(s6_verify, "_HEARTBEAT_SECS", 0.05)
    release = threading.Event()
    calls: list[list[str]] = []

    def fake_agentic(user, **kw):
        ids = re.findall(r"FINDING (f\d+)", user)
        calls.append(ids)
        if len(ids) > 1:
            release.wait(timeout=10)      # outlives the 1s ceiling below
        return _reply(_outcome_json(fid=ids[0]))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    findings = [_finding(chunk_id=f"chunk-{i}") for i in range(3)]
    try:
        verified, dropped = s6_verify.run(
            findings, _ctx(),
            _cfg(batch_size=3, parallel=4, batch_wall_clock_ceiling=1))
    finally:
        release.set()
    _t.sleep(0.3)                          # the captive parent's late reply
    assert len(verified) == 3 and dropped == []
    # Every finding resolved exactly once, even after the late parent reply.
    assert len(verified) + len(dropped) == 3
    assert len(calls[0]) == 3
    assert sorted(calls[1:]) == [["f0"], ["f1"], ["f2"]]
    snap = COUNTERS.snapshot()
    assert snap.get("s6_batch_ceiling_expired", 0) == 1
    assert snap.get("s6_batch_timeout_split", 0) == 1


@pytest.mark.parametrize("make_exc", [
    lambda: TimeoutError("read timed out"),
    lambda: __import__("subprocess").TimeoutExpired(["claude"], 30),
    lambda: type("APITimeoutError", (Exception,), {})("Request timed out."),
], ids=["TimeoutError", "TimeoutExpired", "APITimeoutError"])
def test_a_timeout_raised_by_the_call_splits_into_singletons(monkeypatch, make_exc):
    from vvaharness.util.counters import COUNTERS

    calls: list[list[str]] = []
    monkeypatch.setattr(registry, "agentic", _timeout_on_multi(make_exc, calls))

    findings = [_finding(chunk_id=f"chunk-{i}") for i in range(3)]
    verified, dropped = s6_verify.run(findings, _ctx(), _cfg(batch_size=3))
    assert len(verified) == 3 and dropped == []
    assert len(calls[0]) == 3
    assert sorted(calls[1:]) == [["f0"], ["f1"], ["f2"]]
    snap = COUNTERS.snapshot()
    assert snap.get("s6_batch_timeout_split", 0) == 1
    assert snap.get("s6_batch_ceiling_expired", 0) == 0


def test_a_wrapped_timeout_splits_too(monkeypatch):
    # Backends wrap the raw provider error; the predicate walks the chain.
    def make():
        try:
            raise TimeoutError("read timed out")
        except TimeoutError as inner:
            err = RuntimeError("DeepAgents stream failed")
            err.__cause__ = inner
            return err

    calls: list[list[str]] = []
    monkeypatch.setattr(registry, "agentic", _timeout_on_multi(make, calls))
    verified, dropped = s6_verify.run(
        [_finding(chunk_id=f"chunk-{i}") for i in range(2)], _ctx(),
        _cfg(batch_size=2))
    assert len(verified) == 2 and dropped == []


def test_a_singleton_timeout_is_verify_error_without_a_retry(monkeypatch):
    from vvaharness.util.counters import COUNTERS

    calls = 0

    def boom(user, **kw):
        nonlocal calls
        calls += 1
        raise TimeoutError("read timed out")
    monkeypatch.setattr(registry, "agentic", boom)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg())
    assert verified == []
    assert [d.reason for d in dropped] == ["VERIFY_ERROR"]
    assert calls == 1
    assert COUNTERS.snapshot().get("s6_batch_timeout_split", 0) == 0


def test_timeout_split_children_that_time_out_again_resolve_once(monkeypatch):
    # Bounded once per finding: children that ALSO time out fail, no loop.
    calls: list[list[str]] = []

    def boom(user, **kw):
        calls.append(re.findall(r"FINDING (f\d+)", user))
        raise TimeoutError("read timed out")
    monkeypatch.setattr(registry, "agentic", boom)

    verified, dropped = s6_verify.run(
        [_finding(chunk_id=f"chunk-{i}") for i in range(3)], _ctx(),
        _cfg(batch_size=3))
    assert verified == []
    assert len(dropped) == 3 and all(d.reason == "VERIFY_ERROR" for d in dropped)
    assert len(calls) == 4                 # the batch + one call per finding


@pytest.mark.usefixtures("no_sweep_grace")
def test_split_retry_disabled_keeps_a_timed_out_batch_whole(monkeypatch):
    import threading
    import time as _t

    from vvaharness.util.counters import COUNTERS

    calls: list[list[str]] = []
    monkeypatch.setattr(registry, "agentic",
                        _timeout_on_multi(lambda: TimeoutError("t/o"), calls))
    findings = [_finding(chunk_id=f"chunk-{i}") for i in range(3)]
    verified, dropped = s6_verify.run(
        findings, _ctx(), _cfg(batch_size=3, split_retry=False))
    assert verified == [] and len(dropped) == 3
    assert len(calls) == 1

    # ...and the ceiling path likewise resolves the whole batch VERIFY_ERROR.
    monkeypatch.setattr(s6_verify, "_HEARTBEAT_SECS", 0.05)
    release = threading.Event()

    def stalling(user, **kw):
        release.wait(timeout=10)
        return _reply(_outcome_json(fid=_fid(user)))
    monkeypatch.setattr(registry, "agentic", stalling)
    try:
        verified, dropped = s6_verify.run(
            findings, _ctx(),
            _cfg(batch_size=3, split_retry=False, batch_wall_clock_ceiling=1))
    finally:
        release.set()
    _t.sleep(0.3)
    assert verified == [] and len(dropped) == 3
    assert all("ceiling" in d.detail for d in dropped)
    assert COUNTERS.snapshot().get("s6_batch_timeout_split", 0) == 0


def test_is_timeout_failure_matches_types_not_messages():
    import subprocess
    from concurrent.futures import TimeoutError as FuturesTimeout

    from vvaharness.util.response_quality import is_timeout_failure

    assert is_timeout_failure(TimeoutError())
    assert is_timeout_failure(FuturesTimeout())
    assert is_timeout_failure(subprocess.TimeoutExpired(["x"], 1))
    assert is_timeout_failure(type("ReadTimeout", (Exception,), {})())
    assert not is_timeout_failure(RuntimeError("request timeout"))
    assert not is_timeout_failure(TruncatedResponseError("cut off"))


def test_is_timeout_failure_refusal_wrapping_a_timeout_is_not_a_timeout():
    import subprocess

    from vvaharness.backends.llm.models import ModelRefusal
    from vvaharness.util.response_quality import is_timeout_failure

    refusal = ModelRefusal("refused", route="cli")
    refusal.__cause__ = subprocess.TimeoutExpired(["x"], 1)
    assert not is_timeout_failure(refusal)


# run() — GUARDRAIL_BLOCKED counted separately in the summary
# (single block, below the abort gate → recorded as a dropped finding)

def test_run_single_guardrail_block_recorded(monkeypatch):
    # One guardrail block among several successes: gate = max(3, parallel).
    findings = [_finding(line_start=10 * (i + 1)) for i in range(4)]

    def fake_agentic(user, **kw):
        # Each finding's prompt cites its own line; block exactly one.
        if "lines: 30-" in user:
            raise GuardrailBlocked("Your request was not allowed")
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    verified, dropped = s6_verify.run(findings, _ctx(), _cfg(parallel=4))
    gb = [d for d in dropped if d.reason == "GUARDRAIL_BLOCKED"]
    assert len(gb) == 1
    # The other three findings succeeded.
    assert len(verified) == 3
    # cli should NOT have aborted because there were successes.
    assert cli.aborted() is False


# run() — guardrail gate trips: enough blocks AND zero successes → abort

def test_run_guardrail_gate_aborts_with_zero_successes(monkeypatch):
    # parallel=3 → guardrail_gate = max(3, 3) = 3. Every call blocks, so
    # after the 3rd cumulative block with zero successes run() must abort.
    findings = [_finding(line_start=10 * (i + 1)) for i in range(3)]

    def always_block(user, **kw):
        raise GuardrailBlocked("Your request was not allowed")
    monkeypatch.setattr(registry, "agentic", always_block)

    with pytest.raises(RuntimeError) as ei:
        s6_verify.run(findings, _ctx(), _cfg(parallel=3))
    assert "cumulative guardrail" in str(ei.value)
    # abort() set the global stop flag.
    assert cli.aborted() is True


# run() — SIGTERM (manifest._Terminated, a SystemExit) must hit the same abort path as Ctrl-C

def test_run_sigterm_hits_the_abort_path(monkeypatch):
    """SIGTERM arrives as `manifest._Terminated`, a `SystemExit` subclass. The wave's
    interrupt arm must call `cli.abort()`, the same as Ctrl-C — not skip it because the
    exception isn't `KeyboardInterrupt`."""
    findings = [_finding(line_start=10 * (i + 1)) for i in range(3)]

    def terminated(user, **kw):
        raise SystemExit(143)
    monkeypatch.setattr(registry, "agentic", terminated)

    with pytest.raises(SystemExit):
        s6_verify.run(findings, _ctx(), _cfg(parallel=3))
    assert cli.aborted() is True


def test_run_guardrail_gate_checked_before_split_not_after(monkeypatch):
    # Regression: the abort gate must fire on the batch-level trip that reaches
    # it, not be deferred past that trip's own split decision. parallel=1 keeps
    # resolution strictly in submission order, so three 2-finding batches hit
    # the gate (max(3, parallel) = 3) on the THIRD batch's own first — still
    # multi-finding — trip, before any split child ever runs.
    findings = [_finding(line_start=10 * (i + 1)) for i in range(6)]

    def always_block(user, **kw):
        raise GuardrailBlocked("Your request was not allowed")
    monkeypatch.setattr(registry, "agentic", always_block)

    with pytest.raises(RuntimeError) as ei:
        s6_verify.run(findings, _ctx(), _cfg(batch_size=2, parallel=1))
    # Must abort at exactly 3 cumulative hits, not after a split deferred the check.
    assert "3 cumulative guardrail" in str(ei.value)
    assert cli.aborted() is True


def test_run_refused_batch_on_a_gateway_route_is_never_split_and_resent(monkeypatch):
    from vvaharness.backends.llm.models import ModelRefusal
    from vvaharness.util.counters import COUNTERS

    findings = [_finding(line_start=10 * (i + 1)) for i in range(2)]
    sent: list[str] = []

    def refused(user, **kw):
        sent.append(user)
        raise ModelRefusal("model refused the request", route="openai", category="cyber")
    monkeypatch.setattr(registry, "agentic", refused)

    verified, dropped = s6_verify.run(findings, _ctx(),
                                      _cfg(via="openai", batch_size=2, parallel=1))
    assert len(sent) == 1
    assert verified == []
    assert [d.reason for d in dropped] == ["GUARDRAIL_BLOCKED"] * 2
    assert COUNTERS.snapshot().get("s6_batch_refusal_split", 0) == 0


def test_run_refused_batch_on_an_anthropic_route_splits_so_the_innocent_member_verifies(
        monkeypatch):
    # One member's content refuses the whole batch; split once, the refused singleton is final
    from vvaharness.backends.llm.models import ModelRefusal
    from vvaharness.util.counters import COUNTERS

    findings = [_finding(line_start=10 * (i + 1)) for i in range(2)]
    sent: list[str] = []

    def refuses_line_10(user, **kw):
        sent.append(user)
        if "lines: 10-" in user:
            raise ModelRefusal("model refused the request", route="cli", category="cyber")
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS))
    monkeypatch.setattr(registry, "agentic", refuses_line_10)

    verified, dropped = s6_verify.run(findings, _ctx(), _cfg(batch_size=2, parallel=1))
    # 1 batch send + 1 singleton each; the refused singleton gets no further resend
    assert len(sent) == 3
    assert [f.line_start for f in verified] == [20]
    assert [(d.reason, d.line) for d in dropped] == [("GUARDRAIL_BLOCKED", 10)]
    snap = COUNTERS.snapshot()
    assert snap.get("s6_batch_refusal_split", 0) == 1
    assert snap.get("llm_refusal_retry_attempted", 0) == 0
    assert cli.aborted() is False


@pytest.mark.parametrize("size,sends,verified_lines", [
    (4, [4, 2, 2], [30, 40]),
    (5, [5, 2, 2, 1], [30, 40, 50]),
])
def test_run_refused_batch_is_halved_once_and_a_refused_half_is_final(
        monkeypatch, size, sends, verified_lines):
    from vvaharness.backends.llm.models import ModelRefusal
    from vvaharness.util.counters import COUNTERS

    findings = [_finding(line_start=10 * (i + 1)) for i in range(size)]
    sent: list[int] = []

    def refuses_line_10(user, **kw):
        ids = re.findall(r"FINDING (f\d+)", user)
        sent.append(len(ids))
        if len(ids) == size or "lines: 10-" in user:
            raise ModelRefusal("model refused the request", route="cli", category="cyber")
        return _reply(*(_outcome_json(fid=i, cvss=_GOOD_CVSS) for i in ids))
    monkeypatch.setattr(registry, "agentic", refuses_line_10)

    verified, dropped = s6_verify.run(findings, _ctx(), _cfg(batch_size=size, parallel=1))
    assert sent == sends
    assert sorted(f.line_start for f in verified) == verified_lines
    assert sorted((d.reason, d.line) for d in dropped) == [
        ("GUARDRAIL_BLOCKED", 10), ("GUARDRAIL_BLOCKED", 20)]
    assert COUNTERS.snapshot().get("s6_batch_refusal_split", 0) == 1


def test_run_member_of_a_refused_batch_is_not_resent_after_its_half_fails_otherwise(monkeypatch):
    from vvaharness.backends.llm.models import ModelRefusal

    findings = [_finding(line_start=10 * (i + 1)) for i in range(4)]
    sent: list[int] = []

    def reply(user, **kw):
        ids = re.findall(r"FINDING (f\d+)", user)
        sent.append(len(ids))
        if len(ids) == 4 or (len(ids) == 1 and "lines: 10-" in user):
            raise ModelRefusal("model refused the request", route="cli", category="cyber")
        if len(ids) == 2 and "lines: 10-" in user:
            raise RuntimeError("boom")
        return _reply(*(_outcome_json(fid=i, cvss=_GOOD_CVSS) for i in ids))
    monkeypatch.setattr(registry, "agentic", reply)

    verified, dropped = s6_verify.run(findings, _ctx(), _cfg(batch_size=4, parallel=1))
    # batch, two halves, then the failed half's two singles; the refused single is not resent
    assert sent == [4, 2, 2, 1, 1]
    assert sorted(f.line_start for f in verified) == [20, 30, 40]
    assert [(d.reason, d.line) for d in dropped] == [("GUARDRAIL_BLOCKED", 10)]


@pytest.mark.parametrize("cfg_kw,knob,sends", [
    ({}, None, 2),                    # via: cli is an Anthropic route: one identical resend
    ({"via": "openai"}, None, 1),     # gateway: never re-sent
    ({}, 0, 1),                       # refusal_retries: 0 disables it
])
def test_run_lone_refused_finding_resend_follows_route_and_knob(monkeypatch, cfg_kw, knob,
                                                                 sends):
    from vvaharness.backends.llm.models import ModelRefusal
    from vvaharness.util.counters import COUNTERS

    sent: list[str] = []

    def refused(user, **kw):
        sent.append(user)
        raise ModelRefusal("model refused the request", route="cli", category="cyber")
    monkeypatch.setattr(registry, "agentic", refused)

    cfg = _cfg(parallel=1, **cfg_kw)
    if knob is not None:
        cfg.refusal_retries = knob
    _, dropped = s6_verify.run([_finding()], _ctx(), cfg)
    assert len(sent) == sends
    assert [d.reason for d in dropped] == ["GUARDRAIL_BLOCKED"]
    assert COUNTERS.snapshot().get("llm_refusal_retry_attempted", 0) == sends - 1
    assert cli.aborted() is False


@pytest.mark.parametrize("abandoned,aborts", [(True, False), (False, True)])
def test_verify_batch_resolved_lone_refusal_is_not_resent(monkeypatch, abandoned, aborts):
    # A swept (abandoned) or aborted batch's result is discarded: no second billed session
    from vvaharness.backends.llm.models import ModelRefusal

    sent: list[str] = []

    def refused(user, **kw):
        sent.append(user)
        if aborts:
            cli.abort()
        raise ModelRefusal("model refused the request", route="cli", category="cyber")
    monkeypatch.setattr(registry, "agentic", refused)

    with pytest.raises(ModelRefusal):
        s6_session.verify_batch([("F1", _finding())], _ctx(), _cfg(parallel=1), [],
                                abandoned=lambda: abandoned, resend_refusal=True)
    assert len(sent) == 1


# run() — summary label logic: GUARDRAIL_BLOCKED is NOT counted as an error

def test_run_summary_separates_guardrail_from_errors(monkeypatch, capsys):
    # Mix: 1 TP, 1 FP, 1 UNCONFIRMED, 1 GUARDRAIL, 1 VERIFY_ERROR.
    # Distinguish by line_start encoded in the prompt's finding block.
    findings = [
        _finding(line_start=11),   # TP
        _finding(line_start=22),   # FP
        _finding(line_start=33),   # UNCONFIRMED (low conf TP)
        _finding(line_start=44),   # GUARDRAIL
        _finding(line_start=55),   # VERIFY_ERROR
    ]

    def router(user, **kw):
        if "lines: 11-" in user:
            return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS))
        if "lines: 22-" in user:
            return _reply(_outcome_json(fid=_fid(user), verdict="FALSE_POSITIVE",
                                        reason="safe"))
        if "lines: 33-" in user:
            return _reply(_outcome_json(fid=_fid(user), confidence=2,
                                        reason="weak"))
        if "lines: 44-" in user:
            raise GuardrailBlocked("Your request was not allowed")
        if "lines: 55-" in user:
            raise RuntimeError("kaboom")
        raise AssertionError("unexpected prompt")
    monkeypatch.setattr(registry, "agentic", router)

    verified, dropped = s6_verify.run(findings, _ctx(), _cfg(parallel=5, min_confidence=7))

    assert len(verified) == 1
    by_reason = {}
    for d in dropped:
        by_reason[d.reason] = by_reason.get(d.reason, 0) + 1
    assert by_reason.get("FALSE_POSITIVE") == 1
    assert by_reason.get("UNCONFIRMED") == 1
    assert by_reason.get("GUARDRAIL_BLOCKED") == 1
    assert by_reason.get("VERIFY_ERROR") == 1

    # The printed summary must report 1 GUARDRAIL_BLOCKED and exactly 1 error
    # (errs = total dropped - fp - unc - gb), proving the guardrail block is
    # NOT folded into the error count.
    err = capsys.readouterr().err
    assert "1 GUARDRAIL_BLOCKED" in err
    assert "1 errors" in err


# run() — when cli is already aborted, the session raises → VERIFY_ERROR

def test_run_respects_prior_abort(monkeypatch):
    def fake_agentic(user, **kw):  # pragma: no cover - should not be reached
        raise AssertionError("agentic must not be called once aborted")
    monkeypatch.setattr(registry, "agentic", fake_agentic)
    cli.abort()  # set the global stop flag before run()

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg())
    assert verified == []
    assert len(dropped) == 1
    assert dropped[0].reason == "VERIFY_ERROR"
    assert "aborted" in dropped[0].detail.lower()


# run() — the detection allowlist guard (shared with s1/s2, defined beside
# DEFAULT_READ_TOOLS in backends/llm/models.py). The guard's own truth table
# (per-via rejections, the cli exemption, the default trio, YAML-shape
# errors) is pinned once in tests/test_backend_llm.py. What is
# stage-specific — and pinned here — is the WIRING: run() calls the guard
# with the `step6_verify.allowed_tools` key and the resolved verify via
# BEFORE any model call — a bad allowlist raises, and is NOT laundered into
# VERIFY_ERROR drops — and forwards the guard's output verbatim to agentic().

def test_allowlist_guard_fires_through_run_before_any_model_call(monkeypatch):
    calls = []

    def fake_agentic(user, **kw):
        calls.append(kw)
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    # Rejection half: on `via: sdk` a mutating tool must raise THROUGH run()
    # (never become a VERIFY_ERROR drop), naming the stage key, with zero
    # agentic calls preceding the guard.
    with pytest.raises(ValueError, match="step6_verify.allowed_tools"):
        s6_verify.run([_finding()], _ctx(),
                      _cfg(via="sdk", allowed_tools=["Read", "Bash"]))
    assert calls == [], "no agentic call may precede the guard"

    # Acceptance half: run() threads the RESOLVED via into the guard and
    # forwards the guard's output verbatim — Bash on a `via: cli` role is a
    # shipped, documented capability and must survive intact (the guard's
    # cli-exemption rule itself is unit-pinned in tests/test_backend_llm.py).
    verified, dropped = s6_verify.run(
        [_finding()], _ctx(),
        _cfg(via="cli", allowed_tools=["Read", "Glob", "Grep", "Bash"]))
    assert calls and calls[-1]["allowed_tools"] == ["Read", "Glob", "Grep", "Bash"]
    assert len(verified) == 1
    assert dropped == []


# `line_end` is bounded by the SAME max_line even when the verifier
# proposed no `corrected_line_start` at all: a span s4 reported wide (or
# simply wrong) reaches `_corrections` untouched otherwise, since the old
# code only ever wrote `line_end` alongside a line_start correction.

def test_line_end_clamped_to_eof_even_with_no_line_correction():
    from vvaharness.util.counters import COUNTERS

    f = apply_outcome(
        _finding(line_start=1, line_end=44),
        _voutcome(cvss_vector=_GOOD_CVSS),
        max_line=31)

    assert f.line_end == 31
    assert COUNTERS.get("s6_finding_line_end_clamped_eof") == 1


def test_line_counter_uses_split_lines_not_str_splitlines(tmp_path):
    """`_file_cache`'s `line_count` must count lines the same way s5's own EOF
    gate does (s5/gates.reject, via s5/enrich.py's FileCache -> split_lines) --
    not str.splitlines(), which also breaks on \\x0c (form feed) and would count
    one line more than s5, letting a finding clamp to a line s5 would have
    rejected as out of bounds."""
    (tmp_path / "f.py").write_bytes(b"one\ntwo\x0cthree\n")
    count = s6_verify._file_cache(str(tmp_path), _cfg()).line_count
    assert count("f.py") == 2


def test_line_counter_is_backed_by_file_cache_path_safety(tmp_path):
    """`_file_cache`'s `line_count` must reuse s5's `FileCache` path-safety
    check, not its own unguarded `(root / rel).read_text()` -- else a finding
    whose `file` escapes the repo root (an absolute path, or a `../` traversal
    a prior stage failed to normalize) makes s6 read arbitrary filesystem paths
    instead of returning the `None` (unreadable) FileCache gives for one."""
    secret = tmp_path.parent / "outside-secret.txt"
    secret.write_text("top\nsecret\nlines\n")
    count = s6_verify._file_cache(str(tmp_path), _cfg()).line_count
    assert count(f"../{secret.name}") is None
    assert count(str(secret)) is None


def test_line_counter_is_backed_by_file_cache_size_cap(tmp_path):
    """`_file_cache`'s `line_count` must honor `FileCache`'s size cap
    (`step1.max_file_kb`) the same way s5's own EOF gate does -- s6's old,
    size-cap-free file IO would count an oversized file's lines instead of
    returning `None`."""
    (tmp_path / "big.py").write_text("x\n" * 2000)  # ~4KB, over a 1KB cap
    cfg = SimpleNamespace(step1=SimpleNamespace(max_file_kb=1))
    count = s6_verify._file_cache(str(tmp_path), cfg).line_count
    assert count("big.py") is None


def test_out_of_range_confidence_is_clamped_not_batch_fatal():
    """One model-emitted `11` (or `-1`) used to fail VerificationOutcomes
    validation wholesale — every verdict in the reply was lost, and the
    repair re-ask ("restate, do NOT reconsider") restates the same number,
    so it failed again and N real verdicts died for one bad digit. The
    before-validator clamps instead (the pre-migration parser's behavior):
    saturation preserves the verifier's committed verdict and direction."""
    raw = _reply(_outcome_json(fid="f0", confidence=11),
                 _outcome_json(fid="f1", confidence=-1),
                 _outcome_json(fid="f2", confidence="9"))
    out = split_batch_reply(raw, ["f0", "f1", "f2"])
    assert len(out) == 3                       # nothing lost
    assert out["f0"].confidence == 10
    assert out["f1"].confidence == 0
    assert out["f2"].confidence == 9


def test_nonfinite_confidence_is_clamped_not_batch_fatal():
    """`int(float('inf'))` raises OverflowError — neither TypeError nor
    ValueError — so one poisoned `confidence: 1e999` used to escape the clamp,
    every ValueError-shaped parse handler, and drop the whole batch."""
    raw = ('{"outcomes": ['
           '{"finding_id": "f0", "verdict": "TRUE_POSITIVE",'
           ' "confidence": 1e999, "reason": "r"},'
           '{"finding_id": "f1", "verdict": "TRUE_POSITIVE",'
           ' "confidence": -1e999, "reason": "r"},'
           '{"finding_id": "f2", "verdict": "TRUE_POSITIVE",'
           ' "confidence": "inf", "reason": "r"},'
           '{"finding_id": "f3", "verdict": "TRUE_POSITIVE",'
           ' "confidence": NaN, "reason": "r"}'
           ']}')
    out = split_batch_reply(raw, ["f0", "f1", "f2", "f3"])
    assert len(out) == 4                       # nothing lost, nothing raised
    assert out["f0"].confidence == 10          # +inf saturates like 11
    assert out["f1"].confidence == 0           # -inf saturates like -1
    assert out["f2"].confidence == 10
    assert out["f3"].confidence == 0           # NaN has no direction: floor



@pytest.mark.parametrize("raw, want", [
    ("9/10", 9), ("9 / 10", 9), (" 7/ 10 ", 7), ("11/10", 10),
    ("9", 9), (9, 9)])
def test_out_of_ten_confidence_reads_its_numerator(raw, want):
    """A verifier that echoes the prompt's own `N/10` notation must be read
    as N, still clamped; the bare string and int forms stay as before."""
    assert VerificationOutcome(finding_id="f0", verdict="TRUE_POSITIVE",
                               confidence=raw, reason="r").confidence == want


@pytest.mark.parametrize("raw", ["9/100", "9/5", "high/10", "/10", "9/10/10",
                                 "high"])
def test_other_fraction_or_word_confidence_still_rejected(raw):
    """Only a literal `/10` denominator is stripped: any other fraction or a
    non-numeric string is untrusted model output and still fails closed."""
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        VerificationOutcome(finding_id="f0", verdict="TRUE_POSITIVE",
                            confidence=raw, reason="r")


def test_one_out_of_ten_confidence_no_longer_drops_its_siblings():
    """One `"9/10"` used to fail VerificationOutcomes validation wholesale,
    losing every verdict in the batch reply alongside it."""
    raw = _reply(_outcome_json(fid="f0", confidence="9/10"),
                 _outcome_json(fid="f1", confidence=8),
                 _outcome_json(fid="f2", confidence="6 / 10"))
    out = split_batch_reply(raw, ["f0", "f1", "f2"])
    assert len(out) == 3                       # nothing lost
    assert (out["f0"].confidence, out["f1"].confidence,
            out["f2"].confidence) == (9, 8, 6)


def test_big_int_confidence_is_clamped_not_batch_fatal():
    """`float(10**400)` raises OverflowError where `float("1e999")` reads inf,
    so a 400-digit confidence escaped the clamp and every ValueError-shaped
    parse handler: on via:cli the whole batch went VERIFY_ERROR for one digit."""
    from vvaharness.util.counters import COUNTERS

    big = "1" + "0" * 400
    raw = ('{"outcomes": ['
           '{"finding_id": "f0", "verdict": "TRUE_POSITIVE",'
           f' "confidence": {big}, "reason": "r"}},'
           '{"finding_id": "f1", "verdict": "TRUE_POSITIVE",'
           f' "confidence": -{big}, "reason": "r"}}'
           ']}')
    out = split_batch_reply(raw, ["f0", "f1"])
    assert (out["f0"].confidence, out["f1"].confidence) == (10, 0)
    assert COUNTERS.get("s6_confidence_clamped") == 2


def test_clamped_confidence_is_counted_per_rewrite():
    """The clamp used to saturate/truncate silently: a verifier grading 95/80/60
    (or 0.95/0.6) shipped as all-10 (or all-0) with no counter, no errlog row
    and a stderr line that prints the STORED value — byte-identical to a
    rubber stamp. Every rewrite now bumps `s6_confidence_clamped`; boundaries
    and in-range scores (10, 0, "9/10") are not rewrites and do not count."""
    from vvaharness.util.counters import COUNTERS

    raw = _reply(_outcome_json(fid="f0", confidence=95),
                 _outcome_json(fid="f1", confidence=-3),
                 _outcome_json(fid="f2", confidence="11/10"),
                 _outcome_json(fid="f3", confidence=10),
                 _outcome_json(fid="f4", confidence=0),
                 _outcome_json(fid="f5", confidence="9/10"),
                 _outcome_json(fid="f6", confidence=9.7),
                 _outcome_json(fid="f7", confidence=0.6))
    out = split_batch_reply(raw, [f"f{i}" for i in range(8)])
    assert [out[f"f{i}"].confidence for i in range(8)] == [10, 0, 10, 10, 0, 9, 9, 0]
    assert COUNTERS.get("s6_confidence_clamped") == 5


def test_nonfinite_confidence_counts_as_clamped():
    from vvaharness.util.counters import COUNTERS

    raw = ('{"outcomes": ['
           '{"finding_id": "f0", "verdict": "TRUE_POSITIVE",'
           ' "confidence": 1e999, "reason": "r"},'
           '{"finding_id": "f1", "verdict": "TRUE_POSITIVE",'
           ' "confidence": -1e999, "reason": "r"},'
           '{"finding_id": "f2", "verdict": "TRUE_POSITIVE",'
           ' "confidence": "inf", "reason": "r"},'
           '{"finding_id": "f3", "verdict": "TRUE_POSITIVE",'
           ' "confidence": NaN, "reason": "r"}'
           ']}')
    out = split_batch_reply(raw, ["f0", "f1", "f2", "f3"])
    assert [out[f"f{i}"].confidence for i in range(4)] == [10, 0, 10, 0]
    assert COUNTERS.get("s6_confidence_clamped") == 4


def _twelve_findings() -> list[Finding]:
    # Distinct line_start keeps canonical_key() distinct; _cfg pins batch_size=1
    return [_finding(line_start=10 + i, line_end=10 + i) for i in range(12)]


def test_uniform_confidence_across_the_stage_is_flagged(monkeypatch, capsys):
    """Nothing detected a verifier that gave every finding one score: the tally
    line prints buckets only. Twelve or more verdicts at one value now bump
    `s6_confidence_uniform` and WARN with the clamp count, so an operator can
    tell a scale mismatch (clamps == verdicts) from a literal flat score."""
    from vvaharness.util.counters import COUNTERS

    monkeypatch.setattr(registry, "agentic",
                        lambda user, **kw: _reply(_outcome_json(fid=_fid(user),
                                                                confidence=10)))
    verified, dropped = s6_verify.run(_twelve_findings(), _ctx(),
                                      _cfg(parallel=3, min_confidence=7))
    assert len(verified) == 12 and dropped == []
    assert COUNTERS.get("s6_confidence_uniform") == 12
    assert COUNTERS.get("s6_confidence_clamped") == 0
    err = capsys.readouterr().err
    assert "verdicts=12 confidence=10 clamped=0" in err
    assert "min_confidence=7 gate=admitted every TRUE_POSITIVE" in err


def test_wrong_scale_confidence_is_flagged_with_its_clamp_count(monkeypatch, capsys):
    """A verifier grading 90-99 ships every verdict as 10/10: today that is
    indistinguishable from twelve honest 10s. Both counters separate the cases."""
    from vvaharness.util.counters import COUNTERS

    monkeypatch.setattr(registry, "agentic",
                        lambda user, **kw: _reply(_outcome_json(
                            fid=_fid(user), confidence=90 + int(_fid(user)[1:]) % 10)))
    verified, dropped = s6_verify.run(_twelve_findings(), _ctx(),
                                      _cfg(parallel=3, min_confidence=7))
    assert dropped == [] and all(f.verdict_confidence == 10 for f in verified)
    assert COUNTERS.get("s6_confidence_clamped") == 12
    assert COUNTERS.get("s6_confidence_uniform") == 12
    err = capsys.readouterr().err
    assert "confidence=10 clamped=12" in err
    assert "gate=admitted every TRUE_POSITIVE" in err


def test_fractional_scale_confidence_drops_everything_and_says_so(monkeypatch, capsys):
    """A 0-1 scale truncates to 0 (`int(0.9)`), so every TRUE_POSITIVE was
    dropped UNCONFIRMED with nothing saying why. The drops still happen — the
    gate is unchanged — but the stage now names the cause."""
    from vvaharness.util.counters import COUNTERS

    monkeypatch.setattr(registry, "agentic",
                        lambda user, **kw: _reply(_outcome_json(fid=_fid(user),
                                                                confidence=0.9)))
    verified, dropped = s6_verify.run(_twelve_findings(), _ctx(),
                                      _cfg(parallel=3, min_confidence=7))
    assert verified == []
    assert len(dropped) == 12 and all(d.reason == "UNCONFIRMED" for d in dropped)
    assert COUNTERS.get("s6_confidence_clamped") == 12
    assert COUNTERS.get("s6_confidence_uniform") == 12
    err = capsys.readouterr().err
    assert "confidence=0 clamped=12" in err
    assert "gate=dropped every TRUE_POSITIVE as UNCONFIRMED" in err


@pytest.mark.parametrize("n, score", [(12, "alternating"), (11, 10)],
                         ids=["graded-spread", "below-threshold"])
def test_graded_or_sparse_confidence_is_not_flagged(monkeypatch, capsys, n, score):
    """Negative control: a real spread never trips, and eleven verdicts at one
    value stay below _UNIFORM_CONFIDENCE_MIN (pins the 11/12 boundary)."""
    from vvaharness.util.counters import COUNTERS

    def grade(user):
        i = int(_fid(user)[1:])
        return (9 if i % 2 else 8) if score == "alternating" else score
    monkeypatch.setattr(registry, "agentic",
                        lambda user, **kw: _reply(_outcome_json(fid=_fid(user),
                                                                confidence=grade(user))))
    s6_verify.run(_twelve_findings()[:n], _ctx(), _cfg(parallel=3, min_confidence=7))
    assert COUNTERS.get("s6_confidence_uniform") == 0
    assert "S6_UNIFORM_CONFIDENCE" not in capsys.readouterr().err

# ── batch wall-clock ceiling ──────────────────────────────────────────────────
# A stalled verifier batch could sit with no output and no bound (the
# drain used a bare as_completed), so the stage's own duration was the only tell.
# The ceiling resolves such a batch to the EXISTING excluded-undetermined path:
# a finding is never silently dropped because its verification hung.

@pytest.mark.usefixtures("no_sweep_grace")
def test_a_batch_past_the_ceiling_is_excluded_as_undetermined(monkeypatch):
    import threading
    release = threading.Event()

    def stalling_agentic(user, **kw):
        release.wait(timeout=10)          # outlives the 1s ceiling below
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS))
    monkeypatch.setattr(registry, "agentic", stalling_agentic)

    verified, dropped = s6_verify.run(
        [_finding()], _ctx(), _cfg(batch_wall_clock_ceiling=1))
    release.set()                          # let the worker finish into the void
    assert verified == []
    assert [d.reason for d in dropped] == ["VERIFY_ERROR"]
    # Undetermined, not refuted: the report must not read this as a clean FP.
    assert "ceiling" in dropped[0].detail


def test_a_late_result_after_the_ceiling_is_discarded(monkeypatch):
    """One resolution per batch. The in-flight request cannot be cancelled, so
    the guard is the discard — without it a batch resolves twice and a finding
    lands in both the verified and the dropped list."""
    import threading
    release = threading.Event()

    def stalling_agentic(user, **kw):
        release.wait(timeout=10)
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS))
    monkeypatch.setattr(registry, "agentic", stalling_agentic)

    verified, dropped = s6_verify.run(
        [_finding()], _ctx(), _cfg(batch_wall_clock_ceiling=1))
    release.set()
    # The worker's reply arrives after the stage returned; nothing may append.
    import time as _t
    _t.sleep(0.3)
    assert len(verified) + len(dropped) == 1


def test_the_ceiling_is_off_when_not_positive(monkeypatch):
    """Knob off ⇒ pre-change behaviour: a slow batch still completes normally."""
    def slow_agentic(user, **kw):
        import time as _t
        _t.sleep(0.4)
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS))
    monkeypatch.setattr(registry, "agentic", slow_agentic)

    for ceiling in (0, -1):
        verified, dropped = s6_verify.run(
            [_finding()], _ctx(), _cfg(batch_wall_clock_ceiling=ceiling))
        assert len(verified) == 1 and dropped == [], ceiling
        assert verified[0].verdict == "TRUE_POSITIVE"


def test_a_disabled_ceiling_reaches_the_dispatcher_as_no_timeout(monkeypatch):
    """The session forwards the ceiling as the dispatch `timeout`. A disabled
    ceiling (`<= 0`) must arrive as None -- unbounded on every route -- not as
    the literal 0/-1 the `cli.mcp_tools` bridge would hand to `asyncio.wait_for`
    as an already-expired deadline. A positive ceiling passes through as-is."""
    seen: list = []

    def fake_agentic(user, **kw):
        seen.append(kw.get("timeout"))
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    for ceiling in (0, -1, 30):
        s6_verify.run([_finding()], _ctx(),
                      _cfg(batch_deadline=0, batch_wall_clock_ceiling=ceiling))
    assert seen == [None, None, 30]


# ── trait stamps ──────────────────────────────────────────────────────────────
# The verifier answers two extra questions in the reply it already sends (no
# extra call). Downstream, `channel` splits the report's posture section and
# `control_absence` gates S8's chain severity — so a stamp that silently stops
# being written would quietly disable both.

def test_trait_stamps_are_applied_from_the_verifier_reply(monkeypatch):
    def fake_agentic(user, **kw):
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS,
                                    channel="posture", control_absence=True))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    verified, _ = s6_verify.run([_finding()], _ctx(), _cfg(trait_stamps=True))
    assert verified[0].channel == "posture"
    assert verified[0].control_absence is True


def test_trait_stamps_off_leaves_the_fail_safe_defaults(monkeypatch):
    """Knob off ⇒ every finding reads as an application defect that grants a
    capability, which is exactly the pre-stamp behaviour of both consumers."""
    def fake_agentic(user, **kw):
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS,
                                    channel="posture", control_absence=True))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    verified, _ = s6_verify.run([_finding()], _ctx(), _cfg(trait_stamps=False))
    assert verified[0].channel == "main"
    assert verified[0].control_absence is False


def test_bare_null_trait_stamps_overlay_asks_and_applies(monkeypatch):
    """An overlay's bare `trait_stamps:` (explicit null) must read as
    the registered default (True) at BOTH readers — the prompt builder in
    session.py already used knob(), while the sink used getattr (None→False):
    the model was asked for stamps that were then silently discarded."""
    from vvaharness.pipeline.stages.s6.prompts import build_system_prompt

    seen = {}

    def fake_agentic(user, **kw):
        seen["system"] = kw.get("system_prompt")
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS,
                                    channel="posture", control_absence=True))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    verified, _ = s6_verify.run([_finding()], _ctx(), _cfg(trait_stamps=None))

    on = build_system_prompt(graph=False, trait_stamps=True)
    off = build_system_prompt(graph=False, trait_stamps=False)
    assert on != off
    assert seen["system"] == on, "the prompt must still carry the stamp duty"
    # And the parser side must APPLY what the prompt asked for.
    assert verified[0].channel == "posture"
    assert verified[0].control_absence is True


def test_reframe_off_keeps_a_refuted_finding_dropped(monkeypatch):
    """A FALSE_POSITIVE stays a drop even when the verifier offers a corrected class."""
    def fake_agentic(user, **kw):
        return _reply(_outcome_json(fid=_fid(user), verdict="FALSE_POSITIVE",
                                    confidence=9, reason="wrong framing",
                                    corrected_cwe="CWE-532"))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    verified, dropped = s6_verify.run([_finding()], _ctx(), _cfg())
    assert verified == []
    assert [d.reason for d in dropped] == ["FALSE_POSITIVE"]


def test_ceiling_resolution_disables_on_any_non_positive_value():
    """`-1` must DISABLE the ceiling (the documented `<= 0` contract), not fall back to the registered default."""
    from types import SimpleNamespace as NS
    assert s6_batching.ceiling_secs(NS(step6_verify=NS(batch_wall_clock_ceiling=-1))) == 0
    assert s6_batching.ceiling_secs(NS(step6_verify=NS(batch_wall_clock_ceiling=0))) == 0
    assert s6_batching.ceiling_secs(NS(step6_verify=NS(batch_wall_clock_ceiling=30))) == 30
    # Missing / explicit null / garbage all read as the registered default.
    assert s6_batching.ceiling_secs(NS(step6_verify=NS())) == 2400
    assert s6_batching.ceiling_secs(NS(step6_verify=NS(batch_wall_clock_ceiling=None))) == 2400
    assert s6_batching.ceiling_secs(NS(step6_verify=NS(batch_wall_clock_ceiling="soon"))) == 2400


@pytest.mark.parametrize(
    "s6, via, cli_effort, expected_sweep, expected_ceiling",
    [
        (SimpleNamespace(step6_verify=SimpleNamespace(batch_wall_clock_ceiling=900, effort="max")), "deepagents", None, 1370, 900),
        (SimpleNamespace(step6_verify=SimpleNamespace(batch_wall_clock_ceiling=900, effort="high")), "deepagents", None, 920, 900),
        (SimpleNamespace(step6_verify=SimpleNamespace(batch_wall_clock_ceiling=0, effort="max")), "deepagents", None, 0, 0),
        (SimpleNamespace(step6_verify=SimpleNamespace(batch_wall_clock_ceiling=900, effort=None)), "cli", "max", 1370, 900),
        (SimpleNamespace(step6_verify=SimpleNamespace(batch_wall_clock_ceiling=900, effort=None)), "sdk", "max", 920, 900),
    ],
)
def test_sweep_ceiling_secs_scales_by_session_factor_plus_grace(
        s6, via, cli_effort, expected_sweep, expected_ceiling):
    """The pool sweep scales SESSION + grace; `ceiling_secs` stays the unscaled raw reader."""
    assert s6_batching.sweep_ceiling_secs(s6, via=via, cli_effort=cli_effort) == expected_sweep
    assert s6_batching.ceiling_secs(s6) == expected_ceiling


@pytest.mark.usefixtures("no_sweep_grace")
def test_an_abandoned_batch_never_issues_a_repair_call(monkeypatch):
    """A ceiling-abandoned batch's captive worker used to dispatch a
    fresh billed repair call (and bump its counters) after the stage had
    already resolved the batch — possibly after the stage returned."""
    import threading
    import time as _t

    from vvaharness.util.counters import COUNTERS

    monkeypatch.setattr(s6_verify, "_HEARTBEAT_SECS", 0.05)
    release = threading.Event()

    def stalling_agentic(user, **kw):
        release.wait(timeout=10)
        # Unparseable but verdict-bearing: exactly the reply shape that
        # clears the verdict-token repair gate and would reach the repair dispatch.
        return "I judge this TRUE_POSITIVE but cannot shape it as JSON."
    monkeypatch.setattr(registry, "agentic", stalling_agentic)

    repair_calls = []

    def fake_prompt(user, **kw):
        repair_calls.append(user)
        return _reply(_outcome_json())
    monkeypatch.setattr(registry, "prompt", fake_prompt)

    verified, dropped = s6_verify.run(
        [_finding()], _ctx(), _cfg(parallel=1, batch_wall_clock_ceiling=1))
    assert [d.reason for d in dropped] == ["VERIFY_ERROR"]
    release.set()                       # the captive worker resumes now
    deadline = _t.monotonic() + 5
    while (_t.monotonic() < deadline
           and COUNTERS.get("s6_outcome_repair_skipped_abandoned") < 1):
        _t.sleep(0.02)

    assert COUNTERS.get("s6_outcome_repair_skipped_abandoned") == 1
    assert repair_calls == [], "billed repair call issued for an abandoned batch"
    assert COUNTERS.get("s6_outcome_repaired_attempt") == 0
    assert verified == []


@pytest.mark.usefixtures("no_sweep_grace")
def test_never_started_batches_are_written_off_with_a_counter(monkeypatch):
    """The captive write-off sweep resolves queued batches that never
    got a worker; that loss must be countable, not silent."""
    import threading

    from vvaharness.util.counters import COUNTERS

    monkeypatch.setattr(s6_verify, "_HEARTBEAT_SECS", 0.05)
    release = threading.Event()

    def agentic(user, **kw):
        if _fid(user) == "f0":
            release.wait(timeout=15)   # captive past ceiling AND grace window
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS))
    monkeypatch.setattr(registry, "agentic", agentic)

    verified, dropped = s6_verify.run(
        [_finding(file="src/a.py"), _finding(file="src/b.py")],
        _ctx(), _cfg(parallel=1, batch_wall_clock_ceiling=1))
    release.set()
    assert verified == []
    assert [d.reason for d in dropped] == ["VERIFY_ERROR", "VERIFY_ERROR"]
    assert any("never started" in d.detail for d in dropped)
    assert COUNTERS.get("s6_batch_never_started") == 1


@pytest.mark.usefixtures("no_sweep_grace")
def test_a_queued_batch_still_runs_after_an_expiry_frees_a_worker(monkeypatch):
    """A captive worker is not captive forever, so the queue behind it survives.

    The sweep that resolves never-started batches used to fire on the FIRST wave
    of ceiling expiries and its "lost" count never came back down, so a single
    slow provider call at `parallel=1` wrote off every batch still queued —
    including ones the freed worker went on to verify a moment later."""
    import time as _t
    # Wake the drain loop far more often than the ceiling, so the expiry and the
    # sweep's grace window are not both pinned to the same wake boundary.
    monkeypatch.setattr(s6_verify, "_HEARTBEAT_SECS", 0.05)

    def agentic(user, **kw):
        fid = _fid(user)
        if fid == "f0":
            _t.sleep(1.5)            # past the 1s ceiling, then the provider answers
        return _reply(_outcome_json(fid=fid, cvss=_GOOD_CVSS))
    monkeypatch.setattr(registry, "agentic", agentic)

    verified, dropped = s6_verify.run(
        [_finding(file="src/a.py"), _finding(file="src/b.py"),
         _finding(file="src/c.py")],
        _ctx(), _cfg(parallel=1, batch_wall_clock_ceiling=1))
    # Only the batch that actually overran is undetermined; the two behind it
    # ran on the worker it eventually released.
    assert [d.reason for d in dropped] == ["VERIFY_ERROR"]
    assert "ceiling" in dropped[0].detail
    assert len(verified) == 2


# ─────────────────────────────────────────────────────────────────────────────
# The S6 graph gate is route-aware.
#
# The builder was dropped on every route but deepagents/cli-with-bridge while
# `build_system_prompt(graph=True)` still described six tools the session had no way to
# call — a prompt that invites fabricated tool output. sdk/openai now carry them; a route
# that genuinely cannot must withhold BOTH the builder and the paragraph, and say so.
# ─────────────────────────────────────────────────────────────────────────────

def _s6_cfg(via, *, graph_tools=True, mcp_tools=True):
    from types import SimpleNamespace as NS
    return NS(models=NS(verify=NS(id="m", via=via)),
              cli=NS(mcp_tools=mcp_tools),
              step6_verify=NS(graph_tools=graph_tools))


@pytest.mark.parametrize("via", ["deepagents", "sdk", "openai", "cli"])
def test_s6_graph_gate_opens_on_every_route_with_a_tool_loop(via, capsys):
    from vvaharness.pipeline.stages.s6 import session as s6s

    s6s._WARNED_NO_GRAPH.clear()
    cfg = _s6_cfg(via)
    assert s6s._graph_enabled(cfg) is True
    assert capsys.readouterr().err == ""


def test_s6_graph_gate_closes_and_says_why_when_the_cli_bridge_is_off(capsys):
    from vvaharness.pipeline.stages.s6 import session as s6s

    s6s._WARNED_NO_GRAPH.clear()
    cfg = _s6_cfg("cli", mcp_tools=False)
    assert s6s._graph_enabled(cfg) is False
    err = capsys.readouterr().err
    assert "WARN [s6]" in err
    assert "cli.mcp_tools is off" in err
    assert "NOT telling the model about tools it cannot call" in err


def test_s6_graph_gate_respects_the_knob_before_the_route(capsys):
    """Knob off is the operator's decision, not a degradation — no warning."""
    from vvaharness.pipeline.stages.s6 import session as s6s

    s6s._WARNED_NO_GRAPH.clear()
    cfg = _s6_cfg("sdk", graph_tools=False)
    assert s6s._graph_enabled(cfg) is False
    assert capsys.readouterr().err == ""


def test_s6_tool_setup_withholds_the_builder_on_a_closed_route():
    from types import SimpleNamespace as NS

    from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
    from vvaharness.pipeline.stages.s6 import session as s6s

    s6s._WARNED_NO_GRAPH.clear()
    cfg = _s6_cfg("cli", mcp_tools=False)
    builder, names, middleware = s6s._tool_setup(NS(graph_handle=object()), cfg)
    assert builder is None
    assert names == ()
    # The model-call budget is hardcoded and unconditional; a closed route only
    # withholds the graph tool builder/budget, not this one.
    assert len(middleware) == 1
    assert isinstance(middleware[0], ModelCallBudget)


# ─────────────────────────────────────────────────────────────────────────────
# `_graph_enabled` only checks config/route, not
# whether ctx actually carries a usable graph -- it can be True with zero graph
# tools registered (session.py's `_tool_setup` self-gates separately on
# `ctx.graph_handle`/`graph_is_degenerate`). The prompt fed to the model must
# agree with what got registered, or the session is told to prefer tools it
# cannot call.
# ─────────────────────────────────────────────────────────────────────────────

def test_s6_prompt_omits_graph_duty_when_ctx_has_no_graph_handle(monkeypatch):
    seen = {}

    def fake_agentic(user, **kw):
        seen["system"] = kw.get("system_prompt")
        return _reply(_outcome_json(fid=_fid(user)))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    cfg = _cfg(via="sdk", graph_tools=True)
    s6_verify.run([_finding()], _ctx(), cfg)  # _ctx() carries no graph_handle
    assert "TraceReach" not in seen["system"]
    assert "InspectCode" not in seen["system"]


def test_s6_prompt_carries_graph_duty_when_a_real_graph_is_present(monkeypatch):
    from types import SimpleNamespace as NS

    seen = {}

    def fake_agentic(user, **kw):
        seen["system"] = kw.get("system_prompt")
        return _reply(_outcome_json(fid=_fid(user)))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    cfg = _cfg(via="sdk", graph_tools=True)
    healthy = NS(node_count=50, edge_count=100)
    s6_verify.run([_finding()], _ctx(graph_handle=healthy), cfg)
    assert "TraceReach" in seen["system"]
    assert "InspectCode" in seen["system"]


# ─────────────────────────────────────────────────────────────────────────────
# The graph tool budget and the evidence-gate refusal count (`step6_verify.graph_tool_budget`,
# `_EVIDENCE_GATE_REFUSALS`) are a PER-FINDING-IN-THE-BATCH allowance, scaled up by
# `members` (the batch's actual finding count -- s6_verify.py's plan_batches, threaded through
# as `_tool_setup`'s `members` argument) instead of applied as one flat cap regardless of how
# many findings share the session.
# ─────────────────────────────────────────────────────────────────────────────

def test_s6_graph_tool_budget_scales_with_batch_size():
    from types import SimpleNamespace as NS

    from vvaharness.backends.harness.deepagents.tool_budget import ToolCallBudget
    from vvaharness.pipeline.stages.s6 import session as s6s
    from vvaharness.util.config import registered_default

    s6s._WARNED_NO_GRAPH.clear()
    cfg = _s6_cfg("sdk")

    def budget_limit(members: int) -> int:
        _, _, middleware = s6s._tool_setup(NS(graph_handle=object()), cfg, members)
        budget = next(m for m in middleware if isinstance(m, ToolCallBudget))
        return budget._limit

    singleton, quad = budget_limit(1), budget_limit(4)
    assert singleton == registered_default("step6_verify.graph_tool_budget")
    assert quad == 4 * singleton
    cfg.step6_verify.graph_tool_budget = 7
    assert budget_limit(1) == 7  # the configured per-finding allowance wins


def test_s6_evidence_gate_refusals_scales_with_batch_size():
    from types import SimpleNamespace as NS

    from vvaharness.backends.harness.deepagents.evidence_gate import EvidenceGate
    from vvaharness.pipeline.stages.s6 import session as s6s

    s6s._WARNED_DEGENERATE_GRAPH.clear()
    cfg = _s6_cfg("sdk")
    cfg.step6_verify.require_graph = True
    healthy = NS(node_count=50, edge_count=100)

    def gate_max(members: int) -> int:
        _, _, middleware = s6s._tool_setup(NS(graph_handle=healthy), cfg, members)
        gate = next(m for m in middleware if isinstance(m, EvidenceGate))
        return gate._max

    singleton, quad = gate_max(1), gate_max(4)
    assert singleton == s6s._EVIDENCE_GATE_REFUSALS  # a batch of 1 still gets the flat default
    assert quad == 4 * singleton


# ─────────────────────────────────────────────────────────────────────────────
# The verifier (s6) has no evidence gate on any route by default.
#
# `step6_verify.require_graph` (OFF by default -- see its _STEP_DEFAULTS
# comment) adds an EvidenceGate demanding GRAPH_TOOL_NAMES before a verdict,
# nested inside `_graph_enabled` the same way s2/s4 nest theirs (the shared
# `graph_is_degenerate` predicate, reused verbatim): a degenerate or absent
# graph stands the tool requirement down instead of demanding tools that
# cannot exist.
# ─────────────────────────────────────────────────────────────────────────────

def test_s6_require_graph_defaults_off():
    from vvaharness.config import _STEP_DEFAULTS

    assert _STEP_DEFAULTS["step6_verify"]["require_graph"] is False


def test_s6_evidence_gate_added_when_require_graph_is_on_and_graph_is_healthy():
    from types import SimpleNamespace as NS

    from vvaharness.backends.harness.deepagents.evidence_gate import EvidenceGate
    from vvaharness.codegraph.tools import GRAPH_EVIDENCE_TOOL_NAMES
    from vvaharness.pipeline.stages.s6 import session as s6s

    s6s._WARNED_DEGENERATE_GRAPH.clear()
    cfg = _s6_cfg("sdk")
    cfg.step6_verify.require_graph = True
    healthy = NS(node_count=50, edge_count=100)
    _, _, middleware = s6s._tool_setup(NS(graph_handle=healthy), cfg)
    gates = [m for m in middleware if isinstance(m, EvidenceGate)]
    assert len(gates) == 1
    assert gates[0].required_tools == frozenset(GRAPH_EVIDENCE_TOOL_NAMES)


def test_s6_evidence_gate_stands_down_on_a_degenerate_graph(capsys):
    from types import SimpleNamespace as NS

    from vvaharness.backends.harness.deepagents.evidence_gate import EvidenceGate
    from vvaharness.pipeline.stages.s6 import session as s6s
    from vvaharness.util.counters import COUNTERS

    s6s._WARNED_DEGENERATE_GRAPH.clear()
    cfg = _s6_cfg("sdk")
    cfg.step6_verify.require_graph = True
    _, _, middleware = s6s._tool_setup(NS(graph_handle=None), cfg)
    gates = [m for m in middleware if isinstance(m, EvidenceGate)]
    assert len(gates) == 1
    assert gates[0].required_tools == frozenset()
    assert "WARN [s6]" in capsys.readouterr().err
    assert COUNTERS.get("evidence_gate_stood_down_degenerate_graph") == 1


def test_s6_asks_for_a_response_model_on_every_route():
    """All four routes honour a schema, so the gate admits all four.

    `cli` lowers it to `--json-schema`; `openai` joined once
    `openai.agentic` grew the same forced submit-tool seam `sdk` uses. While it
    was excluded this stage asked for NO schema on that route, and its reply
    parser was the only gate, so free-form replies failed to parse where the
    schema-bound via:deepagents route did not.
    """
    from vvaharness.pipeline.stages.s6 import session as s6s

    assert s6s._STRUCTURED_VIAS == frozenset({"deepagents", "sdk", "cli", "openai"})
    for via in ("deepagents", "sdk", "cli", "openai"):
        assert s6s._response_model(_s6_cfg(via)) is not None, via


_PRIVATE_WORKER_PROBE = """
import concurrent.futures.thread as cft
cft._worker = lambda executor_reference, ctx, work_queue: None
from vvaharness.pipeline.stages.s6_verify import _DaemonPool
ex = _DaemonPool(max_workers=2)
futs = [ex.submit(pow, 2, n) for n in range(4)]
print(sorted(f.result(timeout=10) for f in futs))
ex.shutdown(wait=False, cancel_futures=True)
"""


def test_daemon_pool_imports_and_runs_whatever_the_private_worker_signature():
    """s6 must not depend on the private concurrent.futures.thread._worker."""
    import subprocess
    import sys
    out = subprocess.run([sys.executable, "-c", _PRIVATE_WORKER_PROBE],
                         capture_output=True, text=True, timeout=60, check=False)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "[1, 2, 4, 8]"


# run() — `step6_verify.tool_timeout_s` raises deepagents' hardcoded
# glob/grep timeouts for the whole worker pool, and restores them once every
# worker has joined, whatever the outcome.

def test_tool_timeout_s_patches_during_run_and_restores_after(monkeypatch):
    import deepagents.backends.filesystem as _fs

    before = _fs.DEFAULT_GREP_TIMEOUT
    observed = []

    def fake_agentic(user, **kw):
        observed.append(_fs.DEFAULT_GREP_TIMEOUT)
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    s6_verify.run([_finding()], _ctx(), _cfg(tool_timeout_s=45))
    assert observed == [45]
    assert _fs.DEFAULT_GREP_TIMEOUT == before


def test_tool_timeout_s_unset_leaves_vendor_default_untouched(monkeypatch):
    import deepagents.backends.filesystem as _fs

    before = _fs.DEFAULT_GREP_TIMEOUT
    observed = []

    def fake_agentic(user, **kw):
        observed.append(_fs.DEFAULT_GREP_TIMEOUT)
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    s6_verify.run([_finding()], _ctx(), _cfg())
    assert observed == [before]



def test_the_batch_session_clock_stops_the_route_before_batch_deadline(monkeypatch):
    seen: list = []

    def fake_agentic(user, **kw):
        seen.append(kw.get("timeout"))
        return _reply(_outcome_json(fid=_fid(user), cvss=_GOOD_CVSS))
    monkeypatch.setattr(registry, "agentic", fake_agentic)

    s6_verify.run([_finding()], _ctx(), _cfg(batch_deadline=200, batch_wall_clock_ceiling=0))
    assert 0 < seen[0] < 200


def test_a_true_positive_held_below_the_gate_says_why_and_keeps_the_verifiers_reason():
    verified, dropped = [], []
    sink = s6_verify._Sink(verified, dropped, s6_verify._S6Progress(1, _cfg(), "run"), 7,
                           repo_root="/tmp/repo")
    sink._judged(_finding(), _voutcome(verdict="TRUE_POSITIVE", confidence=3, reason="reads user input"))
    assert verified == []
    assert [d.detail for d in dropped] == ["TRUE_POSITIVE at confidence 3/10, below gate 7: reads user input"]


def test_the_findings_of_one_statement_share_a_session():
    """Five findings of one file at four per session: two on one line are verified together, whether they are apart in the input or a cut falls between them."""
    def batched(lines: tuple[int, ...]) -> list[list[str]]:
        items = s6_batching.label([_finding(line_start=n, line_end=n) for n in lines])
        return [[fid for fid, _ in b] for b in s6_batching.plan_batches(items, 4)]
    assert batched((10, 40, 20, 30, 40)) == [["f0", "f2", "f1", "f4"], ["f3"]]
    assert batched((10, 20, 30, 40, 40)) == [["f0", "f1", "f3", "f4"], ["f2"]]
    assert [len(b) for b in batched((40,) * 6)] == [4, 2]


def test_a_file_fills_its_own_sessions_in_line_order_then_joins_the_nearest_folder():
    """A file is packed alone, in line order. An unfilled session takes partners in its own folder first, then in the folders above."""
    def sessions(places: list[tuple[str, int]]) -> list[list[tuple[str, int]]]:
        items = s6_batching.label([_finding(file=name, line_start=n, line_end=n) for name, n in places])
        return [[(f.file, f.line_start) for _, f in b] for b in s6_batching.plan_batches(items, 4)]

    def files(counts: dict[str, int]) -> list[list[str]]:
        places = [(name, n) for name, count in counts.items() for n in range(count)]
        return [[name for name, _ in b] for b in sessions(places)]

    lines = [[n for _, n in b] for b in sessions([("a.py", n) for n in (10, 200, 12, 210, 210, 14, 220, 16)])]
    assert lines == [[10, 12, 14, 16], [200, 210, 210, 220]]
    assert files({"a.py": 3, "b.py": 4, "c.py": 1}) == [["a.py"] * 3 + ["c.py"], ["b.py"] * 4]
    assert files({"src/api/a.py": 3, "src/api/b.py": 3, "src/api/c.py": 1, "src/db/d.py": 1}) == [
        ["src/api/a.py"] * 3 + ["src/api/c.py"], ["src/api/b.py"] * 3 + ["src/db/d.py"]]


def test_a_same_control_judgement_holds_only_for_two_named_findings_of_one_place_in_its_session():
    from vvaharness.util.counters import COUNTERS
    httponly = _finding(line_start=30, line_end=30, cwe="CWE-1004", title="Cookie without HttpOnly")
    secure = _finding(line_start=30, line_end=30, cwe="CWE-614", title="Cookie without Secure")
    csrf = _finding(line_start=31, line_end=31, cwe="CWE-352", title="No CSRF token")
    vague = _finding(line_start=30, line_end=30, cwe="CWE-20", title="Unvalidated input")
    batch = [("f0", httponly), ("f1", secure), ("f2", csrf), ("f3", vague)]
    verified, dropped = [], []
    sink = s6_verify._Sink(verified, dropped, s6_verify._S6Progress(6, _cfg(), "run"), 7,
                           repo_root="/tmp/repo")
    sink.accept(batch, {"f0": _voutcome(finding_id="f0", same_control_as="f1"),
                        "f1": _voutcome(finding_id="f1", same_control_as="f9"),
                        "f2": _voutcome(finding_id="f2", same_control_as="f0"),
                        "f3": _voutcome(finding_id="f3", same_control_as="f0")})
    sink.accept(batch[:2], {"f0": _voutcome(finding_id="f0", same_control_as="f1", replayed=True),
                            "f1": _voutcome(finding_id="f1", same_control_as="f1")})
    # A named finding that this session refuted, or held below the gate, is no confirmed control
    sink.accept(batch[:2], {"f0": _voutcome(finding_id="f0", same_control_as="f1"),
                            "f1": _voutcome(finding_id="f1", verdict="FALSE_POSITIVE")})
    sink.accept(batch[:2], {"f0": _voutcome(finding_id="f0", same_control_as="f1"),
                            "f1": _voutcome(finding_id="f1", confidence=3)})
    # A refuted finding names nothing, even a confirmed one
    sink.accept(batch[:2], {"f0": _voutcome(finding_id="f0", verdict="FALSE_POSITIVE", same_control_as="f1"),
                            "f1": _voutcome(finding_id="f1")})
    assert [f.same_control_as for f in verified] == ["CWE-614", "", "", "", "", "", "", "", ""]
    assert (COUNTERS.get("s6_same_control_recorded"), COUNTERS.get("s6_same_control_ignored")) == (1, 8)


def test_a_same_control_judgement_on_a_ruled_pair_of_separate_controls_is_not_stored():
    from vvaharness.util.counters import COUNTERS
    stored = _finding(line_start=13, line_end=13, cwe="CWE-256", title="Password stored in plaintext")
    hardcoded = _finding(line_start=13, line_end=13, cwe="CWE-798", title="Hard-coded credential")
    verified, dropped = [], []
    sink = s6_verify._Sink(verified, dropped, s6_verify._S6Progress(2, _cfg(), "run"), 7,
                           repo_root="/tmp/repo")
    sink.accept([("f0", stored), ("f1", hardcoded)],
                {"f0": _voutcome(finding_id="f0"),
                 "f1": _voutcome(finding_id="f1", same_control_as="f0")})
    assert [(f.cwe, f.same_control_as) for f in verified] == [("CWE-256", ""), ("CWE-798", "")]
    assert (COUNTERS.get("s6_same_control_ruled_separate"),
            COUNTERS.get("s6_same_control_recorded")) == (1, 0)
