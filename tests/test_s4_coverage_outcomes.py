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

"""A batch member the shared S4 reply omitted, or whose entry didn't parse,
must not be stamped "completed" — that silently inflates coverage."""

from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

from vvaharness.backends.harness.models import (
    AuthenticationError,
    ModelCallBudgetExhaustedError,
)
from vvaharness.backends.llm import cli
from vvaharness.models import ContextPackage, Finding, InvestigationUnit
from vvaharness.pipeline.stages import s4_deepdive as s4
from vvaharness.pipeline.stages.s4 import session as s4_session
from vvaharness.util.counters import COUNTERS


def _unit(uid: str, files: list[str]) -> InvestigationUnit:
    return InvestigationUnit(
        id=uid, threat="t", surface="s", actor="external", asset="a",
        impact="low", likelihood="low", files=files,
    )


@pytest.fixture(autouse=True)
def _one_unit_per_session(monkeypatch):
    monkeypatch.setattr(s4, "_BATCH_SIZE", 1)


def _cfg() -> SimpleNamespace:
    # A batch of 2 so plan_batches groups both units into one shared session; the
    # autouse fixture restores the shipped constant after the test.
    s4._BATCH_SIZE = 2
    return SimpleNamespace(step4=SimpleNamespace(parallel=2, max_classes_per_session=0),
                           models=SimpleNamespace(deepdive=SimpleNamespace(id="claude-test", via="sdk")),
                           _scan_progress=None)


def _ctx(tmp_path) -> ContextPackage:
    return ContextPackage(repo_root=str(tmp_path), language="python",
                          all_files=["a.py", "b.py"], excluded={})


def _one_finding() -> Finding:
    return Finding(title="t", file="a.py", line_start=1, vuln_class="injection")


def test_batch_member_omitted_from_reply_is_retried_alone(tmp_path, monkeypatch):
    u1, u2 = _unit("t1", ["a.py"]), _unit("t2", ["b.py"])
    calls = []

    def fake_investigate_batch(batch, ctx, repo_root, cfg, *, stats=None):
        return {u1.id: [], u2.id: []}, {u1.id: "uninvestigated", u2.id: "confirmed"}

    def fake_investigate_unit(unit, ctx, repo_root, cfg, *, stats=None):
        calls.append(unit.id)
        return [_one_finding()]

    monkeypatch.setattr(s4_session, "investigate_batch", fake_investigate_batch)
    monkeypatch.setattr(s4_session, "investigate_unit", fake_investigate_unit)

    _, outcomes = s4.run([u1, u2], _ctx(tmp_path), _cfg())

    assert calls == [u1.id]
    assert outcomes[u1.id] == "completed"
    assert outcomes[u2.id] == "completed"


def test_drop_rows_come_only_from_completed_members_in_risk_rank_order(tmp_path, monkeypatch):
    from vvaharness.models import DroppedFinding
    u1, u2 = _unit("t1", ["a.py"]), _unit("t2", ["b.py"])

    def row(detail: str) -> DroppedFinding:
        return DroppedFinding.of(_one_finding(), "EXCLUDED", detail)

    def fake_investigate_batch(batch, ctx, repo_root, cfg, *, stats=None):
        stats["dropped_by_unit"] = {u1.id: [row("t1 in the lost batch")], u2.id: [row("t2 batch")]}
        return {u1.id: [], u2.id: []}, {u1.id: "uninvestigated", u2.id: "confirmed"}

    def fake_investigate_unit(unit, ctx, repo_root, cfg, *, stats=None):
        stats["dropped"] = [row(f"{unit.id} alone")]
        return [_one_finding()]

    monkeypatch.setattr(s4_session, "investigate_batch", fake_investigate_batch)
    monkeypatch.setattr(s4_session, "investigate_unit", fake_investigate_unit)
    dropped: list = []

    s4.run([u1, u2], _ctx(tmp_path), _cfg(), dropped=dropped)

    assert [d.detail for d in dropped] == ["t1 alone", "t2 batch"]


def test_batch_member_with_unparseable_entry_is_retried_alone(tmp_path, monkeypatch):
    u1, u2 = _unit("t1", ["a.py"]), _unit("t2", ["b.py"])
    calls = []

    def fake_investigate_batch(batch, ctx, repo_root, cfg, *, stats=None):
        return {u1.id: [], u2.id: []}, {u1.id: "failed", u2.id: "refuted"}

    def fake_investigate_unit(unit, ctx, repo_root, cfg, *, stats=None):
        calls.append(unit.id)
        return [_one_finding()]

    monkeypatch.setattr(s4_session, "investigate_batch", fake_investigate_batch)
    monkeypatch.setattr(s4_session, "investigate_unit", fake_investigate_unit)

    _, outcomes = s4.run([u1, u2], _ctx(tmp_path), _cfg())

    assert calls == [u1.id]
    assert outcomes[u1.id] == "completed"
    assert outcomes[u2.id] == "completed"


@pytest.mark.parametrize("exc", [RuntimeError("boom"), ModelCallBudgetExhaustedError("x")])
def test_batch_generic_failure_retries_every_member_alone(tmp_path, monkeypatch, exc):
    from vvaharness.util.scan_progress import ScanProgress

    u1, u2 = _unit("t1", ["a.py"]), _unit("t2", ["b.py"])
    calls = []

    def fake_investigate_batch(batch, ctx, repo_root, cfg, *, stats=None):
        raise exc

    def fake_investigate_unit(unit, ctx, repo_root, cfg, *, stats=None):
        calls.append(unit.id)
        return [_one_finding()]

    monkeypatch.setattr(s4_session, "investigate_batch", fake_investigate_batch)
    monkeypatch.setattr(s4_session, "investigate_unit", fake_investigate_unit)

    cfg = _cfg()
    tracker = ScanProgress(enabled=True, style="summary_only")
    cfg._scan_progress = tracker
    _, outcomes = s4.run([u1, u2], _ctx(tmp_path), cfg)

    assert sorted(calls) == [u1.id, u2.id]
    assert outcomes[u1.id] == "completed"
    assert outcomes[u2.id] == "completed"
    snap = COUNTERS.snapshot()
    assert snap.get("s4_batch_member_resubmitted", 0) == 2
    assert snap.get("s4_batch_member_recovered", 0) == 2
    # A split-retried unit must be counted once, not twice (scanned, then scanning again
    # for the retry) — the retryable branch skips scanned() and lets the unit's single
    # scanning() call from the first wave stand until the retry closes it.
    assert tracker._n_scanned == 2
    assert tracker._n_scanning == 0


@pytest.mark.parametrize("via", ["sdk", "openai", "cli"])
def test_refused_batch_splits_into_units_that_each_get_one_more_try(tmp_path, monkeypatch, via):
    from vvaharness.backends.llm.models import model_refusal

    u1, u2 = _unit("t1", ["a.py"]), _unit("t2", ["b.py"])
    calls = []

    def fake_investigate_batch(batch, ctx, repo_root, cfg, *, stats=None):
        raise model_refusal(route=via, stage="s4", category="cyber")

    def fake_investigate_unit(unit, ctx, repo_root, cfg, *, stats=None, resend_refusal=True):
        calls.append((unit.id, resend_refusal))
        if unit.id == u2.id:
            raise model_refusal(route=via, stage="s4", category="cyber")
        return [_one_finding()]

    monkeypatch.setattr(s4_session, "investigate_batch", fake_investigate_batch)
    monkeypatch.setattr(s4_session, "investigate_unit", fake_investigate_unit)

    cfg = _cfg()
    cfg.models.deepdive.via = via
    _, outcomes = s4.run([u1, u2], _ctx(tmp_path), cfg)

    assert sorted(calls) == [(u1.id, False), (u2.id, False)]
    assert outcomes == {u1.id: "completed", u2.id: "guardrail"}
    assert COUNTERS.snapshot().get("s4_batch_refusal_split", 0) == 1


@pytest.mark.parametrize("size,half_sizes", [(4, [2, 2]), (5, [1, 2, 2])])
def test_refused_batch_is_halved_once_and_a_refused_half_is_final(
        tmp_path, monkeypatch, size, half_sizes):
    from vvaharness.backends.llm.models import model_refusal

    units = [_unit(f"t{i}", ["a.py"]) for i in range(1, size + 1)]
    sessions: list[list[str]] = []

    def refuse_when_t1_is_in(ids):
        sessions.append(sorted(ids))
        if len(ids) == size or "t1" in ids:
            raise model_refusal(route="cli", stage="s4", category="cyber")

    def fake_investigate_batch(batch, ctx, repo_root, cfg, *, stats=None):
        refuse_when_t1_is_in([u.id for u in batch])
        return {u.id: [_one_finding()] for u in batch}, {}

    def fake_investigate_unit(unit, ctx, repo_root, cfg, *, stats=None, resend_refusal=True):
        refuse_when_t1_is_in([unit.id])
        return [_one_finding()]

    monkeypatch.setattr(s4_session, "investigate_batch", fake_investigate_batch)
    monkeypatch.setattr(s4_session, "investigate_unit", fake_investigate_unit)

    cfg = _cfg()
    monkeypatch.setattr(s4, "_BATCH_SIZE", size)
    _, outcomes = s4.run(units, _ctx(tmp_path), cfg)

    halves = sessions[1:]
    assert len(sessions[0]) == size
    assert sorted(len(h) for h in halves) == half_sizes
    refused_half = next(h for h in halves if "t1" in h)
    assert outcomes == {u.id: "guardrail" if u.id in refused_half else "completed"
                        for u in units}
    assert COUNTERS.snapshot().get("s4_batch_refusal_split", 0) == 1


@pytest.mark.parametrize("failure", ["error", "omitted"])
def test_half_of_a_refused_batch_that_fails_without_refusal_falls_to_singles(
        tmp_path, monkeypatch, failure):
    from vvaharness.backends.llm.models import model_refusal

    units = [_unit(f"t{i}", ["a.py"]) for i in range(1, 5)]
    singles: list[str] = []
    resends: list[bool] = []

    def fake_investigate_batch(batch, ctx, repo_root, cfg, *, stats=None):
        ids = sorted(u.id for u in batch)
        if len(ids) == 4:
            raise model_refusal(route="cli", stage="s4", category="cyber")
        if "t1" not in ids:
            return {u.id: [_one_finding()] for u in batch}, {}
        if failure == "error":
            raise RuntimeError("boom")
        return ({u.id: [_one_finding()] for u in batch},
                {"t1": "uninvestigated"})

    def fake_investigate_unit(unit, ctx, repo_root, cfg, *, stats=None, resend_refusal=True):
        singles.append(unit.id)
        resends.append(resend_refusal)
        return [_one_finding()]

    monkeypatch.setattr(s4_session, "investigate_batch", fake_investigate_batch)
    monkeypatch.setattr(s4_session, "investigate_unit", fake_investigate_unit)

    cfg = _cfg()
    monkeypatch.setattr(s4, "_BATCH_SIZE", 4)
    _, outcomes = s4.run(units, _ctx(tmp_path), cfg)

    assert all(v == "completed" for v in outcomes.values()) and len(outcomes) == 4
    # An errored half reruns both members; an omitted member reruns alone, its partner kept
    assert ("t1" in singles) and (len(singles) == (2 if failure == "error" else 1))
    # Their refused ancestor was the identical resend: a unit refused again is not re-sent
    assert resends == [False] * len(singles)


def test_split_retry_starts_while_first_wave_still_running(tmp_path, monkeypatch):
    """A retry singleton is submitted the moment its own batch fails, not after the
    whole first wave drains — otherwise it starts no earlier than the slowest sibling."""
    u1, u2 = _unit("t1", ["a.py"]), _unit("t2", ["a.py"])
    u3, u4 = _unit("t3", ["b.py"]), _unit("t4", ["b.py"])
    retry_started = threading.Event()
    slow_batch_saw_retry: list[bool] = []

    def fake_investigate_batch(batch, ctx, repo_root, cfg, *, stats=None):
        if {u.id for u in batch} == {"t1", "t2"}:
            raise RuntimeError("boom")
        # The slow sibling returns once a retry singleton has started, or the bound expires
        slow_batch_saw_retry.append(retry_started.wait(timeout=2.0))
        return {u.id: [] for u in batch}, {u.id: "refuted" for u in batch}

    def fake_investigate_unit(unit, ctx, repo_root, cfg, *, stats=None):
        retry_started.set()
        return [_one_finding()]

    monkeypatch.setattr(s4_session, "investigate_batch", fake_investigate_batch)
    monkeypatch.setattr(s4_session, "investigate_unit", fake_investigate_unit)

    _, outcomes = s4.run([u1, u2, u3, u4], _ctx(tmp_path), _cfg())

    assert all(outcomes[u.id] == "completed" for u in (u1, u2, u3, u4))
    assert slow_batch_saw_retry == [True]


def test_batch_deterministic_failure_does_not_retry(tmp_path, monkeypatch):
    u1, u2 = _unit("t1", ["a.py"]), _unit("t2", ["b.py"])
    calls = []

    def fake_investigate_batch(batch, ctx, repo_root, cfg, *, stats=None):
        raise AuthenticationError("bad creds")

    def fake_investigate_unit(unit, ctx, repo_root, cfg, *, stats=None):
        calls.append(unit.id)
        return [_one_finding()]

    monkeypatch.setattr(s4_session, "investigate_batch", fake_investigate_batch)
    monkeypatch.setattr(s4_session, "investigate_unit", fake_investigate_unit)

    _, outcomes = s4.run([u1, u2], _ctx(tmp_path), _cfg())

    assert calls == []
    # A halt-class failure (every remaining unit would fail
    # identically) is tagged "halted", not the generic "error" a one-off
    # parse/timeout failure gets — see test_s4_halt_on_credential_expiry.py.
    assert outcomes[u1.id] == "halted"
    assert outcomes[u2.id] == "halted"


def test_batch_where_every_member_parses_stays_all_completed(tmp_path, monkeypatch):
    u1, u2 = _unit("t1", ["a.py"]), _unit("t2", ["b.py"])

    def fake_investigate_batch(batch, ctx, repo_root, cfg, *, stats=None):
        return {u1.id: [], u2.id: []}, {u1.id: "confirmed", u2.id: "refuted"}

    monkeypatch.setattr(s4_session, "investigate_batch", fake_investigate_batch)

    _, outcomes = s4.run([u1, u2], _ctx(tmp_path), _cfg())

    assert outcomes[u1.id] == "completed"
    assert outcomes[u2.id] == "completed"


def test_model_refusals_with_zero_successes_do_not_abort_the_run(tmp_path, monkeypatch):
    """Model refusals never count toward the guardrail abort gate."""
    from vvaharness.backends.llm.models import ModelRefusal

    units = [_unit(f"t{i}", ["a.py"]) for i in range(3)]

    def refused(unit, ctx, repo_root, cfg, *, stats=None):
        raise ModelRefusal("model refused the request", route="sdk", category="cyber")

    monkeypatch.setattr(s4_session, "investigate_unit", refused)
    cfg = SimpleNamespace(step4=SimpleNamespace(parallel=3),
                          models=SimpleNamespace(deepdive=SimpleNamespace(id="claude-test", via="sdk")),
                          _scan_progress=None)

    _, outcomes = s4.run(units, _ctx(tmp_path), cfg)

    assert outcomes == {u.id: "guardrail" for u in units}


def test_sigterm_during_parallel_wave_hits_the_abort_path(tmp_path, monkeypatch):
    """SIGTERM arrives as `manifest._Terminated`, a `SystemExit` subclass. The parallel
    wave's interrupt arm must treat it like Ctrl-C — call `cli.abort()` — not let it
    fall through to the bare `finally: ex.shutdown(wait=True)`, which would run every
    queued unit to completion."""
    units = [_unit(f"t{i}", [f"{i}.py"]) for i in range(3)]
    cfg = SimpleNamespace(step4=SimpleNamespace(parallel=3),
                          models=SimpleNamespace(deepdive=SimpleNamespace(id="claude-test", via="sdk")),
                          _scan_progress=None)

    def terminated(unit, ctx, repo_root, cfg, *, stats=None):
        raise SystemExit(143)

    monkeypatch.setattr(s4_session, "investigate_unit", terminated)

    try:
        with pytest.raises(SystemExit):
            s4.run(units, _ctx(tmp_path), cfg)
        assert cli.aborted() is True
    finally:
        cli.reset_abort()
