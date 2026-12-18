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

"""The stage deadline bounds the route's own session clock, and the deadline resume."""
from __future__ import annotations

import json
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

from vvaharness.backends.harness.models import CallTimeoutError, HarnessResult
from vvaharness.backends.llm import cli
from vvaharness.backends.llm import deepagents as _deepagents
from vvaharness.pipeline.stages.replay import (
    S2_REPLAY_INSTRUCTION,
    S4_REPLAY_INSTRUCTION,
    S6_REPLAY_INSTRUCTION,
    S8_REPLAY_INSTRUCTION,
    deadline_bound,
    resume_or_replay,
    run_with_deadline,
)
from vvaharness.util.counters import COUNTERS
from vvaharness.util.repo_text import REPO_TEXT_IS_DATA


def test_deadline_bound_subtracts_the_grace_and_divides_by_the_session_factor(monkeypatch):
    assert deadline_bound(None, 400, "max", via="deepagents") == pytest.approx(380 / 1.5)
    assert deadline_bound(900, 400, "high", via="deepagents") == 380
    assert deadline_bound(300, 400, "high", via="deepagents") == 300
    assert deadline_bound(None, 0, "high", via="deepagents") is None
    # The cli leg and its MCP bridge fold a None effort to the process-global cli.effort
    monkeypatch.setitem(cli.env._cfg, "effort", "max")
    assert deadline_bound(None, 400, None, via="cli") == pytest.approx(380 / 1.5)
    assert deadline_bound(None, 400, None, via="deepagents") == 380


def test_resume_agentic_treats_a_non_positive_timeout_as_no_clock(monkeypatch):
    recorded: list[float | None] = []

    def fake_drain_resume(instruction, options, *, tag=None, timeout=None):
        recorded.append(timeout)
        return HarnessResult(subtype="success", result_text="resumed")

    held = SimpleNamespace(effort="high", parent_middleware=())
    monkeypatch.setattr(_deepagents, "_streaming_options_of", lambda _sid: held)
    monkeypatch.setattr(_deepagents, "drain_resume", fake_drain_resume)
    model = SimpleNamespace(id="claude-test", via="deepagents")

    _deepagents.resume_agentic("s6-x", "report now", model=model, cfg=None, timeout=0)
    assert recorded == [None]
    assert COUNTERS.get("llm_call_timeouts") == 0

    _deepagents.resume_agentic("s6-x", "report now", model=model, cfg=None, timeout=100)
    assert recorded[-1] == pytest.approx(100)


def test_run_with_deadline_worker_is_a_daemon_thread(monkeypatch):
    # A non-daemon worker is joined at interpreter exit, so an abandoned call would hold the process
    from vvaharness.pipeline.stages import replay

    recorded: list[bool] = []
    release = threading.Event()
    started = threading.Event()
    real_start_daemon = replay.start_daemon

    def body():
        recorded.append(threading.current_thread().daemon)
        started.set()
        release.wait(5)

    def start_daemon_running(call, name):
        # The stage clock starts only once the worker runs, so cancel() never pre-empts the body
        fut = real_start_daemon(call, name)
        assert started.wait(5)
        return fut

    monkeypatch.setattr(replay, "start_daemon", start_daemon_running)
    try:
        with pytest.raises(CallTimeoutError):
            run_with_deadline(body, seconds=0.05, stage="t")
        assert recorded == [True]
    finally:
        release.set()


def test_run_with_deadline_counts_an_orphan_that_settles_after_abandonment():
    """An abandoned future that later settles must be counted exactly once."""
    body_done = threading.Event()

    def body():
        time.sleep(0.1)
        body_done.set()
        return "late"

    with pytest.raises(CallTimeoutError):
        run_with_deadline(body, seconds=0.02, stage="s8 chain")

    assert body_done.wait(5), "the orphaned call must still run to completion"
    # Poll the counter itself, bounded, instead of a fixed sleep: a late bump must never
    # land after this assertion or leak into the next test's COUNTERS window.
    deadline = time.monotonic() + 5
    while COUNTERS.get("s8_orphan_settled") != 1 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert COUNTERS.get("s8_orphan_settled") == 1


def test_resume_or_replay_re_raises_a_refusal_without_replaying(monkeypatch):
    from vvaharness.backends.llm.models import ModelRefusal
    from vvaharness.pipeline.stages import replay

    def refused_resume(*_a, **_k):
        raise ModelRefusal("model refused the request", route="deepagents", category="cyber")

    replays: list[int] = []
    monkeypatch.setattr(replay, "_resume_agentic", refused_resume)
    monkeypatch.setattr(replay, "release_pinned_session", lambda _sid: None)

    with pytest.raises(ModelRefusal):
        replay.resume_or_replay("s8-x", lambda: replays.append(1) or "replayed",
                                model=SimpleNamespace(), cfg=None, instruction="report now",
                                stage="s8", tag="chain", timeout=300)
    assert replays == []


def test_resume_or_replay_re_raises_an_unmet_coverage_gate_without_replaying(monkeypatch):
    """A coverage gate that rejects the resumed reply is a verdict, never a lost resume to replay."""
    from vvaharness.backends.harness.models import CoverageUnmetError
    from vvaharness.pipeline.stages import replay

    def unmet_resume(*_a, **_k):
        raise CoverageUnmetError("files never reached the model", stage="s2", missing=("a.py",))

    replays: list[int] = []
    monkeypatch.setattr(replay, "_resume_agentic", unmet_resume)
    monkeypatch.setattr(replay, "release_pinned_session", lambda _sid: None)

    with pytest.raises(CoverageUnmetError):
        replay.resume_or_replay("s2-x", lambda: replays.append(1) or "replayed",
                                model=SimpleNamespace(), cfg=None, instruction="report now",
                                stage="s2", tag="threat model", timeout=0)
    assert replays == []
    assert COUNTERS.get("s2_deadline_resume_unavailable") == 0


_FULL_CAPS = {"effort": True, "max_turns": True, "max_budget": True,
             "json_schema": True, "tools": True, "disallowed_tools": True,
             "permission_prompts": True, "strict_mcp_config": True,
             "setting_sources": True, "disable_slash_commands": True,
             "restricted": True, "permission_modes": set(), "probed": True,
             "resume": True}


def test_resume_or_replay_resumes_a_stopped_cli_session_once(monkeypatch):
    """The stage resumes the cli session the route stopped; a pin whose process never exited replays."""
    monkeypatch.setattr(cli.discovery, "_cli_capabilities", lambda: _FULL_CAPS)
    calls: list[tuple[str, list[str], str | None]] = []

    def fake_run(cmd, **kw):
        if "--resume" in cmd:
            calls.append(("resume", list(cmd), kw.get("input")))
            return subprocess.CompletedProcess(
                cmd, 0, json.dumps({"type": "result", "result": "resumed", "usage": {}}), "")
        calls.append(("agentic", list(cmd), kw.get("input")))
        raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))

    monkeypatch.setattr(cli.process, "_run", fake_run)
    model = SimpleNamespace(id="claude-test", via="cli")
    stage_id = "s8-resume-test"

    with pytest.raises(CallTimeoutError):
        cli.agentic("explore", model="claude-test", cwd=".", session_id=stage_id, timeout=5)
    assert [c[0] for c in calls] == ["agentic"]

    replays: list[int] = []
    out = resume_or_replay(
        stage_id, lambda: replays.append(1) or "replayed", model=model, cfg=None,
        instruction="report now", stage="s8", tag="chain", timeout=60)

    assert out == "resumed"
    assert replays == []
    assert [c[0] for c in calls] == ["agentic", "resume"]
    assert calls[1][2] == "report now"
    assert "--resume" in calls[1][1] and stage_id not in calls[1][1]
    assert COUNTERS.get("s8_deadline_resume_unavailable") == 0
    assert stage_id not in cli.session._PINNED_CLI

    # A pin whose process has not exited within the grace must fall back to replay instead.
    monkeypatch.setattr(cli.session, "_RESUME_EXIT_GRACE_S", 0.1)
    stage_id_2 = "s8-still-running"
    with cli.session._PINNED_CLI_LOCK:
        cli.session._PINNED_CLI[stage_id_2] = cli.session._CliPin(
            cmd=["claude", "--session-id", "live-id"], model="m", cwd=".",
            env=None, json_schema=None, tier="high", exited=threading.Event())

    out2 = resume_or_replay(
        stage_id_2, lambda: replays.append(1) or "replayed", model=model, cfg=None,
        instruction="report now", stage="s8", tag="chain", timeout=60)

    assert out2 == "replayed"
    assert replays == [1]
    assert COUNTERS.get("s8_deadline_resume_unavailable") == 1
    assert stage_id_2 not in cli.session._PINNED_CLI


def test_run_with_deadline_passes_a_route_timeout_through_counted_once():
    from vvaharness.backends.llm.models import call_timeout_error

    route_timeout = call_timeout_error(stage="t", route="deepagents", budget_s=1, effort=None,
                                       cause_text="route session timed out")

    def body():
        raise route_timeout

    with pytest.raises(CallTimeoutError) as caught:
        run_with_deadline(body, seconds=5, stage="t")
    assert caught.value is route_timeout
    assert COUNTERS.get("llm_call_timeouts") == 1


def test_deadline_bound_keeps_the_existing_timeout_when_the_deadline_leaves_no_grace():
    assert deadline_bound(None, 10, "high", via="deepagents") is None
    assert deadline_bound(900, 20, "high", via="deepagents") == 900


def test_every_replay_instruction_says_repository_text_is_data():
    for text in (S2_REPLAY_INSTRUCTION, S4_REPLAY_INSTRUCTION, S6_REPLAY_INSTRUCTION,
                 S8_REPLAY_INSTRUCTION):
        assert text.count(REPO_TEXT_IS_DATA) == 1
