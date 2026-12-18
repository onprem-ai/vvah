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

"""Bounds and confinement for a `via: cli` agentic loop.

Three things were unbounded or unconfined on this route before being fixed:

* **Wall clock** — `agentic()` hardcoded 3600s and took no `timeout`, so every
  configured stage timeout (such as the S2 and S10 session timeouts)
  applied to `prompt()` only. `default.yaml`'s "via:cli hard-kills at this" comment was
  true of half the route.
* **Turn cap** — some CLI builds do not advertise `--max-turns` (the option list
  jumps from `--json-schema` to `--max-budget-usd` to `--mcp-config`), so every
  configured `max_turns` was silently dropped and the wall clock was the only bound.
  The watchdog counts assistant events and finalizes by resuming the session.
* **Read jail** — WITHOUT `--restricted` a detection session can read
  `/etc/hosts` with no denial at all; WITH it the read is refused and recorded in
  `permission_denials`. That is the cwd jail the sdk/openai localtools always had.

Plus two stability defects on the streaming path: stderr was only read AFTER
`proc.wait()` returned (a chatty child fills the 64KB pipe buffer and deadlocks until
the hour-long timeout), and `_kill_tree` signalled only the direct child, orphaning the
tool processes `claude` spawned.

Subprocess mocked throughout; no `claude`, no network, no spend.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import uuid

import pytest

from vvaharness.backends.llm import cli as claude_cli
from vvaharness.backends.llm.tools import _ALWAYS_EXCLUDED_DIRS
from vvaharness.util.counters import COUNTERS


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    monkeypatch.setattr(claude_cli.env, "_cfg",
        {"verify_ssl": True, "ca_cert": None, "client_cert": None,
         "no_proxy": None, "effort": "high", "restricted": True},
        raising=True)
    monkeypatch.setattr(claude_cli.env, "_tls_extra", {}, raising=True)
    claude_cli._WARNED_CAPS.clear()
    yield
    claude_cli._WARNED_CAPS.clear()


def _caps(monkeypatch, **over):
    caps = {"effort": True, "max_turns": False, "max_budget": True,
            "json_schema": True, "tools": True, "disallowed_tools": True,
            "permission_prompts": True, "strict_mcp_config": True,
            "setting_sources": True, "disable_slash_commands": True,
            "restricted": True, "permission_modes": {"auto", "default", "acceptEdits"},
            "probed": True}
    caps.update(over)
    monkeypatch.setattr(claude_cli.discovery, "_cli_capabilities", lambda: caps)


def _ok(text="done"):
    return json.dumps({"type": "result", "result": text, "usage": {}})


def _capture(monkeypatch, stdout=None):
    seen = {}

    def fake_rwr(cmd, *, label, **kw):
        seen["cmd"] = cmd
        seen.update(kw)
        return subprocess.CompletedProcess(["claude"], 0, stdout or _ok(), "")

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    return seen


# ── wall clock ───────────────────────────────────────────────────────────────

def test_agentic_honours_a_caller_timeout(monkeypatch):
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.agentic("go", model="m", cwd=".", timeout=900)
    assert seen["timeout"] == 900


def test_agentic_falls_back_to_the_module_default(monkeypatch):
    """A caller passing nothing keeps the hardcoded bound."""
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.agentic("go", model="m", cwd=".")
    assert seen["timeout"] == claude_cli._AGENTIC_TIMEOUT == 3600


@pytest.mark.parametrize("timeout", [None, 0])
def test_agentic_with_an_explicit_zero_or_none_timeout_runs_with_no_wall_clock(monkeypatch, timeout):
    """A caller passing 0 or None explicitly arms no clock at all: the session runs to its end."""
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.agentic("go", model="m", cwd=".", timeout=timeout)
    assert seen["timeout"] is None


def test_prompt_without_a_caller_timeout_keeps_the_one_shot_default(monkeypatch):
    """A one-shot with no timeout keeps its 1800s clock."""
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.prompt("go", model="m")
    assert seen["timeout"] == 1800


def test_prompt_with_a_zero_timeout_runs_with_no_wall_clock(monkeypatch):
    """An explicit 0 arms no clock: no hidden per-request cap ends the one-shot."""
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.prompt("go", model="m", timeout=0)
    assert seen["timeout"] is None


@pytest.mark.parametrize("streaming", [False, True])
def test_the_process_runner_arms_no_clock_for_an_absent_timeout(streaming):
    """None (what effort_scaled_seconds makes of 0) reaches the subprocess as no clock."""
    extra = {"stream_cb": lambda _line: None} if streaming else {}
    result = claude_cli.process._run(
        [sys.executable, "-c", "import time; time.sleep(0.2); print('ok')"],
        timeout=None, **extra)
    assert result.returncode == 0 and "ok" in result.stdout


def test_agentic_wall_clock_is_scaled_by_the_session_factor(monkeypatch):
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.agentic("go", model="m", cwd=".", timeout=900, effort="max")
    assert seen["timeout"] == 1350          # SESSION table: ×1.5 at max


def test_agentic_wall_clock_scaled_by_the_global_effort_fallback(monkeypatch):
    monkeypatch.setitem(claude_cli.env._cfg, "effort", "max")
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.agentic("go", model="m", cwd=".", timeout=900)
    assert seen["timeout"] == 1350


def test_registry_forwards_the_timeout_to_every_route(monkeypatch):
    """sdk/openai now accept `timeout` too (warning that their raw loop self-bounds by
    `max_turns` instead); only `stream_cb` stays CLI-only."""
    import types

    from vvaharness.backends.llm import registry as llm

    calls = []
    fake = types.SimpleNamespace(
        prompt=lambda p, **kw: "", agentic=lambda p, **kw: calls.append(kw) or "ok")
    monkeypatch.setattr(llm, "get_backend", lambda via, mid: fake)

    llm.agentic("go", model=types.SimpleNamespace(id="m", via="sdk"), timeout=900)
    assert calls[0]["timeout"] == 900
    llm.agentic("go", model="bare-model", timeout=900)   # bare string => cli
    assert calls[1]["timeout"] == 900


# ── output ceiling ───────────────────────────────────────────────────────────

def test_agentic_forwards_max_tokens_via_env(monkeypatch):
    """agentic() took no max_tokens at all; a configured ceiling must now
    reach the CLI the same way prompt() already does (env, not a flag)."""
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.agentic("go", model="m", cwd=".", max_tokens=64000)
    assert seen["env"]["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] == "64000"


def test_agentic_without_max_tokens_sends_only_the_session_pins(monkeypatch):
    """No ceiling means no CLAUDE_CODE_MAX_OUTPUT_TOKENS; the resolved tier is still
    pinned in the env, because an exported CLAUDE_CODE_EFFORT_LEVEL overrides --effort."""
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.agentic("go", model="m", cwd=".")
    assert seen["env"] == {"CLAUDE_CODE_EFFORT_LEVEL": "high", **claude_cli._NO_REFUSAL_RESEND_ENV}


# ── turn watchdog ────────────────────────────────────────────────────────────

def _assistant(text="thinking"):
    return json.dumps({"type": "assistant",
                       "message": {"content": [{"type": "text", "text": text}]}})


def test_watchdog_counts_assistant_events_and_trips_at_the_cap():
    wd = claude_cli._TurnWatchdog(3)
    assert wd(_assistant()) is False
    assert wd(json.dumps({"type": "user"})) is False, "only assistant events count"
    assert wd("not json at all") is False
    assert wd(_assistant()) is False
    assert wd(_assistant()) is True, "third assistant turn reaches the cap"
    assert wd(_assistant()) is False, "trips exactly once"


def _assistant_msg(msg_id):
    return json.dumps({"type": "assistant", "message": {"id": msg_id, "content": []}})


def test_watchdog_by_message_counts_distinct_ids_and_trips_past_the_cap():
    """One turn streams several assistant events under one message.id; a tool-free
    session gets `cap` complete turns before the forced final, as on sdk/openai."""
    wd = claude_cli._TurnWatchdog(2, by_message=True)
    assert wd(_assistant_msg("m1")) is False
    assert wd(_assistant_msg("m1")) is False, "same message.id is one turn"
    assert wd(_assistant_msg("m2")) is False, "second turn is within the cap"
    assert wd(_assistant_msg("m3")) is True, "third turn passes the cap"
    assert wd(_assistant_msg("m4")) is False, "trips exactly once"


@pytest.mark.parametrize(("allowed_tools", "by_message"), [([], True), (["Read"], False)])
def test_watchdog_counts_by_message_only_for_tool_free_sessions(
        monkeypatch, allowed_tools, by_message):
    seen = _capture(monkeypatch)
    _caps(monkeypatch, max_turns=False)
    claude_cli.agentic("go", model="m", cwd=".", max_turns=2, allowed_tools=allowed_tools)
    assert seen["should_stop"].by_message is by_message


def test_native_flag_wins_when_the_binary_advertises_it(monkeypatch):
    """Native forwarding stays first choice; the watchdog is the fallback."""
    seen = _capture(monkeypatch)
    _caps(monkeypatch, max_turns=True)
    claude_cli.agentic("go", model="m", cwd=".", max_turns=12)
    cmd = seen["cmd"]
    assert cmd[cmd.index("--max-turns") + 1] == "12"
    assert seen.get("should_stop") is None, "no watchdog when the flag works"
    # --session-id is unconditional now (every attempt can be resumed on a wall-clock
    # stop), always appended last; everything before it is exactly what it was before.
    assert cmd[-2] == "--session-id"
    uuid.UUID(cmd[-1])
    assert cmd[:-2] == [
        *claude_cli.claude_cmd(), "-p", "--model", "m", "--effort", "high",
        "--disallowedTools", *claude_cli._READ_DENY_RULES,
        *claude_cli._GIT_WRITE_DENY_RULES,
        "--restricted", "--setting-sources", "user", "--strict-mcp-config",
        "--disable-slash-commands",
        "--max-turns", "12", "--permission-mode", "auto",
        "--output-format", "stream-json", "--verbose",
    ]


def test_watchdog_arms_only_when_the_flag_is_missing(monkeypatch):
    seen = _capture(monkeypatch)
    _caps(monkeypatch, max_turns=False)
    claude_cli.agentic("go", model="m", cwd=".", max_turns=12)
    assert "--max-turns" not in seen["cmd"]
    assert isinstance(seen["should_stop"], claude_cli._TurnWatchdog)
    assert seen["should_stop"].cap == 12
    # A pre-assigned session id is what makes resume-to-finalize possible.
    assert "--session-id" in seen["cmd"]


def test_a_cap_less_caller_is_completely_unchanged(monkeypatch):
    """No max_turns means no watchdog, but --session-id is still appended, unconditionally."""
    seen = _capture(monkeypatch)
    _caps(monkeypatch, max_turns=False)
    claude_cli.agentic("go", model="m", cwd=".")
    assert seen.get("should_stop") is None
    cmd = seen["cmd"]
    assert cmd[-2] == "--session-id"
    uuid.UUID(cmd[-1])
    assert cmd[:-2] == [
        *claude_cli.claude_cmd(), "-p", "--model", "m", "--effort", "high",
        "--disallowedTools", *claude_cli._READ_DENY_RULES,
        *claude_cli._GIT_WRITE_DENY_RULES,
        "--restricted", "--setting-sources", "user", "--strict-mcp-config",
        "--disable-slash-commands",
        "--permission-mode", "auto", "--output-format", "stream-json", "--verbose",
    ]


def test_an_empty_allowlist_confines_the_session_to_zero_tools(monkeypatch):
    """An empty allowlist must mean no tools, not the CLI's unrestricted default toolset."""
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.agentic("go", model="m", cwd=".", allowed_tools=())
    cmd = seen["cmd"]
    assert cmd[cmd.index("--tools") + 1] == ""


def test_watchdog_resume_uses_the_id_rotated_by_an_auth_retry(monkeypatch):
    """The watchdog resume must target whichever cli session id actually ran, after a rotation."""
    seen_ids = []

    def fake_run(cmd, **kw):
        seen_ids.append(cmd[cmd.index("--session-id") + 1])
        if len(seen_ids) == 1:
            return subprocess.CompletedProcess(
                ["claude"], 1,
                json.dumps({"type": "result", "is_error": True,
                           "api_error_status": 401, "result": "unauthorized"}), "")
        result = subprocess.CompletedProcess(["claude"], 137, _ok("partial"), "")
        claude_cli._WATCHDOG_STOPPED.add(id(result))
        return result

    monkeypatch.setattr(claude_cli.process, "_run", fake_run)
    monkeypatch.setattr(claude_cli.time, "sleep", lambda s: None)
    resumed = {}

    def fake_finalize(sid, **kw):
        resumed["id"] = sid
        return "FINAL"

    monkeypatch.setattr(claude_cli.session, "_finalize_via_resume", fake_finalize)
    _caps(monkeypatch, max_turns=False)

    out = claude_cli.agentic("go", model="m", cwd=".", max_turns=2)

    assert out == "FINAL"
    assert len(seen_ids) == 2
    assert seen_ids[0] != seen_ids[1], "the retried attempt must get a fresh --session-id"
    assert resumed["id"] == seen_ids[1], "the resume must target the id that actually ran"


def test_a_watchdog_stop_is_counted(monkeypatch):
    """A turn-limit stop on a cli build without --max-turns shows in the run manifest."""
    def fake_run(cmd, **kw):
        result = subprocess.CompletedProcess(["claude"], 137, _ok("partial"), "")
        claude_cli._WATCHDOG_STOPPED.add(id(result))
        return result

    monkeypatch.setattr(claude_cli.process, "_run", fake_run)
    monkeypatch.setattr(claude_cli.session, "_finalize_via_resume", lambda sid, **kw: "FINAL")
    _caps(monkeypatch, max_turns=False)

    assert claude_cli.agentic("go", model="m", cwd=".", max_turns=2) == "FINAL"
    assert COUNTERS.get("cli_turn_watchdog_stops") == 1


def test_each_attempt_gets_a_fresh_session_id(monkeypatch):
    """Reusing one id across the pending-result retries would RESUME the prior turn."""
    ids = []
    calls = {"n": 0}

    def fake_rwr(cmd, *, label, **kw):
        ids.append(cmd[cmd.index("--session-id") + 1])
        calls["n"] += 1
        if calls["n"] == 1:
            return subprocess.CompletedProcess(
                ["claude"], 0, _ok("__PENDING__ still executing"), "")
        return subprocess.CompletedProcess(["claude"], 0, _ok("final"), "")

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    monkeypatch.setattr(claude_cli.time, "sleep", lambda s: None)
    _caps(monkeypatch, max_turns=False)

    assert claude_cli.agentic("go", model="m", cwd=".", max_turns=5) == "final"
    assert len(ids) == 2
    assert ids[0] != ids[1]


def test_a_watchdog_stop_finalizes_by_resuming_the_session(monkeypatch):
    """The kill makes the exit non-zero; that must not surface as a CLI failure."""
    result = subprocess.CompletedProcess(["claude"], 137, _ok("partial"), "")
    claude_cli._WATCHDOG_STOPPED.add(id(result))
    monkeypatch.setattr(claude_cli.retry, "_run_with_retry",
                        lambda cmd, *, label, **kw: result)
    monkeypatch.setattr(claude_cli.session, "_finalize_via_resume",
                        lambda sid, **kw: "THE FORCED FINAL ANSWER")
    _caps(monkeypatch, max_turns=False)

    out = claude_cli.agentic("go", model="m", cwd=".", max_turns=2)
    assert out == "THE FORCED FINAL ANSWER"


def test_watchdog_resume_forwards_the_configured_output_ceiling(monkeypatch):
    """A configured max_tokens must reach the turn-watchdog's resume call too,
    not just the main attempt -- the resume previously ran with no env override
    at all, silently escaping the ceiling it was supposed to inherit."""
    result = subprocess.CompletedProcess(["claude"], 137, _ok("partial"), "")
    claude_cli._WATCHDOG_STOPPED.add(id(result))
    monkeypatch.setattr(claude_cli.retry, "_run_with_retry",
                        lambda cmd, *, label, **kw: result)
    seen = {}
    monkeypatch.setattr(claude_cli.session, "_finalize_via_resume",
                        lambda sid, **kw: (seen.update(kw), "FINAL")[1])
    _caps(monkeypatch, max_turns=False)

    claude_cli.agentic("go", model="m", cwd=".", max_turns=2, max_tokens=8000)
    assert seen["env"]["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] == "8000"


def test_a_failed_resume_degrades_to_the_streamed_text(monkeypatch, capsys):
    """A kill mid-write can orphan the session tail; never turn a cap into a failure."""
    result = subprocess.CompletedProcess(["claude"], 137, _ok("partial answer"), "")
    claude_cli._WATCHDOG_STOPPED.add(id(result))
    monkeypatch.setattr(claude_cli.retry, "_run_with_retry",
                        lambda cmd, *, label, **kw: result)
    monkeypatch.setattr(claude_cli.session, "_finalize_via_resume", lambda sid, **kw: None)
    _caps(monkeypatch, max_turns=False)

    assert claude_cli.agentic("go", model="m", cwd=".", max_turns=2) == "partial answer"
    assert "could not resume" in capsys.readouterr().err


def test_the_stop_mark_is_consumed_once():
    result = subprocess.CompletedProcess(["claude"], 137, "", "")
    claude_cli._WATCHDOG_STOPPED.add(id(result))
    assert claude_cli._was_stopped(result) is True
    assert claude_cli._was_stopped(result) is False
    assert not claude_cli._WATCHDOG_STOPPED


def test_finalize_resumes_with_no_tools_at_all(monkeypatch):
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(["claude"], 0, _ok("final"), "")

    monkeypatch.setattr(claude_cli.process, "_run", fake_run)
    _caps(monkeypatch)
    out = claude_cli.session._finalize_via_resume("sess-1", model="m", cwd=".",
                                         timeout=300, tag="t")
    assert out == "final"
    cmd = seen["cmd"]
    assert cmd[cmd.index("--resume") + 1] == "sess-1"
    assert cmd[cmd.index("--tools") + 1] == "", "the finalizer must use no tool"


def test_finalize_resumes_with_the_json_schema_it_was_given(monkeypatch):
    """A resume without --json-schema answers in free text (structured_output None), so a
    structured stage salvaged by the watchdog or the wall clock lost its schema."""
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(["claude"], 0, _ok("final"), "")

    monkeypatch.setattr(claude_cli.process, "_run", fake_run)
    _caps(monkeypatch)
    schema = {"type": "object", "properties": {"chains": {"type": "array"}}}
    claude_cli.session._finalize_via_resume("sess-1", model="m", cwd=".", timeout=300,
                                    tag="t", json_schema=schema)
    cmd = seen["cmd"]
    assert cmd[cmd.index("--json-schema") + 1] == json.dumps(schema)
    assert cmd[cmd.index("--tools") + 1] == ""


def test_finalize_returns_none_on_failure(monkeypatch):
    monkeypatch.setattr(claude_cli.process, "_run",
                        lambda cmd, **kw: subprocess.CompletedProcess(
                            ["claude"], 1, "", "no such session"))
    _caps(monkeypatch)
    assert claude_cli.session._finalize_via_resume("gone", model="m", cwd=".",
                                           timeout=300, tag="t") is None


def test_watchdog_resume_clears_exited_for_its_own_duration(monkeypatch):
    """The watchdog's own resume is a SECOND process on the live session; a stage resume
    racing it must see `exited` cleared, not set the instant the main process exits."""
    result = subprocess.CompletedProcess(["claude"], 137, _ok("partial"), "")
    claude_cli._WATCHDOG_STOPPED.add(id(result))
    monkeypatch.setattr(claude_cli.retry, "_run_with_retry",
                        lambda cmd, *, label, **kw: result)
    _caps(monkeypatch, max_turns=False)
    seen = {}

    def fake_finalize(sid, **kw):
        with claude_cli.session._PINNED_CLI_LOCK:
            pin = claude_cli.session._PINNED_CLI.get("stage-1")
        seen["exited_during_resume"] = pin.exited.is_set()
        return "FINAL"

    monkeypatch.setattr(claude_cli.session, "_finalize_via_resume", fake_finalize)
    try:
        out = claude_cli.agentic("go", model="m", cwd=".", max_turns=2, session_id="stage-1")
        assert out == "FINAL"
        assert seen["exited_during_resume"] is False
        with claude_cli.session._PINNED_CLI_LOCK:
            pin_after = claude_cli.session._PINNED_CLI.get("stage-1")
        assert pin_after.exited.is_set() is True, "exited must be restored once the resume is done"
    finally:
        claude_cli.session._PINNED_CLI.pop("stage-1", None)


def test_a_pin_released_mid_attempt_is_not_recreated_by_a_pending_retry(monkeypatch):
    """Once the stage has released the pin (the orphan path), a later pending-result retry
    inside this same call must never re-create it; nothing would ever pop it again."""
    calls = {"n": 0}

    def fake_rwr(cmd, *, label, **kw):
        calls["n"] += 1
        if calls["n"] == 1:
            # The stage releases the pin while this attempt is still in flight.
            claude_cli.session._PINNED_CLI.pop("stage-5", None)
            return subprocess.CompletedProcess(
                ["claude"], 0, _ok("__PENDING__ still executing"), "")
        return subprocess.CompletedProcess(["claude"], 0, _ok("final"), "")

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    monkeypatch.setattr(claude_cli.time, "sleep", lambda s: None)
    _caps(monkeypatch, max_turns=False)

    out = claude_cli.agentic("go", model="m", cwd=".", session_id="stage-5")
    assert out == "final"
    assert "stage-5" not in claude_cli.session._PINNED_CLI


def test_resume_agentic_maps_a_non_positive_or_none_timeout_to_no_clock(monkeypatch):
    """resume_timeout: 0 is "no clock"; on cli it reaches the resume subprocess as None, never an instant kill."""
    seen = []

    def fake_finalize(sid, **kw):
        seen.append(kw["timeout"])
        return "FINAL"

    monkeypatch.setattr(claude_cli.session, "_finalize_via_resume", fake_finalize)
    with claude_cli.session._PINNED_CLI_LOCK:
        claude_cli.session._PINNED_CLI["stage-2"] = claude_cli.session._CliPin(
            cmd=["claude", "--session-id", "live-2"], model="m", cwd=".",
            env=None, json_schema=None, tier="high", exited=threading.Event())
    claude_cli.session._PINNED_CLI["stage-2"].exited.set()
    try:
        monkeypatch.setattr(claude_cli.discovery, "_cli_capabilities", lambda: {"resume": True})
        claude_cli.session.resume_agentic("stage-2", "report now", timeout=0, tag="t")
        claude_cli.session.resume_agentic("stage-2", "report now", timeout=None, tag="t")
        assert seen == [None, None]
    finally:
        claude_cli.session._PINNED_CLI.pop("stage-2", None)


def test_resume_agentic_checks_capability_before_the_exit_wait(monkeypatch):
    """An old or unparsable CLI must fail at once, not after paying the exit-wait grace."""
    order = []
    with claude_cli.session._PINNED_CLI_LOCK:
        claude_cli.session._PINNED_CLI["stage-3"] = claude_cli.session._CliPin(
            cmd=["claude", "--session-id", "live-3"], model="m", cwd=".",
            env=None, json_schema=None, tier="high", exited=threading.Event())
    pin = claude_cli.session._PINNED_CLI["stage-3"]
    pin.exited.wait = lambda *a, **kw: order.append("wait") or False
    monkeypatch.setattr(claude_cli.discovery, "_cli_capabilities",
                        lambda: order.append("caps") or {"resume": False})
    try:
        with pytest.raises(claude_cli.session.SessionNotResumableError,
                           match="does not support --resume"):
            claude_cli.session.resume_agentic("stage-3", "go", timeout=60, tag="t")
        assert order == ["caps"], "the capability gate must short-circuit before the exit wait"
    finally:
        claude_cli.session._PINNED_CLI.pop("stage-3", None)


def test_resume_agentic_includes_a_redacted_failure_detail(monkeypatch):
    secret = "sk-ant-SECRETVALUE1234567"
    with claude_cli.session._PINNED_CLI_LOCK:
        claude_cli.session._PINNED_CLI["stage-4"] = claude_cli.session._CliPin(
            cmd=["claude", "--session-id", "live-4"], model="m", cwd=".",
            env=None, json_schema=None, tier="high", exited=threading.Event())
    claude_cli.session._PINNED_CLI["stage-4"].exited.set()
    monkeypatch.setattr(claude_cli.discovery, "_cli_capabilities", lambda: {"resume": True})
    monkeypatch.setattr(
        claude_cli.process, "_run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", f"auth failed token={secret}"))
    try:
        with pytest.raises(claude_cli.session.SessionNotResumableError) as exc:
            claude_cli.session.resume_agentic("stage-4", "go", timeout=60, tag="t")
        msg = str(exc.value)
        assert "rc=1" in msg
        assert secret not in msg
    finally:
        claude_cli.session._PINNED_CLI.pop("stage-4", None)


# ── read jail ────────────────────────────────────────────────────────────────

def test_restricted_is_passed_by_default(monkeypatch):
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.agentic("go", model="m", cwd=".", allowed_tools=["Read"])
    assert "--restricted" in seen["cmd"]


def test_the_escape_hatch_drops_it(monkeypatch):
    """`cli.restricted: false` exists for apiKeyHelper-in-user-settings auth, which
    `--restricted` would break by ignoring user settings."""
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.configure(restricted=False)
    claude_cli.agentic("go", model="m", cwd=".", allowed_tools=["Read"])
    assert "--restricted" not in seen["cmd"]


def test_configure_treats_false_as_meaningful(monkeypatch):
    """A truthiness check would make `restricted=False` a silent no-op."""
    claude_cli.configure(restricted=False)
    assert claude_cli.env._cfg["restricted"] is False
    claude_cli.configure(effort="max")      # unrelated call must not resurrect it
    assert claude_cli.env._cfg["restricted"] is False


def test_an_old_binary_warns_about_the_exposure(monkeypatch, capsys):
    seen = _capture(monkeypatch)
    _caps(monkeypatch, restricted=False)
    claude_cli.agentic("go", model="m", cwd=".", allowed_tools=["Read"])
    assert "--restricted" not in seen["cmd"]
    err = capsys.readouterr().err
    assert "NOT confined to the working directory" in err


def test_vcs_and_scan_output_reads_are_denied_inside_the_repo(monkeypatch):
    """`--restricted` confines to the working dir, but .git is INSIDE it.

    `.git/config` holds credentials, and re-reading `security-scan/` feeds the model
    its own prior output back as evidence.
    """
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.agentic("go", model="m", cwd=".", allowed_tools=["Read"])
    cmd = seen["cmd"]
    i = cmd.index("--disallowedTools")
    rules = [a for a in cmd[i + 1:] if not a.startswith("--")]
    for d in _ALWAYS_EXCLUDED_DIRS:
        assert f"Read(./{d}/**)" in rules, d


def test_the_deny_dirs_match_the_sdk_openai_read_jail():
    """Same names llm.tools refuses unconditionally; duplicated, so pin them equal."""
    assert set(claude_cli._READ_DENY_DIRS) == set(_ALWAYS_EXCLUDED_DIRS)


def test_the_post_scan_extra_deny_dirs_match_the_post_scan_read_jail():
    """Same names llm.tools adds for S10/S11; duplicated, so pin them equal."""
    from vvaharness.backends.llm.tools import _POST_SCAN_EXCLUDED_DIRS
    from vvaharness.orchestrator.artifacts import CASE_DIR_NAME

    extra_dirs = {r[len("Read(./"):-len("/**)")] for r in claude_cli._POST_SCAN_EXTRA_READ_DENY_RULES}
    assert extra_dirs | set(claude_cli._READ_DENY_DIRS) == set(_POST_SCAN_EXCLUDED_DIRS)
    assert CASE_DIR_NAME in _POST_SCAN_EXCLUDED_DIRS


def test_vcs_read_denials_cover_every_letter_case_spelling(monkeypatch):
    """Current CLIs ignore ASCII case; older ones may not, so every spelling stays listed; a target repo picks the spelling, not this gate."""
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.agentic("go", model="m", cwd=".", allowed_tools=["Read"])
    cmd = seen["cmd"]
    i = cmd.index("--disallowedTools")
    rules = [a for a in cmd[i + 1:] if not a.startswith("--")]
    for rule in ("Read(./.GIT/**)", "Read(./.Hg/**)", "Read(./.SVN/**)"):
        assert rule in rules, rule


def test_a_caller_deny_rule_is_kept_alongside_the_defaults(monkeypatch):
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.agentic("go", model="m", cwd=".", allowed_tools=["Read"],
                       disallowed_tools=["Bash"])
    cmd = seen["cmd"]
    rules = [a for a in cmd[cmd.index("--disallowedTools") + 1:]
             if not a.startswith("--")]
    assert "Bash" in rules
    assert "Read(./.git/**)" in rules


def test_git_metadata_writes_are_denied_in_every_spelling(monkeypatch):
    """A .git/config write is RCE, and the CLI's rule matcher does not fold case."""
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    claude_cli.agentic("go", model="m", cwd=".", allowed_tools=["Read", "Edit", "Write"])
    cmd = seen["cmd"]
    rules = [a for a in cmd[cmd.index("--disallowedTools") + 1:]
             if not a.startswith("--")]
    for rule in ("Edit(./.git/**)", "Write(./.git/**)", "Edit(./.GIT/**)",
                 "Write(**/.Git/**)",
                 # a linked worktree's or submodule's .git is a FILE (gitdir pointer)
                 "Write(./.git)", "Edit(**/.git)", "Write(**/.GIT)"):
        assert rule in rules, rule


def test_an_old_binary_names_the_git_write_gap(monkeypatch, capsys):
    seen = _capture(monkeypatch)
    _caps(monkeypatch, disallowed_tools=False)
    claude_cli.agentic("go", model="m", cwd=".", allowed_tools=["Read", "Edit", "Write"])
    assert "--disallowedTools" not in seen["cmd"]
    assert "Write(./.git/**)" in capsys.readouterr().err


# ── the permission-mode fallback ladder ──────────────────────────────────────

def test_fallback_is_most_restrictive_first(monkeypatch):
    """Escalating permissiveness when we are LEAST sure what we are getting is backwards."""
    _caps(monkeypatch, permission_modes={"dontAsk", "acceptEdits", "default",
                                         "bypassPermissions"})
    assert claude_cli._safe_permission_mode("no-such-mode") == "dontAsk"


def test_fallback_never_reaches_bypass_permissions(monkeypatch, capsys):
    """A scanned repository must never get an unrestricted session on the scan host."""
    _caps(monkeypatch, permission_modes={"bypassPermissions", "plan"})
    assert claude_cli._safe_permission_mode("auto") == "plan"
    assert "WARN" in capsys.readouterr().err


def test_bypass_only_build_is_refused_rather_than_used(monkeypatch):
    _caps(monkeypatch, permission_modes={"bypassPermissions"})
    with pytest.raises(RuntimeError, match="refusing to run"):
        claude_cli._safe_permission_mode("auto")


def test_an_advertised_mode_is_used_verbatim(monkeypatch, capsys):
    _caps(monkeypatch, permission_modes={"auto", "default"})
    assert claude_cli._safe_permission_mode("auto") == "auto"
    assert capsys.readouterr().err == ""


def test_an_unreadable_help_does_not_second_guess_the_caller(monkeypatch):
    _caps(monkeypatch, permission_modes=set(), probed=False)
    assert claude_cli._safe_permission_mode("acceptEdits") == "acceptEdits"


# ── stability: stderr drain and process-group kill ───────────────────────────

@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_streaming_drains_stderr_while_the_process_runs():
    """REGRESSION: stderr was read only AFTER proc.wait() returned.

    A chatty `claude` (debug output, a Node warning, an MCP server's diagnostics) fills
    the 64KB stderr pipe buffer, blocks on its next write, never exits, and wait() never
    returns — so the stage hung for the full hour-long timeout. This writes far more than
    one pipe buffer to stderr and only then exits; it can only complete if stderr is
    being drained concurrently.
    """
    noise = "x" * 200
    script = (
        "import sys\n"
        f"for i in range(2000): sys.stderr.write('{noise}\\n')\n"
        "sys.stderr.flush()\n"
        "sys.stdout.write('{\"type\":\"result\",\"result\":\"ok\"}\\n')\n"
    )
    result = claude_cli._run_streaming(
        [sys.executable, "-c", script], input=None, cwd=None, timeout=60,
        proc_env=dict(os.environ), stream_cb=lambda _l: None)

    assert result.returncode == 0
    assert len(result.stderr) > 64 * 1024, "the test is vacuous below one pipe buffer"
    assert claude_cli._parse_envelope(result.stdout).text == "ok"


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_kill_tree_reaps_grandchildren_not_just_the_direct_child(tmp_path):
    """REGRESSION: proc.kill() left `claude`'s own tool processes running as orphans.

    Spawns a child that spawns a grandchild writing a heartbeat file, kills the child,
    and asserts the heartbeat STOPS — which only happens if the whole process group was
    signalled.
    """
    beat = tmp_path / "beat"
    child_src = tmp_path / "child.py"
    child_src.write_text(
        "import subprocess, sys, time\n"
        "g = subprocess.Popen([sys.executable, '-c',\n"
        "  \"import time,sys\\n\"\n"
        f"  \"p=r'{beat}'\\n\"\n"
        "  \"while True:\\n\"\n"
        "  \"    open(p,'a').write('.')\\n\"\n"
        "  \"    time.sleep(0.05)\\n\"])\n"
        "time.sleep(60)\n"
    )
    proc = subprocess.Popen([sys.executable, str(child_src)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            **claude_cli._NEW_GROUP_KW)
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not beat.exists():
            time.sleep(0.05)
        assert beat.exists(), "grandchild never started; test would be vacuous"

        claude_cli._kill_tree(proc)
        proc.wait(timeout=10)

        time.sleep(0.5)
        settled = beat.stat().st_size
        time.sleep(0.8)
        assert beat.stat().st_size == settled, (
            "the grandchild survived the kill — only the direct child was signalled")
    finally:
        if proc.poll() is None:
            claude_cli._kill_tree(proc)


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_kill_tree_never_signals_our_own_process_group():
    """killpg on our own group would take the whole scan down with the child."""
    killed = []
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                            **claude_cli._NEW_GROUP_KW)
    try:
        assert os.getpgid(proc.pid) != os.getpgrp(), (
            "start_new_session must put the child in its own group")
        claude_cli._kill_tree(proc)
        proc.wait(timeout=10)
        assert os.getpgrp() == os.getpgrp(), "our own group must be untouched"
        killed.append(True)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert killed


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_run_deadline_sends_sigint_not_sigkill(tmp_path):
    """REGRESSION: _run()'s deadline branch used to proc.kill() with no grace to flush state."""
    marker = tmp_path / "sigint-seen"
    script = tmp_path / "child.py"
    script.write_text(
        "import signal, sys, time\n"
        f"signal.signal(signal.SIGINT, lambda *_: (open(r'{marker}', 'w').close(), sys.exit(0)))\n"
        "time.sleep(30)\n"
    )
    with pytest.raises(subprocess.TimeoutExpired):
        claude_cli.process._run([sys.executable, str(script)], heartbeat_label="t", timeout=1)
    assert marker.exists(), "the child must have been SIGINT'd, not SIGKILL'd"


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_run_streaming_deadline_sends_sigint_not_sigkill(tmp_path):
    """REGRESSION: _run_streaming()'s deadline branch used to _kill_tree() immediately."""
    marker = tmp_path / "sigint-seen"
    script = tmp_path / "child.py"
    script.write_text(
        "import signal, sys, time\n"
        f"signal.signal(signal.SIGINT, lambda *_: (open(r'{marker}', 'w').close(), sys.exit(0)))\n"
        "time.sleep(30)\n"
    )
    with pytest.raises(subprocess.TimeoutExpired):
        claude_cli._run_streaming(
            [sys.executable, str(script)], input=None, cwd=None, timeout=1,
            proc_env=dict(os.environ), stream_cb=lambda _l: None)
    assert marker.exists(), "the child must have been SIGINT'd, not SIGKILL'd"


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_stop_tree_escalates_to_sigkill_when_sigint_is_ignored(tmp_path):
    """A process that ignores SIGINT must still be gone once the grace window expires."""
    script = tmp_path / "stubborn.py"
    script.write_text(
        "import signal, time\n"
        "signal.signal(signal.SIGINT, signal.SIG_IGN)\n"
        "time.sleep(30)\n"
    )
    proc = subprocess.Popen([sys.executable, str(script)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            **claude_cli._NEW_GROUP_KW)
    try:
        time.sleep(0.3)
        claude_cli._stop_tree(proc, grace=0.3)
        proc.wait(timeout=5)
        assert proc.poll() is not None, "SIGKILL must still have reaped it"
    finally:
        if proc.poll() is None:
            claude_cli._kill_tree(proc)


def test_streaming_stop_predicate_kills_and_marks_the_result():
    """The watchdog's plumbing end to end, with a real (trivial) subprocess."""
    script = (
        "import sys, time\n"
        "for i in range(50):\n"
        "    sys.stdout.write('{\"type\":\"assistant\",\"message\":"
        "{\"content\":[{\"type\":\"text\",\"text\":\"t\"}]}}\\n')\n"
        "    sys.stdout.flush()\n"
        "    time.sleep(0.05)\n"
    )
    wd = claude_cli._TurnWatchdog(3)
    result = claude_cli._run_streaming(
        [sys.executable, "-c", script], input=None, cwd=None, timeout=60,
        proc_env=dict(os.environ), stream_cb=lambda _l: None, should_stop=wd)

    assert wd.tripped is True
    assert claude_cli._was_stopped(result) is True
    assert result.stdout.count('"assistant"') < 50, "the run was cut short"
