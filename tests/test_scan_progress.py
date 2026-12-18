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

from __future__ import annotations

import inspect
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from vvaharness.util.scan_progress import ScanProgress


def test_from_cfg_accepts_llm_debug_style():
    cfg = SimpleNamespace(scan_progress=SimpleNamespace(enabled=True, style="llm_debug"))
    tracker = ScanProgress.from_cfg(cfg, repo_name="demo")
    assert tracker.enabled is True
    assert tracker.style == "llm_debug"


def test_from_cfg_accepts_stage_only_style():
    cfg = SimpleNamespace(scan_progress=SimpleNamespace(enabled=True, style="stage_only"))
    tracker = ScanProgress.from_cfg(cfg, repo_name="demo")
    assert tracker.style == "stage_only"


def test_stage_only_emits_only_stage_lifecycle_lines(capsys):
    tracker = ScanProgress(enabled=True, style="stage_only", repo_name="demo")
    tracker.stage_started("s0", "Static seed")
    tracker.stage_note("s0", "ignored note")
    tracker.stage_done("s0")
    err = capsys.readouterr().err
    assert "[progress] ▶ [1/11] S0 Static seed" in err
    assert "[progress] ✓ [1/11] S0 Static seed" in err
    assert "ignored note" not in err
    tracker.print_summary()
    assert capsys.readouterr().err == ""


def test_from_cfg_rejects_unknown_style_to_compact():
    cfg = SimpleNamespace(scan_progress=SimpleNamespace(enabled=True, style="wat"))
    tracker = ScanProgress.from_cfg(cfg, repo_name="demo")
    assert tracker.style == "compact"


def test_llm_payload_emits_when_llm_debug(capsys):
    tracker = ScanProgress(enabled=True, style="llm_debug", repo_name="demo")
    tracker.llm_payload(
        phase="s4-deepdive",
        backend="sdk",
        model_id="claude-opus-4-6",
        tag="s4 deepdive",
        user_prompt="User body\n```python\nprint('x')\n```",
        system_prompt="System body",
    )
    err = capsys.readouterr().err
    assert "[progress] llm-call" in err
    assert "phase=s4-deepdive" in err
    assert "backend=sdk" in err
    assert "model=claude-opus-4-6" in err
    assert "[progress] llm-system-prompt" in err
    assert "[progress] llm-user-prompt" in err


def test_llm_payload_withholds_prompt_when_redaction_fails(monkeypatch, capsys):
    def fail_redaction(_payload):
        raise RuntimeError("redaction failure")

    monkeypatch.setattr("vvaharness.report.redact.redact", fail_redaction)
    monkeypatch.setattr("vvaharness.util.console.redact", fail_redaction)
    monkeypatch.setattr(
        "vvaharness.util.scan_progress._WARNED_LLM_REDACTION_FAILURE", set())
    tracker = ScanProgress(enabled=True, style="llm_debug", repo_name="demo")
    raw_prompt = "raw-prompt-with-credential=secret-42"

    for _ in range(2):
        tracker.llm_payload(
            phase="s4-deepdive", backend="sdk", model_id="test-model",
            user_prompt=raw_prompt,
        )

    err = capsys.readouterr().err
    assert raw_prompt not in err
    assert err.count("[prompt withheld: redaction failed]") == 2
    assert err.count("WARN [progress]: prompt withheld because redaction failed") == 1


def test_llm_payload_silent_for_other_styles(capsys):
    tracker = ScanProgress(enabled=True, style="compact", repo_name="demo")
    tracker.llm_payload(
        phase="s3-decompose",
        backend="cli",
        model_id="x",
        user_prompt="hello",
    )
    assert capsys.readouterr().err == ""


def test_stage_done_echoes_recorded_completed_with_errors(capsys):
    """The orchestrator resolves the outcome through the STAGES record, so a
    stage status.stage() closed as completed_with_errors is echoed as such
    rather than the call site's plain default."""
    from vvaharness.orchestrator.scan import _recorded_stage_outcome
    from vvaharness.util.stage_telemetry import STAGES

    STAGES.start("s4", "deep dive")
    STAGES.done("s4", outcome="completed_with_errors", duration_sec=1.0)

    resolved = _recorded_stage_outcome("s4", "completed")
    assert resolved == "completed_with_errors"

    tracker = ScanProgress(enabled=True, style="compact", repo_name="demo")
    tracker.stage_done("s4", outcome=resolved)
    assert "outcome=completed_with_errors" in capsys.readouterr().err


def test_recorded_outcome_falls_back_when_entry_missing():
    """A stage with no STAGES record must fall back, never raise."""
    from vvaharness.orchestrator.scan import _recorded_stage_outcome
    assert _recorded_stage_outcome("s7", "skipped") == "skipped"


def test_recorded_outcome_falls_back_while_still_running():
    """An open (non-terminal) record is not an outcome to echo."""
    from vvaharness.orchestrator.scan import _recorded_stage_outcome
    from vvaharness.util.stage_telemetry import STAGES
    STAGES.start("s5", "verify")
    assert _recorded_stage_outcome("s5", "completed") == "completed"


def test_post_scan_progress_details_are_stable_and_complete():
    from vvaharness.orchestrator.scan import _progress_detail

    assert _progress_detail(
        {"attempted": 5, "fixed": 4, "not_fixed": 1},
        "attempted", "fixed", "not_fixed",
    ) == "attempted=5 fixed=4 not_fixed=1"
    assert _progress_detail(
        {"validated": 5, "passed": 0, "failed": 5},
        "validated", "passed", "failed",
    ) == "validated=5 passed=0 failed=5"


def test_s10_and_s11_stage_done_records_include_counters(capsys):
    tracker = ScanProgress(enabled=True, style="compact", repo_name="demo")
    tracker.stage_started("s10", "remediate")
    tracker.stage_done(
        "s10", detail="attempted=5 fixed=4 not_fixed=1")
    tracker.stage_started("s11", "validate")
    tracker.stage_done(
        "s11", detail="validated=5 passed=0 failed=5")

    err = capsys.readouterr().err
    assert "[progress] stage-done  s10  outcome=completed" in err
    assert "attempted=5 fixed=4 not_fixed=1" in err
    assert "[progress] stage-done  s11  outcome=completed" in err
    assert "validated=5 passed=0 failed=5" in err


def test_scan_orchestrator_closes_s10_and_s11_progress_records():
    """Regression pin: post-scan stages must call the tracker, not only STAGES."""
    from vvaharness.orchestrator import scan

    src = inspect.getsource(scan.scan_repo)
    assert src.count('_sp_start(state, "s10"') == 1
    assert src.count('_sp_done(state, "s10"') == 3  # completed + two disabled paths
    assert src.count('_sp_start(state, "s11"') == 1
    assert src.count('_sp_done(state, "s11"') == 3  # completed + two disabled paths


def _mk_unit(unit_id: str, files: list[str]):
    return SimpleNamespace(id=unit_id, files=files, risk_rank=1,
                           languages=["python"], threat="t")


def test_print_summary_elapsed_uses_s4_stage_start_not_tracker_start(monkeypatch, capsys):
    """The tracker itself starts at construction (folding in s0-s3 wall time);
    the summary's own elapsed figure must instead reflect only s4's own
    wall time, read from the same stage-start timestamp stage_done() uses."""
    import time as _time

    ticks = iter([0.0, 100.0, 140.0])  # tracker start, s4 start, summary print
    monkeypatch.setattr(_time, "monotonic", lambda: next(ticks))
    tracker = ScanProgress(enabled=True, style="compact", repo_name="demo")
    tracker.stage_started("s4")
    tracker.print_summary()
    err = capsys.readouterr().err
    assert "elapsed=40.0s" in err
    assert "elapsed=140.0s" not in err


def test_print_summary_scanned_files_is_a_union_not_a_sum(capsys):
    """A file revisited by more than one unit must be counted once, not once
    per unit that touched it."""
    tracker = ScanProgress(enabled=True, style="compact", repo_name="demo")
    tracker.stage_started("s4")
    u1 = _mk_unit("threat-t01", ["a.py", "b.py"])
    u2 = _mk_unit("threat-t02", ["b.py", "c.py"])
    u3 = _mk_unit("threat-t03", ["d.py"])
    for u in (u1, u2, u3):
        tracker.queued(u)
    tracker.scanning(u1)
    tracker.scanned(u1, outcome="completed")
    tracker.scanning(u2)
    tracker.scanned(u2, outcome="completed")
    tracker.scanning(u3)  # left mid-scan, never "scanned"
    tracker.print_summary()
    err = capsys.readouterr().err
    assert "scanned=3 files" in err  # a, b, c — not 5, and not d (u3 unscanned)


def test_print_summary_tags_each_unit_with_its_outcome(capsys):
    tracker = ScanProgress(enabled=True, style="compact", repo_name="demo")
    tracker.stage_started("s4")
    u1 = _mk_unit("threat-t01", ["a.py"])
    u2 = _mk_unit("threat-t02", ["b.py"])
    for u in (u1, u2):
        tracker.queued(u)
        tracker.scanning(u)
        tracker.scanned(u, outcome="completed")
    tracker.print_summary()
    err = capsys.readouterr().err
    assert "unit=threat-t01" in err
    assert "unit=threat-t02" in err


def test_print_summary_omits_unit_tags_for_a_single_unit(capsys):
    tracker = ScanProgress(enabled=True, style="compact", repo_name="demo")
    tracker.stage_started("s4")
    u1 = _mk_unit("threat-t01", ["a.py"])
    tracker.queued(u1)
    tracker.scanning(u1)
    tracker.scanned(u1, outcome="completed")
    tracker.print_summary()
    err = capsys.readouterr().err
    assert "unit=" not in err


def test_invalid_llm_max_chars_env_falls_back_to_default(monkeypatch):
    monkeypatch.setenv("VVAHARNESS_SCAN_PROGRESS_LLM_MAX_CHARS", "abc")
    tracker = ScanProgress(enabled=True, style="llm_debug")
    assert tracker._llm_max_chars == 12000


class _Tty:
    """A stderr stand-in that claims to be a terminal, without owning one."""

    encoding = "utf-8"

    def isatty(self) -> bool:
        return True

    def write(self, _text: str) -> int:
        return 0

    def flush(self) -> None:
        return None


def test_live_style_survives_from_cfg_on_a_terminal(monkeypatch):
    """The live table is selectable, so a terminal must keep the style it asked for."""
    import sys

    monkeypatch.setattr(sys, "stderr", _Tty())
    cfg = SimpleNamespace(scan_progress=SimpleNamespace(enabled=True, style="live"))
    assert ScanProgress.from_cfg(cfg, repo_name="demo").style == "live"


def test_live_style_degrades_to_compact_when_stderr_is_a_pipe(monkeypatch):
    """Cursor escapes in a captured log are worse than no animation, so a pipe must downgrade."""
    import io
    import sys

    monkeypatch.setattr(sys, "stderr", io.StringIO())
    cfg = SimpleNamespace(scan_progress=SimpleNamespace(enabled=True, style="live"))
    assert ScanProgress.from_cfg(cfg, repo_name="demo").style == "compact"


def test_start_live_refuses_a_pipe_even_when_the_style_was_set_directly(monkeypatch):
    """from_cfg is not the only constructor, so the guard has to sit on the start path too."""
    import io
    import sys

    monkeypatch.setattr(sys, "stderr", io.StringIO())
    tracker = ScanProgress(enabled=True, style="live", repo_name="demo")
    tracker.start_live()
    assert tracker._live is None
    assert tracker.style == "compact"


def test_progress_lines_are_suppressed_only_while_the_live_display_owns_the_terminal():
    """A live table plus scrolling duplicates of the same events would fight for the screen."""
    tracker = ScanProgress(enabled=True, style="live", repo_name="demo")
    emitted: list[str] = []
    tracker._live = object()
    tracker._emit("swallowed")
    tracker._live = None
    import vvaharness.util.scan_progress as sp

    original = sp.console.write
    sp.console.write = lambda line, **_kw: emitted.append(line)
    try:
        tracker._emit("printed")
    finally:
        sp.console.write = original
    assert emitted == ["printed"]


def test_the_clock_reads_as_seconds_then_minutes():
    """An operator watching a 17-minute scan should not have to divide 1040 by 60."""
    from vvaharness.util.scan_progress import _clock

    assert _clock(0.4) == "0.4s"
    assert _clock(59.9) == "59.9s"
    assert _clock(60) == "1m00s"
    assert _clock(1040) == "17m20s"


def test_state_artifacts_dir_is_per_run_and_instance(tmp_path, monkeypatch):
    """Regression guard against a store with no state_artifacts_dir.

    Scan output must be addressable under the state root by (run_id, instance_id) so a
    read-only repo mount can still complete a scan.
    """
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    from vvaharness.orchestrator import store

    run_id = "a" * 32
    first = store.state_artifacts_dir(run_id, "aa" * 16)
    second = store.state_artifacts_dir(run_id, "bb" * 16)

    assert first == tmp_path / "state" / "artifacts" / run_id / ("aa" * 16)
    assert first.is_dir() and second.is_dir()
    assert first != second
    if os.name == "posix":
        assert stat.S_IMODE(first.stat().st_mode) == 0o700


def test_scan_output_no_longer_lands_inside_the_target():
    """Regression guard: a scan body that built ``out_dir = repo / SCAN_DIR_NAME`` let a
    read-only repo mount kill the run after the full model spend."""
    from vvaharness.orchestrator import scan

    src = inspect.getsource(scan.scan_repo)
    assert "repo / SCAN_DIR_NAME" not in src
    assert "scan_output_dir(" in src
    assert "out_dir=out_dir" in src          # findings.json travels with the report


def test_findings_json_honours_a_relocated_out_dir(tmp_path):
    """Regression guard: write_findings_json had no out_dir and always wrote into the repo."""
    from vvaharness.models import FinalReport
    from vvaharness.orchestrator.findings_json import (
        findings_json_path,
        write_findings_json,
    )

    repo = tmp_path / "repo"
    repo.mkdir()
    out_dir = tmp_path / "state" / "artifacts" / "run" / "instance"
    out_dir.mkdir(parents=True)
    report = FinalReport(repo_root=str(repo), findings=[], chains=[],
                         raw_findings_count=0, summary="none")

    path = write_findings_json(report, repo, out_dir=out_dir)

    assert path == findings_json_path(repo, out_dir=out_dir)
    assert path == out_dir / "findings.json"
    assert path.is_file()
    assert not (repo / "security-scan").exists()
    # Default behaviour is untouched for every other caller.
    assert findings_json_path(repo) == repo / "security-scan" / "findings.json"


def test_manifest_records_containment_provenance(tmp_path, monkeypatch):
    """Regression guard: capture() emitted no ``sandbox`` section at all, so a manifest could
    not say whether the run was contained or which image ran it."""
    from vvaharness import manifest
    from vvaharness.backends.sandbox.models import IN_SANDBOX_ENV

    cfg = tmp_path / "profile.yaml"
    cfg.write_text("k: v\n", encoding="utf-8")
    out = tmp_path / "manifest.json"
    monkeypatch.delenv(IN_SANDBOX_ENV, raising=False)
    monkeypatch.setenv("VVAHARNESS_IMAGE_VERSION", "1.5.0")
    monkeypatch.setenv("VVAHARNESS_IMAGE_GIT_SHA", "abc1234")
    monkeypatch.setattr(manifest, "_models", lambda cfg_path: {})
    monkeypatch.setattr(manifest, "_effective_scan_controls", lambda cfg_path: {})
    nonce = "de" * 16
    args = ["--repo", "/workspace", "--config", str(cfg), "--_contained", nonce]

    with manifest.capture(cfg, args, out=out) as m:
        m["exit_code"] = 0

    sbx = m["sandbox"]
    assert sbx["sandboxed"] is True
    assert sbx["containment_provenance"] == "argv-nonce"
    assert sbx["image_version"] == "1.5.0"
    assert sbx["image_git_sha"] == "abc1234"
    assert sbx["forwarded_config"] == str(cfg)
    assert sbx["forwarded_config_sha256"] == m["config_sha256"]
    assert sbx["config_forward_ok"] is True
    assert sbx["config_forward_detail"] is None

    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["sandbox"] == sbx
    # The nonce is proof-of-containment, so it must not survive into the manifest.
    assert written["argv"][-2:] == ["--_contained", "***"]
    assert nonce not in json.dumps(written)


def test_manifest_records_env_nonce_provenance_after_the_gate_strips_the_flag(
        tmp_path, monkeypatch):
    """The production shape: `cli._maybe_contain` consumes ``--_contained`` and
    `record_provenance` republishes the nonce in the env, so the contained run is still
    recognised as contained and its forwarded --config is still checked."""
    from vvaharness import manifest
    from vvaharness.backends.sandbox.models import IN_SANDBOX_ENV

    cfg = tmp_path / "profile.yaml"
    cfg.write_text("k: v\n", encoding="utf-8")
    out = tmp_path / "manifest.json"
    monkeypatch.setenv(IN_SANDBOX_ENV, "de" * 16)
    monkeypatch.setattr(manifest, "_models", lambda cfg_path: {})
    monkeypatch.setattr(manifest, "_effective_scan_controls", lambda cfg_path: {})

    with manifest.capture(cfg, ["--repo", "/workspace", f"--config={cfg}"],
                          out=out) as m:
        m["exit_code"] = 0

    sbx = m["sandbox"]
    assert sbx["sandboxed"] is True
    assert sbx["containment_provenance"] == "env-nonce"
    assert sbx["forwarded_config"] == str(cfg)
    assert sbx["config_forward_ok"] is True


def test_manifest_flags_a_contained_run_with_no_forwarded_config(tmp_path, monkeypatch,
                                                                capsys):
    """Regression guard: nothing noticed that a contained run resolved its own profile instead
    of the one the gate decided from."""
    from vvaharness import manifest
    from vvaharness.backends.sandbox.models import IN_SANDBOX_ENV

    cfg = tmp_path / "packaged.yaml"
    cfg.write_text("k: v\n", encoding="utf-8")
    out = tmp_path / "manifest.json"
    monkeypatch.setenv(IN_SANDBOX_ENV, "de" * 16)
    monkeypatch.delenv("VVAHARNESS_IMAGE_VERSION", raising=False)
    monkeypatch.setattr(manifest, "_models", lambda cfg_path: {})
    monkeypatch.setattr(manifest, "_effective_scan_controls", lambda cfg_path: {})

    with manifest.capture(cfg, ["--repo", "/workspace"], out=out) as m:
        m["exit_code"] = 0

    sbx = m["sandbox"]
    assert sbx["sandboxed"] is True
    assert sbx["containment_provenance"] == "env-nonce"
    assert sbx["forwarded_config"] is None
    assert sbx["config_forward_ok"] is False
    assert "no explicit --config" in sbx["config_forward_detail"]
    assert sbx["image_version"] is None
    assert "containment config drift" in capsys.readouterr().err


def test_manifest_flags_a_forwarded_config_that_is_not_the_loaded_profile(tmp_path,
                                                                         monkeypatch):
    """The other half: the container ran a profile that does not hash to the loaded one."""
    from vvaharness import manifest
    from vvaharness.backends.sandbox.models import IN_SANDBOX_ENV

    loaded = tmp_path / "loaded.yaml"
    loaded.write_text("k: v\n", encoding="utf-8")
    other = tmp_path / "other.yaml"
    other.write_text("k: different\n", encoding="utf-8")
    out = tmp_path / "manifest.json"
    monkeypatch.setenv(IN_SANDBOX_ENV, "de" * 16)
    monkeypatch.setattr(manifest, "_models", lambda cfg_path: {})
    monkeypatch.setattr(manifest, "_effective_scan_controls", lambda cfg_path: {})

    with manifest.capture(loaded, ["--repo", "/workspace", "--config", str(other)],
                          out=out) as m:
        m["exit_code"] = 0

    sbx = m["sandbox"]
    assert sbx["config_forward_ok"] is False
    assert "does not hash to the profile" in sbx["config_forward_detail"]


def test_the_manifest_reads_the_forwarded_config_through_the_gates_argv_reader():
    """FAILS with a second hand-rolled ``--config`` scan here: the gate mounts and forwards
    what `remap.path_flags` reads, so any shape where this record disagreed would certify a
    profile the container never got. ``--config --config=x`` is where the two copies differed."""
    from vvaharness import manifest
    from vvaharness.backends.sandbox.remap import path_flags

    for argv in (["scan", "--repo", "/r", "--config=/c/p.yaml"],
                 ["scan", "--config", "/a.yaml", "--config=/b.yaml"],
                 ["scan", "--config", "--config=/b.yaml"],
                 ["scan", "--config", "--repo", "/r"],
                 ["scan", "--config"],
                 ["scan", "--repo", "/r"]):
        forwarded = manifest._forwarded_config(argv)
        mounted = path_flags(argv).get("--config")
        assert forwarded == (None if mounted is None else str(mounted)), argv


def test_the_manifest_hashes_the_target_the_gate_would_mount(tmp_path, monkeypatch):
    """The recorded SHA must describe the repo the run actually got, so `--repo` is read with
    the gate's reader too — a second hand-rolled scan could pick a different value."""
    from vvaharness import manifest
    from vvaharness.backends.sandbox.remap import path_flags

    repo = tmp_path / "repo"
    repo.mkdir()
    seen: list[str] = []

    def _fake_run(cmd, **kwargs):
        seen.append(kwargs["cwd"])
        return SimpleNamespace(stdout="cafef00d\n", returncode=0)

    monkeypatch.setattr(manifest.subprocess, "run", _fake_run)
    for argv in (["--repo", str(repo)], [f"--repo={repo}"],
                 ["--repo", str(tmp_path), "--repo", str(repo)]):
        assert manifest._git_sha(argv) == "cafef00d"
        assert seen[-1] == str(path_flags(argv)["--repo"].resolve()), argv
    assert manifest._git_sha(["--config", "/c.yaml"]) is None
    # The shape the two hand-rolled readers disagreed on: the gate mounts the literal token,
    # so the manifest must not silently hash a different directory.
    assert manifest._git_sha(["--repo", f"--repo={repo}"]) is None


def test_the_manifest_asks_the_gate_whether_the_nonce_flag_is_present(monkeypatch):
    """FAILS with a second CONTAINED_FLAG scan here: `strip_contained_flag` is what `cli`
    consumes the flag with, so only it may decide that a run was contained."""
    from vvaharness import manifest
    from vvaharness.backends.sandbox import entry
    from vvaharness.backends.sandbox.models import CONTAINED_FLAG, IN_SANDBOX_ENV

    seen: list[list[str]] = []
    real = entry.strip_contained_flag

    def _recording(argv):
        seen.append(list(argv))
        return real(argv)

    monkeypatch.setattr(entry, "strip_contained_flag", _recording)
    monkeypatch.delenv(IN_SANDBOX_ENV, raising=False)
    nonce = "de" * 16

    assert manifest._containment(["scan", CONTAINED_FLAG, nonce]) == (True, "argv-nonce")
    assert manifest._containment(["scan", f"{CONTAINED_FLAG}={nonce}"]) == (True, "argv-nonce")
    # The bare flag is still "present": `cli._maybe_contain` refuses it, and a manifest that
    # read it as a host run would hide the refusal.
    assert manifest._containment(["scan", CONTAINED_FLAG]) == (True, "argv-nonce")
    assert manifest._containment(["scan", "--repo", "/r"]) == (False, None)
    assert len(seen) == 4


def test_the_config_drift_check_has_a_live_producer(tmp_path, monkeypatch, capsys):
    """The drift branch is reachable through the CLI, not dead code: `cli.main` re-derives the
    profile through `trusted_config_path`, which refuses a target-planted config and loads the
    packaged default instead — so the forwarded value and the loaded profile do differ."""
    from vvaharness import manifest
    from vvaharness.backends.sandbox.models import IN_SANDBOX_ENV
    from vvaharness.orchestrator.config_paths import (
        _packaged_default,
        trusted_config_path,
    )

    repo = tmp_path / "repo"
    repo.mkdir()
    planted = repo / "config.yaml"
    planted.write_text("models: {}\n", encoding="utf-8")
    argv = ["--repo", str(repo), "--config", str(planted)]
    monkeypatch.delenv("VVAHARNESS_ALLOW_CWD_CONFIG", raising=False)

    # The gate's auto-discovery fallback (an explicit --config inside the target is now a hard
    # refusal; a non-explicit one still falls back to the packaged default) is the live producer.
    loaded = trusted_config_path(str(planted), str(repo), label="scan", explicit=False,
                                 quiet=True)
    assert Path(loaded) == _packaged_default()

    monkeypatch.setenv(IN_SANDBOX_ENV, "de" * 16)
    monkeypatch.setattr(manifest, "_models", lambda cfg_path: {})
    monkeypatch.setattr(manifest, "_effective_scan_controls", lambda cfg_path: {})
    with manifest.capture(Path(loaded), argv, out=tmp_path / "m.json") as m:
        m["exit_code"] = 0

    sbx = m["sandbox"]
    assert sbx["forwarded_config"] == str(planted)
    assert sbx["config_forward_ok"] is False
    assert "does not hash to the profile" in sbx["config_forward_detail"]
    assert "containment config drift" in capsys.readouterr().err


def test_the_drift_check_survives_a_decoy_repo_flag(tmp_path, monkeypatch):
    """The trust gate anchors on the SAME --repo argparse will scan (last occurrence), so
    `--repo <decoy> --repo <victim> --config <victim's planted>` refuses the planted config
    against the VICTIM (merged hard error). Regression guard: `_repo_from` was first-occurrence
    -wins, anchored on the decoy, and the victim's own planted config was kept. If it still
    anchored on the decoy the planted config would be outside it and nothing would raise."""
    from vvaharness.cli._paths import _config_path_from_explicit
    from vvaharness.cli._sandbox import _repo_from
    from vvaharness.config import ConfigPolicyError
    from vvaharness.orchestrator.config_paths import trusted_config_path

    victim = tmp_path / "victim"
    victim.mkdir()
    planted = victim / "config.yaml"
    planted.write_text("models: {}\n", encoding="utf-8")
    decoy = tmp_path / "decoy"
    decoy.mkdir()
    argv = ["--repo", str(decoy), "--repo", str(victim), "--config", str(planted)]
    monkeypatch.delenv("VVAHARNESS_ALLOW_CWD_CONFIG", raising=False)

    # Exactly what cli.main does before opening the manifest, anchor included.
    cfg_path, explicit = _config_path_from_explicit(argv)
    with pytest.raises(ConfigPolicyError) as exc:
        trusted_config_path(cfg_path, _repo_from(argv), label="scan",
                            explicit=explicit, quiet=True)
    assert str(victim) in str(exc.value)
    assert "resolves inside the scan target" in str(exc.value)


def test_manifest_sandbox_section_is_inert_on_a_host_run(tmp_path, monkeypatch):
    """A host run records sandboxed=False and asserts nothing about forwarding."""
    from vvaharness import manifest
    from vvaharness.backends.sandbox.models import IN_SANDBOX_ENV

    cfg = tmp_path / "profile.yaml"
    cfg.write_text("k: v\n", encoding="utf-8")
    out = tmp_path / "manifest.json"
    monkeypatch.delenv(IN_SANDBOX_ENV, raising=False)
    monkeypatch.delenv("VVAHARNESS_IMAGE_VERSION", raising=False)
    monkeypatch.delenv("VVAHARNESS_IMAGE_GIT_SHA", raising=False)
    monkeypatch.setattr(manifest, "_models", lambda cfg_path: {})
    monkeypatch.setattr(manifest, "_effective_scan_controls", lambda cfg_path: {})

    with manifest.capture(cfg, ["--repo", str(tmp_path)], out=out) as m:
        m["exit_code"] = 0

    sbx = m["sandbox"]
    assert sbx["sandboxed"] is False
    assert sbx["containment_provenance"] is None
    assert sbx["image_version"] is None
    assert sbx["config_forward_ok"] is True


def test_manifest_default_dest_follows_the_scan_artifacts_dir(tmp_path, monkeypatch):
    """Regression guard: the default dest was always cwd, which is the read-only image dir
    under containment — the run's only cost/provenance record was lost to a warning."""
    from vvaharness import manifest

    cfg = tmp_path / "profile.yaml"
    cfg.write_text("k: v\n", encoding="utf-8")
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    artifacts = tmp_path / "state" / "artifacts" / "run" / "instance"
    artifacts.mkdir(parents=True)
    monkeypatch.chdir(cwd)
    monkeypatch.setattr(manifest, "_models", lambda cfg_path: {})
    monkeypatch.setattr(manifest, "_effective_scan_controls", lambda cfg_path: {})
    # setattr first so teardown restores the module global the setter writes.
    monkeypatch.setattr(manifest, "_run_artifacts_dir", None)

    with manifest.capture(cfg, ["--repo", str(tmp_path)]) as m:
        manifest.set_run_artifacts_dir(artifacts)   # what the scan does, when it does it
        m["exit_code"] = 0

    written = sorted(artifacts.glob("run_manifest_*.json"))
    assert len(written) == 1
    assert json.loads(written[0].read_text(encoding="utf-8"))["exit_code"] == 0
    assert not list(cwd.glob("run_manifest_*.json"))
    # An explicit out= still wins, and a cleared publication falls back to cwd.
    manifest.set_run_artifacts_dir(None)
    assert manifest._default_manifest_dest(str(m["started"])).parent == cwd


def test_scan_publishes_its_artifacts_dir_for_the_manifest():
    """Regression guard: nothing told manifest.capture() (opened in cli.main, before any
    run_id/instance_id exists) where this run's artifacts landed."""
    from vvaharness.orchestrator import scan

    src = inspect.getsource(scan.scan_repo)
    assert "set_run_artifacts_dir(out_dir)" in src


def test_manifest_falls_back_to_the_state_root_when_the_dest_is_unwritable(
        tmp_path, monkeypatch, capsys):
    """Regression guard: a run that died before the artifacts dir existed still defaulted to
    cwd, and a read-only cwd (containment) meant no manifest at all."""
    if os.name != "posix" or os.geteuid() == 0:
        return  # permissions are not enforced for root / on Windows
    from vvaharness import manifest

    cfg = tmp_path / "profile.yaml"
    cfg.write_text("k: v\n", encoding="utf-8")
    state = tmp_path / "state"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(state))
    monkeypatch.setattr(manifest, "_models", lambda cfg_path: {})
    monkeypatch.setattr(manifest, "_effective_scan_controls", lambda cfg_path: {})
    monkeypatch.setattr(manifest, "_run_artifacts_dir", None)
    readonly = tmp_path / "readonly"
    readonly.mkdir()
    readonly.chmod(0o500)
    monkeypatch.chdir(readonly)
    try:
        with manifest.capture(cfg, ["--repo", str(tmp_path)]) as m:
            m["exit_code"] = 2
    finally:
        readonly.chmod(0o700)

    written = sorted(state.glob("run_manifest_*.json"))
    assert len(written) == 1
    assert json.loads(written[0].read_text(encoding="utf-8"))["exit_code"] == 2
    assert "unwritable" in capsys.readouterr().err
