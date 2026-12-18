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

"""The containment decision itself: which invocations are contained, and which may escape."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path

import pytest
import yaml

from vvaharness.backends.sandbox import register_sandbox
from vvaharness.backends.sandbox.entry import (
    CONTAINED_FLAG,
    _calls,
    maybe_contain,
    record_provenance,
    strip_contained_flag,
    strip_flag,
)
from vvaharness.backends.sandbox.models import (
    IN_SANDBOX_ENV,
    Capability,
    SandboxError,
    SandboxSpec,
    SandboxUnavailableError,
)
from vvaharness.config import Config
from vvaharness.orchestrator import store
from vvaharness.orchestrator.checkpoints import run_id_for

_VIA = "fake-entry"

#: A nonce of the shape the gate mints; the form is all a re-exec'd process can check.
_NONCE = "ab" * 16


class _Recorder:
    """A `Sandbox` that records what it was asked to run instead of running it."""

    calls: list[str] = []
    argv: list[str] = []
    env: dict[str, str] = {}
    fail: bool = False

    @property
    def capabilities(self) -> Capability:
        return Capability.CONFINE_READS | Capability.CONFINE_WRITES

    def preflight(self, spec: SandboxSpec) -> None:
        _Recorder.calls.append("preflight")

    def run(self, argv: Sequence[str], env: Mapping[str, str], timeout: float | None) -> int:
        _Recorder.calls.append("run")
        _Recorder.argv = list(argv)
        _Recorder.env = dict(env)
        if _Recorder.fail:
            msg = "boom"
            raise RuntimeError(msg)
        return 0

    def teardown(self) -> None:
        _Recorder.calls.append("teardown")


register_sandbox(_VIA, _Recorder)


@pytest.fixture(autouse=True)
def _clean(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[None]:
    _Recorder.calls = []
    _Recorder.argv = []
    _Recorder.env = {}
    _Recorder.fail = False
    monkeypatch.delenv(IN_SANDBOX_ENV, raising=False)
    # These tests hand the gate `tmp_path` itself as the target, and the gate refuses a state
    # directory inside the target, so the state root lives beside it instead.
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path_factory.mktemp("vvah-state")))
    yield
    # record_provenance sets os.environ directly; monkeypatch does not track that.
    os.environ.pop(IN_SANDBOX_ENV, None)


def _config(fs: str = "workspace-write", egress: str = "open") -> Config:
    return Config({"sandbox": {"via": _VIA, "fs": fs, "egress": egress, "image": "img:tag"}})


def _plant_bare_repo(root: Path) -> None:
    """Write a minimal bare git repository (HEAD/objects/refs/config) at *root*, as a contained
    run could, so host git treats the root itself as a repository."""
    (root / "objects").mkdir(exist_ok=True)
    (root / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (root / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (root / "config").write_text("[core]\n\trepositoryformatversion = 0\n\tbare = true\n",
                                 encoding="utf-8")


def test_strip_flag_reports_and_removes_the_opt_out() -> None:
    remaining, declined = strip_flag(["scan", "--no-sandbox", "--repo", "/r"])
    assert remaining == ["scan", "--repo", "/r"]
    assert declined is True


def test_an_unsandboxed_subcommand_runs_here(tmp_path: Path) -> None:
    assert maybe_contain(["doctor"], _config(), tmp_path) is None


def test_no_sandbox_declines_containment(tmp_path: Path) -> None:
    assert maybe_contain(["scan", "--no-sandbox"], _config(), tmp_path) is None
    assert _Recorder.calls == []


def test_the_injected_nonce_flag_stops_a_container_containing_itself(tmp_path: Path) -> None:
    """Provenance is the argv flag the gate injected, not the environment."""
    assert maybe_contain(["scan", CONTAINED_FLAG, "a" * 32], _config(), tmp_path) is None
    assert _Recorder.calls == []


def test_a_stale_host_marker_no_longer_disables_containment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: containment_eligible read os.environ[IN_SANDBOX_ENV], so a
    stale `export VVAHARNESS_IN_SANDBOX=1` silently ran the whole pipeline on the host."""
    monkeypatch.setenv(IN_SANDBOX_ENV, "1")
    assert maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path) == 0
    assert _Recorder.calls == ["preflight", "run", "teardown"]


def test_strip_contained_flag_consumes_both_spellings() -> None:
    assert strip_contained_flag(["scan", CONTAINED_FLAG, "ab", "--repo", "/r"]) == (
        ["scan", "--repo", "/r"], "ab")
    assert strip_contained_flag([f"{CONTAINED_FLAG}=cd", "scan"]) == (["scan"], "cd")
    assert strip_contained_flag(["scan", "--repo", "/r"]) == (["scan", "--repo", "/r"], None)


@pytest.fixture
def in_image(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Stand in for the sandbox image's root-owned provenance marker."""
    from vvaharness.backends.sandbox import entry as sandbox_entry

    marker = tmp_path / "contained"
    marker.write_text("", encoding="utf-8")
    monkeypatch.setattr(sandbox_entry, "_CONTAINED_MARKER", marker)


def test_a_well_formed_nonce_outside_the_image_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression guard: only the nonce's form was checked, so a host run given
    `--_contained <32 hex>` skipped the gate and acted contained -- no run lock, a trusted
    `VVAHARNESS_REPO_HOST_PATH`, and a manifest claiming `sandboxed: true`."""
    from vvaharness.backends.sandbox import entry as sandbox_entry
    from vvaharness.backends.sandbox.models import SandboxConfigError
    from vvaharness.cli import _maybe_contain

    monkeypatch.setattr(sandbox_entry, "_CONTAINED_MARKER", tmp_path / "absent")
    monkeypatch.setenv(IN_SANDBOX_ENV, "stale")
    with pytest.raises(SandboxConfigError, match="only valid inside the sandbox image"):
        record_provenance(_NONCE)
    assert IN_SANDBOX_ENV not in os.environ
    assert _maybe_contain(["scan", CONTAINED_FLAG, _NONCE, "--repo", "/r"]) == (
        ["scan", "--repo", "/r"], 2)
    assert "only valid inside the sandbox image" in capsys.readouterr().err


@pytest.mark.usefixtures("in_image")
def test_record_provenance_clears_an_ambient_marker(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(IN_SANDBOX_ENV, "1")
    record_provenance(None)
    assert IN_SANDBOX_ENV not in os.environ
    record_provenance(_NONCE)
    assert os.environ[IN_SANDBOX_ENV] == _NONCE


def test_record_provenance_clears_an_ambient_egress_marker(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression guard: a stray host `VVAHARNESS_SANDBOX_EGRESS=none` must not make a host run act
    as a contained `egress: none` one (egress text in its errors, S1 survey skipped)."""
    from vvaharness.backends.sandbox.models import (
        SANDBOX_EGRESS_ENV,
        contained_without_egress,
    )

    monkeypatch.setenv(SANDBOX_EGRESS_ENV, "none")
    record_provenance(None)
    assert SANDBOX_EGRESS_ENV not in os.environ
    assert contained_without_egress() is False


@pytest.mark.parametrize("nonce", ["", "ab12", "a" * 31, "A" * 32, "g" * 32, "a" * 33])
def test_a_malformed_nonce_is_refused_rather_than_recorded(
    nonce: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: any non-None value was recorded, so `--_contained` with a bare
    or bogus value became an undocumented `--no-sandbox`."""
    from vvaharness.backends.sandbox.models import SandboxConfigError

    monkeypatch.setenv(IN_SANDBOX_ENV, "stale")
    with pytest.raises(SandboxConfigError, match="malformed nonce"):
        record_provenance(nonce)
    assert IN_SANDBOX_ENV not in os.environ


def test_a_profile_that_asks_for_nothing_runs_here(tmp_path: Path) -> None:
    assert maybe_contain(["scan"], Config({"models": {}}), tmp_path) is None


def test_scan_is_contained(tmp_path: Path) -> None:
    assert maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path) == 0
    assert _Recorder.calls == ["preflight", "run", "teardown"]


def test_a_contained_run_ends_by_naming_its_paths_on_this_machine(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression guard: the run's own `/workspace/...` paths were the last word."""
    maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path)
    err = capsys.readouterr().err
    assert "NOTE: sandbox: the paths above are the container's" in err
    assert str(tmp_path.resolve()) in err.split("NOTE: sandbox: the paths above")[1]


def test_a_scan_is_refused_before_containment_while_the_target_is_locked(
    tmp_path: Path,
) -> None:
    """The host takes a scan's run lock: Docker Desktop does not carry locks across the mount."""
    with store.run_lock(run_id_for(tmp_path)) as held:
        assert held
        with pytest.raises(SandboxError, match="scan already in progress"):
            maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path)
    assert _Recorder.calls == []


def test_the_host_holds_the_run_lock_for_the_whole_contained_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[bool] = []

    def run(self: _Recorder, argv: Sequence[str], env: Mapping[str, str],
            timeout: float | None) -> int:
        with store.run_lock(run_id_for(tmp_path)) as got:
            seen.append(got)
        return 0

    monkeypatch.setattr(_Recorder, "run", run)
    assert maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path) == 0
    assert seen == [False]
    with store.run_lock(run_id_for(tmp_path)) as again:
        assert again, "the lock must be released once the container exits"


@pytest.mark.parametrize("command", ["remediate", "validate", "s11", "ev-replay"])
def test_every_contained_command_is_refused_while_the_target_is_locked(
    tmp_path: Path, command: str
) -> None:
    """Regression guard: only a scan took the lock, so `gc` could remove a target's
    contained state while a contained follow-up was using it."""
    with store.run_lock(run_id_for(tmp_path)) as held:
        assert held
        with pytest.raises(SandboxError, match=f"a contained {command} cannot run beside it"):
            maybe_contain([command, "--repo", str(tmp_path)], _config(), tmp_path)
    assert _Recorder.calls == []


def test_a_contained_follow_up_holds_the_lock_while_it_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[bool] = []

    def run(self: _Recorder, argv: Sequence[str], env: Mapping[str, str],
            timeout: float | None) -> int:
        with store.run_lock(run_id_for(tmp_path)) as got:
            seen.append(got)
        return 0

    monkeypatch.setattr(_Recorder, "run", run)
    assert maybe_contain(["remediate", "--repo", str(tmp_path)], _config(), tmp_path) == 0
    assert seen == [False]


def test_the_s11_alias_is_contained_like_validate(tmp_path: Path) -> None:
    """`s11` is an alias for `validate` in the CLI's own dispatch; if the sandbox's command set
    misses it, `vvaharness s11` runs uncontained under a profile that asked for containment."""
    for command in ("validate", "s11", "remediate"):
        _Recorder.calls = []
        assert maybe_contain([command, "--repo", str(tmp_path)], _config(), tmp_path) == 0
        assert "run" in _Recorder.calls


def test_a_requested_sandbox_with_no_repo_fails_closed() -> None:
    """Running uncontained when a profile asked for containment is the one unacceptable outcome."""
    with pytest.raises(SandboxUnavailableError, match="no --repo was given"):
        maybe_contain(["scan"], _config(), None)


def test_a_repo_file_batch_alone_gets_the_batch_refusal(tmp_path: Path) -> None:
    """`--repo-file` with no `--repo` reached the generic "no --repo" refusal first, hiding the
    reason a batch cannot be contained at all."""
    repos = tmp_path / "repos.txt"
    repos.write_text(f"{tmp_path}\n", encoding="utf-8")
    with pytest.raises(SandboxUnavailableError, match="--repo-file cannot be combined"):
        maybe_contain(["scan", "--repo-file", str(repos)], _config(), None)


# ── model routes the image cannot run ─────────────────────────────────────────

_CLI = {"id": "claude-opus-4-7", "via": "cli"}
_DEEPAGENTS = {"id": "claude-opus-4-7", "via": "deepagents", "provider": "anthropic"}


def _routed(models: Mapping[str, object], **steps: object) -> Config:
    """`_config()` with *models* and step knobs, as a `config.local.yaml` overlay would add."""
    data = dict(_config()._data)
    return Config({**data, "models": dict(models), **steps})


@pytest.fixture
def _no_ev(monkeypatch: pytest.MonkeyPatch) -> None:
    """No EV collection in the environment, so the EV roles are idle unless a test arms them."""
    monkeypatch.delenv("EV_API_COLLECTION", raising=False)


@pytest.mark.usefixtures("_no_ev")
def test_a_scan_calling_a_cli_role_is_refused_before_any_container(tmp_path: Path) -> None:
    """Regression guard: the gate let this through, and only the contained preflight failed, with
    an install hint the image cannot take. The gate must refuse first, naming the role."""
    cfg = _routed({"deepdive": _CLI, "verify": _DEEPAGENTS})
    with pytest.raises(SandboxUnavailableError, match=r"models\.deepdive \(via: cli\)") as exc:
        maybe_contain(["scan", "--repo", str(tmp_path), "--stop-after", "s0"], cfg, tmp_path)
    assert "--no-sandbox" in str(exc.value)
    assert "models.verify" not in str(exc.value)
    assert _Recorder.calls == []


@pytest.mark.usefixtures("_no_ev")
def test_a_role_naming_no_via_is_refused_as_a_cli_role(tmp_path: Path) -> None:
    cfg = _routed({"deepdive": {"id": "claude-opus-4-7"}})
    with pytest.raises(SandboxUnavailableError, match=r"models\.deepdive \(no via:, so cli\)"):
        maybe_contain(["scan", "--repo", str(tmp_path)], cfg, tmp_path)
    assert _Recorder.calls == []


@pytest.mark.usefixtures("_no_ev")
def test_a_scan_stopping_after_ev_is_not_refused(tmp_path: Path) -> None:
    """`--stop-after ev` returns before the graph build and every model stage."""
    cfg = _routed({"deepdive": _CLI})
    assert maybe_contain(["scan", "--repo", str(tmp_path), "--stop-after=ev"], cfg, tmp_path) == 0
    assert "run" in _Recorder.calls


@pytest.mark.usefixtures("_no_ev")
def test_skip_preflight_does_not_let_a_reached_role_through(tmp_path: Path) -> None:
    """Regression guard: past `--skip-preflight` the run reaches S4 and the cli deep-dive fails
    there, inside the container, where the scan records it as recovered and exits 0 with no
    findings. The gate must refuse it like any other run that calls the role."""
    cfg = _routed({"deepdive": _CLI})
    with pytest.raises(SandboxUnavailableError, match=r"models\.deepdive \(via: cli\)"):
        maybe_contain(["scan", "--repo", str(tmp_path), "--skip-preflight"], cfg, tmp_path)
    assert _Recorder.calls == []


@pytest.mark.usefixtures("_no_ev")
def test_skip_preflight_lets_a_run_that_stops_first_through(tmp_path: Path) -> None:
    """A no-model run past preflight (how `egress: none` is used) is not refused for a role
    whose stage it never reaches."""
    cfg = _routed({"deepdive": _CLI})
    argv = ["scan", "--repo", str(tmp_path), "--skip-preflight", "--stop-after", "s1"]
    assert maybe_contain(argv, cfg, tmp_path) == 0
    assert "run" in _Recorder.calls


@pytest.mark.usefixtures("_no_ev")
@pytest.mark.parametrize(("role", "last_unreached", "first_reached"), [
    ("threatmodel", "s1", "s2"), ("deepdive", "s3", "s4"), ("verify", "s5", "s6"),
])
def test_skip_preflight_refuses_from_the_step_that_calls_the_role(
    role: str, last_unreached: str, first_reached: str,
) -> None:
    cfg = _routed({role: _CLI})
    base = ["scan", "--repo", "/r", "--skip-preflight", "--stop-after"]
    assert _calls([*base, last_unreached], cfg, role) is False
    assert _calls([*base, first_reached], cfg, role) is True
    assert _calls(["scan", "--repo", "/r", "--skip-preflight"], cfg, role) is True


@pytest.mark.usefixtures("_no_ev")
def test_skip_preflight_reaches_s8_s10_and_s11_only_when_they_are_on() -> None:
    models = {"chain": _CLI, "remediate": _CLI, "validate": {"orchestrator": _CLI}}
    full = ["scan", "--repo", "/r", "--skip-preflight"]
    on = _routed(models, step8={"agent_chains": True}, step_remediate={"enabled": True},
                 step_validate={"enabled": True})
    assert [_calls(full, on, r) for r in ("chain", "remediate", "validate")] == [True] * 3
    assert _calls([*full, "--stop-after", "s7"], on, "chain") is False
    assert _calls([*full, "--stop-after", "s9"], on, "remediate") is False
    assert _calls([*full, "--stop-after", "s10"], on, "validate") is False
    off = _routed(models, step8={"agent_chains": False}, step_remediate={"enabled": False},
                  step_validate={"enabled": False})
    assert [_calls(full, off, r) for r in ("chain", "remediate", "validate")] == [False] * 3


def test_skip_preflight_reaches_an_ev_role_at_s6_only_when_ev_is_armed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _routed({"exploit_verification": {"judge": _CLI}})
    base = ["scan", "--repo", "/r", "--skip-preflight", "--stop-after"]
    monkeypatch.delenv("EV_API_COLLECTION", raising=False)
    assert _calls([*base, "s6"], cfg, "exploit_verification.judge") is False
    monkeypatch.setenv("EV_API_COLLECTION", "/collection.json")
    assert _calls([*base, "s6"], cfg, "exploit_verification.judge") is True


@pytest.mark.parametrize("stop", [["--stop-after", "ev"], ["--skip-preflight", "--stop-after", "s0"],
                                  ["--skip-preflight", "--stop-after", "s5"]])
@pytest.mark.parametrize("purpose", ["judge", "classify", "mapper", "attacker"])
def test_an_armed_run_calls_every_ev_role_before_s1(
    monkeypatch: pytest.MonkeyPatch, stop: list[str], purpose: str,
) -> None:
    """Regression guard: EV's own pre-S1 check (`ev_bridge._ev_prep` -> `model_preflight`) runs
    every EV role's route at any stop, `ev` included, and past `--skip-preflight`; the gate let
    these through and the run failed inside the container, both containers up."""
    cfg = _routed({"exploit_verification": {purpose: _CLI}})
    argv = ["scan", "--repo", "/r", *stop]
    monkeypatch.setenv("EV_API_COLLECTION", "/collection.json")
    assert _calls(argv, cfg, f"exploit_verification.{purpose}") is True
    monkeypatch.delenv("EV_API_COLLECTION")
    assert _calls(argv, cfg, f"exploit_verification.{purpose}") is False


@pytest.mark.usefixtures("_no_ev")
def test_skip_preflight_with_a_semgrep_report_reaches_no_s2_or_s4_model() -> None:
    """The report's findings are seeded as S2-S4, so those stages call no model; S6 still does."""
    cfg = _routed({"threatmodel": _CLI, "deepdive": _CLI, "verify": _CLI})
    argv = ["scan", "--repo", "/r", "--skip-preflight", "--semgrep-report", "/report.json"]
    assert [_calls(argv, cfg, r) for r in ("threatmodel", "deepdive", "verify")] == [
        False, False, True]


@pytest.mark.usefixtures("_no_ev")
@pytest.mark.parametrize(("extra", "steps", "egress", "reached"), [
    ([], {"step1": {"auto_exclude": True}}, "open", True),
    (["--auto-step1"], {}, "open", True),
    ([], {"step1": {"auto_exclude": False}}, "open", False),
    (["--no-auto-step1"], {"step1": {"auto_exclude": True}}, "open", False),
    (["--step1-config", "/s1.yaml"], {"step1": {"auto_exclude": True}}, "open", False),
    ([], {"step1": {"auto_exclude": True}}, "none", False),
])
def test_skip_preflight_reaches_the_auto_exclude_survey_as_the_scan_resolves_it(
    extra: list[str], steps: dict[str, object], egress: str, reached: bool,
) -> None:
    """The survey runs before S0, so no `--stop-after` keeps it from being called; the flags,
    the profile's knob, `--step1-config` and `egress: none` decide whether it runs at all."""
    data = dict(_config(egress=egress)._data)
    cfg = Config({**data, "models": {"autoexclude": _CLI}, **steps})
    argv = ["scan", "--repo", "/r", "--skip-preflight", "--stop-after", "s0", *extra]
    assert _calls(argv, cfg, "autoexclude") is reached


@pytest.mark.usefixtures("_no_ev")
@pytest.mark.parametrize("stop", ["s0", "s1"])
def test_without_skip_preflight_an_early_stop_is_still_refused(stop: str) -> None:
    """Preflight checks every role the run does not leave off, whatever the stop, so the run
    would fail at start: the gate refuses it before any container instead."""
    cfg = _routed({"deepdive": _CLI})
    assert _calls(["scan", "--repo", "/r", "--stop-after", stop], cfg, "deepdive") is True


@pytest.mark.usefixtures("_no_ev")
@pytest.mark.parametrize("extra", [["--stop-after", "clone"], ["--stop-after=clone"]])
def test_stop_after_clone_is_refused_as_the_full_run_it_is(
    tmp_path: Path, extra: list[str],
) -> None:
    """Regression guard: `clone` stops only a batch run, and the sandbox refuses batch runs, so a
    contained scan given it runs every stage. The gate read it as a stop and let the role
    through; its stage then failed inside the container."""
    cfg = _routed({"deepdive": _CLI})
    with pytest.raises(SandboxUnavailableError, match=r"models\.deepdive \(via: cli\)"):
        maybe_contain(["scan", "--repo", str(tmp_path), *extra], cfg, tmp_path)
    assert _Recorder.calls == []


@pytest.mark.usefixtures("_no_ev")
def test_stop_after_clone_reaches_an_enabled_post_scan_stage(tmp_path: Path) -> None:
    """Like a run with no `--stop-after`, a contained `clone` run reaches S10 when it is on."""
    cfg = _routed({"deepdive": _DEEPAGENTS, "remediate": _CLI},
                  step_remediate={"enabled": True})
    with pytest.raises(SandboxUnavailableError, match=r"models\.remediate"):
        maybe_contain(["scan", "--repo", str(tmp_path), "--stop-after", "clone"], cfg, tmp_path)


@pytest.mark.usefixtures("_no_ev")
def test_an_idle_stage_on_a_cli_route_is_not_refused(tmp_path: Path) -> None:
    """S10 and S11 off, S8 chains off and EV unarmed: those roles are never called."""
    cfg = _routed({
        "deepdive": _DEEPAGENTS, "remediate": _CLI, "chain": _CLI,
        "validate": {"orchestrator": _CLI},
        "exploit_verification": {"judge": _CLI},
    }, step_remediate={"enabled": False}, step_validate={"enabled": False},
        step8={"agent_chains": False})
    assert maybe_contain(["scan", "--repo", str(tmp_path)], cfg, tmp_path) == 0


@pytest.mark.usefixtures("_no_ev")
def test_an_enabled_post_scan_stage_on_a_cli_route_is_refused(tmp_path: Path) -> None:
    """Preflight would only warn and skip S10/S11, but contained they can never run, so a
    stage the operator turned on is refused rather than silently dropped."""
    cfg = _routed({"deepdive": _DEEPAGENTS, "remediate": _CLI},
                  step_remediate={"enabled": False})
    argv = ["scan", "--repo", str(tmp_path)]
    with pytest.raises(SandboxUnavailableError, match=r"models\.remediate"):
        maybe_contain([*argv, "--remediate"], cfg, tmp_path)
    # A run that stops before S10 never calls it
    assert maybe_contain([*argv, "--remediate", "--stop-after", "s9"], cfg, tmp_path) == 0


@pytest.mark.usefixtures("_no_ev")
def test_s11_on_sdk_is_refused_when_enabled(tmp_path: Path) -> None:
    cfg = _routed({"deepdive": _DEEPAGENTS,
                   "validate": {"orchestrator": {"id": "claude-opus-4-7", "via": "sdk"}}},
                  step_validate={"enabled": True})
    with pytest.raises(SandboxUnavailableError, match=r"models\.validate \(via: sdk\)"):
        maybe_contain(["scan", "--repo", str(tmp_path)], cfg, tmp_path)


@pytest.mark.usefixtures("_no_ev")
@pytest.mark.parametrize(("command", "role", "models"), [
    ("remediate", "remediate", {"remediate": _CLI}),
    ("validate", "validate", {"validate": {"orchestrator": _CLI}}),
    ("s11", "validate", {"validate": {"orchestrator": {"id": "claude-opus-4-7", "via": "sdk"}}}),
    ("ev-replay", "exploit_verification.judge", {"exploit_verification": {"judge": _CLI}}),
])
def test_each_contained_command_refuses_the_role_it_calls(
    tmp_path: Path, command: str, role: str, models: dict[str, object],
) -> None:
    cfg = _routed({"deepdive": _DEEPAGENTS, **models})
    with pytest.raises(SandboxUnavailableError, match=rf"models\.{re.escape(role)} "):
        maybe_contain([command, "--repo", str(tmp_path)], cfg, tmp_path)
    assert _Recorder.calls == []


@pytest.mark.usefixtures("_no_ev")
@pytest.mark.parametrize("command", ["remediate", "validate", "ev-replay"])
def test_a_command_is_not_refused_for_a_role_it_never_calls(tmp_path: Path, command: str) -> None:
    """Only `scan` calls models.deepdive."""
    cfg = _routed({"deepdive": _CLI})
    assert maybe_contain([command, "--repo", str(tmp_path)], cfg, tmp_path) == 0


def test_a_refused_run_leaves_no_empty_contained_state_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The subtree is created before the mount checks, so a refusal left an empty one, and later
    uncontained commands reported contained state that never existed. A subtree that already
    held state is kept."""
    from vvaharness.orchestrator import store
    from vvaharness.orchestrator.checkpoints import run_id_for

    repo = tmp_path / "repo"
    repo.mkdir()
    location = store.contained_state_location(run_id_for(repo))
    workspace_inside = ["scan", "--repo", str(repo), "--workspace", str(repo / "ws")]
    ro = _config("read-only")
    with pytest.raises(SandboxUnavailableError):
        maybe_contain(workspace_inside, ro, repo)
    assert not location.exists()

    location.mkdir(parents=True)
    (location / "vvaharness.db").write_text("", encoding="utf-8")
    with pytest.raises(SandboxUnavailableError):
        maybe_contain(workspace_inside, ro, repo)
    assert (location / "vvaharness.db").exists()


def test_teardown_runs_even_when_the_run_raises(tmp_path: Path) -> None:
    _Recorder.fail = True
    with pytest.raises(RuntimeError, match="boom"):
        maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path)
    assert _Recorder.calls == ["preflight", "run", "teardown"]


def test_sigterm_during_a_contained_run_still_tears_it_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """At its default, SIGTERM (`kill`, `timeout`, a CI cancel) ended the gate before teardown,
    leaving the container running the scan unwatched."""
    import signal

    def terminated(self: _Recorder, argv: Sequence[str], env: Mapping[str, str],
                   timeout: float | None) -> int:
        _Recorder.calls.append("run")
        # Checked first: delivered at its default, the signal would end the test run itself.
        assert callable(signal.getsignal(signal.SIGTERM))
        os.kill(os.getpid(), signal.SIGTERM)
        return 0

    monkeypatch.setattr(_Recorder, "run", terminated)
    assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL
    with pytest.raises(SystemExit) as exited:
        maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path)
    assert exited.value.code == 143
    assert _Recorder.calls == ["preflight", "run", "teardown"]
    assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL


def test_a_git_planted_where_the_target_had_none_is_moved_aside(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """A target with no `.git` of its own gets no read-only one, so a writable run could leave
    one whose hooks git, run in that folder next, would execute on this machine."""

    def plants(self: _Recorder, argv: Sequence[str], env: Mapping[str, str],
               timeout: float | None) -> int:
        _Recorder.calls.append("run")
        (tmp_path / ".git" / "hooks").mkdir(parents=True)
        return 0

    monkeypatch.setattr(_Recorder, "run", plants)
    assert maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path) == 0
    assert not (tmp_path / ".git").exists()
    aside = list(tmp_path.glob(".git.vvaharness-quarantine-*"))
    assert len(aside) == 1 and (aside[0] / "hooks").is_dir()
    assert f"moved to {aside[0]}" in capsys.readouterr().err


def test_a_targets_own_git_is_left_where_it_is(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    assert maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path) == 0
    assert (tmp_path / ".git").is_dir()
    assert not list(tmp_path.glob(".git.vvaharness-quarantine-*"))


def test_a_bare_repo_planted_at_the_target_root_is_moved_aside(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """Instead of a `.git`, a writable run can lay a bare repository (HEAD/objects/refs/config)
    directly at the root, which host git then treats as the repository. Detected by asking git
    itself, and the markers are moved aside together."""

    def plants(self: _Recorder, argv: Sequence[str], env: Mapping[str, str],
               timeout: float | None) -> int:
        _Recorder.calls.append("run")
        _plant_bare_repo(tmp_path)
        return 0

    monkeypatch.setattr(_Recorder, "run", plants)
    assert maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path) == 0
    aside = list(tmp_path.glob(".git.vvaharness-quarantine-*"))
    assert len(aside) == 1
    for name in ("HEAD", "objects", "refs", "config"):
        assert not (tmp_path / name).exists()
        assert (aside[0] / name).exists()
    assert "bare git repository" in capsys.readouterr().err


def test_a_run_that_plants_both_a_git_and_a_bare_layout_has_both_quarantined(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression guard: quarantine stopped after moving a planted .git, leaving a bare layout
    written in the same run for host git to use. Both shapes are now handled."""

    def plants(self: _Recorder, argv: Sequence[str], env: Mapping[str, str],
               timeout: float | None) -> int:
        _Recorder.calls.append("run")
        (tmp_path / ".git" / "hooks").mkdir(parents=True)
        _plant_bare_repo(tmp_path)
        return 0

    monkeypatch.setattr(_Recorder, "run", plants)
    assert maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path) == 0
    assert not (tmp_path / ".git").exists()
    for name in ("HEAD", "objects", "refs"):
        assert not (tmp_path / name).exists()
    assert len(list(tmp_path.glob(".git.vvaharness-quarantine-*"))) == 2


def test_a_bare_layout_completed_from_files_the_target_shipped_is_quarantined(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression guard: when the target already shipped objects/ and refs/, a run that added
    only HEAD+config completed a bare repo that was never caught, because the check keyed on
    which marker names were new. It now asks git whether the root is now a bare repo."""
    (tmp_path / "objects").mkdir()
    (tmp_path / "refs" / "heads").mkdir(parents=True)

    def plants(self: _Recorder, argv: Sequence[str], env: Mapping[str, str],
               timeout: float | None) -> int:
        _Recorder.calls.append("run")
        (tmp_path / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (tmp_path / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")
        return 0

    monkeypatch.setattr(_Recorder, "run", plants)
    assert maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path) == 0
    aside = list(tmp_path.glob(".git.vvaharness-quarantine-*"))
    assert len(aside) == 1 and not (tmp_path / "HEAD").exists()


def test_a_bare_layout_git_cannot_fail_to_quarantine_exits_nonzero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """A move that fails leaves live git metadata on the host, so an otherwise-clean run exits
    non-zero rather than reporting success over a WARN the operator may miss."""
    def plants(self: _Recorder, argv: Sequence[str], env: Mapping[str, str],
               timeout: float | None) -> int:
        _Recorder.calls.append("run")
        _plant_bare_repo(tmp_path)
        return 0

    monkeypatch.setattr(_Recorder, "run", plants)
    from vvaharness.backends.sandbox import entry
    monkeypatch.setattr(entry, "_move_aside", lambda *a, **k: False)  # every move "fails"
    assert maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path) == 2


def test_a_plain_directory_with_unrelated_files_is_not_mistaken_for_a_bare_repo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A project may legitimately ship a `config` or a `refs/` of its own without forming a
    repository; git does not treat it as one, so nothing is quarantined."""
    (tmp_path / "config").write_text("app config\n", encoding="utf-8")
    (tmp_path / "refs").mkdir()

    def plants(self: _Recorder, argv: Sequence[str], env: Mapping[str, str],
               timeout: float | None) -> int:
        _Recorder.calls.append("run")
        (tmp_path / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")  # no objects/
        return 0

    monkeypatch.setattr(_Recorder, "run", plants)
    assert maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path) == 0
    assert not list(tmp_path.glob(".git.vvaharness-quarantine-*"))
    assert (tmp_path / "config").read_text(encoding="utf-8") == "app config\n"


def test_the_contained_argv_carries_a_fresh_nonce_and_the_forced_state_dir(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    maybe_contain(["scan", "--repo", str(repo)], _config(), repo)
    # Pinned argv order: subcommand, the nonce pair, then the original arguments.
    assert _Recorder.argv[:2] == ["scan", CONTAINED_FLAG]
    nonce = _Recorder.argv[2]
    assert len(nonce) == 32
    int(nonce, 16)  # hex, so it cannot be a guessable literal
    assert _Recorder.argv[3:5] == ["--repo", "/workspace"]
    # Pinned end-order: the gate states the effective profile last, even when argv never did.
    assert _Recorder.argv[5] == "--config"
    assert _Recorder.argv[6].startswith("/vvaharness-config/")
    assert _Recorder.env["VVAHARNESS_STATE_DIR"] == "/vvaharness-state"
    # Value parity with the flag would be a one-line deletion in remap.filter_env; the contract
    # here is presence, so child processes still inherit a marker.
    assert _Recorder.env[IN_SANDBOX_ENV]


def test_the_gate_tells_the_contained_run_its_egress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stage error inside the container can then say that `egress: none` passed no model
    credential in. Forced, so a host-set value does not travel in its place."""
    from vvaharness.backends.sandbox.models import SANDBOX_EGRESS_ENV

    monkeypatch.setenv(SANDBOX_EGRESS_ENV, "none")
    repo = tmp_path / "repo"
    repo.mkdir()
    profile = Config({"sandbox": {"via": _VIA, "fs": "workspace-write", "egress": "open",
                                  "image": "img:tag"}})
    maybe_contain(["scan", "--repo", str(repo)], profile, repo)
    assert _Recorder.env[SANDBOX_EGRESS_ENV] == "open"


def test_a_missing_model_credential_is_named_not_reported_as_a_bare_type_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """langchain-anthropic raises a TypeError when no credential reaches the model, and the
    stream headline said only "TypeError". Under `egress: none` none ever crosses, so say why."""
    from vvaharness.backends.harness.deepagents.client import _stream_failure_headline
    from vvaharness.backends.sandbox.models import SANDBOX_EGRESS_ENV

    missing = TypeError("Anthropic authentication failed: no API key or authorization "
                        "credentials were provided. Set the ANTHROPIC_API_KEY environment variable")
    monkeypatch.delenv(SANDBOX_EGRESS_ENV, raising=False)
    plain = _stream_failure_headline(missing)
    assert plain.startswith("DeepAgents could not call the model: no API key")
    assert "egress" not in plain
    monkeypatch.setenv(SANDBOX_EGRESS_ENV, "none")
    assert "sandbox.egress: none gives the run no network" in _stream_failure_headline(missing)
    # Any other failure keeps the class-name headline consumers already match on
    assert _stream_failure_headline(ValueError("x")) == "DeepAgents stream failed: ValueError"


@pytest.mark.parametrize(
    "tail", [["--help"], ["--repo", "REPO", "-h"], ["--repo", "REPO", "--help", "--resume"]])
@pytest.mark.parametrize("command", ["scan", "validate", "s11", "ev-replay", "remediate"])
def test_a_request_for_help_to_a_command_that_only_prints_it_is_not_contained(
    tmp_path: Path, command: str, tail: list[str]
) -> None:
    """`scan --repo X --help` under a sandbox profile took the run lock and started a whole
    container only for the command to print its help and exit."""
    argv = [command, *(str(tmp_path) if token == "REPO" else token for token in tail)]
    assert maybe_contain(argv, _config(), tmp_path) is None
    assert _Recorder.calls == []


def test_remediate_help_prints_usage_and_runs_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Skipped by the gate, so the command itself must answer `--help` without remediating."""
    import vvaharness.remediation_agent as remediation_agent_pkg
    from vvaharness.cli import _commands

    monkeypatch.setattr(remediation_agent_pkg, "remediate",
                        lambda *a, **k: pytest.fail("remediation ran"))
    assert _commands._remediate(["--repo", "/nonexistent", "--help"]) == 0
    assert "usage: vvaharness remediate" in capsys.readouterr().out


def test_ev_replay_help_prints_usage_and_sends_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Skipped by the gate, so the command itself must answer `--help` without replaying."""
    from vvaharness.cli import _commands
    from vvaharness.exploit_verification.replay import run as replay_mod

    monkeypatch.setattr(replay_mod, "replay_run", lambda *a, **k: pytest.fail("replay ran"))
    assert _commands._ev_replay(["--repo", "/nonexistent", "--help"]) == 0
    assert "usage: vvaharness ev-replay" in capsys.readouterr().out


def test_a_help_flag_after_the_first_separator_is_still_a_request(tmp_path: Path) -> None:
    """The command parser drops the first bare `--` before dispatch, so `scan -- --help` prints
    help: it started both containers and took the run lock only to print it."""
    assert maybe_contain(["scan", "--repo", str(tmp_path), "--", "--help"], _config(),
                         tmp_path) is None
    assert _Recorder.calls == []


def test_a_help_flag_after_a_second_separator_is_an_argument_not_a_request(
    tmp_path: Path,
) -> None:
    assert maybe_contain(["scan", "--repo", str(tmp_path), "--", "--", "--help"], _config(),
                         tmp_path) == 0
    assert _Recorder.calls == ["preflight", "run", "teardown"]


def test_an_ambient_containment_marker_outside_the_image_is_not_containment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A library caller that skips the CLI inherits a stale `VVAHARNESS_IN_SANDBOX`. Without the
    image's marker file it must neither move output into the state tree nor adopt the host path
    as the run's identity."""
    from vvaharness.orchestrator import artifacts, checkpoints

    monkeypatch.setattr(artifacts, "_CONTAINED_MARKER", tmp_path / "absent")
    monkeypatch.setenv(IN_SANDBOX_ENV, "a" * 32)
    monkeypatch.setenv("VVAHARNESS_REPO_HOST_PATH", str(tmp_path / "elsewhere"))
    assert not artifacts.contained()
    assert checkpoints.contained_repo_path(tmp_path) == str(tmp_path)
    assert artifacts.scan_output_dir(tmp_path, "0" * 32, "i") == tmp_path / "security-scan"


@pytest.mark.parametrize("command", ["remediate", "validate"])
def test_a_command_that_never_verifies_gets_no_ev_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    """`remediate` and `validate` never run exploit verification, so no `EV_*` setting, a
    credential included, crosses into their container, whatever the egress lets through."""
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setenv("EV_TARGET_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("EV_AUTH_PASSWORD", "placeholder-pass")
    assert maybe_contain([command, "--repo", str(repo)], _config(), repo) == 0
    assert not [key for key in _Recorder.env if key.startswith("EV_")]
    assert maybe_contain(["scan", "--repo", str(repo)], _config(), repo) == 0
    assert _Recorder.env["EV_TARGET_URL"] == "http://127.0.0.1:8000"


def test_the_gate_mounts_the_profile_it_vetted_not_the_one_cwd_offers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: `_effective_config` re-resolved the profile from cwd, so the
    config the CLI's trust gate had already refused was the one mounted and forwarded."""
    repo = tmp_path / "repo"
    repo.mkdir()
    vetted = tmp_path / "ops" / "vetted.yaml"
    vetted.parent.mkdir()
    vetted.write_text("sandbox: {}\n", encoding="utf-8")
    (repo / "config.yaml").write_text("sandbox: {}\n", encoding="utf-8")
    monkeypatch.chdir(repo)

    maybe_contain(["scan", "--repo", str(repo)], _config(), repo, config_path=vetted)

    assert _Recorder.argv[-2:] == ["--config", "/vvaharness-config/vetted.yaml"]


def test_each_contained_run_mints_its_own_nonce(tmp_path: Path) -> None:
    seen: set[str] = set()
    for _ in range(2):
        maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path)
        seen.add(_Recorder.argv[2])
    assert len(seen) == 2


def test_the_captured_log_flags_are_appended_to_the_contained_argv(tmp_path: Path) -> None:
    """The gate consumes --log-level/--log-file host-side, so the container needs them back."""
    maybe_contain(["scan", "--repo", str(tmp_path)], _config(), tmp_path,
                  ["--log-level", "debug"])
    assert _Recorder.argv[:3] == ["scan", CONTAINED_FLAG, _Recorder.argv[2]]
    assert _Recorder.argv[3:5] == ["--repo", "/workspace"]
    # Pinned end-order: --config <remapped> first, the captured log flags last.
    assert _Recorder.argv[5] == "--config"
    assert _Recorder.argv[6].startswith("/vvaharness-config/")
    assert _Recorder.argv[-2:] == ["--log-level", "debug"]


def test_no_entry_point_reaches_a_pipeline_command_without_passing_containment() -> None:
    """The CLI's containment gate (`cli._sandbox.maybe_contain`) is the ONLY place containment is
    decided, so every executable entry point must route through it. A module with its own `__main__` block that calls a pipeline
    directly would run on the host under a profile that asked for a container."""
    import vvaharness.validation.cli as validation_cli
    from vvaharness import __main__ as package_main

    source = Path(package_main.__file__).read_text(encoding="utf-8")
    assert "from vvaharness.cli import main" in source

    # validation's own __main__ block re-enters through the top-level CLI, not its own main().
    guarded = Path(validation_cli.__file__).read_text(encoding="utf-8")
    block = guarded.split('if __name__ == "__main__":')[1]
    assert "from vvaharness.cli import main" in block
    assert '"validate"' in block

    # The pipeline's entry point is called only by the CLI and by the SDK runner, which gates
    # first; a new caller would run a sandbox profile's scan on the host.
    package = Path(package_main.__file__).parent
    callers = {p.relative_to(package).as_posix() for p in package.rglob("*.py")
               if "entry.main(" in p.read_text(encoding="utf-8")
               or "orchestrator.main(" in p.read_text(encoding="utf-8")}
    assert callers == {"cli/__init__.py", "sdk/runner.py"}


def test_the_sdk_scan_passes_the_containment_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: `sdk.scan` called the pipeline entry point directly, so a
    `sandbox:` profile ran the scan uncontained on the host, with no error and no warning."""
    from vvaharness import sdk
    from vvaharness.orchestrator import entry as orchestrator_entry

    (tmp_path / "cfg").mkdir()         # beside the target, not above it
    profile = tmp_path / "cfg" / "profile.yaml"
    profile.write_text(yaml.safe_dump({"sandbox": {"via": _VIA, "fs": "workspace-write",
                                                   "egress": "open", "image": "img:tag"}}),
                       encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(orchestrator_entry, "main",
                        lambda argv: pytest.fail("ran uncontained on the host"))
    result = sdk.scan(sdk.ScanOptions(repo=repo, profile=profile))
    assert result.exit_code == 0
    assert _Recorder.calls == ["preflight", "run", "teardown"]


def test_api_remediate_refuses_a_sandbox_profile(tmp_path: Path) -> None:
    """`api.remediate` edits the repo in the caller's process, so it cannot honour a sandbox."""
    from vvaharness import api
    from vvaharness.backends.sandbox.models import SandboxUnavailableError

    # The profile sits beside the repo: one inside it is refused earlier, by the config trust gate
    repo = tmp_path / "repo"
    repo.mkdir()
    profile = tmp_path / "profile.yaml"
    profile.write_text(yaml.safe_dump({"sandbox": {"via": _VIA, "fs": "workspace-write",
                                                   "egress": "open", "image": "img:tag"}}),
                       encoding="utf-8")
    finding = api.Finding.model_construct()
    with pytest.raises(SandboxUnavailableError, match="cannot be contained"):
        api.remediate(finding, repo=repo, config=profile)


def test_a_level_the_backend_cannot_enforce_is_refused(tmp_path: Path) -> None:
    from vvaharness.backends.sandbox.models import CapabilityError

    # A repo beside the per-test state dir, not around it: `no-network` mounts the repo read-only,
    # and a writable state dir inside a read-only repo is refused before the capability check.
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(CapabilityError, match="deny_network"):
        maybe_contain(["scan", "--repo", str(repo)], _config(egress="none"), repo)
    assert _Recorder.calls == []


def test_ev_replay_under_no_egress_is_refused_before_a_container_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: with EV_API_COLLECTION unset the gate did not count ev-replay as
    verifying, so under `egress: none` it started a container that could not reach the target."""
    from vvaharness.backends.sandbox.models import SandboxConfigError

    monkeypatch.delenv("EV_API_COLLECTION", raising=False)
    repo = tmp_path / "repo"
    repo.mkdir()
    config = Config({"sandbox": {"via": _VIA, "fs": "read-only", "egress": "none",
                                 "image": "img:tag"}})
    with pytest.raises(SandboxConfigError, match="ev-replay sends exploit traffic"):
        maybe_contain(["ev-replay", "--repo", str(repo)], config, repo)
    assert _Recorder.calls == []


# --- vvaharness.cli._maybe_contain: the CLI wrapper around the decision ---


class _LoadRecorder:
    """Stand-in for config.load that records calls and raises what it's told."""

    def __init__(self, exc: Exception) -> None:
        self.exc = exc
        self.calls: list[str] = []

    def __call__(self, path: str) -> None:
        self.calls.append(str(path))
        raise self.exc


def _policy_refused_load(monkeypatch: pytest.MonkeyPatch) -> _LoadRecorder:
    from vvaharness import config as config_mod

    loader = _LoadRecorder(config_mod.ConfigPolicyError("overlay not trusted"))
    monkeypatch.setattr(config_mod, "load", loader)
    return loader


def test_cli_fails_closed_when_a_sandboxed_command_hits_a_policy_refusal(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A policy-refused config makes the containment request unknowable: exit, don't fall through."""
    from vvaharness.cli import _maybe_contain

    _policy_refused_load(monkeypatch)
    contain_calls: list[list[str]] = []
    monkeypatch.setattr(
        "vvaharness.backends.sandbox.maybe_contain",
        lambda args, cfg, repo, log_flags=(): contain_calls.append(list(args)),
    )
    stripped, code = _maybe_contain(["scan", "--repo", "/r"])
    assert (stripped, code) == (["scan", "--repo", "/r"], 2)
    assert contain_calls == []
    assert "overlay not trusted" in capsys.readouterr().err


def test_a_linked_profile_with_a_split_overlay_is_refused_through_the_cli_gate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Through the real gate: the CLI loads the profile, and the overlay beside it, by the path as
    typed, so `_contain` must judge that path and not the one it resolves for the mount. A check
    that only ever saw the resolved path compared a path with itself and never fired."""
    from vvaharness.cli import _maybe_contain

    repo = tmp_path / "repo"
    repo.mkdir()
    real, linked = tmp_path / "profiles", tmp_path / "links"
    real.mkdir()
    linked.mkdir()
    profile = {"sandbox": {"via": _VIA, "fs": "workspace-write", "egress": "open",
                           "image": "img:tag"}}
    (real / "profile.yaml").write_text(yaml.safe_dump(profile), encoding="utf-8")
    (linked / "profile.yaml").symlink_to(real / "profile.yaml")
    (linked / "config.local.yaml").write_text("{}\n", encoding="utf-8")

    argv = ["scan", "--repo", str(repo), "--config", str(linked / "profile.yaml")]
    assert _maybe_contain(argv)[1] == 2
    assert "Pass the profile's real path" in capsys.readouterr().err
    assert _Recorder.calls == []


def test_cli_never_loads_config_for_an_unsandboxed_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """doctor must still run and render the refusal as its own FAIL check."""
    from vvaharness.cli import _maybe_contain

    loader = _policy_refused_load(monkeypatch)
    assert _maybe_contain(["doctor"]) == (["doctor"], None)
    assert loader.calls == []


def test_cli_honours_no_sandbox_over_the_policy_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An explicit decline skips the containment decision; downstream still refuses the config."""
    from vvaharness.cli import _maybe_contain

    loader = _policy_refused_load(monkeypatch)
    assert _maybe_contain(["scan", "--no-sandbox"]) == (["scan"], None)
    assert loader.calls == []


def test_an_uncontained_follow_up_of_a_contained_target_says_where_its_state_is(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A host follow-up never reads a contained run's state subtree, so it must not just
    silently find nothing; a fresh scan and a target with no contained state stay quiet."""
    from vvaharness.cli import _maybe_contain

    target = tmp_path / "target"
    store.contained_state_dir(run_id_for(target))
    assert _maybe_contain(["remediate", "--repo", str(target), "--no-sandbox"])[1] is None
    assert "state from a contained run" in capsys.readouterr().err
    assert _maybe_contain(["scan", "--repo", str(target), "--no-sandbox"])[1] is None
    assert _maybe_contain(["validate", "--repo", str(tmp_path / "other"), "--no-sandbox"])[1] is None
    assert "NOTE" not in capsys.readouterr().err


@pytest.mark.usefixtures("in_image")
def test_cli_reentry_via_the_nonce_flag_skips_the_policy_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The re-exec'd process consumes the flag, republishes it as the marker, never re-decides."""
    from vvaharness.cli import _maybe_contain

    loader = _policy_refused_load(monkeypatch)
    assert _maybe_contain(["scan", CONTAINED_FLAG, _NONCE, "--repo", "/r"]) == (
        ["scan", "--repo", "/r"], None)
    assert loader.calls == []
    assert os.environ[IN_SANDBOX_ENV] == _NONCE


def test_cli_refuses_a_bare_contained_flag_instead_of_skipping_the_gate(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression guard: `strip_contained_flag` returns "" for the bare flag and "" is
    not None, so `--_contained` alone skipped the gate entirely — a hidden `--no-sandbox`."""
    from vvaharness.cli import _maybe_contain

    loader = _policy_refused_load(monkeypatch)
    for argv in (["scan", "--repo", "/r", CONTAINED_FLAG],
                 ["scan", f"{CONTAINED_FLAG}=", "--repo", "/r"]):
        stripped, code = _maybe_contain(argv)
        assert (stripped, code) == (["scan", "--repo", "/r"], 2)
        assert IN_SANDBOX_ENV not in os.environ
        assert "malformed nonce" in capsys.readouterr().err
    assert loader.calls == []


@pytest.mark.parametrize("exc", [ValueError("bad yaml"), OSError("permission denied"),
                                 yaml.YAMLError("mapping values")])
def test_cli_fails_closed_on_an_unloadable_config(
    exc: Exception, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression guard: a corrupt config warned and ran uncontained, so a file that
    read differently the second time (a transient I/O error) ran a sandbox profile on the host."""
    from vvaharness import config as config_mod
    from vvaharness.cli import _maybe_contain

    monkeypatch.setattr(config_mod, "load", _LoadRecorder(exc))
    assert _maybe_contain(["scan"]) == (["scan"], 2)
    assert "ERROR: config unreadable" in capsys.readouterr().err


def test_the_implicit_scan_form_still_reaches_the_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: `vvaharness --repo X` had argv[0] == "--repo", so
    containment_eligible returned False and the whole pipeline ran on the host, silently.
    Fixed by cli.main calling `_canonical_command(args)` before the containment gate."""
    from vvaharness import cli

    seen: list[list[str]] = []

    def _fake_contain(
        argv: list[str], cfg: object, repo: Path | None, log_flags: Sequence[str] = (),
        *, config_path: Path | None = None,
    ) -> int:
        seen.append(list(argv))
        return 0

    monkeypatch.setattr("vvaharness.backends.sandbox.maybe_contain", _fake_contain)
    assert cli.main(["--repo", str(tmp_path)]) == 0
    assert cli.main(["scan", "--repo", str(tmp_path)]) == 0
    assert seen == [["scan", "--repo", str(tmp_path)]] * 2


def test_canonical_command_leaves_explicit_subcommands_alone() -> None:
    from vvaharness.cli import _canonical_command

    assert _canonical_command(["doctor", "--config", "c.yaml"]) == ["doctor", "--config", "c.yaml"]
    assert _canonical_command(["s11", "--repo", "/r"]) == ["s11", "--repo", "/r"]
    assert _canonical_command(["--repo", "/r"]) == ["scan", "--repo", "/r"]
    assert _canonical_command(["--help"]) == ["--help"]
    assert _canonical_command([]) == []


def test_main_captures_the_log_flags_before_they_are_stripped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_configure_logging strips them, so the gate can only forward what main captured first."""
    from vvaharness import cli

    seen: list[Sequence[str]] = []

    def _fake_contain(
        argv: list[str], cfg: object, repo: Path | None, log_flags: Sequence[str] = (),
        *, config_path: Path | None = None,
    ) -> int:
        seen.append(list(log_flags))
        return 0

    monkeypatch.setattr("vvaharness.backends.sandbox.maybe_contain", _fake_contain)
    log_file = tmp_path / "run.log"
    assert cli.main(["scan", "--log-level=debug", "--repo", str(tmp_path),
                     "--log-file", str(log_file)]) == 0
    assert seen == [["--log-level", "debug", "--log-file", str(log_file)]]


def test_the_scan_parser_rejects_the_abbreviation_the_gate_cannot_see() -> None:
    """Regression guard: argparse's allow_abbrev default accepted `--conf`, so the gate
    read the packaged default while the run used the operator's sandbox profile."""
    from vvaharness.cli import _config_path_from
    from vvaharness.orchestrator import entry as scan_entry

    with pytest.raises(SystemExit) as exc:
        scan_entry.main(["--repo", "/nonexistent", "--conf", "p.yaml"])
    assert exc.value.code == 2
    # Parity: the gate ignores the same token, so gate-config == run-config for every argv shape.
    assert "p.yaml" not in _config_path_from(["--repo", "/nonexistent", "--conf", "p.yaml"])
    assert _config_path_from(["--config", "p.yaml"]) == "p.yaml"
    assert _config_path_from(["--config=p.yaml"]) == "p.yaml"


def test_the_validate_parser_rejects_abbreviations_too() -> None:
    from vvaharness.validation.cli._parser import _build_parser

    with pytest.raises(SystemExit):
        _build_parser().parse_args(["--repo", "/r", "--conf", "p.yaml"])


def test_a_missing_docker_extra_is_a_sandbox_error_not_a_traceback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression guard: the registry raised a bare RuntimeError, which cli.py's
    `except SandboxError` never caught — traceback + exit 1 instead of ERROR + exit 2."""
    import sys

    from vvaharness.backends.sandbox import registry

    monkeypatch.setitem(sys.modules, "vvaharness.backends.sandbox.docker.backend", None)
    with pytest.raises(SandboxUnavailableError, match=r"pip install"):
        registry.get_sandbox("docker")


def test_cli_renders_the_missing_docker_extra_as_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression guard: the bare RuntimeError escaped cli's SandboxError handler."""
    import sys

    from vvaharness import config as config_mod
    from vvaharness.cli import _maybe_contain

    docker_cfg = Config({"sandbox": {"via": "docker", "fs": "workspace-write",
                                     "egress": "open", "image": "img:tag"}})
    monkeypatch.setattr(config_mod, "load", lambda path: docker_cfg)
    monkeypatch.setitem(sys.modules, "vvaharness.backends.sandbox.docker.backend", None)
    _, code = _maybe_contain(["scan", "--repo", str(tmp_path)])
    assert code == 2
    assert "pip install" in capsys.readouterr().err


def test_cli_renders_an_unusable_state_dir_as_exit_2_not_a_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The host takes the run lock before any container starts; a symlinked state dir refuses
    it with a StoreError, which escaped the gate's SandboxError handler as a traceback."""
    from vvaharness import config as config_mod
    from vvaharness.cli import _maybe_contain

    real = tmp_path / "real-state"
    real.mkdir()
    link = tmp_path / "state"
    link.symlink_to(real)
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(link))
    monkeypatch.setattr(config_mod, "load", lambda path: _config())
    repo = tmp_path / "repo"
    repo.mkdir()
    _, code = _maybe_contain(["scan", "--repo", str(repo)])
    assert code == 2
    assert "ERROR: refusing to use state directory" in capsys.readouterr().err
    assert _Recorder.calls == []


def _mitre_db(path: Path) -> Path:
    """A file the gate accepts as the MITRE reference DB: SQLite, with every reference table."""
    import sqlite3
    from contextlib import closing

    from vvaharness.orchestrator.store.reference import TABLES

    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as con:
        for name in (*(name for name, _ in TABLES), "meta"):
            con.execute(f"CREATE TABLE {name} (x TEXT)")
        con.commit()
    return path


@pytest.mark.parametrize("command", ["scan", "remediate", "validate", "ev-replay"])
def test_every_contained_command_reads_the_mitre_db_copy_it_is_pointed_at(
    command: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Forced like the state dir, since unset the contained run looks under its tmpfs HOME;
    and the copy exists for exactly as long as the run does."""
    import tempfile

    from vvaharness.backends.sandbox.config import REFERENCE_TARGET

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    monkeypatch.setenv("VVAHARNESS_MITRE_DB", str(_mitre_db(tmp_path / "ref" / "mitre.db")))
    seen: list[list[Path]] = []
    real_run = _Recorder.run

    def run(self: _Recorder, argv: Sequence[str], env: Mapping[str, str],
            timeout: float | None) -> int:
        seen.append(list(scratch.glob("vvaharness-reference-*/mitre.db")))
        return real_run(self, argv, env, timeout)

    monkeypatch.setattr(_Recorder, "run", run)
    repo = tmp_path / "repo"
    repo.mkdir()
    maybe_contain([command, "--repo", str(repo)], _config(), repo)
    assert _Recorder.env["VVAHARNESS_MITRE_DB"] == str(REFERENCE_TARGET)
    assert len(seen) == 1
    assert len(seen[0]) == 1
    assert list(scratch.iterdir()) == []


def test_the_mitre_db_copy_is_deleted_when_the_contained_run_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import tempfile

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    monkeypatch.setenv("VVAHARNESS_MITRE_DB", str(_mitre_db(tmp_path / "ref" / "mitre.db")))
    repo = tmp_path / "repo"
    repo.mkdir()
    _Recorder.fail = True
    with pytest.raises(RuntimeError, match="boom"):
        maybe_contain(["scan", "--repo", str(repo)], _config(), repo)
    assert list(scratch.iterdir()) == []


def test_the_mitre_db_copy_is_deleted_on_sigterm_during_preflight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The copy exists from before resolve; SIGTERM there used to end the process on the spot."""
    import os
    import signal
    import tempfile

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    monkeypatch.setenv("VVAHARNESS_MITRE_DB", str(_mitre_db(tmp_path / "ref" / "mitre.db")))

    def preflight(self: _Recorder, spec: SandboxSpec) -> None:
        assert list(scratch.glob("vvaharness-reference-*/mitre.db"))
        os.kill(os.getpid(), signal.SIGTERM)

    monkeypatch.setattr(_Recorder, "preflight", preflight)
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(SystemExit) as exc:
        maybe_contain(["scan", "--repo", str(repo)], _config(), repo)
    assert exc.value.code == 128 + signal.SIGTERM
    assert list(scratch.iterdir()) == []
    assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL


def test_without_a_host_mitre_db_nothing_is_forced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vvaharness.backends.sandbox.config import REFERENCE_TARGET

    monkeypatch.setenv("VVAHARNESS_MITRE_DB", str(tmp_path / "absent.db"))
    repo = tmp_path / "repo"
    repo.mkdir()
    maybe_contain(["scan", "--repo", str(repo)], _config(), repo)
    assert _Recorder.env.get("VVAHARNESS_MITRE_DB") != str(REFERENCE_TARGET)


def test_the_forced_mitre_db_variable_is_the_one_the_store_reads() -> None:
    """The gate names it as a literal, so importing the gate does not import the store."""
    from vvaharness.backends.sandbox import entry
    from vvaharness.orchestrator.store.reference import REFERENCE_DB_ENV

    assert entry._REFERENCE_DB_ENV == REFERENCE_DB_ENV
