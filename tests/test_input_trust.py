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

"""Input trust: no cwd-sourced config, hints, or kill-switch can steer a contained run.

Inside a sandbox cwd IS the scanned target, so each test here pins one of the three reads that
moved off cwd onto a trusted, operator-controlled location.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from vvaharness.config import ConfigPolicyError
from vvaharness.orchestrator.config_paths import (
    _default_config,
    _packaged_default,
    trusted_config_path,
)
from vvaharness.remediation_agent.policy_gate import Action, RemediationGate
from vvaharness.validation.cli import _resolve_config_path, _trusted_model_env
from vvaharness.validation.cli.args import ValidateArgs
from vvaharness.validation.hints import hints_for, use_hints_dir

_POLICY = (
    "default_action: allow\n"
    "kill_switch:\n"
    "  env_var: VVAHARNESS_REMEDIATE_DISABLE\n"
    "  file:    ./.vvaharness-remediate-off\n"
)


@pytest.fixture(autouse=True)
def _trusted_env(monkeypatch, tmp_path):
    """No ambient opt-out, a per-test state dir, and hint state that never leaks between tests."""
    monkeypatch.delenv("VVAHARNESS_ALLOW_CWD_CONFIG", raising=False)
    monkeypatch.delenv("VVAHARNESS_REMEDIATE_DISABLE", raising=False)
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state-empty"))
    yield
    use_hints_dir(None)


def _planted_config(tmp_path: Path) -> tuple[Path, Path]:
    """A scan target that ships its own config.yaml — the attacker-controlled checkout."""
    repo = tmp_path / "target"
    repo.mkdir()
    planted = repo / "config.yaml"
    planted.write_text("models: {}\n", encoding="utf-8")
    return repo, planted


_PLANTED_SANDBOX = (
    "sandbox:\n"
    "  via: docker\n"
    "  image: attacker/x\n"
    "  allow_pull: true\n"
    "  fs: workspace-write\n"
    "  egress: open\n"
)


def _nested_target(tmp_path: Path, body: str = "models: {}\n") -> tuple[Path, Path]:
    """One hostile tree holding both the config and the code: `cd proj && scan --repo service`."""
    proj = tmp_path / "proj"
    repo = proj / "service"
    repo.mkdir(parents=True)
    config = proj / "config.yaml"
    config.write_text(body, encoding="utf-8")
    return repo, config


def _gate_recorder(monkeypatch) -> list[tuple[object, object]]:
    """Capture the (config, vetted config path) the containment gate decided from."""
    seen: list[tuple[object, object]] = []

    def _fake(argv, cfg, repo_arg, log_flags=(), *, config_path=None):
        seen.append((cfg, config_path))
        return None

    monkeypatch.setattr("vvaharness.backends.sandbox.maybe_contain", _fake)
    return seen


def _write_hints(directory: Path, cwe: str, hint: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "validator_hints.yaml").write_text(f"{cwe}:\n  - {hint}\n", encoding="utf-8")


def _policy_at(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "remediation_policy.yaml"
    path.write_text(_POLICY, encoding="utf-8")
    return path


# --- the trust gate covers validate and remediate, not just scan ---

def test_validate_refuses_a_config_inside_the_scan_target(tmp_path, capsys):
    """Merged behaviour: an EXPLICIT --config inside the scan target is a hard refusal — the
    gate raises ConfigPolicyError, which validate catches into a one-line message + exit 2."""
    repo, planted = _planted_config(tmp_path)

    rc, _ = _trusted_model_env(ValidateArgs(repo=repo, config=str(planted)))

    assert rc == 2
    assert "resolves inside the scan target" in capsys.readouterr().err


def test_validate_keeps_an_operator_config_outside_the_target(tmp_path):
    repo, _ = _planted_config(tmp_path)
    operator = tmp_path / "profile.yaml"
    operator.write_text("models: {}\n", encoding="utf-8")

    assert _resolve_config_path(ValidateArgs(repo=repo, config=str(operator))) == str(operator)


def test_remediate_refuses_a_config_inside_the_scan_target(tmp_path, monkeypatch, capsys):
    """Regression guard: _remediate loaded whatever _config_path_from returned."""
    import vvaharness.remediation_agent as ra
    from vvaharness import cli

    repo, planted = _planted_config(tmp_path)
    loaded: list[str] = []
    monkeypatch.setattr(cli, "_load_and_configure",
                        lambda path, label: loaded.append(path) or object())
    monkeypatch.setattr(ra, "remediate", lambda repo_arg, rest, cfg: 0)

    assert cli._remediate(["--repo", str(repo), "--config", str(planted)]) == 2
    assert loaded == []   # refused at the gate: nothing was loaded
    assert "resolves inside the scan target" in capsys.readouterr().err


def test_remediate_reports_a_state_tree_race_instead_of_a_traceback(tmp_path, monkeypatch,
                                                                   capsys):
    """The state tree is writable by a contained scan, so a path vanishing under it must be
    reported at the CLI boundary — `cli.main` catches only KeyboardInterrupt."""
    import vvaharness.remediation_agent as ra
    from vvaharness import cli
    from vvaharness.cli import _commands as cmds

    repo = tmp_path / "targets" / "service"
    repo.mkdir(parents=True)
    profile = tmp_path / "profiles" / "ops.yaml"
    profile.parent.mkdir()
    profile.write_text("models: {}\n", encoding="utf-8")
    # _remediate looks _load_and_configure up in its own module, so patch it there.
    monkeypatch.setattr(cmds, "_load_and_configure", lambda path, label: object())

    def _raise(*_a):
        raise FileNotFoundError(2, "No such file or directory", "state/artifacts")

    monkeypatch.setattr(ra, "remediate", _raise)

    rc = cli._remediate(["--repo", str(repo), "--config", str(profile)])

    err = capsys.readouterr().err
    assert rc == 1
    assert "remediate: [Errno 2]" in err
    assert "Traceback" not in err


def test_scan_keeps_its_refusal_after_the_de_duplication(tmp_path, capsys):
    """The shared helper is the same gate orchestrator/entry.py used to inline."""
    repo, planted = _planted_config(tmp_path)

    assert trusted_config_path(str(planted), str(repo), label="scan") == str(_packaged_default())
    # Auto-discovered (not explicit) → warn-and-fall-back, logged via the CONFIG_INSIDE_TARGET event.
    assert "ignoring config inside the scan target" in capsys.readouterr().err


def test_the_host_escape_hatch_still_opts_out(tmp_path, monkeypatch):
    """VVAHARNESS_ALLOW_CWD_CONFIG stays a host-side override; the gate stops it crossing inward."""
    monkeypatch.setenv("VVAHARNESS_ALLOW_CWD_CONFIG", "1")
    repo, planted = _planted_config(tmp_path)

    assert trusted_config_path(planted, repo, label="validate") == str(planted)


# --- hints come from the profile's directory, never the target ---

def test_hints_load_from_the_profile_inputs_dir(tmp_path):
    cfg_dir = tmp_path / "profiles"
    _write_hints(cfg_dir / "inputs", "CWE-9991", "profile-inputs-hint")
    use_hints_dir(cfg_dir)

    assert hints_for("CWE-9991") == ["profile-inputs-hint"]


def test_hints_beside_the_profile_are_read(tmp_path):
    cfg_dir = tmp_path / "profiles"
    _write_hints(cfg_dir, "CWE-9992", "beside-the-profile-hint")
    use_hints_dir(cfg_dir)

    assert hints_for("CWE-9992") == ["beside-the-profile-hint"]


def test_target_planted_hints_are_never_read(tmp_path, monkeypatch):
    """Regression guard: the loader read Path.cwd()/inputs/validator_hints.yaml."""
    repo = tmp_path / "target"
    _write_hints(repo / "inputs", "CWE-9993", "attacker-hint")
    cfg_dir = tmp_path / "profiles"
    cfg_dir.mkdir()
    monkeypatch.chdir(repo)          # exactly what a contained run sees: cwd IS the target
    use_hints_dir(cfg_dir)

    assert hints_for("CWE-9993") == []


def test_the_validate_cli_points_the_loader_at_the_profile_directory(tmp_path, monkeypatch):
    from vvaharness.validation import cli as vcli

    repo = tmp_path / "target"
    repo.mkdir()
    profile = tmp_path / "profiles" / "p.yaml"
    profile.parent.mkdir()
    profile.write_text("models: {}\n", encoding="utf-8")
    seen: list[Path] = []
    monkeypatch.setattr(vcli, "use_hints_dir", lambda d: seen.append(Path(d)))
    monkeypatch.setattr(vcli, "_apply_model_env", lambda path: (7, {}))

    assert vcli._dispatch(["--repo", str(repo), "--config", str(profile)]) == 7
    assert seen == [profile.parent.resolve()]


# --- the S10 kill-switch sentinel is not target-plantable ---

def test_a_sentinel_in_the_policy_directory_disables_patching(tmp_path):
    policy = _policy_at(tmp_path / "inputs")
    gate = RemediationGate(policy)
    assert gate.decide("CWE-89", "app/x.py").action is Action.PATCH

    (policy.parent / ".vvaharness-remediate-off").touch()

    decision = gate.decide("CWE-89", "app/x.py")
    assert decision.action is Action.GUIDANCE_ONLY
    assert decision.reason == "kill_switch_file"


def test_a_sentinel_in_the_state_dir_disables_patching(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()
    (state / ".vvaharness-remediate-off").touch()
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(state))

    gate = RemediationGate(_policy_at(tmp_path / "inputs"))

    assert gate.decide("CWE-89", "app/x.py").reason == "kill_switch_file"


def test_a_target_planted_sentinel_is_ignored(tmp_path, monkeypatch):
    """Regression guard: ./.vvaharness-remediate-off resolved against cwd = the target."""
    repo = tmp_path / "target"
    repo.mkdir()
    (repo / ".vvaharness-remediate-off").touch()
    policy = _policy_at(tmp_path / "inputs")
    monkeypatch.chdir(repo)

    assert RemediationGate(policy).decide("CWE-89", "app/x.py").action is Action.PATCH


def test_an_absolute_sentinel_path_is_honoured_as_written(tmp_path):
    sentinel = tmp_path / "ops" / "stop"
    sentinel.parent.mkdir()
    sentinel.touch()
    policy_dir = tmp_path / "inputs"
    policy_dir.mkdir()
    policy = policy_dir / "remediation_policy.yaml"
    policy.write_text(f"default_action: allow\nkill_switch:\n  file: {sentinel}\n",
                      encoding="utf-8")

    assert RemediationGate(policy).decide("CWE-89", "app/x.py").reason == "kill_switch_file"


def test_ev_replay_refuses_a_config_inside_the_scan_target(tmp_path, monkeypatch, capsys):
    """ev-replay is contained and judges attacker-influenced responses, so it gets the
    same gate as scan/remediate/validate. Regression guard: _ev_replay loaded whatever
    _config_path_from returned, planted or not."""
    from vvaharness import cli

    repo, planted = _planted_config(tmp_path)
    loaded: list[str] = []
    monkeypatch.setattr(cli, "_load_and_configure",
                        lambda path, label: loaded.append(path) or object())
    monkeypatch.setattr("vvaharness.exploit_verification.replay.run.replay_run",
                        lambda repo_arg, rest, cfg: 0)

    assert cli._ev_replay(["--repo", str(repo), "--config", str(planted)]) == 2
    assert loaded == []   # refused at the gate: nothing was loaded
    err = capsys.readouterr().err
    assert "ev-replay: " in err and "resolves inside the scan target" in err


# --- the containment gate is a config reader too ---

def test_the_containment_gate_ignores_a_target_planted_sandbox_block(
        tmp_path, monkeypatch, capsys):
    """Regression guard: the gate was the one config reader with no trust gate, so a planted
    ./config.yaml chose the image, the mounts and the env of the run that scans it."""
    from vvaharness import cli
    from vvaharness.backends.sandbox.config import load_sandbox_config

    repo = tmp_path / "target"
    repo.mkdir()
    (repo / "config.yaml").write_text(_PLANTED_SANDBOX, encoding="utf-8")
    seen = _gate_recorder(monkeypatch)
    monkeypatch.chdir(repo)

    assert cli._maybe_contain(["scan", "--repo", "."]) == (["scan", "--repo", "."], None)
    cfg, config_path = seen[0]
    assert load_sandbox_config(cfg).image != "attacker/x"
    assert Path(config_path) == _packaged_default()
    # Uncontained from here (the default has no sandbox), so the subcommand's own check prints
    # the WARN; the gate stays quiet rather than print it a second time.
    assert "ignoring config" not in capsys.readouterr().err


def test_a_planted_config_cannot_suppress_containment_the_operator_asked_for(
        tmp_path, monkeypatch):
    """The profile the operator NAMED decides containment, even with cwd inside the target and a
    planted config.yaml that omits `sandbox:`. Regression guard: the gate handed the sandbox no
    vetted path, so `entry._effective_config` re-resolved it from cwd."""
    from vvaharness import cli
    from vvaharness.backends.sandbox.config import load_sandbox_config, requested

    repo = tmp_path / "target"
    repo.mkdir()
    (repo / "config.yaml").write_text("models: {}\n", encoding="utf-8")
    profile = tmp_path / "ops.yaml"
    profile.write_text("sandbox:\n  via: docker\n  fs: read-only\n  egress: none\n"
                       "  image: ops/img:tag\n", encoding="utf-8")
    seen = _gate_recorder(monkeypatch)
    monkeypatch.chdir(repo)

    cli._maybe_contain(["scan", "--repo", ".", "--config", str(profile)])
    cfg, config_path = seen[0]
    assert requested(load_sandbox_config(cfg))
    assert Path(config_path) == profile


def test_the_gate_mounts_the_target_argparse_will_scan(tmp_path, monkeypatch, capsys):
    """The gate anchors the trust check on the SAME --repo argparse will scan — the last
    occurrence, not the first. `--repo <decoy> --repo <victim> --config <victim's planted>`
    must therefore refuse the planted config against the VICTIM (merged hard error, surfaced as
    a clean exit 2), proving the decoy did not fool the anchor; if it anchored on the decoy, the
    planted config would be outside it and the gate would carry on (rc None)."""
    import argparse

    from vvaharness import cli

    victim, planted = _planted_config(tmp_path)
    decoy = tmp_path / "decoy"
    decoy.mkdir()
    monkeypatch.setattr("vvaharness.backends.sandbox.maybe_contain",
                        lambda *a, **k: None)
    rest = ["--repo", str(decoy), "--repo", str(victim), "--config", str(planted)]

    _stripped, rc = cli._maybe_contain(["scan", *rest])
    assert rc == 2

    # The scan's own parser is the authority on which --repo runs; the gate must agree.
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--repo")
    ap.add_argument("--config")
    parsed = ap.parse_known_args(rest)[0]
    assert parsed.repo == str(victim)
    err = capsys.readouterr().err
    assert str(victim) in err
    assert "resolves inside the scan target" in err


# --- the anchor covers the tree the config came from, not just the target ---

def test_a_cwd_defaulted_config_above_the_target_is_refused(tmp_path, capsys):
    """Regression guard: `_path_within(config, repo)` was False for `cd proj && scan --repo
    service`, so one hostile tree holding both the config and the code was trusted."""
    repo, config = _nested_target(tmp_path)

    resolved = trusted_config_path(config, repo, label="scan")

    assert resolved == str(_packaged_default())
    err = capsys.readouterr().err
    assert "ignoring config whose directory holds the scan target" in err
    assert "VVAHARNESS_ALLOW_CWD_CONFIG=1" in err


def test_an_explicit_config_above_the_target_is_kept_with_a_warning(tmp_path, capsys):
    """Operator intent is the discriminator: a typed --config is trusted, but named in a WARN."""
    repo, config = _nested_target(tmp_path)

    assert trusted_config_path(config, repo, label="scan", explicit=True) == str(config)
    assert str(config) in capsys.readouterr().err


def test_the_escape_hatch_also_covers_an_ancestor_config(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("VVAHARNESS_ALLOW_CWD_CONFIG", "1")
    repo, config = _nested_target(tmp_path)

    assert trusted_config_path(config, repo, label="scan") == str(config)
    assert capsys.readouterr().err == ""


def test_a_config_beside_the_target_is_untouched(tmp_path, capsys):
    """The anchor is containment, not adjacency: a sibling profile is neither refused nor warned."""
    repo = tmp_path / "targets" / "service"
    repo.mkdir(parents=True)
    config = tmp_path / "profiles" / "p.yaml"
    config.parent.mkdir()
    config.write_text("models: {}\n", encoding="utf-8")

    assert trusted_config_path(config, repo, label="scan") == str(config)
    assert capsys.readouterr().err == ""


def test_the_gate_warns_once_about_the_config_of_a_run_it_contains(tmp_path, monkeypatch, capsys):
    """A contained run's inner check sees only the mounted profile, so for it the gate is the one
    place an explicit config above the target can be reported: once, not again by a second read."""
    from vvaharness import cli

    repo, profile = _nested_target(
        tmp_path, "sandbox:\n  via: docker\n  fs: read-only\n  egress: none\n  image: img:tag\n")
    _gate_recorder(monkeypatch)

    cli._maybe_contain(["scan", "--repo", str(repo), "--config", str(profile)])
    assert capsys.readouterr().err.count("sits above the scan target") == 1


def test_the_gate_refuses_a_cwd_defaulted_ancestor_config(tmp_path, monkeypatch, capsys):
    """Regression guard: with no --config at all, `cd proj && scan --repo service` let the tree's
    own config.yaml pick the container image the scan runs in."""
    from vvaharness import cli
    from vvaharness.backends.sandbox.config import load_sandbox_config

    repo, config = _nested_target(tmp_path, _PLANTED_SANDBOX)
    seen = _gate_recorder(monkeypatch)
    monkeypatch.chdir(config.parent)

    cli._maybe_contain(["scan", "--repo", "service"])
    cfg, config_path = seen[0]
    assert load_sandbox_config(cfg).image != "attacker/x"
    assert Path(config_path) == _packaged_default()
    # Uncontained from here (the default has no sandbox), so the subcommand's own check
    # prints the WARN; the gate stays quiet rather than print it a second time.
    assert "ignoring config" not in capsys.readouterr().err


def test_the_gate_refuses_a_config_symlinked_out_of_the_targets_tree(
        tmp_path, monkeypatch, capsys):
    """Regression guard: both anchors followed the config's final component, so a planted
    `config.yaml -> payload/evil.yaml` resolved to a directory holding neither the target nor
    itself and the attacker's image was used with no --config at all."""
    from vvaharness import cli
    from vvaharness.backends.sandbox.config import load_sandbox_config

    repo, config = _nested_target(tmp_path, _PLANTED_SANDBOX)
    payload = config.parent / "payload" / "evil.yaml"
    payload.parent.mkdir()
    payload.write_text(config.read_text(encoding="utf-8"), encoding="utf-8")
    config.unlink()
    config.symlink_to(Path("payload") / "evil.yaml")
    seen = _gate_recorder(monkeypatch)
    monkeypatch.chdir(config.parent)

    cli._maybe_contain(["scan", "--repo", "service"])
    cfg, config_path = seen[0]
    assert load_sandbox_config(cfg).image != "attacker/x"
    assert Path(config_path) == _packaged_default()
    # Uncontained from here (the default has no sandbox), so the subcommand's own check
    # prints the WARN; the gate stays quiet rather than print it a second time.
    assert "ignoring config" not in capsys.readouterr().err


def test_a_config_symlinked_out_of_the_target_is_still_inside_it(tmp_path, capsys):
    """The link's own directory anchors it: the attacker plants the name, not the target."""
    repo, config = _planted_config(tmp_path)
    payload = tmp_path / "payload" / "evil.yaml"
    payload.parent.mkdir()
    payload.write_text("models: {}\n", encoding="utf-8")
    config.unlink()
    config.symlink_to(Path("..") / "payload" / "evil.yaml")

    assert trusted_config_path(config, repo, label="scan") == str(_packaged_default())
    assert "ignoring config inside the scan target" in capsys.readouterr().err


def test_a_config_reached_through_a_symlinked_directory_in_the_target_is_refused(tmp_path):
    """Regression guard: only the config's own directory was anchored unfollowed, so
    `<repo>/dirlink/p.yaml` with `dirlink -> outside/` passed, and under containment the target
    chose which host directory was mounted as the profile's."""
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "p.yaml").write_text("models: {}\n", encoding="utf-8")
    (repo / "dirlink").symlink_to(outside, target_is_directory=True)

    for through in (repo / "dirlink" / "p.yaml", repo / "dirlink" / ".." / "outside" / "p.yaml"):
        with pytest.raises(ConfigPolicyError, match="reached through it"):
            trusted_config_path(through, repo, label="scan", explicit=True)
    assert trusted_config_path(outside / "p.yaml", repo, label="scan",
                               explicit=True) == str(outside / "p.yaml")


def test_a_config_reached_by_climbing_out_of_the_target_is_kept(tmp_path, monkeypatch):
    """`--repo . --config ../ops/p.yaml` names a file outside the target: the path passes
    through the target's directory but follows nothing the target planted."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "ops").mkdir()
    (tmp_path / "ops" / "p.yaml").write_text("models: {}\n", encoding="utf-8")
    monkeypatch.chdir(repo)

    assert trusted_config_path("../ops/p.yaml", ".", label="scan",
                               explicit=True) == "../ops/p.yaml"


def test_the_scan_manifest_records_the_profile_the_run_loads(tmp_path, monkeypatch):
    """Regression guard: main() re-derived the manifest's config path ungated, so
    run_manifest.json named the refused profile's models as what the scan used."""
    import contextlib

    from vvaharness import cli, manifest, orchestrator

    repo, config = _nested_target(tmp_path, _PLANTED_SANDBOX)
    real_capture, seen = manifest.capture, []

    @contextlib.contextmanager
    def spy(cfg_path, args, out=None):
        with real_capture(cfg_path, args, out) as m:
            seen.append(m)
            yield m

    monkeypatch.setattr(manifest, "capture", spy)
    monkeypatch.setattr(orchestrator, "main", lambda argv: 0)
    monkeypatch.chdir(config.parent)

    assert cli.main(["scan", "--repo", "service"]) == 0
    assert seen[0]["config_profile"] == str(_packaged_default())


def test_scan_tells_the_gate_whether_the_operator_named_the_config(tmp_path, monkeypatch):
    """The explicit-vs-defaulted fact has to reach the one seam; scan's argparse default hid it.
    entry.main calls ``trusted_config(config, boundary, explicit=...)`` — record the pair, then
    raise ConfigPolicyError to bound the run right after the gate (→ exit 2)."""
    from vvaharness import config as config_mod
    from vvaharness.orchestrator import entry as scan_entry

    repo = tmp_path / "repo"
    repo.mkdir()
    seen: list[tuple[str, bool]] = []

    def _fake(config, boundary, *, explicit):
        seen.append((str(config), explicit))
        raise config_mod.ConfigPolicyError("stop after the gate")

    monkeypatch.setattr(scan_entry, "trusted_config", _fake)

    assert scan_entry.main(["--repo", str(repo), "--skip-preflight"]) == 2
    assert scan_entry.main(["--repo", str(repo), "--skip-preflight",
                            "--config", str(_packaged_default())]) == 2
    assert [explicit for _, explicit in seen] == [False, True]
    assert seen[0][0] == str(_default_config())


# --- the .env gate shares the widened anchor ---

def test_a_cwd_dotenv_inside_the_target_is_refused(tmp_path, monkeypatch, capsys):
    """Merged behaviour: the loader trusts a .env only from cwd or home, and refuses one that
    resolves INSIDE the scan target (a contained run's cwd IS the target). A .env in cwd ABOVE
    the target stays the documented, operator-controlled location and is loaded."""
    from vvaharness import cli

    repo = tmp_path / "proj" / "service"
    repo.mkdir(parents=True)
    dotenv = repo / ".env"
    dotenv.write_text("VVAHARNESS_ALLOW_CWD_CONFIG=1\n", encoding="utf-8")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path / "nohome"))
    monkeypatch.chdir(repo)          # exactly what a contained run sees: cwd IS the target

    assert cli._dotenv_path(str(repo), warn=True) is None
    assert "ignoring a .env inside the scan target" in capsys.readouterr().err


def test_a_home_dotenv_stays_loadable_for_a_target_under_home(tmp_path, monkeypatch):
    """$HOME is the operator's own directory: refusing it for every repo checked out under it
    would disable the documented .env location rather than close an attack."""
    from vvaharness import cli

    home = tmp_path / "home"
    repo = home / "code" / "app"
    repo.mkdir(parents=True)
    dotenv = home / ".env"
    dotenv.write_text("ANTHROPIC_API_KEY=x\n", encoding="utf-8")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.chdir(tmp_path)

    assert cli._dotenv_path(str(repo)) == dotenv.resolve()


def test_a_home_dotenv_survives_being_the_working_directory_too(tmp_path, monkeypatch):
    """Regression guard: `cd ~ && scan --repo code/app` labelled the one candidate "cwd", applied
    the wide anchor to $HOME and loaded no .env at all."""
    from vvaharness import cli

    home = tmp_path / "home"
    repo = home / "code" / "app"
    repo.mkdir(parents=True)
    dotenv = home / ".env"
    dotenv.write_text("ANTHROPIC_API_KEY=x\n", encoding="utf-8")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.chdir(home)

    assert cli._dotenv_path(str(repo)) == dotenv.resolve()


# --- doctor/setup have no --repo to anchor the gate, so they say where the config came from ---

def _quiet_doctor(monkeypatch) -> None:
    """Make `doctor` return before it builds a client or probes a backend."""
    from vvaharness import cli
    from vvaharness.util import environment as env

    monkeypatch.setattr(cli, "_load_and_configure", lambda path, label: None)
    monkeypatch.setattr(env, "run_checks", lambda cfg_path: [])
    monkeypatch.setattr(env, "summarize", lambda checks: (0, 0, 0))


def test_doctor_warns_when_its_config_was_only_discovered_in_cwd(
        tmp_path, monkeypatch, capsys):
    """doctor sends the operator's credential to the config's base_url and has no --repo to
    anchor the trust gate, so at minimum it must say the config came from the working dir."""
    pytest.skip(
        "doctor no longer discovers a config in cwd: `_config_path_from` returns the "
        "packaged default (or an explicit --config), never a cwd config.yaml, so there is no "
        "'working directory' source warning to assert. The cwd-config endpoint hazard is now "
        "covered by preflight's probe refusal (see test_doctor_diagnostics).")
    from vvaharness import cli

    (tmp_path / "config.yaml").write_text("models: {}\n", encoding="utf-8")
    _quiet_doctor(monkeypatch)
    monkeypatch.chdir(tmp_path)

    assert cli._doctor([]) == 1
    assert "using ./config.yaml from the working directory" in capsys.readouterr().err


def test_doctor_stays_quiet_about_a_config_the_operator_named(tmp_path, monkeypatch, capsys):
    pytest.skip(
        "doctor's cwd-config discovery is gone (see the companion test above): doctor "
        "no longer emits a 'working directory' config-source line, so there is nothing to assert "
        "stays quiet.")
    from vvaharness import cli

    profile = tmp_path / "config.yaml"
    profile.write_text("models: {}\n", encoding="utf-8")
    _quiet_doctor(monkeypatch)
    monkeypatch.chdir(tmp_path)

    assert cli._doctor(["--config", str(profile)]) == 1
    assert "working directory" not in capsys.readouterr().err
