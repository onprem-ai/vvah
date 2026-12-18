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

"""Regression tests for the --config trust gate (config sourced from inside the
scan target is attacker-influenced input and must be refused).

Covers vvaharness.orchestrator.config_paths.trusted_config() directly, plus every
call site that must share its behaviour: scan (--repo, or the local --repo-file
entries and the directories staged under --workspace), the manifest capture
pre-check, remediate, ev-replay, validate/s11, and the Python remediate() API.
An explicitly-supplied --config inside the target is a hard ConfigPolicyError
(exit 2); an auto-detected ./config.yaml warns and falls back to the packaged
default, unchanged from the original gate."""
from unittest.mock import patch

import pytest

from vvaharness import cli
from vvaharness.config import ConfigPolicyError
from vvaharness.orchestrator import entry, trusted_config
from vvaharness.orchestrator.config_paths import _packaged_default
from vvaharness.util.events import Event


@pytest.fixture(autouse=True)
def _clean_allow_cwd_config(monkeypatch):
    monkeypatch.delenv("VVAHARNESS_ALLOW_CWD_CONFIG", raising=False)


# --------------------------------------------------------------------------- #
# trusted_config() — the shared gate
# --------------------------------------------------------------------------- #
def test_trusted_config_passthrough_when_no_boundary():
    assert trusted_config("/anywhere/config.yaml", None, explicit=True) == \
        "/anywhere/config.yaml"


def test_trusted_config_passthrough_when_outside_boundary(tmp_path):
    # A TRUE sibling: cfg's directory neither sits inside the repo nor contains it, so it is
    # neither the "inside the target" nor the "above the target" case — it passes through.
    repo = tmp_path / "work" / "repo"
    repo.mkdir(parents=True)
    cfg = tmp_path / "profiles" / "config.yaml"
    cfg.parent.mkdir()
    assert trusted_config(str(cfg), repo, explicit=True) == str(cfg)
    assert trusted_config(str(cfg), repo, explicit=False) == str(cfg)


def test_trusted_config_above_the_target_is_refused_unless_explicit(tmp_path, capsys):
    # A config whose directory CONTAINS the repo (a hostile clone holds both the config and the
    # code): auto-discovered -> refused (fallback to default); explicit -> kept with a warning.
    repo = tmp_path / "repo"
    repo.mkdir()
    cfg = tmp_path / "config.yaml"
    assert trusted_config(str(cfg), repo, explicit=False) == str(_packaged_default())
    assert "holds the scan target" in capsys.readouterr().err
    assert trusted_config(str(cfg), repo, explicit=True) == str(cfg)
    assert "sits above the scan target" in capsys.readouterr().err


def test_trusted_config_explicit_inside_boundary_raises(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    cfg = repo / "config.yaml"
    with pytest.raises(ConfigPolicyError, match="resolves inside the scan target"):
        trusted_config(str(cfg), repo, explicit=True)


def test_trusted_config_auto_inside_boundary_warns_and_falls_back(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    cfg = repo / "config.yaml"

    result = trusted_config(str(cfg), repo, explicit=False)

    assert result == str(_packaged_default())
    assert "ignoring config inside the scan target" in capsys.readouterr().err


def test_trusted_config_quiet_suppresses_warn(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    cfg = repo / "config.yaml"

    result = trusted_config(str(cfg), repo, explicit=False, quiet=True)

    assert result == str(_packaged_default())
    assert capsys.readouterr().err == ""


def test_trusted_config_quiet_is_irrelevant_to_the_explicit_hard_error(tmp_path):
    # quiet only silences the WARN print; the explicit case never warns at all.
    repo = tmp_path / "repo"
    repo.mkdir()
    cfg = repo / "config.yaml"
    with pytest.raises(ConfigPolicyError):
        trusted_config(str(cfg), repo, explicit=True, quiet=True)


def test_trusted_config_allow_cwd_config_bypasses_explicit_hard_error(
        monkeypatch, tmp_path):
    monkeypatch.setenv("VVAHARNESS_ALLOW_CWD_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    cfg = repo / "config.yaml"

    assert trusted_config(str(cfg), repo, explicit=True) == str(cfg)


def test_trusted_config_allow_cwd_config_bypasses_auto_warn(
        monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("VVAHARNESS_ALLOW_CWD_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    cfg = repo / "config.yaml"

    assert trusted_config(str(cfg), repo, explicit=False) == str(cfg)
    assert capsys.readouterr().err == ""


# --------------------------------------------------------------------------- #
# scan (entry.main) — boundaries: --repo, or the local --repo-file entries plus the staged directories
# --------------------------------------------------------------------------- #
def test_scan_explicit_config_inside_repo_is_hard_error(tmp_path, capsys):
    repo = tmp_path / "target"
    repo.mkdir()
    cfg = repo / "config.yaml"
    cfg.write_text("models: {}\n", encoding="utf-8")

    rc = entry.main(["--repo", str(repo), "--config", str(cfg)])

    assert rc == 2
    err = capsys.readouterr().err
    assert "ERROR" in err
    assert "resolves inside the scan target" in err
    assert "WARN" not in err


def test_scan_auto_default_inside_repo_warns_and_continues(
        monkeypatch, tmp_path, capsys):
    """No --config given and cwd is the scan target: the auto-detected
    ./config.yaml is refused with a WARN (not a hard error), and the scan
    proceeds past the gate on the packaged default — proven by reaching (and
    failing at) the stubbed backend check well after the gate runs."""
    from vvaharness.orchestrator import entry as entry_mod
    repo = tmp_path / "target"
    repo.mkdir()
    (repo / "config.yaml").write_text("models: {}\n", encoding="utf-8")
    monkeypatch.chdir(repo)
    monkeypatch.setattr(entry_mod, "check_backends",
                        lambda cfg, skip_roles=(): False)

    rc = entry.main(["--repo", str(repo)])

    err = capsys.readouterr().err
    assert "ignoring config inside the scan target" in err
    assert "ERROR" not in err
    assert rc == 1  # from the stubbed check_backends — proves the gate did not hard-fail


@pytest.mark.parametrize("explicit", [False, True])
def test_scan_repo_file_batch_mode_leaves_cwd_config_alone(
        monkeypatch, tmp_path, capsys, explicit):
    """Batch targets are the local manifest entries and the workspace directories
    the manifest rows stage into. The operator's cwd is neither unless the
    manifest lists it, even when --workspace is its parent, so its own
    ./config.yaml and .env — auto-detected or passed explicitly — are used
    as-is, with no WARN. The 300-character manifest row pins that a staging name
    too long to stat adds no target and raises no OSError in scan_boundaries."""
    from vvaharness import config as config_mod
    from vvaharness.orchestrator.batch import scan_boundaries
    workdir = tmp_path / "work"
    workdir.mkdir()
    sibling = tmp_path / "sibling"
    sibling.mkdir()
    cfg = workdir / "config.yaml"
    cfg.write_text("models: {}\n", encoding="utf-8")
    env = workdir / ".env"
    env.write_text("X=1\n", encoding="utf-8")
    manifest = tmp_path / "repos.txt"
    manifest.write_text(f"1,sibling,{sibling}\n2,{'n' * 300},https://example.invalid/r.git\n",
                        encoding="utf-8")
    monkeypatch.chdir(workdir)
    loaded = []

    def _load(path, *a, **kw):
        loaded.append(path)
        raise ConfigPolicyError("stop after the gate")
    monkeypatch.setattr(config_mod, "load", _load)

    argv = ["--repo-file", str(manifest), "--workspace", str(tmp_path)]
    if explicit:
        argv += ["--config", str(cfg)]
    rc = entry.main(argv)

    assert rc == 2  # from the stubbed load, i.e. past the gate
    assert [str(p) for p in loaded] == [str(cfg)]
    err = capsys.readouterr().err
    assert "WARN" not in err
    assert "resolves inside the scan target" not in err
    assert cli._dotenv_selection(scan_boundaries(None, str(manifest), str(tmp_path)))[0] == env.resolve()


def test_scan_repo_file_refuses_cwd_config_inside_a_listed_target(monkeypatch, tmp_path, capsys):
    from vvaharness import config as config_mod
    target = tmp_path / "target"
    target.mkdir()
    (target / "config.yaml").write_text("models: {}\n", encoding="utf-8")
    manifest = tmp_path / "repos.txt"
    manifest.write_text(f"1,target,{target}\n", encoding="utf-8")
    monkeypatch.chdir(target)
    loaded = []

    def _load(path, *a, **kw):
        loaded.append(str(path))
        raise ConfigPolicyError("stop after the gate")
    monkeypatch.setattr(config_mod, "load", _load)

    assert entry.main(["--repo-file", str(manifest)]) == 2
    assert loaded == [str(_packaged_default())]
    assert Event.CONFIG_INSIDE_TARGET.value in capsys.readouterr().err


def test_scan_repo_file_with_an_overlong_name_exits_2(tmp_path, capsys):
    assert entry.main(["--repo-file", str(tmp_path / ("a" * 300))]) == 2
    assert Event.REPO_FILE_NOT_A_FILE.value in capsys.readouterr().err


# --------------------------------------------------------------------------- #
# cli.main() — the manifest capture pre-check must not diverge from the scan,
# and must not record (or parse) a config the scan actually refused.
# --------------------------------------------------------------------------- #
def test_main_manifest_precheck_hard_errors_before_scan_runs(
        monkeypatch, tmp_path, capsys):
    from vvaharness import orchestrator
    repo = tmp_path / "target"
    repo.mkdir()
    cfg = repo / "config.yaml"
    cfg.write_text("models: {}\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        orchestrator, "main",
        lambda args: pytest.fail(
            "orchestrator.main must not run after a hard config refusal"))

    rc = cli.main(["scan", "--repo", str(repo), "--config", str(cfg)])

    assert rc == 2
    assert "resolves inside the scan target" in capsys.readouterr().err
    assert not list(tmp_path.glob("run_manifest_*.json"))


def test_main_prints_single_warn_not_doubled_for_auto_fallback(
        monkeypatch, tmp_path, capsys):
    """The manifest pre-check resolves the same auto-fallback quietly; only the
    real gate inside orchestrator.main (stubbed here) should print the WARN a
    human sees, so it must not appear twice."""
    from vvaharness import orchestrator
    repo = tmp_path / "target"
    repo.mkdir()
    (repo / "config.yaml").write_text("models: {}\n", encoding="utf-8")
    monkeypatch.chdir(repo)
    monkeypatch.setattr(orchestrator, "main", lambda args: 0)

    rc = cli.main(["scan", "--repo", str(repo)])

    assert rc == 0
    err = capsys.readouterr().err
    assert err.count("WARN: ignoring config inside the scan target") == 0


# --------------------------------------------------------------------------- #
# remediate / ev-replay
# --------------------------------------------------------------------------- #
def test_remediate_explicit_config_inside_repo_is_hard_error(tmp_path, capsys):
    repo = tmp_path / "target"
    repo.mkdir()
    cfg = repo / "config.yaml"
    cfg.write_text("models: {}\n", encoding="utf-8")

    rc = cli._remediate(["--repo", str(repo), "--config", str(cfg)])

    assert rc == 2
    err = capsys.readouterr().err
    assert "remediate:" in err
    assert "resolves inside the scan target" in err


def test_ev_replay_explicit_config_inside_repo_is_hard_error(tmp_path, capsys):
    repo = tmp_path / "target"
    repo.mkdir()
    cfg = repo / "config.yaml"
    cfg.write_text("models: {}\n", encoding="utf-8")

    rc = cli._ev_replay(["--repo", str(repo), "--config", str(cfg)])

    assert rc == 2
    err = capsys.readouterr().err
    assert "ev-replay:" in err
    assert "resolves inside the scan target" in err


def test_remediate_auto_default_outside_repo_is_unaffected(tmp_path, capsys):
    # Sanity: a --repo with no --config at all must not be gated (the packaged
    # default never resolves inside an arbitrary tmp_path repo).
    repo = tmp_path / "target"
    repo.mkdir()

    cli._remediate(["--repo", str(repo)])

    # Reaches _load_and_configure and fails later (no models.remediate role in
    # the packaged default profile isn't the point here) — it must NOT be rc==2
    # for a trust-gate reason.
    assert "resolves inside the scan target" not in capsys.readouterr().err


# --------------------------------------------------------------------------- #
# validate / s11
# --------------------------------------------------------------------------- #
def test_validate_explicit_config_inside_repo_is_hard_error(tmp_path, capsys):
    from vvaharness.validation.cli import _dispatch
    repo = tmp_path / "target"
    repo.mkdir()
    cfg = repo / "config.yaml"
    cfg.write_text("models: {}\n", encoding="utf-8")

    with patch("vvaharness.validation.cli._apply_model_env") as apply_env:
        rc = _dispatch(["--repo", str(repo), "--config", str(cfg), "--all"])

    # The gate must fire before the untrusted config is ever loaded/parsed.
    apply_env.assert_not_called()
    assert rc == 2
    err = capsys.readouterr().err
    assert "validate:" in err
    assert "resolves inside the scan target" in err


def test_validate_local_repo_outside_target_passes_gate(tmp_path, capsys):
    from vvaharness.validation.cli import _dispatch
    repo = tmp_path / "target"
    repo.mkdir()

    with patch("vvaharness.validation.cli._apply_model_env",
              return_value=(0, {})) as apply_env, \
        patch("vvaharness.validation.cli.load_config"), \
        patch("vvaharness.validation.cli.run_validation") as run_validation:
        from vvaharness.validation.cli._run import ValidationRunResult
        from vvaharness.validation.models import RunMetadata
        run_validation.return_value = ValidationRunResult(
            exit_code=0, verdicts=(), metadata=RunMetadata())

        rc = _dispatch(["--repo", str(repo), "--all"])

    apply_env.assert_called_once()
    assert rc == 0
    assert "resolves inside the scan target" not in capsys.readouterr().err


# --------------------------------------------------------------------------- #
# Python API: vvaharness.api.remediate, re-exported as vvaharness.sdk.remediate
# --------------------------------------------------------------------------- #
def test_api_remediate_auto_config_inside_repo_falls_back(monkeypatch, tmp_path, capsys):
    from vvaharness import api
    from vvaharness import config as config_mod
    from vvaharness.models import Finding

    class _Loaded(Exception):
        pass

    loaded = []

    def _load(path):
        loaded.append(path)
        raise _Loaded

    repo = tmp_path / "target"
    repo.mkdir()
    (repo / "config.yaml").write_text("models: {}\n", encoding="utf-8")
    monkeypatch.chdir(repo)
    monkeypatch.setattr(config_mod, "load", _load)

    with pytest.raises(_Loaded):  # stops before remediate() touches the repo
        api.remediate(Finding(title="t", file="a.py", line_start=1, vuln_class="injection"),
                      repo=repo)

    assert loaded == [str(_packaged_default())]
    assert "ignoring config inside the scan target" in capsys.readouterr().err


def test_refusal_warnings_strip_terminal_controls_from_the_path(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    cfg = tmp_path / "con\x1b[2Jfig.yaml"
    trusted_config(str(cfg), repo, explicit=False)
    trusted_config(str(cfg), repo, explicit=True)
    err = capsys.readouterr().err
    assert "holds the scan target" in err and "sits above the scan target" in err
    assert "\x1b" not in err
