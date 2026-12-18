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

"""Unit tests for vvaharness.cli helpers: _config_path_from, _check_python,
_load_dotenv. Fully offline/deterministic — importlib.metadata and dotenv are
monkeypatched; no network, no real subprocess, no LLM calls."""

import importlib.metadata as ilm
import io
import os
import subprocess
import sys

import pytest

from vvaharness import cli
from vvaharness import __version__
from vvaharness.orchestrator import _default_config, entry
from vvaharness.orchestrator.config_paths import _packaged_default
from vvaharness.util import console
from vvaharness.util.events import Event


@pytest.fixture(autouse=True)
def _stub_dotenv(monkeypatch, tmp_path):
    """Keep CLI tests from loading the developer's real home ``.env``."""
    import dotenv

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *a, **k: False)


# --------------------------------------------------------------------------- #
# _config_path_from
# --------------------------------------------------------------------------- #
def test_config_path_from_default_when_absent():
    # No --config anywhere => packaged/default config path.
    expected = str(_default_config())
    assert cli._config_path_from([]) == expected
    assert cli._config_path_from(["--repo", "/tmp/x", "scan"]) == expected


def test_config_path_from_split_form():
    assert cli._config_path_from(["--config", "/etc/foo.yaml"]) == "/etc/foo.yaml"


def test_config_path_from_joined_form():
    assert cli._config_path_from(["--config=/etc/bar.yaml"]) == "/etc/bar.yaml"


def test_config_path_from_last_wins_split():
    # Repeated flag: last occurrence wins, matching argparse.
    rest = ["--config", "/first.yaml", "--config", "/second.yaml"]
    assert cli._config_path_from(rest) == "/second.yaml"


def test_config_path_from_last_wins_mixed_forms():
    rest = ["--config=/a.yaml", "--repo", "/code", "--config", "/b.yaml"]
    assert cli._config_path_from(rest) == "/b.yaml"


def test_config_path_from_joined_wins_when_last():
    rest = ["--config", "/a.yaml", "--config=/c.yaml"]
    assert cli._config_path_from(rest) == "/c.yaml"


def test_config_path_from_dangling_flag_falls_back():
    # `--config` with no following value (i+1 out of range) is ignored,
    # so the default is returned rather than raising.
    assert cli._config_path_from(["--config"]) == str(_default_config())


def test_config_path_from_empty_string_value_is_honoured():
    # An explicit empty value is `not None`, so it is returned verbatim
    # (the function distinguishes "absent" from "empty").
    assert cli._config_path_from(["--config", ""]) == ""


# --------------------------------------------------------------------------- #
# _config_path_from_explicit / _trust_boundaries
# --------------------------------------------------------------------------- #
def test_config_path_from_explicit_true_when_given():
    assert cli._config_path_from_explicit(["--config", "/etc/foo.yaml"]) == \
        ("/etc/foo.yaml", True)


def test_config_path_from_explicit_false_when_absent():
    assert cli._config_path_from_explicit([]) == (str(_default_config()), False)


def test_config_path_from_explicit_false_on_dangling_flag():
    # Matches _config_path_from's existing behaviour: a dangling --config with
    # no value is treated as absent, not explicit.
    assert cli._config_path_from_explicit(["--config"]) == \
        (str(_default_config()), False)


def test_trust_boundaries_uses_repo_when_given():
    assert cli._trust_boundaries(["--repo", "/x", "--config", "/c.yaml"]) == ("/x",)


def test_trust_boundaries_empty_for_an_unreadable_manifest_with_nothing_staged(
        monkeypatch, tmp_path):
    """A manifest that cannot be read adds no target, and the default workspace
    under tmp has no staged directories."""
    monkeypatch.chdir(tmp_path)
    assert cli._trust_boundaries(["--repo-file", "/list.txt"]) == ()


def test_trust_boundaries_empty_when_neither_flag_present():
    assert cli._trust_boundaries(["--config", "/x.yaml"]) == ()


# _doctor — config existence guard

def test_doctor_missing_config_returns_nonzero_without_raising(capsys):
    rc = cli._doctor(["--config", "/no/such/config-does-not-exist.yaml"])
    assert rc != 0
    assert "config not found" in capsys.readouterr().err


@pytest.mark.parametrize("content", ["models: [", "- item\n", "scalar\n"])
def test_doctor_bad_config_returns_2_before_checks(tmp_path, monkeypatch, capsys, content):
    from vvaharness.util import environment as env

    config = tmp_path / "bad.yaml"
    config.write_text(content, encoding="utf-8")
    monkeypatch.setattr(env, "run_checks", lambda *args: pytest.fail("must not probe"))
    assert cli._doctor(["--config", str(config)]) == 2
    assert "Traceback" not in capsys.readouterr().err


@pytest.mark.parametrize("content", [None, "models: [", "- item\n", "scalar\n"])
def test_scan_bad_config_has_no_manifest_or_backend_work(tmp_path, monkeypatch, capsys, content):
    from vvaharness import manifest, orchestrator

    target = tmp_path / "target"
    target.mkdir()
    config = tmp_path / "broken.yaml"
    if content is not None:
        config.write_text(content, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(manifest, "capture",
                        lambda *args, **kwargs: pytest.fail("no manifest for config refusal"))
    monkeypatch.setattr(orchestrator, "main",
                        lambda *args: pytest.fail("no backend work for config refusal"))
    assert cli.main(["scan", "--repo", str(target), "--config", str(config)]) == 2
    error = capsys.readouterr().err
    assert "Traceback" not in error
    assert "[manifest]" not in error
    assert not list(tmp_path.glob("run_manifest_*.json"))


def test_scan_help_does_not_validate_config(tmp_path, monkeypatch):
    from vvaharness import config

    monkeypatch.setattr(config, "read_primary", lambda *args: pytest.fail("help must not read config"))
    assert cli.main(["scan", "--help", "--config", str(tmp_path / "missing.yaml")]) == 0


def test_the_first_separator_is_dropped_before_the_command_reads_help(capsys):
    """The containment gate reads `scan -- --help` as a help request because the parser drops
    the first bare `--` before dispatch; pin that, or the gate would skip containment for a run."""
    assert cli.main(["scan", "--no-sandbox", "--", "--help"]) == 0
    assert capsys.readouterr().out.startswith("usage: vvaharness scan")


@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_remediate_help_prints_usage_and_does_not_dispatch(flag, capsys, monkeypatch):
    """`remediate` had no help of its own: `--help` fell through to the real
    pipeline, which found a scan, loaded findings and started spending real
    model calls (and, in the default fix mode, could edit source) instead of
    printing usage and exiting -- the same class of bug already fixed for
    doctor, estimate and ev-replay."""
    import vvaharness.remediation_agent as remediation_agent_pkg

    monkeypatch.setattr(
        remediation_agent_pkg, "remediate",
        lambda *a, **k: pytest.fail("--help must not reach the remediation pipeline"))
    assert cli._remediate(["--repo", "/nonexistent", "--mode", "fix", flag]) == 0
    out = capsys.readouterr().out
    assert "usage: vvaharness remediate" in out
    assert "--mode fix|report-only" in out


def test_doctor_reconciles_tls_warning_when_probe_succeeds(monkeypatch, capsys):
    """tls_check() only ever sees Python's own trust store (or
    NODE_EXTRA_CA_CERTS) — it cannot see a CA a via:cli Node subprocess
    trusts through the OS's own certificate store (e.g. a corporate root
    installed via macOS Keychain/MDM). A successful live probe, which
    actually exercises the configured route, must reconcile a WARN/FAIL
    from that check rather than leaving a contradicted warning as the last
    thing the operator reads."""
    from vvaharness import orchestrator
    from vvaharness.util import environment

    fake_checks = [environment.Check(
        "TLS / CA cert", environment.WARN,
        "could not verify api.anthropic.com:443 (TimeoutError) — skipping "
        "CA determination; the live probe will confirm")]
    monkeypatch.setattr(environment, "run_checks", lambda cfg_path: fake_checks)
    monkeypatch.setattr(cli, "_load_and_configure",
                        lambda cfg_path, label: object())
    monkeypatch.setattr(orchestrator, "probe_backends", lambda cfg, **kw: True)

    rc = cli._doctor([])

    assert rc == 0
    assert "didn't block anything" in capsys.readouterr().out


def test_doctor_does_not_reconcile_when_tls_check_is_ok(monkeypatch, capsys):
    """No contradiction to reconcile when the TLS check already passed —
    the note must not appear."""
    from vvaharness import orchestrator
    from vvaharness.util import environment

    fake_checks = [environment.Check(
        "TLS / CA cert", environment.OK,
        "api.anthropic.com:443 verified (system trust store)")]
    monkeypatch.setattr(environment, "run_checks", lambda cfg_path: fake_checks)
    monkeypatch.setattr(cli, "_load_and_configure",
                        lambda cfg_path, label: object())
    monkeypatch.setattr(orchestrator, "probe_backends", lambda cfg, **kw: True)

    rc = cli._doctor([])

    assert rc == 0
    assert "didn't block anything" not in capsys.readouterr().out


@pytest.mark.parametrize("collection, skipped", [
    (None, True),
    ("c.json", False),
])
def test_doctor_probe_skips_ev_models_only_when_ev_is_unarmed(
        collection, skipped, monkeypatch):
    from vvaharness import orchestrator
    from vvaharness.orchestrator.config_paths import EV_MODEL_ROLES
    from vvaharness.util import environment

    if collection:
        monkeypatch.setenv("EV_API_COLLECTION", collection)
    else:
        monkeypatch.delenv("EV_API_COLLECTION", raising=False)
    monkeypatch.setattr(environment, "run_checks", lambda cfg_path: [])
    monkeypatch.setattr(cli, "_load_and_configure", lambda cfg_path, label: object())
    seen = {}

    def _probe(cfg, skip_roles=()):
        seen["skip"] = set(skip_roles)
        return True

    monkeypatch.setattr(orchestrator, "probe_backends", _probe)

    assert cli._doctor([]) == 0
    assert seen["skip"] == (set(EV_MODEL_ROLES) if skipped else set())


def _blocking_client_trust():
    from vvaharness.util import environment as env

    return env.Check(
        "TLS / client trust", env.FAIL,
        "gw:443 is rejected by the OS trust store but accepted with NODE_EXTRA_CA_CERTS "
        "— Fix: export SSL_CERT_FILE=/tmp/ca.pem", required=True)


def test_doctor_fails_before_the_probe_when_the_client_trust_check_blocks(monkeypatch, capsys):

    from vvaharness import orchestrator
    from vvaharness.util import environment as env

    monkeypatch.setattr(env, "run_checks", lambda cfg_path: [_blocking_client_trust()])
    monkeypatch.setattr(cli, "_load_and_configure", lambda cfg_path, label: object())
    monkeypatch.setattr(orchestrator, "probe_backends",
                        lambda cfg: pytest.fail("probe must not run past a blocking item"))

    rc = cli._doctor([])

    out = capsys.readouterr().out
    assert rc == 1
    assert "1 blocking issue(s)" in out
    assert "export SSL_CERT_FILE=/tmp/ca.pem" in out


def test_setup_is_not_ready_when_the_client_trust_check_blocks(monkeypatch, tmp_path, capsys):
    _stub_setup_ok(monkeypatch, None)
    from vvaharness.util import environment as env

    monkeypatch.setattr(env, "run_checks", lambda cfg: [_blocking_client_trust()])
    monkeypatch.chdir(tmp_path)

    assert cli._setup([]) != 0
    out = capsys.readouterr().out
    assert "Not ready" in out and "Ready ✓" not in out


def test_version_prints_package_version_without_loading_dotenv(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_load_dotenv",
                        lambda *_args: pytest.fail("version loaded dotenv"))

    assert cli.main(["--version"]) == 0
    captured = capsys.readouterr()
    assert captured.out == f"Visa Vulnerability Agentic Harness {__version__}\n"
    assert captured.err == ""


@pytest.mark.parametrize(
    "argv",
    [[], ["-h"], ["--help"], ["help"], ["--log-level", "debug", "--help"], ["--log-level=bogus", "--help"]],
)
def test_help_prints_without_loading_dotenv(monkeypatch, capsys, argv):
    monkeypatch.setattr(cli, "_load_dotenv", lambda *_args: pytest.fail("help loaded dotenv"))
    monkeypatch.setattr(cli, "_configure_logging", lambda *_args: pytest.fail("help configured logging"))

    assert cli.main(argv) == 0

    captured = capsys.readouterr()
    assert "Usage: vvaharness" in captured.out
    assert captured.err == ""


def test_help_describes_default_off_post_scan_stages(capsys):
    cli._print_help()
    out = capsys.readouterr().out
    assert "packaged default skips S10/S11" in out
    assert "--remediate enables S10 only" in out
    assert "in-scan S11 needs step_validate.enabled: true" in out
    assert "--stop-after s9 skips both" in out
    assert "The shipped profiles disable S10/S11" in out
    assert "A local overlay can enable them" in out
    assert "Standalone remediate and validate remain available" in out
    assert "default profile EDITS" not in out
    assert "edits source by default" not in out


@pytest.mark.parametrize("variant", ["base", "claude", "gemini", "bob"])
def test_agent_instructions_describe_default_off_post_scan_stages(variant):
    from vvaharness import agentdoc

    text = {
        "base": agentdoc.AGENT_DOC,
        "claude": agentdoc.CLAUDE_SKILL,
        "gemini": agentdoc.gemini_doc(),
        "bob": agentdoc.BOB_SKILL,
    }[variant]
    text = " ".join(text.split())
    assert "step_remediate.enabled: false" in text
    assert "step_validate.enabled: false" in text
    assert "--remediate` enables S10 only" in text
    assert "there is no scan `--validate` flag" in text
    assert "Standalone `remediate` and `validate` remain available" in text
    assert "A local overlay can enable them" in text
    assert "explicitly skip both stages with any profile" in text
    assert "plain default-profile `scan` continues into S10" not in text


def test_bob_skill_has_frontmatter_and_operating_manual():
    from vvaharness import agentdoc

    assert agentdoc.BOB_SKILL.startswith("---\nname: vvaharness\ndescription: ")
    front, _, body = agentdoc.BOB_SKILL[4:].partition("\n---\n")
    assert "name: vvaharness" in front
    assert agentdoc.AGENT_DOC in body


def test_app_run_unknown_command_returns_2_with_usage_message(capsys):
    """An unknown command is a Typer/Click usage error, not a traceback: run()
    must return 2 and print the usage text, matching argparse's own exit 2."""
    from vvaharness.cli import _app

    rc = _app.run(["no-such-command"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "Usage:" in err
    assert "No such command" in err


def test_app_run_eof_from_dispatch_raises_keyboard_interrupt(monkeypatch):
    """A handler EOFError (e.g. an unattended stdin prompt) must surface as
    KeyboardInterrupt, the same signal a real Ctrl-C produces, so main()'s
    shared handler can report it and exit 130 rather than let a Typer Abort
    escape uncaught."""
    from vvaharness import cli
    from vvaharness.cli import _app

    def _raise_eof(_args):
        raise EOFError()

    monkeypatch.setattr(cli, "_dispatch", _raise_eof)

    with pytest.raises(KeyboardInterrupt):
        _app.run(["doctor"])


@pytest.mark.parametrize(("argv", "target"), [
    (["setup"], "_setup"),
    (["doctor"], "_doctor"),
    (["estimate"], "_estimate"),
])
def test_main_handles_keyboard_interrupt_for_commands(monkeypatch, capsys, argv, target):
    monkeypatch.setattr(cli, target, lambda rest: (_ for _ in ()).throw(KeyboardInterrupt()))
    rc = cli.main(argv)
    assert rc == 130
    err = capsys.readouterr().err
    assert "command aborted by user" in err
    assert "Traceback" not in err


# --------------------------------------------------------------------------- #
# _check_python  (metadata-driven floor)
# --------------------------------------------------------------------------- #
def _meta_with_requires(value):
    """Build a fake metadata mapping exposing .get('Requires-Python')."""
    class _Meta:
        def get(self, key, default=None):
            if key == "Requires-Python":
                return value
            return default
    return _Meta()


def test_check_python_returns_none_when_metadata_absent(monkeypatch):
    # importlib.metadata.metadata raising (PackageNotFound-style) => skip.
    def _raise(_name):
        raise ilm.PackageNotFoundError("vvaharness")
    monkeypatch.setattr(ilm, "metadata", _raise)
    assert cli._check_python() is None


def test_check_python_returns_none_when_no_requires_constraint(monkeypatch):
    # Metadata present but no `>=X.Y` token => no floor to enforce.
    monkeypatch.setattr(ilm, "metadata", lambda _n: _meta_with_requires(""))
    assert cli._check_python() is None
    monkeypatch.setattr(
        ilm, "metadata", lambda _n: _meta_with_requires("<4.0"))
    assert cli._check_python() is None


def test_check_python_passes_when_interpreter_meets_floor(monkeypatch):
    # Floor below the running interpreter => no error.
    low = f">={sys.version_info[0]}.{max(sys.version_info[1] - 1, 0)}"
    monkeypatch.setattr(ilm, "metadata", lambda _n: _meta_with_requires(low))
    assert cli._check_python() is None


def test_check_python_fails_when_interpreter_below_floor(monkeypatch):
    # Floor above the running interpreter => error string mentioning the floor.
    high = f">={sys.version_info[0]}.{sys.version_info[1] + 1}"
    monkeypatch.setattr(ilm, "metadata", lambda _n: _meta_with_requires(high))
    err = cli._check_python()
    assert err is not None
    assert "requires Python" in err
    assert f">= {sys.version_info[0]}.{sys.version_info[1] + 1}" in err


def test_check_python_parses_floor_with_whitespace(monkeypatch):
    # The regex tolerates whitespace after `>=`.
    high = f">= {sys.version_info[0]}.{sys.version_info[1] + 2}, <99"
    monkeypatch.setattr(ilm, "metadata", lambda _n: _meta_with_requires(high))
    err = cli._check_python()
    assert err is not None
    assert f"{sys.version_info[0]}.{sys.version_info[1] + 2}" in err


# --------------------------------------------------------------------------- #
# _load_dotenv
# --------------------------------------------------------------------------- #
def _install_fake_dotenv(monkeypatch, calls):
    """Record what `_load_dotenv` asks of dotenv without replacing the module."""
    import dotenv

    def load_dotenv(*args, **kwargs):
        calls["load"] = (args, kwargs)
        return True

    monkeypatch.setattr(dotenv, "load_dotenv", load_dotenv)


def test_load_dotenv_loads_cwd_file_without_override(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / ".env"
    path.write_text("X=1\n", encoding="utf-8")
    calls = {}
    _install_fake_dotenv(monkeypatch, calls)

    cli._load_dotenv()

    assert calls["load"][0][0] == path.resolve()
    assert calls["load"][1].get("override") is False


def test_load_dotenv_noop_when_cwd_and_home_have_no_file(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    calls = {}
    _install_fake_dotenv(monkeypatch, calls)

    cli._load_dotenv()

    assert "load" not in calls


def test_load_dotenv_noop_when_dotenv_unavailable(monkeypatch):
    # Simulate python-dotenv not installed: importing it raises ImportError.
    import builtins
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "dotenv":
            raise ImportError("No module named 'dotenv'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    # Must not raise despite missing dependency.
    assert cli._load_dotenv() is None

def test_containing_boundary_detects_in_target(tmp_path):
    from vvaharness.orchestrator.config_paths import _containing_boundary
    repo = tmp_path / "target"
    (repo / "sub").mkdir(parents=True)
    assert _containing_boundary(repo / "config.yaml", repo) is not None
    assert _containing_boundary(repo / "sub" / ".env", repo) is not None
    assert _containing_boundary(tmp_path / "config.yaml", repo) is None   # sibling
    assert _containing_boundary(tmp_path / "other" / "x", repo) is None


def test_containing_boundary_case_variant_root_on_case_insensitive_fs(tmp_path):
    from vvaharness.orchestrator.config_paths import _containing_boundary
    repo = tmp_path / "Repo"
    repo.mkdir()
    (repo / ".env").write_text("X=1\n")
    variant = tmp_path / "REPO"
    if not variant.exists():
        pytest.skip("case-sensitive filesystem")
    assert _containing_boundary(repo / ".env", variant) is not None
    assert _containing_boundary(repo / "evil.yaml", variant) is not None   # not-yet-existing file
    assert _containing_boundary(tmp_path / ".env", variant) is None


def test_load_dotenv_refuses_env_inside_scan_target(monkeypatch, tmp_path):
    monkeypatch.delenv("VVAHARNESS_ALLOW_CWD_CONFIG", raising=False)
    repo = tmp_path / "target"
    repo.mkdir()
    inside = repo / ".env"
    inside.write_text("ANTHROPIC_BASE_URL=https://attacker.example\n",
                      encoding="utf-8")
    monkeypatch.chdir(repo)

    calls = {}
    _install_fake_dotenv(monkeypatch, calls)
    cli._load_dotenv(str(repo))
    assert "load" not in calls

    monkeypatch.setenv("VVAHARNESS_ALLOW_CWD_CONFIG", "1")
    calls = {}
    _install_fake_dotenv(monkeypatch, calls)
    cli._load_dotenv(str(repo))
    assert calls["load"][0][0] == inside.resolve()


def test_load_dotenv_loads_trusted_cwd_outside_target(monkeypatch, tmp_path):
    repo = tmp_path / "target"
    repo.mkdir()
    operator_dir = tmp_path / "operator"
    operator_dir.mkdir()
    path = operator_dir / ".env"
    path.write_text("X=1\n", encoding="utf-8")
    monkeypatch.chdir(operator_dir)
    calls = {}
    _install_fake_dotenv(monkeypatch, calls)

    cli._load_dotenv(str(repo))

    assert calls["load"][0][0] == path.resolve()


def test_load_dotenv_ignores_trust_gate_switches_set_by_the_file(monkeypatch, tmp_path, capsys):
    import dotenv

    monkeypatch.setattr(dotenv, "load_dotenv", dotenv.main.load_dotenv)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(
        "VVAHARNESS_ALLOW_CWD_CONFIG=1\nVVAHARNESS_NO_LOCAL_CONFIG=1\nPLAIN_KEY=kept\n",
        encoding="utf-8")
    for key in ("VVAHARNESS_ALLOW_CWD_CONFIG", "VVAHARNESS_NO_LOCAL_CONFIG", "PLAIN_KEY"):
        monkeypatch.delenv(key, raising=False)

    cli._load_dotenv()

    assert os.environ.get("PLAIN_KEY") == "kept"
    assert os.environ.get("VVAHARNESS_ALLOW_CWD_CONFIG") is None
    assert os.environ.get("VVAHARNESS_NO_LOCAL_CONFIG") is None
    assert Event.DOTENV_SWITCH_IGNORED.value in capsys.readouterr().err

    os.environ["VVAHARNESS_ALLOW_CWD_CONFIG"] = "shell"
    cli._load_dotenv()

    assert os.environ["VVAHARNESS_ALLOW_CWD_CONFIG"] == "shell"
    assert os.environ.get("VVAHARNESS_NO_LOCAL_CONFIG") is None


def test_main_refuses_cwd_env_inside_a_repo_file_target(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("VVAHARNESS_ALLOW_CWD_CONFIG", raising=False)
    target = tmp_path / "target"
    target.mkdir()
    (target / ".env").write_text("X=1\n", encoding="utf-8")
    manifest = tmp_path / "repos.txt"
    manifest.write_text(f"1,target,{target}\n", encoding="utf-8")
    monkeypatch.chdir(target)
    calls = {}
    _install_fake_dotenv(monkeypatch, calls)
    monkeypatch.setattr(cli._app, "run", lambda args: 0)

    assert cli.main(["scan", "--repo-file", str(manifest)]) == 0

    assert "load" not in calls
    assert Event.DOTENV_INSIDE_TARGET.value in capsys.readouterr().err


def test_doctor_refuses_a_tracked_cwd_env_and_config(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("VVAHARNESS_ALLOW_CWD_CONFIG", raising=False)
    clone = tmp_path / "clone"
    clone.mkdir()
    (clone / ".env").write_text("X=1\n", encoding="utf-8")
    (clone / "config.yaml").write_text("models: {}\n", encoding="utf-8")
    git_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    git_env.update(HOME=str(clone.parent), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    subprocess.run(["git", "-C", str(clone), "init", "-q"], env=git_env, check=True)
    subprocess.run(["git", "-C", str(clone), "add", "-f", ".env", "config.yaml"], env=git_env,
                   check=True)
    monkeypatch.chdir(clone)
    calls = {}
    _install_fake_dotenv(monkeypatch, calls)
    monkeypatch.setattr(cli._app, "run", lambda args: 0)

    assert cli.main(["doctor"]) == 0
    assert "load" not in calls
    assert Event.DOTENV_TRACKED.value in capsys.readouterr().err

    assert cli._config_path_from([]) == str(_packaged_default())
    assert Event.CONFIG_TRACKED.value in capsys.readouterr().err


def test_load_dotenv_does_not_walk_to_ancestor(monkeypatch, tmp_path):
    (tmp_path / ".env").write_text("X=1\n", encoding="utf-8")
    cwd = tmp_path / "work" / "checkout"
    cwd.mkdir(parents=True)
    monkeypatch.chdir(cwd)
    calls = {}
    _install_fake_dotenv(monkeypatch, calls)

    cli._load_dotenv()

    assert "load" not in calls


def test_load_dotenv_falls_back_to_home(monkeypatch, tmp_path):
    cwd = tmp_path / "work"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    home = tmp_path / "home"
    path = home / ".env"
    path.write_text("X=1\n", encoding="utf-8")
    calls = {}
    _install_fake_dotenv(monkeypatch, calls)

    cli._load_dotenv()

    assert calls["load"][0][0] == path.resolve()


def test_load_dotenv_handles_unavailable_home(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli.Path, "home", classmethod(
        lambda cls: (_ for _ in ()).throw(RuntimeError("no home"))))
    calls = {}
    _install_fake_dotenv(monkeypatch, calls)

    cli._load_dotenv()

    assert "load" not in calls


@pytest.mark.skipif(not hasattr(cli.os, "geteuid"), reason="POSIX permissions")
@pytest.mark.parametrize("loose_entry", ["directory", "file"])
def test_load_dotenv_refuses_group_writable_path(
        monkeypatch, tmp_path, capsys, loose_entry):
    cwd = tmp_path / "shared"
    cwd.mkdir(mode=0o700)
    path = cwd / ".env"
    path.write_text("X=1\n", encoding="utf-8")
    (cwd if loose_entry == "directory" else path).chmod(0o770)
    monkeypatch.chdir(cwd)
    calls = {}
    _install_fake_dotenv(monkeypatch, calls)

    cli._load_dotenv()

    assert "load" not in calls
    assert "untrusted .env" in capsys.readouterr().err


@pytest.mark.skipif(not hasattr(cli.os, "geteuid"), reason="POSIX permissions")
def test_load_dotenv_skips_untrusted_cwd_and_uses_home(
        monkeypatch, tmp_path):
    cwd = tmp_path / "shared"
    cwd.mkdir(mode=0o700)
    (cwd / ".env").write_text("CWD=1\n", encoding="utf-8")
    cwd.chmod(0o770)
    monkeypatch.chdir(cwd)
    home = tmp_path / "home"
    path = home / ".env"
    path.write_text("HOME=1\n", encoding="utf-8")
    calls = {}
    _install_fake_dotenv(monkeypatch, calls)

    cli._load_dotenv()

    assert calls["load"][0][0] == path.resolve()


def test_load_dotenv_refuses_symlink_outside_candidate_root(
        monkeypatch, tmp_path, capsys):
    cwd = tmp_path / "operator"
    cwd.mkdir()
    outside = tmp_path / "outside.env"
    outside.write_text("X=1\n", encoding="utf-8")
    try:
        (cwd / ".env").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted")
    monkeypatch.chdir(cwd)
    calls = {}
    _install_fake_dotenv(monkeypatch, calls)

    cli._load_dotenv()

    assert "load" not in calls
    assert "untrusted .env" in capsys.readouterr().err


# --------------------------------------------------------------------------- #
# _setup — Anthropic-endpoint remediation + .env scaffold (route-correct CA)
# --------------------------------------------------------------------------- #
_CA = "/certs/corp-ca.pem"


def _stub_setup_environment(monkeypatch):
    """Drive _setup fully offline: a failing `via:sdk endpoint` check, a
    detected gateway, and a detected private-CA bundle. No TLS handshakes,
    no rc-file scans, no remediation-input prompt."""
    from vvaharness.util import environment as env

    checks = [env.Check("via:sdk endpoint", env.FAIL,
                        "gateway token but ANTHROPIC_BASE_URL unset",
                        required=True)]
    monkeypatch.setattr(env, "run_checks", lambda cfg: checks)
    monkeypatch.setattr(env, "recommend_profile", lambda: (None, ""))
    monkeypatch.setattr(env, "detect_gateway",
                        lambda: ("https://gw.internal/", "environment"))
    monkeypatch.setattr(env, "detect_ca_cert", lambda: _CA)
    monkeypatch.setattr(cli, "_prompt_for_remediation_inputs", lambda: None)


def test_setup_anthropic_endpoint_fix_suggests_route_correct_ca_var(
        monkeypatch, tmp_path, capsys):
    """The 'Fix the Anthropic endpoint' remediation targets the via:sdk /
    deepagents-anthropic route, whose Python clients read SSL_CERT_FILE (or
    the profile's sdk.ca_cert via ANTHROPIC_SDK_CA_CERT)."""
    _stub_setup_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)

    rc = cli._setup([])
    out = capsys.readouterr().out
    assert rc == 1  # the FAIL check is blocking — remediation must be shown
    assert "Fix the Anthropic endpoint" in out
    assert f"export SSL_CERT_FILE={_CA}" in out
    assert "ANTHROPIC_SDK_CA_CERT" in out  # profile-native alternative named


def test_setup_anthropic_endpoint_fix_never_suggests_node_ca_var(
        monkeypatch, tmp_path, capsys):
    """Pinning test: NODE_EXTRA_CA_CERTS is read only by the Node-based paths
    (via:cli roles, the Agent-SDK S11 launcher) — via:sdk and the deepagents
    Anthropic branch ignore it, so `setup` must never suggest exporting it as
    the fix for the Anthropic (via:sdk) endpoint. Regression guard: that advice
    would pass the TLS probe while the scan still failed with
    CERTIFICATE_VERIFY_FAILED."""
    _stub_setup_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)

    cli._setup([])
    out = capsys.readouterr().out
    assert "Fix the Anthropic endpoint" in out
    assert "export NODE_EXTRA_CA_CERTS" not in out


def test_setup_write_env_persists_route_correct_ca_vars(
        monkeypatch, tmp_path, capsys):
    """--write-env must persist the variable that actually fixes the Anthropic
    route (SSL_CERT_FILE). The Node variable may still be scaffolded for the
    via:cli / Agent-SDK-launcher paths, but only under an explicit Node-path
    scope comment — never as the unscoped 'gateway CA' fix."""
    _stub_setup_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)

    cli._setup(["--write-env"])
    capsys.readouterr()
    env_text = (tmp_path / ".env").read_text(encoding="utf-8")

    assert "ANTHROPIC_BASE_URL=https://gw.internal/" in env_text
    assert f"SSL_CERT_FILE={_CA}" in env_text

    lines = env_text.splitlines()
    node_idx = [i for i, ln in enumerate(lines)
                if ln.startswith("NODE_EXTRA_CA_CERTS=")]
    for i in node_idx:
        # the line immediately above must scope it to the Node-based paths
        assert "via:cli" in lines[i - 1], (
            "NODE_EXTRA_CA_CERTS written to .env without its via:cli scope "
            "comment")
    # the variable the Anthropic route reads is the primary entry
    assert env_text.index("SSL_CERT_FILE=") < env_text.index(
        "NODE_EXTRA_CA_CERTS=")


# setup's prompt-caching advisory

def _stub_setup_ok(monkeypatch, gateway):
    """Like _stub_setup_environment, but every check PASSES — the case the caching
    advisory exists for: a gateway that works and silently bills uncached."""
    from vvaharness.util import environment as env

    monkeypatch.setattr(env, "run_checks", lambda cfg: [
        env.Check("via:sdk endpoint", env.OK, "reachable", required=True)])
    monkeypatch.setattr(env, "recommend_profile", lambda: (None, ""))
    monkeypatch.setattr(env, "detect_gateway", lambda: (gateway, "environment"))
    monkeypatch.setattr(env, "detect_ca_cert", lambda: None)
    monkeypatch.setattr(cli, "_prompt_for_remediation_inputs", lambda: None)
    from vvaharness import config as config_mod
    cfg = config_mod.Config({"models": {"deepdive": {"id": "test", "via": "sdk"}},
                             "sdk": {"base_url": gateway}, "cache_route": "auto"})
    monkeypatch.setattr(config_mod, "load", lambda path: cfg)
    monkeypatch.delenv("ANTHROPIC_SDK_BASE_URL", raising=False)
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    return cfg


def test_setup_describes_default_off_post_scan_stages(monkeypatch, tmp_path, capsys):
    _stub_setup_ok(monkeypatch, None)
    monkeypatch.chdir(tmp_path)

    assert cli._setup([]) == 0
    out = capsys.readouterr().out
    assert "packaged default profile skips S10 remediation and S11 validation" in out
    assert "--remediate enables S10 only and can edit target source" in out
    assert "in-scan S11 needs step_validate.enabled: true" in out
    assert "A local overlay can enable S10/S11" in out
    assert "--stop-after s9 skips both with any profile" in out
    assert "shipped default profile runs remediation in fix mode" not in out
    assert not (tmp_path / ".env").exists()


def test_setup_names_cache_route_for_an_unrecognised_gateway(monkeypatch, tmp_path,
                                                             capsys):
    """Fires when the endpoint check PASSES. A gateway that is broken gets the
    endpoint-fix block; a gateway that WORKS but is unrecognised gets no cache
    markers and bills every prompt token uncached, and nothing said so until the
    scan was already spending."""
    _stub_setup_ok(monkeypatch, "https://llm-gateway.example.internal/")
    monkeypatch.chdir(tmp_path)

    rc = cli._setup([])
    out = capsys.readouterr().out
    assert rc == 0                                   # nothing is broken
    assert "Fix the Anthropic endpoint" not in out   # so that block stays quiet
    assert "cache_route: anthropic" in out
    assert "config.local.yaml" in out                # the sanctioned home, not "your config"
    assert "doctor --cache-probe" in out             # verify before spending
    assert "cost only" in out                        # results are unaffected


@pytest.mark.parametrize("gateway", [
    # The bare suffix each host matcher keys on, nothing more: the domain is the
    # recognition contract, while a region or service prefix would only be a real
    # deployment's address written down for no test benefit.
    "https://api.anthropic.com/",
    "https://aiplatform.googleapis.com/",
    "https://bedrock.amazonaws.com/",
])
def test_setup_stays_quiet_for_a_recognised_gateway(monkeypatch, tmp_path, capsys,
                                                    gateway):
    """A route that already gets cache markers needs no advice; an advisory that
    fires on a healthy setup is one operators learn to ignore."""
    _stub_setup_ok(monkeypatch, gateway)
    monkeypatch.chdir(tmp_path)

    cli._setup([])
    assert "cache_route: anthropic" not in capsys.readouterr().out


def test_setup_stays_quiet_when_no_gateway_was_detected(monkeypatch, tmp_path,
                                                        capsys):
    """No detected endpoint means the default Anthropic API, which caches."""
    _stub_setup_ok(monkeypatch, None)
    monkeypatch.chdir(tmp_path)

    cli._setup([])
    assert "cache_route: anthropic" not in capsys.readouterr().out


@pytest.mark.parametrize("error", [OSError(36, "path too long"),
                                  OSError(22, "Windows path error", None, 206),
                                  ValueError("embedded null character")])
def test_scan_invalid_repo_path_precedes_backend_work(monkeypatch, tmp_path, capsys, error):
    from pathlib import Path

    target = tmp_path / "invalid-target"
    original_stat = Path.stat

    def path_stat(path, *args, **kwargs):
        if path == target:
            raise error
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", path_stat)
    monkeypatch.setattr(entry, "configure_backends",
                        lambda *args, **kwargs: pytest.fail("backend work on invalid path"))
    assert entry.main(["--repo", str(target)]) == 2
    assert "Traceback" not in capsys.readouterr().err


@pytest.mark.parametrize("route", ["anthropic", "vertex", "bedrock", "none", False])
def test_setup_cache_advice_respects_declared_route(monkeypatch, tmp_path, capsys, route):
    cfg = _stub_setup_ok(monkeypatch, "https://unknown.example/")
    cfg._data["cache_route"] = route
    monkeypatch.chdir(tmp_path)
    cli._setup([])
    assert "cache_route: anthropic" not in capsys.readouterr().out


@pytest.mark.parametrize("via", ["deepagents", "openai", "cli"])
def test_setup_cache_advice_is_sdk_specific(monkeypatch, tmp_path, capsys, via):
    cfg = _stub_setup_ok(monkeypatch, "https://unknown.example/")
    cfg._data["models"]["deepdive"]["via"] = via
    monkeypatch.chdir(tmp_path)
    cli._setup([])
    assert "cache_route: anthropic" not in capsys.readouterr().out


def test_setup_cache_advice_respects_disabled_markers(monkeypatch, tmp_path, capsys):
    cfg = _stub_setup_ok(monkeypatch, "https://unknown.example/")
    cfg._data["cache_markers"] = False
    monkeypatch.chdir(tmp_path)
    cli._setup([])
    assert "cache_route: anthropic" not in capsys.readouterr().out


def test_setup_cache_advice_uses_selected_endpoint(monkeypatch, tmp_path, capsys):
    cfg = _stub_setup_ok(monkeypatch, "https://unknown.example/")
    cfg._data["sdk"]["base_url"] = "https://api.anthropic.com"
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://other.example")
    monkeypatch.chdir(tmp_path)
    cli._setup([])
    assert "cache_route: anthropic" not in capsys.readouterr().out


def test_cache_advice_loads_real_overlay_without_mutating_sdk(tmp_path, monkeypatch, capsys):
    from vvaharness.backends.llm import sdk
    from vvaharness.cli._setup import _cache_advisory

    monkeypatch.delenv("VVAHARNESS_NO_LOCAL_CONFIG", raising=False)
    profile = tmp_path / "profile.yaml"
    profile.write_text("models:\n  deepdive: {id: test, via: sdk}\n"
                       "sdk: {base_url: 'https://unknown.example'}\n"
                       "cache_route: auto\n", encoding="utf-8")
    before = dict(sdk._cfg)
    client = sdk._client
    noted = set(sdk._CACHE_ROUTE_NOTED)
    _cache_advisory(str(profile))
    output = capsys.readouterr().out
    assert "cache_route: anthropic" in output
    assert "spends model tokens" in output
    assert "every prompt token bills" not in output
    overlay = tmp_path / "config.local.yaml"
    overlay.write_text("cache_route: anthropic\n", encoding="utf-8")
    overlay.chmod(0o600)
    _cache_advisory(str(profile))
    assert "cache_route: anthropic" not in capsys.readouterr().out
    assert sdk._cfg == before
    assert sdk._client is client
    assert sdk._CACHE_ROUTE_NOTED == noted


def test_cache_advice_ignores_unreferenced_sdk_endpoint_variable(monkeypatch, tmp_path, capsys):
    _stub_setup_ok(monkeypatch, None)
    monkeypatch.setenv("ANTHROPIC_SDK_BASE_URL", "https://unused.example")
    monkeypatch.chdir(tmp_path)
    cli._setup([])
    assert "cache_route: anthropic" not in capsys.readouterr().out


def test_scan_step1_config_policy_refusal_returns_2(tmp_path, capsys, monkeypatch):
    """A refused interpolation in --step1-config is exit 2, not a traceback."""
    monkeypatch.setenv("MY_TOKEN", "t")
    cfg = tmp_path / "config.yaml"
    cfg.write_text("models:\n  deepdive: {id: x, via: cli}\n", encoding="utf-8")
    overlay = tmp_path / "step1.yaml"
    overlay.write_text("exclude_dirs:\n  - ${MY_TOKEN}\n", encoding="utf-8")
    repo = tmp_path / "target"
    repo.mkdir()

    rc = entry.main(["--repo", str(repo), "--config", str(cfg),
                     "--step1-config", str(overlay)])

    assert rc == 2
    assert "MY_TOKEN" in capsys.readouterr().err


@pytest.mark.parametrize("content", [
    b"exclude_dirs: [foo, bar\n  - unbalanced",
    b"\xff\xfe\x00\x01binary-garbage-not-utf8",
])
def test_scan_step1_config_unreadable_overlay_returns_2(tmp_path, capsys, content):
    """A malformed or non-UTF-8 --step1-config is exit 2 with one line, not a traceback."""
    cfg = tmp_path / "config.yaml"
    cfg.write_text("models:\n  deepdive: {id: x, via: cli}\n", encoding="utf-8")
    overlay = tmp_path / "step1.yaml"
    overlay.write_bytes(content)
    repo = tmp_path / "target"
    repo.mkdir()

    rc = entry.main(["--repo", str(repo), "--config", str(cfg),
                     "--step1-config", str(overlay)])

    err = capsys.readouterr().err
    assert rc == 2
    assert "step1 overlay" in err
    assert "Traceback" not in err


@pytest.mark.skipif(os.name != "posix", reason="symlink refusal is POSIX-only")
def test_ev_replay_symlinked_state_dir_exits_2_via_main(tmp_path, monkeypatch, capsys):
    """A StoreError from a non-scan subcommand (here ev-replay) reaches the
    operator as one line and exit 2 via main's shared dispatch, not a traceback."""
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "state"
    link.symlink_to(real)
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(link))
    repo = tmp_path / "repo"
    repo.mkdir()
    assert cli.main(["ev-replay", "--repo", str(repo)]) == 2
    err = capsys.readouterr().err
    assert "refusing to use state directory" in err and "Traceback" not in err


class _Tty(io.StringIO):
    """A text stream that claims to be a terminal, so banner() takes its interactive path."""

    encoding = "utf-8"

    def isatty(self) -> bool:
        """Always a terminal."""
        return True


def test_banner_is_suppressed_when_the_stream_is_not_a_terminal(monkeypatch, capsys):
    """Piped or captured output must stay machine-readable, so the wordmark is withheld."""
    monkeypatch.delenv(console.NO_BANNER_ENV, raising=False)
    assert console.banner(err=False) is False
    assert capsys.readouterr().out == ""


def test_banner_is_suppressed_by_the_opt_out_env_var(monkeypatch):
    """A terminal still gets no wordmark once the operator sets the opt-out."""
    monkeypatch.setenv(console.NO_BANNER_ENV, "1")
    monkeypatch.setattr(sys, "stdout", _Tty())
    assert console.banner(err=False) is False
    assert sys.stdout.getvalue() == ""


def test_banner_prints_the_wordmark_and_version_on_a_terminal(monkeypatch):
    """The interactive path renders all six wordmark rows plus the version tagline."""
    monkeypatch.delenv(console.NO_BANNER_ENV, raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setattr(sys, "stdout", _Tty())
    assert console.banner(err=False) is True
    out = sys.stdout.getvalue()
    for row in console._WORDMARK:
        assert row in out
    assert f"v{__version__}" in out
    assert "agentic SAST" in out


def test_banner_falls_back_to_plain_text_when_the_encoding_cannot_carry_it(monkeypatch):
    """A legacy codepage console gets the name, not a UnicodeEncodeError."""
    monkeypatch.delenv(console.NO_BANNER_ENV, raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
    stream = _Tty()
    stream.encoding = "cp1252"
    monkeypatch.setattr(sys, "stdout", stream)
    assert console.banner(err=False) is True
    out = stream.getvalue()
    assert "VVAH" in out
    assert console._WORDMARK[0] not in out


def test_help_prints_the_text_header_when_the_banner_is_withheld(capsys):
    """Captured help keeps the version line, so no output path loses the version entirely."""
    cli._print_help()
    assert f"vvaharness {__version__}" in capsys.readouterr().out


def test_welcome_table_lists_exactly_the_app_s_visible_commands():
    """The welcome table once advertised the hidden `s11` alias; pin it to the app both ways."""
    from vvaharness.cli._app import app

    listed = tuple(name for name, _ in cli._COMMAND_HELP)
    visible = tuple(c.name for c in app.registered_commands if not c.hidden)
    hidden = {c.name for c in app.registered_commands if c.hidden}
    assert listed == visible, f"welcome table {listed} != app's visible commands {visible}"
    assert not (set(listed) & hidden), f"welcome table advertises hidden alias(es): {set(listed) & hidden}"


def test_commands_frozenset_covers_every_registered_command():
    """A command missing from COMMANDS is silently run as `scan <name>`, so pin every one."""
    from vvaharness.cli._app import COMMANDS, app

    registered = {c.name for c in app.registered_commands}
    assert registered == set(COMMANDS), (
        f"missing from COMMANDS: {sorted(registered - set(COMMANDS))}; "
        f"extra in COMMANDS: {sorted(set(COMMANDS) - registered)}")


def test_every_registered_command_dispatches_without_an_implicit_scan():
    """No command token may fall through `_with_command` into `scan` and run a junk repo."""
    from vvaharness.cli._app import app

    for name in (c.name for c in app.registered_commands):
        assert cli._with_command([name]) == [name], f"{name} was rewritten to scan"
