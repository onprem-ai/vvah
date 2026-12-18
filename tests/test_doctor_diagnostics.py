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

"""`doctor` must diagnose the inputs it exists for: a malformed `sandbox:` block, an
uninstalled checkout, and a daemon it agrees with the gate about. Plus the one live thing
it does — the backend probe — refusing to send a credential to a cwd-config's endpoint."""

from __future__ import annotations

import importlib.metadata
import sys

import pytest

from fixtures.docker_fakes import FakeDockerClient

from vvaharness import config as config_mod
from vvaharness.backends.sandbox.config import ev_requested, load_sandbox_config
from vvaharness.config import Config
from vvaharness.orchestrator import preflight
from vvaharness.orchestrator.config_paths import _packaged_default
from vvaharness.util import environment


#: The labels a built image carries, which is what the version check reads drift off.
_IMAGE_LABELS = {"org.vvaharness.image-version": "1.2.3",
                 "org.vvaharness.image-git-sha": "abc1234"}


def _client(base_url: str = ""):
    """The shared fake daemon (tests/fixtures/docker_fakes.py); *base_url* is what `api` reports.

    Shared rather than local: the ad-hoc image object here had to grow an `.id` when
    `client._pinned` started refusing an image without one, and the same day two other files
    needed the same edit.
    """
    # The code under test (environment._image_version_check / _daemon_endpoint) imports the
    # optional `docker` SDK; skip when it is not installed rather than fail environmentally.
    pytest.importorskip("docker")
    return FakeDockerClient(labels=_IMAGE_LABELS, base_url=base_url)


# ── the sandbox: block doctor is run to diagnose ──────────────────────────────

def test_sandbox_checks_report_a_misspelled_key_instead_of_crashing() -> None:
    """Regression guard: `load_sandbox_config` raised SandboxConfigError straight
    through `doctor`, so the one input whose key name the operator needs produced a
    traceback instead of a FAIL line naming it."""
    checks = environment.sandbox_checks(
        Config({"sandbox": {"via": "docker", "egres": "open"}}))
    assert [c.status for c in checks] == [environment.FAIL]
    assert checks[0].required is True
    assert "egres" in checks[0].detail and "egress" in checks[0].detail


def test_sandbox_checks_report_an_unknown_axis_value() -> None:
    """The same shape for an ill-typed value: named, blocking, never a traceback."""
    checks = environment.sandbox_checks(
        Config({"sandbox": {"via": "docker", "egress": "mediated-ish"}}))
    assert [c.status for c in checks] == [environment.FAIL]
    assert "mediated-ish" in checks[0].detail


# ── running from a checkout ───────────────────────────────────────────────────

def test_image_version_check_survives_an_uninstalled_source_tree(monkeypatch) -> None:
    """Regression guard: the unguarded `version("vvaharness")` raised
    PackageNotFoundError from inside a bare try/finally, crashing doctor whenever it runs
    from a checkout — which is exactly where a freshly built image gets inspected."""
    def _absent(name):
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(environment.importlib.metadata, "version", _absent)
    check = environment._image_version_check(_client(), "vvaharness-sandbox:local")
    assert check.status == environment.WARN
    assert "1.2.3" in check.detail and "drift cannot be checked" in check.detail


# ── which daemon answered ─────────────────────────────────────────────────────

def test_daemon_endpoint_check_accepts_a_bare_socket_path(monkeypatch) -> None:
    """Regression guard against code which reported `DOCKER_HOST=/var/run/docker.sock` as
    REMOTE while `client.local_daemon` — the predicate the real gate uses — calls it
    local. doctor and the gate must not disagree about what "local" means."""
    monkeypatch.setenv("DOCKER_HOST", "/var/run/docker.sock")
    check = environment._daemon_endpoint_check(_client())
    assert check.status == environment.OK
    assert "(local)" in check.detail


def test_daemon_endpoint_check_flags_a_context_selected_remote_daemon(monkeypatch) -> None:
    """Regression guard against code which read DOCKER_HOST alone and so called a
    context-selected remote daemon local. docker-py 7.2's `from_env` falls back to the
    current CLI context, so the connected client's base_url is the ground truth."""
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    check = environment._daemon_endpoint_check(
        _client(base_url="http://build-host.example:2376"))
    assert check.status == environment.WARN
    assert "REMOTE" in check.detail and "build-host.example" in check.detail


@pytest.mark.parametrize("sentinel", ["http+docker://localhost", "http+docker://localnpipe"])
def test_daemon_endpoint_is_local_for_docker_pys_socket_sentinels(sentinel, monkeypatch) -> None:
    """A unix-socket/named-pipe client reports one of docker-py's own adapter sentinels as its
    base_url; those are not remote hosts. Asserted against `_daemon_endpoint` itself, and
    contrasted with a same-env NON-sentinel base_url, so the sentinel branch is what is
    exercised rather than the DOCKER_HOST-unset shortcut a weaker check would take for all."""
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    assert environment._daemon_endpoint(_client(base_url=sentinel)) == (
        "default local socket", True)
    endpoint, is_local = environment._daemon_endpoint(
        _client(base_url="tcp://build-host.example:2376"))
    assert is_local is False and "build-host.example" in endpoint


def test_daemon_row_names_the_opt_in_that_let_a_remote_daemon_through(monkeypatch) -> None:
    """The REACHABLE state: `connect` refuses a remote daemon unless allow_remote_daemon is
    set, so by the time this row is rendered the opt-in IS set. A row that told the
    operator the gate "will refuse it unless sandbox.allow_remote_daemon is set" is advice to
    set what is already set. It must name the opt-in as the reason it got here, and the
    mounts-are-local consequence."""
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    check = environment._daemon_endpoint_check(
        _client(base_url="tcp://build-host.example:2376"), allow_remote=True)
    assert check.status == environment.WARN
    assert "accepted only because sandbox.allow_remote_daemon is set" in check.detail
    assert "shares this filesystem" in check.detail
    assert "will refuse" not in check.detail


def test_daemon_row_explains_a_remote_endpoint_the_gate_did_not_see(monkeypatch) -> None:
    """The no-opt-in state is still reachable, narrowly: the gate asks
    `_effective_daemon_host`, which falls back to the local socket when the context store is
    unreadable, while this row reads the connected client's base_url. The row must explain the
    mismatch rather than claim an opt-in nobody set."""
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    check = environment._daemon_endpoint_check(
        _client(base_url="tcp://build-host.example:2376"), allow_remote=False)
    assert check.status == environment.WARN
    assert "resolved a local endpoint instead" in check.detail
    assert "allow_remote_daemon" not in check.detail


# ── a config doctor cannot read roles out of ──────────────────────────────────

def test_config_check_reports_a_missing_models_block_instead_of_raising(tmp_path) -> None:
    """A config with no models block must not raise from doctor (`AttributeError: models`).
    `_iter_model_roles` yields nothing, so config_check reports it as a clean
    "active backends: (none)" row rather than a crash or a blocking FAIL."""
    p = tmp_path / "minimal.yaml"
    p.write_text("step_remediate:\n  enabled: false\n", encoding="utf-8")
    checks = environment.config_check(p)   # must not raise
    assert [c for c in checks if c.status == environment.FAIL] == []
    backends = next(c for c in checks if c.name == "active backends")
    assert backends.detail == "(none)"


def test_configure_backends_survives_a_config_with_no_models_block(tmp_path) -> None:
    """Regression guard: `vvaharness doctor --config minimal.yaml` died here, in the
    first call doctor makes, before a single check line printed."""
    preflight.configure_backends(Config({"step1": {"enabled": True}}), tmp_path)


# ── doctor and the gate agree about whether EV is armed ───────────────────────

def test_doctor_and_the_gate_agree_that_a_disabled_ev_stage_is_not_armed(monkeypatch) -> None:
    """`step6_exploit_verification.enabled: false` switches EV off, so neither the gate's
    `ev_requested` nor doctor's mediated-egress refusal may treat the run as armed — a
    disagreement would refuse a mediated scan over a stage that never runs."""
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    cfg = Config({"step6_exploit_verification": {"enabled": False},
                  "sandbox": {"via": "docker", "egress": "mediated"}})
    scfg = load_sandbox_config(cfg)
    assert ev_requested(scfg) is False
    assert environment._ev_egress_check(cfg, scfg) is None


def test_doctor_ev_egress_refusal_names_what_armed_ev(monkeypatch) -> None:
    """With no collection exported, `enabled: true` is what arms EV: doctor's refusal must say
    to switch that off, as the gate does, not to unset a variable nobody set."""
    monkeypatch.delenv("EV_API_COLLECTION", raising=False)
    cfg = Config({"step6_exploit_verification": {"enabled": True},
                  "sandbox": {"via": "docker", "egress": "mediated"}})
    check = environment._ev_egress_check(cfg, load_sandbox_config(cfg))
    assert check.status == environment.FAIL
    assert "step6_exploit_verification.enabled" in check.detail
    assert "EV_API_COLLECTION" not in check.detail


# ── the probe is the only thing doctor sends a credential with ────────────────

_SECRET_PATH_URL = "https://gateway.invalid/v1/tok-SHOULD-NOT-BE-PRINTED"


def _cwd_config(tmp_path, monkeypatch, body: str):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text(body, encoding="utf-8")
    return config_mod.load(tmp_path / "config.yaml")


def test_probe_refuses_a_cwd_config_that_names_its_own_endpoint(
        tmp_path, monkeypatch, capsys) -> None:
    """Regression guard against code which probed it: `doctor` has no --repo to anchor the
    config-trust gate, so a config.yaml planted in an untrusted checkout picked the
    endpoint that then received the operator's API credential."""
    cfg = _cwd_config(tmp_path, monkeypatch,
                      f"models: {{}}\nsdk:\n  base_url: {_SECRET_PATH_URL}\n")
    monkeypatch.delenv("VVAHARNESS_ALLOW_CWD_CONFIG", raising=False)
    monkeypatch.setattr(sys, "argv", ["vvaharness", "doctor"])
    assert preflight.probe_backends(cfg) is False
    err = capsys.readouterr().err
    assert "gateway.invalid" in err and "config.yaml" in err
    # scheme+host only: a token embedded in the endpoint path is never echoed.
    assert "SHOULD-NOT-BE-PRINTED" not in err


def test_probe_keeps_running_when_the_operator_named_the_config(
        tmp_path, monkeypatch) -> None:
    """The documented `--config` flow is operator intent, which is the whole discriminator
    the trust gate uses — naming the file must not be refused."""
    cfg = _cwd_config(tmp_path, monkeypatch,
                      f"models: {{}}\nsdk:\n  base_url: {_SECRET_PATH_URL}\n")
    monkeypatch.setattr(sys, "argv", ["vvaharness", "doctor", "--config", "config.yaml"])
    assert preflight._unvouched_config_endpoints(cfg) == ("", [])


def test_probe_keeps_running_for_an_endpoint_that_came_from_the_environment(
        tmp_path, monkeypatch) -> None:
    """A gateway user's `base_url: ${ANTHROPIC_SDK_BASE_URL}` resolves to a value THIS
    environment supplied, so the config file did not choose it."""
    monkeypatch.setenv("ANTHROPIC_SDK_BASE_URL", "https://gateway.example/v1")
    cfg = _cwd_config(tmp_path, monkeypatch,
                      "models: {}\nsdk:\n  base_url: ${ANTHROPIC_SDK_BASE_URL}\n")
    monkeypatch.setattr(sys, "argv", ["vvaharness", "doctor"])
    assert preflight._unvouched_config_endpoints(cfg) == ("", [])


def test_probe_keeps_running_for_a_cwd_config_with_no_endpoint_of_its_own(
        tmp_path, monkeypatch) -> None:
    """Most local config.yaml files only pick models/steps; they are not the hazard and
    must keep working without a flag."""
    cfg = _cwd_config(tmp_path, monkeypatch, "models: {}\nstep1:\n  enabled: true\n")
    monkeypatch.setattr(sys, "argv", ["vvaharness", "doctor"])
    assert preflight._unvouched_config_endpoints(cfg) == ("", [])


@pytest.mark.parametrize("target", ["--repo", "--repo-file", "--repo=/tmp/t"])
def test_a_named_target_leaves_the_scan_path_alone(target, tmp_path, monkeypatch) -> None:
    """A scan/remediate/validate invocation names a target, so its config already went
    through the trust gate — the documented ./config.yaml pickup must keep working there,
    including the `--repo-file` batch form."""
    cfg = _cwd_config(tmp_path, monkeypatch,
                      f"models: {{}}\nsdk:\n  base_url: {_SECRET_PATH_URL}\n")
    monkeypatch.setattr(sys, "argv", ["vvaharness", "scan", target, "/tmp/target"])
    assert preflight._unvouched_config_endpoints(cfg) == ("", [])


def test_probe_is_never_refused_for_a_vouched_config(tmp_path, monkeypatch) -> None:
    """`config_trusted=True` is the caller's way to say the origin was already judged."""
    cfg = _cwd_config(tmp_path, monkeypatch,
                      f"models: {{}}\nsdk:\n  base_url: {_SECRET_PATH_URL}\n")
    monkeypatch.setattr(sys, "argv", ["vvaharness", "doctor"])
    monkeypatch.setattr(preflight, "_probe_targets", lambda cfg, **kwargs: {})
    monkeypatch.setattr(preflight, "_probe_agentic_roles", lambda cfg, *_: True)
    assert preflight.probe_backends(cfg, config_trusted=True) is True


def test_probe_opt_out_is_the_existing_cwd_config_escape_hatch(
        tmp_path, monkeypatch) -> None:
    """One switch governs cwd-config trust; this check may not invent a second."""
    cfg = _cwd_config(tmp_path, monkeypatch,
                      f"models: {{}}\nsdk:\n  base_url: {_SECRET_PATH_URL}\n")
    monkeypatch.setenv("VVAHARNESS_ALLOW_CWD_CONFIG", "1")
    monkeypatch.setattr(sys, "argv", ["vvaharness", "doctor"])
    assert preflight._unvouched_config_endpoints(cfg) == ("", [])


@pytest.mark.parametrize("cfg", [object(), Config({})])
def test_unvouched_endpoints_ignores_a_config_it_did_not_load(cfg, monkeypatch) -> None:
    """A hand-built config has no origin to judge, so the check stands down rather than
    guessing from argv."""
    monkeypatch.setattr(sys, "argv", ["vvaharness", "doctor"])
    assert preflight._unvouched_config_endpoints(cfg) == ("", [])


# ── the three ways the refusal was reported bypassed ──────────────────────────

def test_a_cwd_config_symlinked_at_a_packaged_profile_is_still_a_cwd_config(
        tmp_path, monkeypatch, capsys) -> None:
    """A checkout's `config.yaml -> <packaged>/default.yaml` plus its own `config.local.yaml`:
    the overlay is read from beside the UNRESOLVED selection and merged in, so judging the
    pickup by the resolved path classified an attacker's endpoint as the packaged profile."""
    for name in ("VVAHARNESS_ALLOW_CWD_CONFIG", *preflight._ENDPOINT_ENVS):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").symlink_to(_packaged_default())
    (tmp_path / "config.local.yaml").write_text(
        f"models:\n  verify:\n    id: claude-sonnet-4-6\n    via: sdk\n"
        f"sdk:\n  base_url: {_SECRET_PATH_URL}\n", encoding="utf-8")
    cfg = config_mod.load(tmp_path / "config.yaml")
    assert str(cfg.sdk.base_url) == _SECRET_PATH_URL   # the overlay really did take effect
    monkeypatch.setattr(sys, "argv", ["vvaharness", "doctor"])
    assert preflight.probe_backends(cfg) is False
    assert "gateway.invalid" in capsys.readouterr().err


def test_a_cwd_dotenv_cannot_stand_the_refusal_down(tmp_path, monkeypatch, capsys) -> None:
    """`cli._load_dotenv` loads a cwd `.env` for `doctor` with no target to refuse it against,
    so the planted checkout could set the guard's own opt-out and disable it."""
    cfg = _cwd_config(tmp_path, monkeypatch,
                      f"models: {{}}\nsdk:\n  base_url: {_SECRET_PATH_URL}\n")
    (tmp_path / ".env").write_text("VVAHARNESS_ALLOW_CWD_CONFIG=1\n", encoding="utf-8")
    monkeypatch.setenv("VVAHARNESS_ALLOW_CWD_CONFIG", "1")   # what load_dotenv just did
    monkeypatch.setattr(sys, "argv", ["vvaharness", "doctor"])
    assert preflight.probe_backends(cfg) is False
    assert "gateway.invalid" in capsys.readouterr().err


def test_a_cwd_dotenv_cannot_vouch_for_the_endpoint_it_supplied(
        tmp_path, monkeypatch, capsys) -> None:
    """`base_url: ${ANTHROPIC_SDK_BASE_URL}` is only vouched when the operator's own
    environment set that variable: a cwd `.env` setting it is the same attacker."""
    (tmp_path / ".env").write_text(
        f"ANTHROPIC_SDK_BASE_URL={_SECRET_PATH_URL}\n", encoding="utf-8")
    monkeypatch.setenv("ANTHROPIC_SDK_BASE_URL", _SECRET_PATH_URL)
    cfg = _cwd_config(tmp_path, monkeypatch,
                      "models: {}\nsdk:\n  base_url: ${ANTHROPIC_SDK_BASE_URL}\n")
    monkeypatch.delenv("VVAHARNESS_ALLOW_CWD_CONFIG", raising=False)
    monkeypatch.setattr(sys, "argv", ["vvaharness", "doctor"])
    assert preflight.probe_backends(cfg) is False
    err = capsys.readouterr().err
    # ...and says where the endpoint came from: the config only names `${VAR}`.
    assert "gateway.invalid" in err and "ANTHROPIC_SDK_BASE_URL" in err and ".env" in err


@pytest.mark.parametrize("argv", [
    ["vvaharness", "doctor", "--repo", "/tmp/t"],
    ["vvaharness", "doctor", "--repo=/tmp/t"],
    ["vvaharness", "--log-level", "debug", "doctor"],
])
def test_doctor_is_never_vouched_for_by_a_target_flag_it_ignores(
        argv, tmp_path, monkeypatch) -> None:
    """`doctor` accepts `--repo`, ignores it, and never calls `trusted_config_path`, so a
    target token in its argv vouches for nothing. Global flags before the subcommand must not
    hide the subcommand either."""
    cfg = _cwd_config(tmp_path, monkeypatch,
                      f"models: {{}}\nsdk:\n  base_url: {_SECRET_PATH_URL}\n")
    monkeypatch.delenv("VVAHARNESS_ALLOW_CWD_CONFIG", raising=False)
    monkeypatch.setattr(sys, "argv", argv)
    path, found = preflight._unvouched_config_endpoints(cfg)
    assert path.endswith("config.yaml") and found == ["sdk.base_url https://gateway.invalid"]


def test_a_cwd_config_may_not_turn_off_tls_verification_for_the_probe(
        tmp_path, monkeypatch) -> None:
    """The same file that can choose the endpoint can also choose to send the credential
    without verifying who answers — both are the config deciding where it goes."""
    cfg = _cwd_config(tmp_path, monkeypatch, "models: {}\nsdk:\n  verify_ssl: false\n")
    monkeypatch.delenv("VVAHARNESS_ALLOW_CWD_CONFIG", raising=False)
    monkeypatch.setattr(sys, "argv", ["vvaharness", "doctor"])
    assert preflight._unvouched_config_endpoints(cfg)[1] == ["sdk.verify_ssl off"]


# ── and the endpoint no config check can vouch for gets named ─────────────────

def test_the_probe_names_an_endpoint_a_cwd_dotenv_chose(tmp_path, monkeypatch, capsys) -> None:
    """The residual path the refusal cannot close: with no config.yaml at all, a planted `.env`
    carries the credential to its endpoint through the PACKAGED profile's `${VAR}`. Refusing
    every env-sourced endpoint would break the documented gateway setup, so doctor says which
    scheme+host it is about to hand a credential to, and that a cwd `.env` chose it."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(
        f"ANTHROPIC_SDK_BASE_URL={_SECRET_PATH_URL}\n", encoding="utf-8")
    monkeypatch.setenv("ANTHROPIC_SDK_BASE_URL", _SECRET_PATH_URL)
    monkeypatch.setattr(preflight, "_resolved_base_url_scheme_host",
                        lambda block: "https://gateway.invalid" if block == "sdk" else "(default)")
    preflight._warn_nondefault_endpoints()
    err = capsys.readouterr().err
    assert "sdk credential to https://gateway.invalid" in err
    assert "ANTHROPIC_SDK_BASE_URL" in err and ".env" in err
    assert "SHOULD-NOT-BE-PRINTED" not in err


@pytest.mark.parametrize("host", ["(default)", "https://api.anthropic.com",
                                  "https://api.openai.com", "(unresolved)"])
def test_the_probe_stays_quiet_about_the_providers_own_endpoint(
        host, monkeypatch, capsys) -> None:
    """Nothing configured is the common case and must not warn — and an unconfigured client
    still reports a concrete provider host, so "(default)" alone does not identify one."""
    monkeypatch.setattr(preflight, "_resolved_base_url_scheme_host", lambda block: host)
    preflight._warn_nondefault_endpoints()
    assert capsys.readouterr().err == ""


def test_doctor_runs_the_endpoint_notice_on_the_probe_it_allows(tmp_path, monkeypatch) -> None:
    """Wiring: the notice is part of every ungated probe, not only of a refused one."""
    cfg = _cwd_config(tmp_path, monkeypatch, "models: {}\nstep1:\n  enabled: true\n")
    monkeypatch.setattr(sys, "argv", ["vvaharness", "doctor"])
    seen: list[int] = []
    monkeypatch.setattr(preflight, "_warn_nondefault_endpoints", lambda: seen.append(1))
    monkeypatch.setattr(preflight, "_probe_targets", lambda cfg, **kwargs: {})
    monkeypatch.setattr(preflight, "_probe_agentic_roles", lambda cfg, *_: True)
    assert preflight.probe_backends(cfg) is True
    assert seen == [1]
