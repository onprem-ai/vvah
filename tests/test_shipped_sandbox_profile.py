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

"""Shipped-profile pins: sandbox.yaml's two-axis/EV-role/inject drift, and "no shipped profile
grants Bash". Plus unit pins for the doctor sandbox-readiness checks."""

from __future__ import annotations

import importlib
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from fixtures.docker_fakes import FakeDockerClient

from vvaharness import config as config_mod
from vvaharness.backends.sandbox.config import load_sandbox_config
from vvaharness.backends.sandbox.docker import egress
from vvaharness.backends.sandbox.models import SandboxEgress, SandboxFs
from vvaharness.config import Config
from vvaharness.util import environment

_PROFILE_DIR = Path(__file__).resolve().parent.parent / "vvaharness" / "config" / "profiles"
_PROFILES = sorted(p.stem for p in _PROFILE_DIR.glob("*.yaml"))
assert _PROFILES, f"no shipped profiles discovered under {_PROFILE_DIR}"
_SANDBOX_IMAGE = "vvaharness-sandbox:local"


def _keyed(tree: object, wanted: str, where: str = "") -> Iterator[tuple[str, object]]:
    """Every value under *tree* stored at key *wanted*, with the dotted path it sits at."""
    if isinstance(tree, dict):
        for key, value in tree.items():
            path = f"{where}.{key}" if where else str(key)
            if key == wanted:
                yield path, value
            else:
                yield from _keyed(value, wanted, path)


def _grants_shell(tool: object) -> bool:
    """Whether an `allowed_tools` entry grants a shell: bare `Bash` or a scoped `Bash(...)`."""
    return isinstance(tool, str) and (tool == "Bash" or tool.startswith("Bash("))


@pytest.mark.parametrize("profile", _PROFILES)
def test_no_shipped_profile_grants_bash(profile: str) -> None:
    """No shipped profile may give an agent a host shell -- a prompt-injected agent with one is
    RCE on the scanner. Two ways to grant it, both checked wherever they sit so a step that gains
    the knob later is covered without editing this test: a `Bash`/`Bash(...)` entry in any
    `allowed_tools`, and a truthy `bash` step flag. The flag check mirrors the runtime, which is
    `bool(getattr(sN, "bash", False))` (s2/s4/session.py) -- so the YAML string `"false"`, `1`
    and any non-empty value all enable the shell and must all trip this pin, not just `true`."""
    data = config_mod.load(_PROFILE_DIR / f"{profile}.yaml")._data
    tool_lists = dict(_keyed(data, "allowed_tools"))
    assert "step4.allowed_tools" in tool_lists, f"{profile}.yaml: found no allowed_tools to check"
    via_tools = sorted(path for path, tools in tool_lists.items()
                       if any(_grants_shell(t) for t in (tools or [])))
    via_flag = sorted(path for path, on in _keyed(data, "bash") if bool(on))
    assert not via_tools, f"{profile}.yaml grants a shell via allowed_tools at {via_tools}"
    assert not via_flag, f"{profile}.yaml grants a shell via a truthy bash flag at {via_flag}"


def _sandbox_cfg():
    cfg = config_mod.load(_PROFILE_DIR / "sandbox.yaml")
    return cfg, load_sandbox_config(cfg)


def test_shipped_sandbox_profile_uses_two_axis_spelling() -> None:
    """The repo stays writable, so S2/S4 get the packaged skills and an opted-in S10 can edit; the
    network reaches the model endpoints and nothing else (`mediated`, no grants): exploit
    verification and the report upload need a copy that sets `scoped` with the grants it wants."""
    _, scfg = _sandbox_cfg()
    assert scfg.via == "docker"
    assert scfg.fs is SandboxFs.WORKSPACE_WRITE
    assert scfg.egress is SandboxEgress.MEDIATED
    assert scfg.egress_grants == frozenset()


def test_shipped_sandbox_profile_declares_containment_escape_hatches_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An absent image is a build instruction and DOCKER_HOST elsewhere is another machine;
    the shipped profile must not pre-open either escape hatch."""
    # A provider default joins only while nothing names that provider's endpoint, and the ingest
    # grant adds a host when VVAHARNESS_INGEST_URL is set -- clear all so the pin is hermetic.
    for name in ("ANTHROPIC_SDK_BASE_URL", "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL",
                 "VVAHARNESS_INGEST_URL"):
        monkeypatch.delenv(name, raising=False)
    _, scfg = _sandbox_cfg()
    assert scfg.allow_pull is False
    assert scfg.allow_remote_daemon is False
    # Exact, not just membership: every role routes to Anthropic and no endpoint env is set, so
    # the one reachable host is api.anthropic.com -- api.openai.com must no longer be allowlisted,
    # and no cleartext host opens port 80. The ingest grant adds nothing without an ingest_url.
    assert scfg.egress_allowlist == ("api.anthropic.com",)
    assert scfg.egress_cleartext == ()


def test_shipped_sandbox_profile_ships_ev_roles() -> None:
    """Regression guard against code which has no models.exploit_verification block at all,
    so an armed EV run against this profile fails startup."""
    cfg, _ = _sandbox_cfg()
    section = cfg.models.exploit_verification
    for purpose in ("judge", "classify"):
        node = getattr(section, purpose)
        assert node.via == "deepagents"
        assert node.provider == "anthropic"


def test_shipped_sandbox_profile_routes_every_role_through_deepagents_and_adds_no_env() -> None:
    """`via: cli` roles, and S11 on `via: sdk`, cannot run in the image, and `env_allowlist`
    would carry host variables past the per-egress families: the shipped profile uses neither."""
    from vvaharness.orchestrator.config_paths import _iter_model_roles

    cfg, scfg = _sandbox_cfg()
    roles = dict(_iter_model_roles(cfg))
    assert {"deepdive", "verify", "remediate", "validate"} <= set(roles)
    assert {role: node.via for role, node in roles.items() if node.via != "deepagents"} == {}
    assert scfg.env_allowlist == ()


def test_shipped_sandbox_profile_step_flags_and_inject() -> None:
    """Pins the inject paths and the S10/S11 defaults, which can drift silently. Like
    default.yaml, the shipped profile stops after S9: S10 and S11 are opt-in."""
    # Off like every shipped profile: S10 edits the target's source, so a run opts in by overlay
    cfg, _ = _sandbox_cfg()
    assert cfg.step_remediate.enabled is False
    assert cfg.step_validate.enabled is False
    assert cfg.inject.cve_file == "../../../inputs/known_cves.json"
    assert cfg.inject.controls_file == "../../../inputs/design_controls.yaml"
    assert cfg.inject.cmdb_file == "../../../inputs/cmdb.csv"


def _client(labels=None, missing=()):
    """The shared fake daemon (tests/fixtures/docker_fakes.py); *missing* names absent tags.

    Shared so every test sees the fields a real image carries, including the `.id` that
    `client._pinned` requires.
    """
    return FakeDockerClient(labels=labels, missing=missing)


def _hide_docker_extra(monkeypatch) -> None:
    """Make `from ...sandbox.docker import client` raise ImportError, as a missing extra does.

    `None` in sys.modules is the standard way (PEP 328), but it is not enough on its own:
    once another test has imported the submodule, `from pkg import client` satisfies itself
    from the parent package's ATTRIBUTE and never consults sys.modules — so drop that too.
    """
    pkg = importlib.import_module("vvaharness.backends.sandbox.docker")
    monkeypatch.delattr(pkg, "client", raising=False)
    monkeypatch.setitem(sys.modules, "vvaharness.backends.sandbox.docker.client", None)


def test_doctor_fails_closed_when_docker_extra_is_missing(monkeypatch) -> None:
    """Regression guard against code which returns WARN for a missing docker extra even
    though via:docker was explicitly requested."""
    _hide_docker_extra(monkeypatch)
    status, cli, detail = environment._sandbox_daemon_detail()
    assert status == environment.FAIL
    assert cli is None
    assert "docker extra not installed" in detail


def test_image_version_check_never_pulls_and_warns_on_mismatch(monkeypatch) -> None:
    """A present-but-stale image WARNs: it still runs, but with old detection logic."""
    monkeypatch.setattr(environment.importlib.metadata, "version", lambda name: "9.9.9")
    client = _client(labels={"org.vvaharness.image-version": "1.0.0"})
    check = environment._image_version_check(client, _SANDBOX_IMAGE)
    assert check.status == environment.WARN
    assert "9.9.9" in check.detail and "1.0.0" in check.detail


def test_image_version_check_fails_closed_when_image_absent() -> None:
    """A missing image blocks (required=True) via `images.get`, never `require_image`."""
    check = environment._image_version_check(_client(missing=[_SANDBOX_IMAGE]), _SANDBOX_IMAGE)
    assert check.status == environment.FAIL and check.required is True
    assert "doctor never pulls" in check.detail


def test_image_version_check_still_fails_under_allow_pull() -> None:
    """allow_pull lets a SCAN fetch the image; doctor still reports it absent and says so,
    because a readiness check must never acquire what it is checking for."""
    check = environment._image_version_check(
        _client(missing=[_SANDBOX_IMAGE]), _SANDBOX_IMAGE, allow_pull=True)
    assert check.status == environment.FAIL
    assert "allow_pull" in check.detail


def test_daemon_endpoint_check_flags_a_remote_daemon(monkeypatch) -> None:
    """A remote daemon is reported by name: none of the plan's mount paths exist there."""
    monkeypatch.setenv("DOCKER_HOST", "tcp://build-host.example:2376")
    check = environment._daemon_endpoint_check(_client())
    assert check.status == environment.WARN
    assert "REMOTE" in check.detail and "27.0.0" in check.detail


def test_daemon_endpoint_check_accepts_the_local_socket(monkeypatch) -> None:
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    check = environment._daemon_endpoint_check(_client())
    assert check.status == environment.OK
    assert "local" in check.detail


def test_state_dir_fs_check_never_raises_and_names_the_path(tmp_path, monkeypatch) -> None:
    """Advisory only: an undetermined fstype must be OK, never a doctor failure."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    check = environment.state_dir_fs_check()
    assert check.status in (environment.OK, environment.WARN)
    assert str(tmp_path / "state") in check.detail


def test_state_dir_fs_check_warns_on_a_network_filesystem(tmp_path, monkeypatch) -> None:
    """SQLite WAL over NFS/SMB can corrupt the DB, and a contained run mounts that
    same directory — so the operator has to be told."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(environment, "_mount_fstype", lambda path: "nfs4")
    check = environment.state_dir_fs_check()
    assert check.status == environment.WARN
    assert "nfs4" in check.detail and "VVAHARNESS_STATE_DIR" in check.detail


def test_ev_reachability_check_is_none_when_ev_will_not_run(monkeypatch) -> None:
    monkeypatch.delenv("EV_API_COLLECTION", raising=False)
    cfg = Config({"step6_exploit_verification": {"enabled": "auto"}})
    assert environment._ev_reachability_check(cfg) is None


def test_ev_reachability_check_warns_on_unreachable_target(monkeypatch) -> None:
    """An EV-armed profile whose target port refuses connections WARNs by name, never
    raises: a contained run reaches that port through host.docker.internal."""
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    monkeypatch.setenv("EV_TARGET_URL", "http://127.0.0.1:1")
    cfg = Config({"step6_exploit_verification": {"enabled": "auto"}})
    check = environment._ev_reachability_check(cfg)
    assert check is not None and check.status == environment.WARN
    assert "127.0.0.1:1" in check.detail


def test_ev_reachability_check_never_contacts_a_non_local_target(monkeypatch) -> None:
    """Regression guard: doctor opened a TCP connection to whatever EV_TARGET_URL named,
    the one EV contact that skipped the loopback-only envelope."""
    def refuse(*_a, **_k):
        raise AssertionError("doctor connected to a non-local EV target")

    monkeypatch.setattr(environment.socket, "create_connection", refuse)
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    cfg = Config({"step6_exploit_verification": {"enabled": "auto"}})
    for target in ("http://203.0.113.5:8080", "http://[::1"):
        monkeypatch.setenv("EV_TARGET_URL", target)
        check = environment._ev_reachability_check(cfg)
        assert check is not None and check.status == environment.FAIL, target
        assert "nothing was probed" in check.detail


def test_ev_reachability_check_fails_cleanly_on_an_invalid_port(monkeypatch) -> None:
    """Regression guard against a traceback: the host passes the loopback check, and the
    port was read after it without a guard, so `doctor` died on `ValueError`."""
    def refuse(*_a, **_k):
        raise AssertionError("doctor probed a port it could not read")

    monkeypatch.setattr(environment.socket, "create_connection", refuse)
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    cfg = Config({"step6_exploit_verification": {"enabled": "auto"}})
    for target in ("http://127.0.0.1:99999", "http://127.0.0.1:80a"):
        monkeypatch.setenv("EV_TARGET_URL", target)
        check = environment._ev_reachability_check(cfg)
        assert check is not None and check.status == environment.FAIL, target
        assert "names no valid port" in check.detail and "nothing was probed" in check.detail


def test_ev_reachability_check_agrees_with_the_scan_on_a_target_without_a_scheme(
    monkeypatch,
) -> None:
    """The scan applies the loopback envelope to EV_TARGET_URL exactly as written and finds no
    host in `127.0.0.1:5000`. doctor used to prepend `http://` first, so it reported a target the
    scan then refused; the two must give the same answer for the same value."""
    from vvaharness.exploit_verification import safety

    def refuse(*_a, **_k):
        raise AssertionError("doctor probed a target the scan would reject")

    monkeypatch.setattr(environment.socket, "create_connection", refuse)
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    monkeypatch.setenv("EV_TARGET_URL", "127.0.0.1:5000")
    cfg = Config({"step6_exploit_verification": {"enabled": "auto"}})

    with pytest.raises(safety.SafetyError):
        safety.check_allowed("127.0.0.1:5000")  # what the scan does with the value as written
    check = environment._ev_reachability_check(cfg)
    assert check is not None and check.status == environment.FAIL
    assert "scheme" in check.detail and "nothing was probed" in check.detail


@pytest.mark.parametrize("target", ["//127.0.0.1:5000", "ftp://127.0.0.1:5000"])
def test_ev_reachability_check_fails_a_loopback_target_the_scan_cannot_send_to(
    monkeypatch, target: str
) -> None:
    """Both pass the loopback envelope, but EV sends only to an http(s) URL, so the scan refuses
    them; doctor used to probe the port and pass them."""
    def refuse(*_a, **_k):
        raise AssertionError("doctor probed a target the scan cannot send to")

    monkeypatch.setattr(environment.socket, "create_connection", refuse)
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    monkeypatch.setenv("EV_TARGET_URL", target)
    cfg = Config({"step6_exploit_verification": {"enabled": "auto"}})
    check = environment._ev_reachability_check(cfg)
    assert check is not None and check.status == environment.FAIL
    assert "scheme" in check.detail and "nothing was probed" in check.detail


@pytest.mark.parametrize("target", [
    "//user:pw-s3cr3t@127.0.0.1:5000",          # no scheme
    "http://user:pw/s3cr3t@127.0.0.1:5000",     # a "/" in the password ends the host for urllib
    "http://user:pw?s3cr3t@127.0.0.1:5000",
    "http://user:pw-s3cr3t@203.0.113.5:8080",   # not local
    "http://user:pw-s3cr3t@[::1",               # not parseable: the envelope's message quotes it
    "http://user:pw-s3cr3t@127.0.0.1:99999",    # no valid port
])
def test_ev_reachability_check_never_prints_the_password_in_the_target(
    monkeypatch, target: str
) -> None:
    def refuse(*_a, **_k):
        raise AssertionError("doctor probed a target it should have refused")

    monkeypatch.setattr(environment.socket, "create_connection", refuse)
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    monkeypatch.setenv("EV_TARGET_URL", target)
    cfg = Config({"step6_exploit_verification": {"enabled": "auto"}})
    check = environment._ev_reachability_check(cfg)
    assert check is not None and check.status == environment.FAIL
    assert "s3cr3t" not in check.detail


@pytest.mark.parametrize("target", [
    "127.0.0.1:5000",                # no scheme
    "http://203.0.113.5:8080",       # not local
    "http://127.0.0.1:99999",        # no valid port
])
@pytest.mark.parametrize("contained", [True, False])
def test_a_target_the_scan_refuses_is_a_blocking_doctor_issue(
    monkeypatch, target: str, contained: bool
) -> None:
    """The row was a FAIL that did not count, so doctor printed ✗, then "0 blocking issue(s)",
    and exited 0 for a target the scan refuses at its start."""
    def refuse(*_a, **_k):
        raise AssertionError("doctor probed a target it should have refused")

    monkeypatch.setattr(environment.socket, "create_connection", refuse)
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    monkeypatch.setenv("EV_TARGET_URL", target)
    cfg = Config({"step6_exploit_verification": {"enabled": "auto"}})
    check = environment._ev_reachability_check(cfg, contained=contained)
    assert check is not None and check.status == environment.FAIL and check.required
    assert environment.summarize([check])[2] == 1


def test_an_unset_target_blocks_and_does_not_claim_the_collection_is_set(monkeypatch) -> None:
    """The scan stops with exit 2 on an unset EV_TARGET_URL, so doctor blocks on it too. And
    `enabled: true` arms exploit verification with no EV_API_COLLECTION, so the row names what
    armed it, not the variable."""
    monkeypatch.delenv("EV_API_COLLECTION", raising=False)
    monkeypatch.delenv("EV_TARGET_URL", raising=False)
    cfg = Config({"step6_exploit_verification": {"enabled": True}})
    check = environment._ev_reachability_check(cfg, contained=False)
    assert check is not None and check.status == environment.FAIL and check.required
    assert "EV_TARGET_URL is not set" in check.detail
    assert "EV_API_COLLECTION" not in check.detail


@pytest.mark.parametrize("target", [
    "http://admin:pw#s3cr3t@127.0.0.1:5000",
    "http://admin:pw/s3cr3t@127.0.0.1:5000",
    "http://admin:pw?s3cr3t@127.0.0.1:5000",
])
def test_a_target_whose_password_hides_the_host_never_quotes_the_username(
    monkeypatch, target: str
) -> None:
    """urllib reads such a host from inside the userinfo, so the envelope's refusal named the
    username as the host."""
    def refuse(*_a, **_k):
        raise AssertionError("doctor probed a target it should have refused")

    monkeypatch.setattr(environment.socket, "create_connection", refuse)
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    monkeypatch.setenv("EV_TARGET_URL", target)
    cfg = Config({"step6_exploit_verification": {"enabled": "auto"}})
    check = environment._ev_reachability_check(cfg, contained=False)
    assert check is not None and check.status == environment.FAIL and check.required
    assert "admin" not in check.detail and "s3cr3t" not in check.detail
    assert "percent-encode" in check.detail


def test_an_at_sign_in_the_target_path_is_still_accepted(monkeypatch) -> None:
    """Only a misread userinfo changes the message: an `@` in the path is a valid target."""
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    monkeypatch.setenv("EV_TARGET_URL", "http://127.0.0.1:1/users/a@example.com")
    cfg = Config({"step6_exploit_verification": {"enabled": "auto"}})
    check = environment._ev_reachability_check(cfg, contained=False)
    assert check is not None and check.status == environment.WARN   # port 1 does not answer


def test_doctor_judges_the_ev_target_on_a_profile_without_a_sandbox(monkeypatch) -> None:
    """A profile with no Docker sandbox got no EV target row at all; it gets one now, and a
    Docker sandbox profile keeps its own `sandbox EV reachability` row instead of a second one."""
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    monkeypatch.setenv("EV_TARGET_URL", "http://127.0.0.1:1")
    checks = environment.ev_target_checks(
        Config({"step6_exploit_verification": {"enabled": "auto"}}))
    assert [(c.name, c.status) for c in checks] == [("EV target", environment.WARN)]
    assert "host.docker.internal" not in checks[0].detail
    contained = Config({"step6_exploit_verification": {"enabled": "auto"},
                        "sandbox": {"via": "docker", "egress": "open"}})
    assert environment.ev_target_checks(contained) == []


def test_ev_egress_check_blocks_mediated_plus_armed_ev(monkeypatch) -> None:
    """The gate refuses mediated+EV at preflight; doctor must say so first."""
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    cfg = Config({"step6_exploit_verification": {"enabled": "auto"},
                  "sandbox": {"via": "docker", "egress": "mediated"}})
    check = environment._ev_egress_check(cfg, load_sandbox_config(cfg))
    assert check is not None
    assert check.status == environment.FAIL and check.required is True
    assert "sandbox.egress: open" in check.detail


def _scoped_ev_cfg():
    """An EV-capable copy of the profile: `scoped` with the `ev` grant, EV switched to auto."""
    cfg = Config({"step6_exploit_verification": {"enabled": "auto"},
                  "sandbox": {"via": "docker", "egress": "scoped", "egress_grants": ["ev"]}})
    return cfg, load_sandbox_config(cfg)


def test_ev_egress_check_reports_the_route_a_scoped_ev_profile_gives(monkeypatch) -> None:
    """`scoped` with the `ev` grant is what an armed EV run needs, and doctor shows that row
    passing rather than leaving it out."""
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    cfg, scfg = _scoped_ev_cfg()
    check = environment._ev_egress_check(cfg, scfg)
    assert check is not None and check.status == environment.OK
    assert "scoped with the ev grant" in check.detail


def test_ev_egress_check_blocks_ev_armed_on_the_shipped_mediated_profile(monkeypatch) -> None:
    """The shipped profile is `mediated`, so an armed EV run is refused; doctor says so first."""
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    cfg, scfg = _sandbox_cfg()
    check = environment._ev_egress_check(cfg, scfg)
    assert check is not None and check.status == environment.FAIL


def test_ev_reachability_advice_matches_the_profiles_egress(monkeypatch) -> None:
    """Under scoped the target is reached through a loopback forward, so binding 127.0.0.1 is
    right; the open-mode advice to bind an interface Docker's gateway can reach would mislead."""
    monkeypatch.setenv("EV_API_COLLECTION", "/tmp/does-not-need-to-exist.json")
    monkeypatch.setenv("EV_TARGET_URL", "http://127.0.0.1:1")
    cfg, scfg = _scoped_ev_cfg()
    scoped = environment._ev_reachability_check(cfg, scfg)
    assert scoped is not None and scoped.status == environment.WARN
    assert "forwards this port" in scoped.detail and "gateway can reach" not in scoped.detail
    opened = environment._ev_reachability_check(cfg, _egress_cfg("open"))
    assert opened is not None and "gateway can reach" in opened.detail


def test_the_shipped_sandbox_profile_bounds_a_contained_run() -> None:
    """With no limit, a run stalled on a lost network waits forever; the shipped profile caps it."""
    _, scfg = _sandbox_cfg()
    assert scfg.timeout_seconds == 28800


def _egress_cfg(egress: str):
    return load_sandbox_config(Config({"sandbox": {"via": "docker", "egress": egress}}))


def test_egress_proxy_image_is_not_checked_when_egress_is_open() -> None:
    assert environment._egress_image_checks(_client(), _egress_cfg("open")) == []


def test_egress_proxy_image_blocks_when_the_sidecar_tag_is_absent() -> None:
    """Mediation cannot be delivered without the sidecar, and that image is never pulled
    — not even under allow_pull — so an absent tag has to block before the run starts."""
    checks = environment._egress_image_checks(_client(missing=[egress.PROXY_IMAGE]),
                                              _egress_cfg("mediated"))
    assert [c.status for c in checks] == [environment.FAIL]
    assert checks[0].required is True
    assert "vvaharness-egress:local" in checks[0].detail
    assert "never pulled" in checks[0].detail


def test_egress_proxy_image_reports_the_allowlist_size(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provider hosts are derived even with an empty operator list, so a mediated run
    is usable as shipped rather than refusing every CONNECT."""
    _clear_endpoint_env(monkeypatch)
    checks = environment._egress_image_checks(_client(labels={}), _sandbox_cfg()[1])
    assert [c.status for c in checks] == [environment.OK]
    assert "mediated egress allowlists 1 host(s): api.anthropic.com" in checks[0].detail
    assert "from the environment" not in checks[0].detail


def _clear_endpoint_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unset every variable that adds a host, so the row counts only what a test sets."""
    for name in ("ANTHROPIC_SDK_BASE_URL", "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL",
                 "VVAHARNESS_INGEST_URL"):
        monkeypatch.delenv(name, raising=False)


def test_egress_proxy_row_counts_the_gateway_the_environment_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The documented gateway setup puts the endpoint in ANTHROPIC_BASE_URL, which the run
    allowlists at start (`with_env_hosts`); doctor must count it, not say 0 hosts."""
    _clear_endpoint_env(monkeypatch)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://gw.corp.example/")
    checks = environment._egress_image_checks(_client(labels={}), _sandbox_cfg()[1])
    assert [c.status for c in checks] == [environment.OK]
    assert ("mediated egress allowlists 1 host(s): gw.corp.example (from the environment)"
            in checks[0].detail)


def test_egress_proxy_row_counts_grant_and_environment_hosts_under_scoped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The scoped case undercounted the same way: the gateway joins the grant's host. A profile
    naming no model keeps the OpenAI default too, since nothing names that provider's endpoint."""
    _clear_endpoint_env(monkeypatch)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://gw.corp.example/")
    plugin = {"name": "semgrep", "configs": [], "rulesets": ["p/python"]}
    scfg = load_sandbox_config(Config({
        "sandbox": {"via": "docker", "egress": "scoped", "egress_grants": ["semgrep"]},
        "sdk": {"plugins": [plugin]},
    }))
    detail = environment._egress_image_checks(_client(labels={}), scfg)[0].detail
    assert ("scoped egress allowlists 3 host(s): api.openai.com, "
            "gw.corp.example (from the environment), semgrep.dev; grants: semgrep") in detail


def test_egress_proxy_row_does_not_count_a_loopback_endpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A loopback endpoint names the container itself, so the run never allowlists it."""
    _clear_endpoint_env(monkeypatch)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:8080/")
    detail = environment._egress_image_checks(_client(labels={}), _sandbox_cfg()[1])[0].detail
    assert "allowlists 0 host(s)" in detail
    assert "127.0.0.1" not in detail


def test_egress_proxy_row_blocks_on_an_endpoint_the_run_would_refuse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A malformed endpoint variable fails the run at start; doctor must say so first."""
    _clear_endpoint_env(monkeypatch)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://gw.corp.example:8443/v1")
    checks = environment._egress_image_checks(_client(labels={}), _sandbox_cfg()[1])
    assert [c.status for c in checks] == [environment.FAIL]
    assert checks[0].required is True
    assert "ANTHROPIC_BASE_URL names port 8443" in checks[0].detail


def test_egress_proxy_row_takes_a_userinfo_endpoint_with_a_port_by_its_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`user:pw@host:443` holds two colons; it is the host, not an IPv6 literal to refuse."""
    _clear_endpoint_env(monkeypatch)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://qa-user:qa-S3cret@gw.corp.example:443/")
    checks = environment._egress_image_checks(_client(labels={}), _sandbox_cfg()[1])
    assert [c.status for c in checks] == [environment.OK]
    assert "1 host(s): gw.corp.example (from the environment)" in checks[0].detail
    assert "qa-S3cret" not in checks[0].detail


@pytest.mark.parametrize("url", [
    "https://qa-user:qa-S3cret@gw.corp.example:abc/",
    "qa-user:qa-S3cret@2001:db8::10",
])
def test_egress_proxy_row_refusal_never_quotes_the_userinfo(
    monkeypatch: pytest.MonkeyPatch, url: str,
) -> None:
    """The run's refusal reaches doctor's output and the log: no password in it."""
    _clear_endpoint_env(monkeypatch)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", url)
    checks = environment._egress_image_checks(_client(labels={}), _sandbox_cfg()[1])
    assert [c.status for c in checks] == [environment.FAIL]
    assert "qa-S3cret" not in checks[0].detail
    assert "qa-user" not in checks[0].detail


def test_egress_proxy_row_skips_a_loopback_endpoint_with_userinfo_and_a_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Loopback is skipped whatever the userinfo, as it is without one, not refused by port."""
    _clear_endpoint_env(monkeypatch)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://qa-user:qa-S3cret@localhost:8080/")
    checks = environment._egress_image_checks(_client(labels={}), _sandbox_cfg()[1])
    assert [c.status for c in checks] == [environment.OK]
    assert "allowlists 0 host(s)" in checks[0].detail


def test_loopback_message_quotes_scheme_and_host_only() -> None:
    """The loopback WARN names the endpoint without its userinfo, path or query."""
    from vvaharness.backends.sandbox.models import loopback_message
    msg = loopback_message("ANTHROPIC_BASE_URL",
                           "http://qa-user:qa-S3cret@127.0.0.1:8080/v1?token=qa-T0ken")
    assert "'http://127.0.0.1:8080'" in msg
    assert "qa-S3cret" not in msg
    assert "qa-T0ken" not in msg


@pytest.mark.parametrize("url", [
    "https://qa-user:qa-S3#cret@gw.corp.example:443/",
    "https://qa-user:qa-S3/cret@gw.corp.example",
    "https://qa-user:qa-S3?cret@gw.corp.example",
    "https://qa-user:qa-S3[cret@gw.corp.example",
    "https://qa-user:qa-S3]cret@gw.corp.example",
])
def test_egress_proxy_row_refuses_a_password_urllib_splits_without_quoting_it(
    monkeypatch: pytest.MonkeyPatch, url: str,
) -> None:
    """Regression guard: an unencoded `#`, `/` or `?` in a password ends the netloc early, so
    the username read as the host and the refusal printed the password; a bracket raised a
    ValueError past doctor."""
    _clear_endpoint_env(monkeypatch)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", url)
    checks = environment._egress_image_checks(_client(labels={}), _sandbox_cfg()[1])
    assert [c.status for c in checks] == [environment.FAIL]
    assert "is not a URL vvaharness can read a host from" in checks[0].detail
    assert "qa-S3" not in checks[0].detail
    assert "qa-user" not in checks[0].detail


def test_a_url_without_userinfo_reads_its_host_as_before() -> None:
    """The readability guard changes nothing for an ordinary endpoint."""
    from vvaharness.backends.sandbox.models import host_of, shown
    assert host_of("https://gw.corp.example:443/v1?x=1") == "gw.corp.example"
    assert host_of("gw.corp.example:443") == "gw.corp.example"
    assert host_of("2001:db8::10") == "2001:db8::10"
    assert shown("https://gw.corp.example:443/v1?token=qa-T0ken") == "https://gw.corp.example:443"


def test_sandbox_checks_are_empty_without_a_sandbox_block() -> None:
    """doctor stays silent about containment nobody asked for."""
    assert environment.sandbox_checks(Config({})) == []


def test_sandbox_checks_do_not_check_a_third_party_backend() -> None:
    cfg = Config({"sandbox": {"via": "firecracker"}})
    checks = environment.sandbox_checks(cfg)
    assert [c.status for c in checks] == [environment.WARN]
    assert "third-party backend" in checks[0].detail


def test_sandbox_checks_report_the_axes_the_operator_wrote(monkeypatch) -> None:
    """The first row names what the operator wrote (fs:/egress:), not the internal level name,
    so a reader can match it against their profile."""
    _hide_docker_extra(monkeypatch)
    cfg = Config({"sandbox": {"via": "docker", "fs": "read-only", "egress": "none"}})
    checks = environment.sandbox_checks(cfg)
    assert checks[0].status == environment.FAIL and checks[0].required is True
    assert "fs:read-only egress:none" in checks[0].detail


def _overlaid(models: dict, **steps) -> Config:
    """The shipped sandbox.yaml with a `config.local.yaml`-style overlay of *models* and steps."""
    data = dict(_sandbox_cfg()[0]._data)
    return Config({**data, "models": {**data["models"], **models}, **steps})


def test_the_shipped_sandbox_profile_has_no_route_the_image_cannot_run(monkeypatch) -> None:
    monkeypatch.delenv("EV_API_COLLECTION", raising=False)
    assert environment._image_routes_check(_sandbox_cfg()[0]) is None


def test_doctor_blocks_on_a_cli_role_the_image_cannot_run(monkeypatch) -> None:
    """Regression guard: doctor probed the HOST `claude`, reported 0 blocking issues, and the
    contained scan then failed. The row blocks -- which also skips the live probe -- and is
    shown even when the daemon is unreachable, since it depends only on the profile."""
    _hide_docker_extra(monkeypatch)
    monkeypatch.delenv("EV_API_COLLECTION", raising=False)
    cfg = _overlaid({"deepdive": {"id": "claude-opus-4-7", "via": "cli", "provider": "anthropic"}})
    rows = {c.name: c for c in environment.sandbox_checks(cfg)}
    row = rows["sandbox model routes"]
    assert row.status == environment.FAIL and row.required is True
    assert "models.deepdive (via: cli)" in row.detail
    assert "--no-sandbox" in row.detail


def test_doctor_blocks_on_s10_only_when_it_is_turned_on(monkeypatch) -> None:
    monkeypatch.delenv("EV_API_COLLECTION", raising=False)
    off = _overlaid({"remediate": {"id": "claude-opus-4-7", "via": "cli"}})
    assert environment._image_routes_check(off) is None
    on = _overlaid({"remediate": {"id": "claude-opus-4-7", "via": "cli"}},
                   step_remediate={"enabled": True})
    row = environment._image_routes_check(on)
    assert row is not None and "models.remediate" in row.detail
