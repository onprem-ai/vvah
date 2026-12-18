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

"""The package must import without the ``docker`` distribution.

``docker`` is an optional extra (``pip install '.[sandbox]'``); ``via: none``
(the default) must work on an unextended install, and selecting ``via: docker``
without it must fail with an actionable message, not a raw ImportError.

Run in a subprocess so blocking the import cannot leak into other tests.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap

_SCRIPT = textwrap.dedent(
    """
    import importlib, sys
    from importlib.abc import MetaPathFinder

    class Blocker(MetaPathFinder):
        def find_spec(self, fullname, path=None, target=None):
            if fullname == "docker" or fullname.startswith("docker."):
                raise ImportError("simulated: docker not installed")
            return None

    sys.meta_path.insert(0, Blocker())
    try:
        importlib.import_module("docker")
    except ImportError:
        pass
    else:
        print("BLOCKER_INEFFECTIVE")
        raise SystemExit(2)

    import vvaharness.cli
    from vvaharness.backends.sandbox import get_sandbox

    get_sandbox("none")
    try:
        get_sandbox("docker")
    except RuntimeError as exc:
        print(f"GUARDED {exc}")
    except ImportError as exc:
        print(f"UNGUARDED_IMPORTERROR {exc}")
        raise SystemExit(3) from exc
    else:
        print("NOT_GUARDED")
        raise SystemExit(4)

    print("ALL_OK")
    """
)


def _run_without_docker() -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", _SCRIPT],
        capture_output=True,
        text=True,
        check=False,
    )


def test_package_imports_without_docker_installed() -> None:
    result = _run_without_docker()
    assert "ALL_OK" in result.stdout, result.stdout + result.stderr
    assert result.returncode == 0, result.stdout + result.stderr


# ── contained exploit verification: the host-side wiring ──

from dataclasses import replace  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402

from fixtures.docker_fakes import FakeDockerClient  # noqa: E402

from vvaharness.backends.sandbox import config as sbconfig  # noqa: E402
from vvaharness.backends.sandbox.config import env_policy  # noqa: E402
from vvaharness.backends.sandbox.docker import policy, preflight  # noqa: E402
from vvaharness.backends.sandbox.models import (  # noqa: E402
    EV_HOST_GATEWAY_ENV,
    SANDBOXED_COMMANDS,
    EgressGrant,
    SandboxConfig,
    SandboxConfigError,
    SandboxEgress,
    SandboxFs,
    SandboxUnavailableError,
    is_ev_bridge,
)
from vvaharness.backends.sandbox.remap import filter_env  # noqa: E402

_GATEWAY = "192.168.65.254"
_IPAM = "172.17.0.1"


def _cfg(egress: SandboxEgress = SandboxEgress.OPEN) -> SandboxConfig:
    """A contained profile with EV's axis choice made."""
    return SandboxConfig(
        via="docker", fs=SandboxFs.WORKSPACE_WRITE, egress=egress, image="img:tag",
        env_allowlist=(), timeout_seconds=None, backend_options={},
    )


def _repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A target directory, with the state mount pointed somewhere `preflight` accepts."""
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(state))
    monkeypatch.delenv("EV_API_COLLECTION", raising=False)
    return repo


def _collection(tmp_path: Path) -> Path:
    inputs = tmp_path / "ev-inputs"
    inputs.mkdir()
    collection = inputs / "collection.json"
    collection.write_text("{}", encoding="utf-8")
    return collection


def _client() -> FakeDockerClient:
    """The shared fake daemon (tests/fixtures/docker_fakes.py), answering the gateway probe."""
    return FakeDockerClient(probe_gateway=_GATEWAY, ipam_gateway=_IPAM)


def test_ev_replay_is_contained_like_a_scan() -> None:
    """Regression guard: `ev-replay` was absent from SANDBOXED_COMMANDS, so it judged
    attacker-influenced response data on the host. It takes --repo, so the gate can mount."""
    assert "ev-replay" in SANDBOXED_COMMANDS
    assert {"scan", "remediate"} <= SANDBOXED_COMMANDS


def test_ev_settings_cross_into_the_container() -> None:
    """Regression guard: `EV_` was not an allowed prefix, so EV_API_COLLECTION never
    arrived and a contained EV run silently verified nothing."""
    env = {"EV_API_COLLECTION": "/host/coll.json", "EV_TARGET_URL": "http://localhost:8000",
           "SECRET_TOKEN": "nope"}
    crossed = filter_env(env, env_policy(_cfg()), {}, ())
    assert crossed["EV_API_COLLECTION"] == "/host/coll.json"
    assert crossed["EV_TARGET_URL"] == "http://localhost:8000"
    assert "SECRET_TOKEN" not in crossed


@pytest.mark.parametrize(
    ("egress", "spelled"),
    [
        (SandboxEgress.OPEN, "absolute"),
        (SandboxEgress.OPEN, "relative"),
        (SandboxEgress.SCOPED, "absolute"),
        (SandboxEgress.SCOPED, "relative"),
        (SandboxEgress.SCOPED, "home"),
    ],
)
def test_ev_inputs_are_mounted_and_their_values_remapped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, egress: SandboxEgress, spelled: str
) -> None:
    """The collection is a host path, so it is mounted and its value rewritten to the container
    path, under every egress that verifies. A relative or `~` value means what host EV reads:
    one crossed under `scoped` unchanged, and the gate refused a `~` value as missing."""
    repo = _repo(tmp_path, monkeypatch)
    collection = _collection(tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    value = {"absolute": str(collection), "relative": "ev-inputs/collection.json",
             "home": "~/ev-inputs/collection.json"}[spelled]
    monkeypatch.setenv("EV_API_COLLECTION", value)
    grants = frozenset({EgressGrant.EV}) if egress is SandboxEgress.SCOPED else frozenset()
    cfg = replace(_cfg(egress), egress_grants=grants)
    spec = sbconfig.spec_from(cfg, repo, {})
    targets = {str(m.source): (str(m.target), m.writable) for m in spec.mounts}
    assert targets[str(collection.parent.resolve())] == ("/vvaharness-ev/ev_api_collection", False)
    crossed = filter_env({"EV_API_COLLECTION": value}, env_policy(cfg), {}, spec.mounts)
    assert crossed["EV_API_COLLECTION"] == "/vvaharness-ev/ev_api_collection/collection.json"


def test_a_missing_ev_input_fails_loudly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A named input that cannot travel must refuse, not vanish inside the container."""
    repo = _repo(tmp_path, monkeypatch)
    monkeypatch.setenv("EV_API_COLLECTION", str(tmp_path / "gone.json"))
    with pytest.raises(SandboxUnavailableError, match="does not exist on this host"):
        sbconfig.spec_from(_cfg(), repo, {})


def test_mediated_egress_refuses_an_ev_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """One container runs S0-S11 inline, so it cannot be both mediated and host-reachable."""
    repo = _repo(tmp_path, monkeypatch)
    monkeypatch.setenv("EV_API_COLLECTION", str(_collection(tmp_path)))
    with pytest.raises(SandboxConfigError, match="egress: open"):
        sbconfig.spec_from(_cfg(egress=SandboxEgress.MEDIATED), repo, {})


def test_ev_replay_verifies_without_a_collection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: ev-replay never reads EV_API_COLLECTION, yet only that variable
    gave a contained run its route back to the host, so a replay under `egress: open` could not
    reach the target, and one under `mediated` started a container that could not either."""
    repo = _repo(tmp_path, monkeypatch)
    assert is_ev_bridge(sbconfig.spec_from(_cfg(), repo, {}, command="ev-replay").network)
    assert not is_ev_bridge(sbconfig.spec_from(_cfg(), repo, {}).network)
    with pytest.raises(SandboxConfigError, match="ev-replay sends exploit traffic"):
        sbconfig.spec_from(_cfg(egress=SandboxEgress.MEDIATED), repo, {}, command="ev-replay")


def test_the_oob_listener_is_published_on_an_ephemeral_host_loopback_port(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N concurrent contained EV runs must not collide, and the callback stays off-network."""
    evnet = pytest.importorskip("vvaharness.backends.sandbox.docker.evnet")
    repo = _repo(tmp_path, monkeypatch)
    monkeypatch.setenv("EV_API_COLLECTION", str(_collection(tmp_path)))
    spec = sbconfig.spec_from(_cfg(), repo, {})
    ev = evnet.plan(_client(), spec.image)
    kwargs = policy.derive(spec, preflight.check(spec), ev=ev).container_kwargs()
    assert kwargs["ports"] == {"9090/tcp": ("127.0.0.1", ev.host_port)}
    assert ev.host_port != 0
    assert evnet.reserve_host_port() != evnet.reserve_host_port()
    assert kwargs["extra_hosts"] == {"host.docker.internal": "host-gateway"}
    assert kwargs["network_mode"] == "bridge"


def test_a_non_ev_run_publishes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The non-EV create call stays exactly as it was: no ports, no extra hosts."""
    repo = _repo(tmp_path, monkeypatch)
    spec = sbconfig.spec_from(_cfg(), repo, {})
    kwargs = policy.derive(spec, preflight.check(spec)).container_kwargs()
    assert "ports" not in kwargs
    assert "extra_hosts" not in kwargs


def test_a_lost_host_port_is_retried_and_a_permanent_loss_refuses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression guard: the port was handed to `containers.create` unchecked, so
    losing the race surfaced as an opaque create failure that named no port at all."""
    evnet = pytest.importorskip("vvaharness.backends.sandbox.docker.evnet")
    seen: list[int] = []

    def _taken(port: int) -> bool:
        seen.append(port)
        return False

    monkeypatch.setattr(evnet, "_bindable", _taken)
    with pytest.raises(SandboxUnavailableError, match="taken by another process"):
        evnet.reserve_host_port()
    assert len(seen) > 1
    # One attempt that wins is enough; the reservation is not retried for its own sake.
    monkeypatch.setattr(evnet, "_bindable", lambda _port: True)
    assert evnet.reserve_host_port() > 0


def test_the_probed_gateway_leads_and_ipam_follows() -> None:
    """Docker Desktop's host-gateway address is NOT the bridge IPAM gateway, and safety.py
    accepts the forced ADDRESS -- so the container's own answer is asked for first."""
    evnet = pytest.importorskip("vvaharness.backends.sandbox.docker.evnet")
    client = _client()
    ev = evnet.plan(client, "img:tag")
    assert ev.gateway == f"{_GATEWAY},{_IPAM}"
    # Spelled out rather than read off `_PROBE`, so a probe that stops asking the container for
    # the address fails here instead of passing quietly. `ahosts`, not `hosts`: on Docker
    # Desktop `hosts` answers with an IPv6 record that does not route to the host.
    assert client.containers.probes[0][1] == ["getent", "ahosts", "host.docker.internal"]


def test_the_gateway_probe_runs_unprivileged() -> None:
    """Regression guard: the image bakes no USER, so the probe ran as root with the
    daemon's default capabilities and a writable root filesystem."""
    evnet = pytest.importorskip("vvaharness.backends.sandbox.docker.evnet")
    client = _client()
    evnet.plan(client, "img:tag")
    kwargs = client.containers.probes[0][2]
    assert kwargs["user"] == "65534:65534"
    assert kwargs["cap_drop"] == ["ALL"]
    assert kwargs["security_opt"] == ["no-new-privileges:true"]
    assert kwargs["read_only"] is True


def test_the_gateway_probe_gets_no_docker_client_proxies() -> None:
    """docker-py adds the Docker client config's proxies by default; the probe only reads
    /etc/hosts, so it opts out like the scan container under mediation."""
    evnet = pytest.importorskip("vvaharness.backends.sandbox.docker.evnet")
    client = _client()
    evnet.plan(client, "img:tag")
    assert client.containers.probes[0][2]["use_config_proxy"] is False


def test_the_gateway_probe_carries_the_runs_owner_labels() -> None:
    """A probe is removed once it exits, but if the host is killed before that it leaks;
    carrying the owner labels lets sweep_orphans find it like the scan container."""
    evnet = pytest.importorskip("vvaharness.backends.sandbox.docker.evnet")
    from vvaharness.backends.sandbox.docker import policy
    from vvaharness.backends.sandbox.models import SandboxLevel

    client = _client()
    labels = policy.owner_labels(SandboxLevel.MEDIATED_NETWORK)
    evnet.plan(client, "img:tag", labels)
    assert client.containers.probes[0][2]["labels"] == labels
    assert policy.OWNER_PID_LABEL in labels and policy.OWNER_HOST_LABEL in labels


def test_a_probe_with_no_output_falls_back_to_ipam_and_is_removed() -> None:
    """Regression guard: `containers.run` returns None under a log driver other
    than json-file or journald, and the probe recorded the address "None"."""
    evnet = pytest.importorskip("vvaharness.backends.sandbox.docker.evnet")
    client = FakeDockerClient(ipam_gateway=_IPAM)
    ev = evnet.plan(client, "img:tag")
    assert ev.gateway == _IPAM
    assert client.containers.probe.removed


def test_the_forced_gateway_beats_an_ambient_host_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: `VVAHARNESS_` crosses wholesale, so a host-set
    VVAHARNESS_EV_HOST_GATEWAY would choose the one non-loopback address safety.py accepts."""
    pytest.importorskip("docker")
    from vvaharness.backends.sandbox.docker import evnet
    from vvaharness.backends.sandbox.docker.backend import DockerSandbox

    repo = _repo(tmp_path, monkeypatch)
    monkeypatch.setenv("EV_API_COLLECTION", str(_collection(tmp_path)))
    spec = sbconfig.spec_from(_cfg(), repo, {})
    client = _client()
    sandbox = DockerSandbox()
    sandbox._client = client  # noqa: SLF001 - substituting the daemon is the point of the fake
    ev = evnet.plan(client, spec.image)
    sandbox._plan = policy.derive(spec, preflight.check(spec), ev=ev)  # noqa: SLF001
    sandbox.run(["scan", "--repo", "/workspace"], {EV_HOST_GATEWAY_ENV: "10.0.0.9"}, None)
    env = client.containers.kwargs["environment"]
    assert env[EV_HOST_GATEWAY_ENV] == ev.gateway
    assert env["EV_OOB_BIND"] == "0.0.0.0"
    assert env["EV_OOB_PORT"] == "9090"
    assert env["EV_OOB_URL"] == f"http://127.0.0.1:{ev.host_port}"


def test_the_gate_and_safety_agree_on_the_forced_gateway(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The produced value must satisfy EV's in-container rewrite, or EV refuses its own target."""
    from vvaharness.exploit_verification import safety

    marker = tmp_path / "contained"     # stands in for the image-baked containment marker
    marker.touch()
    monkeypatch.setattr(safety, "_CONTAINED_MARKER", marker)
    monkeypatch.setenv("VVAHARNESS_IN_SANDBOX", "a" * 32)
    monkeypatch.setenv(EV_HOST_GATEWAY_ENV, f"{_GATEWAY},{_IPAM}")
    assert safety.host_gateways() == (_GATEWAY, _IPAM)
