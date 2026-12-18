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

"""DockerSandbox: what it asks the daemon for (faked), and one real end-to-end run."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

docker = pytest.importorskip("docker")

from fixtures.docker_fakes import (  # noqa: E402
    IMAGE_ID,
    PROXY_IMAGE_ID,
    SQUID_READY,
    FakeContainer,
    FakeDockerClient,
    FakeVolume,
)
from vvaharness.backends.sandbox.docker import client as daemon  # noqa: E402
from vvaharness.backends.sandbox.docker import egress, policy, preflight  # noqa: E402
from vvaharness.backends.sandbox.docker.backend import DockerSandbox  # noqa: E402
from vvaharness.backends.sandbox.models import (  # noqa: E402
    CALLBACK_SOCKET,
    EGRESS_CALLBACK_ENV,
    EGRESS_FORWARDS_ENV,
    EGRESS_RELAY_PORT,
    EGRESS_SOCKET_ENV,
    Capability,
    EgressMode,
    Mount,
    SandboxConfigError,
    SandboxError,
    SandboxLevel,
    SandboxNetwork,
    SandboxSpec,
    SandboxUnavailableError,
    forward_socket_name,
)

_TEST_IMAGE = "python:3.12-slim"

#: What one more socat bridge logs once its socket exists.
_BRIDGE_LINE = b'socat[9] N listening on AF=1 "/vvaharness-egress-socket/forward-8080.sock"\n'


@pytest.fixture(autouse=True)
def _conf_dirs_in_tmp_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A mediated run writes its sidecar config under the temp directory, and a test that never
    reaches `teardown` would leave it in the real one: keep each test's inside its own tmp_path."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))


def _spec(
    repo: Path,
    image: str = "vvaharness-sandbox:local",
    level: SandboxLevel = SandboxLevel.WORKSPACE_WRITE,
    network: SandboxNetwork | None = None,
    **extra: object,
) -> SandboxSpec:
    return SandboxSpec(
        level=level,
        mounts=(Mount(source=repo, target=Path("/workspace"), writable=True),),
        image=image,
        workdir=Path("/workspace"),
        network=network,
        **extra,  # type: ignore[arg-type]
    )


def _mediated(repo: Path) -> SandboxSpec:
    return _spec(
        repo,
        level=SandboxLevel.MEDIATED_NETWORK,
        network=SandboxNetwork(
            mode=EgressMode.MEDIATED, allowlist=("api.anthropic.com", "gw.corp.example")
        ),
    )


#: The exit code the fake container reports, so "the code comes back out" is not 0-by-default.
_EXIT_CODE = 7


def _client() -> FakeDockerClient:
    """The shared fake daemon (tests/fixtures/docker_fakes.py) with this file's exit code."""
    return FakeDockerClient(exit_code=_EXIT_CODE)


def _prepared(
    repo: Path, spec: SandboxSpec | None = None
) -> tuple[DockerSandbox, FakeDockerClient]:
    """A sandbox with preflight's results installed, without touching a daemon."""
    spec = spec or _spec(repo)
    sandbox = DockerSandbox()
    client = _client()
    sandbox._client = client  # noqa: SLF001 - substituting the daemon is the point of the fake
    sandbox._plan = policy.derive(spec, preflight.check(spec))  # noqa: SLF001
    # What a real preflight would have pinned; `_start_egress` refuses without it.
    sandbox._proxy_image = PROXY_IMAGE_ID  # noqa: SLF001
    return sandbox, client


def test_the_command_is_argv_alone_because_the_image_supplies_the_entrypoint(
    tmp_path: Path,
) -> None:
    """The image's ENTRYPOINT is `python3 -m vvaharness`, and docker APPENDS the command to it.
    Repeating the interpreter here would run `python3 -m vvaharness python3 -m vvaharness scan`,
    leaving the CLI to take `python3` for its subcommand. This test is the guard on that."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo)
    sandbox.run(["scan", "--repo", "/workspace"], {}, None)
    assert client.containers.kwargs["command"] == ["scan", "--repo", "/workspace"]


def test_the_exit_code_comes_back_out(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, _ = _prepared(repo)
    assert sandbox.run(["scan"], {}, None) == _EXIT_CODE


def test_the_callers_env_wins_over_the_plans_own(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo)
    sandbox.run(["scan"], {"VVAHARNESS_STATE_DIR": "/vvaharness-state"}, None)
    env = client.containers.kwargs["environment"]
    assert env["VVAHARNESS_STATE_DIR"] == "/vvaharness-state"
    assert env["HOME"] == policy.CONTAINER_HOME


def test_the_hardening_options_reach_the_daemon(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo)
    sandbox.run(["scan"], {}, None)
    kwargs = client.containers.kwargs
    assert kwargs["read_only"] is True
    assert kwargs["cap_drop"] == ["ALL"]
    assert kwargs["security_opt"] == ["no-new-privileges:true"]
    assert kwargs["init"] is True
    assert kwargs["detach"] is True


def test_an_explicit_timeout_overrides_the_plans(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo)
    assert sandbox.run(["scan"], {}, 5.0) == _EXIT_CODE
    assert client.containers.container.waited_with == 5.0


def test_an_expired_wait_becomes_a_sandbox_error(tmp_path: Path) -> None:
    """docker-py raises requests' ReadTimeout, which is not a DockerException -- uncaught it
    escapes as a bare traceback instead of a message naming the knob that caused it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo)
    client.containers.container.wait_times_out = True
    with pytest.raises(SandboxError, match="exceeded its 30.0s sandbox timeout"):
        sandbox.run(["scan"], {}, 30.0)


def test_an_expired_wait_raised_as_a_connection_error_is_still_the_sandbox_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Over the unix socket the expired wait arrives as requests' ConnectionError wrapping
    urllib3's ReadTimeoutError. Reported as a lost daemon, it blamed Docker for the knob that
    fired; a ConnectionError carrying anything else is still the daemon going away."""
    from requests.exceptions import ConnectionError as DaemonConnectionError
    from urllib3.exceptions import ReadTimeoutError

    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo)

    def _expired(**_kwargs: object) -> None:
        raise DaemonConnectionError(ReadTimeoutError(None, None, "Read timed out."))

    monkeypatch.setattr(client.containers.container, "wait", _expired)
    with pytest.raises(SandboxError, match="exceeded its 30.0s sandbox timeout"):
        sandbox.run(["scan"], {}, 30.0)

    def _gone(**_kwargs: object) -> None:
        raise DaemonConnectionError(ConnectionResetError("reset by peer"))

    monkeypatch.setattr(client.containers.container, "wait", _gone)
    with pytest.raises(SandboxError, match="lost the connection to the Docker daemon"):
        sandbox.run(["scan"], {}, 30.0)


@pytest.mark.parametrize("deadline", [30.0, None])
def test_a_daemon_that_stops_answering_before_the_wait_is_not_the_sandbox_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, deadline: float | None
) -> None:
    """Before the wait, a ReadTimeout is docker-py's own per-request one. Reported as the sandbox
    timeout it named a knob that did not fire, and with none set it read "its Nones"."""
    from requests.exceptions import ReadTimeout

    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo)

    def _times_out() -> None:
        raise ReadTimeout

    monkeypatch.setattr(client.containers.container, "start", _times_out)
    with pytest.raises(SandboxError, match="stopped answering") as raised:
        sandbox.run(["scan"], {}, deadline)
    assert "sandbox timeout" not in str(raised.value)


def test_a_daemon_gone_mid_run_is_a_sandbox_error_and_teardown_still_releases_all(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """requests' ConnectionError is not a DockerException: from the wait it escaped as a bare
    traceback, and from teardown's container removal it skipped the sidecar and the conf dir."""
    from requests.exceptions import ConnectionError as DaemonConnectionError

    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo, _mediated(repo))

    def _gone(**_kwargs: object) -> None:
        raise DaemonConnectionError

    monkeypatch.setattr(client.containers.container, "wait", _gone)
    monkeypatch.setattr(client.containers.container, "remove", _gone)
    with pytest.raises(SandboxError, match="lost the connection to the Docker daemon"):
        sandbox.run(["scan"], {}, None)
    conf_dir = sandbox._conf_dir  # noqa: SLF001 - the temp config is an acquired resource
    sandbox.teardown()
    assert client.containers.proxy.removed is True
    assert client.volumes.volume is not None
    assert client.volumes.volume.removed is True
    assert conf_dir is not None
    assert not Path(conf_dir).exists()


@pytest.mark.parametrize(
    ("host", "local"),
    [
        ("10.0.0.5:2375", False),
        ("build.example:2375", False),
        ("tcp://10.0.0.5:2375", False),
        ("ssh://user@build.example", False),
        ("tcp://build.example:abc", False),
        ("unix:///var/run/docker.sock", True),
        ("/var/run/docker.sock", True),
        ("tcp://127.0.0.1:2375", True),
        (":2375", True),
        ("npipe:////./pipe/docker_engine", True),
    ],
)
def test_the_local_daemon_gate_reads_docker_host_as_docker_py_does(host: str, local: bool) -> None:
    """docker-py connects to a scheme-less `host:port` over TCP; read as a bare socket path it
    passed a gate whose premise is that every mount is a path on this machine."""
    assert daemon.local_daemon(host) is local


def test_the_local_daemon_gate_refuses_a_backslash_authority_that_misparses_as_local() -> None:
    """urlsplit reads the host of `tcp://10.0.0.5\\@127.0.0.1:2375` as `127.0.0.1`, but urllib3
    (the transport's own parser) connects to `10.0.0.5`. The gate must not call that local."""
    assert daemon.local_daemon("tcp://10.0.0.5\\@127.0.0.1:2375") is False


@pytest.mark.parametrize(("uid", "warned"), [(0, True), (501, False)])
def test_a_root_invoker_is_warned_that_the_container_runs_as_uid_0(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], uid: int, warned: bool
) -> None:
    """Root runs on, warned rather than refused (CI and Docker-in-Docker invoke as root), so the
    warning is the whole guard: it must name uid 0 and what to do instead."""
    monkeypatch.setattr(daemon.os, "getuid", lambda: uid)
    confined = SimpleNamespace(info=lambda: {"SecurityOptions": ["name=seccomp,profile=builtin"]})
    daemon.warn_weak_isolation(confined)
    err = capsys.readouterr().err
    assert ("runs as uid 0" in err) is warned
    if warned:
        assert "run vvaharness as an unprivileged user" in err
    assert "seccomp" not in err


def test_run_before_preflight_refuses(tmp_path: Path) -> None:
    del tmp_path
    with pytest.raises(SandboxUnavailableError, match="before a successful preflight"):
        DockerSandbox().run(["scan"], {}, None)


def test_teardown_removes_the_container(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo)
    sandbox.run(["scan"], {}, None)
    sandbox.teardown()
    assert client.containers.container.removed is True


def test_teardown_before_run_is_a_no_op() -> None:
    DockerSandbox().teardown()


def test_mediated_network_is_now_enforceable(tmp_path: Path) -> None:
    """Regression guard: the backend withheld MEDIATE_NETWORK, so
    capability.assert_supports refused level: mediated-network outright."""
    del tmp_path
    assert Capability.MEDIATE_NETWORK in DockerSandbox().capabilities


def test_the_scan_container_gets_no_network_only_the_socket_volume(tmp_path: Path) -> None:
    """Regression guard: a mediated scan container joined an internal Docker network,
    whose gateway answers from the daemon's own host -- on Linux Docker Engine, the machine
    itself. With no network there is no gateway; the sidecar's socket is the one way out."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo, _mediated(repo))
    sandbox.run(["scan"], {}, None)
    kwargs = client.containers.kwargs
    assert kwargs["network_mode"] == "none"
    assert "network" not in kwargs
    assert client.networks.created == []
    volume = client.volumes.volume
    assert volume is not None
    assert volume.kwargs["driver_opts"]["type"] == "tmpfs"
    assert kwargs["volumes"][volume.name] == {"bind": egress.SOCKET_TARGET, "mode": "rw"}
    # The sidecar mounts the same volume, and exists and listens before the scan is created.
    assert client.containers.proxy.kwargs["volumes"][volume.name]["bind"] == egress.SOCKET_TARGET
    assert client.containers.proxy.kwargs["network_mode"] == "bridge"
    assert client.log == ["proxy-create", "scan-create"]


def test_the_forced_proxy_env_beats_a_host_proxy(tmp_path: Path) -> None:
    """Regression guard: no proxy env was set at all, and HTTP(S)_PROXY crosses the
    boundary by default -- a host value decided where model traffic went."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo, _mediated(repo))
    sandbox.run(["scan"], {"HTTPS_PROXY": "http://attacker.example:8080",
                           EGRESS_SOCKET_ENV: "/elsewhere.sock"}, None)
    env = client.containers.kwargs["environment"]
    expected = f"http://127.0.0.1:{EGRESS_RELAY_PORT}"
    assert env["HTTPS_PROXY"] == env["https_proxy"] == expected
    assert env["HTTP_PROXY"] == env["http_proxy"] == expected
    assert env["ANTHROPIC_PROXY"] == env["OPENAI_PROXY"] == expected
    assert env[EGRESS_SOCKET_ENV] == egress.SOCKET_PATH
    for host in ("localhost", "127.0.0.1", "::1"):
        assert host in env["NO_PROXY"]
    assert env["no_proxy"] == env["NO_PROXY"]


def test_a_host_socket_path_never_reaches_an_unmediated_run(tmp_path: Path) -> None:
    """`VVAHARNESS_*` crosses wholesale, so a host-set socket path would otherwise start a relay
    in a run whose egress is not mediated at all."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo)
    sandbox.run(["scan"], {EGRESS_SOCKET_ENV: "/elsewhere.sock"}, None)
    assert EGRESS_SOCKET_ENV not in client.containers.kwargs["environment"]


def test_a_scoped_ev_run_gets_its_forwards_and_its_callback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The forwarded ports and the callback are forced like the socket path, so a host-set value
    never decides them; the sidecar bridges each port to this machine, and publishes the
    callback on host loopback only, the port `EV_OOB_URL` advertises."""
    repo = tmp_path / "repo"
    repo.mkdir()
    checked: list[int] = []
    monkeypatch.setattr(daemon, "check_callback", lambda _egress, port: checked.append(port))
    network = SandboxNetwork(mode=EgressMode.MEDIATED, allowlist=("api.anthropic.com",),
                             forwards=(8080, 9443), callback=True)
    sandbox, client = _prepared(repo, _spec(repo, level=SandboxLevel.MEDIATED_NETWORK,
                                            network=network))
    client.containers.proxy.output = SQUID_READY + _BRIDGE_LINE * 3
    sandbox.run(["scan"], {EGRESS_FORWARDS_ENV: "22", EGRESS_CALLBACK_ENV: "22",
                           "EV_OOB_URL": "http://attacker.example", "EV_OOB_BIND": "0.0.0.0"},
                None)
    env = client.containers.kwargs["environment"]
    assert env[EGRESS_FORWARDS_ENV] == "8080,9443"
    proxy = client.containers.proxy.kwargs
    for port in (8080, 9443):
        assert (f"UNIX-LISTEN:{egress.SOCKET_TARGET}/{forward_socket_name(port)},fork,mode=666 "
                f"TCP:host.docker.internal:{port}") in proxy["command"][1]
    assert proxy["extra_hosts"] == {"host.docker.internal": "host-gateway"}
    (host_ip, host_port), = proxy["ports"].values()
    assert host_ip == "127.0.0.1"
    assert list(proxy["ports"]) == [f"{egress.CALLBACK_PORT}/tcp"]
    assert f"UNIX-CONNECT:{egress.SOCKET_TARGET}/{CALLBACK_SOCKET}" in proxy["command"][1]
    assert env["EV_OOB_URL"] == f"http://127.0.0.1:{host_port}"
    assert env["EV_OOB_PORT"] == env[EGRESS_CALLBACK_ENV] == str(egress.CALLBACK_PORT)
    assert env["EV_OOB_BIND"] == "127.0.0.1"
    assert checked == [host_port]


def test_a_host_set_forward_never_reaches_a_run_without_one(tmp_path: Path) -> None:
    """`VVAHARNESS_*` crosses wholesale: a host-set port would start a relay to the host, and a
    host-set callback would listen for connections nothing publishes."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo, _mediated(repo))
    sandbox.run(["scan"], {EGRESS_FORWARDS_ENV: "22", EGRESS_CALLBACK_ENV: "9090"}, None)
    env = client.containers.kwargs["environment"]
    assert EGRESS_FORWARDS_ENV not in env
    assert EGRESS_CALLBACK_ENV not in env
    assert "extra_hosts" not in client.containers.proxy.kwargs
    assert "ports" not in client.containers.proxy.kwargs


def test_the_callback_check_needs_the_sidecar_to_see_the_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An accept on the host proves nothing on Docker Desktop, whose forwarder accepts first."""
    proxy = FakeContainer(status="running", output=SQUID_READY)
    acquired = daemon.Egress(proxy=proxy)

    def connected(*_args: object, **_kwargs: object) -> socket.socket:
        proxy.output += b"socat[11] N accepting connection from AF=2 172.17.0.1:50000\n"
        return socket.socket()

    monkeypatch.setattr(daemon.socket, "create_connection", connected)
    daemon.check_callback(acquired, 40000, timeout=1)
    monkeypatch.setattr(daemon.socket, "create_connection", lambda *_a, **_k: socket.socket())
    with pytest.raises(SandboxUnavailableError, match="callback port 127.0.0.1:40000"):
        daemon.check_callback(acquired, 40000, timeout=0.3)


def test_readiness_waits_for_every_bridge() -> None:
    """A forward whose socat has not yet listened would refuse the run's first EV request."""
    container = FakeContainer(status="running", output=SQUID_READY)
    assert daemon._listening(container)  # noqa: SLF001 - the readiness rule is the subject
    assert not daemon._listening(container, bridges=2)  # noqa: SLF001
    container.output = SQUID_READY + _BRIDGE_LINE
    assert daemon._listening(container, bridges=2)  # noqa: SLF001


def test_squid_listens_on_the_sidecars_loopback_only() -> None:
    """Regression guard: squid listened on every interface of a sidecar on the default
    bridge, so any other container there could use it as a proxy."""
    conf = egress.squid_conf(_MEDIATED_NETWORK).splitlines()
    assert conf[0] == f"http_port 127.0.0.1:{egress.PROXY_PORT}"
    assert egress.SOCKET_PATH in egress.sidecar_command()[1]


def test_the_generated_allowlist_is_the_profiles_hosts_plus_the_env_endpoint(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, _ = _prepared(repo, _mediated(repo))
    network = egress.with_env_hosts(
        egress.bound(sandbox._plan.network),  # noqa: SLF001 - the derived plan is the subject
        {"OPENAI_BASE_URL": "https://ingest.corp.example/v1"},
    )
    conf = egress.squid_conf(network)
    assert "acl vvaharness_allowed dstdomain -n api.anthropic.com" in conf
    assert "acl vvaharness_allowed dstdomain -n gw.corp.example" in conf
    assert "acl vvaharness_allowed dstdomain -n ingest.corp.example" in conf
    assert "attacker" not in conf
    access = [line for line in conf.splitlines() if line.startswith("http_access")]
    assert access[-1] == "http_access deny all"


def test_an_empty_allowlist_refuses_everything_rather_than_forwarding_it() -> None:
    conf = egress.squid_conf(SandboxNetwork(mode=EgressMode.MEDIATED))
    assert "http_access allow" not in conf
    assert "http_access deny all" in conf


def test_an_allowlisted_host_is_reachable_only_on_the_two_web_ports(tmp_path: Path) -> None:
    """Regression guard: a bare `http_access allow vvaharness_allowed` carried no
    method or port term, so it swallowed the CONNECT/443 rule above it -- a compromised
    container could tunnel to an allowlisted host on 22 or 3306, or speak cleartext there."""
    del tmp_path
    conf = egress.squid_conf(
        SandboxNetwork(mode=EgressMode.MEDIATED, allowlist=("gw.corp.example",))
    )
    access = [line for line in conf.splitlines() if line.startswith("http_access")]
    # No allow rule may be unqualified by a port set, and the guards must precede every allow.
    assert "http_access allow vvaharness_allowed" not in access
    assert access.index("http_access deny !Safe_ports") < access.index(
        "http_access allow CONNECT SSL_ports vvaharness_allowed"
    )
    assert "http_access deny CONNECT !SSL_ports" in access
    # No `http://` endpoint names this host, so nothing opens port 80 for it at all.
    assert not any("HTTP_ports" in line for line in access if line.startswith("http_access allow"))
    assert "http_access allow vvaharness_allowed Safe_ports" not in access
    assert access[-1] == "http_access deny all"
    assert "acl Safe_ports port 443" in conf


def test_port_80_opens_only_for_a_cleartext_host_and_only_for_http() -> None:
    """Regression guard: every allowlisted host was reachable in cleartext on port 80,
    with any method and any scheme squid gateways (`ftp://host:80/`), though only an `http://`
    endpoint ever needs it."""
    conf = egress.squid_conf(SandboxNetwork(
        mode=EgressMode.MEDIATED,
        allowlist=("gw-plain.example", "gw-tls.example"),
        cleartext=("gw-plain.example",),
    ))
    assert "acl vvaharness_cleartext dstdomain -n gw-plain.example" in conf
    assert "vvaharness_cleartext dstdomain -n gw-tls.example" not in conf
    assert "acl HTTP_proto proto HTTP" in conf
    access = [line for line in conf.splitlines() if line.startswith("http_access")]
    assert "http_access allow HTTP_ports HTTP_proto vvaharness_cleartext" in access
    assert access.index("http_access deny CONNECT !SSL_ports") < access.index(
        "http_access allow HTTP_ports HTTP_proto vvaharness_cleartext"
    )


def test_the_sidecar_describes_neither_itself_nor_the_run_upstream() -> None:
    """Regression guard: replies carried `Server: squid/<version>` and the sidecar's
    container hostname, and cleartext requests an `X-Forwarded-For` with the scan's address."""
    conf = egress.squid_conf(_MEDIATED_NETWORK).splitlines()
    for line in ("httpd_suppress_version_string on", f"visible_hostname {egress.PROXY_HOSTNAME}",
                 "forwarded_for delete", "pinger_enable off", "cache_mem 0 MB"):
        assert line in conf


def test_the_sidecar_caps_its_descriptor_table() -> None:
    """Regression guard: with no cap squid sized its descriptor table from the container's
    open-files limit and aborted in `xcalloc` on a host that sets it to 1073741816."""
    assert "max_filedescriptors 65536" in egress.squid_conf(_MEDIATED_NETWORK).splitlines()


@pytest.mark.parametrize("host", ["gw.corp .com", "*.smith.langchain.com", "a;b.com", "-x.com"])
def test_an_allowlist_entry_that_is_not_a_hostname_is_refused(host: str) -> None:
    """Regression guard: `host_of` preserves a SPACE, so 'gw.corp .com' emitted two
    `dstdomain` tokens and the second one allowlisted every `.com`."""
    with pytest.raises(SandboxConfigError, match="is not a hostname"):
        egress.squid_conf(SandboxNetwork(mode=EgressMode.MEDIATED, allowlist=(host,)))


_MEDIATED_NETWORK = egress.bound(
    SandboxNetwork(mode=EgressMode.MEDIATED, allowlist=("api.anthropic.com",))
)


def test_an_env_endpoint_that_is_not_a_hostname_names_the_variable() -> None:
    """The charset gate is the same one, but the refusal must name where the host came from: the
    variable the operator set, not a setting they never wrote."""
    env = {"OPENAI_BASE_URL": "http://[2001:db8::1]/v1"}
    with pytest.raises(SandboxConfigError, match="OPENAI_BASE_URL gives"):
        egress.with_env_hosts(_MEDIATED_NETWORK, env)


@pytest.mark.parametrize(
    "name", ["LANGSMITH_ENDPOINT", "LANGCHAIN_ENDPOINT", "OTEL_EXPORTER_OTLP_ENDPOINT"]
)
def test_a_tracing_endpoint_is_never_allowlisted(name: str) -> None:
    """Regression guard against code which allowlisted it whenever `env_allowlist` carried it in:
    mediated reaches the model endpoints alone, and no grant names a tracing destination."""
    widened = egress.with_env_hosts(_MEDIATED_NETWORK, {name: "https://trace.example"})
    assert widened.allowlist == _MEDIATED_NETWORK.allowlist


def test_an_env_endpoint_on_an_unreachable_port_is_refused_naming_the_variable() -> None:
    """Regression guard: the host was allowlisted and the port dropped, so an endpoint
    variable naming :8443 became a refused CONNECT once the scan was running."""
    env = {"ANTHROPIC_BASE_URL": "https://gw.corp.example:8443/v1"}
    with pytest.raises(SandboxConfigError, match="ANTHROPIC_BASE_URL names port 8443"):
        egress.with_env_hosts(_MEDIATED_NETWORK, env)
    # 443 and an unstated port are exactly what mediation can reach.
    for reachable in ("https://gw.corp.example:443/v1", "https://gw.corp.example/v1"):
        widened = egress.with_env_hosts(_MEDIATED_NETWORK, {"ANTHROPIC_BASE_URL": reachable})
        assert "gw.corp.example" in widened.allowlist


def test_a_loopback_env_endpoint_needs_no_acl_token() -> None:
    """Regression guard: a loopback endpoint was added to the allowlist, and `::1` is
    an IPv6 literal `dstdomain` cannot express -- NO_PROXY already keeps these off the proxy."""
    # The last two also fail when only three exact spellings were
    # skipped, so `127.0.0.2` was allowlisted and pointed the sidecar at its own loopback.
    for endpoint in ("http://[::1]:4317", "http://127.0.0.1:4318", "http://localhost:4318",
                     "http://127.0.0.2:4318", "http://gw.localhost:4318"):
        widened = egress.with_env_hosts(_MEDIATED_NETWORK, {"OPENAI_BASE_URL": endpoint})
        assert widened.allowlist == _MEDIATED_NETWORK.allowlist, endpoint


def test_an_http_env_endpoint_opens_port_80_for_its_host_alone() -> None:
    """The env path joins `cleartext` by the same rule as a profile route: scheme, not host."""
    widened = egress.with_env_hosts(_MEDIATED_NETWORK, {
        "OPENAI_BASE_URL": "http://gw-plain.example/v1",
        "ANTHROPIC_BASE_URL": "https://gw-tls.example",
    })
    assert {"gw-plain.example", "gw-tls.example"} <= set(widened.allowlist)
    assert widened.cleartext == ("gw-plain.example",)


def test_relayed_output_carries_no_control_sequences(
    capsysbinary: pytest.CaptureFixture[bytes],
) -> None:
    """Container bytes reached the operator's terminal raw, so the target could retitle the
    window or, via OSC 52, set the clipboard. Piped stdout is scrubbed too: it is often shown in
    a terminal later."""
    from vvaharness.backends.sandbox.docker import stream

    euro = "€".encode()
    decoders = stream._decoders()
    stream._write((None, b"\x1b]52;c;eA==\x07ok " + euro[:1]), decoders)   # a character split
    stream._write((None, euro[1:] + b"\n"), decoders)
    stream._write((b'{"k": "\x1b[31m"}\n{"ok": "\\u001b\\t"}\n', None), decoders)
    out, err = capsysbinary.readouterr()
    assert b"\x1b" not in err and b"\x07" not in err
    assert err.endswith("ok €\n".encode())
    # Piped stdout (capsysbinary is no TTY) is scrubbed; an escaped control in JSON is kept as is
    assert out == b'{"k": " [31m"}\n{"ok": "\\u001b\\t"}\n'


def test_a_leading_dot_subdomain_entry_is_still_allowed() -> None:
    """squid's own subdomain form must not be caught by the charset refusal."""
    conf = egress.squid_conf(
        SandboxNetwork(mode=EgressMode.MEDIATED, allowlist=(".smith.langchain.com",))
    )
    assert "acl vvaharness_allowed dstdomain -n .smith.langchain.com" in conf


def test_no_allowlist_entry_matches_by_reverse_dns() -> None:
    """Regression guard: `dstdomain` without `-n` reverse-resolved an IP-literal
    CONNECT and matched its PTR, so an address whose PTR read `api.anthropic.com` was let
    through to whatever host owned it."""
    conf = egress.squid_conf(
        SandboxNetwork(mode=EgressMode.MEDIATED, allowlist=("api.anthropic.com", "10.0.0.5"))
    )
    acls = [line for line in conf.splitlines() if " dstdomain " in line]
    assert len(acls) == 2
    assert all(" dstdomain -n " in line for line in acls)


def test_the_sidecar_is_hardened_like_the_scan_container(tmp_path: Path) -> None:
    """Regression guard: the one process parsing attacker-influenced CONNECT traffic
    ran as root with SETUID/SETGID/DAC_OVERRIDE, a writable rootfs and no pids_limit."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo, _mediated(repo))
    sandbox.run(["scan"], {}, None)
    proxy = client.containers.proxy.kwargs
    scan = client.containers.kwargs
    assert proxy["read_only"] is True
    assert proxy["cap_drop"] == ["ALL"]
    assert "cap_add" not in proxy
    assert proxy["security_opt"] == scan["security_opt"]
    # Not the scan's uid: that one exists so bind-mounted output comes back owned by the
    # invoker, which the sidecar has no mount to need. It must simply never be root.
    assert proxy["user"] != "0:0"
    assert proxy["init"] is True
    assert isinstance(proxy["pids_limit"], int)
    # squid writes its cache/pid/log dirs, so those are tmpfs rather than a writable rootfs.
    assert set(proxy["tmpfs"]) >= {"/var/spool/squid", "/var/log/squid", "/var/run"}
    assert proxy["entrypoint"] == ["sh"]
    assert "entrypoint" not in scan
    assert client.volumes.volume is not None
    assert proxy["volumes"] == {
        sandbox._conf_dir: {"bind": egress.CONF_TARGET, "mode": "ro"},  # noqa: SLF001
        client.volumes.volume.name: {"bind": egress.SOCKET_TARGET, "mode": "rw"},
    }


def test_a_sidecar_that_never_listens_refuses_and_releases_both(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: daemon status `running` counted as readiness, so a squid that
    refused the generated config let the scan start with no reachable model endpoint."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo, _mediated(repo))
    monkeypatch.setattr(daemon, "_READY_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(daemon, "_READY_POLL_SECONDS", 0.01)
    client.containers.proxy.output = b"squid: FATAL: Bungled squid.conf\n"
    with pytest.raises(SandboxUnavailableError, match="never reported a listening socket"):
        sandbox.run(["scan"], {}, None)
    assert client.containers.proxy.removed is True
    assert client.volumes.volume is not None
    assert client.volumes.volume.removed is True


def test_a_sidecar_without_its_socket_bridge_is_not_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """squid listening is not enough: without socat's socket the scan has no way out, which is
    what an image built before the bridge gives -- refused, naming the rebuild."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo, _mediated(repo))
    monkeypatch.setattr(daemon, "_READY_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(daemon, "_READY_POLL_SECONDS", 0.01)
    client.containers.proxy.output = b"Accepting HTTP Socket connections at local=127.0.0.1:3128\n"
    with pytest.raises(SandboxUnavailableError, match="egress.Dockerfile"):
        sandbox.run(["scan"], {}, None)


def test_a_daemon_read_timeout_during_bringup_refuses_and_releases_both(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: ReadTimeout is requests', not docker-py's, so a timeout while
    bringing the sidecar up escaped as a bare traceback and leaked what was already made."""
    from requests.exceptions import ReadTimeout

    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo, _mediated(repo))

    def _times_out() -> None:
        raise ReadTimeout

    monkeypatch.setattr(client.containers.proxy, "start", _times_out)
    with pytest.raises(SandboxUnavailableError, match="could not start its mediated-network"):
        sandbox.run(["scan"], {}, None)
    assert client.containers.proxy.removed is True
    assert client.volumes.volume is not None
    assert client.volumes.volume.removed is True


def test_an_interrupt_during_bringup_releases_both(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ctrl-C, or SIGTERM through the gate's handler, before `start_egress` returns: the caller
    never receives the sidecar or the volume, so `teardown` cannot release them."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo, _mediated(repo))

    def _interrupted() -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(client.containers.proxy, "start", _interrupted)
    with pytest.raises(KeyboardInterrupt):
        sandbox.run(["scan"], {}, None)
    assert client.containers.proxy.removed is True
    assert client.volumes.volume is not None
    assert client.volumes.volume.removed is True


def test_the_image_that_passed_preflight_is_the_one_that_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: preflight resolved the TAG and `containers.create` resolved it
    again, so a tag moved in between ran an image no preflight had ever seen."""
    repo = tmp_path / "repo"
    repo.mkdir()
    client = _client()
    monkeypatch.setattr(daemon, "connect", lambda **_kwargs: client)
    sandbox = DockerSandbox()
    sandbox.preflight(_spec(repo))
    assert sandbox._plan is not None  # noqa: SLF001 - the derived plan is the subject
    assert sandbox._plan.image == IMAGE_ID  # noqa: SLF001
    sandbox.run(["scan"], {}, None)
    assert client.containers.image == IMAGE_ID


def test_the_sidecar_image_that_passed_preflight_is_the_one_that_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: the proxy tag was checked at preflight and re-resolved by
    `containers.create`, and it is the image that sees every model request in CONNECT form."""
    repo = tmp_path / "repo"
    repo.mkdir()
    client = _client()
    monkeypatch.setattr(daemon, "connect", lambda **_kwargs: client)
    sandbox = DockerSandbox()
    sandbox.preflight(_mediated(repo))
    sandbox.run(["scan"], {}, None)
    assert client.containers.proxy_image == PROXY_IMAGE_ID
    assert client.containers.proxy_image != egress.PROXY_IMAGE


def test_a_mediated_run_without_a_preflighted_sidecar_image_refuses(tmp_path: Path) -> None:
    """The pin is the whole point: falling back to the tag here would silently restore the
    double resolution, so an unpinned sidecar is a refusal rather than a create call."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, _ = _prepared(repo, _mediated(repo))
    sandbox._proxy_image = None  # noqa: SLF001 - simulating a run that skipped preflight
    with pytest.raises(SandboxUnavailableError, match="no preflighted sidecar image"):
        sandbox.run(["scan"], {}, None)


def test_an_image_the_daemon_gives_no_id_for_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: an empty id fell back to the MUTABLE TAG, silently undoing the
    pin -- a downgrade of a containment property is a refusal, not a default."""
    repo = tmp_path / "repo"
    repo.mkdir()
    client = _client()
    client.images.unidentified.add("vvaharness-sandbox:local")
    monkeypatch.setattr(daemon, "connect", lambda **_kwargs: client)
    with pytest.raises(SandboxUnavailableError, match="reported no image id"):
        DockerSandbox().preflight(_spec(repo))


def test_a_container_that_cannot_start_is_still_removable(tmp_path: Path) -> None:
    """Regression guard: containers.run() was atomic, so a start failure never
    yielded a handle and teardown could not remove the leaked container."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo)
    client.containers.container.start_fails = True
    with pytest.raises(SandboxError):
        sandbox.run(["scan"], {}, None)
    sandbox.teardown()
    assert client.containers.container.removed is True


def test_teardown_releases_the_sidecar_the_volume_and_the_client(tmp_path: Path) -> None:
    """Regression guard: the DockerClient from daemon.connect() was never closed."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo, _mediated(repo))
    sandbox.run(["scan"], {}, None)
    conf_dir = sandbox._conf_dir  # noqa: SLF001 - the temp config is an acquired resource
    sandbox.teardown()
    assert client.containers.container.removed is True
    assert client.containers.proxy.removed is True
    assert client.volumes.volume is not None
    assert client.volumes.volume.removed is True
    assert client.closed is True
    assert conf_dir is not None
    assert not Path(conf_dir).exists()


class _InstantContainer(FakeContainer):
    """A run that is over the moment it starts, and a daemon that refuses to attach to it then."""

    def start(self) -> None:
        self.status = "exited"

    def attach(self, **kwargs: object) -> list[tuple[bytes, None]]:
        if self.status == "exited":
            from docker.errors import APIError  # noqa: PLC0415 — lazy: optional extra

            raise APIError("container is not running")
        return super().attach(**kwargs)


def test_a_run_that_ends_at_once_still_relays_its_output(
    tmp_path: Path, capsysbinary: pytest.CaptureFixture[bytes]
) -> None:
    """Regression guard: the relay attached only after `start`, and Docker refuses an
    attach to a container that has exited -- so a run dying at once on a bad flag or an import
    error printed nothing, leaving only its exit code."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo)
    client.containers.container = _InstantContainer()
    try:
        sandbox.run(["scan"], {}, None)
    finally:
        sandbox.teardown()
    assert b"contained output" in capsysbinary.readouterr().out


class _AttachStream:
    """docker-py's attach stream as `pumping` sees it: iterable, with a `close` and the HTTP
    response whose file holds the socket open."""

    def __init__(self, *, fail_close: bool = False) -> None:
        self.closed: list[str] = []
        self._fail_close = fail_close
        self._response = SimpleNamespace(close=lambda: self._close("response"))

    def __iter__(self):
        return iter([(b"contained output\n", None)])

    def _close(self, what: str) -> None:
        self.closed.append(what)
        if self._fail_close:
            raise OSError("socket already gone")

    def close(self) -> None:
        self._close("stream")


@pytest.mark.parametrize("fail_close", [False, True])
def test_pumping_closes_the_attach_stream_when_the_block_ends(fail_close: bool) -> None:
    """Regression guard: the attach socket was left to garbage collection, freed at interpreter
    shutdown after its file, so every `egress: none` run ended with "I/O operation on closed
    file". The response goes first, since its file keeps the socket open; a close that fails
    must not mask the run."""
    from vvaharness.backends.sandbox.docker import stream

    frames = _AttachStream(fail_close=fail_close)
    with stream.pumping(SimpleNamespace(attach=lambda **_kw: frames)):
        pass
    assert frames.closed == ["response", "stream"]


def _dead_pid() -> int:
    """A pid whose process has exited and been reaped, so probing it finds no such process."""
    proc = subprocess.Popen([sys.executable, "-c", ""])  # noqa: S603 — a fixed argv, no shell
    proc.wait()
    return proc.pid


def _leftover(name: str, pid: int, host: str, binds: tuple[str, ...] = ()) -> FakeContainer:
    """A container an earlier run left behind, labelled the way `policy.derive` labels one."""
    container = FakeContainer(status="running")
    container.name = name
    container.labels = {policy.OWNER_PID_LABEL: str(pid), policy.OWNER_HOST_LABEL: host}
    container.attrs = {"HostConfig": {"Binds": list(binds)}}
    return container


def test_a_dead_owners_containers_network_and_conf_dir_are_swept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression guard: nothing removed what a run killed outright left behind, so its
    scan container kept running the scan unwatched and its sidecar and volume stayed up."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    conf = tmp_path / f"{egress.CONF_DIR_PREFIX}abc"
    conf.mkdir()
    unrelated = tmp_path / "unrelated"
    unrelated.mkdir()
    host, dead = socket.gethostname(), _dead_pid()
    scan = _leftover("scan-left", dead, host)
    sidecar = _leftover("vvaharness-egress-x", dead, host,
                        (f"{conf}:{egress.CONF_TARGET}:ro", f"{unrelated}:/other:ro"))
    volume = FakeVolume("vvaharness-egress-socket-x", labels=dict(scan.labels))
    client = _client()
    client.containers.leftovers = [scan, sidecar]
    client.volumes.leftovers = [volume]
    daemon.sweep_orphans(client)
    assert scan.removed and sidecar.removed and volume.removed
    assert not conf.exists()
    assert unrelated.exists()   # only the egress prefix in the temp dir is ever removed
    assert "removed container scan-left" in capsys.readouterr().err


@pytest.mark.parametrize("owner", ["live", "other-host", "no-pid", "group-pid"])
def test_a_container_whose_owner_may_be_alive_is_never_swept(owner: str) -> None:
    """Every unclear case reads as alive: a sweep may leave something behind, never remove a run
    that is still being watched -- and `kill(0, 0)` would probe a whole process group."""
    host = socket.gethostname()
    container = {
        "live": _leftover("c", os.getpid(), host),
        "other-host": _leftover("c", _dead_pid(), "build-agent.invalid"),
        "no-pid": _leftover("c", 0, host),
        "group-pid": _leftover("c", -1, host),
    }[owner]
    if owner == "no-pid":
        container.labels[policy.OWNER_PID_LABEL] = ""
    client = _client()
    client.containers.leftovers = [container]
    daemon.sweep_orphans(client)
    assert not container.removed


def test_the_run_and_its_sidecar_carry_the_owner_labels(tmp_path: Path) -> None:
    """The sweep can only recognise what `derive` labelled; the sidecar and volume inherit it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo, _mediated(repo))
    try:
        sandbox.run(["scan"], {}, None)
    finally:
        sandbox.teardown()
    assert client.volumes.volume is not None
    for labels in (client.containers.kwargs["labels"], client.containers.proxy.kwargs["labels"],
                   client.volumes.volume.attrs["Labels"]):
        assert labels[policy.OWNER_PID_LABEL] == str(os.getpid())
        assert labels[policy.OWNER_HOST_LABEL] == socket.gethostname()


def test_the_sidecar_image_must_already_be_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    client = _client()
    client.images.missing.add(egress.PROXY_IMAGE)
    monkeypatch.setattr(daemon, "connect", lambda **_kwargs: client)
    with pytest.raises(SandboxUnavailableError, match=egress.PROXY_IMAGE):
        DockerSandbox().preflight(_mediated(repo))
    assert client.images.pulled == []


def test_an_open_egress_run_still_gets_the_bridge_and_no_proxy(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    sandbox, client = _prepared(repo)
    sandbox.run(["scan"], {}, None)
    assert client.containers.kwargs["network_mode"] == "bridge"
    assert "network" not in client.containers.kwargs
    assert "HTTPS_PROXY" not in client.containers.kwargs["environment"]
    assert client.networks.created == []


def test_an_absent_sandbox_image_is_refused_instead_of_pulled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: require_image pulled whatever the registry served under
    the tag, so an absent image silently became a third party's image running the scan."""
    repo = tmp_path / "repo"
    repo.mkdir()
    client = _client()
    client.images.missing.add("vvaharness-sandbox:local")
    monkeypatch.setattr(daemon, "connect", lambda **_kwargs: client)
    with pytest.raises(SandboxUnavailableError, match="never pulled implicitly"):
        DockerSandbox().preflight(_spec(repo))
    assert client.images.pulled == []


def test_a_refused_preflight_releases_the_daemon_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: the client was stored only after the image checks, and the gate tears
    down only around `run`, so a preflight refused after connecting left the client open."""
    repo = tmp_path / "repo"
    repo.mkdir()
    client = _client()
    client.images.missing.add("vvaharness-sandbox:local")
    monkeypatch.setattr(daemon, "connect", lambda **_kwargs: client)
    with pytest.raises(SandboxUnavailableError):
        DockerSandbox().preflight(_spec(repo))
    assert client.closed


def test_a_daemon_that_does_not_answer_releases_its_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression guard: `connect` raised on a failed ping without closing the client
    `from_env` had just created, leaking its requests session."""
    client = _client()

    def refuse() -> bool:
        raise docker.errors.DockerException("no daemon")

    client.ping = refuse
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setattr(daemon, "_effective_daemon_host", lambda: None)
    monkeypatch.setattr(daemon.docker, "from_env", lambda *a, **k: client)
    with pytest.raises(SandboxUnavailableError, match="none answered"):
        daemon.connect()
    assert client.closed


def test_allow_pull_restores_the_pull_for_an_operator_who_asked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    client = _client()
    client.images.missing.add("vvaharness-sandbox:local")
    monkeypatch.setattr(daemon, "connect", lambda **_kwargs: client)
    DockerSandbox().preflight(_spec(repo, allow_pull=True))
    assert client.images.pulled == ["vvaharness-sandbox:local"]


def test_a_remote_docker_host_is_refused_before_any_daemon_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: connect() honoured DOCKER_HOST unconditionally, so every
    mount in the plan was silently resolved against another machine's filesystem."""
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setenv("DOCKER_HOST", "tcp://10.1.2.3:2375")
    monkeypatch.setattr(
        daemon.docker, "from_env", lambda *a, **k: pytest.fail("from_env must not be reached")
    )
    with pytest.raises(SandboxUnavailableError, match="another machine"):
        DockerSandbox().preflight(_spec(repo))


def test_allow_remote_daemon_lets_an_operator_take_that_risk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    client = _client()
    monkeypatch.setenv("DOCKER_HOST", "tcp://10.1.2.3:2375")
    monkeypatch.setattr(daemon.docker, "from_env", lambda *a, **k: client)
    DockerSandbox().preflight(_spec(repo, allow_remote_daemon=True))


@pytest.mark.parametrize(
    "host",
    [None, "", "unix:///var/run/docker.sock", "/var/run/docker.sock", "npipe:////./pipe/docker",
     "tcp://localhost:2375", "tcp://127.0.0.1:2375", "ssh://localhost",
     # userinfo is legitimate for ssh and connects by hostname, so a loopback host stays local
     "ssh://me@localhost", "tcp://x@127.0.0.1:2375"],
)
def test_these_docker_hosts_are_this_machine(host: str | None) -> None:
    assert daemon.local_daemon(host) is True


@pytest.mark.parametrize(
    "host", ["tcp://10.1.2.3:2375", "ssh://build-box.corp.example", "https://docker.example:2376",
             # userinfo does not redirect the connection: the hostname decides, and it is remote
             "ssh://me@build-box.corp.example", "tcp://x@10.0.0.5:2375"]
)
def test_these_docker_hosts_are_somewhere_else(host: str) -> None:
    assert daemon.local_daemon(host) is False


@pytest.fixture
def _local_test_image() -> None:
    """Skip unless a daemon answers and `_TEST_IMAGE` is already local: a test never pulls.

    Asked at run time, not at collection, so a suite that never selects this test never
    contacts the daemon.
    """
    try:
        client = docker.from_env(timeout=5)
        try:
            client.images.get(_TEST_IMAGE)
        finally:
            client.close()
    except Exception as exc:  # noqa: BLE001 — any failure here means "not runnable here"
        pytest.skip(f"no Docker daemon with {_TEST_IMAGE} present locally ({exc})")


@pytest.mark.live_docker
@pytest.mark.usefixtures("_local_test_image")
def test_a_real_container_enforces_the_read_only_rootfs(tmp_path: Path) -> None:
    """The base image has no vvaharness and no ENTRYPOINT, so this drives `sh` directly to
    assert the enforcement itself: the rootfs refuses writes while the mount accepts them."""
    repo = tmp_path / "repo"
    repo.mkdir()
    spec = _spec(repo, image=_TEST_IMAGE)
    sandbox = DockerSandbox()
    sandbox.preflight(spec)
    client = docker.from_env()
    try:
        plan = policy.derive(spec, preflight.check(spec))
        kwargs = plan.container_kwargs()
        kwargs["entrypoint"] = ["/bin/sh", "-c"]
        kwargs["command"] = [
            "touch /usr/local/rootfs-probe 2>/dev/null && exit 1; "
            "touch /workspace/mount-probe || exit 2; "
            "touch /tmp/scratch-probe || exit 3; exit 0"
        ]
        container = client.containers.run(_TEST_IMAGE, **kwargs)
        try:
            code = int(container.wait(timeout=60)["StatusCode"])
        finally:
            container.remove(force=True)
    finally:
        # preflight opened a daemon client on the sandbox; release both it and this test's.
        sandbox.teardown()
        client.close()
    assert code == 0
    assert (repo / "mount-probe").exists()
