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

"""`sandbox.upstream_proxy`: the egress sidecar leaving through a company proxy, never past it."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

docker = pytest.importorskip("docker")

from fixtures.docker_fakes import FakeContainer, FakeDockerClient  # noqa: E402
from vvaharness.backends.sandbox.config import (  # noqa: E402
    load_sandbox_config,
    spec_from,
    upstream_for,
)
from vvaharness.backends.sandbox.docker import client as daemon  # noqa: E402
from vvaharness.backends.sandbox.docker import egress, evnet, policy, preflight  # noqa: E402
from vvaharness.backends.sandbox.docker.backend import DockerSandbox  # noqa: E402
from vvaharness.backends.sandbox.models import (  # noqa: E402
    DOCKER_DESKTOP_PROXY_HOST,
    DOCKER_DESKTOP_PROXY_PORT,
    EgressMode,
    Mount,
    SandboxConfig,
    SandboxConfigError,
    SandboxLevel,
    SandboxNetwork,
    SandboxSpec,
    SandboxUnavailableError,
    Upstream,
    UpstreamProxy,
)
from vvaharness.config import Config  # noqa: E402
from vvaharness.util import environment  # noqa: E402

_PROFILE = Path(__file__).resolve().parents[1] / "vvaharness/config/profiles/sandbox.yaml"
_MEDIATED = {"via": "docker", "egress": "mediated"}
_ON = {**_MEDIATED, "upstream_proxy": True}
_DESKTOP = {**_MEDIATED, "upstream_proxy": "docker-desktop"}
_PROXY = "http://proxy.corp.example:8080"
_ALLOWLIST = ("api.anthropic.com", "llm.corp.example")
_SECRET = "s3cr3t-pa55"


@pytest.fixture(autouse=True)
def _no_proxy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """The gate reads the real environment; none of it may leak in from the shell."""
    for name in ("HTTPS_PROXY", "https_proxy", "ANTHROPIC_SDK_BASE_URL", "ANTHROPIC_BASE_URL",
                 "OPENAI_BASE_URL"):
        monkeypatch.delenv(name, raising=False)


def _load(sandbox: object, **blocks: object) -> SandboxConfig:
    return load_sandbox_config(Config({"sandbox": sandbox, **blocks}))


def _network(upstream: Upstream | None) -> SandboxNetwork:
    return SandboxNetwork(mode=EgressMode.MEDIATED, allowlist=_ALLOWLIST, upstream=upstream)


# ── the setting ───────────────────────────────────────────────────────────────

def test_the_shipped_profile_leaves_it_off() -> None:
    data = yaml.safe_load(_PROFILE.read_text(encoding="utf-8"))
    assert data["sandbox"]["upstream_proxy"] is False
    assert _load(_MEDIATED).upstream_proxy is UpstreamProxy.OFF
    assert upstream_for(_load(_MEDIATED), {"HTTPS_PROXY": _PROXY}) is None


@pytest.mark.parametrize(
    ("value", "mode"),
    [(True, UpstreamProxy.ENV), ("docker-desktop", UpstreamProxy.DOCKER_DESKTOP),
     (False, UpstreamProxy.OFF)],
)
def test_the_three_values(value: object, mode: UpstreamProxy) -> None:
    assert _load({**_MEDIATED, "upstream_proxy": value}).upstream_proxy is mode


@pytest.mark.parametrize("value", ["true", "yes", 1, "docker_desktop", ["true"]])
def test_anything_else_is_refused_rather_than_guessed(value: object) -> None:
    with pytest.raises(SandboxConfigError, match="sandbox.upstream_proxy must be true, false"):
        _load({**_MEDIATED, "upstream_proxy": value})


@pytest.mark.parametrize("egress_value", ["open", "none"])
def test_an_egress_with_no_sidecar_refuses_it(egress_value: str) -> None:
    with pytest.raises(SandboxConfigError, match="applies to egress: mediated or scoped only"):
        _load({"via": "docker", "egress": egress_value, "upstream_proxy": True})


def test_scoped_takes_it() -> None:
    cfg = _load({"via": "docker", "egress": "scoped", "egress_grants": ["semgrep"],
                 "upstream_proxy": True})
    assert cfg.upstream_proxy is UpstreamProxy.ENV


def test_the_bypass_list_is_every_route_no_proxy_merged_and_only_when_on() -> None:
    blocks = {"sdk": {"no_proxy": "corp.example, .internal.example"},
              "openai": {"no_proxy": "corp.example,llm.example"},
              "cli": {"no_proxy": ""}}
    assert _load(_ON, **blocks).upstream_bypass == (
        "corp.example", ".internal.example", "llm.example")
    assert _load(_MEDIATED, **blocks).upstream_bypass == ()


# ── the proxy address, read at the gate ───────────────────────────────────────

def test_a_plain_proxy_becomes_the_upstream() -> None:
    upstream = upstream_for(_load(_ON), {"HTTPS_PROXY": _PROXY})
    assert upstream == Upstream(host="proxy.corp.example", port=8080)
    assert upstream.describe() == "proxy.corp.example:8080 (from HTTPS_PROXY)"


def test_the_lowercase_name_alone_is_read_too() -> None:
    upstream = upstream_for(_load(_ON), {"https_proxy": "proxy.corp.example:3128"})
    assert (upstream.host, upstream.port) == ("proxy.corp.example", 3128)


def test_both_casings_naming_one_proxy_is_fine() -> None:
    assert upstream_for(_load(_ON), {"HTTPS_PROXY": _PROXY, "https_proxy": _PROXY}) is not None


def test_both_casings_naming_different_proxies_is_refused() -> None:
    with pytest.raises(SandboxConfigError, match="name different proxies"):
        upstream_for(_load(_ON), {"HTTPS_PROXY": _PROXY, "https_proxy": "http://other:8080"})


def test_no_https_proxy_is_refused_naming_it() -> None:
    with pytest.raises(SandboxConfigError, match="HTTPS_PROXY is not set"):
        upstream_for(_load(_ON), {"HTTP_PROXY": _PROXY})


@pytest.mark.parametrize(
    "url",
    [f"http://alice:{_SECRET}@proxy.corp.example:8080",
     f"http://:{_SECRET}@proxy.corp.example:8080",
     f"alice:{_SECRET}@proxy.corp.example:8080",
     f"http://alice:{_SECRET}@proxy.corp.example:8080/path with space"],
)
def test_a_proxy_with_credentials_is_refused_without_echoing_them(url: str) -> None:
    with pytest.raises(SandboxConfigError, match="never handles proxy credentials") as caught:
        upstream_for(_load(_ON), {"HTTPS_PROXY": url})
    assert _SECRET not in str(caught.value)
    assert "alice" not in str(caught.value)


@pytest.mark.parametrize(
    ("url", "match"),
    [
        ("https://proxy.corp.example:8443", "does not support yet"),
        ("socks5://proxy.corp.example:1080", "takes an http://<host>:<port> proxy"),
        ("http://proxy.corp.example", "names no port"),
        ("http://proxy.corp.example:0", "names no port"),
        ("http://proxy.corp.example:99999", "names no port"),
        ("http://proxy.corp.example:8080/pac", "host and port only"),
        ("http://proxy.corp.example:8080/?x=1", "host and port only"),
        ("http://proxy.corp.example:8080\nacl all src all", "whitespace or a control"),
        ("http://proxy.corp.example:8080 extra", "whitespace or a control"),
        ("http://[2001:db8::1]:8080", "neither a hostname nor an IPv4"),
        ("http://proxy_corp!:8080", "neither a hostname nor an IPv4"),
        ("http://127.0.0.1;id:8080", "neither a hostname nor an IPv4"),
        ("http://evil;x.localhost:8080", "neither a hostname nor an IPv4"),
    ],
)
def test_a_proxy_address_the_sidecar_cannot_carry_is_refused(url: str, match: str) -> None:
    with pytest.raises(SandboxConfigError, match=match):
        upstream_for(_load(_ON), {"HTTPS_PROXY": url})


def test_an_ipv4_proxy_is_fine() -> None:
    upstream = upstream_for(_load(_ON), {"HTTPS_PROXY": "http://10.1.2.3:8080"})
    assert (upstream.host, upstream.via_host_gateway) == ("10.1.2.3", False)


@pytest.mark.parametrize(
    ("url", "host"),
    [("http://127.0.0.1:3128", "127.0.0.1"), ("http://localhost:3128", "localhost"),
     ("http://[::1]:3128", "::1")],
)
def test_a_loopback_proxy_is_reached_through_the_host_gateway(url: str, host: str) -> None:
    upstream = upstream_for(_load(_ON), {"HTTPS_PROXY": url})
    assert (upstream.host, upstream.port, upstream.via_host_gateway) == (host, 3128, True)
    assert egress.upstream_dial(upstream) == evnet.HOST_GATEWAY_NAME


def test_docker_desktop_needs_no_variable() -> None:
    upstream = upstream_for(_load(_DESKTOP), {})
    assert (upstream.host, upstream.port) == (DOCKER_DESKTOP_PROXY_HOST, DOCKER_DESKTOP_PROXY_PORT)
    assert upstream.docker_desktop and not upstream.via_host_gateway
    assert upstream.describe() == "Docker Desktop's proxy (http.docker.internal:3128)"


def test_the_bypass_keeps_domains_in_squids_form_and_warns_about_the_rest(
    capsys: pytest.CaptureFixture[str],
) -> None:
    sdk = {"no_proxy": "corp.example,*.internal.example,llm.example:443,10.0.0.0/8,"
                       "192.168.1.1,*,localhost,127.0.0.1,::1,.corp.example"}
    upstream = upstream_for(_load(_ON, sdk=sdk), {"HTTPS_PROXY": _PROXY})
    assert upstream.bypass == (".corp.example", ".internal.example", ".llm.example")
    err = capsys.readouterr().err
    for ignored in ("10.0.0.0/8", "192.168.1.1", "'*'"):
        assert ignored in err
    assert "localhost" not in err


def test_the_gate_puts_the_upstream_on_the_runs_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setenv("HTTPS_PROXY", _PROXY)
    network = spec_from(_load(_ON), repo, {}).network
    assert network is not None
    assert network.upstream == Upstream(host="proxy.corp.example", port=8080)
    monkeypatch.delenv("HTTPS_PROXY")
    with pytest.raises(SandboxConfigError, match="HTTPS_PROXY is not set"):
        spec_from(_load(_ON), repo, {})


# ── the sidecar's config and script ───────────────────────────────────────────

def test_squid_sends_only_what_its_allowlist_allowed_through_the_proxy() -> None:
    conf = egress.squid_conf(_network(Upstream(host="proxy.corp.example", port=8080))).splitlines()
    access = [line for line in conf if line.startswith("http_access")]
    assert access[0] == "http_access deny manager"
    assert access[-1] == "http_access deny all"
    deny_all = conf.index("http_access deny all")
    peer = (f"cache_peer 127.0.0.1 parent {egress.UPSTREAM_RELAY_PORT} 0 no-query no-digest "
            f"no-netdb-exchange default name=upstream")
    assert conf.index(peer) > deny_all
    assert "cache_peer_access upstream allow all" in conf
    assert conf[conf.index("never_direct allow all") - 1] == "cache_peer_access upstream allow all"
    assert not any(line.startswith("always_direct") for line in conf)


def test_a_password_the_url_parser_splits_off_is_still_refused_unechoed() -> None:
    """An unencoded `#`, `/` or `?` in a password moves the `@` out of the netloc; the value
    must still be refused as credentials, without being quoted."""
    for value in ("http://bob:pa#S3cret@proxy.corp.example:3128",
                  "http://bob:pa/S3cret@proxy.corp.example:3128",
                  "http://bob:pa?S3cret@proxy.corp.example:3128"):
        with pytest.raises(SandboxConfigError, match="never handles proxy credentials") as err:
            upstream_for(_load(_ON), {"HTTPS_PROXY": value})
        assert "S3cret" not in str(err.value)


def test_a_url_the_parser_rejects_is_a_config_error_not_a_traceback() -> None:
    for value in ("http://[127.0.0.1]:3128", "http://[proxy:3128"):
        with pytest.raises(SandboxConfigError, match="not a proxy URL"):
            upstream_for(_load(_ON), {"HTTPS_PROXY": value})


def test_a_form_refusal_never_quotes_a_path_or_query() -> None:
    """A path or query can carry a token: the scheme and form refusals name only what is wrong."""
    for value in ("http://proxy.corp.example:3128/?token=S3cret",
                  "http://proxy.corp.example:3128/S3cret",
                  "socks5://proxy.corp.example:1080/?token=S3cret"):
        with pytest.raises(SandboxConfigError) as err:
            upstream_for(_load(_ON), {"HTTPS_PROXY": value})
        assert "S3cret" not in str(err.value)


def test_squid_reaches_the_proxy_through_the_sidecars_own_bridge() -> None:
    """Regression guard: squid dialling the proxy's name itself also tried its IPv6 address,
    which the default bridge cannot route, and marked the proxy dead at start (Docker Desktop
    maps host.docker.internal to both), so every allowed CONNECT got a 500."""
    upstream = Upstream(host="proxy.corp.example", port=8080)
    conf = egress.squid_conf(_network(upstream))
    assert "proxy.corp.example" not in conf
    script = egress.sidecar_command(upstream=upstream)[1]
    assert (f"socat -d -d TCP-LISTEN:{egress.UPSTREAM_RELAY_PORT},bind=127.0.0.1,fork,reuseaddr "
            f"TCP:proxy.corp.example:8080 & ") in script


def test_a_loopback_proxy_is_dialled_by_the_host_gateway_name() -> None:
    upstream = Upstream(host="127.0.0.1", port=3999, via_host_gateway=True)
    script = egress.sidecar_command(upstream=upstream)[1]
    assert f"TCP:{evnet.HOST_GATEWAY_NAME}:3999 & " in script
    assert "127.0.0.1:3999" not in script


def test_a_bypass_domain_goes_direct_only_when_it_covers_an_allowlisted_host() -> None:
    upstream = Upstream(host="proxy.corp.example", port=8080,
                        bypass=(".corp.example", ".unrelated.example", ".api.anthropic.com"))
    conf = egress.squid_conf(_network(upstream)).splitlines()
    assert "acl vvaharness_bypass dstdomain -n .corp.example" in conf
    assert "acl vvaharness_bypass dstdomain -n .api.anthropic.com" in conf
    assert not any("unrelated" in line for line in conf)
    assert conf.index("always_direct allow vvaharness_bypass") < conf.index("never_direct allow all")


def test_with_the_setting_off_squid_has_no_peer() -> None:
    conf = egress.squid_conf(_network(None))
    for word in ("cache_peer", "never_direct", "always_direct"):
        assert word not in conf
    assert "http_access deny manager" in conf


def test_a_host_that_is_not_a_token_never_reaches_the_script() -> None:
    """Defence in depth: the gate already refused it."""
    with pytest.raises(SandboxConfigError):
        egress.sidecar_command(upstream=Upstream(host="proxy corp; id", port=8080))


def test_the_sidecar_checks_the_proxy_before_squid_starts() -> None:
    script = egress.sidecar_command(upstream=Upstream(host="proxy.corp.example", port=8080))[1]
    bridge = script.index(f"TCP-LISTEN:{egress.UPSTREAM_RELAY_PORT}")
    check = script.index("socat -u OPEN:/dev/null TCP:proxy.corp.example:8080,connect-timeout=")
    assert bridge < check < script.index("squid -N")
    assert f"|| {{ echo '{egress.UPSTREAM_UNREACHABLE_MARKER} proxy.corp.example:8080' >&2; " \
           f"exit 3; }}; " in script
    assert script.endswith(egress.sidecar_command()[1])
    assert "OPEN:/dev/null" not in egress.sidecar_command()[1]


@pytest.mark.parametrize(
    ("upstream", "gateway"),
    [(Upstream(host="127.0.0.1", port=3128, via_host_gateway=True), True),
     (Upstream(host="proxy.corp.example", port=8080), False),
     (Upstream(host=DOCKER_DESKTOP_PROXY_HOST, port=DOCKER_DESKTOP_PROXY_PORT,
               docker_desktop=True), False),
     (None, False)],
)
def test_the_sidecar_maps_the_host_gateway_only_for_a_loopback_proxy(
    tmp_path: Path, upstream: Upstream | None, gateway: bool,
) -> None:
    sidecar = policy.derive_sidecar(
        conf_dir=str(tmp_path), socket_volume="vol", labels={}, upstream=upstream,
    ).container_kwargs()
    expected = {evnet.HOST_GATEWAY_NAME: evnet.HOST_GATEWAY_ALIAS} if gateway else {}
    assert (sidecar.get("extra_hosts") or {}) == expected
    assert sidecar["command"] == list(egress.sidecar_command(upstream=upstream))


# ── the daemon side ───────────────────────────────────────────────────────────

def _exited(output: bytes) -> FakeContainer:
    return FakeContainer(status="exited", output=output)


def test_an_unreachable_proxy_is_named_rather_than_a_generic_failure() -> None:
    upstream = Upstream(host="proxy.corp.example", port=8080)
    line = f"{egress.UPSTREAM_UNREACHABLE_MARKER} proxy.corp.example:8080\n".encode()
    with pytest.raises(SandboxUnavailableError, match="could not connect to the upstream") as caught:
        daemon._await_ready(_exited(line), timeout=1, upstream=upstream)  # noqa: SLF001
    assert "proxy.corp.example:8080 (from HTTPS_PROXY)" in str(caught.value)
    assert "172.17.0.1" not in str(caught.value)


def test_an_unreachable_loopback_proxy_says_what_linux_needs() -> None:
    upstream = Upstream(host="127.0.0.1", port=3128, via_host_gateway=True)
    line = f"{egress.UPSTREAM_UNREACHABLE_MARKER} host.docker.internal:3128\n".encode()
    with pytest.raises(SandboxUnavailableError, match="Docker bridge address"):
        daemon._await_ready(_exited(line), timeout=1, upstream=upstream)  # noqa: SLF001


def test_an_unreachable_docker_desktop_proxy_points_at_its_settings() -> None:
    upstream = Upstream(host=DOCKER_DESKTOP_PROXY_HOST, port=DOCKER_DESKTOP_PROXY_PORT,
                        docker_desktop=True)
    line = f"{egress.UPSTREAM_UNREACHABLE_MARKER} http.docker.internal:3128\n".encode()
    with pytest.raises(SandboxUnavailableError, match="Settings > Resources > Proxies"):
        daemon._await_ready(_exited(line), timeout=1, upstream=upstream)  # noqa: SLF001


def test_a_sidecar_that_failed_for_another_reason_keeps_the_generic_message() -> None:
    upstream = Upstream(host="proxy.corp.example", port=8080)
    with pytest.raises(SandboxUnavailableError, match="never reported a listening socket"):
        daemon._await_ready(_exited(b"FATAL: bad config\n"), timeout=1,  # noqa: SLF001
                            upstream=upstream)


def _daemon(os_name: str | Exception) -> SimpleNamespace:
    def info() -> dict[str, str]:
        if isinstance(os_name, Exception):
            raise os_name
        return {"OperatingSystem": os_name}
    return SimpleNamespace(info=info)


def test_docker_desktop_is_told_from_its_daemon() -> None:
    assert daemon.is_docker_desktop(_daemon("Docker Desktop"))
    daemon.require_docker_desktop(_daemon("Docker Desktop"))
    for other in ("Debian GNU/Linux 13 (trixie)", docker.errors.DockerException("down")):
        assert not daemon.is_docker_desktop(_daemon(other))
        with pytest.raises(SandboxUnavailableError, match="not Docker Desktop's"):
            daemon.require_docker_desktop(_daemon(other))


def _spec(repo: Path, upstream: Upstream) -> SandboxSpec:
    return SandboxSpec(
        level=SandboxLevel.MEDIATED_NETWORK,
        mounts=(Mount(source=repo, target=Path("/workspace"), writable=True),),
        image="vvaharness-sandbox:local",
        workdir=Path("/workspace"),
        network=_network(upstream),
    )


@pytest.mark.parametrize(("os_name", "refused"), [("Docker Desktop", False), ("Ubuntu", True)])
def test_preflight_refuses_docker_desktop_on_another_daemon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, os_name: str, refused: bool,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    client = FakeDockerClient()
    client.info = _daemon(os_name).info  # type: ignore[attr-defined]
    monkeypatch.setattr(daemon, "connect", lambda **_kwargs: client)
    upstream = Upstream(host=DOCKER_DESKTOP_PROXY_HOST, port=DOCKER_DESKTOP_PROXY_PORT,
                        docker_desktop=True)
    sandbox = DockerSandbox()
    if refused:
        with pytest.raises(SandboxUnavailableError, match="not Docker Desktop's"):
            sandbox.preflight(_spec(repo, upstream))
        assert client.closed
    else:
        sandbox.preflight(_spec(repo, upstream))
        sandbox.teardown()


def test_a_run_brings_the_sidecar_up_with_its_upstream(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    repo = tmp_path / "repo"
    repo.mkdir()
    upstream = Upstream(host="127.0.0.1", port=3128, via_host_gateway=True)
    spec = _spec(repo, upstream)
    sandbox = DockerSandbox()
    client = FakeDockerClient()
    sandbox._client = client  # noqa: SLF001 - substituting the daemon is the point of the fake
    sandbox._plan = policy.derive(spec, preflight.check(spec))  # noqa: SLF001
    sandbox._proxy_image = "sha256:proxy"  # noqa: SLF001
    # The upstream bridge is one more socat to wait for.
    client.containers.proxy.output += b'socat[8] N listening on AF=2 127.0.0.1:3129\n'
    seen: dict[str, object] = {}
    real = daemon._await_ready  # noqa: SLF001

    def spy(container: object, timeout: float | None = None, bridges: int = 1,
            upstream: Upstream | None = None) -> None:
        seen["upstream"] = upstream
        real(container, timeout, bridges, upstream)

    monkeypatch.setattr(daemon, "_await_ready", spy)
    try:
        sandbox.run(["scan"], {}, None)
        sidecar = client.containers.proxy.kwargs
        assert sidecar["extra_hosts"] == {evnet.HOST_GATEWAY_NAME: evnet.HOST_GATEWAY_ALIAS}
        assert f"TCP:{evnet.HOST_GATEWAY_NAME}:3128,connect-timeout" in sidecar["command"][1]
        assert seen["upstream"] == upstream
        conf = (Path(sandbox._conf_dir) / egress.CONF_NAME).read_text()  # noqa: SLF001
        assert f"cache_peer 127.0.0.1 parent {egress.UPSTREAM_RELAY_PORT}" in conf
    finally:
        sandbox.teardown()


# ── doctor ────────────────────────────────────────────────────────────────────

def test_doctor_shows_nothing_with_the_setting_off() -> None:
    assert environment._upstream_proxy_check(_daemon("Ubuntu"), _load(_MEDIATED)) is None  # noqa: SLF001


def test_doctor_reports_the_proxy_and_its_bypass(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", _PROXY)
    cfg = _load(_ON, sdk={"no_proxy": "corp.example"})
    check = environment._upstream_proxy_check(_daemon("Ubuntu"), cfg)  # noqa: SLF001
    assert check is not None
    assert check.status == environment.OK
    assert "proxy.corp.example:8080 (from HTTPS_PROXY)" in check.detail
    assert "1 no_proxy domain(s)" in check.detail


def test_doctor_blocks_on_credentials_without_printing_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HTTPS_PROXY", f"http://alice:{_SECRET}@proxy.corp.example:8080")
    check = environment._upstream_proxy_check(_daemon("Ubuntu"), _load(_ON))  # noqa: SLF001
    assert check is not None
    assert (check.status, check.required) == (environment.FAIL, True)
    assert _SECRET not in check.detail and "alice" not in check.detail


@pytest.mark.parametrize(("os_name", "status"),
                         [("Docker Desktop", environment.OK), ("Ubuntu", environment.FAIL)])
def test_doctor_checks_the_daemon_for_docker_desktop(os_name: str, status: str) -> None:
    check = environment._upstream_proxy_check(_daemon(os_name), _load(_DESKTOP))  # noqa: SLF001
    assert check is not None
    assert check.status == status
