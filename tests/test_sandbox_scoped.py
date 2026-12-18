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

"""Scoped egress: mediation plus a closed list of named grants, each one destination."""

from __future__ import annotations

from pathlib import Path

import pytest

from vvaharness.backends.sandbox.config import (
    env_policy,
    level_of,
    load_sandbox_config,
    spec_from,
)
from vvaharness.backends.sandbox.models import (
    EgressGrant,
    EgressMode,
    SandboxConfig,
    SandboxConfigError,
    SandboxLevel,
    network_for,
)
from vvaharness.config import Config

_ENDPOINT_VARS = ("ANTHROPIC_SDK_BASE_URL", "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL")
_SCOPED = {"via": "docker", "egress": "scoped", "egress_grants": ["ingest"]}
_INGEST = "https://ingest.example/api/upload"


@pytest.fixture(autouse=True)
def _no_endpoint_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """The provider defaults depend on these, so none leaks in from the shell."""
    for name in _ENDPOINT_VARS:
        monkeypatch.delenv(name, raising=False)


def _load(sandbox: object, ingest_url: str = "") -> SandboxConfig:
    return load_sandbox_config(Config({"sandbox": sandbox, "output": {"ingest_url": ingest_url}}))


def test_scoped_is_mediation_with_the_granted_destination_added() -> None:
    cfg = _load(_SCOPED, _INGEST)
    assert cfg.egress_grants == frozenset({EgressGrant.INGEST})
    assert level_of(cfg) is SandboxLevel.MEDIATED_NETWORK
    network = network_for(cfg)
    assert network.mode is EgressMode.MEDIATED
    assert network.allowlist == ("api.anthropic.com", "api.openai.com", "ingest.example")
    assert network.cleartext == ()


def test_mediated_never_reaches_the_ingest_host() -> None:
    cfg = _load({"via": "docker", "egress": "mediated"}, _INGEST)
    assert "ingest.example" not in cfg.egress_allowlist


def test_the_ingest_grant_with_no_ingest_url_adds_nothing() -> None:
    assert _load(_SCOPED).egress_allowlist == ("api.anthropic.com", "api.openai.com")


@pytest.mark.parametrize(
    ("block", "match"),
    [
        ({"via": "docker", "egress": "scoped", "egress_grants": ["github"]},
         "unknown sandbox.egress_grants 'github'"),
        ({"via": "docker", "egress": "mediated", "egress_grants": ["ingest"]},
         "applies to egress: scoped only"),
        ({"via": "docker", "egress": "open", "egress_grants": ["ingest"]},
         "applies to egress: scoped only"),
        ({"via": "docker", "egress": "scoped"}, "needs at least one entry"),
        ({"via": "docker", "egress": "scoped", "egress_grants": []}, "needs at least one entry"),
        ({"via": "docker", "egress": "scoped", "egress_grants": "ingest"},
         "egress_grants must be a list"),
    ],
)
def test_a_grant_list_that_does_not_mean_one_thing_is_refused(block: object, match: str) -> None:
    """An unknown name, a grant under an egress that has none, scoped with nothing granted, and
    a bare string (which would otherwise be iterated per character)."""
    with pytest.raises(SandboxConfigError, match=match):
        _load(block)


def test_the_removed_raw_allowlist_is_an_unknown_key() -> None:
    with pytest.raises(SandboxConfigError, match=r"unknown sandbox key\(s\) \['egress_allowlist'\]"):
        _load({"via": "docker", "egress": "mediated", "egress_allowlist": ["gw.example"]})


@pytest.mark.parametrize(
    ("url", "match"),
    [
        ("http://localhost:8080/upload", "the container itself"),
        ("https://ingest.example:8443/upload", "names port 8443"),
        ("https://ingest .example/upload", "which is not a hostname"),
    ],
)
def test_a_granted_ingest_url_the_proxy_cannot_reach_is_refused_naming_it(
    url: str, match: str
) -> None:
    with pytest.raises(SandboxConfigError, match=match) as refusal:
        _load(_SCOPED, url)
    assert "output.ingest_url" in str(refusal.value)


def test_an_http_ingest_url_opens_port_80_for_its_host_alone() -> None:
    cfg = _load(_SCOPED, "http://ingest.example/upload")
    assert cfg.egress_cleartext == ("ingest.example",)


@pytest.mark.parametrize("egress", ["none", "mediated"])
def test_an_ingest_url_with_no_route_warns_at_the_gate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], egress: str
) -> None:
    """A warning, not a refusal: the upload is optional, and its token does not cross."""
    repo = tmp_path / "repo"
    repo.mkdir()
    spec_from(_load({"via": "docker", "egress": egress}, _INGEST), repo, {})
    err = capsys.readouterr().err
    assert f"output.ingest_url is set, but sandbox.egress: {egress}" in err
    assert "egress_grants: [ingest]" in err


@pytest.mark.parametrize("block", [_SCOPED, {"via": "docker", "egress": "open"}])
def test_a_routed_or_absent_ingest_url_says_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], block: object
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    spec_from(_load(block, _INGEST), repo, {})
    spec_from(_load({"via": "docker", "egress": "mediated"}), repo, {})
    assert "ingest_url" not in capsys.readouterr().err


@pytest.mark.parametrize(
    ("block", "warned"),
    [
        ({"via": "docker", "egress": "open"}, True),
        (_SCOPED, False),
        ({"via": "docker", "egress": "mediated"}, False),
    ],
)
def test_only_open_egress_warns_that_the_run_can_reach_anything(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch,
    block: object, warned: bool
) -> None:
    """Regression guard: an open run said nothing about reaching this machine's
    services, its neighbours and a cloud metadata endpoint."""
    client = tmp_path / "docker-client"
    client.mkdir()
    (client / "config.json").write_text('{"proxies": {"default": {"httpProxy": "http://p:3128"}}}')
    monkeypatch.setenv("DOCKER_CONFIG", str(client))
    repo = tmp_path / "repo"
    repo.mkdir()
    spec_from(_load(block), repo, {})
    err = capsys.readouterr().err
    assert ("egress: open gives this run unrestricted network access" in err) is warned
    # `open` is the one setting the Docker client config's proxies still reach; the warning
    # names the file docker-py reads.
    assert (str(client / "config.json") in err) is warned
    # The EV bridge is `open` too, so the warning says EV runs get the proxies, but not its requests.
    assert ("exploit-verification runs included" in err) is warned
    assert ("EV's requests to the target do not use them" in err) is warned


@pytest.mark.parametrize("content", ['{"auths": {}}', '{"proxies": {}}', "[1, 2]", '"x"', "{"])
def test_the_open_warning_names_client_config_proxies_only_when_there_are_some(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch,
    content: str,
) -> None:
    """No `proxies`, or a client config that is not an object at all, is no proxy sentence and
    no traceback."""
    client = tmp_path / "docker-client"
    client.mkdir()
    (client / "config.json").write_text(content)
    monkeypatch.setenv("DOCKER_CONFIG", str(client))
    repo = tmp_path / "repo"
    repo.mkdir()
    spec_from(_load({"via": "docker", "egress": "open"}), repo, {})
    err = capsys.readouterr().err
    assert "egress: open gives this run unrestricted network access" in err
    assert "Docker client config" not in err


def test_an_armed_scoped_run_without_the_ev_grant_is_refused_naming_scoped(
    tmp_path: Path,
) -> None:
    """`scoped` and `mediated` share one network mode; the refusal names what the operator wrote,
    and the grant that would give the run its route."""
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(SandboxConfigError, match="sandbox.egress is 'scoped'") as refusal:
        spec_from(_load(_SCOPED), repo, {}, command="ev-replay")
    assert "egress_grants: [ev]" in str(refusal.value)


_SCOPED_EV = {"via": "docker", "egress": "scoped", "egress_grants": ["ev"]}


@pytest.fixture
def _no_ev_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("EV_TARGET_URL", "EV_AUTH_LOGIN_URL", "EV_AUTH_TOKEN_URL"):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.usefixtures("_no_ev_urls")
def test_an_armed_scoped_ev_run_stays_mediated_and_forwards_its_loopback_ports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The target and an auth server on a port of its own are forwarded, once each; a URL off
    loopback earns nothing, and the run never becomes the EV bridge."""
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setenv("EV_TARGET_URL", "http://localhost:8080/api")
    monkeypatch.setenv("EV_AUTH_LOGIN_URL", "http://127.0.0.1:8080/login")
    monkeypatch.setenv("EV_AUTH_TOKEN_URL", "https://127.0.0.1:9443/token")
    network = spec_from(_load(_SCOPED_EV), repo, {}, command="ev-replay").network
    assert network is not None
    assert network.mode is EgressMode.MEDIATED
    assert network.forwards == (8080, 9443)
    assert network.callback
    monkeypatch.setenv("EV_AUTH_TOKEN_URL", "https://auth.example:9443/token")
    assert spec_from(_load(_SCOPED_EV), repo, {}, command="ev-replay").network.forwards == (8080,)


@pytest.mark.usefixtures("_no_ev_urls")
@pytest.mark.parametrize("command", ["remediate", "validate"])
def test_a_command_that_never_verifies_is_not_armed_by_an_exported_collection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    """An exported collection armed every sandboxed command: `remediate` and `validate` were
    refused under a scoped egress without the `ev` grant, and under the shipped one were handed
    the target's forwards, the callback and the EV input mounts they never use."""
    repo = tmp_path / "repo"
    repo.mkdir()
    collection = tmp_path / "ev" / "collection.json"
    collection.parent.mkdir()
    collection.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("EV_API_COLLECTION", str(collection))
    monkeypatch.setenv("EV_TARGET_URL", "http://127.0.0.1:8080/api")
    spec = spec_from(_load(_SCOPED_EV), repo, {}, command=command)
    assert spec.network is not None
    assert not spec.network.forwards and not spec.network.callback
    assert not [m for m in spec.mounts if m.source == collection.parent.resolve()]
    spec_from(_load(_SCOPED), repo, {}, command=command)  # not refused
    assert spec_from(_load(_SCOPED_EV), repo, {}).network.callback  # a scan still verifies


@pytest.mark.usefixtures("_no_ev_urls")
@pytest.mark.parametrize(
    ("url", "match"),
    [
        ("http://localhost/api", "names port 80"),
        ("https://127.0.0.1/api", "names port 443"),
        ("http://127.0.0.1:3128/api", "names port 3128"),
        ("http://127.0.0.1:9090/api", "names port 9090"),
        ("http://127.0.0.1:80a/api", "not a port number"),
    ],
)
def test_a_port_the_relay_cannot_take_is_refused_naming_the_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, url: str, match: str
) -> None:
    """The relay listens unprivileged, 3128 is the model proxy's own, and 9090 the out-of-band
    listener's: a forward bound there first left the listener failing with EADDRINUSE."""
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setenv("EV_TARGET_URL", url)
    with pytest.raises(SandboxConfigError, match=match) as refusal:
        spec_from(_load(_SCOPED_EV), repo, {}, command="ev-replay")
    assert "EV_TARGET_URL" in str(refusal.value)


def test_ev_settings_cross_under_scoped_with_the_ev_grant_alone() -> None:
    granted = env_policy(_load(_SCOPED_EV))
    assert granted.crosses("EV_TARGET_URL")
    assert not granted.crosses("VVAHARNESS_INGEST_TOKEN")
    assert not env_policy(_load(_SCOPED)).crosses("EV_TARGET_URL")
