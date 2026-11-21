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

"""Mediated egress: the per-run allowlist, and the SDK proxy hooks the sidecar depends on.

The hooks are set first-class, and never in the combination langchain-openai refuses.
"""

from __future__ import annotations

from pathlib import Path
from types import ModuleType

import pytest

from vvaharness.backends.sandbox.config import (
    CONTAINER_WORKDIR,
    load_sandbox_config,
    spec_from,
)
from vvaharness.backends.sandbox.models import (
    EgressMode,
    SandboxConfig,
    SandboxConfigError,
    SandboxEgress,
    SandboxFs,
    network_for,
)
from vvaharness.config import Config

_PROXY = "http://vvaharness-egress:3128"


def _model_building() -> ModuleType:
    """The deepagents model builder, skipped where its optional langchain deps are absent."""
    pytest.importorskip("langchain_openai")
    pytest.importorskip("langchain_anthropic")
    from vvaharness.backends.harness.deepagents.options import model_building  # noqa: PLC0415

    return model_building


#: The provider endpoint variables the allowlist reads; a launching shell often sets one.
_ENDPOINT_VARS = ("ANTHROPIC_SDK_BASE_URL", "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL")


@pytest.fixture(autouse=True)
def _no_ambient_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    """Whether a provider default is allowlisted depends on these, so none leaks in from the shell."""
    for name in _ENDPOINT_VARS:
        monkeypatch.delenv(name, raising=False)


def _load(sandbox: object, **blocks: object) -> SandboxConfig:
    return load_sandbox_config(Config({"sandbox": sandbox, **blocks}))


def test_the_allowlist_is_the_profiles_own_routes_without_the_defaults_they_replace() -> None:
    """Regression guard: api.anthropic.com and api.openai.com were always allowlisted, so
    a profile that routes both providers through gateways still let a hostile target reach them."""
    cfg = _load(
        {"via": "docker", "egress": "mediated"},
        sdk={"base_url": "https://gw.corp.example/anthropic"},
        openai={"base_url": "gw2.corp.example:443"},
    )
    assert cfg.egress_allowlist == ("gw.corp.example", "gw2.corp.example")
    assert cfg.egress_cleartext == ()


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({}, ("api.anthropic.com", "api.openai.com")),
        ({"ANTHROPIC_SDK_BASE_URL": "https://gw.example"}, ("api.openai.com",)),
        ({"ANTHROPIC_BASE_URL": "https://gw.example"}, ("api.openai.com",)),
        ({"OPENAI_BASE_URL": "https://gw.example/v1"}, ("api.anthropic.com",)),
        ({"ANTHROPIC_BASE_URL": "https://a.example", "OPENAI_BASE_URL": "https://o.example"}, ()),
    ],
)
def test_a_provider_default_is_allowlisted_only_while_nothing_names_that_providers_endpoint(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str], expected: tuple[str, ...]
) -> None:
    """The environment counts as naming an endpoint, so a provider switch made there still
    works; the environment's own hosts are added at run time (`with_env_hosts`)."""
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert _load({"via": "docker", "egress": "mediated"}).egress_allowlist == expected


@pytest.mark.parametrize("block", ["sdk", "openai", "cli"])
@pytest.mark.parametrize("base_url", ["http://localhost:11434/v1", "http://127.0.0.1:4000",
                                      "http://[::1]:4000", "https://localhost"])
def test_a_loopback_route_is_refused_as_loopback_not_as_a_port(block: str, base_url: str) -> None:
    """Regression guard: `localhost:11434` was refused for its PORT, which sends the
    operator to front it on 443 -- when inside the container no port of it is this machine."""
    with pytest.raises(SandboxConfigError, match="the container itself") as refusal:
        _load({"via": "docker", "egress": "mediated"}, **{block: {"base_url": base_url}})
    assert f"{block}.base_url" in str(refusal.value)


def test_a_loopback_endpoint_variable_warns_instead_of_refusing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression guard against code which skipped it in silence. A warning, not a refusal:
    ANTHROPIC_BASE_URL goes unused whenever sdk.base_url names a gateway."""
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://localhost:4000")
    cfg = _load({"via": "docker", "egress": "mediated", "allow_pull": True},
                sdk={"base_url": "https://gw.corp.example"})
    spec_from(cfg, repo, {})
    err = capsys.readouterr().err
    assert "WARN: sandbox: ANTHROPIC_BASE_URL gives 'http://localhost:4000'" in err
    assert "the container itself" in err


def test_only_an_http_endpoint_opens_port_80_for_its_host() -> None:
    """Regression guard against code which opened port 80 for every allowlisted host. A route or a
    granted destination earns cleartext by its scheme."""
    cfg = _load(
        {"via": "docker", "egress": "scoped", "egress_grants": ["ingest"]},
        sdk={"base_url": "http://gw-plain.example"},
        openai={"base_url": "https://gw-tls.example/v1"},
        output={"ingest_url": "http://plain-ingest.example/upload"},
    )
    assert cfg.egress_cleartext == ("gw-plain.example", "plain-ingest.example")
    network = network_for(cfg)
    assert network.cleartext == cfg.egress_cleartext


@pytest.mark.parametrize("block", ["sdk", "openai", "cli"])
@pytest.mark.parametrize(
    ("base_url", "port"),
    [
        ("https://gw.corp.example:8443/v1", 8443),
        # Scheme-aware, because the conf is: `deny CONNECT !SSL_ports` blocks a CONNECT to :80,
        # and cleartext is allowed on 80 alone -- each of these is reachable for the OTHER scheme.
        ("https://gw.corp.example:80/v1", 80),
        ("http://gw.corp.example:443/v1", 443),
    ],
)
def test_a_mediated_route_on_an_unreachable_port_is_refused_at_load_time(
    block: str, base_url: str, port: int
) -> None:
    """Regression guard: the allowlist is derived by HOST (`host_of` drops the port), and
    the generated conf denies every port but 80/443 -- so a `:8443` gateway was allowlisted and
    then refused per-CONNECT mid-scan, with nothing naming the port. The two scheme/port mismatch
    rows load when the check ignores the scheme. The refusal must name
    the setting, the port and both remedies instead."""
    with pytest.raises(SandboxConfigError, match=f"names port {port}") as refusal:
        _load({"via": "docker", "egress": "mediated"}, **{block: {"base_url": base_url}})
    assert f"{block}.base_url" in str(refusal.value)
    assert "sandbox.egress: open" in str(refusal.value)
    assert "Front it on" in str(refusal.value)


@pytest.mark.parametrize(
    "base_url",
    [
        "https://gw.corp.example/v1",
        "https://gw.corp.example:443/v1",
        "http://gw.corp.example:80",
        # Scheme-less: `host:443` cannot be classified either way, so both mediated ports stand.
        "gw.corp.example:443",
        "gw.corp.example:80",
    ],
)
def test_a_mediated_route_on_a_reachable_port_still_loads(base_url: str) -> None:
    """The narrowing must not over-refuse: 443, 80 and an unstated port are what the docs promise.
    """
    cfg = _load({"via": "docker", "egress": "mediated"}, sdk={"base_url": base_url})
    assert "gw.corp.example" in cfg.egress_allowlist


@pytest.mark.parametrize("egress", ["open", "none"])
def test_an_unmediated_route_port_is_not_the_sandboxs_business(egress: str) -> None:
    """There is no proxy to deny the port, `network_for` drops the allowlist entirely, and a
    gateway on :8443 is an ordinary setup -- so the refusal is scoped to mediated egress."""
    cfg = _load(
        {"via": "docker", "egress": egress},
        sdk={"base_url": "https://gw.corp.example:8443/v1"},
    )
    assert "gw.corp.example" in cfg.egress_allowlist


def test_a_mediated_route_host_that_is_not_a_hostname_names_the_route() -> None:
    """The charset gate is the sidecar's, but the refusal must name the setting the operator
    wrote. Regression guard against code where this reached `squid_conf` at run time and was
    reported against the allowlist setting."""
    with pytest.raises(SandboxConfigError, match="sdk.base_url gives"):
        _load({"via": "docker", "egress": "mediated"}, sdk={"base_url": "https://gw.corp .com/v1"})


@pytest.mark.parametrize("url", ["https://.com", "https://.corp.example/v1", ".example:443"])
def test_an_endpoint_host_with_a_leading_dot_is_refused_not_made_a_wildcard(url: str) -> None:
    """Squid reads `.com` as every name under `.com`. An allowlist entry may say that on
    purpose; a host read off an endpoint URL never means it, from a route or the environment."""
    egress = pytest.importorskip("vvaharness.backends.sandbox.docker.egress")

    with pytest.raises(SandboxConfigError, match="sdk.base_url gives"):
        _load({"via": "docker", "egress": "mediated"}, sdk={"base_url": url})
    network = network_for(_load({"via": "docker", "egress": "mediated"}))
    with pytest.raises(SandboxConfigError, match="OPENAI_BASE_URL gives"):
        egress.with_env_hosts(network, {"OPENAI_BASE_URL": url})


@pytest.mark.parametrize(
    ("roles", "expected"),
    [
        ({"verify": {"id": "claude-opus-4-7", "via": "deepagents", "provider": "anthropic"}},
         ("api.anthropic.com",)),
        ({"verify": {"id": "gpt-5.5", "via": "openai"}}, ("api.openai.com",)),
        ({"verify": {"id": "kimi-k2.7-code", "via": "deepagents", "provider": "openai"},
          "dedup": {"id": "claude-opus-4-7", "via": "sdk"}},
         ("api.anthropic.com", "api.openai.com")),
        ({"verify": {"id": "claude-opus-4-7"}}, ("api.anthropic.com",)),  # via defaults to cli
        # A nested role counts too, and one naming no `via:` is read both ways
        ({"validate": {"orchestrator": {"id": "claude-opus-4-8", "via": "deepagents"},
                       "penetration_tester": {"id": "gpt-5.5"}}},
         ("api.anthropic.com", "api.openai.com")),
    ],
)
def test_a_provider_default_is_allowlisted_only_for_a_provider_a_role_uses(
    roles: dict[str, object], expected: tuple[str, ...],
) -> None:
    """The shipped profile routes every role to Anthropic, yet `api.openai.com` was allowlisted
    too: under the mode recommended for an untrusted target, one more reachable host."""
    cfg = _load({"via": "docker", "egress": "mediated"}, models=roles)
    assert cfg.egress_allowlist == expected


@pytest.mark.parametrize("entry", ["2001:db8::1", "gw.corp.example."])
def test_a_bare_ipv6_literal_and_a_trailing_dot_are_refused_rather_than_mangled(
    entry: str,
) -> None:
    """Regression guard: `2001:db8::1` was truncated to host `2001` and allowlisted as
    that (`dstdomain 2001`), and `gw.corp.example.` became a token nothing ever matches -- a
    silently broken allowlist instead of the bracketed-IPv6 refusal beside it."""
    with pytest.raises(SandboxConfigError, match="which is not a hostname") as refusal:
        _load({"via": "docker", "egress": "mediated"}, sdk={"base_url": entry})
    assert entry in str(refusal.value)


@pytest.mark.parametrize("key", ["allow_pull", "allow_remote_daemon"])
def test_the_escape_hatches_default_closed_and_refuse_a_non_boolean(key: str) -> None:
    """A string is truthy, so coercing one would turn a typo into the permissive answer."""
    cfg = _load({"via": "docker"})
    assert getattr(cfg, key) is False
    assert getattr(_load({"via": "docker", key: True}), key) is True
    with pytest.raises(SandboxConfigError, match=f"sandbox.{key} must be true or false"):
        _load({"via": "docker", key: "yes"})


@pytest.mark.parametrize(
    ("egress", "mode"),
    [
        (SandboxEgress.MEDIATED, EgressMode.MEDIATED),
        (SandboxEgress.SCOPED, EgressMode.MEDIATED),
        (SandboxEgress.OPEN, EgressMode.OPEN),
        (SandboxEgress.NONE, EgressMode.NONE),
    ],
)
def test_network_for_is_the_one_conversion_from_the_operator_axis(
    egress: SandboxEgress, mode: EgressMode
) -> None:
    cfg = SandboxConfig(
        via="docker",
        fs=SandboxFs.WORKSPACE_WRITE,
        egress=egress,
        image="img:tag",
        env_allowlist=(),
        timeout_seconds=None,
        backend_options={},
        egress_allowlist=("gw.corp.example",),
    )
    network = network_for(cfg)
    assert network.mode is mode
    # The allowlist rides along only where a proxy exists to enforce it.
    assert network.allowlist == (("gw.corp.example",) if mode is EgressMode.MEDIATED else ())
    assert network.proxy_url is None


def test_the_derived_spec_carries_the_network_and_keeps_the_container_workdir(
    tmp_path: Path,
) -> None:
    """The workdir assertion is a regression pin: cwd inside the repo mount makes a planted
    top-level `vvaharness/` or `yaml.py` sys.path[0] for the contained run."""
    repo = tmp_path / "repo"
    repo.mkdir()
    cfg = _load({"via": "docker", "egress": "mediated", "allow_pull": True})
    spec = spec_from(cfg, repo, {})
    assert spec.workdir == CONTAINER_WORKDIR
    assert spec.network is not None
    assert spec.network.mode is EgressMode.MEDIATED
    assert spec.allow_pull is True
    assert spec.allow_remote_daemon is False


def test_the_openai_route_carries_the_proxy_without_the_combination_langchain_refuses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression guard: ChatOpenAI reads OPENAI_PROXY through its own from_env
    default and RAISES when that meets an injected http_client, so every mediated run with
    TLS material configured died at model construction."""
    monkeypatch.setenv("OPENAI_PROXY", _PROXY)
    chat = _model_building().build_model("gpt-5", {"OPENAI_API_KEY": "sk-test"})
    assert chat.openai_proxy is None
    assert chat.http_client is not None
    # httpx records one transport per proxied scheme; an unproxied client has none.
    assert any(t is not None for t in chat.http_client._mounts.values())


def test_the_anthropic_route_sets_the_first_class_hook(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression guard: nothing passed anthropic_proxy, so the hook was only ever
    honoured by accident, through httpx's env sniff."""
    monkeypatch.setenv("ANTHROPIC_PROXY", _PROXY)
    chat = _model_building().build_model(
        "claude-sonnet-4-5", {"ANTHROPIC_API_KEY": "sk-ant-test"}
    )
    assert chat.anthropic_proxy == _PROXY


def test_the_proxy_hooks_are_part_of_the_model_cache_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Otherwise an unproxied client built earlier in the process keeps being served."""
    building = _model_building()
    monkeypatch.delenv("OPENAI_PROXY", raising=False)
    plain = building.build_model_cached("gpt-5", {"OPENAI_API_KEY": "sk-test"})
    monkeypatch.setenv("OPENAI_PROXY", _PROXY)
    assert building.build_model_cached("gpt-5", {"OPENAI_API_KEY": "sk-test"}) is not plain


def test_the_proxy_hook_is_read_from_the_run_env_before_the_ambient_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Same env-then-ambient order as the TLS material, so a per-run env decides the route."""
    proxy_for = _model_building()._proxy_for  # noqa: SLF001 - the resolution order is the subject
    monkeypatch.setenv("OPENAI_PROXY", "http://ambient:3128")
    assert proxy_for("OPENAI_PROXY", {"OPENAI_PROXY": _PROXY}) == _PROXY
    assert proxy_for("OPENAI_PROXY", {}) == "http://ambient:3128"
    monkeypatch.delenv("OPENAI_PROXY", raising=False)
    assert proxy_for("OPENAI_PROXY", {"OPENAI_PROXY": "  "}) is None


def test_the_anthropic_sdk_client_is_built_with_the_forced_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression guard: the bare client was built with no http_client at all, so
    ANTHROPIC_PROXY -- the hook the mediated sandbox forces -- was simply ignored."""
    from vvaharness.backends.llm import sdk

    captured: dict[str, object] = {}

    class _Recorder:
        def __init__(self, **kwargs: object) -> None:
            captured.update(kwargs)

    monkeypatch.setenv("ANTHROPIC_PROXY", _PROXY)
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-ant-test")
    monkeypatch.setattr(sdk.anthropic, "Anthropic", _Recorder)
    monkeypatch.setattr(sdk, "_client", None)
    sdk._get_client()  # noqa: SLF001 - the construction is the subject
    client = captured["http_client"]
    assert any(t is not None for t in client._mounts.values())


def test_the_openai_sdk_client_is_built_with_the_forced_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression guard: with TLS unconfigured the client was built bare, so the
    forced OPENAI_PROXY reached it only through httpx's env sniff."""
    from vvaharness.backends.llm import openai as openai_backend

    captured: dict[str, object] = {}

    class _Recorder:
        def __init__(self, **kwargs: object) -> None:
            captured.update(kwargs)

    monkeypatch.setenv("OPENAI_PROXY", _PROXY)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setattr(openai_backend.openai, "OpenAI", _Recorder)
    monkeypatch.setattr(openai_backend, "_client", None)
    openai_backend._get_client()  # noqa: SLF001 - the construction is the subject
    client = captured["http_client"]
    assert any(t is not None for t in client._mounts.values())
