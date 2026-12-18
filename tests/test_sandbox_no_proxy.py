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

"""A profile `no_proxy` inside a mediated or scoped sandbox: the model clients keep the relay."""

from __future__ import annotations

import os

import pytest

from vvaharness.backends.harness.deepagents.options import model_building
from vvaharness.backends.llm import tls
from vvaharness.backends.sandbox.models import EGRESS_SOCKET_ENV

_GATEWAY = "gw.example"


@pytest.fixture(autouse=True)
def _clean_proxy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """No proxy list, relay marker or ambient CA from the shell running the tests."""
    for name in ("NO_PROXY", "no_proxy", EGRESS_SOCKET_ENV, "NODE_EXTRA_CA_CERTS",
                 "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def relay_socket(tmp_path) -> str:
    """The relay marker as a contained run sees it: it names a socket that exists."""
    path = tmp_path / "proxy.sock"
    path.touch()
    return str(path)


def _seen_in_scope(no_proxy: str | None) -> dict[str, str | None]:
    with tls.scoped_no_proxy_env(no_proxy):
        return {name: os.environ.get(name) for name in ("NO_PROXY", "no_proxy")}


def test_a_host_run_applies_the_profile_no_proxy() -> None:
    """Unchanged outside a mediated sandbox, `egress: open` included."""
    assert _seen_in_scope(_GATEWAY) == {"NO_PROXY": _GATEWAY, "no_proxy": _GATEWAY}
    assert "NO_PROXY" not in os.environ


def test_behind_the_relay_the_profile_no_proxy_is_not_applied(
    monkeypatch: pytest.MonkeyPatch, relay_socket: str,
) -> None:
    """Regression guard: the clients dialled a covered model endpoint directly from a container
    whose only route is the relay, so every mediated run whose profile `no_proxy` covered the
    gateway failed at preflight with "Connection error"."""
    monkeypatch.setenv(EGRESS_SOCKET_ENV, relay_socket)
    monkeypatch.setenv("NO_PROXY", "localhost,127.0.0.1,::1")
    assert _seen_in_scope(_GATEWAY) == {"NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": None}


def test_an_empty_marker_is_not_the_relay(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(EGRESS_SOCKET_ENV, "")
    assert _seen_in_scope(_GATEWAY)["NO_PROXY"] == _GATEWAY


def test_a_stale_marker_on_the_host_is_not_the_relay(
    monkeypatch: pytest.MonkeyPatch, tmp_path,
) -> None:
    """A value left in the host's shell names no socket there: a host run keeps its no_proxy."""
    monkeypatch.setenv(EGRESS_SOCKET_ENV, str(tmp_path / "gone" / "proxy.sock"))
    assert _seen_in_scope(_GATEWAY)["NO_PROXY"] == _GATEWAY


def test_the_sdk_and_openai_client_builder_keeps_the_relay(
    monkeypatch: pytest.MonkeyPatch, relay_socket: str,
) -> None:
    """`build_sdk_client` is how the sdk and openai routes construct their clients."""
    monkeypatch.setenv(EGRESS_SOCKET_ENV, relay_socket)
    seen: dict[str, str | None] = {}

    class _Client:
        def __init__(self, **_kw: object) -> None:
            seen["NO_PROXY"] = os.environ.get("NO_PROXY")

    tls.build_sdk_client(_Client, dict, {}, None, _GATEWAY)
    assert seen == {"NO_PROXY": None}


def test_the_deepagents_clients_send_the_gateway_through_the_relay(
    monkeypatch: pytest.MonkeyPatch, relay_socket: str,
) -> None:
    """The deepagents route builds its own httpx clients in the same scope: behind the relay,
    no mount sends the gateway direct, so it goes to the forced proxy like every other host."""
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:3128")
    env = {
        "OPENAI_API_KEY": "sk-test",
        model_building.NO_PROXY_VAR: model_building._TLS_VERIFY_STAMP + _GATEWAY,
    }
    host = model_building.build_model("gpt-4o", env, provider="openai")
    host_mounts = {p.pattern: m for p, m in host.http_client._mounts.items()}
    assert host_mounts.get(f"all://*{_GATEWAY}", "absent") is None  # a host run bypasses

    monkeypatch.setenv(EGRESS_SOCKET_ENV, relay_socket)
    contained = model_building.build_model("gpt-4o", env, provider="openai")
    for client in (contained.http_client, contained.http_async_client):
        mounts = {p.pattern: m for p, m in client._mounts.items()}
        assert f"all://*{_GATEWAY}" not in mounts
