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

"""Shared TLS-config coercion and mTLS client-chain handling for the backend clients."""

# Stdlib-only on purpose (callers that must not pull httpx); warnings carry no file contents
from __future__ import annotations

import os
import ssl
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import TypeVar

from vvaharness.util import logs
from vvaharness.util.events import Event

log = logs.get_logger(__name__)

_ClientT = TypeVar("_ClientT")

_TRUE = {"true", "1", "yes", "on"}
_FALSE = {"false", "0", "no", "off"}
_NO_PROXY_KEYS = ("NO_PROXY", "no_proxy")
_OAUTH_TOKEN_PREFIX = "sk-ant-oat"
_OAUTH_BETA_HEADER = "oauth-2025-04-20"


def anthropic_auth_kwargs(token: str | None) -> dict[str, object]:
    """Return Anthropic client authentication kwargs for a static key or OAuth token."""
    token = (token or "").strip()
    if token.startswith(_OAUTH_TOKEN_PREFIX):
        return {
            "auth_token": token,
            "default_headers": {"anthropic-beta": _OAUTH_BETA_HEADER},
        }
    return {"api_key": token} if token else {}


def is_anthropic_oauth_token(token: str | None) -> bool:
    """True when *token* has Anthropic's documented OAuth workspace-token prefix."""
    return (token or "").strip().startswith(_OAUTH_TOKEN_PREFIX)


def coerce_verify(value):
    """Return ``value`` with string booleans mapped to real ``bool``."""
    # Quoted YAML "false" is truthy: un-coerced it leaves verification ON; others are CA paths
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in _FALSE:
            return False
        if low in _TRUE:
            return True
    return value


def chain_paths(cert: str | tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """Normalise either accepted client-chain shape to a tuple of paths."""
    # YAML gives a list, not a tuple: matching ``tuple`` alone raised TypeError on ``via: sdk``
    return tuple(cert) if isinstance(cert, (tuple, list)) else (cert,)


def resolve_client_chain(
    cert: str | tuple[str, ...] | list[str] | None, *, label: str,
    noun: str = "client_cert",
) -> str | tuple[str, ...] | list[str] | None:
    """Return the configured client chain, or None (warned) when a file is missing."""
    # Deliberate: an absent cert/key warns and disables mTLS; a malformed CA bundle fails closed
    if not cert:
        return None
    paths = chain_paths(cert)
    missing = next((p for p in paths if p and not os.path.exists(p)), None)
    if missing is not None:
        log.warning(Event.TLS_CLIENT_CHAIN_MISSING, route=label, kind=noun, path=missing)
        return None
    return cert


def load_client_chain(
    context: ssl.SSLContext, cert: str | tuple[str, ...] | list[str], *, label: str
) -> bool:
    """Load the client chain onto *context*, warning and returning False on failure."""
    # TRAP (httpx 0.28.1): never pass ``cert=`` alongside a non-True ``verify=`` — silently ignored
    args = chain_paths(cert)
    try:
        context.load_cert_chain(*args)
    except Exception as exc:
        log.warning(Event.TLS_CLIENT_CHAIN_UNLOADABLE, route=label, path=args[0],
                    error=type(exc).__name__)
        return False
    return True


def warn_verify_disabled(base: str | None, *, label: str,
                         default_endpoint: str = "<default endpoint>",
                         ca_hint: str = "ca_cert") -> None:
    """Warn loudly that TLS verification is off, naming the resolved endpoint."""
    # *base* must be the endpoint resolved for this vendor branch, not whatever rides along in env
    log.warning(Event.TLS_VERIFY_DISABLED, route=label,
                base_url=base or default_endpoint, ca_hint=ca_hint)


def http_client_kwargs(verify: bool | str | ssl.SSLContext, proxy_env: str,
                       env: dict[str, str] | None = None) -> dict | None:
    """Vendor httpx-client kwargs for this TLS/proxy pair, or None to build no client."""
    # *proxy_env* names the vendor's first-class proxy hook (``ANTHROPIC_PROXY`` /
    # ``OPENAI_PROXY``), which the mediated sandbox forces in and neither vendor SDK reads
    # on its own. ``verify is True`` with no proxy needs no client at all, which leaves an
    # unconfigured run's requests exactly as the vendor SDK builds them.
    e = os.environ if env is None else env
    proxy = (e.get(proxy_env) or "").strip() or None
    if verify is True and not proxy:
        return None
    kwargs: dict = {}
    if verify is not True:
        kwargs["verify"] = verify
    if proxy:
        kwargs["proxy"] = proxy
    return kwargs


def _restore_env_value(key: str, value: str | None) -> None:
    """Restore *key* to *value*, or delete it entirely when *value* is None."""
    if value is None:
        os.environ.pop(key, None)
    else:
        os.environ[key] = value


def _behind_sandbox_relay() -> bool:
    """Whether this process runs in a mediated or scoped sandbox, whose only way out is a relay."""
    # The sandbox backend forces this variable into such a container and drops any value the host
    # passes in, so an `egress: open` run never sees it. A value left in the host's own shell
    # names no socket there, so the socket must also exist.
    # Lazy, so this module stays stdlib-only at import.
    from vvaharness.backends.sandbox.models import EGRESS_SOCKET_ENV  # noqa: PLC0415
    path = os.environ.get(EGRESS_SOCKET_ENV)
    return bool(path) and os.path.exists(path)  # noqa: PTH110 — Path.exists raises on 3.11


@contextmanager
def scoped_no_proxy_env(no_proxy: str | None) -> Iterator[None]:
    """Set NO_PROXY/no_proxy only for httpx's one-time env read at client construction."""
    # Not behind the sandbox relay: a host the list covers would be dialled directly from a
    # container with no other route, and fail. The egress sidecar applies the list instead.
    if not no_proxy or _behind_sandbox_relay():
        yield
        return
    prior = {key: os.environ.get(key) for key in _NO_PROXY_KEYS}
    try:
        os.environ.update(dict.fromkeys(_NO_PROXY_KEYS, no_proxy))
        yield
    finally:
        for key, value in prior.items():
            _restore_env_value(key, value)


def configured_verify(cfg: dict, *, label: str, base_url: str | None,
                      default_endpoint: str = "<default endpoint>",
                      ca_hint: str = "ca_cert") -> bool | str:
    """The httpx ``verify=`` for *cfg*: a readable ca_cert, else verify_ssl; warns if TLS is off."""
    ca = cfg.get("ca_cert")
    if ca and not os.path.exists(ca):  # noqa: PTH110 — Path.exists raises PermissionError on 3.11
        log.warning(Event.TLS_CA_FALLBACK, path=ca, verify_ssl=cfg.get("verify_ssl"))
        ca = None
    verify = ca or cfg.get("verify_ssl")
    if verify is False:
        warn_verify_disabled(base_url, label=label, default_endpoint=default_endpoint,
                             ca_hint=ca_hint)
    return verify


def build_sdk_client(
    client_cls: Callable[..., _ClientT],
    httpx_cls: Callable[..., object],
    kw: dict,
    http_kwargs: dict | None,
    no_proxy: str | None,
) -> _ClientT:
    """``client_cls(**kw)`` with an httpx client from *http_kwargs*, in the no_proxy scope."""
    with scoped_no_proxy_env(no_proxy):
        if http_kwargs is not None:
            kw["http_client"] = httpx_cls(**http_kwargs)
        return client_cls(**kw)
