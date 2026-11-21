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

"""The one shape that decides whether a backend builds its own httpx client.

``via: sdk`` and ``via: openai`` used to assemble these kwargs each for itself, so the
mediated sandbox's forced proxy hook and the TLS material had to be kept in step in two
places. ``tls.http_client_kwargs`` is now the single definition; these pin it, and
``test_sandbox_egress_sdk.py`` covers both call sites behaviourally.
"""
from __future__ import annotations

import pytest

from vvaharness.backends.llm.tls import http_client_kwargs

_PROXY = "http://127.0.0.1:3128"


@pytest.mark.parametrize("verify,env,expected", [
    # Nothing configured: no client at all, so an unconfigured run's requests stay exactly
    # as the vendor SDK builds them.
    (True, {}, None),
    (True, {"P": "   "}, None),                       # blank reads as unset
    (False, {}, {"verify": False}),
    ("/ca.pem", {}, {"verify": "/ca.pem"}),
    (True, {"P": _PROXY}, {"proxy": _PROXY}),
    (False, {"P": _PROXY}, {"verify": False, "proxy": _PROXY}),
    ("/ca.pem", {"P": f"  {_PROXY} "}, {"verify": "/ca.pem", "proxy": _PROXY}),
])
def test_the_client_is_built_only_when_tls_or_a_proxy_needs_one(verify, env, expected):
    assert http_client_kwargs(verify, "P", env) == expected


def test_the_proxy_hook_is_read_from_the_process_env_by_default(monkeypatch):
    """Both backends call it that way: the containment gate forces the hook into the
    contained process's environment, not into a dict either backend holds."""
    monkeypatch.setenv("ANTHROPIC_PROXY", _PROXY)
    assert http_client_kwargs(True, "ANTHROPIC_PROXY") == {"proxy": _PROXY}
    monkeypatch.delenv("ANTHROPIC_PROXY")
    assert http_client_kwargs(True, "ANTHROPIC_PROXY") is None


def test_an_ssl_context_rides_through_as_verify():
    """The mTLS shape: `sdk._mtls_verify` hands back an SSLContext, which is neither True nor
    a bool — it must reach the client as `verify=`, never be mistaken for "nothing to do"."""
    import ssl

    context = ssl.create_default_context()
    assert http_client_kwargs(context, "P", {}) == {"verify": context}
