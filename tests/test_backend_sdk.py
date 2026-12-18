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

"""Offline unit tests for vvaharness.backends.sdk.

No real network / no real anthropic client: messages.stream is mocked, the
`anthropic` module reference inside sdk is monkeypatched to a fake namespace.
All module-level singletons (sdk._client, sdk._cfg, the _NO_* sets) and the
shared TOKENS counter are reset by an autouse fixture so test order never
matters when the whole suite runs together.
"""
from __future__ import annotations

import json
import os
import ssl
import subprocess
import sys
import types

import pytest
from fixtures.gateway_errors import (
    GATEWAY_REQUEST_SHAPED,
    GATEWAY_RESPONSE_VALIDATION_BODIES,
    real_anthropic_error,
    sdk_message,
)
from fixtures.tls_helpers import spy_load_cert_chain
from pydantic import BaseModel

from vvaharness.backends.harness.deepagents.limits import MODEL_MAX_OUTPUT_TOKENS
from vvaharness.backends.harness.models import TruncatedResponseError
from vvaharness.backends.llm import models as llm_models
from vvaharness.backends.llm import sdk
from vvaharness.backends.llm import tools as localtools
from vvaharness.backends.llm.models import AUTH_STATUS_RX
from vvaharness.util import errlog as _errlog
from vvaharness.util.counters import COUNTERS
from vvaharness.util.response_quality import (
    StructuredOutputRejected,
    dispatch_or_retry_unforced,
    is_structured_output_failure,
)
from vvaharness.util.tokens import TOKENS

# Fakes

_LAZY_PROBE = (
    "import importlib, sys\n"
    "importlib.import_module('vvaharness.backends.llm.registry')\n"
    "print('LEAKED' if 'anthropic' in sys.modules else 'LAZY')\n"
)


class _FakeBlock:
    def __init__(self, type, text=None):
        self.type = type
        if text is not None:
            self.text = text


class _FakeUsage:
    def __init__(self, data):
        self._data = data

    def model_dump(self):
        return dict(self._data)


class _FakeMessage:
    def __init__(self, content, usage=None, stop_reason="end_turn", stop_details=None):
        self.content = content
        self.usage = usage
        self.stop_reason = stop_reason
        self.stop_details = stop_details


class _FakeStream:
    """Context-manager mimicking client.messages.stream(...)."""

    def __init__(self, msg):
        self._msg = msg

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get_final_message(self):
        return self._msg


class _FakeMessages:
    def __init__(self, recorder, msg):
        self._recorder = recorder
        self._msg = msg

    def stream(self, **kw):
        self._recorder.append(kw)
        return _FakeStream(self._msg)


class _FakeClient:
    def __init__(self, recorder, msg):
        self.messages = _FakeMessages(recorder, msg)

    def with_options(self, **kw):
        return self


def _install_client(monkeypatch, *, content=None, usage=None,
                    stop_reason="end_turn"):
    """Wire sdk._get_client() to return a fake client. Returns the list that
    captures the kwargs passed to messages.stream()."""
    recorder: list = []
    if content is None:
        content = [_FakeBlock("text", "hello world")]
    msg = _FakeMessage(content,
                       usage=_FakeUsage(usage) if usage is not None else None,
                       stop_reason=stop_reason)
    client = _FakeClient(recorder, msg)
    monkeypatch.setattr(sdk, "_get_client", lambda: client)
    return recorder


# Global-state isolation (critical: full suite runs all files together)

@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    # Reset module singletons / drift sets so order never matters.
    monkeypatch.setattr(sdk, "_client", None)
    monkeypatch.setattr(sdk, "_NO_TEMP_MODELS", set())
    monkeypatch.setattr(sdk, "_NO_THINK_MODELS", set())
    monkeypatch.setattr(sdk, "_NO_TOOL_CHOICE_MODELS", set())
    monkeypatch.setattr(sdk, "_WARNED_DROPS", set())
    monkeypatch.setattr(sdk, "_client_default_betas", "")
    monkeypatch.setattr(sdk, "_NO_TOOL_CHOICE_MODELS", set())
    monkeypatch.setattr(sdk, "_WARNED_DROPS", set())
    monkeypatch.setattr(sdk, "_client_default_betas", "")
    # Mirror the module's real _cfg defaults, cache-marker keys included: every
    # consumer reads them through .get() with a default today, but one that
    # indexes directly would fail here for a reason unrelated to its change.
    monkeypatch.setattr(sdk, "_cfg", {
        "api_key": None, "base_url": None, "verify_ssl": True,
        "ca_cert": None, "client_cert": None, "no_proxy": None,
        "allow_api_key_fallback": False,
        "cache_min_block_tokens": None,
        "cache_route": "auto",
        "cache_markers": "on",
    })
    yield


# _supports_temperature / _NO_TEMP_RX matrix

@pytest.mark.parametrize("model", [
    "opus-4-6",
    "claude-opus-4-6",
    "sonnet-4-6",
    "haiku-4-5",
    "claude-sonnet-4-6-20990101",
])
def test_temperature_kept_models(model):
    assert sdk._supports_temperature(model) is True


@pytest.mark.parametrize("model", [
    "opus-4-7",
    "opus-4-8",
    "claude-opus-4-7",
    "claude-opus-4-8",
    "opus-5",
    "sonnet-5",
    "haiku-5",
    "claude-opus-5-0",
    "claude-sonnet-5-1",
])
def test_temperature_dropped_models(model):
    assert sdk._supports_temperature(model) is False


def test_temperature_runtime_blacklist_overrides_regex():
    # A model that the regex would normally allow becomes unsupported once
    # added to the runtime drift set.
    assert sdk._supports_temperature("opus-4-6") is True
    sdk._NO_TEMP_MODELS.add("opus-4-6")
    assert sdk._supports_temperature("opus-4-6") is False


# configure()

def test_configure_stores_cfg_and_clears_client(monkeypatch):
    monkeypatch.setattr(sdk, "_client", object())  # pretend a client exists
    sdk.configure(api_key="sk-ant-EXAMPLE", base_url="https://api.example.test",
                  verify_ssl=False, ca_cert="/tmp/ca.pem",
                  client_cert="/tmp/client.pem")
    assert sdk._cfg["api_key"] == "sk-ant-EXAMPLE"
    assert sdk._cfg["base_url"] == "https://api.example.test"
    assert sdk._cfg["verify_ssl"] is False
    assert sdk._cfg["ca_cert"] == "/tmp/ca.pem"
    assert sdk._cfg["client_cert"] == "/tmp/client.pem"
    # configure() forces a rebuild on next _get_client().
    assert sdk._client is None


def test_configure_stores_no_proxy_without_mutating_environ(monkeypatch):
    # configure() must never touch the real process environment (the fixed bug).
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    sdk.configure(no_proxy="example.com,api.example.test")
    assert sdk._cfg["no_proxy"] == "example.com,api.example.test"
    assert "NO_PROXY" not in os.environ
    assert "no_proxy" not in os.environ


def test_get_client_scopes_no_proxy_env_and_restores_prior_value(monkeypatch):
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.setenv("no_proxy", "prior.example")
    mod, _ = _make_fake_anthropic()
    seen: dict[str, str | None] = {}

    class _CapturingAnthropic:
        def __init__(self, **_kw):
            seen["NO_PROXY"] = os.environ.get("NO_PROXY")
            seen["no_proxy"] = os.environ.get("no_proxy")

    mod.Anthropic = _CapturingAnthropic
    monkeypatch.setattr(sdk, "anthropic", mod)
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-ant-EXAMPLE")
    sdk._cfg["no_proxy"] = "example.com"
    sdk._get_client()
    assert seen == {"NO_PROXY": "example.com", "no_proxy": "example.com"}
    # Restored immediately after construction: no permanent global mutation.
    assert "NO_PROXY" not in os.environ
    assert os.environ["no_proxy"] == "prior.example"


def test_configure_partial_does_not_clobber_existing(monkeypatch):
    sdk._cfg["api_key"] = "sk-ant-EXAMPLE-keep"
    sdk.configure(base_url="https://api.example.test")
    # api_key untouched because None was passed for it.
    assert sdk._cfg["api_key"] == "sk-ant-EXAMPLE-keep"
    assert sdk._cfg["base_url"] == "https://api.example.test"


# _get_client — http_client branch logic

class _FakeAnthropicModule(types.SimpleNamespace):
    """Minimal stand-in for the `anthropic` module used by _get_client."""


def _make_fake_anthropic():
    captured = {"anthropic_kw": None, "httpx_kw": None}

    class FakeHttpxClient:
        def __init__(self, **kw):
            captured["httpx_kw"] = kw

    class FakeAnthropic:
        def __init__(self, **kw):
            captured["anthropic_kw"] = kw

    mod = _FakeAnthropicModule(
        DefaultHttpxClient=FakeHttpxClient,
        Anthropic=FakeAnthropic,
    )
    return mod, captured


def test_get_client_no_http_client_when_verify_true(monkeypatch):
    mod, captured = _make_fake_anthropic()
    monkeypatch.setattr(sdk, "anthropic", mod)
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-ant-EXAMPLE")
    sdk._get_client()
    kw = captured["anthropic_kw"]
    assert "http_client" not in kw  # verify is True, no client_cert
    # Byte-identity pin: the no-TLS-configured construction passes EXACTLY these
    # kwargs — S10's `via: sdk` route must see an unchanged client here.
    assert set(kw) == {"api_key", "max_retries"}
    assert kw["api_key"] == "sk-ant-EXAMPLE"
    # 2, not 4: one rule for both self-transport routes — the client
    # keeps the library default and the wrapper ladder (the only layer that can see a
    # transient reported inside an HTTP 200 body) stays. See _get_client's comment.
    assert kw["max_retries"] == 2
    assert captured["httpx_kw"] is None


def test_get_client_uses_oauth_auth_token_and_beta_header(monkeypatch):
    mod, captured = _make_fake_anthropic()
    monkeypatch.setattr(sdk, "anthropic", mod)
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-ant-oat-workspace-token")

    sdk._get_client()

    assert captured["anthropic_kw"] == {
        "auth_token": "sk-ant-oat-workspace-token",
        "default_headers": {"anthropic-beta": "oauth-2025-04-20"},
        "max_retries": 2,
    }


def test_get_client_builds_http_client_when_verify_false(monkeypatch, capsys):
    mod, captured = _make_fake_anthropic()
    monkeypatch.setattr(sdk, "anthropic", mod)
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-ant-EXAMPLE")
    # urllib3 is imported inside the verify-False branch.
    monkeypatch.setitem(__import__("sys").modules, "urllib3",
                        types.SimpleNamespace(
                            exceptions=types.SimpleNamespace(
                                InsecureRequestWarning=Warning)))
    sdk._cfg["verify_ssl"] = False
    sdk._cfg["base_url"] = "https://gateway.internal"
    sdk._get_client()
    assert "http_client" in captured["anthropic_kw"]
    assert captured["httpx_kw"] == {"verify": False}
    # Disabling TLS must NEVER be silent: a loud, endpoint-naming warning fires.
    err = capsys.readouterr().err
    assert "TLS verification DISABLED" in err
    assert "gateway.internal" in err


def test_get_client_client_cert_chain_is_actually_loaded(monkeypatch, tmp_path):
    """The kwarg-was-passed assertion this replaces is exactly how the defect
    survived: httpx accepted `cert=` and silently never loaded it. The only
    proof of mTLS is an SSLContext.load_cert_chain call."""
    mod, captured = _make_fake_anthropic()
    monkeypatch.setattr(sdk, "anthropic", mod)
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-ant-EXAMPLE")
    cert = tmp_path / "client.pem"
    cert.write_text("dummy")
    calls = spy_load_cert_chain(monkeypatch)
    sdk._cfg["client_cert"] = str(cert)
    sdk._get_client()
    assert "http_client" in captured["anthropic_kw"]
    # The chain was LOADED, not merely passed along.
    assert calls == [(str(cert),)]
    # httpx2 raises TypeError if `cert=` is combined with a str/False `verify=`
    # (httpx 0.28 instead silently ignored it), so the kwarg must never be
    # sent; the loaded context rides in as verify= instead.
    assert "cert" not in captured["httpx_kw"]
    assert isinstance(captured["httpx_kw"]["verify"], ssl.SSLContext)


def test_get_client_ca_bundle_plus_client_cert_loads_the_chain(monkeypatch,
                                                               tmp_path):
    """REGRESSION: with BOTH sdk.ca_cert and sdk.client_cert (the private-CA +
    mTLS gateway deployment), create_ssl_context(verify=<str CA path>,
    cert=...) never loads the client certificate — httpx2 raises TypeError on
    the combination outright (httpx 0.28 instead returned silently before its
    cert handling). Either way the chain must load via a separate
    load_cert_chain call, AND the CA must stay the verify basis."""
    mod, captured = _make_fake_anthropic()
    monkeypatch.setattr(sdk, "anthropic", mod)
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-ant-EXAMPLE")
    ca = tmp_path / "ca.pem"
    ca.write_text("dummy ca")
    cert = tmp_path / "client.pem"
    cert.write_text("dummy cert")
    key = tmp_path / "client.key"
    key.write_text("dummy key")
    calls = spy_load_cert_chain(monkeypatch)
    created: dict = {}
    real_context = ssl.create_default_context()

    def capture_create(**kwargs):
        created.update(kwargs)
        return real_context  # a real context; the dummy CA file cannot parse

    monkeypatch.setattr(sdk.httpx2, "create_ssl_context", capture_create)
    sdk._cfg["ca_cert"] = str(ca)
    sdk._cfg["client_cert"] = (str(cert), str(key))
    sdk._get_client()
    # CA bundle still the verification basis, client chain actually loaded.
    assert created == {"verify": str(ca), "trust_env": True}
    assert calls == [(str(cert), str(key))]
    assert captured["httpx_kw"] == {"verify": real_context}


def test_get_client_unloadable_client_cert_warns_and_disables_mtls(
        monkeypatch, tmp_path, capsys):
    """A configured client cert that cannot load must fail LOUDLY — the operator
    must never believe mTLS is active when it is not — and must never echo the
    file's contents. Runs against the real load_cert_chain."""
    mod, captured = _make_fake_anthropic()
    monkeypatch.setattr(sdk, "anthropic", mod)
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-ant-EXAMPLE")
    cert = tmp_path / "client.pem"
    cert.write_text("not a real pem body")
    sdk._cfg["client_cert"] = str(cert)
    sdk._get_client()
    # verify stayed True and the chain failed -> same shape as no mTLS at all.
    assert "http_client" not in captured["anthropic_kw"]
    err = capsys.readouterr().err
    assert "mTLS is NOT active" in err
    assert str(cert) in err
    assert "not a real pem body" not in err  # path + exception type only


def test_get_client_ca_cert_path_used_as_verify(monkeypatch, tmp_path, capsys):
    mod, captured = _make_fake_anthropic()
    monkeypatch.setattr(sdk, "anthropic", mod)
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-ant-EXAMPLE")
    ca = tmp_path / "ca.pem"
    ca.write_text("dummy ca")
    sdk._cfg["ca_cert"] = str(ca)
    sdk._get_client()
    # ca_cert path wins over verify_ssl -> passed as verify=<path>.
    assert captured["httpx_kw"]["verify"] == str(ca)
    # Secure path (a CA bundle) must NOT emit the insecure-TLS warning.
    assert "TLS verification DISABLED" not in capsys.readouterr().err


def test_get_client_missing_ca_cert_falls_back(monkeypatch, capsys):
    mod, captured = _make_fake_anthropic()
    monkeypatch.setattr(sdk, "anthropic", mod)
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-ant-EXAMPLE")
    sdk._cfg["ca_cert"] = "/nonexistent/ca.pem"
    sdk._get_client()
    # Falls back to verify_ssl=True -> no http_client built.
    assert "http_client" not in captured["anthropic_kw"]
    assert "not found" in capsys.readouterr().err


def test_the_dispatcher_does_not_import_this_backend_until_it_is_selected():
    """Replaces a test of the `anthropic is None` guard, which no longer exists.

    That guard was there because importing the dispatcher imported every backend, so a machine
    missing one SDK could run no role at all. The dispatcher now holds import paths and resolves
    one on selection, which is what makes a plain module-level `import anthropic` safe -- so THAT
    is the property worth pinning. In a subprocess, because an import cannot be undone.
    """
    out = subprocess.run(
        [sys.executable, "-c", _LAZY_PROBE], capture_output=True, text=True, check=False
    )
    assert "LAZY" in out.stdout, out.stdout + out.stderr


def test_get_client_caches_singleton(monkeypatch):
    mod, captured = _make_fake_anthropic()
    monkeypatch.setattr(sdk, "anthropic", mod)
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-ant-EXAMPLE")
    c1 = sdk._get_client()
    c2 = sdk._get_client()
    assert c1 is c2


# prompt() — needs anthropic.APIStatusError / APIConnectionError to exist for
# the except clauses to be importable; install a fake anthropic with those.

@pytest.fixture
def _fake_anthropic_exc(monkeypatch):
    class APIStatusError(Exception):
        def __init__(self, message="", status_code=400, body=None):
            super().__init__(message)
            self.message = message
            self.status_code = status_code
            self.body = body
            # Mirrors anthropic._exceptions.APIStatusError.__init__: `.type` is the SDK's own
            # parse of a dict body's nested `error.type`, independent of the top-level envelope.
            self.type = (body.get("error", {}).get("type")
                         if isinstance(body, dict) and isinstance(body.get("error"), dict)
                         else None)

    class APIConnectionError(Exception):
        pass

    mod = types.SimpleNamespace(
        APIStatusError=APIStatusError,
        APIConnectionError=APIConnectionError,
    )
    monkeypatch.setattr(sdk, "anthropic", mod)
    return mod


def test_prompt_returns_stripped_text(monkeypatch, _fake_anthropic_exc):
    rec = _install_client(monkeypatch,
                          content=[_FakeBlock("text", "  answer  ")])
    out = sdk.prompt("hi", model="opus-4-6")
    assert out == "answer"
    # default max_tokens applied.
    assert rec[0]["max_tokens"] == 16000
    assert rec[0]["model"] == "opus-4-6"
    assert rec[0]["messages"] == [{"role": "user", "content": "hi"}]


def test_prompt_request_timeout_scales_with_effort(monkeypatch, _fake_anthropic_exc):
    """REQUEST clock: factor 1.0 at high (1800s default), x1.1 at xhigh, x1.2 at max."""
    msg = _FakeMessage([_FakeBlock("text", "a" * 200)])

    class _Client:
        def __init__(self):
            self.messages = _FakeMessages([], msg)
            self.with_options_calls: list[dict] = []

        def with_options(self, **kw):
            self.with_options_calls.append(kw)
            return self

    client = _Client()
    monkeypatch.setattr(sdk, "_get_client", lambda: client)

    sdk.prompt("hi", model="opus-4-6", effort="max")
    assert client.with_options_calls[-1]["timeout"] == pytest.approx(2160.0)

    sdk.prompt("hi", model="opus-4-6", timeout=1800, effort="xhigh")
    # ceil(1800*1.1), int seconds; approx -- the session clock clamps a hair under it
    assert client.with_options_calls[-1]["timeout"] == pytest.approx(1981.0)

    sdk.prompt("hi", model="opus-4-6")
    assert client.with_options_calls[-1]["timeout"] == pytest.approx(1800.0)
    # An unclamped first send keeps the SDK's own retries.
    assert not any("max_retries" in kw for kw in client.with_options_calls)


def test_prompt_timeout_raises_call_timeout_error_without_the_sleep_ladder(
        monkeypatch, _fake_anthropic_exc):
    """A real timeout must not re-ladder through the 60s wrapper retry -- the SDK already
    retried it twice itself; this route raises VVAH-E008 immediately."""
    from vvaharness.backends.harness.models import CallTimeoutError

    class APITimeoutError(_fake_anthropic_exc.APIConnectionError):
        pass

    calls = {"n": 0}

    class _Msgs:
        def stream(self, **kw):
            calls["n"] += 1
            raise APITimeoutError("timed out")

    class _Client:
        messages = _Msgs()

        def with_options(self, **kw):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    slept: list[float] = []
    monkeypatch.setattr(sdk.time, "sleep", lambda s: slept.append(s))
    with pytest.raises(CallTimeoutError):
        sdk.prompt("hi", model="opus-4-6", effort="max")
    assert calls["n"] == 1
    assert slept == []


def test_prompt_ladder_stops_at_its_timeout(monkeypatch, _fake_anthropic_exc):
    """A connection-ladder wait that would land past the caller's timeout raises VVAH-E008
    off a send the session clock already clamped, instead of sleeping past the deadline and
    re-sending orphaned."""
    from vvaharness.backends.harness.models import CallTimeoutError

    calls = {"n": 0}
    with_options_calls: list[dict] = []

    class _Msgs:
        def stream(self, **kw):
            calls["n"] += 1
            raise _fake_anthropic_exc.APIConnectionError("Connection error.")

    class _Client:
        messages = _Msgs()

        def with_options(self, **kw):
            with_options_calls.append(kw)
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    monkeypatch.setattr(sdk, "jittered_delay", lambda _seconds: 5.0)
    # Elapsed-time stand-in: t0 at session start, every later read lands past the budget.
    ticks = iter([0.0] + [100.0] * 10)
    monkeypatch.setattr(sdk.time, "monotonic", lambda: next(ticks))
    slept: list[float] = []
    monkeypatch.setattr(sdk.time, "sleep", lambda s: slept.append(s))

    with pytest.raises(CallTimeoutError):
        sdk.prompt("hi", model="opus-4-6", timeout=10)

    assert calls["n"] == 1
    assert slept == []
    assert with_options_calls[-1]["max_retries"] == 0


def test_prompt_closes_the_stream_past_the_wall_clock_deadline(monkeypatch):
    """A per-chunk wall-clock check closes a trickling stream and raises the existing
    VVAH-E008, even though each individual chunk arrives well inside the per-request SDK
    timeout. Uses a genuinely iterable fake (unlike `_FakeStream`, which every other test in
    this file relies on NOT being iterable; the real SDK's MessageStream is iterable and also
    exposes get_final_message(), so _drain_within_deadline duck-types on iterability)."""
    from vvaharness.backends.harness.models import CallTimeoutError

    closed = {"yes": False}
    clock = {"t": 0.0}
    monkeypatch.setattr(sdk.time, "monotonic", lambda: clock["t"])

    class _IterableStream:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def __iter__(self):
            return self

        def __next__(self):
            clock["t"] += 1000.0  # each "chunk" arrives well past any request_timeout
            return object()

        def close(self):
            closed["yes"] = True

        def get_final_message(self):  # pragma: no cover — deadline fires first
            raise AssertionError("get_final_message() must not be reached past the deadline")

    class _Msgs:
        def stream(self, **kw):
            return _IterableStream()

    class _Client:
        messages = _Msgs()

        def with_options(self, **kw):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    with pytest.raises(CallTimeoutError):
        sdk.prompt("hi", model="model-a", timeout=5)
    assert closed["yes"]



def test_prompt_max_budget_usd_warns_unenforced(monkeypatch, capsys,
                                                _fake_anthropic_exc):
    """max_budget_usd is accepted (for dispatch parity) but the raw
    Anthropic loop has no spend-cap mechanism -- a profile setting it looked
    applied and silently was not. Must warn once, by name."""
    monkeypatch.setattr(sdk, "_WARNED_DROPS", set(), raising=False)
    _install_client(monkeypatch, content=[_FakeBlock("text", "ok")])
    sdk.prompt("hi", model="opus-4-6", max_budget_usd=5.0)
    err = capsys.readouterr().err
    assert "max_budget_usd=5.0" in err
    assert "not enforced" in err


def test_prompt_no_max_budget_usd_is_quiet(monkeypatch, capsys,
                                           _fake_anthropic_exc):
    monkeypatch.setattr(sdk, "_WARNED_DROPS", set(), raising=False)
    _install_client(monkeypatch, content=[_FakeBlock("text", "ok")])
    sdk.prompt("hi", model="opus-4-6")
    assert "max_budget_usd" not in capsys.readouterr().err


def test_agentic_max_budget_usd_warns_unenforced_on_the_raw_loop(
    monkeypatch, capsys,
):
    """Only the raw-loop path (no mutating/Bash tools) drops the knob -- the
    mutating-tools delegation below forwards it to the Agent SDK, which DOES
    enforce it, so that path must stay quiet."""
    monkeypatch.setattr(sdk, "_WARNED_DROPS", set(), raising=False)
    _seq_client(monkeypatch, [_FakeMessage([_FakeBlock("text", "done")])])
    sdk.agentic("go", model="m", allowed_tools=[], cwd=".", max_budget_usd=3.0)
    err = capsys.readouterr().err
    assert "max_budget_usd=3.0" in err
    assert "not enforced" in err


def test_agentic_delegated_to_agent_sdk_stays_quiet_about_max_budget_usd(
    monkeypatch, capsys,
):
    monkeypatch.setattr(sdk, "_WARNED_DROPS", set(), raising=False)
    from vvaharness.backends.llm import agent_sdk as _agent_sdk
    monkeypatch.setattr(_agent_sdk, "agentic", lambda *a, **k: "delegated")
    out = sdk.agentic("go", model="m", allowed_tools=["Edit"], cwd=".",
                      max_budget_usd=3.0)
    assert out == "delegated"
    assert "max_budget_usd" not in capsys.readouterr().err


def test_prompt_temperature_kept_for_supporting_model(monkeypatch,
                                                      _fake_anthropic_exc):
    rec = _install_client(monkeypatch)
    sdk.prompt("hi", model="opus-4-6", temperature=0.7)
    # routed through extra_body: anthropic>=1.0 dropped the top-level kwarg (TypeError if passed).
    assert rec[0]["extra_body"]["temperature"] == 0.7
    assert "temperature" not in rec[0]


def test_prompt_temperature_dropped_for_nontemp_model(monkeypatch, capsys,
                                                      _fake_anthropic_exc):
    rec = _install_client(monkeypatch)
    sdk.prompt("hi", model="opus-4-8", temperature=0.7)
    assert "temperature" not in rec[0]
    assert "temperature" not in rec[0].get("extra_body", {})
    # model recorded in drift set so subsequent calls skip silently.
    assert "opus-4-8" in sdk._NO_TEMP_MODELS
    assert "does not accept" in capsys.readouterr().err


def test_prompt_thinking_budget_yields_adaptive_and_drops_temperature(
        monkeypatch, _fake_anthropic_exc):
    rec = _install_client(monkeypatch)
    sdk.prompt("hi", model="opus-4-6", temperature=0.5, thinking_budget=10000)
    kw = rec[0]
    assert kw["thinking"] == {"type": "adaptive"}
    # temperature is dropped while thinking is on.
    assert "temperature" not in kw
    assert "temperature" not in kw.get("extra_body", {})


@pytest.mark.parametrize("max_tokens, expected", [(5000, 18000), (20000, 20000)],
                         ids=["at-or-below-budget", "above-budget"])
def test_prompt_thinking_budget_bumps_max_tokens_for_headroom(
        monkeypatch, _fake_anthropic_exc, max_tokens, expected):
    """The budget-era bump is kept as legacy headroom: `thinking_budget` only turns adaptive
    thinking on (no budget_tokens on the wire), and the cache probe sends a max_tokens below its
    budget while thinking is billed inside max_tokens."""
    from vvaharness.orchestrator import preflight

    rec = _install_client(monkeypatch)
    sdk.prompt("hi", model="opus-4-6", max_tokens=max_tokens, thinking_budget=10000)
    assert rec[0]["max_tokens"] == expected
    assert rec[0]["thinking"] == {"type": "adaptive"}       # no budget_tokens reaches the wire
    assert preflight._PROBE_MAX_TOKENS <= preflight._PROBE_THINKING_BUDGET  # the dependency


def test_prompt_thinking_skipped_for_no_think_model(monkeypatch,
                                                    _fake_anthropic_exc):
    rec = _install_client(monkeypatch)
    sdk._NO_THINK_MODELS.add("opus-4-6")
    sdk.prompt("hi", model="opus-4-6", thinking_budget=10000, temperature=0.5)
    assert "thinking" not in rec[0]
    # temperature survives because thinking branch was skipped.
    assert rec[0]["extra_body"]["temperature"] == 0.5


def test_prompt_sub_minimum_system_prompt_stays_plain_string(
        monkeypatch, _fake_anthropic_exc):
    # The system-block cache marker is no longer unconditional: it obeys the
    # kill switch + route + per-model minimum gate in _build_system_content.
    # This prompt sits far below every published minimum, so marking it would
    # spend a breakpoint slot while the API silently caches nothing — the
    # correct wire form is the plain string. The full gate matrix (route
    # capability, above-minimum marked list, kill switch, operator overrides)
    # lives in tests/test_backend_cache.py.
    rec = _install_client(monkeypatch)
    sdk.prompt("hi", model="opus-4-6", system_prompt="you are helpful")
    assert rec[0]["system"] == "you are helpful"


def test_prompt_betas_set_header(monkeypatch, _fake_anthropic_exc):
    rec = _install_client(monkeypatch)
    sdk.prompt("hi", model="opus-4-6", betas=["beta-a", "beta-b"])
    assert rec[0]["extra_headers"] == {"anthropic-beta": "beta-a,beta-b"}


def test_prompt_usage_total_is_input_plus_caches(monkeypatch, capsys,
                                                 _fake_anthropic_exc):
    _install_client(monkeypatch, usage={
        "input_tokens": 100,
        "cache_creation_input_tokens": 30,
        "cache_read_input_tokens": 20,
        "output_tokens": 7,
    })
    sdk.prompt("hi", model="opus-4-6")
    # The printed "in=" reflects fresh + cache_create + cache_read = 150.
    assert "in=150" in capsys.readouterr().err
    # TOKENS headline prompt = fresh + cache_write (not cache_read) = 130.
    snap = TOKENS.snapshot()
    assert snap["prompt"] == 130
    assert snap["completion"] == 7


def test_prompt_usage_none_still_counts_call(monkeypatch, _fake_anthropic_exc):
    _install_client(monkeypatch, usage=None)
    sdk.prompt("hi", model="opus-4-6")
    snap = TOKENS.snapshot()
    assert snap["calls"] == 1
    assert snap["calls_with_usage"] == 0


# prompt() — VVAH-E005: stop_reason="max_tokens" (output budget exhausted)

def _install_seq_client(monkeypatch, msgs):
    """Client whose stream() serves one canned final message per call."""
    recorder: list = []

    class _SeqMessages:
        def stream(self, **kw):
            recorder.append(kw)
            return _FakeStream(msgs[len(recorder) - 1])

    class _SeqClient:
        def __init__(self):
            self.messages = _SeqMessages()

        def with_options(self, **_kw):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _SeqClient())
    return recorder


def test_prompt_truncated_below_cap_retries_once_then_succeeds(
        monkeypatch, _fake_anthropic_exc):
    cut = _FakeMessage([_FakeBlock("text", "partial")],
                       stop_reason="max_tokens")
    ok = _FakeMessage([_FakeBlock("text", "z" * 400)], stop_reason="end_turn")
    rec = _install_seq_client(monkeypatch, [cut, ok])

    out = sdk.prompt("hi", model="claude-x", max_tokens=16000)

    assert out == "z" * 400
    assert [kw["max_tokens"] for kw in rec] == [16000, 32000]


def test_prompt_truncated_twice_raises_e005_and_bumps_counter(
        monkeypatch, _fake_anthropic_exc):
    cut1 = _FakeMessage([_FakeBlock("text", "p1")], stop_reason="max_tokens")
    cut2 = _FakeMessage([_FakeBlock("text", "p2")], stop_reason="max_tokens")
    rec = _install_seq_client(monkeypatch, [cut1, cut2])

    with pytest.raises(TruncatedResponseError) as ei:
        sdk.prompt("hi", model="claude-x", max_tokens=1000)

    assert "VVAH-E005" in str(ei.value)
    assert [kw["max_tokens"] for kw in rec] == [1000, 2000]
    assert COUNTERS.snapshot().get("llm_truncated_replies", 0) == 1


def test_prompt_truncated_at_model_cap_raises_e005_without_retry(
        monkeypatch, _fake_anthropic_exc):
    """A request already at MODEL_MAX_OUTPUT_TOKENS gets no retry: one send, then fail loud."""
    rec = _install_client(monkeypatch,
                          content=[_FakeBlock("text", "partial")],
                          stop_reason="max_tokens")

    with pytest.raises(TruncatedResponseError) as ei:
        sdk.prompt("hi", model="claude-x",
                   max_tokens=MODEL_MAX_OUTPUT_TOKENS)

    assert "VVAH-E005" in str(ei.value)
    assert len(rec) == 1
    assert str(MODEL_MAX_OUTPUT_TOKENS) in str(ei.value)


def test_prompt_end_turn_never_trips_truncation(monkeypatch,
                                                _fake_anthropic_exc):
    rec = _install_client(monkeypatch,
                          content=[_FakeBlock("text", "w" * 400)],
                          stop_reason="end_turn")
    assert sdk.prompt("hi", model="claude-x") == "w" * 400
    assert len(rec) == 1


def test_prompt_concatenates_text_blocks_only(monkeypatch, _fake_anthropic_exc):
    _install_client(monkeypatch, content=[
        _FakeBlock("thinking", "internal"),  # has .text but type != text
        _FakeBlock("text", "part1 "),
        _FakeBlock("tool_use"),              # no .text attr; skipped by type
        _FakeBlock("text", "part2"),
    ])
    out = sdk.prompt("hi", model="opus-4-6")
    assert out == "part1 part2"


def test_prompt_recovers_after_temperature_rejection(monkeypatch,
                                                     _fake_anthropic_exc):
    # A 400 naming `temperature` drops the param and re-sends; the live-bound
    # retry loop must iterate to the cleaned send rather than abandoning it.
    exc = _fake_anthropic_exc
    calls = {"n": 0}

    class _Stream:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get_final_message(self):
            return _FakeMessage([_FakeBlock("text", "ok")], usage=None)

    class _Messages:
        def stream(self, **kw):
            calls["n"] += 1
            if calls["n"] == 1 and "temperature" in kw.get("extra_body", {}):
                raise exc.APIStatusError("unexpected parameter: temperature",
                                         status_code=400)
            return _Stream()

    class _Client:
        messages = _Messages()

        def with_options(self, **k):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    out = sdk.prompt("hi", model="opus-4-6", temperature=0.7)
    assert out == "ok"
    assert calls["n"] == 2  # rejected once on `temperature`, re-sent without it
    assert "opus-4-6" in sdk._NO_TEMP_MODELS


def test_prompt_recovers_after_temperature_rejection_on_a_422(monkeypatch,
                                                              _fake_anthropic_exc):
    """A gateway that rejects a parameter with 422 (anthropic.UnprocessableEntityError,
    an APIStatusError) takes the same drop-and-remember path a 400 does."""
    exc = _fake_anthropic_exc
    calls = {"n": 0}

    class _Stream:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get_final_message(self):
            return _FakeMessage([_FakeBlock("text", "ok")], usage=None)

    class _Messages:
        def stream(self, **kw):
            calls["n"] += 1
            if calls["n"] == 1 and "temperature" in kw.get("extra_body", {}):
                raise exc.APIStatusError("unexpected parameter: temperature",
                                         status_code=422)
            return _Stream()

    class _Client:
        messages = _Messages()

        def with_options(self, **k):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    out = sdk.prompt("hi", model="opus-4-6", temperature=0.7)
    assert out == "ok"
    assert calls["n"] == 2
    assert "opus-4-6" in sdk._NO_TEMP_MODELS


def test_param_rejection_statuses_match_the_anthropic_classes():
    """The shared status set is exactly the two Anthropic parameter-rejection classes, and the
    422 class is an APIStatusError -- the class sdk.py's arms catch."""
    import anthropic as real_anthropic

    from vvaharness.backends.llm.models import PARAM_REJECTION_STATUS

    assert {real_anthropic.BadRequestError.status_code,
            real_anthropic.UnprocessableEntityError.status_code} == set(PARAM_REJECTION_STATUS)
    assert issubclass(real_anthropic.UnprocessableEntityError, real_anthropic.APIStatusError)


# Transient classifier: retry 429/5xx AND the transients that arrive as an
# APIStatusError with a 200 HTTP status (SDK built-in retry misses them) —
# mid-stream server_error and gateway rate-limit prose; terminal 4xx
# (auth/model/param) are not retried.

def test_is_transient_sdk_retries_5xx_and_midstream_server_error():
    NS = types.SimpleNamespace
    assert sdk._is_transient_sdk(NS(status_code=503, message="unavailable")) is True
    assert sdk._is_transient_sdk(NS(status_code=429, message="slow down")) is True
    assert sdk._is_transient_sdk(NS(status_code=529, message="overloaded")) is True
    assert sdk._is_transient_sdk(NS(status_code=500, message="internal error")) is True
    assert sdk._is_transient_sdk(NS(status_code=504, message="gateway timeout")) is True
    # mid-stream error: HTTP 200 but an error body of type server_error/overloaded
    assert sdk._is_transient_sdk(
        NS(status_code=200, message="{'type': 'error', 'error': {'type': 'server_error'}}")) is True
    assert sdk._is_transient_sdk(NS(status_code=200, message="Overloaded")) is True


def test_is_transient_sdk_does_not_retry_terminal_4xx():
    NS = types.SimpleNamespace
    assert sdk._is_transient_sdk(NS(status_code=400, message="invalid model")) is False
    assert sdk._is_transient_sdk(NS(status_code=401, message="bad key")) is False
    assert sdk._is_transient_sdk(NS(status_code=404, message="no such model")) is False


def test_is_transient_sdk_retries_gateway_rate_limit_prose_under_200():
    """Regression: the gateway reported a rate-limit transient inside
    an HTTP 200 error payload; the old classifier rejected it and S6 permanently
    lost the verification unit."""
    assert sdk._is_transient_sdk(types.SimpleNamespace(
        status_code=200,
        message="Rate limit exceeded. Please try again.")) is True


def test_is_transient_sdk_keeps_pre_promotion_coverage():
    """Sharing the classifiers via models.py must not drop a phrase the old
    sdk-only regex (server_error|overloaded|service unavailable) matched."""
    NS = types.SimpleNamespace
    for phrase in ("server_error", "overloaded", "service unavailable"):
        assert sdk._is_transient_sdk(NS(status_code=200, message=phrase)) is True


def test_is_transient_sdk_message_widening_excludes_permanent_errors():
    """A permanent in-band error must not ride the rate-limit prose fallback
    into the backoff ladder."""
    assert sdk._is_transient_sdk(types.SimpleNamespace(
        status_code=200,
        message="{'type': 'error', 'error': {'type': 'invalid_request_error'}}")) is False


@pytest.mark.parametrize("status", [401, 403])
def test_is_transient_sdk_explicit_auth_status_beats_transient_prose(status):
    """Prose may not promote an explicit auth status: a 401/403 cannot heal on a
    retry, however transient its wording, and a proxy/DLP block page returned under
    one routinely says "Service Unavailable". The message fallback exists for
    statuses no set can classify, never to override a definite 401/403.

    Belt and braces with prompt()'s branch order: agentic() has no auth branch at
    all, so without this it would burn its whole ladder on an unhealable status."""
    NS = types.SimpleNamespace
    assert sdk._is_transient_sdk(NS(
        status_code=status,
        message="Service temporarily unavailable. Please try again.")) is False
    assert sdk._is_transient_sdk(NS(status_code=status,
                                    message="overloaded")) is False


def test_is_transient_sdk_auth_guard_does_not_narrow_status_behaviour():
    """The VVAH-E001 guard is scoped to explicit auth statuses: a genuinely
    retryable STATUS stays transient even with auth prose in the body."""
    from vvaharness.backends.llm.models import RETRYABLE_STATUS

    for status in RETRYABLE_STATUS:
        assert sdk._is_transient_sdk(types.SimpleNamespace(
            status_code=status, message="invalid api key")) is True


@pytest.mark.parametrize("form", ["json", "text"])
@pytest.mark.parametrize("key", list(GATEWAY_RESPONSE_VALIDATION_BODIES))
def test_is_transient_sdk_gateway_response_validation_400_is_transient(key, form):
    """Same shared vocabulary as openai/deepagents: a gateway's pydantic rejection of its
    UPSTREAM model's reply, relayed as HTTP 400, is a transient."""
    NS = types.SimpleNamespace
    body = GATEWAY_RESPONSE_VALIDATION_BODIES[key]
    message = sdk_message(400, body) if form == "json" else body
    assert sdk._is_transient_sdk(NS(status_code=400, message=message)) is True


@pytest.mark.parametrize("key", list(GATEWAY_REQUEST_SHAPED))
def test_is_transient_sdk_gateway_request_shaped_400_stays_terminal(key):
    NS = types.SimpleNamespace
    status, body = GATEWAY_REQUEST_SHAPED[key]
    assert sdk._is_transient_sdk(
        NS(status_code=status, message=sdk_message(status, body))) is False


def test_prompt_persistent_401_raises_authentication_error_at_production_values(
        monkeypatch, _fake_anthropic_exc):
    """The auth ladder must not consume the whole send budget.

    _AUTH_MAX_RETRIES_SDK and `attempts` were both 3, so all three sends went to a
    `continue` and the AuthenticationError raise was UNREACHABLE: a wrong credential
    exhausted the loop and surfaced as the post-loop "every attempt hit a
    parameter-drop retry" RuntimeError, losing the typed error, the VVAH-E001
    error_code in errors.jsonl and the batch halt. Deliberately does NOT patch the
    retry count -- patching it to 0 is what hid this."""
    from vvaharness.backends.harness.models import AuthenticationError

    err = _fake_anthropic_exc.APIStatusError("unauthorized", status_code=401)

    class _Msgs:
        def stream(self, **kw):
            raise err

    class _Client:
        messages = _Msgs()

        def with_options(self, **kw):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    monkeypatch.setattr(sdk.time, "sleep", lambda s: None)
    with pytest.raises(AuthenticationError) as ei:
        sdk.prompt("hi", model="opus-4-6")
    assert ei.value.status_code == 401


def test_prompt_retryable_status_with_auth_prose_stays_on_the_transient_ladder(
        monkeypatch, _fake_anthropic_exc):
    """Deciding auth before transient must not steal a healable outage. A 503 whose
    payload happens to say "authentication_failed" is an overload, and the 60s ladder
    is what rides it out -- only a status no retry can help is auth."""
    err = _fake_anthropic_exc.APIStatusError(
        "authentication_failed upstream; service unavailable", status_code=503)
    calls = {"n": 0}

    class _Msgs:
        def stream(self, **kw):
            calls["n"] += 1
            raise err

    class _Client:
        messages = _Msgs()

        def with_options(self, **kw):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    waits: list[float] = []
    monkeypatch.setattr(sdk.time, "sleep", lambda s: waits.append(s))
    with pytest.raises(RuntimeError):
        sdk.prompt("hi", model="opus-4-6")
    assert calls["n"] == 3            # the full transient budget, not the auth ladder
    # ~60s spacing (jittered +/-20%), not the auth backoff 2/4/8
    assert len(waits) == 2
    assert all(48.0 <= w <= 72.0 for w in waits)


def test_prompt_oversized_prompt_400_is_not_diagnosed_as_auth(
        monkeypatch, _fake_anthropic_exc):
    """`invalid.*token` was unanchored, so a real 400 reading "invalid_request_error
    ... prompt is too long: 300000 tokens > 200000 maximum" matched it and an oversized
    chunk was reported three times as an authentication error -- unfixable from the
    diagnostics. The bound keeps genuine auth prose matching."""
    from vvaharness.backends.harness.models import AuthenticationError

    err = _fake_anthropic_exc.APIStatusError(
        "Error code: 400 - {'type': 'invalid_request_error', 'message': "
        "'prompt is too long: 300000 tokens > 200000 maximum'}", status_code=400)

    class _Msgs:
        def stream(self, **kw):
            raise err

    class _Client:
        messages = _Msgs()

        def with_options(self, **kw):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    monkeypatch.setattr(sdk.time, "sleep", lambda s: None)
    with pytest.raises(RuntimeError) as ei:
        sdk.prompt("hi", model="opus-4-6")
    assert not isinstance(ei.value, AuthenticationError)
    assert "prompt is too long" in str(ei.value)


def test_prompt_in_band_auth_and_transient_prose_reaches_auth_path(
        monkeypatch, _fake_anthropic_exc):
    """Regression: the in-band-error gateway case, which the status
    guard cannot catch and only branch ORDER fixes.

    An HTTP 200 payload carrying BOTH auth prose and transient prose used to take
    the 60s transient ladder twice, then exit the loop with `msg is None` and die
    on the post-loop parameter-drop guard — losing AuthenticationError, the
    VVAH-E001 error_code, the credential remediation block and the batch halt.
    Deciding auth first must surface it on the first send."""
    from vvaharness.backends.harness.models import AuthenticationError

    monkeypatch.setattr(sdk, "AUTH_MAX_RETRIES", 0)  # no backoff sleeps
    calls = {"n": 0}
    err = _fake_anthropic_exc.APIStatusError(
        "unauthorized: token expired. Service temporarily unavailable. "
        "Please try again.", status_code=200)

    class _Msgs:
        def stream(self, **kw):
            calls["n"] += 1
            raise err

    class _Client:
        messages = _Msgs()

        def with_options(self, **kw):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    sleeps: list[int] = []
    monkeypatch.setattr(sdk.time, "sleep", lambda s: sleeps.append(s))
    with pytest.raises(AuthenticationError):
        sdk.prompt("hi", model="opus-4-6")
    assert calls["n"] == 1     # straight to the auth branch, no transient ladder
    assert sleeps == []


@pytest.mark.parametrize("phrase", ["Internal server error", "Bad Gateway"])
def test_is_transient_sdk_prose_wrapped_5xx_under_200(phrase, _fake_anthropic_exc):
    """The machine token `server_error` needs its underscore, so a gateway that
    prose-wraps a 500/502 inside an HTTP 200 payload must be matched explicitly or
    the work unit is lost."""
    assert sdk._is_transient_sdk(_fake_anthropic_exc.APIStatusError(
        phrase, status_code=200)) is True


@pytest.mark.parametrize("status,body", [
    (401, "unauthorized; rate limit temporarily unavailable, try again"),
    (403, "invalid api key (rate limited by gateway policy)"),
])
def test_prompt_auth_status_with_transient_prose_takes_auth_path(
        monkeypatch, _fake_anthropic_exc, status, body):
    """Regression: an auth error whose body carries rate-limit
    prose must reach the VVAH-E001 auth path on the FIRST attempt, not burn the
    transient ladder first."""
    from vvaharness.backends.harness.models import AuthenticationError

    monkeypatch.setattr(sdk, "AUTH_MAX_RETRIES", 0)  # no backoff sleeps
    calls = {"n": 0}
    err = _fake_anthropic_exc.APIStatusError(body, status_code=status)

    class _Msgs:
        def stream(self, **kw):
            calls["n"] += 1
            raise err

    class _Client:
        messages = _Msgs()

        def with_options(self, **kw):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    sleeps: list[int] = []
    monkeypatch.setattr(sdk.time, "sleep", lambda s: sleeps.append(s))
    with pytest.raises(AuthenticationError) as ei:
        sdk.prompt("hi", model="opus-4-6")
    assert ei.value.status_code == status
    assert calls["n"] == 1     # first send went straight to the auth branch
    assert sleeps == []        # no 60s transient waits


def test_transport_owning_backends_share_one_retry_set():
    """sdk and openai both own their HTTP transport, so they retry the same statuses."""
    from vvaharness.backends.llm import openai as oai
    from vvaharness.backends.llm.models import CLI_RETRYABLE_STATUS, RETRYABLE_STATUS

    for status in RETRYABLE_STATUS:
        assert sdk._is_transient_sdk(types.SimpleNamespace(status_code=status, message="")) is True
        assert oai._is_transient_oai(types.SimpleNamespace(status_code=status)) is True
    # The CLI's own binary already retried 500/504 before returning.
    assert CLI_RETRYABLE_STATUS == RETRYABLE_STATUS - {500, 504}


def test_sdk_error_body_is_redacted_in_runtimeerror(monkeypatch):
    """A credential reflected in the provider error body must be scrubbed
    before it lands in the raised RuntimeError text."""
    fake_anthropic = types.SimpleNamespace(
        APIStatusError=type("APIStatusError", (Exception,), {}),
        APIConnectionError=type("APIConnectionError", (Exception,), {}),
    )
    monkeypatch.setattr(sdk, "anthropic", fake_anthropic)

    secret = "ghp_" + "a" * 36
    err = fake_anthropic.APIStatusError(f"rejected token={secret}")
    err.message = f"rejected token={secret}"
    err.status_code = 400

    class _Msgs:
        def stream(self, **kw):
            raise err

    class _Client:
        messages = _Msgs()

        def with_options(self, **kw):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())

    with pytest.raises(RuntimeError) as ei:
        sdk.prompt("hi", model="opus-4-6")
    msg = str(ei.value)
    assert secret not in msg
    assert "[REDACTED" in msg


# Redaction ordering: redact() must see the FULL error body BEFORE any [:400]
# truncation. Truncating first can cut a JWT's third segment (or a PEM end
# marker) below the pattern minimum, after which redact() no longer matches and
# raw credential material survives into the exception message.

_JWT_HEADER = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
_JWT_PAYLOAD = "eyJzdWIiOiJ2dmFoLXNjYW4iLCJleHAiOjIwMDAwMDAwMDB9"
_JWT_SIG = "U2VjcmV0U2lnbmF0dXJlTWF0ZXJpYWw" * 4
_JWT = f"{_JWT_HEADER}.{_JWT_PAYLOAD}.{_JWT_SIG}"


def _assert_no_jwt_fragment(msg: str) -> None:
    """No 12-char window of the token may survive anywhere in `msg`."""
    for i in range(len(_JWT) - 12):
        assert _JWT[i:i + 12] not in msg


def _spy_redact(monkeypatch) -> list[str]:
    """Record every body handed to redact on the sdk route while keeping real redaction."""
    seen: list[str] = []
    real_redact = sdk.redact

    def spy(text):
        seen.append(text)
        return real_redact(text)

    monkeypatch.setattr(sdk, "redact", spy)
    monkeypatch.setattr(llm_models, "redact", spy)
    return seen


def test_auth_error_redacts_full_body_before_truncation(monkeypatch,
                                                        _fake_anthropic_exc):
    """REGRESSION: redact(body[:400]) truncated the JWT's third segment below
    the pattern's 10-char minimum, so redaction missed and ~raw token text
    reached the AuthenticationError (printed by preflight/doctor, recorded in
    *_errors.jsonl). The order must be redact-then-truncate."""
    from vvaharness.backends.harness.models import AuthenticationError

    monkeypatch.setattr(sdk, "AUTH_MAX_RETRIES", 0)  # no backoff sleeps
    seen = _spy_redact(monkeypatch)

    body = ("gateway rejected the request; " * 20)[:299] + "presented " + _JWT
    sig_start = body.index(_JWT_SIG)
    # Geometry pin: >400 chars total, and [:400] leaves a <10-char third JWT
    # segment — exactly the shape that defeated truncate-first redaction.
    assert len(body) > 400 > sig_start
    assert 400 - sig_start < 10

    err = _fake_anthropic_exc.APIStatusError(body, status_code=401)

    class _Msgs:
        def stream(self, **kw):
            raise err

    class _Client:
        messages = _Msgs()

        def with_options(self, **kw):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    with pytest.raises(AuthenticationError) as ei:
        sdk.prompt("hi", model="opus-4-6")
    # The FULL, untruncated body reached redact().
    assert seen and seen[0] == body
    msg = str(ei.value)
    assert "[REDACTED-JWT]" in msg
    _assert_no_jwt_fragment(msg)


def test_proxy_error_redacts_full_cause_chain_before_truncation(
        monkeypatch, _fake_anthropic_exc):
    """Same ordering pin for the ProxyError path, whose text comes from the
    connection error's __cause__ chain."""
    from vvaharness.backends.harness.models import ProxyError

    seen = _spy_redact(monkeypatch)
    cause_text = ("certificate verify failed at the corporate proxy; "
                  * 6)[:288] + "presented " + _JWT
    cause = ValueError(cause_text)
    err = _fake_anthropic_exc.APIConnectionError("connection refused")
    err.__cause__ = cause
    detail = f"ValueError: {cause_text}"
    sig_start = detail.index(_JWT_SIG)
    assert len(detail) > 400 > sig_start
    assert 400 - sig_start < 10

    class _Msgs:
        def stream(self, **kw):
            raise err

    class _Client:
        messages = _Msgs()

        def with_options(self, **kw):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    with pytest.raises(ProxyError) as ei:
        sdk.prompt("hi", model="opus-4-6")
    # The FULL, untruncated cause chain reached redact().
    assert seen and seen[0] == detail
    msg = str(ei.value)
    assert "[REDACTED-JWT]" in msg
    _assert_no_jwt_fragment(msg)


def test_mtls_pair_pre_check_names_the_member_that_is_actually_missing(
    tmp_path, capsys
):
    """FIX: a pair with an absent KEY must name the key, not the cert.

    Red before: `_mtls_verify` guarded its pre-check with `isinstance(str)`, so
    only the combined-PEM form was existence-checked. A `(cert, key)` pair fell
    through to `load_client_chain`, whose warning names `args[0]` — the cert,
    which was present — sending the operator to inspect the wrong file. Every
    shape now goes through `resolve_client_chain`.
    """
    cert = tmp_path / "client.pem"
    cert.write_text("certificate placeholder", encoding="utf-8")
    missing_key = tmp_path / "absent.key"
    sdk._cfg["client_cert"] = (str(cert), str(missing_key))
    assert sdk._mtls_verify(True) is True  # mTLS disabled, verify unchanged
    err = capsys.readouterr().err
    assert str(missing_key) in err, "the warning must name the MISSING member"
    assert "disabling mTLS" in err
    assert "could not be loaded" not in err, "should not reach the loader at all"



# ─────────────────────────────────────────────────────────────────────────────
# agentic() caller-supplied tools (extra_tools / extra_dispatch), the tool-result
# cap, and the forced-final. These back the exploit-verification attacker loop,
# which drives agentic() with its own http_request tool instead of a parallel loop.
# ─────────────────────────────────────────────────────────────────────────────

class _ToolUseBlock:
    def __init__(self, id, name, input):
        self.type = "tool_use"
        self.id = id
        self.name = name
        self.input = input


class _ThinkingBlock:
    """An adaptive-thinking block: replayed via model_dump(), never text or tool_use."""
    type = "thinking"

    def model_dump(self):
        return {"type": "thinking", "thinking": "hmm", "signature": "sig"}


def _system_text(system) -> str:
    """The system prompt as sent: a plain str, or one marker-bearing text block."""
    return system if isinstance(system, str) else "".join(b["text"] for b in system)


def _seq_client(monkeypatch, messages):
    """Wire sdk._get_client() to a fake whose messages.stream() returns the scripted
    `messages` in order (one per turn). Returns the list capturing stream() kwargs."""
    recorder: list = []
    it = iter(messages)

    class _Stream:
        def __init__(self, msg):
            self._m = msg

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get_final_message(self):
            return self._m

    class _Msgs:
        def stream(self, **kw):
            recorder.append(kw)
            result = next(it)
            if isinstance(result, BaseException):
                raise result
            return _Stream(result)

    class _Client:
        messages = _Msgs()

        def with_options(self, **k):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    return recorder


def _probe_schema():
    return {"name": "probe", "description": "x",
            "input_schema": {"type": "object", "properties": {}}}


def _tool_results(stream_kwargs):
    return [b for m in stream_kwargs["messages"] if isinstance(m.get("content"), list)
            for b in m["content"] if isinstance(b, dict) and b.get("type") == "tool_result"]


def test_agentic_dispatches_extra_tool_then_returns_final(monkeypatch):
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", "probe", {"q": "x"})], stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "VERDICT")], stop_reason="end_turn"),
    ])
    seen = []
    out = sdk.agentic("go", model="m", system_prompt="sys", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_schema()],
                      extra_dispatch=lambda n, a: (seen.append((n, a)) or "TOOLOUT"))
    assert out == "VERDICT"
    assert seen == [("probe", {"q": "x"})]                       # caller tool ran
    tr = _tool_results(rec[1])                                   # fed back on turn 2
    assert tr and tr[0]["content"] == "TOOLOUT"
    assert any(t["name"] == "probe" for t in rec[0]["tools"])    # advertised to the model


def test_agentic_withdraws_an_exhausted_tool_between_turns(monkeypatch):
    """Once a metered tool's budget is spent, it must be dropped from the request's
    own `tools` list for the remaining turns — refusing the CALL was not enough; a
    tool-happy model could otherwise keep spending turns re-asking for it."""
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", "probe", {"q": "x"})], stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "DONE")], stop_reason="end_turn"),
    ])
    spent = {"yes": False}

    def _dispatch(_n, _a):
        spent["yes"] = True
        return "TOOLOUT"

    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_schema()], extra_dispatch=_dispatch,
                      exhausted_tools=lambda: frozenset({"probe"}) if spent["yes"] else frozenset(),
                      max_turns=2)
    assert out == "DONE"
    assert any(t["name"] == "probe" for t in rec[0]["tools"])       # advertised turn 1
    assert not any(t["name"] == "probe" for t in rec[1]["tools"])   # withdrawn for turn 2


def test_agentic_extra_dispatch_defers_to_localtools(monkeypatch):
    # extra_dispatch returns None → the name is a localtools tool, executed with cwd.
    calls = []
    monkeypatch.setattr(sdk._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: calls.append((name, cwd)) or "FILE")
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", "Read", {"path": "app.py"})], stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "ok")], stop_reason="end_turn"),
    ])
    out = sdk.agentic("go", model="m", system_prompt="s", allowed_tools=["Read"], cwd="/repo",
                      extra_tools=[_probe_schema()], extra_dispatch=lambda n, a: None)
    assert out == "ok"
    assert calls == [("Read", "/repo")]                          # localtools ran, right cwd
    assert _tool_results(rec[1])[0]["content"] == "FILE"


def test_agentic_post_scan_read_refuses_an_earlier_remediation_case(monkeypatch, tmp_path):
    case = tmp_path / "security-remediation" / "01_x"
    case.mkdir(parents=True)
    (case / "triage.json").write_text("prior verdict\n", encoding="utf-8")
    call = {"path": "security-remediation/01_x/triage.json"}
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", "Read", call)], stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "ok")], stop_reason="end_turn"),
    ])

    sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path), post_scan=True)

    assert "prior verdict" not in _tool_results(rec[1])[0]["content"]


def test_agentic_forces_final_at_turn_budget(monkeypatch):
    # The model never converges (always a tool_use); after max_turns the loop forces a
    # final answer with tools disabled and returns its text.
    def tool_turn():
        return _FakeMessage([_ToolUseBlock("t", "probe", {})], stop_reason="tool_use")
    rec = _seq_client(monkeypatch,
                      [tool_turn(), tool_turn(),
                       _FakeMessage([_FakeBlock("text", "FORCED")], stop_reason="end_turn")])
    out = sdk.agentic("go", model="m", system_prompt="s", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_schema()], extra_dispatch=lambda n, a: "R",
                      max_turns=2)
    assert out == "FORCED"
    assert rec[2].get("tool_choice") == {"type": "none"}         # 3rd call = forced-final


def test_agentic_forced_final_forces_tool_choice_with_adaptive_thinking(monkeypatch):
    """`final_kw` inherits adaptive `thinking` from `base_kw` and keeps the forced
    `tool_choice` (adaptive thinking supports forced tool use); the turn-budget-exhausted
    path requires the submit tool like the loop does."""
    def tool_turn():
        return _FakeMessage([_ToolUseBlock("t", "probe", {})], stop_reason="tool_use")

    rec = _seq_client(monkeypatch, [
        tool_turn(),
        _FakeMessage([_ToolUseBlock("t2", sdk._RESPONSE_MODEL_TOOL_NAME,
                                    {"verdict": "ok"})], stop_reason="tool_use"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_schema()], extra_dispatch=lambda n, a: "R",
                      response_model=_Verdict, effort="high", max_turns=1)
    assert json.loads(out) == {"verdict": "ok"}
    assert rec[1]["thinking"] == {"type": "adaptive"}
    assert rec[1]["tool_choice"] == {"type": "tool", "name": sdk._RESPONSE_MODEL_TOOL_NAME}


def test_agentic_forced_final_retries_transient(monkeypatch):
    class _Transient(Exception):
        status_code = 503
        message = "overloaded"

    monkeypatch.setattr(sdk.anthropic, "APIStatusError", _Transient)
    monkeypatch.setattr(sdk, "_is_transient_sdk", lambda _e: True)
    monkeypatch.setattr(sdk.time, "sleep", lambda _seconds: None)

    def tool_turn():
        return _FakeMessage([_ToolUseBlock("t", "probe", {})], stop_reason="tool_use")

    rec = _seq_client(monkeypatch, [tool_turn(), _Transient(),
                                    _FakeMessage([_FakeBlock("text", "FORCED")])])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_schema()], extra_dispatch=lambda _n, _a: "R",
                      max_turns=1)
    assert out == "FORCED"
    assert rec[1].get("tool_choice") == {"type": "none"}
    assert rec[2].get("tool_choice") == {"type": "none"}


def test_agentic_sdk_transient_budget_resets_per_turn(monkeypatch):
    class _Transient(Exception):
        status_code = 503
        message = "overloaded"

    monkeypatch.setattr(sdk.anthropic, "APIStatusError", _Transient)
    monkeypatch.setattr(sdk, "_is_transient_sdk", lambda _e: True)
    monkeypatch.setattr(sdk.time, "sleep", lambda _seconds: None)

    def tool_turn():
        return _FakeMessage([_ToolUseBlock("t", "probe", {})], stop_reason="tool_use")

    rec = _seq_client(monkeypatch, [_Transient(), tool_turn(), _Transient(),
                                    _FakeMessage([_FakeBlock("text", "DONE")])])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_schema()], extra_dispatch=lambda _n, _a: "R",
                      max_turns=2)
    assert out == "DONE"
    assert len(rec) == 4


def _record_agentic_jitter(monkeypatch, exc_attr):
    """Stand in for jittered_delay and time.sleep so a test can prove the agentic
    ladder (a) hands jittered_delay the flat pre-jitter wait and (b) sleeps for the
    value jittered_delay returned, not the flat one. Returns (requested, slept, Err)."""
    class _Err(Exception):
        status_code = 503
        message = "overloaded"

    monkeypatch.setattr(sdk.anthropic, exc_attr, _Err)
    monkeypatch.setattr(sdk, "_is_transient_sdk", lambda _e: True)
    requested: list[float] = []
    slept: list[float] = []

    def _fake_jitter(seconds):
        requested.append(seconds)
        return seconds + 0.5          # distinguishable from the flat value

    monkeypatch.setattr(sdk, "jittered_delay", _fake_jitter)
    monkeypatch.setattr(sdk.time, "sleep", slept.append)
    return requested, slept, _Err


@pytest.mark.parametrize("exc_attr", ["APIStatusError", "APIConnectionError"])
def test_agentic_main_loop_transient_waits_are_jittered(monkeypatch, exc_attr):
    """S4/S6 run many agentic() sessions in one ThreadPoolExecutor, so the main
    tool-calling loop's flat 20s/40s ladder must go through jittered_delay or every
    worker that hit the same 429 wakes and re-bursts in the same instant."""
    requested, slept, _Err = _record_agentic_jitter(monkeypatch, exc_attr)
    _seq_client(monkeypatch, [_Err(), _Err(), _FakeMessage([_FakeBlock("text", "DONE")])])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_schema()], extra_dispatch=lambda _n, _a: "R",
                      max_turns=2)
    assert out == "DONE"
    assert requested == [20, 40]          # the flat pre-jitter ladder
    assert slept == [20.5, 40.5]          # what was actually slept is the jittered value


@pytest.mark.parametrize("exc", [
    sdk.httpx2.RemoteProtocolError(
        "peer closed connection without sending complete message body "
        "(incomplete chunked read)"),
    sdk.httpx2.ReadError("[Errno 54] Connection reset by peer"),
])
def test_agentic_retries_a_raw_transport_drop_mid_stream(monkeypatch, exc):
    """A clean FIN inside an announced chunk, and an RST, both reach the transport
    client as a raw httpx2 error that anthropic.APIConnectionError never wraps —
    the turn loop's connection arm must retry both the same as a wrapped drop."""
    monkeypatch.setattr(sdk.time, "sleep", lambda _seconds: None)
    rec = _seq_client(monkeypatch, [exc, _FakeMessage([_FakeBlock("text", "DONE")])])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert out == "DONE"
    assert len(rec) == 2


def test_agentic_fails_fast_on_a_raw_tls_failure(monkeypatch):
    """A TLS failure on a turn cannot heal: VVAH-E002 at once, never the transient ladder."""
    from vvaharness.backends.harness.models import ProxyError

    monkeypatch.setattr(sdk.time, "sleep", lambda _seconds: None)
    rec = _seq_client(monkeypatch, [sdk.httpx2.ConnectError(
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")])
    with pytest.raises(ProxyError):
        sdk.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert len(rec) == 1


def test_agentic_truncation_retry_raw_transport_drop_is_typed(monkeypatch):
    """A raw httpx2 drop on the doubled-budget resend surfaces as the typed connection error."""
    _seq_client(monkeypatch, [
        _FakeMessage([_FakeBlock("text", "half a v")], stop_reason="max_tokens"),
        sdk.httpx2.ReadError("[Errno 54] Connection reset by peer"),
    ])
    with pytest.raises(RuntimeError, match="truncation-retry connection error"):
        sdk.agentic("go", model="m", allowed_tools=[], cwd=".")


@pytest.mark.parametrize("exc_attr", ["APIStatusError", "APIConnectionError"])
def test_agentic_forced_final_transient_waits_are_jittered(monkeypatch, exc_attr):
    """Same guarantee for the forced-final call, which has its own retry ladder."""
    requested, slept, _Err = _record_agentic_jitter(monkeypatch, exc_attr)

    def tool_turn():
        return _FakeMessage([_ToolUseBlock("t", "probe", {})], stop_reason="tool_use")

    _seq_client(monkeypatch, [tool_turn(), _Err(), _Err(),
                              _FakeMessage([_FakeBlock("text", "FORCED")])])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_schema()], extra_dispatch=lambda _n, _a: "R",
                      max_turns=1)
    assert out == "FORCED"
    assert requested == [20, 40]
    assert slept == [20.5, 40.5]


# response_model — forced structured output via a synthetic tool call

class _Verdict(BaseModel):
    verdict: str


def test_prompt_response_model_forces_tool_and_returns_validated_json(
        monkeypatch, _fake_anthropic_exc):
    block = _ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "yes"})
    rec = _install_client(monkeypatch, content=[block])
    out = sdk.prompt("go", model="opus-4-6", response_model=_Verdict)
    assert json.loads(out) == {"verdict": "yes"}
    assert rec[0]["tool_choice"] == {"type": "tool",
                                     "name": sdk._RESPONSE_MODEL_TOOL_NAME}
    assert rec[0]["tools"][0]["name"] == sdk._RESPONSE_MODEL_TOOL_NAME


def test_prompt_response_model_raises_if_tool_never_called(
        monkeypatch, _fake_anthropic_exc):
    # StructuredOutputRejected, not a bare RuntimeError: this shape must be
    # recognised by is_structured_output_failure() so dispatch_or_retry_unforced
    # (used by s4/s6/s7/s8) can retry it once without thinking. See
    # test_extract_response_model_missing_tool_call_is_a_structured_output_failure
    # and TestSdkStructuredOutputRejectedRetries below.
    _install_client(monkeypatch, content=[_FakeBlock("text", "no tool call")])
    with pytest.raises(StructuredOutputRejected, match=sdk._RESPONSE_MODEL_TOOL_NAME) as ei:
        sdk.prompt("go", model="opus-4-6", response_model=_Verdict)
    # The marker carries the final's stop_reason, so the retry seam's finish= label
    # reads the same on via:sdk as on deepagents (which has the final as ai_message)
    assert ei.value.finish == "end_turn"
    assert "(stop_reason=end_turn)" in str(ei.value)
    assert "forced" not in str(ei.value)


@pytest.mark.parametrize("content, stop_reason", [
    ([_FakeBlock("text", "prose")], "max_tokens"),
    ([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"wrong_field": "x"})], "max_tokens"),
    ([_FakeBlock("text", "prose")], "end_turn"),
], ids=["cut-off-prose", "cut-off-validation", "prose"])
def test_extract_response_model_carries_the_finals_stop_reason(content, stop_reason):
    msg = _FakeMessage(content, stop_reason=stop_reason)
    with pytest.raises(StructuredOutputRejected) as ei:
        sdk._extract_response_model(_Verdict, msg, model="m")
    assert ei.value.finish == stop_reason


def test_prompt_response_model_raises_structured_output_rejected_on_bad_validation(
        monkeypatch, _fake_anthropic_exc):
    """A tool call that fails pydantic validation is the SAME failure shape as a
    missing tool call: both must surface as StructuredOutputRejected, not a raw
    pydantic.ValidationError, so the shared predicate can see it."""
    block = _ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"wrong_field": "x"})
    _install_client(monkeypatch, content=[block])
    with pytest.raises(StructuredOutputRejected) as ei:
        sdk.prompt("go", model="opus-4-6", response_model=_Verdict)
    assert is_structured_output_failure(ei.value) is True
    assert isinstance(ei.value.__cause__, Exception)


class TestSdkStructuredOutputRejectedRetries:
    """The real bug: sdk._extract_response_model's failure shapes (a bare
    RuntimeError for "no tool call", a raw pydantic.ValidationError for a bad
    one) never matched is_structured_output_failure(), so
    dispatch_or_retry_unforced() never retried them -- dead weight on the sdk
    route. Both must now retry once without thinking, exactly like the
    deepagents StructuredOutputValidationError shape already does.
    """

    def test_missing_tool_call_is_a_structured_output_failure(
            self, monkeypatch, _fake_anthropic_exc):
        _install_client(monkeypatch, content=[_FakeBlock("text", "no tool call")])
        try:
            sdk.prompt("go", model="opus-4-6", response_model=_Verdict)
        except Exception as exc:
            assert is_structured_output_failure(exc) is True
        else:
            pytest.fail("expected sdk.prompt to raise")

    def test_dispatch_or_retry_unforced_retries_the_real_sdk_failure_shape(
            self, monkeypatch, _fake_anthropic_exc):
        """Drives dispatch_or_retry_unforced with sdk.prompt() itself (not a
        stand-in exception), so the test fails if a future refactor of
        _extract_response_model regresses back to a bare RuntimeError/
        ValidationError that the predicate cannot see."""
        calls: list[bool] = []

        def dispatch(*, drop_thinking):
            calls.append(drop_thinking)
            content = ([_FakeBlock("text", "no tool call")] if not drop_thinking
                       else [_ToolUseBlock("t", sdk._RESPONSE_MODEL_TOOL_NAME,
                                          {"verdict": "ok"})])
            _install_client(monkeypatch, content=content)
            return sdk.prompt("go", model="opus-4-6", response_model=_Verdict)

        out = dispatch_or_retry_unforced(dispatch, "u1", stage="sX")
        assert json.loads(out) == {"verdict": "ok"}
        assert calls == [False, True]
        assert COUNTERS.get("sX_structured_retry_attempted") == 1
        assert COUNTERS.get("sX_structured_retry_recovered") == 1

    def test_before_the_fix_this_failure_shape_was_not_retried(
            self, monkeypatch, _fake_anthropic_exc):
        """Pins the OLD (buggy) behaviour to the exception TYPE, not the
        predicate: a bare RuntimeError -- what sdk._extract_response_model
        raised before this fix -- is still correctly left un-retried by
        dispatch_or_retry_unforced, proving the fix is the exception's new
        type/chaining and not a change to the predicate's other rules."""
        calls: list[bool] = []

        def dispatch(*, drop_thinking):
            calls.append(drop_thinking)
            raise RuntimeError(
                f"Anthropic SDK call to m ended without calling "
                f"'{sdk._RESPONSE_MODEL_TOOL_NAME}' despite response_model "
                f"being forced.")

        with pytest.raises(RuntimeError):
            dispatch_or_retry_unforced(dispatch, "u1", stage="sY")
        assert calls == [False]
        assert COUNTERS.get("sY_structured_retry_attempted") == 0


def test_agentic_response_model_returns_on_first_turn(monkeypatch):
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME,
                                    {"verdict": "sql-injection"})],
                     stop_reason="tool_use"),
    ])
    out = sdk.agentic("go", model="m", system_prompt="s", allowed_tools=[], cwd=".",
                      response_model=_Verdict)
    assert json.loads(out) == {"verdict": "sql-injection"}
    assert any(t["name"] == sdk._RESPONSE_MODEL_TOOL_NAME for t in rec[0]["tools"])
    assert rec[0]["tool_choice"] == {"type": "any"}


def test_agentic_effort_is_translated_to_thinking_kwargs(monkeypatch):
    """`agentic()` translates `effort` into thinking kwargs, so a profile's
    `step*.effort: high` on `via: sdk` is applied, not silently dropped."""
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_FakeBlock("text", "done")], stop_reason="end_turn"),
    ])
    sdk.agentic("go", model="m", allowed_tools=[], cwd=".", effort="high")
    assert rec[0]["thinking"] == {"type": "adaptive"}
    assert rec[0]["output_config"] == {"effort": "high"}


def test_agentic_effort_plus_response_model_forces_tool_choice_under_adaptive_thinking(
        monkeypatch, capsys):
    """Adaptive thinking supports forced tool use,
    so the forced tool_choice rides with the thinking kwargs: no drop, no WARN, no counter,
    and the system block stays byte-identical (no submit line)."""
    from vvaharness.util.counters import COUNTERS

    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME,
                                    {"verdict": "sql-injection"})],
                     stop_reason="tool_use"),
    ])
    before = COUNTERS.snapshot().get("sdk_tool_choice_dropped_for_thinking", 0)
    out = sdk.agentic("go", model="m", system_prompt="s", allowed_tools=[], cwd=".",
                      response_model=_Verdict, effort="high")
    assert json.loads(out) == {"verdict": "sql-injection"}
    assert rec[0]["thinking"] == {"type": "adaptive"}
    assert rec[0]["tool_choice"] == {"type": "any"}
    assert any(t["name"] == sdk._RESPONSE_MODEL_TOOL_NAME for t in rec[0]["tools"])
    assert COUNTERS.snapshot().get("sdk_tool_choice_dropped_for_thinking", 0) == before
    assert "tool_choice" not in capsys.readouterr().err
    assert _system_text(rec[0]["system"]) == "s"


def test_agentic_memoised_model_under_adaptive_thinking_falls_back_to_the_ask(
        monkeypatch, capsys):
    """Only a model memoised as rejecting forcing goes unforced; thinking stays on, the
    system prompt names the tool, the prose re-ask is the fallback, and nothing is WARNed."""
    from vvaharness.util.counters import COUNTERS

    sdk._NO_TOOL_CHOICE_MODELS.add("m")
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_FakeBlock("text", "prose")]),
        _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "ok"})],
                     stop_reason="tool_use"),
    ])
    before = COUNTERS.snapshot().get("sdk_tool_choice_dropped_for_thinking", 0)
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Verdict, effort="high")
    assert json.loads(out) == {"verdict": "ok"}
    assert rec[0]["thinking"] == {"type": "adaptive"}
    assert "tool_choice" not in rec[0]
    assert sdk._RESPONSE_MODEL_TOOL_NAME in _system_text(rec[0]["system"])
    assert COUNTERS.snapshot().get("sdk_tool_choice_dropped_for_thinking", 0) == before
    assert len(rec) == 2 and COUNTERS.get("llm_structured_prose_reask") == 1
    assert "tool_choice" not in capsys.readouterr().err


def test_agentic_forcing_rejected_under_adaptive_thinking_memoises_and_asks_by_name(
        monkeypatch, _fake_anthropic_exc, capsys):
    """A model that rejects tool_choice tool/any does so on every request with a body
    naming tool_choice; the turn loop memoises it
    and resends unforced with thinking kept and the ask in the system block."""
    err = _fake_anthropic_exc.APIStatusError(
        'tool_choice: type "tool" and "any" are not supported for this model.',
        status_code=400)
    rec = _seq_client(monkeypatch, [
        err,
        _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "ok"})],
                     stop_reason="tool_use"),
    ])
    out = sdk.agentic("go", model="m", system_prompt="s", allowed_tools=[], cwd=".",
                      response_model=_Verdict, effort="high")
    assert json.loads(out) == {"verdict": "ok"}
    assert rec[0]["tool_choice"] == {"type": "any"} and "thinking" in rec[0]
    assert "tool_choice" not in rec[1] and rec[1]["thinking"] == {"type": "adaptive"}
    assert any(t["name"] == sdk._RESPONSE_MODEL_TOOL_NAME for t in rec[1]["tools"])
    assert sdk._RESPONSE_MODEL_TOOL_NAME in _system_text(rec[1]["system"])
    assert "m" in sdk._NO_TOOL_CHOICE_MODELS
    assert "rejected a forced `tool_choice`" in capsys.readouterr().err


def test_agentic_forced_final_is_unforced_for_a_memoised_model(monkeypatch):
    """The forced-final call sends no tool_choice only for a model memoised as rejecting
    forcing; thinking stays on."""
    sdk._NO_TOOL_CHOICE_MODELS.add("m")
    monkeypatch.setattr(sdk._localtools, "execute", lambda name, args, *, cwd, dirs=None: "contents")
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t", "Read", {"path": "a.py"})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "final"})],
                     stop_reason="tool_use"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=".", max_turns=1,
                      response_model=_Verdict, effort="high")
    assert json.loads(out) == {"verdict": "final"}
    assert rec[1]["thinking"] == {"type": "adaptive"}
    assert "tool_choice" not in rec[1]


def test_agentic_forced_final_unforces_a_rejected_tool_choice_and_retries(
        monkeypatch, _fake_anthropic_exc):
    """A rejected forced `tool` choice memoises the model and resends unforced, same tools."""
    monkeypatch.setattr(sdk._localtools, "execute", lambda name, args, *, cwd, dirs=None: "contents")
    text = 'tool_choice: type "tool" and "any" are not supported for this model.'
    err = _fake_anthropic_exc.APIStatusError(
        text, status_code=200,
        body={"type": "error", "error": {"type": "bad_request_error", "message": text}})
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t", "Read", {"path": "a.py"})], stop_reason="tool_use"),
        err,
        _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "final"})],
                     stop_reason="tool_use"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=".", max_turns=1,
                      response_model=_Verdict)
    assert json.loads(out) == {"verdict": "final"}
    assert "m" in sdk._NO_TOOL_CHOICE_MODELS
    assert rec[1]["tool_choice"] == {"type": "tool", "name": sdk._RESPONSE_MODEL_TOOL_NAME}
    assert "tool_choice" not in rec[2] and rec[2]["tools"] == rec[1]["tools"]


def test_rejected_manual_thinking_reforces_with_the_plain_system_block(
        monkeypatch, _fake_anthropic_exc):
    """When a thinking rejection re-forces the tool, the submit line leaves the system
    block too, so the forced request is byte-identical to one never unforced (cache-safe)."""
    monkeypatch.setattr(sdk, "_effort_thinking_kwargs",
                        lambda model, effort: {"thinking": {"type": "enabled",
                                                            "budget_tokens": 1024}})
    err = _fake_anthropic_exc.APIStatusError(
        "thinking is not supported for this model", status_code=400)
    submit = _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "ok"})],
                          stop_reason="tool_use")
    rec = _seq_client(monkeypatch, [err, submit])
    sdk.agentic("go", model="m", system_prompt="s", allowed_tools=[], cwd=".",
                response_model=_Verdict, effort="high")
    assert "tool_choice" not in rec[0] and "s\n\n" in _system_text(rec[0]["system"])
    assert rec[1]["tool_choice"] == {"type": "any"} and _system_text(rec[1]["system"]) == "s"
    rec = _status_seq_client(monkeypatch, [err], msg=submit)
    sdk.prompt("go", model="m", system_prompt="s", response_model=_Verdict, effort="high")
    assert "tool_choice" not in rec[0] and "s\n\n" in _system_text(rec[0]["system"])
    assert rec[1]["tool_choice"] == {"type": "tool", "name": sdk._RESPONSE_MODEL_TOOL_NAME}
    assert _system_text(rec[1]["system"]) == "s"


def test_manual_enabled_thinking_withholds_the_forced_tool_choice(monkeypatch, capsys):
    """Manual `thinking.type: enabled` allows only tool_choice auto/none, so that
    request shape -- never built by the harness's effort mapping -- still goes unforced, named."""
    from vvaharness.util.counters import COUNTERS

    monkeypatch.setattr(sdk, "_effort_thinking_kwargs",
                        lambda model, effort: {"thinking": {"type": "enabled",
                                                            "budget_tokens": 1024}})
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "ok"})],
                     stop_reason="tool_use"),
    ])
    before = COUNTERS.snapshot().get("sdk_tool_choice_dropped_for_thinking", 0)
    sdk.agentic("go", model="m", allowed_tools=[], cwd=".", response_model=_Verdict,
                effort="high")
    assert "tool_choice" not in rec[0]
    assert sdk._RESPONSE_MODEL_TOOL_NAME in _system_text(rec[0]["system"])
    assert COUNTERS.snapshot().get("sdk_tool_choice_dropped_for_thinking", 0) == before + 1
    assert "manual (`enabled`) thinking" in capsys.readouterr().err


def test_agentic_drops_rejected_thinking_and_keeps_the_forced_tool_choice(
        monkeypatch, _fake_anthropic_exc):
    """Mirrors prompt()'s existing `thinking` param-drop arm, extended to agentic():
    a model that rejects extended thinking must not lose the unit; the forced tool_choice
    (never displaced by adaptive thinking) rides on both sends."""
    err = _fake_anthropic_exc.APIStatusError(
        "thinking is not supported for this model", status_code=400)
    rec = _seq_client(monkeypatch, [
        err,
        _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME,
                                    {"verdict": "ok"})], stop_reason="tool_use"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Verdict, effort="high")
    assert json.loads(out) == {"verdict": "ok"}
    assert "thinking" in rec[0]
    assert "thinking" not in rec[1]
    assert rec[0]["tool_choice"] == rec[1]["tool_choice"] == {"type": "any"}
    assert rec[1]["tool_choice"] == {"type": "any"}
    assert "m" in sdk._NO_THINK_MODELS


def test_agentic_drops_rejected_thinking_on_a_422(monkeypatch, _fake_anthropic_exc):
    """The agentic thinking drop must fire on a 422 exactly as on a 400."""
    err = _fake_anthropic_exc.APIStatusError(
        "thinking is not supported for this model", status_code=422)
    rec = _seq_client(monkeypatch, [
        err,
        _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME,
                                    {"verdict": "ok"})], stop_reason="tool_use"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Verdict, effort="high")
    assert json.loads(out) == {"verdict": "ok"}
    assert "thinking" in rec[0]
    assert "thinking" not in rec[1]
    assert rec[1]["tool_choice"] == {"type": "any"}
    assert "m" in sdk._NO_THINK_MODELS


def test_agentic_without_effort_still_forces_tool_choice(monkeypatch):
    """Pins that effort is additive: no effort means the existing forced
    tool_choice behaviour (test_agentic_response_model_returns_on_first_turn) is
    completely unaffected."""
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME,
                                    {"verdict": "ok"})], stop_reason="tool_use"),
    ])
    sdk.agentic("go", model="m", allowed_tools=[], cwd=".", response_model=_Verdict)
    assert "thinking" not in rec[0]
    assert rec[0]["tool_choice"] == {"type": "any"}
    assert "system" not in rec[0]                    # forced: request byte-identical


def test_agentic_submit_counts_a_clamped_confidence_once(monkeypatch):
    """Twin of the openai test: the forced submit tool_use block is validated
    once through the S6 DTO, whose clamp counts the 95 -> 10 rewrite once; the
    stage's re-parse of the returned dump adds nothing."""
    from vvaharness.pipeline.stages.s6.outcomes import (
        VerificationOutcomes,
        split_batch_reply,
    )

    payload = {"outcomes": [{"finding_id": "f0", "verdict": "TRUE_POSITIVE",
                             "confidence": 95, "reason": "r"}]}
    _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, payload)],
                     stop_reason="tool_use"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=VerificationOutcomes)
    assert json.loads(out)["outcomes"][0]["confidence"] == 10
    assert COUNTERS.get("s6_confidence_clamped") == 1
    assert split_batch_reply(out, ["f0"])["f0"].confidence == 10
    assert COUNTERS.get("s6_confidence_clamped") == 1


def test_agentic_submit_validation_failure_is_reasked_bounded_then_gives_up(
    monkeypatch,
):
    """A malformed submit (missing the required `verdict` field) is handed
    back as a tool_result and re-asked, but the ladder is bounded by
    STRUCTURED_REASK_MAX independently of the turn budget — the pydantic
    error used to escape agentic() entirely (no try around model_validate),
    losing the whole unit."""
    from vvaharness.util.counters import COUNTERS

    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME,
                                    {"score": 1})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t2", sdk._RESPONSE_MODEL_TOOL_NAME,
                                    {"score": 2})], stop_reason="tool_use"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Verdict)

    assert len(rec) == sdk.STRUCTURED_REASK_MAX
    # Gave up rather than raising or looping forever: the raw (invalid)
    # submit is handed back for the stage's own parser/repair.
    assert json.loads(out) == {"score": 2}
    assert COUNTERS.snapshot().get("llm_structured_submit_rejected", 0) == \
        sdk.STRUCTURED_REASK_MAX
    # The FIRST rejection was handed back as a tool_result asking the model
    # to fix and resubmit — observable on the second stream() call.
    results = _tool_results(rec[1])
    assert any("Rejected" in r.get("content", "") for r in results)


def test_agentic_submit_reask_give_up_logs_a_recovered_errlog_row(monkeypatch):
    """The give-up must leave a recovered diagnostic behind, with the rejected
    pydantic detail redacted -- not just the raw submit returned to the caller."""
    secret = "ghp_" + "a" * 36
    _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME,
                                    {"score": secret})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t2", sdk._RESPONSE_MODEL_TOOL_NAME,
                                    {"score": secret})], stop_reason="tool_use"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Verdict, tag="s6 verify")
    assert json.loads(out) == {"score": secret}
    recs = [json.loads(line) for line in
            _errlog.current_path().read_text().splitlines() if line.strip()]
    rows = [r for r in recs if r.get("reason") == "llm_structured_reask_gave_up"]
    assert len(rows) == 1
    assert rows[0]["recovered"] is True
    assert secret not in rows[0]["detail"]


def test_agentic_session_clock_stops_before_the_next_turn(monkeypatch):
    """A stage deadline must stop the loop from starting another turn -- not let an
    orphan run on until max_turns after the stage has already moved on to a replay."""
    from vvaharness.backends.harness.models import CallTimeoutError

    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", "probe", {"q": "x"})], stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "never reached")], stop_reason="end_turn"),
    ])

    def fake_monotonic():
        return 1000.0 if rec else 0.0

    monkeypatch.setattr(sdk.time, "monotonic", fake_monotonic)

    with pytest.raises(CallTimeoutError):
        sdk.agentic("go", model="m", allowed_tools=[], cwd=".", timeout=1, effort="high",
                    extra_tools=[_probe_schema()], extra_dispatch=lambda n, a: "ok")
    assert len(rec) == 1
    assert COUNTERS.snapshot().get("llm_call_timeouts", 0) == 1


def test_agentic_submit_guard_holds_a_valid_submit_then_relents(monkeypatch):
    """`submit_guard` (fed by the caller's EvidenceGate via
    `tool_adapter.ToolStack.submit_guard`) can reject a STRUCTURALLY VALID submit when
    the session never consulted a required tool — handed back as a tool_result and
    re-asked, exactly like the schema-validation rejection above, independently of it."""
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME,
                                    {"verdict": "sql-injection"})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t2", sdk._RESPONSE_MODEL_TOOL_NAME,
                                    {"verdict": "sql-injection"})], stop_reason="tool_use"),
    ])
    holds = []

    def _guard(response=None):
        holds.append(1)
        return "HOLD: call a graph tool first" if len(holds) == 1 else None

    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Verdict, submit_guard=_guard)

    assert len(rec) == 2
    assert json.loads(out) == {"verdict": "sql-injection"}
    results = _tool_results(rec[1])
    assert any("HOLD" in r.get("content", "") for r in results)


def test_submit_reask_console_lines_name_the_unit_tag(monkeypatch, capsys):
    submit = sdk._RESPONSE_MODEL_TOOL_NAME
    _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", submit, {})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t2", submit, {"verdict": "fixed"})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t3", submit, {"verdict": "fixed"})], stop_reason="tool_use"),
    ])
    holds = []

    def _guard(response=None):
        holds.append(1)
        return "HOLD" if len(holds) == 1 else None

    sdk.agentic("go", model="m", allowed_tools=[], cwd=".", response_model=_Verdict,
                submit_guard=_guard, tag="s6 f-7")

    lines = capsys.readouterr().err.splitlines()
    for text in ("rejected (ValidationError)", "evidence-gated", "agentic done"):
        assert next(ln for ln in lines if text in ln).rstrip().endswith("[s6 f-7]")


def test_agentic_response_model_after_exploring_with_read(monkeypatch):
    monkeypatch.setattr(sdk._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: "file contents")
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", "Read", {"path": "app.py"})],
                     stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t2", sdk._RESPONSE_MODEL_TOOL_NAME,
                                    {"verdict": "clean"})],
                     stop_reason="tool_use"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=["Read"], cwd="/repo",
                      response_model=_Verdict)
    assert json.loads(out) == {"verdict": "clean"}
    assert len(rec) == 2


def test_agentic_response_model_forces_response_tool_at_turn_budget(monkeypatch):
    def tool_turn():
        return _FakeMessage([_ToolUseBlock("t", sdk._RESPONSE_MODEL_TOOL_NAME
                                           + "_never", {})],
                            stop_reason="tool_use")
    rec = _seq_client(monkeypatch, [
        tool_turn(),
        _FakeMessage([_ToolUseBlock("t2", sdk._RESPONSE_MODEL_TOOL_NAME,
                                    {"verdict": "forced"})]),
    ])
    monkeypatch.setattr(sdk._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: "ignored")
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Verdict, max_turns=1)
    assert json.loads(out) == {"verdict": "forced"}
    assert rec[1]["tool_choice"] == {"type": "tool",
                                     "name": sdk._RESPONSE_MODEL_TOOL_NAME}
    assert "tools" in rec[1]
    assert len(rec) == 2


# ─────────────────────────────────────────────────────────────────────────────
# Beta-header merge, ambient-credential refusal, tool_choice drop and agentic parity.
# Each covers a divergence a scan cannot observe for itself: a 401 that
# reads as a generic failure, a clipped reply that ships as success, a lost
# OAuth carrier.
# ─────────────────────────────────────────────────────────────────────────────

# Per-request `betas` must MERGE with the OAuth default header, not replace it.

def test_beta_headers_merges_the_oauth_carrier(monkeypatch):
    """A per-request extra_header REPLACES a default of the same name (verified in
    anthropic 0.125.0's _base_client._build_headers: merge_headers(defaults, custom)).
    On an OAuth client the default anthropic-beta IS the auth carrier, so a role that also
    sets `betas:` used to 401 the whole role."""
    monkeypatch.setattr(sdk, "_client_default_betas", "oauth-2025-04-20")
    assert sdk._beta_headers(["context-1m-2025-08-07"]) == {
        "anthropic-beta": "oauth-2025-04-20,context-1m-2025-08-07"}


def test_beta_headers_does_not_duplicate_an_already_named_beta(monkeypatch):
    monkeypatch.setattr(sdk, "_client_default_betas", "oauth-2025-04-20")
    assert sdk._beta_headers(["oauth-2025-04-20"]) == {
        "anthropic-beta": "oauth-2025-04-20"}


def test_beta_headers_on_an_api_key_client_is_unchanged():
    """No default header to protect: byte-identical to the pre-fix behaviour."""
    assert sdk._beta_headers(["a", "b"]) == {"anthropic-beta": "a,b"}
    assert sdk._beta_headers(None) is None
    assert sdk._beta_headers([]) is None


def test_prompt_sends_the_merged_beta_header(monkeypatch, _fake_anthropic_exc):
    monkeypatch.setattr(sdk, "_client_default_betas", "oauth-2025-04-20")
    rec = _install_client(monkeypatch)
    sdk.prompt("hi", model="m", betas=["ctx-1m"])
    assert rec[0]["extra_headers"] == {
        "anthropic-beta": "oauth-2025-04-20,ctx-1m"}


def test_get_client_records_the_oauth_default_beta(monkeypatch):
    mod, _ = _make_fake_anthropic()
    monkeypatch.setattr(sdk, "anthropic", mod)
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-ant-oat-workspace-token")
    sdk._get_client()
    # Read off what tls.anthropic_auth_kwargs actually produced, so the merge value and
    # the client's own header cannot drift.
    assert sdk._client_default_betas == "oauth-2025-04-20"


def test_get_client_records_no_default_beta_for_an_api_key(monkeypatch):
    mod, _ = _make_fake_anthropic()
    monkeypatch.setattr(sdk, "anthropic", mod)
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-ant-EXAMPLE")
    sdk._get_client()
    assert sdk._client_default_betas == ""


# No ambient-credential client.

def test_get_client_refuses_to_build_a_zero_auth_client(monkeypatch):
    """The SDK resolves ANTHROPIC_API_KEY itself when given no auth kwarg, which is exactly
    the credential the allow_api_key_fallback gate withholds on a mixed profile. Fail
    closed with the typed VVAH-E001 instead of silently billing someone else's key."""
    from vvaharness.backends.harness.models import AuthenticationError

    mod, captured = _make_fake_anthropic()
    monkeypatch.setattr(sdk, "anthropic", mod)
    monkeypatch.delenv("ANTHROPIC_SDK_API_KEY", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-AMBIENT-CLI-KEY")

    with pytest.raises(AuthenticationError) as ei:
        sdk._get_client()
    assert captured["anthropic_kw"] is None, "no client may be constructed"
    msg = str(ei.value)
    assert "VVAH-E001" in msg
    assert "ANTHROPIC_SDK_API_KEY" in msg
    assert "allow_api_key_fallback" in msg


def test_get_client_still_takes_the_sanctioned_fallback(monkeypatch):
    """The gate is a gate, not a wall: a sole-sdk profile may borrow the shared key."""
    mod, captured = _make_fake_anthropic()
    monkeypatch.setattr(sdk, "anthropic", mod)
    monkeypatch.delenv("ANTHROPIC_SDK_API_KEY", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-SHARED")
    sdk._cfg["allow_api_key_fallback"] = True
    sdk._get_client()
    assert captured["anthropic_kw"]["api_key"] == "sk-ant-SHARED"


# tool_choice param-drop, and _NO_THINK_MODELS scoped to real unsupport.

def _status_seq_client(monkeypatch, errors, msg=None):
    """A client whose stream() raises each error in turn, then yields `msg`."""
    recorder: list = []
    queue = list(errors)

    class _Messages:
        def stream(self, **kw):
            recorder.append(kw)
            if queue:
                raise queue.pop(0)
            return _FakeStream(msg or _FakeMessage([_FakeBlock("text", "x" * 200)]))

    class _Client:
        messages = _Messages()

        def with_options(self, **kw):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    return recorder


def test_prompt_drops_a_rejected_forced_tool_choice_and_keeps_the_tool(
        monkeypatch, _fake_anthropic_exc, capsys):
    class _Verdict(BaseModel):
        verdict: str

    err = _fake_anthropic_exc.APIStatusError(
        "tool_choice type tool is not supported for this model", status_code=400)
    tool_msg = _FakeMessage([_ToolUseBlock("t", sdk._RESPONSE_MODEL_TOOL_NAME,
                                           {"verdict": "ok"})])
    rec = _status_seq_client(monkeypatch, [err], msg=tool_msg)

    out = sdk.prompt("hi", model="m", response_model=_Verdict)
    assert json.loads(out) == {"verdict": "ok"}
    assert "tool_choice" in rec[0]
    # Retried WITHOUT the forced choice but WITH the tool still advertised, so structured
    # output degrades to "very likely" rather than to nothing.
    assert "tool_choice" not in rec[1]
    assert any(t["name"] == sdk._RESPONSE_MODEL_TOOL_NAME for t in rec[1]["tools"])
    assert "m" in sdk._NO_TOOL_CHOICE_MODELS
    assert "rejected a forced `tool_choice`" in capsys.readouterr().err
    # The request that lost its forcing carries the ask; the forced one did not
    assert "system" not in rec[0]
    assert sdk._RESPONSE_MODEL_TOOL_NAME in _system_text(rec[1]["system"])


@pytest.mark.parametrize("error_type", [
    "invalid_request_error",  # Anthropic's documented type
    "bad_request_error",      # observed gateway relabelling of the same rejection
])
def test_prompt_drops_a_200_wrapped_forced_tool_choice_rejection(
        monkeypatch, _fake_anthropic_exc, capsys, error_type):
    """claude-sonnet-5-5/claude-opus-5-5: the rejection arrives as a 200-status stream relaying
    an SSE `error` event, not a pre-stream 400 — same body shape, wrong status."""
    class _Verdict(BaseModel):
        verdict: str

    err = _fake_anthropic_exc.APIStatusError(
        'tool_choice: type "tool" and "any" are not supported for this model.', status_code=200,
        body={"type": "error", "error": {
            "type": error_type,
            "message": 'tool_choice: type "tool" and "any" are not supported for this model.'}})
    tool_msg = _FakeMessage([_ToolUseBlock("t", sdk._RESPONSE_MODEL_TOOL_NAME,
                                           {"verdict": "ok"})])
    rec = _status_seq_client(monkeypatch, [err], msg=tool_msg)

    out = sdk.prompt("hi", model="m", response_model=_Verdict)
    assert json.loads(out) == {"verdict": "ok"}
    assert "tool_choice" in rec[0]
    assert "tool_choice" not in rec[1]
    assert any(t["name"] == sdk._RESPONSE_MODEL_TOOL_NAME for t in rec[1]["tools"])
    assert "m" in sdk._NO_TOOL_CHOICE_MODELS
    assert "rejected a forced `tool_choice` (status=200)" in capsys.readouterr().err


def test_prompt_a_200_overloaded_mentioning_tool_choice_is_not_a_rejection(
        monkeypatch, _fake_anthropic_exc):
    """A 200-wrapped transient (not a parameter rejection) must not misfire into the tool_choice
    arm just because its prose happens to name `tool_choice` — gate on error TYPE, not text."""
    class _Verdict(BaseModel):
        verdict: str

    monkeypatch.setattr(sdk.time, "sleep", lambda s: None)
    err = _fake_anthropic_exc.APIStatusError(
        "Overloaded: tool_choice request temporarily rejected, please retry", status_code=200,
        body={"type": "error", "error": {
            "type": "overloaded_error",
            "message": "Overloaded: tool_choice request temporarily rejected, please retry"}})
    tool_msg = _FakeMessage([_ToolUseBlock("t", sdk._RESPONSE_MODEL_TOOL_NAME,
                                           {"verdict": "ok"})])
    rec = _status_seq_client(monkeypatch, [err], msg=tool_msg)

    out = sdk.prompt("hi", model="m", response_model=_Verdict)
    assert json.loads(out) == {"verdict": "ok"}
    assert "tool_choice" in rec[0] and "tool_choice" in rec[1]  # unchanged, retried as-is
    assert "m" not in sdk._NO_TOOL_CHOICE_MODELS


def test_a_remembered_tool_choice_rejection_is_not_re_sent(monkeypatch,
                                                           _fake_anthropic_exc):
    class _Verdict(BaseModel):
        verdict: str

    sdk._NO_TOOL_CHOICE_MODELS.add("m")
    rec = _install_client(monkeypatch, content=[
        _ToolUseBlock("t", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "ok"})])
    sdk.prompt("hi", model="m", response_model=_Verdict)
    assert "tool_choice" not in rec[0]
    assert any(t["name"] == sdk._RESPONSE_MODEL_TOOL_NAME for t in rec[0]["tools"])
    assert sdk._RESPONSE_MODEL_TOOL_NAME in _system_text(rec[0]["system"])


def test_a_combination_400_does_not_blacklist_thinking_process_wide(
        monkeypatch, _fake_anthropic_exc, capsys):
    """A combination 400: it NAMES thinking but is about the COMBINATION, and
    the old arm's `or status == 400` made it a permanent process-wide downgrade."""
    err = _fake_anthropic_exc.APIStatusError(
        "thinking cannot be combined with tool_choice type tool", status_code=400)
    rec = _status_seq_client(monkeypatch, [err])
    sdk.prompt("hi", model="m", thinking_budget=4000)
    assert "thinking" in rec[0]
    assert "thinking" not in rec[1]                 # dropped for THIS request
    assert "m" not in sdk._NO_THINK_MODELS          # but not remembered
    assert "this request only" in capsys.readouterr().err


def test_a_transient_that_mentions_thinking_is_retried_not_dropped(monkeypatch,
                                                                   _fake_anthropic_exc):
    """A 529/5xx whose body names thinking is an outage, not a parameter rejection."""
    monkeypatch.setattr(sdk.time, "sleep", lambda s: None)
    err = _fake_anthropic_exc.APIStatusError(
        "Overloaded: unexpected upstream error while streaming thinking blocks", status_code=529)
    rec = _status_seq_client(monkeypatch, [err])
    sdk.prompt("hi", model="m", thinking_budget=4000)
    assert "thinking" in rec[0] and "thinking" in rec[1]
    assert "m" not in sdk._NO_THINK_MODELS


def test_a_genuine_unsupported_400_still_blacklists_thinking(monkeypatch,
                                                              _fake_anthropic_exc):
    err = _fake_anthropic_exc.APIStatusError(
        "thinking is not supported by this model", status_code=400)
    _status_seq_client(monkeypatch, [err])
    sdk.prompt("hi", model="m", thinking_budget=4000)
    assert "m" in sdk._NO_THINK_MODELS


# The configured output ceiling reaches the agentic loop.

def test_agentic_defaults_to_the_shared_agentic_ceiling(monkeypatch):
    from vvaharness.backends.llm.models import AGENTIC_MAX_TOKENS

    rec = _seq_client(monkeypatch, [_FakeMessage([_FakeBlock("text", "done")])])
    sdk.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert rec[0]["max_tokens"] == AGENTIC_MAX_TOKENS


def test_agentic_honours_a_forwarded_max_output_tokens(monkeypatch):
    """sdk capped every turn at 16k while deepagents/cli honoured the configured 64k."""
    rec = _seq_client(monkeypatch, [_FakeMessage([_FakeBlock("text", "done")])])
    sdk.agentic("go", model="m", allowed_tools=[], cwd=".", max_output_tokens=64000)
    assert rec[0]["max_tokens"] == 64000


# A clipped agentic reply gets ONE doubled-budget retry; still-truncated
# after that is a typed VVAH-E005, not a success.

def test_agentic_raises_on_a_max_tokens_stop_reason(monkeypatch):
    """Still truncated after the one retry -> raises, naming the retry attempt."""
    from vvaharness.backends.harness.models import TruncatedResponseError

    rec = _seq_client(monkeypatch, [
        _FakeMessage([_FakeBlock("text", "half a verdi")], stop_reason="max_tokens"),
        _FakeMessage([_FakeBlock("text", "still half")], stop_reason="max_tokens"),
    ])
    with pytest.raises(TruncatedResponseError) as ei:
        sdk.agentic("go", model="m", allowed_tools=[], cwd=".", tag="s6 verify")
    assert "output-token budget" in str(ei.value)
    assert "doubled retry" in str(ei.value)
    # Retried once, at double the original 16k default, with the SAME messages.
    assert len(rec) == 2
    assert rec[0]["max_tokens"] == 16000
    assert rec[1]["max_tokens"] == 32000
    assert rec[1]["messages"] == rec[0]["messages"]


def test_agentic_truncation_retries_once_then_succeeds(monkeypatch):
    """The common case this decision exists for: the retry is NOT truncated."""
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_FakeBlock("text", "half a verdi")], stop_reason="max_tokens"),
        _FakeMessage([_FakeBlock("text", "full verdict")], stop_reason="end_turn"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert out == "full verdict"
    assert len(rec) == 2
    assert rec[1]["max_tokens"] == 32000


def test_agentic_already_at_the_model_cap_gets_no_retry(monkeypatch):
    """No useful doubling left at the model's own output ceiling -> raises immediately."""
    from vvaharness.backends.harness.models import TruncatedResponseError

    rec = _seq_client(monkeypatch, [
        _FakeMessage([_FakeBlock("text", "clip")], stop_reason="max_tokens")])
    with pytest.raises(TruncatedResponseError) as ei:
        sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                    max_output_tokens=64000)
    assert "no useful retry" in str(ei.value)
    assert len(rec) == 1


def test_agentic_main_loop_retry_that_lands_on_a_tool_call_dispatches_it(monkeypatch):
    """No tool_choice is ever forced at the main-loop call site, so a retry of
    a non-tool-use clipped turn landing on tool_use is not an anomaly there —
    the turn loop right below already knows how to dispatch any tool
    (submit tool included, via its own name check), so it must, rather than
    raise and lose the unit."""
    monkeypatch.setattr(sdk._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: "file contents")
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_FakeBlock("text", "half a verdi")], stop_reason="max_tokens"),
        _FakeMessage([_ToolUseBlock("t", "Read", {"path": "a.py"})],
                     stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "done")], stop_reason="end_turn"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=".")
    assert out == "done"
    assert len(rec) == 3
    assert rec[1]["max_tokens"] == 32000


def test_agentic_forced_final_retry_that_unexpectedly_requests_a_tool_call_raises(
        monkeypatch):
    """Defensive: at the forced-final call site tool_choice IS pinned (to
    "none" when response_model is unset), so the doubled-budget retry of the
    same messages asking to call a tool this time has no turn loop left to
    dispatch it from — must fail loudly, not silently drop the call."""
    from vvaharness.backends.harness.models import TruncatedResponseError

    monkeypatch.setattr(sdk._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: "contents")
    _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t", "Read", {"path": "a.py"})],
                     stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "clip")], stop_reason="max_tokens"),
        _FakeMessage([_ToolUseBlock("t2", "Read", {"path": "b.py"})],
                     stop_reason="tool_use"),
    ])
    with pytest.raises(TruncatedResponseError) as ei:
        sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=".", max_turns=1)
    assert "unexpectedly requested a tool call" in str(ei.value)


def test_agentic_response_model_truncation_retry_completes_the_forced_tool_call(
        monkeypatch):
    """A forced tool_choice does NOT guarantee stop_reason == tool_use — the
    Messages API still reports max_tokens if the forced call itself is cut
    off mid-generation, with an incomplete `input`. The retry's job is to let
    the SAME forced call finish; landing on tool_use there is success, not
    the "unexpectedly requested a tool call" anomaly this guard was written
    for on the (response_model is None) path."""
    block = _ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "yes"})
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_FakeBlock("text", "half a v")], stop_reason="max_tokens"),
        _FakeMessage([block], stop_reason="tool_use"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Verdict)
    assert out == _Verdict(verdict="yes").model_dump_json()
    assert len(rec) == 2
    assert rec[1]["max_tokens"] == 32000
    # tool_choice carries through unchanged onto the retry.
    assert rec[1]["tool_choice"] == rec[0]["tool_choice"]


def test_agentic_forced_final_response_model_truncation_retry_completes(monkeypatch):
    """Same fix at the forced-final call site (max_turns exhaustion)."""
    def tool_turn():
        return _FakeMessage([_ToolUseBlock("t", "Read", {"path": "a.py"})],
                            stop_reason="tool_use")
    monkeypatch.setattr(sdk._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: "contents")
    block = _ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "final"})
    rec = _seq_client(monkeypatch, [
        tool_turn(),
        _FakeMessage([_FakeBlock("text", "clip")], stop_reason="max_tokens"),
        _FakeMessage([block], stop_reason="tool_use"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=".",
                      max_turns=1, response_model=_Verdict)
    assert out == _Verdict(verdict="final").model_dump_json()
    assert len(rec) == 3
    assert rec[2]["max_tokens"] == 32000


def test_agentic_truncation_retry_auth_failure_is_typed(monkeypatch, _fake_anthropic_exc):
    """A credential that expires between the primary send and the retry send
    must still surface as VVAH-E001, not a raw SDK exception no orchestrator
    halt-rule recognizes."""
    from vvaharness.backends.harness.models import AuthenticationError

    err = _fake_anthropic_exc.APIStatusError("invalid x-api-key", status_code=401)
    _seq_client(monkeypatch, [
        _FakeMessage([_FakeBlock("text", "half a v")], stop_reason="max_tokens"),
        err,
    ])
    with pytest.raises(AuthenticationError):
        sdk.agentic("go", model="m", allowed_tools=[], cwd=".")


def test_agentic_truncation_retry_context_overflow_falls_back_to_plain_raise(
        monkeypatch, _fake_anthropic_exc):
    """The doubled budget itself can push input+output over the context
    window — a real failure mode the retry introduces, not a hypothetical.
    Must not crash with a raw SDK exception; falls back to the same typed
    E005 an un-retryable truncation would raise."""
    from vvaharness.backends.harness.models import TruncatedResponseError

    err = _fake_anthropic_exc.APIStatusError(
        "input length and max_tokens exceed context limit: 150000 + 64000 > 200000",
        status_code=400)
    _seq_client(monkeypatch, [
        _FakeMessage([_FakeBlock("text", "half a v")], stop_reason="max_tokens"),
        err,
    ])
    with pytest.raises(TruncatedResponseError) as ei:
        sdk.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert "context window" in str(ei.value)


def test_agentic_forced_final_truncation_also_raises(monkeypatch):
    """Forced-final truncation gets the same one retry; still-truncated -> raises."""
    from vvaharness.backends.harness.models import TruncatedResponseError

    monkeypatch.setattr(sdk._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: "contents")
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t", "Read", {"path": "a.py"})],
                     stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "clip")], stop_reason="max_tokens"),
        _FakeMessage([_FakeBlock("text", "still clipped")], stop_reason="max_tokens"),
    ])
    with pytest.raises(TruncatedResponseError):
        sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=".", max_turns=1)
    assert len(rec) == 3
    assert rec[2]["max_tokens"] == 32000


def test_agentic_forced_final_truncation_retries_once_then_succeeds(monkeypatch):
    monkeypatch.setattr(sdk._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: "contents")
    _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t", "Read", {"path": "a.py"})],
                     stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "clip")], stop_reason="max_tokens"),
        _FakeMessage([_FakeBlock("text", "final verdict")], stop_reason="end_turn"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=".", max_turns=1)
    assert out == "final verdict"


def test_agentic_hitting_max_turns_bumps_the_turn_cap_counter(monkeypatch):
    """Forcing a final answer because the turn loop ran out of budget is a
    real coverage-loss signal downstream (FinalReport.coverage_degraded)
    even when the forced-final call itself succeeds — the counter fires on
    reaching the cap, not on the outcome that follows."""
    monkeypatch.setattr(sdk._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: "contents")
    _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t", "Read", {"path": "a.py"})],
                     stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "final verdict")], stop_reason="end_turn"),
    ])
    sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=".", max_turns=1)
    assert COUNTERS.snapshot().get("llm_turn_cap_exhausted", 0) == 1


# A mid-scan expired credential is VVAH-E001, not a generic RuntimeError.

def test_agentic_raises_the_typed_auth_error(monkeypatch, _fake_anthropic_exc):
    from vvaharness.backends.harness.models import AuthenticationError

    err = _fake_anthropic_exc.APIStatusError("invalid x-api-key", status_code=401)
    _status_seq_client(monkeypatch, [err])
    with pytest.raises(AuthenticationError) as ei:
        sdk.agentic("go", model="m", allowed_tools=[], cwd=".")
    msg = str(ei.value)
    assert "VVAH-E001" in msg
    # The remediation block is the point: it is what an operator acts on.
    assert "ANTHROPIC" in msg


def test_agentic_auth_error_is_not_retried_as_a_transient(monkeypatch,
                                                           _fake_anthropic_exc):
    """A 401 whose body also reads transient must not burn the ladder — auth decides first."""
    from vvaharness.backends.harness.models import AuthenticationError

    err = _fake_anthropic_exc.APIStatusError(
        "Service Unavailable: authentication_failed", status_code=401)
    rec = _status_seq_client(monkeypatch, [err, err, err, err, err])
    with pytest.raises(AuthenticationError):
        sdk.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert len(rec) == 1


# Tool-result cap + context-overflow eviction, ported from the openai loop.

def test_agentic_caps_an_oversized_localtool_result(monkeypatch):
    from vvaharness.backends.llm import tools as localtools

    monkeypatch.setattr(sdk._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: "y" * 200_000)
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t", "Read", {"path": "big.py"})],
                     stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "done")]),
    ])
    sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=".")
    result_block = rec[1]["messages"][-1]["content"][0]
    assert result_block["type"] == "tool_result"
    assert len(result_block["content"]) <= localtools.TOOL_RESULT_CAP + 200


def test_shrink_history_evicts_the_oldest_oversized_tool_result():
    """The Anthropic-shape counterpart of openai._shrink_history: a tool result is a BLOCK
    inside a user message here, not a role:"tool" message, so only the walk differs."""
    msgs = [
        {"role": "user", "content": "go"},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "a", "content": "A" * 5000}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "b", "content": "B" * 5000}]},
    ]
    assert sdk._shrink_history(msgs) is True
    assert msgs[1]["content"][0]["content"].endswith(localtools.EVICTED_MARK)
    assert sdk._shrink_history(msgs) is True          # ADVANCES, not re-picks
    assert msgs[2]["content"][0]["content"].endswith(localtools.EVICTED_MARK)
    assert sdk._shrink_history(msgs) is False         # nothing left to evict


def test_shrink_history_ignores_small_results_and_plain_turns():
    msgs = [{"role": "user", "content": "go"},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "a", "content": "tiny"}]}]
    assert sdk._shrink_history(msgs) is False


def test_agentic_recovers_from_a_context_overflow_400(monkeypatch, capsys,
                                                       _fake_anthropic_exc):
    monkeypatch.setattr(sdk._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: "Z" * 5000)
    overflow = _fake_anthropic_exc.APIStatusError(
        "prompt is too long: 250000 tokens > 200000 maximum", status_code=400)
    recorder: list = []
    script = [
        _FakeMessage([_ToolUseBlock("t", "Read", {"path": "a.py"})],
                     stop_reason="tool_use"),
        overflow,
        _FakeMessage([_FakeBlock("text", "recovered")]),
    ]

    class _Messages:
        def stream(self, **kw):
            recorder.append(kw)
            nxt = script.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return _FakeStream(nxt)

    class _Client:
        messages = _Messages()

        def with_options(self, **kw):
            return self

    monkeypatch.setattr(sdk, "_get_client", lambda: _Client())
    out = sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=".")
    assert out == "recovered"
    assert "context overflow" in capsys.readouterr().err
    # The retry carried the EVICTED history, not the original.
    assert localtools.EVICTED_MARK in recorder[2]["messages"][-1]["content"][0]["content"]


# `prompt()` honours a per-call `effort` through the SAME effort mapping as
# `agentic()` (adaptive thinking + output_config), so a single-shot stage's knob
# reaches the request instead of being unrepresentable on this route.

def test_prompt_effort_is_translated_to_thinking_kwargs(monkeypatch,
                                                        _fake_anthropic_exc):
    rec = _install_client(monkeypatch)
    sdk.prompt("hi", model="opus-4-6", temperature=0.4, effort="high")
    assert rec[0]["thinking"] == {"type": "adaptive"}
    assert rec[0]["output_config"] == {"effort": "high"}
    assert "temperature" not in rec[0]          # Anthropic rejects it with thinking


def test_prompt_effort_plus_response_model_forces_tool_choice_under_adaptive_thinking(
        monkeypatch, _fake_anthropic_exc, capsys):
    """Adaptive thinking supports forced tool use, so the one-shot keeps its forced
    tool_choice, warns nothing, and sends the system block unchanged."""
    rec = _install_client(monkeypatch, content=[
        _ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "yes"})])
    out = sdk.prompt("go", model="opus-4-6", system_prompt="s", response_model=_Verdict,
                     effort="high")
    assert json.loads(out) == {"verdict": "yes"}
    assert rec[0]["thinking"] == {"type": "adaptive"}
    assert rec[0]["tool_choice"] == {"type": "tool", "name": sdk._RESPONSE_MODEL_TOOL_NAME}
    assert rec[0]["tools"][0]["name"] == sdk._RESPONSE_MODEL_TOOL_NAME
    assert "tool_choice" not in capsys.readouterr().err
    assert _system_text(rec[0]["system"]) == "s"


def test_prompt_memoised_model_under_adaptive_thinking_falls_back_to_the_ask(
        monkeypatch, _fake_anthropic_exc, capsys):
    """A model memoised as rejecting forcing is the fallback case: unforced, thinking kept,
    the tool asked for by name, and no thinking-drop WARN."""
    sdk._NO_TOOL_CHOICE_MODELS.add("opus-4-6")
    rec = _install_client(monkeypatch, content=[
        _ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "yes"})])
    out = sdk.prompt("go", model="opus-4-6", response_model=_Verdict, effort="high")
    assert json.loads(out) == {"verdict": "yes"}
    assert rec[0]["thinking"] == {"type": "adaptive"}
    assert "tool_choice" not in rec[0]
    assert sdk._RESPONSE_MODEL_TOOL_NAME in _system_text(rec[0]["system"])
    assert "tool_choice" not in capsys.readouterr().err


def test_prompt_forcing_rejected_under_adaptive_thinking_memoises_and_keeps_thinking(
        monkeypatch, _fake_anthropic_exc, capsys):
    """The 400 a forcing-rejecting model returns names tool_choice; the drop arm memoises it
    and resends unforced with the thinking kwargs intact and the ask in the system block."""
    err = _fake_anthropic_exc.APIStatusError(
        'tool_choice: type "tool" and "any" are not supported for this model.',
        status_code=400)
    rec = _status_seq_client(monkeypatch, [err], msg=_FakeMessage([
        _ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "ok"})]))
    out = sdk.prompt("go", model="m", response_model=_Verdict, effort="high")
    assert json.loads(out) == {"verdict": "ok"}
    assert "tool_choice" in rec[0] and rec[0]["thinking"] == {"type": "adaptive"}
    assert "tool_choice" not in rec[1] and rec[1]["thinking"] == {"type": "adaptive"}
    assert rec[1]["output_config"] == {"effort": "high"}
    assert sdk._RESPONSE_MODEL_TOOL_NAME in _system_text(rec[1]["system"])
    assert "m" in sdk._NO_TOOL_CHOICE_MODELS
    assert "rejected a forced `tool_choice`" in capsys.readouterr().err


def test_prompt_rejected_effort_thinking_keeps_the_forced_tool_choice(
        monkeypatch, _fake_anthropic_exc):
    err = _fake_anthropic_exc.APIStatusError(
        "thinking is not supported for this model", status_code=400)
    rec = _status_seq_client(monkeypatch, [err], msg=_FakeMessage([
        _ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "ok"})]))
    sdk.prompt("go", model="m", response_model=_Verdict, effort="high")
    assert "thinking" in rec[0] and "output_config" in rec[0]
    assert "thinking" not in rec[1] and "output_config" not in rec[1]
    # Forced on both sends; adaptive thinking never displaced the tool_choice
    assert rec[0]["tool_choice"] == rec[1]["tool_choice"] == {
        "type": "tool", "name": sdk._RESPONSE_MODEL_TOOL_NAME}


def test_prompt_without_effort_sends_no_thinking(monkeypatch, _fake_anthropic_exc):
    rec = _install_client(monkeypatch, content=[
        _ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME, {"verdict": "yes"})])
    sdk.prompt("go", model="opus-4-6", response_model=_Verdict, temperature=0.4)
    assert "thinking" not in rec[0] and "output_config" not in rec[0]
    assert rec[0]["extra_body"]["temperature"] == 0.4
    assert rec[0]["tool_choice"] == {"type": "tool",
                                     "name": sdk._RESPONSE_MODEL_TOOL_NAME}
    assert "system" not in rec[0]                    # forced: request byte-identical


# prompt() — VVAH-E005 parity with cli/openai/deepagents: bank the clipped attempt, name produced=

def test_prompt_truncated_at_cap_banks_the_clipped_usage_and_reports_produced(
        monkeypatch, _fake_anthropic_exc):
    rec = _install_client(monkeypatch, content=[_FakeBlock("text", "partial")],
                          usage={"input_tokens": 100, "output_tokens": 64000},
                          stop_reason="max_tokens")
    before = TOKENS.snapshot()

    with pytest.raises(TruncatedResponseError) as ei:
        sdk.prompt("hi", model="claude-x", max_tokens=MODEL_MAX_OUTPUT_TOKENS)

    after = TOKENS.snapshot()
    assert len(rec) == 1
    assert after["calls"] == before["calls"] + 1
    assert after["completion"] == before["completion"] + 64000
    assert ei.value.produced == 64000
    assert "produced=64000" in str(ei.value)
    assert "already at the model output cap" in str(ei.value)
    assert COUNTERS.snapshot().get("llm_truncated_replies", 0) == 1


def test_prompt_truncation_retry_banks_the_first_attempt_and_names_produced(
        monkeypatch, _fake_anthropic_exc):
    cut = _FakeMessage([_FakeBlock("text", "p1")],
                       usage=_FakeUsage({"input_tokens": 1, "output_tokens": 1000}),
                       stop_reason="max_tokens")
    ok = _FakeMessage([_FakeBlock("text", "z" * 400)],
                      usage=_FakeUsage({"input_tokens": 1, "output_tokens": 10}))
    rec = _install_seq_client(monkeypatch, [cut, ok])
    before = TOKENS.snapshot()

    assert sdk.prompt("hi", model="claude-x", max_tokens=1000) == "z" * 400

    after = TOKENS.snapshot()
    assert len(rec) == 2
    assert after["calls"] == before["calls"] + 2
    assert after["completion"] == before["completion"] + 1010
    # errors.jsonl is redirected per test by conftest's autouse _isolate_errlog_path
    records = [json.loads(line) for line in
               _errlog.current_path().read_text().splitlines() if line.strip()]
    e005 = [r for r in records if r.get("error_code") == "VVAH-E005"]
    assert len(e005) == 1 and e005[0]["recovered"] is True
    assert e005[0]["produced"] == 1000


def test_prompt_context_window_cutoff_is_a_truncation(monkeypatch, _fake_anthropic_exc, capsys):
    """`model_context_window_exceeded` (anthropic.types.StopReason) is an output
    cutoff, not a 400; prompt() treats it like max_tokens (one doubled retry)."""
    cut = _FakeMessage([_FakeBlock("text", "p1")], stop_reason="model_context_window_exceeded")
    ok = _FakeMessage([_FakeBlock("text", "z" * 400)])
    rec = _install_seq_client(monkeypatch, [cut, ok])
    assert sdk.prompt("hi", model="claude-x", max_tokens=1000) == "z" * 400
    assert len(rec) == 2 and rec[1]["max_tokens"] == 2000
    assert "stop_reason=model_context_window_exceeded" in capsys.readouterr().err


def test_agentic_context_window_cutoff_is_a_truncation(monkeypatch):
    """The agentic loop and its doubled retry read the same cutoff set as prompt()."""
    from vvaharness.backends.harness.models import TruncatedResponseError

    rec = _seq_client(monkeypatch, [
        _FakeMessage([_FakeBlock("text", "half")], stop_reason="model_context_window_exceeded"),
        _FakeMessage([_FakeBlock("text", "still")], stop_reason="model_context_window_exceeded"),
    ])
    with pytest.raises(TruncatedResponseError) as ei:
        sdk.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert len(rec) == 2 and rec[1]["max_tokens"] == 32000
    assert "doubled retry" in str(ei.value)


# agentic(): a prose ending under thinking is re-asked once in-session, by name

def _submit(verdict: str) -> _FakeMessage:
    return _FakeMessage([_ToolUseBlock("t1", sdk._RESPONSE_MODEL_TOOL_NAME,
                                       {"verdict": verdict})], stop_reason="tool_use")


def test_agentic_reasks_once_when_the_model_answers_in_prose_under_thinking(
        monkeypatch, capsys):
    from vvaharness.util.counters import COUNTERS

    rec = _seq_client(monkeypatch, [
        _FakeMessage([_FakeBlock("text", "I think it is vulnerable.")]),
        _submit("nudged"),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Verdict, effort="high")
    assert json.loads(out) == {"verdict": "nudged"}
    assert len(rec) == 2
    last = rec[1]["messages"][-1]          # block-shaped so the history marker can land on it
    assert last["role"] == "user" and last["content"][0]["text"] == sdk.STRUCTURED_PROSE_REASK
    assert rec[1]["messages"][-2]["role"] == "assistant"
    assert COUNTERS.get("llm_structured_prose_reask") == 1
    assert "asking once more" in capsys.readouterr().err


@pytest.mark.parametrize("content", [
    [], [_FakeBlock("text", "   ")], [_ThinkingBlock()], [_ThinkingBlock(), _FakeBlock("text", "")],
], ids=["no-blocks", "whitespace-text", "thinking-only", "thinking-plus-empty-text"])
def test_an_empty_prose_turn_is_reasked_without_an_empty_assistant_message(
        monkeypatch, content):
    """The API rejects an empty text block and an assistant turn with no text or tool_use;
    consecutive user turns are accepted (the forced-final already sends them)."""
    rec = _seq_client(monkeypatch, [_FakeMessage(content), _submit("nudged")])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Verdict, effort="high")
    assert json.loads(out) == {"verdict": "nudged"}
    sent = rec[1]["messages"]
    assert all(m["content"] for m in sent)
    assert all(b.get("text", "x").strip() for m in sent for b in m["content"]
               if isinstance(b, dict))
    assert [m["role"] for m in sent] == ["user", "user"]    # no assistant turn inserted


def test_agentic_prose_is_still_returned_if_the_reask_fails(monkeypatch):
    from vvaharness.util.counters import COUNTERS

    rec = _seq_client(monkeypatch, [
        _FakeMessage([_FakeBlock("text", "first prose")]),
        _FakeMessage([_FakeBlock("text", "second prose")]),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Verdict, effort="high")
    assert out == "second prose"
    assert len(rec) == 2
    assert COUNTERS.get("llm_structured_prose_reask") == 1


def test_last_turn_prose_is_returned_without_a_reask(monkeypatch):
    """On the last turn a re-ask would fall into the forced-final, which under thinking cannot
    force the tool and raises on prose; the stage's own parser is the cheaper path."""
    from vvaharness.util.counters import COUNTERS

    rec = _seq_client(monkeypatch, [_FakeMessage([_FakeBlock("text", "only prose")])])
    out = sdk.agentic("go", model="m", allowed_tools=[], cwd=".", max_turns=1,
                      response_model=_Verdict, effort="high")
    assert out == "only prose"
    assert len(rec) == 1
    assert COUNTERS.get("llm_structured_prose_reask", 0) == 0


def test_a_refusal_raises_model_refusal_with_its_category(monkeypatch):
    """A refusal is typed with the provider's category, billed, and never re-asked."""
    from vvaharness.backends.llm.models import GuardrailBlocked, ModelRefusal

    rec = _seq_client(monkeypatch, [
        _FakeMessage([], usage=_FakeUsage({"input_tokens": 50, "output_tokens": 0}),
                     stop_reason=sdk.ANTHROPIC_STOP_REFUSAL,
                     stop_details=types.SimpleNamespace(category="cyber"))])
    before = TOKENS.snapshot()
    with pytest.raises(GuardrailBlocked) as ei:
        sdk.agentic("go", model="m", allowed_tools=[], cwd=".",
                    response_model=_Verdict, effort="high")
    assert isinstance(ei.value, ModelRefusal)
    assert ei.value.category == "cyber"
    assert len(rec) == 1
    assert COUNTERS.get("llm_model_refusals") == 1
    assert COUNTERS.get("llm_structured_prose_reask", 0) == 0
    assert TOKENS.snapshot()["prompt"] - before["prompt"] == 50


def test_agentic_never_executes_a_tool_it_did_not_advertise(monkeypatch):
    """A localtool the caller did not grant never runs, whatever name the model emits."""
    executed: list = []
    monkeypatch.setattr(sdk._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: executed.append(name) or "ran")
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", "Read", {"file_path": "x"})], stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "done")]),
    ])
    out = sdk.agentic("go", model="m", allowed_tools=["Grep"], cwd=".")
    assert out == "done"
    assert executed == []
    result = rec[1]["messages"][-1]["content"][0]
    assert result["content"] == "ERROR: tool 'Read' is not available in this session"


def test_assistant_blocks_drop_empty_text_blocks():
    out = sdk._assistant_blocks([
        _FakeBlock("text", ""), _FakeBlock("text", "  "), _FakeBlock("text", "kept"),
        _ToolUseBlock("t1", "read_file", {"path": "x"})])
    assert out == [{"type": "text", "text": "kept"},
                   {"type": "tool_use", "id": "t1", "name": "read_file", "input": {"path": "x"}}]


# anthropic's `.message` is "Error code: N - {body}"; a pydantic body echoes the REQUEST in
# `detail[].input`, so a prompt's own words reached the transient/auth prose classifiers.

@pytest.mark.parametrize("status", [400, 422])
def test_sdk_predicates_ignore_prose_echoed_from_the_request(status):
    err = real_anthropic_error(status)
    assert "invalid api key" in err.message and "Internal Server Error" in err.message
    assert sdk._is_transient_sdk(err) is False
    assert sdk._auth_failure_sdk(err) is False
    own = {"detail": [{"loc": ["body"], "msg": "Internal Server Error"}]}
    assert sdk._is_transient_sdk(real_anthropic_error(status, own)) is True


def test_sdk_prompt_permanent_422_echoing_api_key_prose_is_not_vvah_e001(monkeypatch):
    from vvaharness.backends.harness.models import AuthenticationError

    sleeps: list = []
    monkeypatch.setattr(sdk.time, "sleep", sleeps.append)
    rec = _status_seq_client(monkeypatch, [real_anthropic_error(422)] * 5)
    with pytest.raises(RuntimeError) as ei:
        sdk.prompt("hi", model="m")
    assert not isinstance(ei.value, AuthenticationError)
    assert sleeps == [] and len(rec) == 1


# sdk's auth regex is the openai one; a `max_tokens` cap rejection must not read as auth.

@pytest.mark.parametrize("body", [
    "max_tokens: 200000 > 64000, which is the maximum allowed number of output tokens",
    "Invalid value for max_tokens: must be <= 32768",
])
def test_sdk_auth_regex_ignores_max_tokens_rejections(body):
    assert AUTH_STATUS_RX.search(body) is None


@pytest.mark.parametrize("phrase", ["invalid token", "token expired", "invalid bearer token",
                                    "access token is invalid", "unauthorized", "invalid api key"])
def test_sdk_auth_regex_keeps_auth_phrases(phrase):
    assert AUTH_STATUS_RX.search(phrase)


def test_httpx_client_is_constructed_inside_the_no_proxy_scope(monkeypatch):
    seen = {}

    class _FakeHttpx:
        def __init__(self, **kw):
            seen["at_httpx"] = os.environ.get("no_proxy")

    class _FakeAnthropic:
        def __init__(self, **kw):
            seen["at_client"] = os.environ.get("no_proxy")

    monkeypatch.setattr(sdk, "anthropic", types.SimpleNamespace(
        DefaultHttpxClient=_FakeHttpx, Anthropic=_FakeAnthropic))
    monkeypatch.setenv("ANTHROPIC_SDK_API_KEY", "sk-ant-EXAMPLE")
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    sdk._cfg["verify_ssl"] = False
    sdk._cfg["no_proxy"] = "gw.internal"
    sdk._get_client()
    assert seen == {"at_httpx": "gw.internal", "at_client": "gw.internal"}
    assert "no_proxy" not in os.environ
