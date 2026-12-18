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

"""Unit tests for vvaharness.backends.oai.

Offline & deterministic: no real network, no live OpenAI client. A fake
`openai` module is injected via monkeypatch where the client construction
path is exercised. The module singleton `oai._client` is reset by an
autouse fixture so test order never matters.
"""
import json
import os
import subprocess
import sys

import pytest
from fixtures.gateway_errors import (
    GATEWAY_EFFORT_REJECTIONS,
    GATEWAY_REQUEST_SHAPED,
    GATEWAY_RESPONSE_VALIDATION_BODIES,
    real_openai_error,
    sdk_message,
)

from vvaharness.backends.harness.models import TruncatedResponseError
from vvaharness.backends.llm import openai as oai
from vvaharness.backends.llm import tools as localtools
from vvaharness.backends.llm.models import (
    AUTH_STATUS_RX,
    EFFORT_REJECTIONS,
    TRANSPORT_MEMORY,
    classify_effort_rejection,
)
from vvaharness.util import errlog as _errlog
from vvaharness.util.counters import COUNTERS
from vvaharness.util.warn_once import tag_stage

_LAZY_PROBE = (
    "import importlib, sys\n"
    "importlib.import_module('vvaharness.backends.llm.registry')\n"
    "print('LEAKED' if 'openai' in sys.modules else 'LAZY')\n"
)


@pytest.fixture(autouse=True)
def _reset_oai_state(monkeypatch):
    """Isolate the module-level client singleton and cfg between tests."""
    monkeypatch.setattr(oai, "_client", None, raising=False)
    # Restore cfg to its documented defaults so a configure() in one test
    # cannot leak into another.
    monkeypatch.setattr(
        oai,
        "_cfg",
        {"api_key": None, "base_url": None, "verify_ssl": True,
         "ca_cert": None, "organization": None},
        raising=False,
    )
    # Keep the suite from depending on a real key in the environment.
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    yield


# _scrub_secrets

def test_scrub_secrets_redacts_sk_key():
    out = oai._scrub_secrets("here is sk-ABCDEFghijklmnop1234567890 done")
    # First 6 chars of the suffix are kept (the regex group is sk- + 6 chars).
    assert "sk-ABCDEF***" in out
    assert "ghijklmnop1234567890" not in out


def test_scrub_secrets_redacts_bearer_token():
    out = oai._scrub_secrets("Header X: Bearer abc123.DEF-456_ghi value")
    assert "Bearer ***" in out
    assert "abc123.DEF-456_ghi" not in out


def test_scrub_secrets_redacts_authorization_line():
    out = oai._scrub_secrets("Authorization: sometoplevelsecretvalue")
    assert "Authorization: ***" in out
    assert "sometoplevelsecretvalue" not in out


def test_scrub_secrets_redacts_cookie_and_apikey_lines():
    text = "Set-Cookie: session=deadbeef\napi_key = supersecretkeyvalue"
    out = oai._scrub_secrets(text)
    assert "deadbeef" not in out
    assert "supersecretkeyvalue" not in out
    assert "Set-Cookie: ***" in out
    assert "api_key = ***" in out


def test_scrub_secrets_preserves_non_secret_text():
    text = "Connection failed: please check your network settings."
    assert oai._scrub_secrets(text) == text


def test_scrub_secrets_empty_input_returns_input():
    assert oai._scrub_secrets("") == ""
    assert oai._scrub_secrets(None) is None


# _summarise_status_error

class _FakeResp:
    def __init__(self, text):
        self.text = text


class _FakeStatusErr(Exception):
    def __init__(self, *, response=None, message=None):
        super().__init__(message or "")
        self.response = response
        self.message = message


def test_summarise_collapses_dlp_html_block():
    body = ('<html><body><div class="block rsn">Not allowed to access this '
            'file type</div></body></html> dlp proxy')
    err = _FakeStatusErr(response=_FakeResp(body))
    out = oai._summarise_status_error(err)
    assert "blocked by corporate proxy/DLP" in out
    assert "Not allowed to access this file type" in out
    # The 12 KB of HTML/CSS must be collapsed away.
    assert "<html>" not in out
    assert "<div" not in out


def test_summarise_dlp_with_no_reason_uses_policy_block():
    body = "<html><body>dlp generic page with no parseable block detail</body></html>"
    err = _FakeStatusErr(response=_FakeResp(body))
    out = oai._summarise_status_error(err)
    assert "blocked by corporate proxy/DLP" in out
    assert "policy block" in out


def test_summarise_dlp_scrubs_secret_in_reason():
    body = ('<html>dlp <div class="block rsn">reflected sk-ABCDEFsecrettail123456'
            '</div></html>')
    err = _FakeStatusErr(response=_FakeResp(body))
    out = oai._summarise_status_error(err)
    assert "secrettail123456" not in out
    assert "sk-ABCDEF***" in out


def test_summarise_non_html_body_scrubbed_and_length_capped():
    # A long, non-DLP error body: returned scrubbed and capped to 300 chars.
    body = "plain upstream error " * 100  # well over 300 chars
    err = _FakeStatusErr(response=_FakeResp(body))
    out = oai._summarise_status_error(err)
    assert len(out) <= 300
    assert out == oai._scrub_secrets(body)[:300]


def test_summarise_falls_back_to_message_when_no_response():
    err = _FakeStatusErr(response=None, message="upstream 503 unavailable")
    out = oai._summarise_status_error(err)
    assert "upstream 503 unavailable" in out


def test_summarise_non_dlp_body_secrets_scrubbed():
    body = "trace dump Authorization: leakedtokenvalue123 end"
    err = _FakeStatusErr(response=_FakeResp(body))
    out = oai._summarise_status_error(err)
    assert "leakedtokenvalue123" not in out


# configure()

def test_configure_stores_cfg_and_resets_client(monkeypatch):
    # Pretend a client already exists; configure() must clear it.
    monkeypatch.setattr(oai, "_client", object(), raising=False)
    oai.configure(api_key="sk-ant-EXAMPLE", base_url="https://api.example.test/v1",
                  organization="org-example")
    assert oai._cfg["api_key"] == "sk-ant-EXAMPLE"
    assert oai._cfg["base_url"] == "https://api.example.test/v1"
    assert oai._cfg["organization"] == "org-example"
    assert oai._client is None


def test_configure_verify_ssl_false_is_stored(monkeypatch):
    oai.configure(verify_ssl=False)
    assert oai._cfg["verify_ssl"] is False


def test_configure_none_values_do_not_overwrite(monkeypatch):
    oai.configure(api_key="sk-ant-EXAMPLE")
    # A subsequent call with no api_key must not wipe the stored key.
    oai.configure(base_url="https://api.example.test/v1")
    assert oai._cfg["api_key"] == "sk-ant-EXAMPLE"
    assert oai._cfg["base_url"] == "https://api.example.test/v1"


def test_configure_stores_no_proxy_without_mutating_environ(monkeypatch):
    # configure() must never touch the real process environment (the fixed bug).
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    oai.configure(no_proxy="example.com")
    assert oai._cfg["no_proxy"] == "example.com"
    assert "NO_PROXY" not in os.environ
    assert "no_proxy" not in os.environ


# _get_client — DefaultHttpxClient only used when verify != True

class _FakeOpenAIClient:
    def __init__(self, **kw):
        self.kw = kw


class _FakeHttpxClient:
    def __init__(self, *, verify):
        self.verify = verify


def _install_fake_openai(monkeypatch):
    import types
    fake = types.SimpleNamespace()
    fake.OpenAI = _FakeOpenAIClient
    fake.DefaultHttpxClient = _FakeHttpxClient
    monkeypatch.setattr(oai, "openai", fake, raising=False)
    return fake


def test_get_client_scopes_no_proxy_env_and_restores_prior_value(monkeypatch):
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.setenv("no_proxy", "prior.example")
    fake = _install_fake_openai(monkeypatch)
    seen: dict[str, str | None] = {}

    class _CapturingOpenAI:
        def __init__(self, **_kw):
            seen["NO_PROXY"] = os.environ.get("NO_PROXY")
            seen["no_proxy"] = os.environ.get("no_proxy")

    fake.OpenAI = _CapturingOpenAI
    oai._cfg["no_proxy"] = "example.com"
    oai._get_client()
    assert seen == {"NO_PROXY": "example.com", "no_proxy": "example.com"}
    # Restored immediately after construction: no permanent global mutation.
    assert "NO_PROXY" not in os.environ
    assert os.environ["no_proxy"] == "prior.example"


def test_the_dispatcher_does_not_import_this_backend_until_it_is_selected():
    """Replaces a test of the `openai is None` guard, which no longer exists.

    See the twin in test_backend_sdk.py: the guard existed because importing the dispatcher
    imported every backend. Selection is lazy now, so this pins that instead.
    """
    out = subprocess.run(
        [sys.executable, "-c", _LAZY_PROBE], capture_output=True, text=True, check=False
    )
    assert "LAZY" in out.stdout, out.stdout + out.stderr


def test_get_client_no_http_client_when_verify_true(monkeypatch):
    _install_fake_openai(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-ant-EXAMPLE")
    # default _cfg verify_ssl is True
    client = oai._get_client()
    assert isinstance(client, _FakeOpenAIClient)
    # When verify is True the DefaultHttpxClient path must be skipped.
    assert "http_client" not in client.kw
    assert client.kw["api_key"] == "sk-ant-EXAMPLE"


def test_get_client_uses_httpx_client_when_verify_false(monkeypatch, capsys):
    _install_fake_openai(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-ant-EXAMPLE")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://gateway.internal/v1")
    # Avoid importing real urllib3 warning machinery: patch warnings module use
    # by configuring verify_ssl=False which triggers the urllib3 import branch.
    oai.configure(verify_ssl=False)
    client = oai._get_client()
    assert "http_client" in client.kw
    assert isinstance(client.kw["http_client"], _FakeHttpxClient)
    assert client.kw["http_client"].verify is False
    # Disabling TLS must NEVER be silent: a loud, endpoint-naming warning fires.
    err = capsys.readouterr().err
    assert "TLS verification DISABLED" in err
    assert "gateway.internal" in err


def test_get_client_uses_httpx_client_with_ca_cert(monkeypatch, tmp_path):
    _install_fake_openai(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-ant-EXAMPLE")
    ca = tmp_path / "ca.pem"
    ca.write_text("-----FAKE CERT-----")
    oai.configure(ca_cert=str(ca))
    client = oai._get_client()
    # verify resolves to the ca path (truthy string != True) -> httpx client used.
    assert "http_client" in client.kw
    assert client.kw["http_client"].verify == str(ca)


def test_get_client_missing_ca_cert_falls_back_to_verify_ssl(monkeypatch, capsys):
    _install_fake_openai(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-ant-EXAMPLE")
    oai.configure(ca_cert="/nonexistent/path/ca.pem")  # verify_ssl stays True
    client = oai._get_client()
    err = capsys.readouterr().err
    assert "not found" in err
    # ca dropped, verify_ssl True -> no http_client.
    assert "http_client" not in client.kw


def test_get_client_strips_whitespace_from_key(monkeypatch):
    _install_fake_openai(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-ant-EXAMPLE\n")
    client = oai._get_client()
    assert client.kw["api_key"] == "sk-ant-EXAMPLE"


def test_get_client_default_base_url(monkeypatch):
    _install_fake_openai(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-ant-EXAMPLE")
    client = oai._get_client()
    assert client.kw["base_url"] == "https://api.openai.com/v1"


def test_get_client_blank_base_url_env_falls_back_to_default(monkeypatch):
    # A present-but-empty OPENAI_BASE_URL (the blank `OPENAI_BASE_URL=` shipped
    # in .env.example) must fall back to the default endpoint, not be passed
    # through as "" — which the HTTP client rejects as "missing protocol".
    _install_fake_openai(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-ant-EXAMPLE")
    monkeypatch.setenv("OPENAI_BASE_URL", "")
    client = oai._get_client()
    assert client.kw["base_url"] == "https://api.openai.com/v1"


def test_get_client_configured_base_url(monkeypatch):
    _install_fake_openai(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-ant-EXAMPLE")
    oai.configure(base_url="https://api.example.test/v1")
    client = oai._get_client()
    assert client.kw["base_url"] == "https://api.example.test/v1"


def test_get_client_is_cached_singleton(monkeypatch):
    _install_fake_openai(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-ant-EXAMPLE")
    first = oai._get_client()
    second = oai._get_client()
    assert first is second


# prompt() — param-drop retry: a rejection on the LAST attempt still re-sends

import types as _types


class _Delta:
    def __init__(self, content):
        self.content = content


class _Choice:
    def __init__(self, content):
        self.delta = _Delta(content)


class _Ev:
    def __init__(self, content=None, usage=None):
        self.choices = [_Choice(content)] if content is not None else []
        self.usage = usage


class _FakeAPIError(Exception):
    """The SDK base error the mid-stream arm names; no fake below raises it."""


def test_prompt_param_drop_on_last_attempt_still_resends(monkeypatch):
    # Three distinct rejections across the three base attempts — the third
    # lands on the LAST attempt. With the live-bound retry loop the cleaned
    # request gets one more (capped) send and succeeds; the old fixed-range
    # loop would have hard-failed with "exhausted all retries".
    class BadRequestError(Exception):
        def __init__(self, msg, status_code=400):
            super().__init__(msg)
            self.status_code = status_code

    class APIStatusError(Exception):
        def __init__(self, msg="", status_code=400):
            super().__init__(msg)
            self.status_code = status_code
            self.message = msg

    class APIConnectionError(Exception):
        pass

    monkeypatch.setattr(oai, "openai", _types.SimpleNamespace(
        BadRequestError=BadRequestError,
        UnprocessableEntityError=type("UnprocessableEntityError", (APIStatusError,), {}),
        APIStatusError=APIStatusError,
        APIConnectionError=APIConnectionError,
        APIError=_FakeAPIError,
    ))
    monkeypatch.setattr(oai, "_NO_TEMP_MODELS", set())
    monkeypatch.setattr(oai, "_USE_LEGACY_MAXTOK", set())

    calls = {"n": 0}

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            n = calls["n"]
            if n == 1 and "temperature" in kw:
                raise BadRequestError("unexpected parameter: temperature")
            if n == 2 and "max_completion_tokens" in kw:
                raise BadRequestError("max_completion_tokens is not supported")
            if n == 3 and "max_tokens" in kw:
                raise BadRequestError("this model requires max_completion_tokens")
            return [_Ev("done", usage=None)]

    class _Client:
        chat = _types.SimpleNamespace(completions=_Completions())

        def with_options(self, **k):
            return self

    monkeypatch.setattr(oai, "_get_client", lambda: _Client())

    out = oai.prompt("hi", model="gpt-x", temperature=0.5)
    assert out == "done"
    # 3 rejections (incl. the last attempt) + 1 successful re-send.
    assert calls["n"] == 4

# prompt() — VVAH-E005: finish_reason="length" (output budget exhausted)

class _FinishChoice:
    def __init__(self, content, finish_reason=None):
        self.delta = _Delta(content)
        self.finish_reason = finish_reason


class _FinishEv:
    def __init__(self, content=None, usage=None, finish_reason=None):
        self.choices = ([_FinishChoice(content, finish_reason)]
                        if content is not None or finish_reason is not None
                        else [])
        self.usage = usage


class _TruncBadRequestError(Exception):
    def __init__(self, msg, status_code=400):
        super().__init__(msg)
        self.status_code = status_code


class _TruncAPIStatusError(Exception):
    def __init__(self, msg="", status_code=400):
        super().__init__(msg)
        self.status_code = status_code
        self.message = msg


class _TruncUnprocessableEntityError(_TruncAPIStatusError):
    def __init__(self, msg="", status_code=422):
        super().__init__(msg, status_code)


class _TruncAPIConnectionError(Exception):
    pass


def _install_trunc_client(monkeypatch, responses):
    """Serve one canned stream or exception per create() call, recording every kwargs dict."""
    monkeypatch.setattr(oai, "openai", _types.SimpleNamespace(
        BadRequestError=_TruncBadRequestError,
        UnprocessableEntityError=_TruncUnprocessableEntityError,
        APIStatusError=_TruncAPIStatusError,
        APIConnectionError=_TruncAPIConnectionError,
        APIError=_FakeAPIError,
    ))
    monkeypatch.setattr(oai, "_USE_LEGACY_MAXTOK", set())
    monkeypatch.setattr(oai, "_NO_TEMP_MODELS", set())
    monkeypatch.setattr(oai, "_LEARNED_OUTPUT_CAP", {})
    calls: list[dict] = []

    class _Completions:
        def create(self, **kw):
            calls.append(dict(kw))
            r = responses[len(calls) - 1]
            if isinstance(r, Exception):
                raise r
            return r

    class _Client:
        chat = _types.SimpleNamespace(completions=_Completions())

        def with_options(self, **_k):
            return self

    monkeypatch.setattr(oai, "_get_client", lambda: _Client())
    return calls


def test_prompt_truncated_reply_retries_once_at_doubled_budget(monkeypatch):
    full = "x" * 400
    calls = _install_trunc_client(monkeypatch, [
        [_FinishEv("partial", finish_reason="length")],
        [_FinishEv(full, finish_reason="stop")],
    ])

    out = oai.prompt("hi", model="gpt-x", max_tokens=1000)

    assert out == full
    assert len(calls) == 2
    assert calls[0]["max_completion_tokens"] == 1000
    assert calls[1]["max_completion_tokens"] == 2000
    # The retry is observable: a recovered E005 warning record, never silence.
    recs = [json.loads(line) for line in
            _errlog.current_path().read_text().splitlines() if line.strip()]
    assert any(r.get("error_code") == "VVAH-E005" and r.get("recovered") is True
               for r in recs)


def test_prompt_truncated_twice_raises_e005_and_bumps_counter(monkeypatch):
    calls = _install_trunc_client(monkeypatch, [
        [_FinishEv("partial", finish_reason="length")],
        [_FinishEv("still partial", finish_reason="length")],
    ])

    with pytest.raises(TruncatedResponseError) as ei:
        oai.prompt("hi", model="gpt-x", max_tokens=1000)

    assert "VVAH-E005" in str(ei.value)
    assert len(calls) == 2, "exactly one retry, then fail loud"
    assert COUNTERS.snapshot().get("llm_truncated_replies", 0) == 1


def test_prompt_truncated_below_budget_carries_produced_and_bumps_distinct_counter(
    monkeypatch,
):
    """VVAH-E005 with a fresh usage figure far below the requested budget --
    the gateway-cap/reasoning-consumption case the below-budget hint diagnoses -- must
    carry `produced` on the error and its message, and bump a counter
    distinct from the plain-truncation one."""
    calls = _install_trunc_client(monkeypatch, [
        [_FinishEv("partial", finish_reason="length",
                   usage={"completion_tokens": 40})],
        [_FinishEv("still partial", finish_reason="length",
                   usage={"completion_tokens": 45})],
    ])

    with pytest.raises(TruncatedResponseError) as ei:
        oai.prompt("hi", model="gpt-x", max_tokens=1000)

    assert len(calls) == 2
    assert ei.value.produced == 45
    assert "produced=45" in str(ei.value)
    assert "gateway-side cap or reasoning consumption" in str(ei.value)
    snap = COUNTERS.snapshot()
    assert snap.get("llm_truncated_replies", 0) == 1
    assert snap.get("llm_truncated_below_budget", 0) == 1
    # The discarded first attempt's usage (produced=40) is named on the
    # RECOVERED retry warning too, not only on the terminal failure.
    recs = [json.loads(line) for line in
            _errlog.current_path().read_text().splitlines() if line.strip()]
    retry_recs = [r for r in recs if r.get("recovered") is True]
    assert any(r.get("produced") == 40 for r in retry_recs)


def test_prompt_doubled_budget_rejected_with_a_parseable_cap_learns_and_succeeds(monkeypatch):
    """Self-healing: the gateway's own 400 names the real cap (a smaller
    number than what was sent) -- learn it, resend once more at that value,
    and succeed instead of raising. Wrapped in the REAL `openai` SDK's own
    "Error code: 400 - {body}" preamble (`openai._base_client`), not a bare
    message -- that preamble's own status-code number is exactly what a
    naive digit scan would misread as the cap."""
    full = "z" * 400
    calls = _install_trunc_client(monkeypatch, [
        [_FinishEv("partial", finish_reason="length")],
        _TruncBadRequestError(
            "Error code: 400 - {'error': {'message': "
            "\"max_completion_tokens is too large: 2000; at most 1500\"}}"),
        [_FinishEv(full, finish_reason="stop")],
    ])

    out = oai.prompt("hi", model="gpt-x", max_tokens=1000)

    assert out == full
    assert len(calls) == 3
    assert calls[2]["max_completion_tokens"] == 1500
    assert oai._LEARNED_OUTPUT_CAP["gpt-x"] == 1500
    # Learned once, consulted proactively on the NEXT call for the same model.
    calls2 = _install_trunc_client(monkeypatch, [[_FinishEv("y", finish_reason="stop")]])
    monkeypatch.setattr(oai, "_LEARNED_OUTPUT_CAP", {"gpt-x": 1500})
    oai.prompt("hi", model="gpt-x", max_tokens=9999)
    assert calls2[0]["max_completion_tokens"] == 1500


def test_prompt_doubled_budget_rejected_with_no_parseable_cap_raises_e005(monkeypatch):
    """No clean, smaller number in the body -- do not guess; fail loud as before."""
    calls = _install_trunc_client(monkeypatch, [
        [_FinishEv("partial", finish_reason="length")],
        _TruncBadRequestError(
            "Error code: 400 - {'error': {'message': "
            "\"max_completion_tokens value is invalid\"}}"),
    ])

    with pytest.raises(TruncatedResponseError) as ei:
        oai.prompt("hi", model="gpt-x", max_tokens=1000)

    assert "VVAH-E005" in str(ei.value)
    assert len(calls) == 2


def test_prompt_param_rename_after_a_400_does_not_learn_the_status_code_as_a_cap(monkeypatch):
    """Regression: the real SDK wraps every BadRequestError as
    "Error code: 400 - {body}" -- the standalone "400" must never be
    misread as a learned output cap. Before the fix, this exact param-name-
    unsupported shape (no truncation at all, just a legacy-vs-new param
    mismatch) memoised cap=400 and silently capped every later call for
    this model at 400 output tokens forever."""
    full = "ok-reply"
    calls = _install_trunc_client(monkeypatch, [
        _TruncBadRequestError(
            "Error code: 400 - {'error': {'message': \"Unsupported "
            "parameter: 'max_tokens' is not supported with this model. Use "
            "'max_completion_tokens' instead.\", 'param': 'max_tokens'}}"),
        [_FinishEv(full, finish_reason="stop")],
    ])

    out = oai.prompt("hi", model="gpt-newer", max_tokens=1000)

    assert out == full
    assert "gpt-newer" not in oai._LEARNED_OUTPUT_CAP
    # Existing param-name-swap logic (unchanged by cap learning) fires instead: the
    # ORIGINAL value, just under the legacy key name.
    assert calls[1]["max_tokens"] == 1000


def test_learned_cap_from_body_ignores_the_sdk_status_code_preamble():
    assert oai._learned_cap_from_body(
        "error code: 400 - max_tokens is too large: 128000. this model "
        "supports at most 65536.", requested=128000) == 65536


def test_learned_cap_from_body_none_when_only_a_status_code_present():
    assert oai._learned_cap_from_body(
        "error code: 400 - unsupported parameter: max_tokens",
        requested=1000) is None


def test_prompt_normal_stop_finish_reason_is_unchanged(monkeypatch):
    full = "y" * 400
    calls = _install_trunc_client(monkeypatch, [
        [_FinishEv(full, finish_reason="stop")],
    ])
    assert oai.prompt("hi", model="gpt-x") == full
    assert len(calls) == 1


def test_cap_tool_result_truncates_oversized():
    out = localtools.cap_tool_result("x" * 100000)
    assert len(out) < localtools.TOOL_RESULT_CAP + 200
    assert "truncated" in out


def test_cap_tool_result_passthrough_small():
    assert localtools.cap_tool_result("hello") == "hello"
    assert localtools.cap_tool_result("") == ""


def test_shrink_history_evicts_oldest_large_tool_message():
    msgs = [
        {"role": "system", "content": "s"},
        {"role": "tool", "content": "y" * 5000},
        {"role": "tool", "content": "z" * 5000},
    ]
    assert oai._shrink_history(msgs) is True
    assert len(msgs[1]["content"]) < 2100
    assert len(msgs[2]["content"]) == 5000        # only the oldest is touched
    # Nothing left large enough -> returns False (loop then raises, no hang).
    small = [{"role": "tool", "content": "short"}]
    assert oai._shrink_history(small) is False


def test_shrink_history_advances_across_repeated_calls():
    # Repeated overflows must evict DIFFERENT messages (not re-pick the first),
    # then return False once all oversized tool results are evicted — otherwise
    # multi-large-read overflows never free enough context.
    msgs = [{"role": "tool", "content": "a" * 5000},
            {"role": "tool", "content": "b" * 5000}]
    assert oai._shrink_history(msgs) is True          # evicts #0
    assert oai._shrink_history(msgs) is True          # ADVANCES to #1
    assert msgs[0]["content"].endswith(localtools.EVICTED_MARK)
    assert msgs[1]["content"].endswith(localtools.EVICTED_MARK)
    assert oai._shrink_history(msgs) is False         # nothing left to evict


# Transient classifier: retry 429/5xx by status plus gateway transient prose in
# `.message` OR the response body (the sdk._is_transient_sdk fallback, widened to
# the body because the SDK does not always copy it into `.message`), never
# terminal 4xx.

@pytest.mark.parametrize("sc,expected", [
    (429, True), (500, True), (502, True), (503, True), (504, True), (529, True),
    (400, False), (401, False), (403, False), (404, False), (None, False),
])
def test_is_transient_oai_status_path(sc, expected):
    import types
    assert oai._is_transient_oai(
        types.SimpleNamespace(status_code=sc, message="terminal")) is expected


def test_is_transient_oai_message_fallback():
    # The same hole existed here as in sdk: a transient the gateway
    # reports only in the message, under a status no retryable set contains.
    import types
    NS = types.SimpleNamespace
    assert oai._is_transient_oai(NS(
        status_code=200,
        message="Service temporarily unavailable. Please try again.")) is True
    for phrase in ("server_error", "overloaded", "service unavailable"):
        assert oai._is_transient_oai(NS(status_code=200, message=phrase)) is True


def test_is_transient_oai_message_fallback_excludes_permanent_errors():
    import types
    assert oai._is_transient_oai(types.SimpleNamespace(
        status_code=200, message="invalid_request_error: unknown parameter")) is False


@pytest.mark.parametrize("form", ["json", "text"])
@pytest.mark.parametrize("key", list(GATEWAY_RESPONSE_VALIDATION_BODIES))
def test_is_transient_oai_gateway_response_validation_400_is_transient(key, form):
    """A gateway's pydantic rejection of its UPSTREAM model's reply, relayed as HTTP 400, is a
    transient the shared vocabulary must name."""
    import types
    body = GATEWAY_RESPONSE_VALIDATION_BODIES[key]
    message = sdk_message(400, body) if form == "json" else body
    assert oai._is_transient_oai(
        types.SimpleNamespace(status_code=400, message=message)) is True


@pytest.mark.parametrize("key", list(GATEWAY_REQUEST_SHAPED))
def test_is_transient_oai_gateway_request_shaped_400_stays_terminal(key):
    """Neither the gateway prefix nor a REQUEST-model validation error may promote."""
    import types
    status, body = GATEWAY_REQUEST_SHAPED[key]
    assert oai._is_transient_oai(
        types.SimpleNamespace(status_code=status, message=sdk_message(status, body))) is False


def _status_err(*, status_code, message=None, response=None):
    err = _FakeStatusErr(response=response, message=message)
    err.status_code = status_code
    return err


def test_is_transient_oai_classifies_on_message_not_response_body():
    """The classifier reads `.message` ONLY, on purpose.

    openai-python builds `.message` from the body, and the one case where it does
    not — a stream closed unread — is also the case where `response.text` raises,
    so searching the body adds no coverage. It would add false positives: see
    test_is_transient_oai_incidental_429_in_body_is_not_transient."""
    err = _status_err(status_code=200, message="Error code: 200",
                      response=_FakeResp("Service temporarily "
                                         "unavailable. Please try again."))
    assert oai._is_transient_oai(err) is False


def test_is_transient_oai_incidental_429_in_body_is_not_transient():
    """A request id or token count containing 429 satisfies `\\b429\\b`. Reading
    the body would flip a terminal 400 into three attempts with 60s waits."""
    err = _status_err(status_code=400, message="invalid_request_error",
                      response=_FakeResp("request id req-429-abc: you requested "
                                         "429 tokens but the max is 128"))
    assert oai._is_transient_oai(err) is False


@pytest.mark.parametrize("status", [401, 403])
def test_is_transient_oai_explicit_auth_status_beats_transient_prose(status):
    """A proxy/DLP block page under 401/403 routinely says "Service Unavailable".
    Prose must not promote an unhealable auth status — agentic() has no auth
    branch, so without this it burns 10+20+30+40s on it."""
    err = _status_err(status_code=status,
                      message="Service Unavailable: request not authorized",
                      response=None)
    assert oai._is_transient_oai(err) is False


@pytest.mark.parametrize("phrase", ["Internal server error", "Bad Gateway"])
def test_is_transient_oai_prose_wrapped_5xx_under_200(phrase):
    """A gateway that prose-wraps a 500/502 inside an HTTP 200 payload: the
    machine token `server_error` needs its underscore, so these spellings must be
    matched explicitly or the work unit is lost."""
    err = _status_err(status_code=200, message=phrase, response=None)
    assert oai._is_transient_oai(err) is True


def test_is_transient_oai_prose_only_in_message():
    err = _status_err(status_code=200, response=None,
                      message="rate limit exceeded, please slow down")
    assert oai._is_transient_oai(err) is True


def test_is_transient_oai_permanent_with_neither_field_transient():
    err = _status_err(status_code=400,
                      message="invalid_request_error: unknown parameter",
                      response=_FakeResp("invalid_request_error: unknown parameter"))
    assert oai._is_transient_oai(err) is False


def test_is_transient_oai_body_read_never_raises():
    """A classifier must never raise. `resp.text` can (unread stream, decode
    failure), and this passes trivially only because the classifier no longer
    touches the body — which is the property being pinned: if someone reintroduces
    a body read without guarding it, this fails."""
    class _RaisingResp:
        @property
        def text(self):
            raise RuntimeError("Attempted to read streaming response content")

    still_transient = _status_err(status_code=200, response=_RaisingResp(),
                                  message="rate limit exceeded")
    assert oai._is_transient_oai(still_transient) is True
    permanent = _status_err(status_code=400, response=_RaisingResp(),
                            message="invalid_request_error")
    assert oai._is_transient_oai(permanent) is False


def test_prompt_retries_transient_500_then_succeeds(monkeypatch):
    import types as _t

    class APIStatusError(Exception):
        def __init__(self, status_code):
            super().__init__(f"status {status_code}")
            self.status_code = status_code

    class BadRequestError(APIStatusError):
        pass

    class APIConnectionError(Exception):
        pass

    monkeypatch.setattr(oai, "openai", _t.SimpleNamespace(
        APIStatusError=APIStatusError, BadRequestError=BadRequestError,
        UnprocessableEntityError=type("UnprocessableEntityError", (APIStatusError,), {}),
        APIConnectionError=APIConnectionError, APIError=_FakeAPIError))
    monkeypatch.setattr(oai, "_summarise_status_error", lambda e: str(e))
    monkeypatch.setattr(oai.time, "sleep", lambda s: None)   # no real backoff
    monkeypatch.setattr(oai, "_NO_TEMP_MODELS", set())
    monkeypatch.setattr(oai, "_USE_LEGACY_MAXTOK", set())

    calls = {"n": 0}

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                raise APIStatusError(500)        # transient -> should retry
            return [_Ev("done", usage=None)]

    class _Client:
        chat = _t.SimpleNamespace(completions=_Completions())

        def with_options(self, **k):
            return self

    monkeypatch.setattr(oai, "_get_client", lambda: _Client())
    out = oai.prompt("hi", model="gpt-x")
    assert out == "done"
    assert calls["n"] == 2                        # one 500 retry + success


def test_prompt_does_not_retry_terminal_404(monkeypatch):
    import types as _t

    class APIStatusError(Exception):
        def __init__(self, status_code):
            super().__init__(f"status {status_code}")
            self.status_code = status_code

    class BadRequestError(APIStatusError):
        pass

    class APIConnectionError(Exception):
        pass

    monkeypatch.setattr(oai, "openai", _t.SimpleNamespace(
        APIStatusError=APIStatusError, BadRequestError=BadRequestError,
        UnprocessableEntityError=type("UnprocessableEntityError", (APIStatusError,), {}),
        APIConnectionError=APIConnectionError, APIError=_FakeAPIError))
    monkeypatch.setattr(oai, "_summarise_status_error", lambda e: str(e))
    monkeypatch.setattr(oai.time, "sleep", lambda s: None)
    monkeypatch.setattr(oai, "_NO_TEMP_MODELS", set())
    monkeypatch.setattr(oai, "_USE_LEGACY_MAXTOK", set())

    calls = {"n": 0}

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            raise APIStatusError(404)            # terminal -> must NOT retry

    class _Client:
        chat = _t.SimpleNamespace(completions=_Completions())

        def with_options(self, **k):
            return self

    monkeypatch.setattr(oai, "_get_client", lambda: _Client())
    with pytest.raises(RuntimeError):
        oai.prompt("hi", model="gpt-x")
    assert calls["n"] == 1


# Provider message shapes (neutral placeholder model/limits) returned when the
# prompt exceeds the model's input window — the regex must match every variant
# so the agentic loop recovers instead of dropping work.
@pytest.mark.parametrize("msg", [
    "Input tokens exceed the configured limit of N tokens. Your messages resulted in M tokens.",
    "The context length of model test-model is N tokens; the prompt has M tokens.",
    "Upstream request failed for model test-model. Error: ... Input tokens exceed the configured limit of N tokens.",
    "context_length_exceeded",
])
def test_ctx_overflow_regex_matches_all_observed_shapes(msg):
    assert localtools.CTX_OVERFLOW_RX.search(msg.lower())


# Redaction ordering: redact() must see the FULL error text BEFORE any [:400]
# truncation. Truncating first can cut a JWT's third segment below the pattern
# minimum, after which redact() no longer matches and raw token text survives.

_JWT_HEADER = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
_JWT_PAYLOAD = "eyJzdWIiOiJ2dmFoLXNjYW4iLCJleHAiOjIwMDAwMDAwMDB9"
_JWT_SIG = "U2VjcmV0U2lnbmF0dXJlTWF0ZXJpYWw" * 4
_JWT = f"{_JWT_HEADER}.{_JWT_PAYLOAD}.{_JWT_SIG}"


def test_auth_error_redacts_full_body_before_truncation(monkeypatch):
    """REGRESSION: redact(str(e)[:400]) truncated the JWT's third segment below
    the pattern's 10-char minimum, so redaction missed and raw token text
    reached the AuthenticationError. The order must be redact-then-truncate."""
    import types as _t

    from vvaharness.backends.harness.models import AuthenticationError

    class APIStatusError(Exception):
        def __init__(self, msg, status_code=401):
            super().__init__(msg)
            self.status_code = status_code

    class BadRequestError(Exception):
        pass

    class APIConnectionError(Exception):
        pass

    monkeypatch.setattr(oai, "openai", _t.SimpleNamespace(
        APIStatusError=APIStatusError, BadRequestError=BadRequestError,
        UnprocessableEntityError=type("UnprocessableEntityError", (APIStatusError,), {}),
        APIConnectionError=APIConnectionError, APIError=_FakeAPIError))
    monkeypatch.setattr(oai, "_NO_TEMP_MODELS", set())
    monkeypatch.setattr(oai, "_USE_LEGACY_MAXTOK", set())
    monkeypatch.setattr(oai, "AUTH_MAX_RETRIES", 0)  # no backoff sleeps

    seen: list[str] = []
    real_redact = oai.redact

    def spy(text):
        seen.append(text)
        return real_redact(text)

    monkeypatch.setattr(oai, "redact", spy)

    body = ("gateway rejected the request; " * 20)[:299] + "presented " + _JWT
    sig_start = body.index(_JWT_SIG)
    # Geometry pin: >400 chars total, and [:400] leaves a <10-char third JWT
    # segment — exactly the shape that defeated truncate-first redaction.
    assert len(body) > 400 > sig_start
    assert 400 - sig_start < 10

    class _Completions:
        def create(self, **kw):
            raise APIStatusError(body, status_code=401)

    class _Client:
        chat = _t.SimpleNamespace(completions=_Completions())

        def with_options(self, **k):
            return self

    monkeypatch.setattr(oai, "_get_client", lambda: _Client())
    with pytest.raises(AuthenticationError) as ei:
        oai.prompt("hi", model="gpt-x")
    # The FULL, untruncated error text reached redact().
    assert seen and seen[0] == body
    msg = str(ei.value)
    assert "[REDACTED-JWT]" in msg
    for i in range(len(_JWT) - 12):  # no 12-char fragment of the token survives
        assert _JWT[i:i + 12] not in msg


def test_configure_warns_that_openai_cannot_present_a_client_cert(capsys):
    """`openai.client_cert` has no plumbing on this route — say so, don't ignore it.

    Silently dropping the knob leaves an operator believing mTLS is active.
    Mirrors the equivalent `via: cli` warning.
    """
    oai.configure(client_cert="/etc/pki/client-combined.pem")
    err = capsys.readouterr().err
    assert "cannot present a client certificate" in err
    assert "via: sdk" in err  # points at the routes that CAN do mTLS
    assert "client-combined.pem" not in err  # path is not echoed


def test_configure_stays_quiet_when_no_client_cert_is_set(capsys):
    """No client_cert configured means no mTLS warning at all."""
    oai.configure(organization="org-x")
    # Strict: the quietness claim is only meaningful if NOTHING was emitted.
    assert capsys.readouterr().err == ""


# Mid-stream transport truncation (httpx2-raised, escapes the SDK entirely).
# openai>=3 is backed by httpx2, NOT classic httpx: a RemoteProtocolError
# raised while ITERATING the stream is httpx2's class, surfaces raw (never
# wrapped into APIConnectionError), and no SDK/library retry covers it. The
# widened handler must therefore catch the httpx2 family — an except clause
# written against classic httpx would silently never match.

def _fake_oai_excs(monkeypatch):
    class BadRequestError(Exception):
        def __init__(self, msg, status_code=400):
            super().__init__(msg)
            self.status_code = status_code

    class APIStatusError(Exception):
        def __init__(self, msg="", status_code=500):
            super().__init__(msg)
            self.status_code = status_code

    class UnprocessableEntityError(APIStatusError):
        # The real SDK's 422 is a SIBLING of BadRequestError under APIStatusError, so a fake
        # that subclassed BadRequestError would hide the very gap the 422 tests below pin.
        def __init__(self, msg, body=None):
            super().__init__(msg, status_code=422)
            self.body = body

    class APIConnectionError(Exception):
        pass

    monkeypatch.setattr(oai, "openai", _types.SimpleNamespace(
        BadRequestError=BadRequestError,
        UnprocessableEntityError=UnprocessableEntityError,
        APIStatusError=APIStatusError,
        APIConnectionError=APIConnectionError,
        APIError=_FakeAPIError,
    ))
    monkeypatch.setattr(oai.time, "sleep", lambda s: None)  # no real backoff
    monkeypatch.setattr(oai, "_NO_TEMP_MODELS", set())
    monkeypatch.setattr(oai, "_USE_LEGACY_MAXTOK", set())
    return BadRequestError


def _client_for(completions):
    class _Client:
        chat = _types.SimpleNamespace(completions=completions)

        def with_options(self, **k):
            return self

    return _Client()


def test_prompt_request_timeout_scales_with_effort(monkeypatch):
    """REQUEST clock: factor 1.0 at high (1800s default), x1.1 at xhigh, x1.2 at max."""
    with_options_calls: list[dict] = []

    class _Completions:
        def create(self, **kw):
            return iter([_Ev("a" * 200, usage=None)])

    class _Client:
        chat = _types.SimpleNamespace(completions=_Completions())

        def with_options(self, **kw):
            with_options_calls.append(kw)
            return self

    monkeypatch.setattr(oai, "_get_client", lambda: _Client())

    oai.prompt("hi", model="gpt-x", effort="max")
    assert with_options_calls[-1]["timeout"] == pytest.approx(2160.0)

    oai.prompt("hi", model="gpt-x", timeout=1800, effort="xhigh")
    # ceil(1800*1.1), int seconds; approx -- the session clock clamps a hair under it
    assert with_options_calls[-1]["timeout"] == pytest.approx(1981.0)

    oai.prompt("hi", model="gpt-x")
    assert with_options_calls[-1]["timeout"] == pytest.approx(1800.0)
    # An unclamped first send keeps the SDK's own retries.
    assert not any("max_retries" in kw for kw in with_options_calls)


def test_prompt_timeout_raises_call_timeout_error_without_the_sleep_ladder(monkeypatch):
    """A real timeout must not re-ladder through the 60s wrapper retry -- the SDK already
    retried it twice itself; this route raises VVAH-E008 immediately."""
    from vvaharness.backends.harness.models import CallTimeoutError

    _fake_oai_excs(monkeypatch)

    class APITimeoutError(oai.openai.APIConnectionError):
        pass

    calls = {"n": 0}

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            raise APITimeoutError("timed out")

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    slept: list[float] = []
    monkeypatch.setattr(oai.time, "sleep", lambda s: slept.append(s))
    with pytest.raises(CallTimeoutError):
        oai.prompt("hi", model="gpt-x", effort="max")
    assert calls["n"] == 1
    assert slept == []


def test_prompt_max_budget_usd_warns_unenforced(monkeypatch, capsys):
    """max_budget_usd is accepted (for dispatch parity) but this route
    has no spend-cap mechanism -- a profile setting it looked applied and
    silently was not. Must warn once, by name."""
    monkeypatch.setattr(oai, "_WARNED_DROPS", set(), raising=False)

    class _Completions:
        def create(self, **kw):
            return iter([_Ev("ok", usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    oai.prompt("hi", model="gpt-x", max_budget_usd=5.0)
    err = capsys.readouterr().err
    assert "max_budget_usd=5.0" in err
    assert "not enforced" in err


def test_prompt_no_max_budget_usd_is_quiet(monkeypatch, capsys):
    monkeypatch.setattr(oai, "_WARNED_DROPS", set(), raising=False)

    class _Completions:
        def create(self, **kw):
            return iter([_Ev("ok", usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    oai.prompt("hi", model="gpt-x")
    assert "max_budget_usd" not in capsys.readouterr().err


def test_agentic_max_budget_usd_warns_unenforced(monkeypatch, capsys):
    monkeypatch.setattr(oai, "_WARNED_DROPS", set(), raising=False)
    _seq_oai_client(monkeypatch, [_ARsp(_AMsg(content="done"))])
    oai.agentic("go", model="m", allowed_tools=[], cwd=".", max_budget_usd=2.5)
    err = capsys.readouterr().err
    assert "max_budget_usd=2.5" in err
    assert "not enforced" in err


def test_installed_sdk_wraps_midstream_transport_errors_itself():
    """The premise the deleted `_MIDSTREAM_TRANSPORT_ERRORS` clause rested on is FALSE.

    That clause existed because the SDK was believed to wrap transport failures "only
    around request send", leaving stream-body failures to surface raw. On the installed
    openai 3.19.2 `Stream._iter_events` wraps the WHOLE body iteration: `request_exceptions()`
    (httpx2.RequestError plus the legacy httpx one) re-raises as APIConnectionError and
    `timeout_exceptions()` as APITimeoutError. RemoteProtocolError is a RequestError, so it
    can never reach an `except httpx2.TransportError` clause — the clause was dead.

    Pinned as source-level facts rather than a live socket: if a future SDK stops wrapping,
    this breaks and the clause must come back.
    """
    import inspect

    import httpx2
    from openai._httpx2 import request_exceptions
    from openai._streaming import Stream

    assert any(issubclass(httpx2.RemoteProtocolError, t)
               for t in request_exceptions())
    src = inspect.getsource(Stream._iter_events)
    assert "request_exceptions()" in src
    assert "APIConnectionError" in src
    assert "iter_bytes" in src            # it is the BODY iteration being wrapped
    assert not hasattr(oai, "_MIDSTREAM_TRANSPORT_ERRORS")


def test_prompt_retries_mid_stream_drop_as_a_connection_error(monkeypatch, capsys):
    """A drop MID-ITERATION arrives as APIConnectionError and is retried as a whole call.

    The partial text must be discarded (gluing it in would parse as a truncated body) and
    the retry recorded, so the chunk's analysis is not silently lost.
    """
    _fake_oai_excs(monkeypatch)
    calls = {"n": 0}

    def _truncated_stream():
        yield _Ev("partial-", usage=None)
        raise oai.openai.APIConnectionError(
            "peer closed connection without sending complete message body "
            "(incomplete chunked read)")

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                return _truncated_stream()
            return iter([_Ev("done", usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    out = oai.prompt("hi", model="gpt-x")
    assert out == "done"                 # partial text discarded, not glued in
    assert calls["n"] == 2               # one truncation + one full re-send
    err = capsys.readouterr().err
    assert "mid-stream error" in err     # named as mid-stream, not "connection"


def test_prompt_mid_stream_drop_exhaustion_raises_not_silent(monkeypatch):
    """A persistently truncating upstream exhausts the bounded attempts and
    RAISES (so the caller records outcome=error) — never absorbed as success."""
    _fake_oai_excs(monkeypatch)
    calls = {"n": 0}

    def _truncated_stream():
        yield _Ev("partial-", usage=None)
        raise oai.openai.APIConnectionError(
            "peer closed connection without sending complete message body")

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            return _truncated_stream()

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    with pytest.raises(RuntimeError) as ei:
        oai.prompt("hi", model="gpt-x")
    assert calls["n"] == 3               # the existing whole-call attempt cap
    assert "mid-stream error" in str(ei.value)


def test_midstream_tls_prose_is_not_misclassified_as_terminal_proxy_error(monkeypatch):
    """The load-bearing consequence of deleting the dead mid-stream transport clause.

    Proxy/TLS misconfiguration cannot produce response bytes, so once the body has started
    streaming a TLS/proxy signature in the cause is stale context, not the cause. Such a
    failure must take the transient ladder, NOT the terminal VVAH-E002 branch.
    """
    from vvaharness.backends.harness.models import ProxyError

    _fake_oai_excs(monkeypatch)
    calls = {"n": 0}

    def _truncated_stream():
        yield _Ev("partial-", usage=None)
        raise oai.openai.APIConnectionError(
            "SSL: CERTIFICATE_VERIFY_FAILED while reading the response body")

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                return _truncated_stream()
            return iter([_Ev("done", usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    out = oai.prompt("hi", model="gpt-x")
    assert out == "done"
    assert calls["n"] == 2
    # And the SAME prose BEFORE any byte streamed is still terminal.
    calls["n"] = 0

    class _FailsUpFront:
        def create(self, **kw):
            calls["n"] += 1
            raise oai.openai.APIConnectionError(
                "SSL: CERTIFICATE_VERIFY_FAILED")

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_FailsUpFront()))
    with pytest.raises(ProxyError):
        oai.prompt("hi", model="gpt-x")
    assert calls["n"] == 1               # terminal: no retry budget burned


# Terminal 400 with a payload-contradicting vendor message: never retried,
# but the recorded error must carry enough request-shape context to tell
# "our payload was wrong" from "the gateway is mislabelling".

def test_prompt_400_image_rejection_not_retried_and_diagnosable(monkeypatch):
    BadRequestError = _fake_oai_excs(monkeypatch)
    calls = {"n": 0}

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            raise BadRequestError(
                "image input is not supported for this model")

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    user = ("analyse this template:\n"
            "<img src='data:image/jpeg;base64,{{img_str}}'>\n")
    with pytest.raises(RuntimeError) as ei:
        oai.prompt(user, model="glm-x", system_prompt="you are a scanner")
    assert calls["n"] == 1               # deterministic 400 -> exactly one send
    msg = str(ei.value)
    # Shape metadata proves the payload was text-only and names the trigger.
    assert "payload sent: 2 message(s)" in msg
    assert "types=['text']" in msg
    assert "data-URI markers in text=1" in msg
    assert "request was text-only" in msg
    # Never the content itself: no prompt text or template payload is echoed.
    assert "img_str" not in msg
    assert "analyse this template" not in msg


def test_prompt_400_without_image_wording_gets_shape_but_no_vision_hint(monkeypatch):
    BadRequestError = _fake_oai_excs(monkeypatch)

    class _Completions:
        def create(self, **kw):
            raise BadRequestError("invalid request: unknown field `foo`")

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    with pytest.raises(RuntimeError) as ei:
        oai.prompt("plain text prompt", model="gpt-x")
    msg = str(ei.value)
    assert "payload sent: 1 message(s)" in msg
    assert "data-URI markers in text=0" in msg
    assert "request was text-only" not in msg   # hint is image-message-matched


def test_payload_shape_reports_non_text_blocks_without_content():
    # A genuinely multimodal payload must be distinguishable ("our payload was
    # wrong") — and no block content may leak into the line.
    messages = [
        {"role": "user", "content": [
            {"type": "text", "text": "look at data:image/png;base64,AAAA"},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}},
        ]},
    ]
    line = oai._payload_shape(messages, "image input is not supported")
    assert "types=['image_url', 'text']" in line
    assert "data-URI markers in text=1" in line
    # Not text-only -> the gateway-sniffing hint must NOT be offered.
    assert "request was text-only" not in line
    assert "AAAA" not in line


def test_prompt_gateway_response_validation_400_is_retried(monkeypatch):
    """The request-rejection arm raised before _is_transient_oai could see a 400; once the
    request-shape arms decline, the shared classifier earns a bounded resend."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    calls = {"n": 0}

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                raise BadRequestError(
                    sdk_message(400, GATEWAY_RESPONSE_VALIDATION_BODIES["finish_reason"]))
            return iter([_Ev("ok", usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    assert oai.prompt("hi", model="gpt-x") == "ok"
    assert calls["n"] == 2


def test_prompt_gateway_response_validation_400_ladder_is_bounded(monkeypatch):
    BadRequestError = _fake_oai_excs(monkeypatch)
    calls = {"n": 0}

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            raise BadRequestError(
                sdk_message(400, GATEWAY_RESPONSE_VALIDATION_BODIES["finish_reason"]))

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    with pytest.raises(RuntimeError, match=r"OpenAI call failed \(status=400") as ei:
        oai.prompt("hi", model="gpt-x")
    assert calls["n"] == 3                    # the base `attempts`, shared with the status arm
    assert "payload sent:" in str(ei.value)   # exhaustion keeps the 400 arm's own diagnosis


def test_prompt_400_with_rate_limit_prose_is_retried(monkeypatch):
    """The arm defers to the WHOLE shared vocabulary, as sdk and deepagents already do."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    calls = {"n": 0}

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                raise BadRequestError("Rate limit exceeded. Please try again.")
            return iter([_Ev("ok", usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    assert oai.prompt("hi", model="gpt-x") == "ok"
    assert calls["n"] == 2


# ─────────────────────────────────────────────────────────────────────────────
# agentic() caller-supplied tools (extra_tools / extra_dispatch), the result cap,
# and Anthropic→OpenAI schema conversion. These back the exploit-verification
# attacker loop when its model resolves `via: openai`.
# ─────────────────────────────────────────────────────────────────────────────
import json as _json

from pydantic import BaseModel


class _AFn:
    def __init__(self, name, arguments):
        self.name = name
        self.arguments = arguments


class _ATC:
    def __init__(self, id, name, arguments):
        self.id = id
        self.type = "function"
        self.function = _AFn(name, arguments)

    def model_dump(self):
        return {"id": self.id, "type": "function",
                "function": {"name": self.function.name,
                             "arguments": self.function.arguments}}


class _AMsg:
    def __init__(self, content=None, tool_calls=None):
        self.content = content
        self.tool_calls = tool_calls


class _AChoice:
    def __init__(self, msg):
        self.message = msg


class _ARsp:
    def __init__(self, msg):
        self.choices = [_AChoice(msg)]
        self.usage = None


def _RRsp(text=None, *, tool_calls=None, usage=None):
    """A plain-dict Responses API payload: `openai_responses.from_response` reads dicts too."""
    output = []
    if text is not None:
        output.append({"type": "message",
                       "content": [{"type": "output_text", "text": text}]})
    for call_id, name, arguments in tool_calls or []:
        output.append({"type": "function_call", "call_id": call_id, "name": name,
                       "arguments": arguments})
    return {"output": output, "usage": usage}


def _seq_oai_client(monkeypatch, responses, *, responses_api=None):
    """Wire oai._get_client() to a fake whose chat.completions.create returns the scripted
    responses in order. Returns the list capturing create() kwargs per turn.

    `responses_api`, when given, is the SAME shape of scripted-reply list, but served off
    `client.responses.create` (recorded into the same `rec` list, in call order) — so a test
    exercising the Responses leg sees its own `request["input"]`/`request["reasoning"]` kwargs
    alongside any Chat-leg `request["messages"]` from the same call.
    """
    rec: list = []
    it = iter(responses)
    responses_it = iter(responses_api or [])

    class _Completions:
        def create(self, **kw):
            rec.append(kw)
            result = next(it)
            if isinstance(result, BaseException):
                raise result
            return result

    class _Chat:
        completions = _Completions()

    class _Responses:
        def create(self, **kw):
            rec.append(kw)
            result = next(responses_it)
            if isinstance(result, BaseException):
                raise result
            return result

    class _Client:
        chat = _Chat()
        responses = _Responses()

        def with_options(self, **_k):
            return self

    monkeypatch.setattr(oai, "_get_client", lambda: _Client())
    return rec


def _probe_anthropic_schema():
    return {"name": "probe", "description": "run a probe",
            "input_schema": {"type": "object", "properties": {"q": {"type": "string"}}}}


def _tool_msgs(create_kwargs):
    return [m for m in create_kwargs["messages"] if m.get("role") == "tool"]


def test_anthropic_tool_to_openai_conversion():
    out = oai._anthropic_tool_to_openai(_probe_anthropic_schema())
    assert out["type"] == "function"
    assert out["function"]["name"] == "probe"
    assert out["function"]["parameters"]["properties"]["q"]["type"] == "string"


def test_agentic_dispatches_extra_tool_then_returns_final(monkeypatch):
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("t1", "probe", _json.dumps({"q": "x"}))])),
        _ARsp(_AMsg(content="VERDICT")),
    ])
    seen = []
    out = oai.agentic("go", model="m", system_prompt="sys", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_anthropic_schema()],
                      extra_dispatch=lambda n, a: (seen.append((n, a)) or "TOOLOUT"))
    assert out == "VERDICT"
    assert seen == [("probe", {"q": "x"})]
    # the converted tool was advertised to the model
    assert any(t["function"]["name"] == "probe" for t in rec[0]["tools"])
    # its result was fed back as a role:tool message on turn 2
    assert _tool_msgs(rec[1])[0]["content"] == "TOOLOUT"


def test_agentic_withdraws_an_exhausted_tool_between_turns(monkeypatch):
    """Once a metered tool's budget is spent, it must be dropped from the request's
    own `tools` list for the remaining turns — refusing the CALL was not enough; a
    tool-happy model could otherwise keep spending turns re-asking for it."""
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("t1", "probe", _json.dumps({"q": "x"}))])),
        _ARsp(_AMsg(content="DONE")),
    ])
    spent = {"yes": False}

    def _dispatch(_n, _a):
        spent["yes"] = True
        return "TOOLOUT"

    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_anthropic_schema()], extra_dispatch=_dispatch,
                      exhausted_tools=lambda: frozenset({"probe"}) if spent["yes"] else frozenset(),
                      max_turns=2)
    assert out == "DONE"
    assert any(t["function"]["name"] == "probe" for t in rec[0]["tools"])
    assert not any(t["function"]["name"] == "probe" for t in rec[1]["tools"])


def test_agentic_extra_dispatch_defers_to_localtools(monkeypatch):
    monkeypatch.setattr(oai._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: f"FILE:{name}")
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("t1", "Read", _json.dumps({"path": "app.py"}))])),
        _ARsp(_AMsg(content="ok")),
    ])
    out = oai.agentic("go", model="m", system_prompt="s", allowed_tools=["Read"], cwd="/repo",
                      extra_tools=[_probe_anthropic_schema()], extra_dispatch=lambda n, a: None)
    assert out == "ok"
    assert _tool_msgs(rec[1])[0]["content"] == "FILE:Read"   # localtools ran on the defer


def test_agentic_post_scan_read_refuses_an_earlier_remediation_case(monkeypatch, tmp_path):
    case = tmp_path / "security-remediation" / "01_x"
    case.mkdir(parents=True)
    (case / "triage.json").write_text("prior verdict\n", encoding="utf-8")
    call = _json.dumps({"path": "security-remediation/01_x/triage.json"})
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("t1", "Read", call)])),
        _ARsp(_AMsg(content="ok")),
    ])

    oai.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path), post_scan=True)

    assert "prior verdict" not in _tool_msgs(rec[1])[0]["content"]


def test_agentic_forces_final_at_turn_budget(monkeypatch):
    def tool_turn():
        return _ARsp(_AMsg(tool_calls=[_ATC("t", "probe", "{}")]))
    _seq_oai_client(monkeypatch,
                    [tool_turn(), tool_turn(), _ARsp(_AMsg(content="FORCED"))])
    out = oai.agentic("go", model="m", system_prompt="s", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_anthropic_schema()], extra_dispatch=lambda n, a: "R",
                      max_turns=2)
    assert out == "FORCED"


def test_agentic_forced_final_truncation_also_raises(monkeypatch):
    """Forced-final truncation gets the same one retry; still-truncated -> raises."""
    def tool_turn():
        return _ARsp(_AMsg(tool_calls=[_ATC("t", "probe", "{}")]))
    rec = _seq_oai_client(monkeypatch, [
        tool_turn(),
        _len_rsp("clip"),
        _len_rsp("still clipped"),
    ])
    with pytest.raises(TruncatedResponseError):
        oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                   extra_tools=[_probe_anthropic_schema()],
                   extra_dispatch=lambda _n, _a: "R", max_turns=1)
    assert len(rec) == 3
    assert rec[2]["max_completion_tokens"] == 32000


def test_agentic_forced_final_truncation_retries_once_then_succeeds(monkeypatch):
    def tool_turn():
        return _ARsp(_AMsg(tool_calls=[_ATC("t", "probe", "{}")]))
    _seq_oai_client(monkeypatch, [
        tool_turn(),
        _len_rsp("clip"),
        _ARsp(_AMsg(content="final verdict")),
    ])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_anthropic_schema()],
                      extra_dispatch=lambda _n, _a: "R", max_turns=1)
    assert out == "final verdict"


def test_agentic_hitting_max_turns_bumps_the_turn_cap_counter(monkeypatch):
    """Forcing a final answer because the turn loop ran out of budget is a
    real coverage-loss signal downstream (FinalReport.coverage_degraded)
    even when the forced-final call itself succeeds — the counter fires on
    reaching the cap, not on the outcome that follows."""
    def tool_turn():
        return _ARsp(_AMsg(tool_calls=[_ATC("t", "probe", "{}")]))
    _seq_oai_client(monkeypatch, [
        tool_turn(),
        _ARsp(_AMsg(content="final verdict")),
    ])
    oai.agentic("go", model="m", allowed_tools=[], cwd=".",
               extra_tools=[_probe_anthropic_schema()],
               extra_dispatch=lambda _n, _a: "R", max_turns=1)
    assert COUNTERS.snapshot().get("llm_turn_cap_exhausted", 0) == 1


def test_agentic_forced_final_retries_transient(monkeypatch):
    class _Transient(Exception):
        status_code = 503

    monkeypatch.setattr(oai.openai, "APIStatusError", _Transient)
    monkeypatch.setattr(oai, "_is_transient_oai", lambda _e: True)
    monkeypatch.setattr(oai.time, "sleep", lambda _seconds: None)

    def tool_turn():
        return _ARsp(_AMsg(tool_calls=[_ATC("t", "probe", "{}")] ))

    rec = _seq_oai_client(monkeypatch, [tool_turn(), _Transient(),
                                        _ARsp(_AMsg(content="FORCED"))])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_anthropic_schema()],
                      extra_dispatch=lambda _n, _a: "R", max_turns=1)
    assert out == "FORCED"
    assert "tools" not in rec[1]
    assert "tools" not in rec[2]


def test_agentic_gateway_response_validation_400_is_retried(monkeypatch):
    """A per-turn 400 with a gateway response-validation body is retried, not raised as
    'OpenAI agentic call failed' after one send. Real classifier, no _is_transient_oai stub."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    rec = _seq_oai_client(monkeypatch, [
        BadRequestError(sdk_message(400, GATEWAY_RESPONSE_VALIDATION_BODIES["completion_tokens"])),
        _ARsp(_AMsg(content="DONE")),
    ])
    assert oai.agentic("go", model="m", allowed_tools=[], cwd=".") == "DONE"
    assert len(rec) == 2


def test_agentic_forced_final_gateway_response_validation_400_is_retried(monkeypatch):
    BadRequestError = _fake_oai_excs(monkeypatch)
    tool_turn = _ARsp(_AMsg(tool_calls=[_ATC("t", "probe", "{}")]))
    rec = _seq_oai_client(monkeypatch, [
        tool_turn,
        BadRequestError(sdk_message(400, GATEWAY_RESPONSE_VALIDATION_BODIES["finish_reason"])),
        _ARsp(_AMsg(content="FORCED")),
    ])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_anthropic_schema()],
                      extra_dispatch=lambda _n, _a: "R", max_turns=1)
    assert out == "FORCED"
    assert len(rec) == 3


def _record_agentic_jitter(monkeypatch, exc_attr):
    """Stand in for jittered_delay and time.sleep so a test can prove the agentic
    ladder (a) hands jittered_delay the flat pre-jitter wait and (b) sleeps for the
    value jittered_delay returned, not the flat one. Returns (requested, slept, Err)."""
    class _Err(Exception):
        status_code = 503

    monkeypatch.setattr(oai.openai, exc_attr, _Err)
    monkeypatch.setattr(oai, "_is_transient_oai", lambda _e: True)
    requested: list[float] = []
    slept: list[float] = []

    def _fake_jitter(seconds):
        requested.append(seconds)
        return seconds + 0.5          # distinguishable from the flat value

    monkeypatch.setattr(oai, "jittered_delay", _fake_jitter)
    monkeypatch.setattr(oai.time, "sleep", slept.append)
    return requested, slept, _Err


@pytest.mark.parametrize("exc_attr", ["APIStatusError", "APIConnectionError"])
def test_agentic_main_loop_transient_waits_are_jittered(monkeypatch, exc_attr):
    """S4/S6 run many agentic() sessions in one ThreadPoolExecutor, so the main
    tool-calling loop's flat 20s/40s ladder must go through jittered_delay or every
    worker that hit the same 429 wakes and re-bursts in the same instant."""
    requested, slept, _Err = _record_agentic_jitter(monkeypatch, exc_attr)
    _seq_oai_client(monkeypatch, [_Err(), _Err(), _ARsp(_AMsg(content="DONE"))])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_anthropic_schema()],
                      extra_dispatch=lambda _n, _a: "R", max_turns=2)
    assert out == "DONE"
    assert requested == [20, 40]          # the flat pre-jitter ladder
    assert slept == [20.5, 40.5]          # what was actually slept is the jittered value


@pytest.mark.parametrize("exc_attr", ["APIStatusError", "APIConnectionError"])
def test_agentic_forced_final_transient_waits_are_jittered(monkeypatch, exc_attr):
    """Same guarantee for the forced-final call, which has its own retry ladder."""
    requested, slept, _Err = _record_agentic_jitter(monkeypatch, exc_attr)

    def tool_turn():
        return _ARsp(_AMsg(tool_calls=[_ATC("t", "probe", "{}")]))

    _seq_oai_client(monkeypatch, [tool_turn(), _Err(), _Err(),
                                  _ARsp(_AMsg(content="FORCED"))])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_anthropic_schema()],
                      extra_dispatch=lambda _n, _a: "R", max_turns=1)
    assert out == "FORCED"
    assert requested == [20, 40]
    assert slept == [20.5, 40.5]


def test_agentic_ladder_stops_at_its_session_clock(monkeypatch):
    """An agentic connection-ladder wait that would land past the session clock raises
    VVAH-E008 off a send the clock already clamped, instead of sleeping past the deadline
    and re-sending orphaned."""
    from vvaharness.backends.harness.models import CallTimeoutError

    _fake_oai_excs(monkeypatch)

    calls = {"n": 0}
    with_options_calls: list[dict] = []

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            raise oai.openai.APIConnectionError("Connection error.")

    class _Client:
        chat = _types.SimpleNamespace(completions=_Completions())

        def with_options(self, **kw):
            with_options_calls.append(kw)
            return self

    monkeypatch.setattr(oai, "_get_client", lambda: _Client())
    monkeypatch.setattr(oai, "jittered_delay", lambda _seconds: 20.0)
    slept: list[float] = []
    monkeypatch.setattr(oai.time, "sleep", lambda s: slept.append(s))

    with pytest.raises(CallTimeoutError):
        oai.agentic("go", model="m", allowed_tools=[], cwd=".", timeout=10, max_turns=5)

    assert calls["n"] == 1
    assert slept == []
    assert with_options_calls[-1]["max_retries"] == 0


# ─────────────────────────────────────────────────────────────────────────────
# Structured output, transport conformance and agentic parity on the openai route.
# ─────────────────────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _reset_oai_drift_sets(monkeypatch):
    monkeypatch.setattr(oai, "_NO_JSON_SCHEMA_MODELS", set(), raising=False)
    monkeypatch.setattr(oai, "_NO_STREAM_OPTIONS_MODELS", set(), raising=False)
    monkeypatch.setattr(oai, "_NO_CACHE_KEY_MODELS", set(), raising=False)
    # In place, never a re-bind: _NO_REASONING_EFFORT_MODELS IS EFFORT_REJECTIONS.field, and a
    # re-bind here would detach the alias for the rest of the test.
    EFFORT_REJECTIONS.clear()
    TRANSPORT_MEMORY.clear()
    monkeypatch.setattr(oai, "_WARNED_DROPS", set(), raising=False)
    monkeypatch.setattr(oai, "_LEARNED_OUTPUT_CAP", {}, raising=False)
    yield


# Strict-ready: additionalProperties: false AND every property in required.
_SCHEMA = {"type": "object", "properties": {"verdict": {"type": "string"}},
           "required": ["verdict"], "additionalProperties": False}


def test_prompt_sends_structured_outputs_when_given_a_schema(monkeypatch):
    """Verified against the installed openai 3.19.2 TypedDict
    (types/shared_params/response_format_json_schema.py): the schema rides in
    response_format.json_schema as {name, schema, strict}."""
    rec = []

    class _Completions:
        def create(self, **kw):
            rec.append(kw)
            return iter([_Ev('{"verdict": "ok"}', usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    out = oai.prompt("hi", model="gpt-x", json_schema=_SCHEMA, tag="s7 dedup")
    assert out == '{"verdict": "ok"}'
    rf = rec[0]["response_format"]
    assert rf["type"] == "json_schema"
    assert rf["json_schema"]["schema"] is _SCHEMA
    assert rf["json_schema"]["strict"] is True
    # The name is [a-zA-Z0-9_-]{1,64} per the SDK's own contract, derived from the tag.
    assert rf["json_schema"]["name"] == "s7_dedup"


@pytest.mark.parametrize("tag", [None, "", "   ", "a" * 200, "s8 chain/x:1"])
def test_schema_name_always_satisfies_the_sdk_contract(tag):
    import re

    rf = oai._response_format_for(_SCHEMA, model="m", tag=tag)
    name = rf["json_schema"]["name"]
    assert re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name), name


def test_prompt_without_a_schema_keeps_json_object_mode(monkeypatch):
    """s4 asks for output_format="json" with no schema; that request is unchanged."""
    rec = []

    class _Completions:
        def create(self, **kw):
            rec.append(kw)
            return iter([_Ev("{}", usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    oai.prompt("hi", model="gpt-x", output_format="json")
    assert rec[0]["response_format"] == {"type": "json_object"}


def test_prompt_falls_back_to_json_object_on_a_schema_400(monkeypatch, capsys):
    """A gateway without Structured Outputs must degrade, not fail the call — and the
    degradation (unenforced schema) must be NAMED, since the caller's parser is then the
    only enforcement."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    calls = {"n": 0}
    rec = []

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            rec.append(dict(kw))
            if calls["n"] == 1:
                raise BadRequestError(
                    "Invalid value for 'response_format.type': 'json_schema' "
                    "is not supported")
            return iter([_Ev('{"verdict": "ok"}', usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    out = oai.prompt("hi", model="gpt-x", json_schema=_SCHEMA)
    assert out == '{"verdict": "ok"}'
    assert rec[0]["response_format"]["type"] == "json_schema"
    assert rec[1]["response_format"] == {"type": "json_object"}
    assert "gpt-x" in oai._NO_JSON_SCHEMA_MODELS
    err = capsys.readouterr().err
    assert "NOT schema-validated" in err
    assert "route that role via: sdk, cli or deepagents" in err


def test_a_remembered_schema_rejection_is_not_re_sent(monkeypatch):
    rec = []
    oai._NO_JSON_SCHEMA_MODELS.add("gpt-x")

    class _Completions:
        def create(self, **kw):
            rec.append(kw)
            return iter([_Ev("{}", usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    oai.prompt("hi", model="gpt-x", json_schema=_SCHEMA)
    assert rec[0]["response_format"] == {"type": "json_object"}


# stream_options 400-drop, empty choices, content_filter.

def test_prompt_drops_stream_options_on_a_400(monkeypatch, capsys):
    BadRequestError = _fake_oai_excs(monkeypatch)
    calls = {"n": 0}
    rec = []

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            rec.append(dict(kw))
            if calls["n"] == 1:
                raise BadRequestError("unrecognized parameter: stream_options")
            return iter([_Ev("answer", usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    assert oai.prompt("hi", model="gpt-x") == "answer"
    assert "stream_options" in rec[0]
    assert "stream_options" not in rec[1]
    assert "gpt-x" in oai._NO_STREAM_OPTIONS_MODELS
    assert "cost figures for this role will read zero" in capsys.readouterr().err


def test_prompt_raises_guardrail_blocked_on_content_filter(monkeypatch):
    from vvaharness.backends.llm.models import GuardrailBlocked

    class _FiltEv:
        def __init__(self):
            self.choices = [_types.SimpleNamespace(
                delta=_types.SimpleNamespace(content=None, refusal=None),
                finish_reason="content_filter")]
            self.usage = None

    class _Completions:
        def create(self, **kw):
            return iter([_FiltEv()])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    with pytest.raises(GuardrailBlocked) as ei:
        oai.prompt("hi", model="gpt-x", tag="s6 verify")
    # Distinguished from the generic empty-reply gate: a guardrail cannot heal on a retry,
    # and s4/s6 already fail the unit fast on this type instead of burning the ladder.
    assert "content_filter" in str(ei.value)
    assert "s6 verify" in str(ei.value)


# The refusal field is surfaced, not lost.

def test_prompt_surfaces_a_streamed_refusal(monkeypatch):
    class _RefusalEv:
        def __init__(self):
            self.choices = [_types.SimpleNamespace(
                delta=_types.SimpleNamespace(content=None,
                                             refusal="I cannot help with that."),
                finish_reason="stop")]
            self.usage = None

    class _Completions:
        def create(self, **kw):
            return iter([_RefusalEv()])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    from vvaharness.backends.llm.models import ModelRefusal

    with pytest.raises(ModelRefusal) as ei:
        oai.prompt("hi", model="gpt-x", tag="s8 chain")
    assert "refused the request" in str(ei.value)
    assert "I cannot help with that." in str(ei.value)


def test_a_refusal_alongside_content_does_not_mask_the_answer(monkeypatch):
    """Only an EMPTY reply is a refusal outcome; partial refusal prose plus a real answer
    is still an answer, and losing it would be worse than losing the refusal."""
    class _Ev2:
        def __init__(self, content, refusal):
            self.choices = [_types.SimpleNamespace(
                delta=_types.SimpleNamespace(content=content, refusal=refusal),
                finish_reason="stop")]
            self.usage = None

    class _Completions:
        def create(self, **kw):
            return iter([_Ev2("the answer", "partial concern")])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    assert oai.prompt("hi", model="gpt-x") == "the answer"


def test_agentic_guards_an_empty_choices_reply(monkeypatch):
    """A gateway answering 200 with choices: [] used to raise a bare IndexError — no model,
    no stage, nothing to act on."""
    class _Empty:
        choices: list = []
        usage = None

    _seq_oai_client(monkeypatch, [_Empty()])
    with pytest.raises(RuntimeError) as ei:
        oai.agentic("go", model="m", allowed_tools=[], cwd=".", tag="s4 u0")
    msg = str(ei.value)
    assert "no choices" in msg
    assert "s4 u0" in msg


# The configured output ceiling reaches the agentic loop.

def test_agentic_defaults_to_the_shared_agentic_ceiling(monkeypatch):
    from vvaharness.backends.llm.models import AGENTIC_MAX_TOKENS

    rec = _seq_oai_client(monkeypatch, [_ARsp(_AMsg(content="done"))])
    oai.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert rec[0]["max_completion_tokens"] == AGENTIC_MAX_TOKENS


def test_agentic_honours_a_forwarded_max_output_tokens(monkeypatch):
    rec = _seq_oai_client(monkeypatch, [_ARsp(_AMsg(content="done"))])
    oai.agentic("go", model="m", allowed_tools=[], cwd=".", max_output_tokens=64000)
    assert rec[0]["max_completion_tokens"] == 64000


# A clipped agentic reply gets ONE doubled-budget retry; still-truncated
# after that is a typed VVAH-E005, not a success.

def _len_rsp(content=None, tool_calls=None, finish_reason="length"):
    class _Rsp:
        def __init__(self):
            self.choices = [_types.SimpleNamespace(
                message=_AMsg(content=content, tool_calls=tool_calls),
                finish_reason=finish_reason)]
            self.usage = None
    return _Rsp()


def test_agentic_raises_on_a_length_finish_reason(monkeypatch):
    """Still truncated after the one retry -> raises, naming the retry attempt."""
    rec = _seq_oai_client(monkeypatch, [
        _len_rsp("half a verdi"),
        _len_rsp("still half"),
    ])
    with pytest.raises(TruncatedResponseError) as ei:
        oai.agentic("go", model="m", allowed_tools=[], cwd=".", tag="s6 verify")
    assert "output-token budget" in str(ei.value)
    assert "doubled retry" in str(ei.value)
    # Retried once, at double the original 16k default, with the SAME messages.
    assert len(rec) == 2
    assert rec[0]["max_completion_tokens"] == 16000
    assert rec[1]["max_completion_tokens"] == 32000
    assert rec[1]["messages"] == rec[0]["messages"]


def test_agentic_mid_tool_call_truncation_raises_e005(monkeypatch):
    """finish_reason=="length" with a non-empty `tool_calls` list is the SAME
    "cut off mid-tool-call" shape `_check_terminal_finish`'s docstring already
    describes (incomplete/unusable `arguments` JSON) — the main turn loop must
    catch it there too, not only on the tool-less branch. Before the fix this
    fell straight through to the dispatch loop below, which swallows the
    unparseable `arguments` as `{}` (JSONDecodeError) and dispatches a bogus
    call instead of raising VVAH-E005."""
    dispatched = []
    rec = _seq_oai_client(monkeypatch, [
        _len_rsp(content=None, tool_calls=[
            _ATC("t1", "probe", '{"q": "unterminat')], finish_reason="length"),
        _len_rsp(content=None, tool_calls=[
            _ATC("t1", "probe", '{"q": "still unterminat')], finish_reason="length"),
    ])
    with pytest.raises(TruncatedResponseError) as ei:
        oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                   extra_tools=[_probe_anthropic_schema()],
                   extra_dispatch=lambda n, a: (dispatched.append((n, a)) or "R"))
    assert "output-token budget" in str(ei.value)
    assert "doubled retry" in str(ei.value)
    assert not dispatched  # never reached the dispatch loop with the truncated call
    assert len(rec) == 2
    assert rec[0]["max_completion_tokens"] == 16000
    assert rec[1]["max_completion_tokens"] == 32000


def test_agentic_truncation_retries_once_then_succeeds(monkeypatch):
    """The common case this decision exists for: the retry is NOT truncated."""
    rec = _seq_oai_client(monkeypatch, [
        _len_rsp("half a verdi"),
        _ARsp(_AMsg(content="full verdict")),
    ])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert out == "full verdict"
    assert len(rec) == 2
    assert rec[1]["max_completion_tokens"] == 32000


def test_agentic_response_model_truncation_retry_completes_the_forced_tool_call(
        monkeypatch):
    """A forced tool_choice does NOT guarantee finish_reason == tool_calls —
    OpenAI still reports length if the forced call itself is cut off
    mid-generation, with incomplete `arguments` JSON. The retry's job is to
    let the SAME forced call finish; landing on tool_calls there is success,
    not the "unexpectedly requested a tool call" anomaly this guard was
    written for on the (response_model is None) path."""
    from pydantic import BaseModel

    class _Verdict(BaseModel):
        verdict: str

    rec = _seq_oai_client(monkeypatch, [
        _len_rsp("half a v"),
        _ARsp(_AMsg(content=None, tool_calls=[
            _ATC("t1", oai.RESPONSE_MODEL_TOOL_NAME, '{"verdict": "yes"}')])),
    ])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Verdict)
    assert out == _Verdict(verdict="yes").model_dump_json()
    assert len(rec) == 2
    assert rec[1]["max_completion_tokens"] == 32000


def test_agentic_forced_final_response_model_truncation_retry_completes(monkeypatch):
    """Same fix at the forced-final call site (max_turns exhaustion)."""
    from pydantic import BaseModel

    class _Verdict(BaseModel):
        verdict: str

    def tool_turn():
        return _ARsp(_AMsg(tool_calls=[_ATC("t", "probe", "{}")]))
    rec = _seq_oai_client(monkeypatch, [
        tool_turn(),
        _len_rsp("clip"),
        _ARsp(_AMsg(content=None, tool_calls=[
            _ATC("t1", oai.RESPONSE_MODEL_TOOL_NAME, '{"verdict": "final"}')])),
    ])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_anthropic_schema()],
                      extra_dispatch=lambda _n, _a: "R", max_turns=1,
                      response_model=_Verdict)
    assert out == _Verdict(verdict="final").model_dump_json()
    assert len(rec) == 3


def test_agentic_forced_final_retry_with_malformed_submit_json_falls_back_to_prose(
        monkeypatch):
    """The submit tool completing on the retry does not guarantee well-formed
    `arguments` JSON — the doubled-budget retry's own extraction must not let
    a raw JSONDecodeError escape; it defers to the forced-final call site's
    existing fallback (re-check, then prose) instead."""
    from pydantic import BaseModel

    class _Verdict(BaseModel):
        verdict: str

    def tool_turn():
        return _ARsp(_AMsg(tool_calls=[_ATC("t", "probe", "{}")]))
    rec = _seq_oai_client(monkeypatch, [
        tool_turn(),
        _len_rsp("clip"),
        _ARsp(_AMsg(content="fallback prose", tool_calls=[
            _ATC("t1", oai.RESPONSE_MODEL_TOOL_NAME, '{"verdict": ')])),
    ])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      extra_tools=[_probe_anthropic_schema()],
                      extra_dispatch=lambda _n, _a: "R", max_turns=1,
                      response_model=_Verdict)
    assert out == "fallback prose"
    assert len(rec) == 3


def test_agentic_truncation_retry_auth_failure_is_typed(monkeypatch):
    """A credential that expires between the primary send and the retry send
    must still surface as VVAH-E001, not a raw SDK exception no orchestrator
    halt-rule recognizes."""
    from vvaharness.backends.harness.models import AuthenticationError

    _fake_oai_excs(monkeypatch)
    err = oai.openai.APIStatusError("Incorrect API key provided", status_code=401)
    _seq_oai_client(monkeypatch, [_len_rsp("half a v"), err])
    with pytest.raises(AuthenticationError):
        oai.agentic("go", model="m", allowed_tools=[], cwd=".")


def test_agentic_truncation_retry_over_provider_cap_is_typed(monkeypatch):
    """The doubled budget (this route is deliberately uncapped) can exceed
    the provider's own ceiling — mirrors prompt()'s identical conversion of
    this exact 400 shape into a typed E005 rather than a raw BadRequestError."""
    from vvaharness.backends.harness.models import TruncatedResponseError

    BadRequestError = _fake_oai_excs(monkeypatch)
    err = BadRequestError("max_completion_tokens is too large: 128000")
    _seq_oai_client(monkeypatch, [_len_rsp("half a v"), err])
    with pytest.raises(TruncatedResponseError) as ei:
        oai.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert "over its cap" in str(ei.value)


def test_agentic_param_rename_after_a_400_does_not_learn_the_status_code_as_a_cap(monkeypatch):
    """Same regression as prompt()'s: the real SDK's "Error code: 400 - "
    preamble must never be misread as a learned output cap on the agentic
    main-loop's BadRequestError handler either."""
    monkeypatch.setattr(oai, "_LEARNED_OUTPUT_CAP", {})
    BadRequestError = _fake_oai_excs(monkeypatch)
    err = BadRequestError(
        "Error code: 400 - {'error': {'message': \"Unsupported parameter: "
        "'max_tokens' is not supported with this model. Use "
        "'max_completion_tokens' instead.\", 'param': 'max_tokens'}}")
    rec = _seq_oai_client(monkeypatch, [err, _ARsp(_AMsg(content="done"))])
    out = oai.agentic("go", model="gpt-newer-agentic", allowed_tools=[], cwd=".")
    assert out == "done"
    assert "gpt-newer-agentic" not in oai._LEARNED_OUTPUT_CAP
    assert "max_tokens" in rec[1]  # swapped to legacy key, not learned-capped


def test_agentic_main_loop_retry_that_lands_on_a_tool_call_dispatches_it(monkeypatch):
    """No tool_choice is ever forced at the main-loop call site, so a retry of
    a length-truncated turn landing on tool_calls is not an anomaly there —
    the turn loop right below already knows how to dispatch any tool
    (submit tool included, via its own name check), so it must, rather than
    raise and lose the unit."""
    monkeypatch.setattr(oai._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: "file contents")
    rec = _seq_oai_client(monkeypatch, [
        _len_rsp("half a verdi"),
        _ARsp(_AMsg(content=None, tool_calls=[_ATC("t", "Read", "{}")])),
        _ARsp(_AMsg(content="done")),
    ])
    out = oai.agentic("go", model="m", allowed_tools=["Read"], cwd=".")
    assert out == "done"
    assert len(rec) == 3


def test_agentic_forced_final_retry_that_unexpectedly_requests_a_tool_call_raises(
        monkeypatch):
    """Defensive: at the forced-final call site `tools` is dropped entirely
    when response_model is unset, so a doubled-budget retry that asks to call
    a tool anyway has no turn loop left to dispatch it from — must fail
    loudly, not silently drop the call."""
    def tool_turn():
        return _ARsp(_AMsg(tool_calls=[_ATC("t", "probe", "{}")]))
    _seq_oai_client(monkeypatch, [
        tool_turn(),
        _len_rsp("clip"),
        _ARsp(_AMsg(content=None, tool_calls=[_ATC("t2", "Read", "{}")])),
    ])
    with pytest.raises(TruncatedResponseError) as ei:
        oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                   extra_tools=[_probe_anthropic_schema()],
                   extra_dispatch=lambda _n, _a: "R", max_turns=1)
    assert "unexpectedly requested a tool call" in str(ei.value)


def test_agentic_raises_guardrail_blocked_on_content_filter(monkeypatch):
    from vvaharness.backends.llm.models import GuardrailBlocked

    class _Rsp:
        def __init__(self):
            self.choices = [_types.SimpleNamespace(
                message=_types.SimpleNamespace(content=None, tool_calls=None,
                                               refusal="blocked by policy"),
                finish_reason="content_filter")]
            self.usage = None

    _seq_oai_client(monkeypatch, [_Rsp()])
    with pytest.raises(GuardrailBlocked) as ei:
        oai.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert "blocked by policy" in str(ei.value)


def test_agentic_ordinary_stop_still_returns_text(monkeypatch):
    """The happy path must be untouched: a finish_reason of `stop` (or none at all, as a
    lean gateway sends) returns the text exactly as before."""
    rec = _seq_oai_client(monkeypatch, [_ARsp(_AMsg(content="  fine  "))])
    assert oai.agentic("go", model="m", allowed_tools=[], cwd=".") == "fine"
    assert rec


# A mid-scan expired credential is VVAH-E001, not a generic RuntimeError.

def test_agentic_raises_the_typed_auth_error(monkeypatch):
    from vvaharness.backends.harness.models import AuthenticationError

    _fake_oai_excs(monkeypatch)
    err = oai.openai.APIStatusError("incorrect api key provided", status_code=401)
    rec = _seq_oai_client(monkeypatch, [err, err, err, err, err])
    with pytest.raises(AuthenticationError) as ei:
        oai.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert "VVAH-E001" in str(ei.value)
    assert len(rec) == 1, "auth decides first — the transient ladder is not burned"


def test_agentic_transient_is_still_retried(monkeypatch):
    """The auth arm must not swallow the transient arm it sits in front of."""
    _fake_oai_excs(monkeypatch)
    err = oai.openai.APIStatusError("overloaded", status_code=529)
    rec = _seq_oai_client(monkeypatch, [err, _ARsp(_AMsg(content="done"))])
    assert oai.agentic("go", model="m", allowed_tools=[], cwd=".") == "done"
    assert len(rec) == 2


# The httpx client must be built INSIDE the no_proxy scope.

def test_httpx_client_is_constructed_inside_the_no_proxy_scope(monkeypatch):
    """httpx2.Client reads the proxy environment in its OWN __init__
    (`allow_env_proxies` -> `_get_proxy_map`), so building it outside the scope left the
    `no_proxy` + `ca_cert`/`verify_ssl: false` combination with no bypass at all."""
    seen = {}

    class _FakeHttpx:
        def __init__(self, **kw):
            seen["no_proxy_at_httpx"] = os.environ.get("no_proxy")

    class _FakeOpenAI:
        def __init__(self, **kw):
            seen["no_proxy_at_client"] = os.environ.get("no_proxy")

    monkeypatch.setattr(oai, "openai", _types.SimpleNamespace(
        DefaultHttpxClient=_FakeHttpx, OpenAI=_FakeOpenAI))
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    oai._cfg["verify_ssl"] = False
    oai._cfg["no_proxy"] = "gw.internal"
    oai._get_client()
    assert seen["no_proxy_at_httpx"] == "gw.internal"
    assert seen["no_proxy_at_client"] == "gw.internal"
    # And no permanent global mutation.
    assert "no_proxy" not in os.environ


def test_get_client_uses_the_sdk_default_max_retries(monkeypatch):
    """Decided once for both self-transport routes: the client keeps the
    library default and the wrapper ladder (the only layer that can see a transient
    reported inside an HTTP 200 body) stays."""
    seen = {}

    class _FakeOpenAI:
        def __init__(self, **kw):
            seen.update(kw)

    monkeypatch.setattr(oai, "openai", _types.SimpleNamespace(
        DefaultHttpxClient=object, OpenAI=_FakeOpenAI))
    oai._get_client()
    assert seen["max_retries"] == 2


def test_the_urllib3_warning_filter_is_gone():
    """The filter targeted urllib3 while both clients are httpx-backed, so it
    muted nothing and implied the wrong HTTP stack."""
    import sys

    from vvaharness.backends.llm import sdk as _sdk

    for mod in (oai, _sdk):
        # Not a source grep: both files now CARRY a comment explaining the deletion.
        # What matters is that neither module binds urllib3 or installs a filter.
        assert not hasattr(mod, "urllib3"), mod.__name__
    # And neither import pulls urllib3 in as a side effect of being loaded.
    assert "urllib3" not in getattr(oai, "__dict__", {})
    assert sys.modules.get("vvaharness.backends.llm.openai") is oai


# Strict mode: `strict` is not a flag that can be applied to any schema.

def test_strict_ready_accepts_a_qualifying_schema():
    assert oai._strict_ready(_SCHEMA) is True


@pytest.mark.parametrize("schema", [
    # No additionalProperties at all — what pydantic emits by default.
    {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]},
    # additionalProperties present but permissive.
    {"type": "object", "properties": {"a": {"type": "string"}},
     "required": ["a"], "additionalProperties": True},
    # A defaulted field is absent from `required`, which strict mode rejects.
    {"type": "object",
     "properties": {"a": {"type": "string"}, "b": {"type": "boolean"}},
     "required": ["a"], "additionalProperties": False},
])
def test_strict_ready_rejects_the_shapes_openai_400s_on(schema):
    assert oai._strict_ready(schema) is False


def test_strict_ready_walks_nested_defs_and_items():
    """A qualifying top level with a non-qualifying $def is still not strict-ready."""
    nested = {
        "type": "object", "additionalProperties": False,
        "properties": {"rows": {"type": "array",
                                "items": {"$ref": "#/$defs/Row"}}},
        "required": ["rows"],
        "$defs": {"Row": {"type": "object",
                          "properties": {"i": {"type": "integer"}},
                          "required": ["i"]}},
    }
    assert oai._strict_ready(nested) is False
    nested["$defs"]["Row"]["additionalProperties"] = False
    assert oai._strict_ready(nested) is True


def test_a_real_shipped_response_model_is_not_strict_ready():
    """The evidence behind the predicate: pydantic's default output does NOT qualify, so
    sending strict: true unconditionally would 400 on exactly the structured-output stages."""
    from vvaharness.backends.llm.models import plain_json_schema
    from vvaharness.pipeline.stages.s6.outcomes import VerificationOutcomes

    assert oai._strict_ready(plain_json_schema(VerificationOutcomes)) is False


def test_a_non_strict_ready_schema_is_still_sent_with_strict_false(monkeypatch, capsys):
    """The schema must still travel: guidance the model receives beats a discarded schema."""
    rec = []
    loose = {"type": "object", "properties": {"a": {"type": "string"}},
             "required": ["a"]}

    class _Completions:
        def create(self, **kw):
            rec.append(kw)
            return iter([_Ev('{"a": "x"}', usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    oai.prompt("hi", model="gpt-x", json_schema=loose, tag="s7 dedup")
    rf = rec[0]["response_format"]
    assert rf["type"] == "json_schema"
    assert rf["json_schema"]["schema"] is loose
    assert rf["json_schema"]["strict"] is False
    err = capsys.readouterr().err
    assert "does not ENFORCE it" in err
    assert 'extra="forbid"' in err


def test_non_strict_schema_warns_once_per_stage_not_per_unit_tag(monkeypatch, capsys):
    monkeypatch.setattr(oai, "_WARNED_DROPS", set(), raising=False)
    loose = {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]}

    class _Completions:
        def create(self, **kw):
            return iter([_Ev('{"a": "x"}', usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    for tag in ("s4 u1 json-repair", "s4 u2 replay"):
        oai.prompt("hi", model="gpt-x", json_schema=loose, tag=tag)
    err = capsys.readouterr().err
    assert err.count("does not ENFORCE it") == 1
    assert "s4's response schema" in err
    oai.prompt("hi", model="gpt-x", json_schema=loose, tag="s7 dedup")
    assert capsys.readouterr().err.count("does not ENFORCE it") == 1
    assert tag_stage(" ") == ""


def test_a_strict_ready_schema_is_sent_strict_and_silently(monkeypatch, capsys):
    rec = []

    class _Completions:
        def create(self, **kw):
            rec.append(kw)
            return iter([_Ev('{"verdict": "ok"}', usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    oai.prompt("hi", model="gpt-x", json_schema=_SCHEMA, tag="s7 dedup")
    assert rec[0]["response_format"]["json_schema"]["strict"] is True
    assert "does not ENFORCE it" not in capsys.readouterr().err


# ── agentic structured output: the submit-tool seam ──────────────────────────
# Regression cover for a route-only quality gap: `openai.agentic` had no schema
# parameter at all, so the stages excluded it from `_STRUCTURED_VIAS` and asked
# for none, so S4 units on this route returned prose that failed to parse.

class _Outcome(BaseModel):
    verdict: str
    score: int = 0


def _submit_tc(tid, payload):
    return _ATC(tid, oai.RESPONSE_MODEL_TOOL_NAME, _json.dumps(payload))


def test_agentic_advertises_the_response_model_tool(monkeypatch):
    # Two turns scripted: a submit on the first, so the prose re-ask never runs.
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", {"verdict": "v"})])),
    ])
    oai.agentic("go", model="m", allowed_tools=[], cwd=".", response_model=_Outcome)
    names = [t["function"]["name"] for t in rec[0]["tools"]]
    assert oai.RESPONSE_MODEL_TOOL_NAME in names
    schema = next(t["function"]["parameters"] for t in rec[0]["tools"]
                  if t["function"]["name"] == oai.RESPONSE_MODEL_TOOL_NAME)
    assert "verdict" in schema["properties"]


def test_agentic_effort_is_translated_to_reasoning_effort(monkeypatch):
    """`agentic()` takes `effort`, so a profile's `step*.effort: high` on `via: openai`
    is applied, not silently dropped."""
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(content="done")),
    ])
    oai.agentic("go", model="m", allowed_tools=[], cwd=".", effort="high")
    assert rec[0]["reasoning_effort"] == "high"


def test_agentic_without_effort_omits_reasoning_effort(monkeypatch):
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(content="done")),
    ])
    oai.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert "reasoning_effort" not in rec[0]


def test_agentic_returns_the_validated_submit_payload(monkeypatch):
    _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", {"verdict": "yes", "score": 3})])),
    ])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Outcome)
    # Canonical JSON for the model, not the raw arguments string.
    assert _json.loads(out) == {"verdict": "yes", "score": 3}


def test_agentic_submit_counts_a_clamped_confidence_once(monkeypatch):
    """The S6 DTO's confidence clamp runs inside `response_model.model_validate`
    on this route (json_schema is sent strict:false, so pydantic is the only
    bound). One accepted submit at 95 must count exactly one clamp event, and
    the stage's re-parse of the post-clamp dump must not count a second."""
    from vvaharness.pipeline.stages.s6.outcomes import (
        VerificationOutcomes,
        split_batch_reply,
    )

    payload = {"outcomes": [{"finding_id": "f0", "verdict": "TRUE_POSITIVE",
                             "confidence": 95, "reason": "r"}]}
    _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", payload)])),
    ])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=VerificationOutcomes)
    assert _json.loads(out)["outcomes"][0]["confidence"] == 10
    assert COUNTERS.get("s6_confidence_clamped") == 1
    assert split_batch_reply(out, ["f0"])["f0"].confidence == 10
    assert COUNTERS.get("s6_confidence_clamped") == 1


def test_agentic_submit_validation_failure_is_reasked_bounded_then_gives_up(
    monkeypatch,
):
    """A malformed submit (missing the required `verdict` field) is handed
    back and re-asked, but the ladder is bounded by STRUCTURED_REASK_MAX
    independently of the turn budget -- it must not silently lose the unit to
    an unbounded ping-pong, but also must not spend the WHOLE turn budget
    (turns_cap here is far larger than STRUCTURED_REASK_MAX) on a submit that
    keeps failing the same way."""
    from vvaharness.util.counters import COUNTERS

    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", {"score": 1})])),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s2", {"score": 2})])),
    ])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Outcome)

    assert len(rec) == oai.STRUCTURED_REASK_MAX
    # Gave up rather than hanging or raising: the raw (invalid) submit is
    # handed back for the stage's own parser/repair, exactly like the
    # existing prose fallback.
    assert _json.loads(out) == {"score": 2}
    assert COUNTERS.snapshot().get("llm_structured_submit_rejected", 0) == \
        oai.STRUCTURED_REASK_MAX
    # The FIRST rejection was handed back as a tool result asking the model
    # to fix and resubmit -- observable on the second create() call.
    tool_msgs = _tool_msgs(rec[1])
    assert any("Rejected" in m.get("content", "") for m in tool_msgs)


def test_agentic_submit_reask_give_up_logs_a_recovered_errlog_row(monkeypatch):
    """The give-up must leave a recovered diagnostic behind, with the rejected
    pydantic detail redacted -- not just the raw submit returned to the caller."""
    secret = "ghp_" + "a" * 36
    _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", {"score": secret})])),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s2", {"score": secret})])),
    ])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Outcome, tag="s6 verify")
    assert _json.loads(out) == {"score": secret}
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

    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("t1", "probe", _json.dumps({"q": "x"}))])),
        _ARsp(_AMsg(content="never reached")),
    ])

    def fake_monotonic():
        return 1000.0 if rec else 0.0

    monkeypatch.setattr(oai.time, "monotonic", fake_monotonic)

    with pytest.raises(CallTimeoutError):
        oai.agentic("go", model="m", allowed_tools=[], cwd=".", timeout=1, effort="high",
                   extra_tools=[_probe_anthropic_schema()], extra_dispatch=lambda n, a: "ok")
    assert len(rec) == 1
    assert COUNTERS.snapshot().get("llm_call_timeouts", 0) == 1


def test_agentic_submit_guard_holds_a_valid_submit_then_relents(monkeypatch):
    """`submit_guard` (fed by the caller's EvidenceGate via
    `tool_adapter.ToolStack.submit_guard`) can reject a STRUCTURALLY VALID submit when
    the session never consulted a required tool — handed back as a tool result and
    re-asked, exactly like the validation-error rejection above, independently of it."""
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", {"verdict": "sql-injection"})])),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s2", {"verdict": "sql-injection"})])),
    ])
    holds = []

    def _guard(response=None):
        holds.append(1)
        return "HOLD: call a graph tool first" if len(holds) == 1 else None

    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Outcome, submit_guard=_guard)

    assert len(rec) == 2
    assert _json.loads(out) == {"verdict": "sql-injection", "score": 0}
    tool_msgs = _tool_msgs(rec[1])
    assert any("HOLD" in m.get("content", "") for m in tool_msgs)


def test_submit_reask_console_lines_name_the_unit_tag(monkeypatch, capsys):
    _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", {"score": "not-an-int"})])),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s2", {"verdict": "fixed"})])),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s3", {"verdict": "fixed"})])),
    ])
    holds = []

    def _guard(response=None):
        holds.append(1)
        return "HOLD" if len(holds) == 1 else None

    oai.agentic("go", model="m", allowed_tools=[], cwd=".", response_model=_Outcome,
                submit_guard=_guard, tag="s6 f-7")

    lines = capsys.readouterr().err.splitlines()
    for text in ("rejected (ValidationError)", "evidence-gated", "agentic done"):
        assert next(ln for ln in lines if text in ln).rstrip().endswith("[s6 f-7]")


def test_agentic_can_read_before_it_submits(monkeypatch):
    """The whole reason this is a tool and not a response_format."""
    monkeypatch.setattr(oai._localtools, "execute",
                        lambda name, args, *, cwd, dirs=None: "FILEBODY")
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("t1", "Read", _json.dumps({"path": "a.py"}))])),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", {"verdict": "after-read"})])),
    ])
    out = oai.agentic("go", model="m", allowed_tools=["Read"], cwd="/repo",
                      response_model=_Outcome)
    assert _json.loads(out)["verdict"] == "after-read"
    assert _tool_msgs(rec[1])[0]["content"] == "FILEBODY"


def test_agentic_reasks_once_when_the_model_answers_in_prose(monkeypatch, capsys):
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(content="I think it is vulnerable.")),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", {"verdict": "nudged"})])),
    ])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Outcome)
    assert _json.loads(out)["verdict"] == "nudged"
    # Scan for the re-ask rather than indexing: the fake records the SAME live
    # `messages` list every turn, so it keeps growing after the call is captured.
    nudges = [m for m in rec[1]["messages"]
              if m.get("role") == "user"
              and oai.RESPONSE_MODEL_TOOL_NAME in (m.get("content") or "")]
    assert len(nudges) == 1
    assert nudges[0]["content"] == oai.STRUCTURED_PROSE_REASK   # shared text, moved not copied
    assert "asking once more" in capsys.readouterr().err


def test_agentic_prose_is_still_returned_if_the_reask_fails(monkeypatch):
    """Never worse than before: a model that cannot comply still yields its text."""
    _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(content="first prose")),
        _ARsp(_AMsg(content="second prose")),
    ])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Outcome)
    assert out == "second prose"


def test_agentic_hands_back_a_validation_error_and_reasks(monkeypatch, capsys):
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", {"score": "not-an-int"})])),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s2", {"verdict": "fixed"})])),
    ])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".",
                      response_model=_Outcome)
    assert _json.loads(out)["verdict"] == "fixed"
    assert "Rejected:" in _tool_msgs(rec[1])[0]["content"]
    assert "rejected" in capsys.readouterr().err


def test_forced_final_keeps_and_requires_the_submit_tool(monkeypatch):
    """Out of turns is exactly when a prose reply used to lose the unit."""
    def tool_turn():
        return _ARsp(_AMsg(tool_calls=[_ATC("t", "Read", "{}")]))
    monkeypatch.setattr(oai._localtools, "execute", lambda n, a, *, cwd, dirs=None: "X")
    rec = _seq_oai_client(monkeypatch, [
        tool_turn(),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", {"verdict": "at-budget"})])),
    ])
    out = oai.agentic("go", model="m", allowed_tools=["Read"], cwd=".",
                      response_model=_Outcome, max_turns=1)
    assert _json.loads(out)["verdict"] == "at-budget"
    forced = rec[-1]
    assert [t["function"]["name"] for t in forced["tools"]] == [
        oai.RESPONSE_MODEL_TOOL_NAME]
    assert forced["tool_choice"]["function"]["name"] == oai.RESPONSE_MODEL_TOOL_NAME


def test_without_a_response_model_nothing_changes(monkeypatch):
    """The seam is opt-in: no response_model, no extra tool, no tool_choice."""
    rec = _seq_oai_client(monkeypatch, [_ARsp(_AMsg(content="plain"))])
    out = oai.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert out == "plain"
    assert oai.RESPONSE_MODEL_TOOL_NAME not in [
        t["function"]["name"] for t in rec[0].get("tools", [])]
    assert "tool_choice" not in rec[0]


def test_sdk_and_openai_share_one_submit_tool_definition():
    """A stage keys on the tool NAME, so the two routes must not drift."""
    from vvaharness.backends.llm import sdk as _sdk
    from vvaharness.backends.llm.models import (
        RESPONSE_MODEL_TOOL_NAME,
        response_model_tool,
    )
    assert _sdk._RESPONSE_MODEL_TOOL_NAME == RESPONSE_MODEL_TOOL_NAME
    assert oai.RESPONSE_MODEL_TOOL_NAME == RESPONSE_MODEL_TOOL_NAME
    assert response_model_tool(_Outcome)["name"] == RESPONSE_MODEL_TOOL_NAME


# `prompt()` honours a per-call `effort` through the SAME effort mapping as
# `agentic()` (`reasoning_effort`), with the same remember-and-degrade 400 arm.

def _recording_prompt_client(monkeypatch, *, fail_first=None):
    rec = []

    class _Completions:
        def create(self, **kw):
            rec.append(dict(kw))
            if fail_first is not None and len(rec) == 1:
                raise fail_first
            return iter([_Ev("answer", usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    return rec


def test_prompt_effort_is_translated_to_reasoning_effort(monkeypatch):
    rec = _recording_prompt_client(monkeypatch)
    oai.prompt("hi", model="gpt-x", effort="xhigh")
    assert rec[0]["reasoning_effort"] == "xhigh"


def test_prompt_without_effort_omits_reasoning_effort(monkeypatch):
    rec = _recording_prompt_client(monkeypatch)
    oai.prompt("hi", model="gpt-x")
    assert "reasoning_effort" not in rec[0]


def test_prompt_drops_a_rejected_reasoning_effort_and_remembers(monkeypatch):
    """A body naming no value and no value list rejects the field itself; drop it at once."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    rec = _recording_prompt_client(
        monkeypatch,
        fail_first=BadRequestError("Unrecognized request argument: reasoning_effort"))
    assert oai.prompt("hi", model="gpt-x", effort="high") == "answer"
    assert rec[0]["reasoning_effort"] == "high"
    assert "reasoning_effort" not in rec[1]
    assert "gpt-x" in EFFORT_REJECTIONS.field


# A gateway rejects a request PARAMETER with HTTP 422 as well as 400. The SDK maps 422 to
# UnprocessableEntityError, a sibling of BadRequestError, so a class-based `except` on the 400
# class alone let every drop-and-remember branch fall through to the terminal APIStatusError arm.

def test_param_rejection_statuses_match_the_sdk_classes():
    """The shared status set IS the SDK's two parameter-rejection classes, and nothing else."""
    import openai as real_openai

    from vvaharness.backends.llm.models import PARAM_REJECTION_STATUS, RETRYABLE_STATUS

    assert {real_openai.BadRequestError.status_code,
            real_openai.UnprocessableEntityError.status_code} == set(PARAM_REJECTION_STATUS)
    assert issubclass(real_openai.UnprocessableEntityError, real_openai.APIStatusError)
    assert not issubclass(real_openai.UnprocessableEntityError, real_openai.BadRequestError)
    assert PARAM_REJECTION_STATUS.isdisjoint(RETRYABLE_STATUS)
    assert PARAM_REJECTION_STATUS.isdisjoint({401, 403, 404})


def test_prompt_drops_a_rejected_reasoning_effort_on_a_422_and_remembers(monkeypatch):
    """"invalid" matches the tier class: the 422 steps the ladder from max to high."""
    _fake_oai_excs(monkeypatch)
    rec = _recording_prompt_client(
        monkeypatch,
        fail_first=oai.openai.UnprocessableEntityError(
            "Error code: 422 - invalid enum value for reasoning_effort"))
    assert oai.prompt("hi", model="gpt-x", effort="max") == "answer"
    assert rec[0]["reasoning_effort"] == "max"
    assert rec[1]["reasoning_effort"] == "high"
    assert ("gpt-x", "max") in EFFORT_REJECTIONS.tiers


def test_agentic_drops_a_rejected_reasoning_effort_on_a_422_and_remembers(monkeypatch):
    """Same tier body on the agentic arm: the ladder steps from high to low."""
    _fake_oai_excs(monkeypatch)
    err = oai.openai.UnprocessableEntityError(
        "Error code: 422 - invalid enum value for reasoning_effort")
    rec = _seq_oai_client(monkeypatch, [err, _ARsp(_AMsg(content="done"))])
    assert oai.agentic("go", model="m", allowed_tools=[], cwd=".", effort="high") == "done"
    assert rec[0]["reasoning_effort"] == "high"
    assert rec[1]["reasoning_effort"] == "low"
    assert ("m", "high") in EFFORT_REJECTIONS.tiers


def test_prompt_still_sends_reasoning_effort_after_an_agentic_tools_rejection(monkeypatch):
    """An endpoint that rejects effort only alongside tools keeps it on tool-less prompt().

    The tools-conflict remedy moves tool turns to Responses (Responses is allowed by default);
    the model is still recorded in `tools_off`, but that only forces 'none' on CHAT tool turns —
    prompt() never carries tools, so it is unaffected either way.
    """
    _fake_oai_excs(monkeypatch)
    err = oai.openai.BadRequestError(
        "Function tools with reasoning_effort are not supported for this model")
    _seq_oai_client(monkeypatch, [err], responses_api=[_RRsp("done")])
    assert oai.agentic("go", model="m", allowed_tools=["Read"], cwd=".", effort="high") == "done"
    assert "m" in EFFORT_REJECTIONS.tools_off
    rec = _recording_prompt_client(monkeypatch)
    oai.prompt("hi", model="m", effort="high")
    assert rec[0].get("reasoning_effort") == "high"


#: Two real gateway bodies that must step down the ladder, not drop the field at once.
# A body with no value list steps the blunt ladder (max -> high); one WITH a list (here
# none/low/medium/high/xhigh, rejecting 'max') steps to the HIGHEST listed value below the
# sent tier instead (max -> xhigh, not the ladder's 'high') -- see step_down().
_OBSERVED_TIER_BODIES = [
    (GATEWAY_EFFORT_REJECTIONS["bare invalid reasoning effort phrase"][1], "high"),
    (GATEWAY_EFFORT_REJECTIONS["unsupported value with a value list"][1], "xhigh"),
]


@pytest.mark.parametrize("body, next_tier", _OBSERVED_TIER_BODIES)
def test_prompt_steps_down_the_ladder_on_observed_tier_bodies(monkeypatch, body, next_tier):
    """A tier rejection gets one resend at the next ladder rung, not a RuntimeError."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    rec = _recording_prompt_client(monkeypatch, fail_first=BadRequestError(body))
    assert oai.prompt("hi", model="gpt-x", effort="max") == "answer"
    assert rec[1]["reasoning_effort"] == next_tier
    assert ("gpt-x", "max") in EFFORT_REJECTIONS.tiers


@pytest.mark.parametrize("body, next_tier", _OBSERVED_TIER_BODIES)
def test_agentic_steps_down_the_ladder_on_observed_tier_bodies(monkeypatch, body, next_tier):
    """Same two real gateway bodies on the agentic arm."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    rec = _seq_oai_client(monkeypatch, [BadRequestError(body), _ARsp(_AMsg(content="done"))])
    assert oai.agentic("go", model="gpt-x", allowed_tools=[], cwd=".", effort="max") == "done"
    assert rec[1]["reasoning_effort"] == next_tier
    assert ("gpt-x", "max") in EFFORT_REJECTIONS.tiers


@pytest.mark.parametrize("sends", [
    ["max", "high", "low"],
    ["max", "high", "low", None],
])
def test_prompt_walks_the_whole_ladder_then_drops_the_field(monkeypatch, sends):
    """A model that rejects every tier in turn walks max -> high -> low, then no field at all."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    rejected_tiers = [t for t in sends[:-1] if t is not None] if sends[-1] is None else sends[:-1]
    failures = iter(
        BadRequestError(f"invalid value for reasoning_effort: {t!r}") for t in rejected_tiers)
    rec: list = []

    class _Completions:
        def create(self, **kw):
            rec.append(dict(kw))
            exc = next(failures, None)
            if exc is not None:
                raise exc
            return iter([_Ev("answer", usage=None)])

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    assert oai.prompt("hi", model="gpt-x", effort="max") == "answer"
    assert [r.get("reasoning_effort") for r in rec] == sends


def test_prompt_drops_the_field_at_once_on_a_field_rejection(monkeypatch):
    """A field-unsupported body drops reasoning_effort immediately; the ladder never engages."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    body = GATEWAY_EFFORT_REJECTIONS["unknown parameter spelling"][1]
    rec = _recording_prompt_client(monkeypatch, fail_first=BadRequestError(body))
    assert oai.prompt("hi", model="gpt-x", effort="high") == "answer"
    assert len(rec) == 2
    assert "reasoning_effort" not in rec[1]
    assert "gpt-x" in EFFORT_REJECTIONS.field


@pytest.mark.parametrize("name", list(GATEWAY_EFFORT_REJECTIONS))
def test_classify_effort_rejection_matches_the_fixture_class(monkeypatch, name):
    """classify_effort_rejection() sorts every fixture body into its recorded class."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    expected, body = GATEWAY_EFFORT_REJECTIONS[name]
    assert classify_effort_rejection(BadRequestError(body)) == expected


@pytest.mark.parametrize("effort", [None, "max"])
def test_agentic_moves_tool_turns_to_responses_on_a_tools_conflict(monkeypatch, effort):
    """A Chat tools-conflict moves this model's tool turns to Responses (allowed by default).

    Native reasoning is KEPT: the Responses resend carries the SAME effort tier, never 'none'.
    """
    BadRequestError = _fake_oai_excs(monkeypatch)
    err = BadRequestError(
        GATEWAY_EFFORT_REJECTIONS["function tools conflict with reasoning_effort"][1])
    rec = _seq_oai_client(monkeypatch, [err], responses_api=[_RRsp("done")])
    assert oai.agentic(
        "go", model="model-a", allowed_tools=["Read"], cwd=".", effort=effort) == "done"
    assert COUNTERS.get("llm_effort_tools_off") == 1
    assert "model-a" in EFFORT_REJECTIONS.tools_off
    assert "model-a" in TRANSPORT_MEMORY.responses_proven
    assert COUNTERS.get("openai_responses_api_calls") == 1
    # The first (Chat, rejected) send and the Responses resend carry the SAME tier, never 'none'.
    first_tier = rec[0].get("reasoning_effort")
    assert rec[1].get("reasoning", {}).get("effort") == first_tier
    assert rec[1].get("reasoning", {}).get("effort") != "none"
    assert "input" in rec[1] and "messages" not in rec[1]


def test_agentic_forces_none_when_responses_is_not_allowed(monkeypatch):
    """`use_responses_api: false` keeps today's remedy: force 'none' and stay on Chat."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    err = BadRequestError(
        GATEWAY_EFFORT_REJECTIONS["function tools conflict with reasoning_effort"][1])
    rec = _seq_oai_client(monkeypatch, [err, _ARsp(_AMsg(content="done"))])
    assert oai.agentic("go", model="model-a", allowed_tools=["Read"], cwd=".", effort="max",
                       use_responses_api=False) == "done"
    assert rec[1]["reasoning_effort"] == "none"
    assert COUNTERS.get("llm_effort_tools_off") == 1
    assert "model-a" in EFFORT_REJECTIONS.tools_off
    assert "model-a" not in TRANSPORT_MEMORY.responses_proven


def test_agentic_fails_fast_when_the_forced_none_remedy_also_conflicts(monkeypatch):
    """The forced 'none' is itself rejected: the remedy has failed, so this stops at 2 sends,
    never cycling between 'none' and a lower tier (and never flipping transport, since
    Responses is explicitly disallowed here)."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    failure_names = ["function tools conflict with reasoning_effort",
                     "none rejected with a value list"] * 3
    excs = [BadRequestError(GATEWAY_EFFORT_REJECTIONS[name][1]) for name in failure_names]
    rec = _seq_oai_client(monkeypatch, [*excs, _ARsp(_AMsg(content="done"))])
    with pytest.raises(RuntimeError, match="deepagents"):
        oai.agentic("go", model="model-a", allowed_tools=["Read"], cwd=".", effort=None,
                   use_responses_api=False)
    assert len(rec) == 2
    assert COUNTERS.get("llm_effort_tools_off") == 1


def test_agentic_fails_fast_on_a_tier_rejection_with_nothing_ever_sent(monkeypatch):
    """A tier-classified rejection with no reasoning_effort ever sent is not actionable: the
    call must fail fast, never resend the identical, un-mutated request forever."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    body = GATEWAY_EFFORT_REJECTIONS["bare invalid reasoning effort phrase"][1]
    rec = _seq_oai_client(monkeypatch, [BadRequestError(body)])
    with pytest.raises(RuntimeError):
        oai.agentic("go", model="model-g", allowed_tools=["Read"], cwd=".", effort=None)
    assert len(rec) == 1


@pytest.mark.parametrize("expect_success", [True, False])
def test_agentic_steps_the_tier_down_after_a_persistent_server_error(monkeypatch, expect_success):
    """A generic server error (no 400 body to classify) steps the ladder for the session; only
    a second recovery at the same tier retires the tier for the run."""
    monkeypatch.setattr(oai, "AGENTIC_TRANSIENT_RETRIES", 0)
    _fake_oai_excs(monkeypatch)
    server_error = oai.openai.APIStatusError("server error", status_code=500)
    if expect_success:
        done = _ARsp(_AMsg(content="done"))
        rec = _seq_oai_client(monkeypatch, [server_error, done, server_error, done])
        assert oai.agentic("go", model="m", allowed_tools=[], cwd=".", effort="max") == "done"
        assert rec[1]["reasoning_effort"] == "high"
        assert ("m", "max") not in EFFORT_REJECTIONS.tiers
        assert oai.agentic("go", model="m", allowed_tools=[], cwd=".", effort="max") == "done"
        assert rec[3]["reasoning_effort"] == "high"
        assert ("m", "max") in EFFORT_REJECTIONS.tiers
        assert COUNTERS.get("llm_effort_tier_stepped_down_on_server_error") == 2
        assert len(rec) == 4
    else:
        rec = _seq_oai_client(monkeypatch, [server_error, server_error])
        with pytest.raises(RuntimeError):
            oai.agentic("go", model="m", allowed_tools=[], cwd=".", effort="max")
        assert ("m", "max") not in EFFORT_REJECTIONS.tiers
        assert COUNTERS.get("llm_effort_tier_stepped_down_on_server_error") == 0
        assert len(rec) == 2


def test_tools_off_exhaustion_does_not_apply_to_a_responses_turn(monkeypatch):
    """A model forced to 'none' by a PAST Chat-side tools-conflict must not have that history
    exhaust an unrelated rejection on a Responses turn: Responses never conflicts tools with
    effort, so the fail-fast is gated on the Chat transport, not bare tools_off membership."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    EFFORT_REJECTIONS.tools_off.add("model-i")
    err = BadRequestError(
        GATEWAY_EFFORT_REJECTIONS["function tools conflict with reasoning_effort"][1])
    rec = _seq_oai_client(monkeypatch, [], responses_api=[err, _RRsp("done")])
    assert oai.agentic("go", model="model-i", allowed_tools=["Read"], cwd=".", effort="max",
                       use_responses_api=True) == "done"
    assert len(rec) == 2
    assert rec[1]["reasoning"]["effort"] == "high"


def test_agentic_fails_fast_on_a_tls_failure(monkeypatch):
    """A TLS failure on a turn cannot heal: VVAH-E002 at once, never the transient ladder."""
    from vvaharness.backends.harness.models import ProxyError

    monkeypatch.setattr(oai.time, "sleep", lambda *_a: None)
    _fake_oai_excs(monkeypatch)
    err = oai.openai.APIConnectionError("Connection error.")
    err.__cause__ = Exception("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
    rec = _seq_oai_client(monkeypatch, [err])
    with pytest.raises(ProxyError):
        oai.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert len(rec) == 1


def test_server_error_probe_remembers_the_tier_per_transport(monkeypatch):
    """A tier retired by a persistent server error on Responses must not also retire it on
    Chat: the probe claim and the resulting record must key by (model, tier, transport), not
    a bare (model, tier) shared across both legs."""
    monkeypatch.setattr(oai, "AGENTIC_TRANSIENT_RETRIES", 0)
    _fake_oai_excs(monkeypatch)
    TRANSPORT_MEMORY.responses_proven.add("model-h")
    first = oai.openai.APIStatusError("server error", status_code=500)
    rec = _seq_oai_client(monkeypatch, [], responses_api=[first, _RRsp("done")] * 2)
    for _ in range(2):
        assert oai.agentic("go", model="model-h", allowed_tools=[], cwd=".", effort="max",
                           use_responses_api=True) == "done"
    assert len(rec) == 4
    assert ("model-h", "max", "responses") in EFFORT_REJECTIONS.tiers
    assert ("model-h", "max") not in EFFORT_REJECTIONS.tiers


def test_agentic_does_not_probe_a_persistent_rate_limit(monkeypatch):
    """429 is a rate limit, not a server fault: no probe, no tier is retired for it."""
    monkeypatch.setattr(oai, "AGENTIC_TRANSIENT_RETRIES", 0)
    _fake_oai_excs(monkeypatch)
    rec = _seq_oai_client(
        monkeypatch, [oai.openai.APIStatusError("rate limited", status_code=429)])
    with pytest.raises(RuntimeError):
        oai.agentic("go", model="m", allowed_tools=[], cwd=".", effort="max")
    assert ("m", "max") not in EFFORT_REJECTIONS.tiers
    assert COUNTERS.get("llm_effort_tier_stepped_down_on_server_error") == 0
    assert len(rec) == 1


def test_prompt_does_not_probe_a_persistent_rate_limit(monkeypatch):
    """Same gate on the prompt() arm: a 429 that exhausts the transient retries never probes."""
    _fake_oai_excs(monkeypatch)
    monkeypatch.setattr(oai.time, "sleep", lambda *_a: None)
    calls = {"n": 0}

    class _Completions:
        def create(self, **kw):
            calls["n"] += 1
            raise oai.openai.APIStatusError("rate limited", status_code=429)

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    with pytest.raises(RuntimeError):
        oai.prompt("hi", model="gpt-x", effort="max")
    assert ("gpt-x", "max") not in EFFORT_REJECTIONS.tiers
    assert calls["n"] == 3  # the transient-retry budget only; no extra probe send


def _tool_message(rec, tool_call_id):
    return next(m for m in rec[-1]["messages"]
                if m.get("role") == "tool" and m.get("tool_call_id") == tool_call_id)


def test_invalid_tool_argument_json_is_not_executed(monkeypatch):
    monkeypatch.setattr(oai._localtools, "execute",
                        lambda *a, **k: pytest.fail("a tool with unparseable arguments ran"))
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("t1", "Read", '{"file_path": "x"')])),
        _ARsp(_AMsg(content="done")),
    ])
    assert oai.agentic("go", model="m", allowed_tools=["Read"], cwd=".") == "done"
    assert _tool_message(rec, "t1")["content"] == "ERROR: tool arguments were not valid JSON"


def test_invalid_tool_call_arguments_are_not_replayed_in_the_next_request(monkeypatch):
    """The gateway rejects a replayed invalid arguments string; the bound assistant
    turn must carry "{}" on the request that follows, not the original string."""
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("t1", "Read", '{"file_path": "x"')])),
        _ARsp(_AMsg(content="done")),
    ])
    assert oai.agentic("go", model="m", allowed_tools=["Read"], cwd=".") == "done"
    assistant_msgs = [m for m in rec[1]["messages"]
                      if m.get("role") == "assistant" and m.get("tool_calls")]
    assert assistant_msgs[0]["tool_calls"][0]["function"]["arguments"] == "{}"


def test_invalid_tool_argument_json_log_line_redacts_the_emitted_tool_name(monkeypatch, capsys):
    secret = "ghp_" + "a" * 36
    _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("t1", secret, '{"file_path": "x"')])),
        _ARsp(_AMsg(content="done")),
    ])
    assert oai.agentic("go", model="m", allowed_tools=["Read"], cwd=".") == "done"
    err = capsys.readouterr().err
    assert "not valid JSON" in err and secret not in err


def test_agentic_never_executes_a_tool_it_did_not_advertise(monkeypatch):
    """A localtool the caller did not grant never runs, whatever name the model emits."""
    monkeypatch.setattr(oai._localtools, "execute",
                        lambda *a, **k: pytest.fail("an unadvertised tool ran"))
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("t1", "Glob", '{"pattern": "*"}')])),
        _ARsp(_AMsg(content="done")),
    ])
    assert oai.agentic("go", model="m", allowed_tools=["Read"], cwd=".") == "done"
    assert _tool_message(rec, "t1")["content"].startswith("ERROR: tool 'Glob'")


def test_agentic_truncation_retry_over_provider_cap_is_typed_on_a_422(monkeypatch):
    _fake_oai_excs(monkeypatch)
    err = oai.openai.UnprocessableEntityError("max_completion_tokens is too large: 128000")
    _seq_oai_client(monkeypatch, [_len_rsp("half a v"), err])
    with pytest.raises(TruncatedResponseError) as ei:
        oai.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert "over its cap" in str(ei.value)


def test_forced_final_drops_a_rejected_tool_choice_on_a_422(monkeypatch):
    _fake_oai_excs(monkeypatch)
    monkeypatch.setattr(oai, "_NO_TOOL_CHOICE_MODELS", set())
    monkeypatch.setattr(oai._localtools, "execute", lambda n, a, *, cwd, dirs=None: "X")
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("t", "Read", "{}")])),
        oai.openai.UnprocessableEntityError("tool_choice is not supported"),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", {"verdict": "at-budget"})])),
    ])
    out = oai.agentic("go", model="m", allowed_tools=["Read"], cwd=".",
                      response_model=_Outcome, max_turns=1)
    assert _json.loads(out)["verdict"] == "at-budget"
    assert "tool_choice" in rec[1]
    assert "tool_choice" not in rec[-1]
    assert "m" in oai._NO_TOOL_CHOICE_MODELS


@pytest.mark.parametrize("cls", ["BadRequestError", "UnprocessableEntityError"])
def test_prompt_terminal_param_rejection_scrubs_reflected_secrets(monkeypatch, cls):
    """A rejection matching no drop branch renders like every other terminal status: scrubbed,
    and still carrying the payload-shape diagnostic line."""
    _fake_oai_excs(monkeypatch)
    err = getattr(oai.openai, cls)(
        "Error code: 4xx - upstream rejected\nAuthorization: Bearer sekrit-token-value")

    class _Completions:
        def create(self, **kw):
            raise err

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    with pytest.raises(RuntimeError) as ei:
        oai.prompt("hi", model="gpt-x")
    assert "sekrit-token-value" not in str(ei.value)
    assert "payload sent:" in str(ei.value)


def test_prompt_ignores_parameters_echoed_in_a_validation_errors_input(monkeypatch):
    """A pydantic-style 422 echoes the WHOLE request as `input`: only the field the error names
    may be matched, or one unrelated rejection would poison every per-model memo and be learned
    as an output cap."""
    _fake_oai_excs(monkeypatch)
    monkeypatch.setattr(oai, "_LEARNED_OUTPUT_CAP", {})
    body = {"detail": [{
        "type": "missing", "loc": ["body", "messages"], "msg": "Field required",
        "input": {"temperature": 0, "reasoning_effort": "high", "prompt_cache_key": "k",
                  "max_completion_tokens": 16000, "stream_options": {"include_usage": True},
                  "response_format": {"type": "json_schema"}},
    }]}
    err = oai.openai.UnprocessableEntityError(f"Error code: 422 - {body!r}", body=body)
    rec = []

    class _Completions:
        def create(self, **kw):
            rec.append(dict(kw))
            raise err

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    with pytest.raises(RuntimeError, match="status=422"):
        oai.prompt("hi", model="gpt-x", effort="high", temperature=0, max_tokens=32000)
    assert len(rec) == 1
    assert not any(model == "gpt-x" for model, _tier in EFFORT_REJECTIONS.tiers)
    assert "gpt-x" not in EFFORT_REJECTIONS.tools_off
    for memo in (oai._NO_TEMP_MODELS, oai._NO_REASONING_EFFORT_MODELS, oai._NO_CACHE_KEY_MODELS,
                 oai._NO_JSON_SCHEMA_MODELS, oai._NO_STREAM_OPTIONS_MODELS,
                 oai._USE_LEGACY_MAXTOK, oai._LEARNED_OUTPUT_CAP):
        assert "gpt-x" not in memo


@pytest.mark.parametrize("cls", [_TruncBadRequestError, _TruncUnprocessableEntityError])
def test_prompt_doubled_budget_rejection_scrubs_reflected_secrets(monkeypatch, cls):
    """The over-cap E005 render must scrub header lines `redact()` alone does not know."""
    calls = _install_trunc_client(monkeypatch, [
        [_FinishEv("partial", finish_reason="length")],
        cls("Error code: 4xx - max_completion_tokens is too large: 128000"
            "\nCookie: sess=abcdef123"),
    ])
    with pytest.raises(TruncatedResponseError) as ei:
        oai.prompt("hi", model="gpt-x", max_tokens=1000)
    assert "over its cap" in str(ei.value)
    assert "abcdef123" not in str(ei.value)
    assert len(calls) == 2


@pytest.mark.parametrize("cls", ["BadRequestError", "UnprocessableEntityError"])
def test_agentic_truncation_retry_over_provider_cap_scrubs_reflected_secrets(monkeypatch, cls):
    _fake_oai_excs(monkeypatch)
    err = getattr(oai.openai, cls)(
        "max_completion_tokens is too large: 128000\nCookie: sess=abcdef123")
    _seq_oai_client(monkeypatch, [_len_rsp("half a v"), err])
    with pytest.raises(TruncatedResponseError) as ei:
        oai.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert "over its cap" in str(ei.value)
    assert "abcdef123" not in str(ei.value)


def test_agentic_at_a_declared_cap_raises_without_its_own_errlog_record(monkeypatch):
    """The owning stage records the final failure; a backend record would double-count it
    (and outlive a stage seam's recovered resend)."""
    rec = _seq_oai_client(monkeypatch, [_len_rsp("half")])
    before = COUNTERS.snapshot().get("llm_truncated_replies", 0)
    with pytest.raises(TruncatedResponseError) as ei:
        oai.agentic("go", model="m", allowed_tools=[], cwd=".", output_cap=16000)
    assert ei.value.retried == 0
    assert len(rec) == 1
    # Counted at raise time like every sibling E005 site (the report reads it beside _recovered)
    assert COUNTERS.snapshot().get("llm_truncated_replies", 0) == before + 1
    path = _errlog.current_path()
    records = ([json.loads(line) for line in path.read_text().splitlines() if line.strip()]
               if path.exists() else [])
    assert not [r for r in records if r.get("error_code") == "VVAH-E005"]


# A pydantic body echoes the REQUEST in `detail[].input`, and the SDK's `.message` may carry the
# whole body, so a prompt's own words reached the transient/auth prose classifiers.

@pytest.mark.parametrize("status", [400, 422])
def test_is_transient_oai_ignores_prose_echoed_from_the_request(status):
    err = real_openai_error(status)
    assert "invalid api key" in str(err.body) and "Internal Server Error" in str(err.body)
    assert oai._is_transient_oai(err) is False
    assert oai._auth_failure_oai(err) is False
    # Control: the same prose in the gateway's OWN msg still counts
    own = {"detail": [{"loc": ["body"], "msg": "Internal Server Error"}]}
    assert oai._is_transient_oai(real_openai_error(status, own)) is True
    assert oai._auth_failure_oai(real_openai_error(
        status, {"detail": [{"loc": ["body"], "msg": "invalid api key"}]})) is True


def test_prompt_permanent_422_echoing_outage_prose_raises_once_without_sleeping(monkeypatch):
    sleeps: list = []
    monkeypatch.setattr(oai.time, "sleep", sleeps.append)
    rec = _seq_oai_client(monkeypatch, [real_openai_error(422)] * 5)
    with pytest.raises(RuntimeError, match="status=422"):
        oai.prompt("hi", model="m")
    assert sleeps == [] and len(rec) == 1


def test_agentic_gateway_cyber_policy_block_is_a_model_refusal_and_not_resent(monkeypatch):
    """The gateway's policy block is typed before any drop/auth/transient arm can re-send it."""
    from vvaharness.backends.llm.models import ModelRefusal

    monkeypatch.setattr(oai.time, "sleep", lambda _s: None)
    block = real_openai_error(400, {"code": 400, "error": (
        "Upstream request failed for model gpt-x. Error: Error code: 400 - {'error': "
        "{'message': 'This content was flagged for possible cybersecurity risk. If this seems "
        "wrong, try rephrasing your request.', 'type': 'invalid_request_error', 'param': None, "
        "'code': 'cyber_policy'}}")})
    rec = _seq_oai_client(monkeypatch, [block] * 5)
    with pytest.raises(ModelRefusal) as ei:
        oai.agentic("go", model="gpt-x", allowed_tools=[], cwd=".", tag="s8 chain")
    assert ei.value.category == "cyber"
    assert len(rec) == 1
    assert COUNTERS.get("llm_model_refusals") == 1


# The four 400/422 arms check `_auth_failure_oai`: without it, a dead credential
# a gateway reports under a parameter status loses VVAH-E001 (and the batch halt). Param drops keep
# first refusal, as in sdk.prompt(): drops -> auth -> transient -> raise.

_AUTH_PROSE = "invalid token: authentication failed"


def _upe(msg):
    """The faked 422 class, looked up by name so the real module's signature is not type-checked."""
    return vars(oai.openai)["UnprocessableEntityError"](msg)


@pytest.mark.parametrize("cls", ["BadRequestError", "UnprocessableEntityError"])
def test_prompt_auth_prose_under_param_status_is_vvah_e001(monkeypatch, cls):
    from vvaharness.backends.harness.models import AuthenticationError

    _fake_oai_excs(monkeypatch)
    err = getattr(oai.openai, cls)(f"Error code: 4xx - {_AUTH_PROSE}")
    rec = _seq_oai_client(monkeypatch, [err] * 5)
    with pytest.raises(AuthenticationError) as ei:
        oai.prompt("hi", model="gpt-x")
    assert "VVAH-E001" in str(ei.value) and len(rec) == 1


def test_agentic_turn_auth_prose_under_422_is_vvah_e001(monkeypatch):
    from vvaharness.backends.harness.models import AuthenticationError

    _fake_oai_excs(monkeypatch)
    err = _upe(f"Error code: 422 - {_AUTH_PROSE}")
    rec = _seq_oai_client(monkeypatch, [err] * 5)
    with pytest.raises(AuthenticationError):
        oai.agentic("go", model="m", allowed_tools=[], cwd=".")
    assert len(rec) == 1


def test_agentic_truncation_retry_auth_prose_under_422_is_vvah_e001(monkeypatch):
    from vvaharness.backends.harness.models import AuthenticationError

    _fake_oai_excs(monkeypatch)
    err = _upe(f"Error code: 422 - {_AUTH_PROSE}")
    _seq_oai_client(monkeypatch, [_len_rsp("half a v"), err])
    with pytest.raises(AuthenticationError):
        oai.agentic("go", model="m", allowed_tools=[], cwd=".")


def test_forced_final_auth_prose_under_422_is_vvah_e001(monkeypatch):
    from vvaharness.backends.harness.models import AuthenticationError

    _fake_oai_excs(monkeypatch)
    monkeypatch.setattr(oai._localtools, "execute", lambda n, a, *, cwd, dirs=None: "X")
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("t", "Read", "{}")])),
        _upe(f"Error code: 422 - {_AUTH_PROSE}"),
    ])
    with pytest.raises(AuthenticationError):
        oai.agentic("go", model="m", allowed_tools=["Read"], cwd=".", max_turns=1)
    assert len(rec) == 2


@pytest.mark.parametrize("msg", [
    "Invalid value for 'max_tokens': must be <= 4096",
    "Unsupported parameter: 'max_tokens'. Use 'max_completion_tokens' instead.",
    "max_tokens is too large: 200000. This model supports at most 16384 completion tokens",
])
def test_auth_regex_ignores_param_rejection_bodies(msg):
    """A cap rejection names tokens next to 'invalid'; now that 400/422 is auth-checked it must not
    read as a dead credential, or a plain parameter rejection would halt the batch."""
    err = real_openai_error(400, {"error": {"message": msg, "type": "invalid_request_error"}})
    assert AUTH_STATUS_RX.search(err.message) is None
    assert oai._auth_failure_oai(err) is False


@pytest.mark.parametrize("phrase", [
    "invalid token", "token expired", "Token has been revoked", "invalid bearer token",
    "access token is invalid", "unauthorized", "incorrect api key provided", "invalid_api_key",
    "authentication_failed",
])
def test_auth_regex_keeps_auth_phrases(phrase):
    assert AUTH_STATUS_RX.search(phrase)


def test_prompt_second_cap_rejection_is_a_runtime_error_not_auth(monkeypatch):
    """A model already at its learned cap that is rejected again over max_tokens matches no drop
    branch and must still fall to RuntimeError, never VVAH-E001."""
    from vvaharness.backends.harness.models import AuthenticationError

    BadRequestError = _fake_oai_excs(monkeypatch)
    monkeypatch.setattr(oai, "_LEARNED_OUTPUT_CAP", {"gpt-x": 4096})
    err = BadRequestError("Error code: 400 - Invalid value for 'max_tokens': must be <= 4096")
    _seq_oai_client(monkeypatch, [err] * 5)
    with pytest.raises(RuntimeError) as ei:
        oai.prompt("hi", model="gpt-x", max_tokens=8000)
    assert not isinstance(ei.value, AuthenticationError)


# ─────────────────────────────────────────────────────────────────────────────
# Native Responses transport: the learned tools-conflict trigger moves a model's tool turns
# to the Responses API. The fakes above speak Chat only; `_seq_oai_client`'s `responses_api=`
# feeds `client.responses.create` the same way `responses=` feeds `client.chat.completions.create`.
# ─────────────────────────────────────────────────────────────────────────────

def test_agentic_shape_404_on_responses_learns_chat_only_and_falls_back(monkeypatch):
    """A gateway with no /v1/responses route learns chat_only and flips to Chat with 'none'."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    not_found = BadRequestError("Error code: 404 - no such route", status_code=404)
    rec = _seq_oai_client(monkeypatch, [_ARsp(_AMsg(content="done"))], responses_api=[not_found])
    assert oai.agentic("go", model="model-b", allowed_tools=["Read"], cwd=".",
                       use_responses_api=True) == "done"
    assert "model-b" in TRANSPORT_MEMORY.chat_only
    assert COUNTERS.get("openai_responses_fallback") == 1
    assert "input" in rec[0] and "messages" not in rec[0]
    assert "messages" in rec[1]


def test_agentic_unproven_model_falls_back_on_an_opaque_400(monkeypatch):
    """An unexplained 400 from a model with no completed Responses turn learns chat_only."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    opaque = BadRequestError("Error code: 400 - something went wrong")
    _seq_oai_client(monkeypatch, [_ARsp(_AMsg(content="done"))], responses_api=[opaque])
    assert oai.agentic("go", model="model-c", allowed_tools=["Read"], cwd=".",
                       use_responses_api=True) == "done"
    assert "model-c" in TRANSPORT_MEMORY.chat_only


def test_agentic_proven_model_does_not_fall_back_on_an_opaque_400(monkeypatch):
    """Once a model has completed a Responses turn, an unrelated opaque 400 must not retire
    it: that would punish a working transport for an unrelated, one-off failure."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    opaque = BadRequestError("Error code: 400 - something went wrong")
    _seq_oai_client(
        monkeypatch, [],
        responses_api=[
            _RRsp(tool_calls=[("c1", "Read", _json.dumps({"path": "nonexistent"}))]),
            opaque,
        ])
    with pytest.raises(RuntimeError):
        oai.agentic("go", model="model-d", allowed_tools=["Read"], cwd=".",
                   use_responses_api=True)
    assert "model-d" not in TRANSPORT_MEMORY.chat_only
    assert "model-d" in TRANSPORT_MEMORY.responses_proven


def test_agentic_never_cycles_chat_responses_chat_fails_fast(monkeypatch):
    """The transport flips at most twice (chat -> responses -> chat), never back a third time.

    Script: a Chat tools-conflict flips to Responses; Responses answers a shape rejection,
    learning chat_only and flipping back to Chat with 'none'; Chat then rejects 'none' itself
    (a value list, no tools wording) -- the existing fail-fast fires, and the model never
    returns to Responses a second time.
    """
    BadRequestError = _fake_oai_excs(monkeypatch)
    tools_conflict = BadRequestError(
        GATEWAY_EFFORT_REJECTIONS["function tools conflict with reasoning_effort"][1])
    shape_404 = BadRequestError("Error code: 404 - no such route", status_code=404)
    none_rejected = BadRequestError(GATEWAY_EFFORT_REJECTIONS["none rejected with a value list"][1])
    rec = _seq_oai_client(monkeypatch, [tools_conflict, none_rejected],
                          responses_api=[shape_404])
    with pytest.raises(RuntimeError, match="deepagents"):
        oai.agentic("go", model="model-cycle", allowed_tools=["Read"], cwd=".")
    assert "model-cycle" in TRANSPORT_MEMORY.chat_only
    responses_sends = [r for r in rec if "input" in r]
    chat_sends = [r for r in rec if "messages" in r]
    assert len(responses_sends) == 1
    assert len(chat_sends) == 2
    assert chat_sends[-1]["reasoning_effort"] == "none"


def test_agentic_a_pin_never_cycles_back_to_responses_once_chat_only_is_learned(monkeypatch):
    """A `use_responses_api: true` pin must not re-open Responses after this process has
    already learned the model Chat-only: that would cycle responses -> chat -> responses
    forever on a model whose gateway genuinely has no working Responses route, defeating the
    chat_only memory the first fallback just recorded.

    Script: pinned Responses fails with a shape rejection (model not yet in `tools_off`, so
    the fallback keeps the original tier, not 'none'); the Chat resend at that tier THEN hits
    a tools-conflict -- which, unguarded, would flip back to Responses because the pin alone
    satisfies `resolve_use_responses_api`. The `chat_only` veto in `_responses_allowed` must
    override the pin here.
    """
    BadRequestError = _fake_oai_excs(monkeypatch)
    shape_404 = BadRequestError("Error code: 404 - no such route", status_code=404)
    tools_conflict = BadRequestError(
        GATEWAY_EFFORT_REJECTIONS["function tools conflict with reasoning_effort"][1])
    chat_final = _ARsp(_AMsg(content="done"))
    rec = _seq_oai_client(monkeypatch, [tools_conflict, chat_final], responses_api=[shape_404])
    assert oai.agentic("go", model="model-pinned", allowed_tools=["Read"], cwd=".", effort="high",
                       use_responses_api=True) == "done"
    assert "model-pinned" in TRANSPORT_MEMORY.chat_only
    responses_sends = [r for r in rec if "input" in r]
    chat_sends = [r for r in rec if "messages" in r]
    assert len(responses_sends) == 1  # the pinned attempt; never retried
    assert len(chat_sends) == 2       # the tools-conflict attempt, then the forced-'none' resend
    assert chat_sends[-1]["reasoning_effort"] == "none"


def test_agentic_include_rejection_drops_include_and_stays_on_responses(monkeypatch):
    """An `include` rejection drops it and stays on Responses (native
    reasoning kept); it does not fall back to Chat."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    include_err = BadRequestError(
        "Error code: 400 - Unsupported parameter: 'include' is not supported with this model.")
    rec = _seq_oai_client(monkeypatch, [], responses_api=[include_err, _RRsp("done")])
    assert oai.agentic("go", model="model-e", allowed_tools=["Read"], cwd=".",
                       use_responses_api=True) == "done"
    assert "model-e" in TRANSPORT_MEMORY.no_include
    assert "include" not in rec[1]
    assert "input" in rec[1]


def test_agentic_field_rejection_on_responses_drops_the_field_and_stays(monkeypatch):
    """A field-unsupported body on the Responses leg drops reasoning_effort and stays on
    Responses (no transport flip for a field rejection)."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    field_err = BadRequestError("Error code: 400 - Unknown parameter: 'reasoning_effort'")
    rec = _seq_oai_client(monkeypatch, [], responses_api=[field_err, _RRsp("done")])
    assert oai.agentic("go", model="model-f", allowed_tools=["Read"], cwd=".", effort="high",
                       use_responses_api=True) == "done"
    assert "model-f" in EFFORT_REJECTIONS.field
    assert "reasoning" not in rec[1]
    assert "input" in rec[1]


def test_agentic_tier_rejected_on_responses_still_sent_on_chat(monkeypatch):
    """Effort rejections are remembered PER TRANSPORT."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    tier_err = BadRequestError(
        GATEWAY_EFFORT_REJECTIONS["unsupported value with a value list"][1])
    rec = _seq_oai_client(monkeypatch, [], responses_api=[tier_err, _RRsp("done")])
    assert oai.agentic("go", model="model-g", allowed_tools=["Read"], cwd=".", effort="max",
                       use_responses_api=True) == "done"
    assert rec[1]["reasoning"]["effort"] == "xhigh"
    prompt_rec = _recording_prompt_client(monkeypatch)
    oai.prompt("hi", model="model-g", effort="max")
    assert prompt_rec[0]["reasoning_effort"] == "max"


def test_agentic_responses_incomplete_doubles_the_budget_then_succeeds(monkeypatch):
    """`max_output_tokens` incomplete maps to the Chat `length` finish and gets the same
    one doubled-budget retry, re-sent through the Responses leg."""
    _fake_oai_excs(monkeypatch)
    truncated = {
        "output": [{"type": "message", "content": [{"type": "output_text", "text": "cut"}]}],
        "status": "incomplete", "incomplete_details": {"reason": "max_output_tokens"},
        "usage": None,
    }
    rec = _seq_oai_client(monkeypatch, [], responses_api=[truncated, _RRsp("done")])
    assert oai.agentic("go", model="model-h", allowed_tools=["Read"], cwd=".",
                       use_responses_api=True) == "done"
    assert rec[1]["max_output_tokens"] == rec[0]["max_output_tokens"] * 2


def test_agentic_responses_cap_rejection_names_max_output_tokens_and_resends_within_cap(
    monkeypatch,
):
    """The widened cap-learning match: a Responses-side body naming `max_output_tokens` (not
    either Chat-only key spelling) is also learned, and the resend stays within that cap."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    cap_err = BadRequestError(
        "Error code: 400 - Invalid 'max_output_tokens': 8192. Reduce max_output_tokens to 8192 "
        "or lower.")
    rec = _seq_oai_client(monkeypatch, [], responses_api=[cap_err, _RRsp("done")])
    assert oai.agentic("go", model="model-cap", allowed_tools=["Read"], cwd=".",
                       use_responses_api=True) == "done"
    assert oai._LEARNED_OUTPUT_CAP["model-cap"] == 8192
    assert rec[1]["max_output_tokens"] == 8192


def test_agentic_forced_final_sends_on_responses_when_active(monkeypatch):
    """The forced-final call, reached after the turn cap exhausts, also goes through
    the Responses leg when that transport is active."""
    _fake_oai_excs(monkeypatch)
    rec = _seq_oai_client(
        monkeypatch, [],
        responses_api=[
            _RRsp(tool_calls=[("c1", "Read", _json.dumps({"path": "nonexistent"}))]),
            _RRsp("final answer"),
        ])
    out = oai.agentic("go", model="model-i", allowed_tools=["Read"], cwd=".", max_turns=1,
                      use_responses_api=True)
    assert out == "final answer"
    assert "input" in rec[1]
    assert "tools" not in rec[1]


def test_agentic_responses_usage_is_recorded(monkeypatch):
    from vvaharness.util.tokens import TOKENS

    _fake_oai_excs(monkeypatch)
    TOKENS.reset()
    usage = {"input_tokens": 100, "output_tokens": 20, "total_tokens": 120}
    _seq_oai_client(monkeypatch, [], responses_api=[_RRsp("done", usage=usage)])
    assert oai.agentic("go", model="model-j", allowed_tools=["Read"], cwd=".",
                       use_responses_api=True) == "done"
    snap = TOKENS.snapshot()
    assert snap["prompt"] == 100
    assert snap["completion"] == 20


def test_agentic_replays_reasoning_function_call_and_output_on_responses(monkeypatch):
    """A reasoning item WITHOUT encrypted_content is dropped from replay; one WITH it, plus the
    function_call (keeping its item id) and the tool's output, are replayed on the next turn."""
    _fake_oai_excs(monkeypatch)
    turn1 = {
        "output": [
            {"type": "reasoning", "id": "rs_1", "encrypted_content": "enc", "summary": []},
            {"type": "reasoning", "id": "rs_2", "summary": []},
            {"type": "message", "content": [{"type": "output_text", "text": "thinking..."}]},
            {"type": "function_call", "call_id": "call_1", "name": "Read",
             "arguments": _json.dumps({"path": "nonexistent"}), "id": "fc_1"},
        ],
        "usage": None,
    }
    rec = _seq_oai_client(monkeypatch, [], responses_api=[turn1, _RRsp("done")])
    assert oai.agentic("go", model="model-k", allowed_tools=["Read"], cwd=".",
                       use_responses_api=True) == "done"
    second_input = rec[1]["input"]
    reasoning_items = [i for i in second_input if i.get("type") == "reasoning"]
    assert [i["id"] for i in reasoning_items] == ["rs_1"]
    fn_calls = [i for i in second_input if i.get("type") == "function_call"]
    assert fn_calls[0]["id"] == "fc_1"
    assert fn_calls[0]["call_id"] == "call_1"
    outputs = [i for i in second_input if i.get("type") == "function_call_output"]
    assert outputs[0]["call_id"] == "call_1"


def test_agentic_mid_session_flip_replays_turn1_and_strips_private_keys_on_fallback(monkeypatch):
    """Turn 1 runs on Chat; its tool call/result join the transcript there. Turn 2 hits the
    conflict and flips to Responses, which must replay turn 1's function_call and its output
    with the matching call_id. Turn 3 then falls back to Chat (a shape rejection), and the
    Chat wire must carry neither `_reasoning_items` nor `_item_id` from the Responses leg."""
    BadRequestError = _fake_oai_excs(monkeypatch)
    chat_turn1 = _ARsp(_AMsg(tool_calls=[_ATC("call_1", "Read", _json.dumps({"path": "a"}))]))
    tools_conflict = BadRequestError(
        GATEWAY_EFFORT_REJECTIONS["function tools conflict with reasoning_effort"][1])
    responses_turn2 = {
        "output": [
            {"type": "reasoning", "id": "rs_2", "encrypted_content": "enc2", "summary": []},
            {"type": "function_call", "call_id": "call_2", "name": "Read",
             "arguments": _json.dumps({"path": "b"}), "id": "fc_2"},
        ],
        "usage": None,
    }
    shape_404 = BadRequestError("Error code: 404 - no such route", status_code=404)
    chat_turn3_final = _ARsp(_AMsg(content="done"))
    rec = _seq_oai_client(monkeypatch, [chat_turn1, tools_conflict, chat_turn3_final],
                          responses_api=[responses_turn2, shape_404])
    assert oai.agentic("go", model="model-flip", allowed_tools=["Read"], cwd=".") == "done"

    responses_sends = [r for r in rec if "input" in r]
    chat_sends = [r for r in rec if "messages" in r]
    assert len(responses_sends) == 2  # turn 2 (succeeds) and turn 3's first attempt (404)
    assert len(chat_sends) == 3       # turn 1, turn 2's rejected Chat attempt, turn 3's fallback

    turn2_input = responses_sends[0]["input"]
    fn_calls = [i for i in turn2_input if i.get("type") == "function_call"]
    assert fn_calls and fn_calls[0]["call_id"] == "call_1"
    outputs = [i for i in turn2_input if i.get("type") == "function_call_output"]
    assert outputs and outputs[0]["call_id"] == "call_1"

    turn3_chat_messages = chat_sends[-1]["messages"]
    serialized = _json.dumps(turn3_chat_messages)
    assert "_reasoning_items" not in serialized
    assert "_item_id" not in serialized


def test_agentic_non_triggering_model_sends_byte_identical_chat_kwargs(monkeypatch):
    """A model that never sees the tools-conflict wording must send the SAME
    `chat.completions.create` kwargs across a full tool-call/result/final loop as the
    unmodified route (captured by running the identical scenario against the base code);
    `responses.create` must never be reached at all.

    Parity guard, not a fail-before/pass-after pin: a non-triggering model takes the same
    branch before and after this change by construction, so it passes on both. Kept anyway --
    it is the one test that pins "byte-identical on the wire for every untouched model".
    """
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("call_1", "Read", _json.dumps({"path": "x"}))])),
        _ARsp(_AMsg(content="final answer")),
    ])
    out = oai.agentic("go", model="model-plain", system_prompt="sys", allowed_tools=["Read"],
                      cwd=".", effort="high")
    assert out == "final answer"
    assert len(rec) == 2
    # A non-triggering model's Chat-only wire kwargs, byte-for-byte. The per-turn `timeout` is
    # applied via a separate `with_options()` call and never appears in these kwargs, so no
    # exception is carved out here.
    tool_schema = {
        "type": "function",
        "function": {
            "name": "Read",
            "description": "Read a file from the repository. Returns numbered lines.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Path relative to the repo root"},
                    "offset": {"type": "integer",
                              "description": "0-based line to start from (default 0)"},
                    "limit": {"type": "integer", "description": "Max lines to return (default 2000)"},
                },
                "required": ["path"],
            },
        },
    }
    cache_key = rec[0]["prompt_cache_key"]  # deterministic (model-keyed); read, not guessed
    expected_turn1 = {
        "messages": [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "go"},
        ],
        "model": "model-plain",
        "tools": [tool_schema],
        "max_completion_tokens": oai._AGENTIC_MAX_TOK,
        "prompt_cache_key": cache_key,
        "reasoning_effort": "high",
    }
    expected_turn2 = {
        "messages": [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": None,
             "tool_calls": [{"id": "call_1", "type": "function",
                            "function": {"name": "Read", "arguments": _json.dumps({"path": "x"})}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": "ERROR: file not found: x"},
        ],
        "model": "model-plain",
        "tools": [tool_schema],
        "max_completion_tokens": oai._AGENTIC_MAX_TOK,
        "prompt_cache_key": cache_key,
        "reasoning_effort": "high",
    }
    assert rec[0] == expected_turn1
    assert rec[1] == expected_turn2
    # `rec` is shared by both `.chat.completions.create` and `.responses.create`; exactly 2
    # entries, both Chat-shaped, proves the Responses leg was never reached at all.


def test_agentic_never_sends_none_as_reasoning_effort_on_responses(monkeypatch):
    """'none' is never sent on the Responses leg, even for a model already
    in `tools_off` from an earlier Chat call that later becomes Responses-allowed."""
    EFFORT_REJECTIONS.tools_off.add("model-already-off")
    _fake_oai_excs(monkeypatch)
    rec = _seq_oai_client(monkeypatch, [], responses_api=[_RRsp("done")])
    assert oai.agentic("go", model="model-already-off", allowed_tools=["Read"], cwd=".",
                       effort="high") == "done"
    assert rec[0]["reasoning"]["effort"] == "high"


def test_agentic_turn_timeout_bounds_to_the_remaining_session_budget(monkeypatch):
    """client.with_options(timeout=) for a turn send is bounded by the session clock,
    not the full per-request timeout, once the session is close to its own deadline."""
    _fake_oai_excs(monkeypatch)
    clock = {"t": 0.0}
    monkeypatch.setattr(oai.time, "monotonic", lambda: clock["t"])
    timeouts: list[float] = []

    class _Completions:
        def create(self, **kw):
            return _ARsp(_AMsg(content="done"))

    class _Client:
        chat = _types.SimpleNamespace(completions=_Completions())

        def with_options(self, **kw):
            timeouts.append(kw.get("timeout"))
            return self

    monkeypatch.setattr(oai, "_get_client", lambda: _Client())
    oai.agentic("go", model="m", allowed_tools=[], cwd=".", timeout=60)
    assert timeouts[-1] == 60.0


def test_prompt_closes_the_stream_past_the_wall_clock_deadline(monkeypatch):
    """A per-chunk wall-clock check closes a trickling stream and raises VVAH-E008,
    even though each individual chunk arrives well inside the per-request SDK timeout."""
    from vvaharness.backends.harness.models import CallTimeoutError

    _fake_oai_excs(monkeypatch)
    closed = {"yes": False}
    clock = {"t": 0.0}
    monkeypatch.setattr(oai.time, "monotonic", lambda: clock["t"])

    class _FakeStream:
        def __iter__(self):
            return self

        def __next__(self):
            clock["t"] += 1000.0
            return _Ev("x", usage=None)

        def close(self):
            closed["yes"] = True

    class _Completions:
        def create(self, **kw):
            return _FakeStream()

    monkeypatch.setattr(oai, "_get_client", lambda: _client_for(_Completions()))
    with pytest.raises(CallTimeoutError):
        oai.prompt("hi", model="model-a", timeout=5)
    assert closed["yes"]
