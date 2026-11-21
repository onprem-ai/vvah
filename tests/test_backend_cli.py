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

"""Offline unit tests for vvaharness.backends.llm.cli.

Covers envelope parsing (dict / streamed-list / guardrail refusal), the
TLS/proxy env builder + configure() matrix, error extraction, the argv/tail
formatting helpers, and parse_json_response. No network, no real `claude`
subprocess, no live LLM — all behaviour is exercised through pure functions
and module config state, which is reset between tests via an autouse fixture.
"""
import json
import os
import subprocess

import pytest

from vvaharness.backends.llm import cli as claude_cli
from vvaharness.backends.llm import cli_mcp
from vvaharness.util.counters import COUNTERS


@pytest.fixture(autouse=True)
def _reset_cli_globals(monkeypatch):
    """Isolate module-global TLS config so test order never matters.

    claude_cli.env._cfg and claude_cli.env._tls_extra are process-global singletons
    mutated by configure(); reset them to pristine defaults around every test.
    """
    monkeypatch.setattr(claude_cli.env,
        "_cfg",
        {"verify_ssl": True, "ca_cert": None,
         "client_cert": None, "no_proxy": None, "effort": "high"},
        raising=True,
    )
    monkeypatch.setattr(claude_cli.env, "_tls_extra", {}, raising=True)
    yield


# _parse_envelope

def test_parse_envelope_dict_shape():
    env = {"result": "  hello world  ",
           "usage": {"input_tokens": 5, "output_tokens": 7}}
    text, usage, *_ = claude_cli._parse_envelope(json.dumps(env))
    assert text == "hello world"          # .result, stripped
    assert usage == {"input_tokens": 5, "output_tokens": 7}


def test_parse_envelope_dict_non_string_result_returns_empty():
    raw = json.dumps({"result": {"nested": 1}, "usage": None})
    text, usage, *_ = claude_cli._parse_envelope(raw)
    assert text == ""
    assert usage is None


def test_parse_envelope_list_no_text_parts_returns_empty():
    env = [
        {"type": "system", "subtype": "init"},
        {"type": "assistant",
         "message": {"content": [{"type": "tool_use", "name": "Read"}]}},
        {"type": "result", "result": None, "usage": None},
    ]
    text, usage, *_ = claude_cli._parse_envelope(json.dumps(env))
    assert text == ""


def test_parse_envelope_list_streamed_shape():
    env = [
        {"type": "system", "subtype": "init"},
        {"type": "assistant", "message": {"content": [{"type": "text",
                                                        "text": "ignored"}]}},
        {"type": "result", "result": " final answer ",
         "usage": {"output_tokens": 3}},
    ]
    text, usage, *_ = claude_cli._parse_envelope(json.dumps(env))
    assert text == "final answer"
    assert usage == {"output_tokens": 3}


def test_parse_envelope_list_stitches_assistant_text_when_no_result_text():
    # result event present but its .result is not a string -> stitch assistant
    # text blocks together.
    env = [
        {"type": "assistant",
         "message": {"content": [{"type": "text", "text": "foo"},
                                 {"type": "text", "text": "bar"}]}},
        {"type": "result", "result": None, "usage": {"output_tokens": 1}},
    ]
    text, usage, *_ = claude_cli._parse_envelope(json.dumps(env))
    assert text == "foobar"
    assert usage == {"output_tokens": 1}


def test_parse_envelope_non_json_returns_raw_stripped():
    text, usage, *_ = claude_cli._parse_envelope("  not json at all  ")
    assert text == "not json at all"
    assert usage is None


def test_parse_envelope_top_level_scalar_returns_raw():
    # Valid JSON but neither dict nor list (a bare number).
    text, usage, *_ = claude_cli._parse_envelope("42")
    assert text == "42"
    assert usage is None


def test_parse_envelope_usage_not_dict_becomes_none():
    raw = json.dumps({"result": "ok", "usage": "garbage"})
    text, usage, *_ = claude_cli._parse_envelope(raw)
    assert text == "ok"
    # Both branches now guard, so a non-dict usage is dropped rather than passed on; TOKENS.add
    # discarded it anyway, and the list branch already returned None.
    assert usage is None


def test_parse_envelope_list_usage_not_dict_becomes_none():
    env = [{"type": "result", "result": "ok", "usage": "garbage"}]
    text, usage, *_ = claude_cli._parse_envelope(json.dumps(env))
    assert text == "ok"
    assert usage is None  # list branch coerces non-dict usage to None


def test_parse_envelope_stream_json_recovers_last_assistant_when_result_empty():
    lines = [
        json.dumps({"type": "assistant",
                    "message": {"content": [{"type": "text", "text": "early chatter"}]}}),
        json.dumps({"type": "assistant",
                    "message": {"content": [{"type": "text", "text": '{"modules":[]}'}]}}),
        json.dumps({"type": "result", "result": None, "usage": {"output_tokens": 9}}),
    ]
    text, usage, *_ = claude_cli._parse_envelope("\n".join(lines))
    assert text == '{"modules":[]}'        # last assistant event, not merged
    assert usage == {"output_tokens": 9}


def test_parse_envelope_guardrail_refusal_dict_raises():
    env = {"result": "Your request was not allowed",
           "num_turns": 1, "is_error": False,
           "usage": {"output_tokens": 0}}
    with pytest.raises(claude_cli.GuardrailBlocked):
        claude_cli._parse_envelope(json.dumps(env))


def test_parse_envelope_guardrail_refusal_list_raises():
    env = [{"type": "result", "result": "Your request was not allowed",
            "num_turns": 1, "is_error": False, "usage": {}}]
    with pytest.raises(claude_cli.GuardrailBlocked):
        claude_cli._parse_envelope(json.dumps(env))


def test_guardrail_exact_match_only_not_substring():
    # A legitimately short reply that merely CONTAINS the canned phrase must
    # NOT be treated as a block (exact-match-only is the security property).
    env = {"result": "Your request was not allowed because of XYZ, here's why",
           "num_turns": 1, "is_error": False}
    text, *_ = claude_cli._parse_envelope(json.dumps(env))
    assert text.startswith("Your request was not allowed because")


def test_guardrail_not_triggered_when_is_error_true():
    env = {"result": "Your request was not allowed",
           "num_turns": 1, "is_error": True}
    # is_error short-circuits the guardrail check -> no raise, returns text.
    text, *_ = claude_cli._parse_envelope(json.dumps(env))
    assert text == "Your request was not allowed"


def test_guardrail_not_triggered_when_multi_turn():
    env = {"result": "Your request was not allowed",
           "num_turns": 3, "is_error": False}
    text, *_ = claude_cli._parse_envelope(json.dumps(env))
    assert text == "Your request was not allowed"


# _extract_envelope_error

def test_extract_envelope_error_none_and_empty():
    assert claude_cli._extract_envelope_error(None) is None
    assert claude_cli._extract_envelope_error("") is None
    assert claude_cli._extract_envelope_error("not json") is None


def test_extract_envelope_error_dict_with_status():
    env = {"is_error": True, "api_error_status": 401,
           "result": "Invalid API key"}
    out = claude_cli._extract_envelope_error(json.dumps(env))
    assert out == "401 Invalid API key"


def test_extract_envelope_error_dict_without_status():
    env = {"subtype": "error", "message": "boom"}
    out = claude_cli._extract_envelope_error(json.dumps(env))
    assert out == "boom"


def test_extract_envelope_error_dict_not_error_returns_none():
    env = {"result": "fine", "is_error": False}
    assert claude_cli._extract_envelope_error(json.dumps(env)) is None


def test_extract_envelope_error_list_shape_anchors_on_bracket():
    # The list shape must not be truncated to its first inner '{'.
    env = [
        {"type": "system"},
        {"type": "result", "is_error": True,
         "api_error_status": 500, "error": "server error"},
    ]
    out = claude_cli._extract_envelope_error(json.dumps(env))
    assert out == "500 server error"


def test_extract_envelope_error_list_with_prose_prefix():
    # Leading prose before the bracket — finder anchors on first '[' or '{'.
    env = [{"type": "result", "subtype": "error_during_execution",
            "result": "exec failed"}]
    blob = "some warning line\n" + json.dumps(env)
    out = claude_cli._extract_envelope_error(blob)
    assert out == "exec failed"


def test_extract_envelope_error_unknown_error_default_message():
    env = {"is_error": True}
    out = claude_cli._extract_envelope_error(json.dumps(env))
    assert out == "unknown error"


# _build_tls_env / configure MATRIX

def test_tls_no_cert_is_noop():
    # Pristine defaults (verify_ssl=True, nothing else) -> empty env.
    assert claude_cli._build_tls_env() == {}


def test_configure_no_args_is_noop():
    claude_cli.configure()
    assert claude_cli.env._tls_extra == {}


def test_configure_ca_cert_existing_sets_node_extra_ca_certs(tmp_path):
    ca = tmp_path / "root-ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n")
    claude_cli.configure(ca_cert=str(ca))
    assert claude_cli.env._tls_extra["NODE_EXTRA_CA_CERTS"] == str(ca)
    assert "NODE_TLS_REJECT_UNAUTHORIZED" not in claude_cli.env._tls_extra


def test_ca_bundle_via_string_valued_verify_ssl(tmp_path):
    # verify=ca or verify_ssl precedence: a string verify_ssl is a bundle path.
    ca = tmp_path / "bundle.pem"
    ca.write_text("x")
    claude_cli.configure(verify_ssl=str(ca))
    assert claude_cli.env._tls_extra["NODE_EXTRA_CA_CERTS"] == str(ca)


def test_configure_missing_ca_path_warns_and_unset(tmp_path, capsys):
    missing = str(tmp_path / "does-not-exist.pem")
    claude_cli.configure(ca_cert=missing)
    assert "NODE_EXTRA_CA_CERTS" not in claude_cli.env._tls_extra
    err = capsys.readouterr().err
    assert "not found" in err
    assert "NODE_EXTRA_CA_CERTS" in err


def test_configure_verify_ssl_false_disables_node_tls(capsys):
    claude_cli.configure(verify_ssl=False)
    assert claude_cli.env._tls_extra["NODE_TLS_REJECT_UNAUTHORIZED"] == "0"
    err = capsys.readouterr().err
    assert "TLS verification disabled" in err


def test_configure_verify_ssl_string_false_disables_node_tls():
    claude_cli.configure(verify_ssl="false")
    assert claude_cli.env._tls_extra.get("NODE_TLS_REJECT_UNAUTHORIZED") == "0"
    assert "NODE_EXTRA_CA_CERTS" not in claude_cli.env._tls_extra


def test_configure_no_proxy_sets_both_case_vars():
    claude_cli.configure(no_proxy="api.example.test,localhost")
    assert claude_cli.env._tls_extra["NO_PROXY"] == "api.example.test,localhost"
    assert claude_cli.env._tls_extra["no_proxy"] == "api.example.test,localhost"


def test_configure_client_cert_warns_and_not_injected(tmp_path, capsys):
    # mTLS client certs must NOT be injected (Node has no env path) — only warn.
    cert = tmp_path / "client.pem"
    cert.write_text("x")
    claude_cli.configure(client_cert=str(cert))
    # Nothing TLS-bearing should be set from a client cert.
    assert claude_cli.env._tls_extra == {}
    err = capsys.readouterr().err
    assert "client_cert" in err or "mTLS" in err
    assert "cannot present a client certificate" in err
    # And the cert path itself must never leak into the subprocess env.
    assert str(cert) not in json.dumps(claude_cli.env._tls_extra)


def test_configure_combined_matrix(tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    claude_cli.configure(ca_cert=str(ca), verify_ssl=False,
                         no_proxy="example.com", client_cert="ignored.pem")
    extra = claude_cli.env._tls_extra
    assert extra["NODE_EXTRA_CA_CERTS"] == str(ca)
    assert extra["NODE_TLS_REJECT_UNAUTHORIZED"] == "0"
    assert extra["NO_PROXY"] == "example.com"
    assert extra["no_proxy"] == "example.com"


def test_configure_persists_partial_updates(tmp_path):
    # Falsy/None args should not clobber a previously stored value.
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    claude_cli.configure(ca_cert=str(ca))
    claude_cli.configure(no_proxy="example.com")  # ca_cert not re-passed
    assert claude_cli.env._cfg["ca_cert"] == str(ca)
    assert claude_cli.env._tls_extra["NODE_EXTRA_CA_CERTS"] == str(ca)
    assert claude_cli.env._tls_extra["NO_PROXY"] == "example.com"


# _tail / _short_cmd

def test_tail_none_and_empty():
    assert claude_cli._tail(None) == ""
    assert claude_cli._tail("") == ""


def test_tail_short_text_unchanged():
    assert claude_cli._tail("  hi  ", n=100) == "hi"


def test_tail_long_text_truncated_from_end():
    text = "A" * 50 + "B" * 50
    out = claude_cli._tail(text, n=20)
    assert out.startswith("...\n")
    assert out.endswith("B" * 20)
    assert len(out) == len("...\n") + 20


def test_short_cmd_elides_long_args():
    long_arg = "X" * 200
    out = claude_cli._short_cmd(["claude", "-p", long_arg])
    assert "claude -p " in out
    assert "<200 chars>" in out
    assert long_arg not in out  # full long arg never reproduced


def test_short_cmd_keeps_short_args_and_strips_newlines_in_head():
    long_arg = "line1\n" + "Y" * 100
    out = claude_cli._short_cmd([long_arg])
    # Newline inside the elided head is flattened to a space.
    assert "\n" not in out.split("...")[0]
    assert "<" in out and "chars>" in out


# parse_json_response

def test_parse_json_response_envelope_with_string_result():
    payload = {"findings": [1, 2, 3]}
    envelope = json.dumps({"result": json.dumps(payload)})
    assert claude_cli.parse_json_response(envelope) == payload


def test_parse_json_response_envelope_with_object_result():
    envelope = json.dumps({"result": {"k": "v"}})
    assert claude_cli.parse_json_response(envelope) == {"k": "v"}


def test_parse_json_response_plain_json_object():
    assert claude_cli.parse_json_response('{"a": 1}') == {"a": 1}


def test_parse_json_response_falls_back_to_extract_json_with_fence():
    text = "here is the output:\n```json\n{\"x\": 42}\n```\ntrailing prose"
    assert claude_cli.parse_json_response(text) == {"x": 42}


def test_parse_json_response_recovers_json_buried_in_prose():
    text = "Sure! The result is {\"ok\": true} as requested."
    assert claude_cli.parse_json_response(text) == {"ok": True}


def test_parse_json_response_no_json_raises():
    with pytest.raises((ValueError, json.JSONDecodeError)):
        claude_cli.parse_json_response("no structured data here")


# GuardrailBlocked type

def test_guardrailblocked_is_runtimeerror():
    assert issubclass(claude_cli.GuardrailBlocked, RuntimeError)


def test_guardrailblocked_is_one_class_across_the_family():
    """cli re-exports models' class; two classes sharing the name made `except` silently miss."""
    from vvaharness.backends.llm import models

    assert claude_cli.GuardrailBlocked is models.GuardrailBlocked


# _run_with_retry — structured transient classification
#
# The retry decision must come from the terminal result event's
# api_error_status, NOT a substring scan of the whole JSON envelope (which
# routinely carries a `rate_limit_event` telemetry block and numeric fields).
# These tests drive _run_with_retry with a fake _run and a recording sleep so
# no real subprocess or wall-clock wait occurs.

def _cp(returncode, stdout="", stderr=""):
    return subprocess.CompletedProcess(args=["claude"], returncode=returncode,
                                       stdout=stdout, stderr=stderr)


def _seq_run(monkeypatch, results):
    """Install a fake _run that returns `results` in order; returns a call
    counter dict so a test can assert how many times _run was invoked."""
    calls = {"n": 0}

    def fake_run(cmd, **kw):
        r = results[min(calls["n"], len(results) - 1)]
        calls["n"] += 1
        return r

    monkeypatch.setattr(claude_cli.process, "_run", fake_run)
    return calls


def _record_sleeps(monkeypatch):
    sleeps = []
    monkeypatch.setattr(claude_cli.time, "sleep", lambda s: sleeps.append(s))
    return sleeps


def test_run_with_retry_telemetry_rate_limit_event_not_retried(monkeypatch):
    # Envelope carries a routine rate_limit_event telemetry block AND a stray
    # "429" inside duration_ms, but the terminal status is 400 -> terminal.
    envelope = [
        {"type": "system", "subtype": "init"},
        {"type": "rate_limit_event", "rate_limit_info": {"status": "allowed"}},
        {"type": "result", "subtype": "error", "is_error": True,
         "api_error_status": 400, "result": "bad request",
         "usage": {"duration_ms": 429}},
    ]
    calls = _seq_run(monkeypatch, [_cp(1, json.dumps(envelope))])
    sleeps = _record_sleeps(monkeypatch)
    res = claude_cli.retry._run_with_retry(["claude"], label="t")
    assert calls["n"] == 1          # no retry
    assert sleeps == []             # no backoff
    assert res.returncode == 1


def test_run_with_retry_null_status_token_cap_not_retried(monkeypatch):
    # The output-token-cap pseudo-error: is_error true, api_error_status null,
    # plus stray 429 digits. Must NOT be retried.
    envelope = {"type": "result", "is_error": True, "api_error_status": None,
                "result": "API Error: response exceeded the 4 output token maximum",
                "usage": {"duration_ms": 1429}, "session_id": "7b429e21-aaaa"}
    calls = _seq_run(monkeypatch, [_cp(1, json.dumps(envelope))])
    sleeps = _record_sleeps(monkeypatch)
    claude_cli.retry._run_with_retry(["claude"], label="t")
    assert calls["n"] == 1
    assert sleeps == []


def test_run_with_retry_status_429_is_retried(monkeypatch):
    transient = {"type": "result", "is_error": True, "api_error_status": 429,
                 "result": "rate limited"}
    ok = {"type": "result", "result": "ok"}
    calls = _seq_run(monkeypatch, [_cp(1, json.dumps(transient)),
                                   _cp(0, json.dumps(ok))])
    sleeps = _record_sleeps(monkeypatch)
    res = claude_cli.retry._run_with_retry(["claude"], label="t")
    assert calls["n"] == 2          # one retry then success
    assert res.returncode == 0
    assert sum(sleeps) == 30        # first backoff window = 30s (chunked 5s polls)


@pytest.mark.parametrize("status", [502, 503, 529])
def test_run_with_retry_5xx_transient_retried(monkeypatch, status):
    transient = {"type": "result", "is_error": True, "api_error_status": status,
                 "result": "upstream"}
    ok = {"type": "result", "result": "ok"}
    calls = _seq_run(monkeypatch, [_cp(1, json.dumps(transient)),
                                   _cp(0, json.dumps(ok))])
    _record_sleeps(monkeypatch)
    res = claude_cli.retry._run_with_retry(["claude"], label="t")
    assert calls["n"] == 2
    assert res.returncode == 0


def test_run_with_retry_500_not_retried(monkeypatch):
    # 500 is intentionally NOT in the retryable set (often a deterministic
    # server error; the CLI already retried internally).
    envelope = {"type": "result", "is_error": True, "api_error_status": 500,
                "result": "internal error"}
    calls = _seq_run(monkeypatch, [_cp(1, json.dumps(envelope))])
    sleeps = _record_sleeps(monkeypatch)
    claude_cli.retry._run_with_retry(["claude"], label="t")
    assert calls["n"] == 1
    assert sleeps == []


def test_run_with_retry_hard_cap_not_retried_even_with_429(monkeypatch):
    # Hard usage-cap text short-circuits BEFORE the transient check, even when
    # the status is otherwise retryable.
    envelope = {"type": "result", "is_error": True, "api_error_status": 429,
                "result": "You have hit your usage limit. resets at 7pm."}
    calls = _seq_run(monkeypatch, [_cp(1, json.dumps(envelope))])
    sleeps = _record_sleeps(monkeypatch)
    claude_cli.retry._run_with_retry(["claude"], label="t")
    assert calls["n"] == 1
    assert sleeps == []


def test_run_with_retry_no_envelope_fallback_retries_on_transient_text(monkeypatch):
    # Old-CLI / crash path: no JSON envelope; transient phrase in stderr only.
    calls = _seq_run(monkeypatch, [_cp(1, "", "overloaded, temporarily unavailable"),
                                   _cp(0, "ok")])
    _record_sleeps(monkeypatch)
    res = claude_cli.retry._run_with_retry(["claude"], label="t")
    assert calls["n"] == 2
    assert res.returncode == 0


def test_run_with_retry_socket_closed_is_retried(monkeypatch):
    transient = {"type": "result", "is_error": True, "api_error_status": None,
                 "result": "API Error: The socket connection was closed unexpectedly"}
    ok = {"type": "result", "result": "ok"}
    calls = _seq_run(monkeypatch, [_cp(1, json.dumps(transient)),
                                   _cp(0, json.dumps(ok))])
    _record_sleeps(monkeypatch)
    res = claude_cli.retry._run_with_retry(["claude"], label="t")
    assert calls["n"] == 2
    assert res.returncode == 0


@pytest.mark.parametrize("phrase", [
    # RATE_LIMIT_TRANSIENT_RX — every alternative the old _RL_TRANSIENT matched
    "got 429 from upstream", "rate limit exceeded", "rate-limited",
    "Too Many Requests", "Overloaded", "temporarily unavailable",
    # CLI_CONN_TRANSIENT_RX — every alternative the old _CONN_TRANSIENT matched
    "The socket connection was closed unexpectedly", "connection reset by peer",
    "connection closed", "connection aborted", "ECONNRESET", "EPIPE",
    "broken pipe", "incomplete read", "incompletely read", "prematurely closed",
    "EOF occurred in violation of protocol",
])
def test_run_with_retry_pre_promotion_phrases_still_retried(monkeypatch, phrase):
    # The transient regexes moved to models.py (shared with sdk/openai); every
    # phrase cli retried before the move must still retry after it.
    transient = {"type": "result", "is_error": True, "api_error_status": None,
                 "result": f"API Error: {phrase}"}
    ok = {"type": "result", "result": "ok"}
    calls = _seq_run(monkeypatch, [_cp(1, json.dumps(transient)),
                                   _cp(0, json.dumps(ok))])
    _record_sleeps(monkeypatch)
    res = claude_cli.retry._run_with_retry(["claude"], label="t")
    assert calls["n"] == 2
    assert res.returncode == 0


def test_run_with_retry_sdk_only_phrases_still_not_retried(monkeypatch):
    # Sharing flowed cli's regexes outward, not sdk's inward: server-error
    # prose stays non-retryable here, because the binary's own retries already
    # covered it (the same reasoning as the CLI_RETRYABLE_STATUS carve-out).
    envelope = {"type": "result", "is_error": True, "api_error_status": None,
                "result": "server_error: service unavailable"}
    calls = _seq_run(monkeypatch, [_cp(1, json.dumps(envelope))])
    sleeps = _record_sleeps(monkeypatch)
    claude_cli.retry._run_with_retry(["claude"], label="t")
    assert calls["n"] == 1
    assert sleeps == []


def _seq_run_raising(monkeypatch, seq):
    """fake _run that raises BaseExceptions in `seq` and returns the rest."""
    calls = {"n": 0}

    def fake_run(cmd, **kw):
        r = seq[min(calls["n"], len(seq) - 1)]
        calls["n"] += 1
        if isinstance(r, BaseException):
            raise r
        return r

    monkeypatch.setattr(claude_cli.process, "_run", fake_run)
    return calls


def test_run_with_retry_timeout_retried_once_then_succeeds(monkeypatch):
    calls = _seq_run_raising(
        monkeypatch,
        [subprocess.TimeoutExpired(["claude"], 10), _cp(0, '{"result":"ok"}')])
    res = claude_cli.retry._run_with_retry(["claude"], label="t")
    assert calls["n"] == 2          # one timeout retry, then success
    assert res.returncode == 0


def test_run_with_retry_timeout_exhausted_reraises(monkeypatch):
    calls = _seq_run_raising(
        monkeypatch,
        [subprocess.TimeoutExpired(["claude"], 10),
         subprocess.TimeoutExpired(["claude"], 10)])
    with pytest.raises(subprocess.TimeoutExpired):
        claude_cli.retry._run_with_retry(["claude"], label="t")
    assert calls["n"] == 2          # retried once (cap=1) then re-raised


def test_run_with_retry_timeout_honors_abort(monkeypatch):
    calls = _seq_run_raising(monkeypatch, [subprocess.TimeoutExpired(["claude"], 10)])
    claude_cli.cancel._ABORT.set()
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            claude_cli.retry._run_with_retry(["claude"], label="t")
    finally:
        claude_cli.cancel._ABORT.clear()
    assert calls["n"] == 1          # aborted before any retry


def test_run_with_retry_timeout_retries_is_consumed_not_forwarded(monkeypatch):
    """timeout_retries must be consumed by _run_with_retry, never reach _run() in **kw."""
    calls = {"n": 0}

    def fake_run(cmd, **kw):
        assert "timeout_retries" not in kw
        calls["n"] += 1
        raise subprocess.TimeoutExpired(cmd, kw.get("timeout", 10))

    monkeypatch.setattr(claude_cli.process, "_run", fake_run)
    with pytest.raises(subprocess.TimeoutExpired):
        claude_cli.retry._run_with_retry(["claude"], label="t", timeout_retries=0)
    assert calls["n"] == 1, "timeout_retries=0 means no internal retry at all"


def test_run_with_retry_rotates_the_session_id_on_an_auth_retry(monkeypatch):
    """The CLI rejects a reused --session-id, so a retried attempt needs a fresh one."""
    seen_cmds = []

    def fake_run(cmd, **kw):
        seen_cmds.append(list(cmd))
        if len(seen_cmds) == 1:
            return _cp(1, json.dumps({"type": "result", "is_error": True,
                                      "api_error_status": 401, "result": "unauthorized"}))
        return _cp(0, json.dumps({"type": "result", "result": "ok"}))

    monkeypatch.setattr(claude_cli.process, "_run", fake_run)
    _record_sleeps(monkeypatch)
    cmd = ["claude", "--session-id", "a"]
    res = claude_cli.retry._run_with_retry(cmd, label="t")

    assert len(seen_cmds) == 2
    id0 = seen_cmds[0][seen_cmds[0].index("--session-id") + 1]
    id1 = seen_cmds[1][seen_cmds[1].index("--session-id") + 1]
    assert id0 == "a"
    assert id1 != id0
    assert cmd[cmd.index("--session-id") + 1] == id1, "the caller's list sees the rotation"
    assert res.returncode == 0


def test_terminal_result_fields_list_and_dict_and_non_json():
    # list shape: authoritative status comes from the LAST result event
    lst = json.dumps([{"type": "rate_limit_event"},
                      {"type": "result", "api_error_status": 503, "result": "x"}])
    assert claude_cli._terminal_result_fields(lst) == (503, "x", True)
    # dict shape
    d = json.dumps({"type": "result", "api_error_status": None, "result": "y"})
    assert claude_cli._terminal_result_fields(d) == (None, "y", True)
    # non-JSON -> not found
    assert claude_cli._terminal_result_fields("plain text") == (None, None, False)


def test_terminal_result_fields_finds_last_result_line_in_an_ndjson_stream():
    """``agentic()`` always runs ``--output-format stream-json``: newline-delimited JSON,
    not one document. The whole-blob parse must fail over to the LAST line whose `type`
    is `result`, mirroring what `_parse_envelope` already does for the list shape."""
    lines = [
        json.dumps({"type": "system", "subtype": "init"}),
        json.dumps({"type": "assistant", "message": {"content": []}}),
        json.dumps({"type": "result", "api_error_status": None, "result": "ok"}),
    ]
    stdout = "\n".join(lines) + "\n"
    assert claude_cli._terminal_result_fields(stdout) == (None, "ok", True)


def _cyber_refusal_ndjson_stdout():
    """A real-shaped `cyber`-classifier refusal whose terminal `result` line's own field
    NAMES bridge the old auth regex (``...tokens_details``...``invalid_request``) with no
    credential meaning at all -- a false match the blind full-blob scan made."""
    lines = [
        json.dumps({"type": "system", "subtype": "init",
                   "session_id": "aaaaaaaa-0000-0000-0000-000000000001"}),
        json.dumps({"type": "assistant",
                   "message": {"stop_reason": "refusal",
                              "stop_details": {"category": "cyber"}}}),
        json.dumps({"type": "system", "subtype": "model_refusal_no_fallback",
                   "apiRefusalCategory": "cyber"}),
        json.dumps({"type": "result", "subtype": "error", "is_error": True,
                   "result": "", "stop_reason": "refusal",
                   "usage": {"output_tokens_details": None, "output_tokens": 0},
                   "error": "invalid_request"}),
    ]
    return "\n".join(lines) + "\n"


def test_run_with_retry_refusal_is_not_misclassified_as_an_auth_failure(monkeypatch):
    """A classifier refusal must raise the typed refusal, not AuthenticationError, and
    must not burn the 3-attempt auth backoff ladder first."""
    from vvaharness.backends.llm.models import ModelRefusal

    calls = _seq_run(monkeypatch, [_cp(1, _cyber_refusal_ndjson_stdout())])
    sleeps = _record_sleeps(monkeypatch)
    with pytest.raises(ModelRefusal):
        claude_cli.retry._run_with_retry(["claude"], label="t")
    assert calls["n"] == 1          # no retry
    assert sleeps == []             # no auth backoff burned


def test_run_with_retry_refusal_carries_the_stream_category(monkeypatch):
    """The refusal category comes from the stream's structured keys: the refused message's
    stop_details first, else the system refusal event's own category key."""
    from vvaharness.backends.llm.models import ModelRefusal

    _seq_run(monkeypatch, [_cp(1, _cyber_refusal_ndjson_stdout())])
    with pytest.raises(ModelRefusal) as exc:
        claude_cli.retry._run_with_retry(["claude"], label="t")
    assert exc.value.category == "cyber"

    system_only = []
    for ln in _cyber_refusal_ndjson_stdout().splitlines():
        evt = json.loads(ln)
        evt.get("message", {}).pop("stop_details", None)
        system_only.append(json.dumps(evt))
    _seq_run(monkeypatch, [_cp(1, "\n".join(system_only) + "\n")])
    with pytest.raises(ModelRefusal) as exc:
        claude_cli.retry._run_with_retry(["claude"], label="t")
    assert exc.value.category == "cyber"


# --effort pinning — the scan subprocess must not inherit the operator's
# interactive /effort default (settings.json effortLevel / CLAUDE_EFFORT);
# some models reject levels like 'xhigh'.

def _capture_cmd(monkeypatch):
    captured = {}

    def fake_rwr(cmd, *, label, **kw):
        captured["cmd"] = cmd
        return subprocess.CompletedProcess(
            ["claude"], 0, '{"result":"ok","usage":{}}', "")

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    return captured


def test_prompt_pins_default_effort_high(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    _fake_caps(monkeypatch)
    claude_cli.prompt("hi", model="m")
    cmd = captured["cmd"]
    assert "--effort" in cmd
    assert cmd[cmd.index("--effort") + 1] == "high"


def test_agentic_pins_default_effort_high(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    _fake_caps(monkeypatch)
    claude_cli.agentic("hi", model="m", cwd=".")
    cmd = captured["cmd"]
    assert "--effort" in cmd
    assert cmd[cmd.index("--effort") + 1] == "high"


def test_configure_overrides_effort(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    _fake_caps(monkeypatch)
    claude_cli.configure(effort="max")
    claude_cli.prompt("hi", model="m")
    cmd = captured["cmd"]
    assert cmd[cmd.index("--effort") + 1] == "max"


def test_preflight_probe_applies_configured_effort(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    _fake_caps(monkeypatch)
    claude_cli.configure(effort="max")
    claude_cli.prompt("hi", model="m", tag="preflight")
    cmd = captured["cmd"]
    assert "--effort" in cmd
    assert cmd[cmd.index("--effort") + 1] == "max"


def test_agentic_preflight_applies_configured_effort(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    _fake_caps(monkeypatch)
    claude_cli.configure(effort="max")
    claude_cli.agentic("hi", model="m", cwd=".", tag="preflight")
    cmd = captured["cmd"]
    assert "--effort" in cmd
    assert cmd[cmd.index("--effort") + 1] == "max"


def test_prompt_pins_the_effort_tier_over_the_operators_exported_env(monkeypatch):
    """An exported CLAUDE_CODE_EFFORT_LEVEL overrides `--effort`, so the tier rides in the env."""
    seen = {}

    def fake_rwr(cmd, *, label, **kw):
        seen.update(kw)
        return subprocess.CompletedProcess(
            ["claude"], 0, '{"result":"ok","usage":{}}', "")

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    monkeypatch.setenv("CLAUDE_CODE_EFFORT_LEVEL", "low")
    _fake_caps(monkeypatch)
    claude_cli.prompt("hi", model="m")
    assert seen["env"]["CLAUDE_CODE_EFFORT_LEVEL"] == "high"


class _Spawned(Exception):
    pass


def _plain_cli_spawn_env(monkeypatch):
    def fake_popen(cmd, **kw):
        raise _Spawned(kw["env"])

    monkeypatch.setattr(claude_cli.subprocess, "Popen", fake_popen)
    with pytest.raises(_Spawned) as spawned:
        claude_cli.process._run(["claude"], env=claude_cli._call_env(max_tokens=None, effort=None))
    return spawned.value.args[0]


def _bridge_spawn_env(monkeypatch):
    opts = cli_mcp._build_options(
        model="m", system_prompt=None, allowed_tools=["Read"], cwd=".", mcp_tool_names=[],
        max_turns=None, max_budget_usd=None, effort=None, allow_shell=False, server=None,
        response_model=None)
    # Mirrors the Agent SDK's merge: os.environ under ClaudeAgentOptions.env
    return {**os.environ, **opts.env}


@pytest.mark.parametrize("spawn_env", [_plain_cli_spawn_env, _bridge_spawn_env],
                         ids=["cli", "cli-mcp"])
def test_no_tier_leaves_no_ambient_effort_level_in_the_session_env(monkeypatch, spawn_env):
    """An ambient CLAUDE_CODE_EFFORT_LEVEL is blanked (the CLI's unset) when no tier resolves."""
    monkeypatch.setenv("CLAUDE_CODE_EFFORT_LEVEL", "low")
    monkeypatch.setitem(claude_cli.env._cfg, "effort", None)
    _fake_caps(monkeypatch)
    assert spawn_env(monkeypatch).get("CLAUDE_CODE_EFFORT_LEVEL", "") == ""


@pytest.mark.parametrize("spawn_env", [_plain_cli_spawn_env, _bridge_spawn_env],
                         ids=["cli", "cli-mcp"])
def test_every_session_disables_the_clis_refusal_retry_and_model_fallback(monkeypatch, spawn_env):
    """The CLI's refusal re-send is disabled with "1", over an ambient "0"."""
    monkeypatch.setenv("CLAUDE_CODE_DISABLE_REFUSAL_RETRY", "0")
    monkeypatch.setenv("CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK", "0")
    _fake_caps(monkeypatch)
    env = spawn_env(monkeypatch)
    assert env["CLAUDE_CODE_DISABLE_REFUSAL_RETRY"] == "1"
    assert env["CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK"] == "1"


# allowedTools — the caller's allowlist is honoured AS-GIVEN. Bash is NEVER
# auto-added: a hostile target repo can prompt-inject the agent via files it
# Reads/Greps, and a force-granted shell would turn that into RCE on the
# scanning host. Operators who need Bash list it explicitly.

def _allowed_tools(cmd):
    i = cmd.index("--allowedTools")
    # collect everything up to the next flag (tokens after --allowedTools).
    out = []
    for tok in cmd[i + 1:]:
        if tok.startswith("--"):
            break
        out.append(tok)
    return out


def test_agentic_honours_allowed_tools_verbatim(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    claude_cli.agentic("hi", model="m", cwd=".",
                       allowed_tools=["Read", "Glob", "Grep"])
    tools = _allowed_tools(captured["cmd"])
    assert tools == ["Read", "Glob", "Grep"]
    assert "Bash" not in tools


def test_agentic_passes_bash_only_when_caller_lists_it(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    claude_cli.agentic("hi", model="m", cwd=".",
                       allowed_tools=["Read", "Bash", "Grep"])
    tools = _allowed_tools(captured["cmd"])
    assert tools == ["Read", "Bash", "Grep"]
    assert tools.count("Bash") == 1

def _fake_caps(monkeypatch, *, max_turns=False, **over):
    """Pin the memoised `--help` probe so argv assembly is tested without a real binary.

    Every capability key the module reads must appear here, defaulted to the shape
    the installed 2.1.270 build advertises; `**over` flips one for a single test.
    """
    caps = {"effort": True, "max_turns": max_turns, "max_budget": True,
            "json_schema": True, "tools": True, "disallowed_tools": True,
            "permission_prompts": True, "strict_mcp_config": True,
            "setting_sources": True, "disable_slash_commands": True,
            "permission_modes": set(), "probed": True}
    caps.update(over)
    monkeypatch.setattr(claude_cli.discovery, "_cli_capabilities", lambda: caps)
    claude_cli._WARNED_CAPS.clear()


def test_agentic_appends_max_turns_when_supported(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    _fake_caps(monkeypatch, max_turns=True)
    claude_cli.agentic("hi", model="m", cwd=".", max_turns=40)
    cmd = captured["cmd"]
    assert "--max-turns" in cmd
    assert cmd[cmd.index("--max-turns") + 1] == "40"


def test_agentic_omits_max_turns_when_unsupported(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    _fake_caps(monkeypatch, max_turns=False)
    claude_cli.agentic("hi", model="m", cwd=".", max_turns=40)
    assert "--max-turns" not in captured["cmd"]


def test_agentic_omits_max_turns_when_none(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    _fake_caps(monkeypatch, max_turns=True)
    claude_cli.agentic("hi", model="m", cwd=".", max_turns=None)
    assert "--max-turns" not in captured["cmd"]

def test_agentic_pairs_verbose_with_stream_json(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    _fake_caps(monkeypatch, max_turns=True)
    claude_cli.agentic("hi", model="m", cwd=".")
    cmd = captured["cmd"]
    assert "--verbose" in cmd
    oi = cmd.index("--output-format")
    assert cmd[oi + 1] == "stream-json"
    assert cmd[oi + 2] == "--verbose"


def test_is_pending_result_detects_background_markers():
    assert claude_cli._is_pending_result("__PENDING__") is True
    assert claude_cli._is_pending_result("still executing in background") is True
    assert claude_cli._is_pending_result("Task is still pending") is True
    assert claude_cli._is_pending_result("waiting for sub-agent to finish") is True
    assert claude_cli._is_pending_result("waiting for background subagent") is True
    assert claude_cli._is_pending_result("normal final output") is False


def test_agentic_retries_pending_result_then_succeeds(monkeypatch):
    calls = {"n": 0}

    def fake_rwr(cmd, *, label, **kw):
        calls["n"] += 1
        if calls["n"] == 1:
            return subprocess.CompletedProcess(
                ["claude"], 0,
                json.dumps({"result": "__PENDING__ still executing", "usage": {}}),
                "",
            )
        return subprocess.CompletedProcess(
            ["claude"], 0,
            json.dumps({"result": "final-json", "usage": {}}),
            "",
        )

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    monkeypatch.setattr(claude_cli.time, "sleep", lambda s: None)

    out = claude_cli.agentic("hi", model="m", cwd=".")
    assert out == "final-json"
    assert calls["n"] == 2


def test_agentic_raises_when_pending_persists(monkeypatch):
    calls = {"n": 0}

    def fake_rwr(cmd, *, label, **kw):
        calls["n"] += 1
        return subprocess.CompletedProcess(
            ["claude"], 0,
            json.dumps({"result": "__PENDING__ still executing", "usage": {}}),
            "",
        )

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    monkeypatch.setattr(claude_cli.time, "sleep", lambda s: None)

    with pytest.raises(RuntimeError, match="unfinished background-subagent"):
        claude_cli.agentic("hi", model="m", cwd=".")
    # Initial call + exactly _PENDING_MAX_RETRIES retries.
    assert calls["n"] == claude_cli._PENDING_MAX_RETRIES + 1


def test_agentic_retries_pending_subagent_wording_variant(monkeypatch):
    calls = {"n": 0}

    def fake_rwr(cmd, *, label, **kw):
        calls["n"] += 1
        if calls["n"] == 1:
            return subprocess.CompletedProcess(
                ["claude"], 0,
                json.dumps({"result": "Task is still pending; waiting for sub-agent", "usage": {}}),
                "",
            )
        return subprocess.CompletedProcess(
            ["claude"], 0,
            json.dumps({"result": "final-json", "usage": {}}),
            "",
        )

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    monkeypatch.setattr(claude_cli.time, "sleep", lambda s: None)

    out = claude_cli.agentic("hi", model="m", cwd=".")
    assert out == "final-json"
    assert calls["n"] == 2


# --json-schema — the CLI's structured-output primitive (the via:cli analogue of
# the sdk route's forced emit_structured_response tool). S7/S8 reach it by
# dispatch_prompt lowering response_model to a schema dict.

def test_prompt_emits_json_schema_when_advertised(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    _fake_caps(monkeypatch, json_schema=True)
    schema = {"type": "object", "properties": {"n": {"type": "integer"}}}
    claude_cli.prompt("hi", model="m", json_schema=schema)
    cmd = captured["cmd"]
    assert json.loads(cmd[cmd.index("--json-schema") + 1]) == schema


def test_prompt_embeds_schema_in_prompt_and_warns_when_unadvertised(monkeypatch, capsys):
    """Old build: degrade loudly to an in-prompt schema, never silently drop it."""
    sent = {}

    def fake_rwr(cmd, *, label, **kw):
        sent["cmd"] = cmd
        sent["input"] = kw.get("input")
        return subprocess.CompletedProcess(
            ["claude"], 0, '{"result":"{}","usage":{}}', "")

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    _fake_caps(monkeypatch, json_schema=False)
    schema = {"type": "object", "properties": {"n": {"type": "integer"}}}

    claude_cli.prompt("ask", model="m", json_schema=schema)

    assert "--json-schema" not in sent["cmd"]
    assert "conforming to this JSON Schema" in sent["input"]
    assert json.dumps(schema) in sent["input"]
    assert "WARN" in capsys.readouterr().err


def test_json_schema_capability_defaults_true_when_help_unreadable(monkeypatch):
    """An unreadable `--help` must not downgrade structured output.

    prompt() emitted --json-schema unguarded before this probe existed, so the
    unprobed case has to keep that behavior rather than silently switching every
    S7/S8 call to a prompt-embedded schema.
    """
    monkeypatch.setattr(claude_cli.discovery, "_caps_cache", None)
    monkeypatch.setattr(
        claude_cli.subprocess, "run",
        lambda *a, **kw: (_ for _ in ()).throw(OSError("no binary")))
    caps = claude_cli.discovery._cli_capabilities()
    assert caps["probed"] is False
    assert caps["json_schema"] is True
    # A probe that succeeds but lacks the flag is the only way to get False.
    monkeypatch.setattr(claude_cli.discovery, "_caps_cache", None)
    monkeypatch.setattr(
        claude_cli.subprocess, "run",
        lambda *a, **kw: subprocess.CompletedProcess([], 0, "--print --model", ""))
    caps = claude_cli.discovery._cli_capabilities()
    assert (caps["probed"], caps["json_schema"]) == (True, False)


def test_resume_capable_scans_past_a_banner_line(monkeypatch):
    """A notice/banner line printed before the version must not downgrade a capable CLI
    to the replay-only path; the version may land on any stdout/stderr line."""
    monkeypatch.setattr(
        claude_cli.subprocess, "run",
        lambda *a, **kw: subprocess.CompletedProcess(
            [], 0, "Checking for updates...\n2.1.300 (Claude Code)\n", ""))
    assert claude_cli.discovery._resume_capable() is True


def test_parse_envelope_prefers_structured_output_over_result_string():
    """`structured_output` is the documented home of the --json-schema payload."""
    env = {"type": "result", "result": "prose the model also emitted",
           "structured_output": {"ok": True, "n": 7}, "usage": {}}
    assert json.loads(claude_cli._parse_envelope(json.dumps(env)).text) == {
        "ok": True, "n": 7}
    # streamed/list envelope: same preference off the terminal result event
    lst = [{"type": "assistant", "message": {"content": []}},
           {"type": "result", "result": "prose", "structured_output": {"ok": True}}]
    assert json.loads(claude_cli._parse_envelope(json.dumps(lst)).text) == {"ok": True}


def test_parse_envelope_falls_back_to_result_without_structured_output():
    """No structured_output (every non-schema call) leaves parsing byte-identical."""
    env = {"type": "result", "result": "plain answer", "usage": {}}
    assert claude_cli._parse_envelope(json.dumps(env)).text == "plain answer"
    # A non-serializable / wrong-typed structured_output is ignored, not fatal.
    env["structured_output"] = "not-an-object"
    assert claude_cli._parse_envelope(json.dumps(env)).text == "plain answer"


def test_prompt_uses_json_and_no_verbose(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    _fake_caps(monkeypatch, max_turns=True)
    claude_cli.prompt("hi", model="m")
    cmd = captured["cmd"]
    assert "--verbose" not in cmd
    oi = cmd.index("--output-format")
    assert cmd[oi + 1] == "json"


def test_find_claude_cmd_honors_existing_override(monkeypatch, tmp_path):
    binpath = tmp_path / "claude"
    binpath.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setenv("VVAHARNESS_CLAUDE_BINARY", str(binpath))
    assert claude_cli._find_claude_cmd() == [str(binpath)]


def test_find_claude_cmd_missing_override_falls_back(monkeypatch):
    monkeypatch.setenv("VVAHARNESS_CLAUDE_BINARY", "/no/such/claude-xyz")
    monkeypatch.setattr(claude_cli.os, "name", "posix")
    monkeypatch.setattr(claude_cli.shutil, "which", lambda n: "/usr/bin/claude")
    # bogus override is NOT used; falls back to the PATH-resolved abs path
    assert claude_cli._find_claude_cmd() == ["/usr/bin/claude"]


def test_find_claude_cmd_pins_abs_path_no_override(monkeypatch):
    monkeypatch.delenv("VVAHARNESS_CLAUDE_BINARY", raising=False)
    monkeypatch.setattr(claude_cli.os, "name", "posix")
    monkeypatch.setattr(claude_cli.shutil, "which", lambda n: "/opt/bin/claude")
    # Unix: absolute resolved path, NOT the bare name
    assert claude_cli._find_claude_cmd() == ["/opt/bin/claude"]


def test_find_claude_cmd_bare_fallback_when_unresolvable(monkeypatch):
    monkeypatch.delenv("VVAHARNESS_CLAUDE_BINARY", raising=False)
    monkeypatch.setattr(claude_cli.os, "name", "posix")
    monkeypatch.setattr(claude_cli.shutil, "which", lambda n: None)
    assert claude_cli._find_claude_cmd() == ["claude"]   # last-resort, with warning


def test_which_abs_rejects_relative_hit(monkeypatch):
    # CWE-427: Windows' shutil.which() prepends os.curdir, so a cwd-planted "claude.cmd"
    # resolves to a RELATIVE path ("./claude.cmd") — that must never be trusted.
    monkeypatch.setattr(claude_cli.shutil, "which", lambda n: "./claude.cmd")
    assert claude_cli._which_abs("claude", "claude.cmd") is None


def test_which_abs_accepts_absolute_hit(monkeypatch):
    monkeypatch.setattr(claude_cli.os, "name", "posix")
    monkeypatch.setattr(claude_cli.shutil, "which", lambda n: "/opt/bin/claude")
    assert claude_cli._which_abs("claude") == "/opt/bin/claude"


def test_find_claude_cmd_nt_rejects_cwd_planted_binary(monkeypatch, tmp_path):
    # Simulates: operator cds into a hostile repo containing claude.cmd and runs a scan.
    # shutil.which("claude.cmd") resolves it via the implicit curdir entry; the forged,
    # relative hit must be rejected and NOT used to launch the real work.
    monkeypatch.delenv("VVAHARNESS_CLAUDE_BINARY", raising=False)
    monkeypatch.setattr(claude_cli.os, "name", "nt")
    monkeypatch.setattr(claude_cli.shutil, "which",
                         lambda n: "./claude.cmd" if n in ("claude", "claude.cmd", "claude.CMD") else None)
    assert claude_cli._find_claude_cmd() == ["claude"]  # bare fallback, not the planted binary


@pytest.mark.skipif(
    os.name != "nt",
    reason="the nt install branch resolves an absolute Windows path and then does WindowsPath "
           "filesystem I/O (native.exists()/cli_js.exists()); a POSIX host both fails "
           "WindowsPath.is_absolute() on its tmp paths and cannot instantiate WindowsPath for I/O")
def test_find_claude_cmd_nt_accepts_real_path_install(monkeypatch, tmp_path):
    real = tmp_path / "claude.cmd"
    real.write_text("@echo off\n", encoding="utf-8")
    monkeypatch.delenv("VVAHARNESS_CLAUDE_BINARY", raising=False)
    monkeypatch.setattr(claude_cli.os, "name", "nt")
    monkeypatch.setattr(claude_cli.shutil, "which",
                         lambda n: str(real) if n in ("claude", "claude.cmd", "claude.CMD") else None)
    assert claude_cli._find_claude_cmd() == [str(real)]


def test_find_claude_cmd_nt_sets_no_default_curdir_in_exe_path(monkeypatch):
    monkeypatch.delenv("VVAHARNESS_CLAUDE_BINARY", raising=False)
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    monkeypatch.setattr(claude_cli.os, "name", "nt")
    monkeypatch.setattr(claude_cli.shutil, "which", lambda n: None)
    claude_cli._find_claude_cmd()
    # Hardens the bare-name fallback: CreateProcess must not search the cwd either (CWE-427).
    assert os.environ["NoDefaultCurrentDirectoryInExePath"]


def test_cli_binary_resolves_at_first_use_not_at_import(monkeypatch, tmp_path):
    binary = tmp_path / "cli-stub"
    binary.write_text("", encoding="utf-8")
    monkeypatch.setenv("VVAHARNESS_CLAUDE_BINARY", str(binary))

    assert claude_cli.claude_cmd() == [str(binary)]


def test_conftest_points_the_cli_backend_at_a_fail_fast_binary():
    assert claude_cli.claude_cmd() == ["/usr/bin/false"]


# ─────────────────────────────────────────────────────────────────────────────
# Caller-supplied tools: the CLI runs its loop in a subprocess with only its
# built-in tools, so it cannot carry one (e.g. exploit verification's
# http_request). It must fail loud, before spawning anything, pointing the caller
# at the backends that can (sdk / openai).
# ─────────────────────────────────────────────────────────────────────────────

def test_agentic_rejects_caller_supplied_tools():
    schema = {"name": "http_request", "description": "x",
              "input_schema": {"type": "object", "properties": {}}}
    with pytest.raises(NotImplementedError) as ei:
        claude_cli.agentic("go", model="m", cwd=".",
                           extra_tools=[schema], extra_dispatch=lambda n, a: "x")
    msg = str(ei.value)
    assert "via: sdk" in msg and "via: openai" in msg   # names the way out


def test_parse_envelope_carries_reported_spend():
    """num_turns / total_cost_usd reach the caller; absent stays None, never zero."""
    env = {"result": "ok", "usage": {"input_tokens": 5},
           "num_turns": 4, "total_cost_usd": 0.031}
    res = claude_cli._parse_envelope(json.dumps(env))
    assert (res.turns, res.usd) == (4, 0.031)

    bare = claude_cli._parse_envelope(json.dumps({"result": "ok"}))
    assert bare.turns is None and bare.usd is None


def test_parse_envelope_streamed_shape_carries_spend():
    """The list/stream shape reads spend off the result event, same as the dict shape."""
    env = [{"type": "assistant", "message": {"content": [{"type": "text", "text": "hi"}]}},
           {"type": "result", "result": "ok", "num_turns": 2, "total_cost_usd": 0.5}]
    res = claude_cli._parse_envelope(json.dumps(env))
    assert (res.turns, res.usd) == (2, 0.5)


_JWT = ("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
        ".eyJzdWIiOiJ2dmFoLXNjYW4iLCJleHAiOjIwMDAwMDAwMDB9"
        + "." + "U2VjcmV0U2lnbmF0dXJlTWF0ZXJpYWw" * 4)


def test_format_cli_error_redacts_before_tailing():
    """REGRESSION: redact(_tail(x)) dropped a token's leading `eyJ` anchor.

    _tail keeps only the LAST 1200 chars, so a JWT straddling that cut lost its
    header, stopped matching report.redact's pattern, and the remainder reached
    stderr verbatim. Order must be _tail(redact(x)).
    """
    # Geometry pin: _tail keeps the LAST 1200 chars, so the token must sit far
    # enough from the end that the cut falls INSIDE it -- that is the only shape
    # that ever leaked. Trailing filler pushes the token's head out of the window.
    # Verified separately: redact() masks a whole JWT but leaves ANY suffix
    # fragment of one completely unmasked, which is why the cut position matters.
    trailing = "trailing diagnostic noise; " * 41          # ~1107 chars
    stderr = "leading context\n" + _JWT + "\n" + trailing
    tail_start = len(stderr.strip()) - 1200
    jwt_start = stderr.strip().index(_JWT)
    assert jwt_start < tail_start < jwt_start + len(_JWT), (
        "test is vacuous unless the tail boundary lands inside the token")

    msg = claude_cli._format_cli_error(
        "claude failed", ["claude", "-p"],
        subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr=stderr),
    )
    # No 12-char window of the token may survive anywhere in the message.
    for i in range(len(_JWT) - 12):
        assert _JWT[i:i + 12] not in msg, f"raw token fragment at offset {i} leaked"
    assert "REDACTED" in msg


# ── VVAH-E005 truncation parity, and the silent-continuation data loss ────────
#
# Two distinct output-budget failures on this route, both previously invisible:
#
#  (A) The CLI errors with its own cap message: the
#      terminal event carries api_error_status **null** (not 400) and
#      stop_reason "stop_sequence", so neither field identifies it — the prose is
#      the only signal, which is why the pattern is one shared constant. This
#      used to die as an untyped RuntimeError with no retry, while sdk/openai
#      retried once at a doubled budget and then raised a typed VVAH-E005.
#
#  (B) The CLI does NOT error: it continues the reply across turns and `result`
#      holds only the LAST turn — the reply's whole beginning gone, with
#      is_error false and terminal_reason "completed". prompt() runs `--tools ""`
#      so nothing else can produce a second turn; the text is recovered.

def _cap_error_envelope(cap=1100):
    """The real shape of the cap failure: null status, stop_sequence, is_error."""
    return json.dumps([
        {"type": "assistant", "message": {"content": []}},
        {"type": "result", "is_error": True, "subtype": "success",
         "api_error_status": None, "stop_reason": "stop_sequence",
         "result": (f"API Error: Claude's response exceeded the {cap} output "
                    f"token maximum. To configure this behavior, set the "
                    f"CLAUDE_CODE_MAX_OUTPUT_TOKENS environment variable.")},
    ])


def _ok_envelope(text="fine"):
    return json.dumps({"type": "result", "result": text, "usage": {},
                       "stop_reason": "end_turn"})


def test_truncation_cap_parses_the_number_from_a_null_status_envelope():
    res = _cp(1, stdout=_cap_error_envelope(1100))
    assert claude_cli._truncation_cap(res) == 1100


def test_truncation_cap_falls_back_to_the_raw_blob_without_an_envelope():
    """No parseable envelope: the classifier still sees the prose on stderr."""
    res = _cp(1, stdout="", stderr="exceeded the 512 output token maximum")
    assert claude_cli._truncation_cap(res) == 512


@pytest.mark.parametrize("stdout,stderr", [
    (json.dumps({"type": "result", "is_error": True, "result": "401 nope"}), ""),
    ("", "connection reset"),
    ("", ""),
])
def test_truncation_cap_is_none_for_every_other_failure(stdout, stderr):
    assert claude_cli._truncation_cap(_cp(1, stdout=stdout, stderr=stderr)) is None


def test_cap_error_is_not_classified_transient():
    """It must not burn the backoff ladder before the E005 loop sees it."""
    res = _cp(1, stdout=_cap_error_envelope())
    assert claude_cli._is_transient_failure(res) is False
    assert claude_cli._is_auth_failure(res) is False
    assert claude_cli._is_proxy_failure(res) is False


def test_prompt_retries_once_at_a_doubled_budget_then_succeeds(monkeypatch, capsys):
    seen = []

    def fake_rwr(cmd, *, label, **kw):
        seen.append((kw.get("env") or {}).get("CLAUDE_CODE_MAX_OUTPUT_TOKENS"))
        if len(seen) == 1:
            return _cp(1, stdout=_cap_error_envelope(1000))
        return _cp(0, stdout=_ok_envelope("complete answer"))

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    out = claude_cli.prompt("hi", model="m", max_tokens=1000, tag="s2 threatmodel")

    assert out == "complete answer"
    assert seen == ["1000", "2000"], "the retry must double the budget"
    assert "retry_at=2000" in capsys.readouterr().err


def test_prompt_creates_the_env_dict_when_no_max_tokens_was_set(monkeypatch):
    """env is None whenever the caller passed no max_tokens; the retry must not crash."""
    seen = []

    def fake_rwr(cmd, *, label, **kw):
        seen.append((kw.get("env") or {}).get("CLAUDE_CODE_MAX_OUTPUT_TOKENS"))
        if len(seen) == 1:
            return _cp(1, stdout=_cap_error_envelope(4096))
        return _cp(0, stdout=_ok_envelope())

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    claude_cli.prompt("hi", model="m")
    # First send carried no cap at all; the retry doubles the number the CLI named.
    assert seen == [None, "8192"]


def test_prompt_raises_typed_e005_when_the_retry_also_truncates(monkeypatch):
    from vvaharness.backends.harness.models import TruncatedResponseError

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry",
                        lambda cmd, *, label, **kw: _cp(
                            1, stdout=_cap_error_envelope(1000)))
    before = COUNTERS.snapshot().get("llm_truncated_replies", 0)

    with pytest.raises(TruncatedResponseError) as ei:
        claude_cli.prompt("hi", model="m", max_tokens=1000, tag="s8 chain")

    assert ei.value.error_code == "VVAH-E005"
    assert ei.value.requested == 1000
    assert ei.value.retried == 2000
    assert "after the doubled retry" in str(ei.value)
    assert COUNTERS.snapshot().get("llm_truncated_replies", 0) == before + 1


def test_prompt_raises_without_retry_when_already_at_the_model_cap(monkeypatch):
    """A request already at the output ceiling has no useful doubled retry."""
    from vvaharness.backends.harness.deepagents.limits import MODEL_MAX_OUTPUT_TOKENS
    from vvaharness.backends.harness.models import TruncatedResponseError

    calls = {"n": 0}

    def fake_rwr(cmd, *, label, **kw):
        calls["n"] += 1
        return _cp(1, stdout=_cap_error_envelope(MODEL_MAX_OUTPUT_TOKENS))

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    with pytest.raises(TruncatedResponseError, match="already at the model output cap"):
        claude_cli.prompt("hi", model="m", max_tokens=MODEL_MAX_OUTPUT_TOKENS)
    assert calls["n"] == 1, "no retry when doubling cannot help"


def test_non_truncation_failures_still_raise_the_untyped_cli_error(monkeypatch):
    """Byte-for-byte the old behaviour for every failure that is not a cap overrun."""
    monkeypatch.setattr(claude_cli.retry, "_run_with_retry",
                        lambda cmd, *, label, **kw: _cp(1, stderr="boom"))
    with pytest.raises(RuntimeError, match="claude CLI failed"):
        claude_cli.prompt("hi", model="m")


def test_agentic_salvages_a_wall_clock_timeout_via_resume(monkeypatch):
    """The cheap resume must win before a second full session is ever paid for."""
    calls = {"n": 0}

    def fake_rwr(cmd, *, label, **kw):
        calls["n"] += 1
        raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    monkeypatch.setattr(claude_cli.session, "_finalize_via_resume",
                        lambda sid, **kw: "SALVAGED FINAL ANSWER")
    before = COUNTERS.snapshot().get("cli_timeout_finalized", 0)

    out = claude_cli.agentic("hi", model="m", cwd=".")

    assert out == "SALVAGED FINAL ANSWER"
    assert calls["n"] == 1
    assert COUNTERS.snapshot().get("cli_timeout_finalized", 0) == before + 1


def _refusal_envelope():
    return json.dumps({"type": "result", "subtype": "success", "result": "",
                       "stop_reason": "refusal", "num_turns": 3,
                       "usage": {"input_tokens": 900, "output_tokens": 0}})


def _count_token_banking(monkeypatch):
    banked = []
    # Patch the class: undoing an instance patch leaves an `add` attribute behind
    monkeypatch.setattr(type(claude_cli.TOKENS), "add",
                        lambda _self, usage, **kw: banked.append(usage))
    return banked


def _assert_unchained_refusal(ei, banked):
    from vvaharness.backends.llm.models import ModelRefusal

    assert isinstance(ei.value, ModelRefusal)
    assert ei.value.route == "cli"
    # A chained cause could read as a structured-output re-send cue
    assert ei.value.__cause__ is None and ei.value.__context__ is None
    assert len(banked) == 1 and banked[0]["input_tokens"] == 900


def test_agentic_refusal_stop_raises_model_refusal_after_banking(monkeypatch):
    from vvaharness.backends.llm.models import ModelRefusal

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry",
                        lambda cmd, *, label, **kw: _cp(0, stdout=_refusal_envelope()))
    banked = _count_token_banking(monkeypatch)
    with pytest.raises(ModelRefusal) as ei:
        claude_cli.agentic("hi", model="m", cwd=".", tag="s8")
    _assert_unchained_refusal(ei, banked)


def test_agentic_refusal_on_a_non_zero_exit_is_typed_not_a_cli_failure(monkeypatch):
    from vvaharness.backends.llm.models import ModelRefusal

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry",
                        lambda cmd, *, label, **kw: _cp(1, stdout=_refusal_envelope()))
    banked = _count_token_banking(monkeypatch)
    with pytest.raises(ModelRefusal) as ei:
        claude_cli.agentic("hi", model="m", cwd=".", tag="s8")
    _assert_unchained_refusal(ei, banked)


def test_prompt_refusal_stop_raises_model_refusal_after_banking(monkeypatch):
    from vvaharness.backends.llm.models import ModelRefusal

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry",
                        lambda cmd, *, label, **kw: _cp(0, stdout=_refusal_envelope()))
    banked = _count_token_banking(monkeypatch)
    with pytest.raises(ModelRefusal) as ei:
        claude_cli.prompt("hi", model="m", tag="s7")
    _assert_unchained_refusal(ei, banked)


def test_a_refused_timeout_salvage_raises_instead_of_retrying_the_session(monkeypatch):
    """A refused resume raises; "resume failed" would re-run the whole session."""
    from vvaharness.backends.llm.models import ModelRefusal

    calls = {"n": 0}

    def fake_rwr(cmd, *, label, **kw):
        calls["n"] += 1
        raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    monkeypatch.setattr(claude_cli.process, "_run",
                        lambda cmd, **kw: _cp(0, stdout=_refusal_envelope()))
    _fake_caps(monkeypatch)
    banked = _count_token_banking(monkeypatch)
    with pytest.raises(ModelRefusal) as ei:
        claude_cli.agentic("hi", model="m", cwd=".", tag="s8")
    _assert_unchained_refusal(ei, banked)
    assert calls["n"] == 1


def test_finalize_via_resume_refused_on_a_non_zero_exit_raises(monkeypatch):
    """A resume that exits non-zero on a refusal must raise, never degrade to a silent
    None -- which would read upstream as a bare "resume failed", losing the refusal."""
    from vvaharness.backends.llm.models import ModelRefusal

    refusal_envelope = json.dumps({"type": "result", "subtype": "error", "is_error": True,
                                   "result": "", "stop_reason": "refusal",
                                   "usage": {"output_tokens": 0}})
    monkeypatch.setattr(claude_cli.process, "_run",
                        lambda cmd, **kw: _cp(1, stdout=refusal_envelope, stderr="boom"))
    _fake_caps(monkeypatch)
    fail_detail: dict = {}
    with pytest.raises(ModelRefusal):
        claude_cli._finalize_via_resume(
            "11111111-1111-1111-1111-111111111111", model="m", cwd=".", timeout=10,
            tag="s8", fail_detail=fail_detail)


def test_agentic_timeout_retries_once_then_raises_typed_e008(monkeypatch):
    from vvaharness.backends.harness.models import CallTimeoutError

    calls = {"n": 0}

    def fake_rwr(cmd, *, label, **kw):
        calls["n"] += 1
        raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    monkeypatch.setattr(claude_cli.session, "_finalize_via_resume", lambda sid, **kw: None)
    before = COUNTERS.snapshot().get("llm_call_timeouts", 0)

    with pytest.raises(CallTimeoutError) as ei:
        claude_cli.agentic("hi", model="m", cwd=".", tag="s2")

    assert calls["n"] == 2, "one fresh retry after the failed salvage, then raise"
    assert ei.value.error_code == "VVAH-E008"
    assert "exceeded 3600s" in str(ei.value)
    assert COUNTERS.snapshot().get("llm_call_timeouts", 0) == before + 1


def test_agentic_with_a_stage_session_id_raises_at_once_with_no_salvage(monkeypatch):
    """A stage session id means the stage owns the resume: no in-route salvage or retry."""
    from vvaharness.backends.harness.models import CallTimeoutError

    calls = {"n": 0}
    salvage_calls = []

    def fake_rwr(cmd, *, label, **kw):
        calls["n"] += 1
        raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    monkeypatch.setattr(claude_cli.session, "_recover_timed_out_session",
                        lambda **kw: salvage_calls.append(kw))

    with pytest.raises(CallTimeoutError):
        claude_cli.agentic("hi", model="m", cwd=".", tag="s8", session_id="s8-x")

    assert calls["n"] == 1, "no second attempt once a stage session id is present"
    assert salvage_calls == [], "no in-route salvage once a stage owns the resume"


def test_prompt_wall_clock_is_scaled_by_the_request_factor(monkeypatch):
    seen = {}

    def fake_rwr(cmd, *, label, **kw):
        seen["timeout"] = kw.get("timeout")
        return subprocess.CompletedProcess(
            ["claude"], 0, '{"result":"ok","usage":{}}', "")

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    claude_cli.prompt("hi", model="m", timeout=900, effort="max")
    assert seen["timeout"] == 1080


def test_prompt_wall_clock_unscaled_at_high(monkeypatch):
    seen = {}

    def fake_rwr(cmd, *, label, **kw):
        seen["timeout"] = kw.get("timeout")
        return subprocess.CompletedProcess(
            ["claude"], 0, '{"result":"ok","usage":{}}', "")

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    claude_cli.configure(effort="high")
    claude_cli.prompt("hi", model="m", timeout=900)
    assert seen["timeout"] == 900


def test_prompt_does_not_resend_a_timed_out_call(monkeypatch):
    """A timed-out one-shot call must not be resent identically: nothing about the request
    changes on a repeat, so a budget it already missed cannot fit on a second try. Matches
    the agentic leg's `timeout_retries=0` (`cli/session.py:413`) and the sdk/openai routes,
    which both raise at once on a timeout."""
    from vvaharness.backends.harness.models import CallTimeoutError

    calls = _seq_run_raising(monkeypatch, [subprocess.TimeoutExpired(["claude"], 10)])
    with pytest.raises(CallTimeoutError):
        claude_cli.prompt("hi", model="m")
    assert calls["n"] == 1, "no identical resend of a timed-out one-shot call"


def test_agentic_retries_once_then_raises_typed_e005(monkeypatch):
    from vvaharness.backends.harness.models import TruncatedResponseError

    seen = []

    def fake_rwr(cmd, *, label, **kw):
        seen.append((kw.get("env") or {}).get("CLAUDE_CODE_MAX_OUTPUT_TOKENS"))
        return _cp(1, stdout=_cap_error_envelope(2000))

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    with pytest.raises(TruncatedResponseError):
        claude_cli.agentic("hi", model="m", cwd=".")
    # agentic takes no max_tokens, so the cap the CLI named is the requested value.
    assert seen == [None, "4000"]


@pytest.mark.parametrize("stop", ["watchdog", "wall_clock"])
def test_agentic_counts_a_doubled_retry_finalized_by_resume_as_recovered(monkeypatch, stop):
    """A cap or deadline stop of the doubled session, finalized by resume, counts as recovered."""
    calls = {"n": 0}

    def fake_rwr(cmd, *, label, **kw):
        calls["n"] += 1
        if calls["n"] == 1:
            return _cp(1, stdout=_cap_error_envelope(2000))
        if stop == "wall_clock":
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))
        result = _cp(137, stdout=_ok_envelope("partial"))
        claude_cli._WATCHDOG_STOPPED.add(id(result))
        return result

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    monkeypatch.setattr(claude_cli.session, "_finalize_via_resume", lambda sid, **kw: "FINAL")
    _fake_caps(monkeypatch, max_turns=False)
    before = COUNTERS.snapshot().get("llm_truncated_retry_recovered", 0)

    assert claude_cli.agentic("hi", model="m", cwd=".", max_turns=2) == "FINAL"
    assert COUNTERS.snapshot().get("llm_truncated_retry_recovered", 0) == before + 1


# (B) the silent continuation

def _continued_envelope(head="HEAD-PART ", tail="TAIL-PART"):
    """A 2-turn prompt-mode envelope whose `result` is only the last turn."""
    return json.dumps([
        {"type": "assistant",
         "message": {"content": [{"type": "text", "text": head}]}},
        {"type": "assistant",
         "message": {"content": [{"type": "text", "text": tail}]}},
        {"type": "result", "result": tail, "num_turns": 2, "usage": {},
         "is_error": False, "stop_reason": "end_turn"},
    ])


def test_prompt_recovers_a_reply_the_cli_split_across_turns(monkeypatch, capsys):
    monkeypatch.setattr(claude_cli.retry, "_run_with_retry",
                        lambda cmd, *, label, **kw: _cp(
                            0, stdout=_continued_envelope()))
    before = COUNTERS.snapshot().get("cli_continued_replies", 0)

    out = claude_cli.prompt("hi", model="m", max_tokens=100, tag="s2 threatmodel")

    assert out == "HEAD-PART TAIL-PART", "the reply's beginning must not be lost"
    assert COUNTERS.snapshot().get("cli_continued_replies", 0) == before + 1
    err = capsys.readouterr().err
    assert "split this reply across turns" in err and "turns=2" in err
    assert "s2 threatmodel" in err


def test_agentic_never_stitches_its_turns(monkeypatch):
    """An agentic envelope's turns are tool-call reasoning; `result` is the answer."""
    monkeypatch.setattr(claude_cli.retry, "_run_with_retry",
                        lambda cmd, *, label, **kw: _cp(
                            0, stdout=_continued_envelope()))
    assert claude_cli.agentic("hi", model="m", cwd=".") == "TAIL-PART"


def test_single_turn_replies_are_untouched():
    """The overwhelming majority of calls: parsing stays byte-identical."""
    env = json.dumps([
        {"type": "assistant",
         "message": {"content": [{"type": "text", "text": "some reasoning"}]}},
        {"type": "result", "result": "the answer", "num_turns": 1, "usage": {}},
    ])
    res = claude_cli._parse_envelope(env, stitch_continuations=True)
    assert res.text == "the answer"


def test_stitching_is_refused_when_result_is_not_the_tail():
    """Guard against rewriting a reply that was never a continuation.

    If `result` is a summary (or any text the assistant blocks do not end with),
    the envelope is not one split generation and nothing may be rewritten.
    """
    env = json.dumps([
        {"type": "assistant",
         "message": {"content": [{"type": "text", "text": "aaa"}]}},
        {"type": "assistant",
         "message": {"content": [{"type": "text", "text": "bbb"}]}},
        {"type": "result", "result": "an unrelated summary", "num_turns": 3},
    ])
    res = claude_cli._parse_envelope(env, stitch_continuations=True)
    assert res.text == "an unrelated summary"


# envelope telemetry

def test_parse_envelope_carries_stop_reason_and_model_usage():
    mu = {"claude-haiku-4-5": {"inputTokens": 9, "outputTokens": 136,
                               "costUSD": 0.009164, "maxOutputTokens": 32000}}
    # dict shape
    d = json.dumps({"type": "result", "result": "ok", "stop_reason": "end_turn",
                    "modelUsage": mu})
    res = claude_cli._parse_envelope(d)
    assert (res.stop_reason, res.model_usage) == ("end_turn", mu)
    # list/stream shape — the extraction must exist on BOTH branches
    lst = json.dumps([{"type": "result", "result": "ok",
                       "stop_reason": "tool_use", "modelUsage": mu}])
    res = claude_cli._parse_envelope(lst)
    assert (res.stop_reason, res.model_usage) == ("tool_use", mu)


def test_envelope_telemetry_defaults_to_none_when_absent():
    res = claude_cli._parse_envelope(json.dumps({"type": "result", "result": "x"}))
    assert (res.stop_reason, res.model_usage) == (None, None)
    # Legacy 4-tuple unpacking still works: the new fields are appended defaults.
    text, usage, turns, usd, *_ = res
    assert text == "x"


def test_usage_line_reports_stop_reason_and_the_resolved_model(capsys):
    claude_cli._log_usage(
        {"input_tokens": 10, "output_tokens": 5}, stop_reason="end_turn",
        model_usage={"claude-haiku-4-5": {"costUSD": 0.01}})
    err = capsys.readouterr().err
    assert "stop_reason=end_turn" in err
    assert "model=claude-haiku-4-5=$0.01" in err


def test_usage_line_is_unchanged_without_the_new_fields(capsys):
    claude_cli._log_usage({"input_tokens": 10, "output_tokens": 5})
    assert capsys.readouterr().err.strip() == "[cli] usage: in=10 out=5"


def test_a_proxy_classification_names_its_own_evidence():
    """VVAH-E002 must say WHAT matched, not just print the head of the blob.

    A scan can raise "[VVAH-E002] Proxy/network error" whose message body is the
    CLI's stream-json `init` event -- session_id, tools, model -- in which none of
    the proxy patterns appear, because the message is `blob[:400]` while the match
    sat further down. With `\b407\b` able to fire on any standalone 407 (a path, an
    id), an unevidenced verdict is unfalsifiable for the operator.
    """
    init = ('{"type":"system","subtype":"init","session_id":"abc",'
            '"tools":["Read"],"model":"claude-sonnet-4-6"}')
    padding = "x" * 500
    res = subprocess.CompletedProcess(
        args=["claude"], returncode=1,
        stdout=f"{init}\n{padding}\nCERTIFICATE_VERIFY_FAILED unable to get issuer\n",
        stderr="")
    evidence = claude_cli._proxy_failure_evidence(res)
    assert evidence is not None
    assert "CERTIFICATE_VERIFY_FAILED" in evidence
    # And it still answers the plain predicate the same way.
    assert claude_cli._is_proxy_failure(res) is True


def test_a_clean_init_event_is_not_a_proxy_failure():
    """The init event alone must never be classified as E002."""
    res = subprocess.CompletedProcess(
        args=["claude"], returncode=1,
        stdout='{"type":"system","subtype":"init","session_id":"baeb90ef-3e9c-4041",'
               '"tools":["Glob","Grep","Read"],"model":"claude-sonnet-4-6:1m"}',
        stderr="")
    assert claude_cli._proxy_failure_evidence(res) is None
    assert claude_cli._is_proxy_failure(res) is False


def test_a_407_status_is_evidence_enough():
    res = subprocess.CompletedProcess(
        args=["claude"], returncode=1,
        stdout='{"type":"result","is_error":true,"api_error_status":407,'
               '"result":"proxy authentication required"}',
        stderr="")
    evidence = claude_cli._proxy_failure_evidence(res)
    assert evidence and "407" in evidence


# A per-call `effort` overrides the process-global `cli.effort` on both
# call shapes; `None` keeps the global, and an unknown tier never reaches argv.

def test_prompt_per_call_effort_overrides_the_global(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    _fake_caps(monkeypatch)
    claude_cli.configure(effort="max")
    claude_cli.prompt("hi", model="m", effort="low")
    cmd = captured["cmd"]
    assert cmd.count("--effort") == 1
    assert cmd[cmd.index("--effort") + 1] == "low"


def test_agentic_per_call_effort_overrides_the_global(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    _fake_caps(monkeypatch)
    claude_cli.configure(effort="max")
    claude_cli.agentic("hi", model="m", cwd=".", effort="medium")
    cmd = captured["cmd"]
    assert cmd.count("--effort") == 1
    assert cmd[cmd.index("--effort") + 1] == "medium"


def test_effort_argv_none_keeps_the_global(monkeypatch):
    monkeypatch.setattr(claude_cli.discovery, "_cli_capabilities", lambda: {"effort": True})
    claude_cli.configure(effort="high")
    assert claude_cli._effort_argv(None) == ["--effort", "high"]
    assert claude_cli._effective_effort(None) == "high"


def test_prompt_unknown_per_call_effort_never_reaches_argv(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    _fake_caps(monkeypatch)
    claude_cli.configure(effort="max")
    claude_cli.prompt("hi", model="m", effort="--dangerously-skip-permissions")
    cmd = captured["cmd"]
    assert "--dangerously-skip-permissions" not in cmd
    assert cmd[cmd.index("--effort") + 1] == "max"


def test_a_flag_absent_from_help_is_confirmed_by_a_parse_probe(monkeypatch):
    """ --max-turns is real but missing from --help, so help alone must not veto it."""
    monkeypatch.setattr(claude_cli.discovery, "_caps_cache", None)
    calls: list[list[str]] = []

    def fake_run(argv, *a, **kw):
        calls.append(list(argv))
        if argv[-1] == "--help":
            return subprocess.CompletedProcess([], 0, "--print --model --effort", "")
        if "--version" in argv:
            return subprocess.CompletedProcess([], 0, "2.1.291 (Claude Code)", "")
        sentinel = claude_cli.discovery._PROBE_SENTINELS[0]
        return subprocess.CompletedProcess(
            [], 1, "", f"error: option '--max-turns <turns>' argument '{sentinel}' is invalid")

    monkeypatch.setattr(claude_cli.subprocess, "run", fake_run)
    caps = claude_cli.discovery._cli_capabilities()
    assert caps["max_turns"] is True
    assert caps["effort"] is True
    probed = [c for c in calls if claude_cli.discovery._PROBE_SENTINELS[0] in c]
    assert probed, "a flag missing from --help was never parse-probed"
    assert not any("--effort" == c[1] for c in probed), "a flag present in --help was probed anyway"


def test_the_parse_probe_can_never_reach_the_api(monkeypatch):
    """Both sentinels ride along so argument parsing always fails; the probe must spend nothing."""
    monkeypatch.setattr(claude_cli.discovery, "_caps_cache", None)
    seen: list[list[str]] = []

    def fake_run(argv, *a, **kw):
        seen.append(list(argv))
        return subprocess.CompletedProcess([], 1, "", "error: unknown option '--whatever'")

    monkeypatch.setattr(claude_cli.subprocess, "run", fake_run)
    claude_cli.discovery._parse_probe("--tools")
    assert len(seen) == 1
    argv = seen[0]
    for sentinel in claude_cli.discovery._PROBE_SENTINELS:
        assert sentinel in argv, f"{sentinel} missing; a string-valued flag could consume the other"


def test_a_probe_with_no_recognisable_parse_error_is_not_read_as_support(monkeypatch):
    """Output carrying neither sentinel is inconclusive, so the flag must stay unsupported."""
    monkeypatch.setattr(claude_cli.discovery, "_caps_cache", None)
    monkeypatch.setattr(
        claude_cli.subprocess, "run",
        lambda *a, **kw: subprocess.CompletedProcess([], 0, "something unrelated", ""))
    assert claude_cli.discovery._flag_accepted("--max-turns", "--print --model") is False


def test_a_flag_the_cli_rejects_stays_unsupported(monkeypatch):
    """An `unknown option '<flag>'` reply is the one conclusive negative."""
    monkeypatch.setattr(claude_cli.discovery, "_caps_cache", None)
    monkeypatch.setattr(
        claude_cli.subprocess, "run",
        lambda *a, **kw: subprocess.CompletedProcess(
            [], 1, "", "error: unknown option '--max-turns'"))
    assert claude_cli.discovery._flag_accepted("--max-turns", "--print --model") is False
