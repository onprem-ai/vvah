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

"""Unit tests for vvaharness.backends.llm dispatcher (resolve/prompt/agentic)
and for the shared detection-stage tool guard (validate_detection_tools)."""
import random
import types

import pytest

from vvaharness.backends.llm import registry as llm
from vvaharness.backends.llm.models import (
    DEFAULT_READ_TOOLS,
    is_param_rejection,
    jittered_delay,
    proxy_detail,
    rejection_text,
    validate_detection_tools,
)


# Helpers
class _Cfg:
    """Minimal stand-in for a model config node with attribute access."""

    def __init__(self, **attrs):
        for k, v in attrs.items():
            setattr(self, k, v)


def _make_recording_backend():
    """Return (module-like backend, calls list) recording prompt/agentic calls."""
    calls = []
    backend = types.SimpleNamespace()

    def _prompt(user_prompt, *, model, **kw):
        calls.append(("prompt", user_prompt, model, kw))
        return "PROMPT_RESULT"

    def _agentic(user_prompt, *, model, **kw):
        calls.append(("agentic", user_prompt, model, kw))
        return "AGENTIC_RESULT"

    backend.prompt = _prompt
    backend.agentic = _agentic
    return backend, calls


@pytest.fixture
def patched_backends(monkeypatch):
    """Substitute recording fakes for the three backends.

    Patches ``get_backend``, the dispatcher's single resolution point. The dispatcher no longer
    captures backend modules at import time -- ``_BACKENDS`` holds import paths that are
    resolved on selection -- so there is nothing to patch in that mapping.
    """
    fakes = {via: _make_recording_backend() for via in ("cli", "sdk", "openai")}

    def _get_backend(via, model_id):
        if via not in fakes:
            raise ValueError(f"Unknown backend `via: {via}` for model {model_id}")
        return fakes[via][0]

    monkeypatch.setattr(llm, "get_backend", _get_backend)
    return fakes


# resolve()
def test_resolve_bare_string_routes_to_cli():
    model_id, via, extras = llm.resolve("claude-opus-example")
    assert model_id == "claude-opus-example"
    assert via == "cli"
    assert extras == {}


def test_resolve_id_via_form():
    cfg = _Cfg(id="claude-opus-example", via="sdk")
    model_id, via, extras = llm.resolve(cfg)
    assert model_id == "claude-opus-example"
    assert via == "sdk"
    assert extras == {}


def test_resolve_defaults_via_to_cli_when_absent():
    cfg = _Cfg(id="some-model")
    model_id, via, extras = llm.resolve(cfg)
    assert model_id == "some-model"
    assert via == "cli"
    assert extras == {}


def test_resolve_falsy_via_defaults_to_cli():
    cfg = _Cfg(id="some-model", via=None)
    _, via, _ = llm.resolve(cfg)
    assert via == "cli"


def test_resolve_collects_temperature_extra():
    cfg = _Cfg(id="m", via="sdk", temperature=0.5)
    _, _, extras = llm.resolve(cfg)
    assert extras == {"temperature": 0.5}
    assert isinstance(extras["temperature"], float)


def test_resolve_collects_thinking_budget_and_betas():
    cfg = _Cfg(id="m", via="sdk", thinking_budget=1024, betas=["beta-a", "beta-b"])
    _, _, extras = llm.resolve(cfg)
    assert extras["thinking_budget"] == 1024
    assert isinstance(extras["thinking_budget"], int)
    assert extras["betas"] == ["beta-a", "beta-b"]


def test_resolve_zero_thinking_budget_is_dropped():
    # Source uses `if tb:` so 0 (falsy) must not appear in extras.
    cfg = _Cfg(id="m", via="sdk", thinking_budget=0)
    _, _, extras = llm.resolve(cfg)
    assert "thinking_budget" not in extras


def test_resolve_missing_id_raises():
    cfg = _Cfg(via="sdk")  # no .id
    with pytest.raises(ValueError):
        llm.resolve(cfg)


# Per-model output-token cap

def test_output_cap_of_reads_the_declared_key():
    cfg = _Cfg(id="m", max_tokens=32768)
    assert llm.output_cap_of(cfg) == 32768


@pytest.mark.parametrize("value", [None, 0, -1, "not-a-number"])
def test_output_cap_of_none_for_absent_or_invalid(value):
    cfg = _Cfg(id="m", max_tokens=value)
    assert llm.output_cap_of(cfg) is None


def test_max_tokens_is_a_known_model_node_key():
    assert "max_tokens" in llm.KNOWN_MODEL_NODE_KEYS


def test_clamp_output_tokens_lowers_to_the_cap():
    cfg = _Cfg(id="m", max_tokens=32768)
    assert llm.clamp_output_tokens(64000, cfg) == 32768


def test_clamp_output_tokens_never_raises_a_smaller_request():
    cfg = _Cfg(id="m", max_tokens=32768)
    assert llm.clamp_output_tokens(16000, cfg) == 16000


def test_clamp_output_tokens_passthrough_with_no_declared_cap():
    cfg = _Cfg(id="m")
    assert llm.clamp_output_tokens(64000, cfg) == 64000


def test_clamp_output_tokens_logs_one_record_per_call_naming_the_stage(capsys):
    cfg = _Cfg(id="clamp-warn-model", max_tokens=32768)
    llm.clamp_output_tokens(64000, cfg, tag="s2 threatmodel")
    llm.clamp_output_tokens(64000, cfg, tag="s4 batch[3] threat-t10")
    err = capsys.readouterr().err
    assert err.count("(OUTPUT_TOKENS_CLAMPED)") == 2
    assert "stage=s2" in err
    assert "stage=s4" in err


def test_prompt_clamps_max_tokens_to_the_declared_cap(patched_backends):
    cfg = _Cfg(id="m", via="sdk", max_tokens=32768)
    llm.prompt("x", model=cfg, max_tokens=64000)
    _, sdk_calls = patched_backends["sdk"]
    assert sdk_calls[0][3]["max_tokens"] == 32768


def test_prompt_forwards_output_cap_to_openai_only(patched_backends):
    cfg = _Cfg(id="m", via="openai", max_tokens=32768)
    llm.prompt("x", model=cfg, max_tokens=64000)
    _, oai_calls = patched_backends["openai"]
    assert oai_calls[0][3]["output_cap"] == 32768

    cfg_sdk = _Cfg(id="m", via="sdk", max_tokens=32768)
    llm.prompt("x", model=cfg_sdk, max_tokens=64000)
    _, sdk_calls = patched_backends["sdk"]
    assert "output_cap" not in sdk_calls[0][3]


def test_agentic_clamps_max_output_tokens_to_the_declared_cap(patched_backends):
    cfg = _Cfg(id="m", via="sdk", max_tokens=32768)
    llm.agentic("x", model=cfg, max_output_tokens=64000)
    _, sdk_calls = patched_backends["sdk"]
    assert sdk_calls[0][3]["max_output_tokens"] == 32768


def test_agentic_forwards_output_cap_to_openai_only(patched_backends):
    cfg = _Cfg(id="m", via="openai", max_tokens=32768)
    llm.agentic("x", model=cfg, max_output_tokens=64000)
    _, oai_calls = patched_backends["openai"]
    assert oai_calls[0][3]["output_cap"] == 32768


@pytest.mark.parametrize("override", [True, False, None])
def test_agentic_forwards_use_responses_api_to_openai_only(patched_backends, override):
    """registry.agentic() reads the models-entry override and passes it to openai.agentic()
    next to output_cap, so the preflight probe exercises the SAME transport by construction."""
    cfg = _Cfg(id="m", via="openai", use_responses_api=override)
    llm.agentic("x", model=cfg)
    _, oai_calls = patched_backends["openai"]
    assert oai_calls[0][3]["use_responses_api"] == override
    _, sdk_calls = patched_backends["sdk"]
    llm.agentic("x", model=_Cfg(id="m", via="sdk", use_responses_api=override))
    assert "use_responses_api" not in sdk_calls[0][3]


# prompt() dispatch
def test_prompt_bare_string_dispatches_to_cli(patched_backends):
    out = llm.prompt("hello", model="claude-opus-example")
    assert out == "PROMPT_RESULT"

    _, cli_calls = patched_backends["cli"]
    _, sdk_calls = patched_backends["sdk"]
    assert len(cli_calls) == 1
    assert sdk_calls == []
    kind, up, model_id, kw = cli_calls[0]
    assert kind == "prompt"
    assert up == "hello"
    assert model_id == "claude-opus-example"


def test_prompt_sdk_dispatch(patched_backends):
    cfg = _Cfg(id="claude-opus-example", via="sdk")
    out = llm.prompt("hi", model=cfg)
    assert out == "PROMPT_RESULT"

    _, sdk_calls = patched_backends["sdk"]
    _, cli_calls = patched_backends["cli"]
    assert len(sdk_calls) == 1
    assert cli_calls == []
    assert sdk_calls[0][2] == "claude-opus-example"


def test_prompt_openai_dispatch(patched_backends):
    cfg = _Cfg(id="gpt-example", via="openai")
    out = llm.prompt("hi", model=cfg)
    assert out == "PROMPT_RESULT"

    _, oai_calls = patched_backends["openai"]
    assert len(oai_calls) == 1
    assert oai_calls[0][2] == "gpt-example"


def test_prompt_cli_drops_sdk_only_kwargs(patched_backends):
    # CLI backend has no temperature/thinking/betas flags; dispatcher must strip them.
    llm.prompt(
        "x",
        model="bare-model",
        temperature=0.7,
        thinking_budget=99,
        betas=["b"],
        keep_me="yes",
    )
    _, cli_calls = patched_backends["cli"]
    kw = cli_calls[0][3]
    assert "temperature" not in kw
    assert "thinking_budget" not in kw
    assert "betas" not in kw
    assert kw["keep_me"] == "yes"


def test_prompt_extras_applied_to_sdk(patched_backends):
    cfg = _Cfg(id="m", via="sdk", temperature=0.25)
    llm.prompt("x", model=cfg)
    _, sdk_calls = patched_backends["sdk"]
    kw = sdk_calls[0][3]
    assert kw["temperature"] == 0.25


def test_prompt_caller_kwarg_overrides_extras(patched_backends):
    # extras use setdefault, so an explicit caller kwarg wins.
    cfg = _Cfg(id="m", via="sdk", temperature=0.25)
    llm.prompt("x", model=cfg, temperature=0.99)
    _, sdk_calls = patched_backends["sdk"]
    kw = sdk_calls[0][3]
    assert kw["temperature"] == 0.99


# deepagents is NOT a registry backend
#
# The harness route (backends/llm/deepagents.py) is reached only through explicit
# in-stage branches on the resolved via, never through this dispatcher. These tests
# deliberately do NOT patch above the dispatcher: they exercise the real _BACKENDS
# mapping and the real get_backend(), so re-registering a "deepagents" entry (or
# re-adding provider forwarding to prompt()) must fail here.

def test_registry_backends_are_exactly_cli_openai_sdk():
    # No `deepagents` entry: the registry knows only the three legacy backends.
    assert llm.available() == ["cli", "openai", "sdk"]
    assert set(llm.targets()) == {"cli", "sdk", "openai"}


def test_get_backend_deepagents_raises_unknown_backend():
    # Safety property: a stray registry.prompt()/agentic() call with a
    # via:deepagents model must fail LOUDLY here rather than silently dispatch
    # to some backend. The harness route depends on process-wide configure()
    # state and stage-supplied context that the registry cannot provide, so an
    # unrouted call reaching it would misbehave quietly; every deepagents role
    # goes through its stage's explicit `via` branch instead.
    with pytest.raises(ValueError, match="Unknown backend"):
        llm.get_backend("deepagents", "claude-sonnet-4-6")


def test_prompt_deepagents_via_raises_unknown_backend():
    # Same property one level up: the dispatcher itself refuses via:deepagents.
    cfg = _Cfg(id="claude-sonnet-4-6", via="deepagents")
    with pytest.raises(ValueError, match="Unknown backend"):
        llm.prompt("x", model=cfg)


def test_agentic_deepagents_via_raises_unknown_backend():
    cfg = _Cfg(id="claude-sonnet-4-6", via="deepagents")
    with pytest.raises(ValueError, match="Unknown backend"):
        llm.agentic("x", model=cfg)


@pytest.mark.parametrize("via", ["sdk", "openai", "cli"])
def test_prompt_never_forwards_provider(patched_backends, via):
    # `provider` is a routing hint for preflight and the in-stage harness
    # branches; no registry backend's prompt() accepts it. The dispatcher must
    # never forward it, even when the model config carries one.
    cfg = _Cfg(id="m", via=via, provider="openai")
    llm.prompt("x", model=cfg)
    _, calls = patched_backends[via]
    assert len(calls) == 1
    assert "provider" not in calls[0][3]


def test_prompt_unknown_via_raises(patched_backends):
    cfg = _Cfg(id="m", via="bogus")
    with pytest.raises(ValueError) as ei:
        llm.prompt("x", model=cfg)
    assert "bogus" in str(ei.value)
    # Nothing should have been dispatched.
    for _, calls in patched_backends.values():
        assert calls == []


# agentic() dispatch
def test_agentic_bare_string_dispatches_to_cli(patched_backends):
    out = llm.agentic("go", model="bare-model")
    assert out == "AGENTIC_RESULT"
    _, cli_calls = patched_backends["cli"]
    assert len(cli_calls) == 1
    kind, up, model_id, _ = cli_calls[0]
    assert kind == "agentic"
    assert up == "go"
    assert model_id == "bare-model"


def test_agentic_sdk_dispatch(patched_backends):
    cfg = _Cfg(id="claude-opus-example", via="sdk")
    out = llm.agentic("go", model=cfg)
    assert out == "AGENTIC_RESULT"
    _, sdk_calls = patched_backends["sdk"]
    assert len(sdk_calls) == 1
    assert sdk_calls[0][0] == "agentic"
    assert sdk_calls[0][2] == "claude-opus-example"


def test_agentic_passes_kwargs_through_unmodified(patched_backends):
    # agentic() does NOT strip sdk-only kwargs nor apply extras. The only kwarg it
    # consumes is `cache_prefix` (folded into the user turn — see the fold tests below).
    cfg = _Cfg(id="m", via="sdk", temperature=0.5)
    llm.agentic("go", model=cfg, temperature=0.7, extra="z")
    _, sdk_calls = patched_backends["sdk"]
    kw = sdk_calls[0][3]
    assert kw["temperature"] == 0.7
    assert kw["extra"] == "z"
    assert "cache_prefix" not in kw


@pytest.mark.parametrize("via", ["cli", "sdk", "openai"])
def test_agentic_folds_cache_prefix_for_every_via(patched_backends, via):
    """cache_prefix is folded into the user turn, never forwarded as a kwarg.

    No backend's agentic() accepts it (nor **kwargs), so forwarding raised TypeError
    before any request was built — which surfaced as a blanket per-batch S6
    VERIFY_ERROR on via:cli and a latent identical crash on the S4 agentic path.
    """
    cfg = _Cfg(id="m", via=via)
    out = llm.agentic("BODY", model=cfg, cache_prefix="PREFIX\n\n")
    assert out == "AGENTIC_RESULT"
    _, calls = patched_backends[via]
    kind, user_prompt, _, kw = calls[0]
    assert kind == "agentic"
    assert user_prompt == "PREFIX\n\nBODY"
    assert "cache_prefix" not in kw


@pytest.mark.parametrize("prefix", [None, ""])
def test_agentic_empty_cache_prefix_leaves_prompt_untouched(patched_backends, prefix):
    llm.agentic("BODY", model="bare-model", cache_prefix=prefix)
    _, cli_calls = patched_backends["cli"]
    _, user_prompt, _, kw = cli_calls[0]
    assert user_prompt == "BODY"
    assert "cache_prefix" not in kw


def test_agentic_unknown_via_raises(patched_backends):
    cfg = _Cfg(id="m", via="nope")
    with pytest.raises(ValueError) as ei:
        llm.agentic("go", model=cfg)
    assert "nope" in str(ei.value)
    for _, calls in patched_backends.values():
        assert calls == []


# validate_detection_tools() — the shared detection-stage allowlist guard
#
# s1/s2/s6 all call this single function (backends/llm/models.py, defined
# beside DEFAULT_READ_TOOLS) inline before any model dispatch. Its truth
# table is pinned HERE, once, over every stage config key and every via;
# each stage test file keeps exactly one integration pin proving the guard
# fires through its run() before any model call and that the stage threads
# the resolved via.
#
# Security property: on `via: sdk` an unsupported or mutating tool (Bash,
# Edit, Write, ...) silently delegates the whole agentic call to the Agent
# SDK backend, which can modify the scanned repository; `via: openai` (and
# any other non-cli via, including deepagents and an unresolved None) gets
# the same strict read-only rule. `via: cli` is legitimately exempt:
# cli.py agentic() forwards the allowlist verbatim via --allowedTools and
# never delegates to another backend — Bash on a via:cli role is a shipped,
# documented capability (see AGENTS.md).

_STAGE_KEYS = [
    "step2.allowed_tools",
    "step4.allowed_tools",
    "step6_verify.allowed_tools",
]
_STRICT_VIAS = [None, "sdk", "openai", "deepagents"]
_ALL_VIAS = [*_STRICT_VIAS, "cli"]


@pytest.mark.parametrize("config_key", _STAGE_KEYS)
@pytest.mark.parametrize("via", _STRICT_VIAS)
@pytest.mark.parametrize("bad_tool", ["Bash", "Edit", "Write", "WebFetch"])
def test_detection_guard_rejects_non_read_tools_on_strict_vias(
        config_key, via, bad_tool):
    # A mutating or unknown tool must fail closed before any model call on
    # every via that cannot honour the allowlist itself. The error names the
    # offending tool.
    with pytest.raises(ValueError, match=bad_tool):
        validate_detection_tools(["Read", bad_tool],
                                 config_key=config_key, via=via)


@pytest.mark.parametrize("config_key", _STAGE_KEYS)
@pytest.mark.parametrize("via", _STRICT_VIAS)
def test_detection_guard_error_names_key_permitted_set_and_via(config_key, via):
    with pytest.raises(ValueError) as exc:
        validate_detection_tools(["Bash"], config_key=config_key, via=via)
    msg = str(exc.value)
    assert config_key in msg                      # names the stage config key
    assert "Bash" in msg                          # names the offender
    assert "Glob" in msg and "Grep" in msg and "Read" in msg  # permitted trio
    assert f"via: {via or 'sdk/openai'}" in msg   # names the via it gated


@pytest.mark.parametrize("config_key", _STAGE_KEYS)
@pytest.mark.parametrize("tools", [["Read", "Glob", "Grep", "Bash"], ["Bash"]])
def test_detection_guard_cli_exemption_returns_the_allowlist_verbatim(
        config_key, tools):
    # cli.py agentic() honours --allowedTools itself and never delegates to
    # another backend, so the guard must not remove the shipped Bash-on-cli
    # capability. Verbatim: same names, same order.
    assert validate_detection_tools(
        tools, config_key=config_key, via="cli") == tools


@pytest.mark.parametrize("config_key", _STAGE_KEYS)
@pytest.mark.parametrize("via", _ALL_VIAS)
def test_detection_guard_defaults_to_the_read_only_triple(config_key, via):
    # Key absent (None) → the shared DEFAULT_READ_TOOLS trio on EVERY via —
    # not any older per-stage fallback that silently included Bash.
    out = validate_detection_tools(None, config_key=config_key, via=via)
    assert out == ["Read", "Glob", "Grep"]
    assert out == list(DEFAULT_READ_TOOLS)


@pytest.mark.parametrize("config_key", _STAGE_KEYS)
@pytest.mark.parametrize("via", _ALL_VIAS)
def test_detection_guard_accepts_a_read_only_subset_verbatim(config_key, via):
    assert validate_detection_tools(
        ["Read", "Grep"], config_key=config_key, via=via) == ["Read", "Grep"]


@pytest.mark.parametrize("config_key", _STAGE_KEYS)
@pytest.mark.parametrize("via", _ALL_VIAS)
def test_detection_guard_rejects_yaml_scalar_on_every_via(config_key, via):
    # `allowed_tools: Read` (a YAML scalar, not a list) used to explode into
    # a per-character tool list; it must raise a clear error naming the key,
    # on every via including cli.
    with pytest.raises(ValueError) as exc:
        validate_detection_tools("Read", config_key=config_key, via=via)
    msg = str(exc.value)
    assert config_key in msg
    assert "list" in msg


@pytest.mark.parametrize("config_key", _STAGE_KEYS)
@pytest.mark.parametrize("via", _ALL_VIAS)
def test_detection_guard_rejects_explicit_empty_list_on_every_via(config_key, via):
    # An explicit [] must NOT silently re-grant the default trio (and,
    # forwarded to via:cli, would omit --allowedTools entirely, granting the
    # CLI's own broader default toolset). Fail closed on every via.
    with pytest.raises(ValueError, match="empty") as exc:
        validate_detection_tools([], config_key=config_key, via=via)
    assert config_key in str(exc.value)


@pytest.mark.parametrize("via", _ALL_VIAS)
def test_detection_guard_rejects_non_string_elements_on_every_via(via):
    # A YAML list with a non-string element (e.g. an unquoted number) is a
    # config error, not a tool grant.
    with pytest.raises(ValueError) as exc:
        validate_detection_tools(["Read", 3],
                                 config_key="step4.allowed_tools", via=via)
    assert "step4.allowed_tools" in str(exc.value)


# ── the silently-dropped cli knobs (honest fallback) ─────────────────────────
#
# `temperature`/`thinking_budget`/`betas` on a via:cli model node were popped with
# no trace, so a profile pinning `temperature: 0.4` looked applied and was not —
# and `doctor --cache-probe`'s thinking-on and thinking-off arms are byte-identical
# requests on that route for exactly this reason, which no doc said. No mechanism
# is claimed here (the binary has no such flag); naming the drop IS the fix.

@pytest.fixture(autouse=True)
def _fresh_cli_knob_warnings():
    llm._WARNED_CLI_DROPPED.clear()
    yield
    llm._WARNED_CLI_DROPPED.clear()


@pytest.mark.parametrize("key,value", [
    ("temperature", 0.4),
    ("thinking_budget", 2048),
    ("betas", ["some-beta"]),
])
def test_cli_route_warns_once_about_a_knob_it_cannot_send(patched_backends, capsys,
                                                          key, value):
    cfg = _Cfg(id="claude-x", via="cli", **{key: value})
    llm.prompt("hi", model=cfg)
    err = capsys.readouterr().err
    assert "WARN [cli]" in err
    assert key in err
    assert "cache-probe" in err, "the byte-identical thinking arms must be named"

    llm.prompt("hi", model=cfg)
    assert "WARN [cli]" not in capsys.readouterr().err, "must fire once per process"


def test_the_agentic_path_discloses_it_too(patched_backends, capsys):
    """agentic() never merged extras either, so the pin was doubly invisible there."""
    llm.agentic("go", model=_Cfg(id="claude-x", via="cli", temperature=0.4))
    assert "WARN [cli]" in capsys.readouterr().err


def test_a_cli_role_with_no_such_knobs_is_silent(patched_backends, capsys):
    llm.prompt("hi", model=_Cfg(id="claude-x", via="cli"))
    assert "WARN [cli]" not in capsys.readouterr().err


@pytest.mark.parametrize("via", ["sdk", "openai"])
def test_routes_that_honour_the_knobs_say_nothing(patched_backends, capsys, via):
    llm.prompt("hi", model=_Cfg(id="m", via=via, temperature=0.4))
    assert "WARN [cli]" not in capsys.readouterr().err


# ─────────────────────────────────────────────────────────────────────────────
# ONE VVAH-E003 gate on the agentic seam.
#
# deepagents.agentic and the cli MCP bridge each gate their own final text, but
# cli/sdk/openai agentic() gated nowhere — so an empty or one-word agentic reply
# shipped as success on the three routes this dispatcher owns while the same reply
# was caught on the fourth. One call here covers all three.
# ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("via", ["cli", "sdk", "openai"])
def test_agentic_runs_the_quality_gate_on_every_dispatched_route(monkeypatch,
                                                                patched_backends, via):
    seen = []
    monkeypatch.setattr(
        llm, "check_response_quality",
        lambda text, stage="", **kw: seen.append((text, stage)))
    cfg = _Cfg(id="m", via=via)
    llm.agentic("go", model=cfg, tag="s6 verify[1] f0")
    assert seen == [("AGENTIC_RESULT", "s6 verify[1] f0")]


def test_agentic_gate_reports_the_stage_tag_even_when_absent(monkeypatch,
                                                            patched_backends):
    seen = []
    monkeypatch.setattr(
        llm, "check_response_quality",
        lambda text, stage="", **kw: seen.append(stage))
    llm.agentic("go", model=_Cfg(id="m", via="sdk"))
    assert seen == [""]


def test_agentic_gate_raises_on_a_persistently_degenerate_reply(monkeypatch,
                                                               patched_backends):
    """The real gate, not a stub: three consecutive thin replies for one tag raise."""
    from vvaharness.backends.harness.models import DegenerateResponseError
    from vvaharness.util import response_quality

    response_quality.reset_counters()
    for _, calls in patched_backends.values():
        calls.clear()
    monkeypatch.setitem(patched_backends, "sdk", patched_backends["sdk"])
    backend, _ = patched_backends["sdk"]
    monkeypatch.setattr(backend, "agentic",
                        lambda up, *, model, **kw: "ok", raising=False)
    cfg = _Cfg(id="m", via="sdk")
    llm.agentic("go", model=cfg, tag="gate-probe")
    llm.agentic("go", model=cfg, tag="gate-probe")
    with pytest.raises(DegenerateResponseError):
        llm.agentic("go", model=cfg, tag="gate-probe")
    response_quality.reset_counters()


def test_agentic_gate_does_not_double_gate_the_two_self_gating_routes():
    """The gate is safe HERE precisely because neither self-gating route is reachable:
    `deepagents` is deliberately absent from _BACKENDS, and cli_mcp.agentic_with_tools is
    reached from the dispatch_agentic cli branch, which returns before this function."""
    import inspect

    assert "deepagents" not in llm.targets()
    src = inspect.getsource(llm.agentic)
    assert "check_response_quality" in src
    from vvaharness.backends.llm import cli_mcp
    assert "registry" not in inspect.getsource(cli_mcp.agentic_with_tools)


# ── jittered_delay: the outer retry ladder's anti-lockstep jitter ───────────


def test_jittered_delay_stays_within_the_configured_spread():
    """Every draw lands in [seconds*(1-spread), seconds*(1+spread)], never negative."""
    rng = random.Random(1234)
    lo, hi = 60 * 0.8, 60 * 1.2
    for _ in range(200):
        wait = jittered_delay(60.0, rng=rng)
        assert lo <= wait <= hi


def test_jittered_delay_actually_varies_the_delay():
    """A deterministic seed makes this reproducible: successive draws from the SAME
    call site are not all the same flat number, which is the failure mode this fixes
    -- parallel workers computing an identical backoff and retrying in lockstep."""
    rng = random.Random(42)
    waits = [jittered_delay(60.0, rng=rng) for _ in range(20)]
    assert len(set(waits)) > 1
    assert not any(w == 60.0 for w in waits)


def test_jittered_delay_is_reproducible_for_a_given_seed():
    """Same seed, same sequence -- so a flaky-looking retry test can pin one down."""
    first = [jittered_delay(60.0, rng=random.Random(7)) for _ in range(5)]
    second = [jittered_delay(60.0, rng=random.Random(7)) for _ in range(5)]
    assert first == second


def test_jittered_delay_defaults_to_the_module_global_random(monkeypatch):
    """No ``rng`` kwarg still jitters, via the shared ``random`` instance."""
    monkeypatch.setattr(random, "uniform", lambda a, b: 0.2)
    assert jittered_delay(60.0) == pytest.approx(72.0)


def test_jittered_delay_never_goes_negative_at_full_negative_spread():
    rng = random.Random(0)
    for _ in range(50):
        assert jittered_delay(1.0, spread=1.5, rng=rng) >= 0.0


def test_model_max_retries_matches_the_sdk_openai_literal():
    """The retry-cap constant: MODEL_MAX_RETRIES must equal sdk.py's/openai.py's own
    literal ``max_retries=2`` client kwarg, or the three routes' documented
    9-sends-worst-case parity (docs/USER_GUIDE.md) silently drifts apart -- see
    limits.py's own reasoning for why this is 2, not 4."""
    from vvaharness.backends.harness.deepagents.limits import MODEL_MAX_RETRIES

    assert MODEL_MAX_RETRIES == 2


# The shared parameter-rejection predicate every SDK-backed route delegates to.

class _Status(Exception):
    """SDK-shaped status error: `status_code`, `message`, optional parsed `body`."""

    def __init__(self, message, status_code, body=None):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.body = body


@pytest.mark.parametrize("status, expected", [
    (400, True), (422, True), (401, False), (403, False), (404, False), (429, False),
    (500, False),
])
def test_is_param_rejection_accepts_only_the_param_rejection_statuses(status, expected):
    exc = _Status("reasoning_effort rejected", status)
    assert is_param_rejection(exc, "reasoning_effort") is expected


def test_is_param_rejection_walks_the_cause_chain():
    wrapped = RuntimeError("wrapped")
    wrapped.__cause__ = _Status("Error code: 400 - {'param': 'reasoning.effort'}", 400)
    assert is_param_rejection(wrapped, "reasoning.effort") is True
    assert is_param_rejection(RuntimeError("no chain"), "reasoning.effort") is False


def test_rejection_text_strips_the_request_echoed_by_a_validation_error():
    """Only the pydantic `input` echo is removed; every other body shape renders as the SDK's
    own `.message` does, so nothing that matched before stops matching."""
    echo = _Status("Error code: 422 - ...", 422, body={"detail": [{
        "loc": ["body", "messages"], "msg": "Field required",
        "input": {"reasoning_effort": "high", "temperature": 0}}]})
    text = rejection_text(echo)
    assert "body.messages" in text and "Field required" in text
    assert "reasoning_effort" not in text and "temperature" not in text
    assert is_param_rejection(echo, "reasoning_effort", "temperature") is False
    field = _Status("Error code: 422 - ...", 422, body={"detail": [{
        "loc": ["body", "reasoning", "effort"], "msg": "Input should be 'low'", "input": "max"}]})
    assert is_param_rejection(field, "reasoning.effort") is True
    strings = _Status("Error code: 422 - ...", 422,
                      body={"detail": ["reasoning_effort must be one of low, medium, high"]})
    assert rejection_text(strings) == "reasoning_effort must be one of low, medium, high"
    assert is_param_rejection(strings, "reasoning_effort") is True
    bare = _Status("Error code: 422 - ...", 422,
                   body={"detail": [{"message": "reasoning_effort unsupported"}]})
    assert is_param_rejection(bare, "reasoning_effort") is True
    plain = _Status("Error code: 422 - {'detail': 'bad reasoning_effort'}", 422,
                    body={"detail": "bad reasoning_effort"})
    assert rejection_text(plain) == plain.message


@pytest.mark.parametrize(("body", "marker"), [
    ("Upstream request failed. Error: {'error': {'code': 'cyber_policy'}}", "cyber_policy"),
    ({"message": "m", "code": "cyber_policy"}, "cyber_policy"),
    ({"error": {"message": "x", "param": "reasoning_effort"}}, "reasoning_effort"),
])
def test_rejection_text_reads_the_error_envelope_when_the_message_is_bare(body, marker):
    assert marker in rejection_text(_Status("Error code: 400", 400, body=body))


def test_is_param_rejection_renders_each_link_once(monkeypatch):
    """The body is rendered once per 400/422 link, not once per candidate name."""
    from vvaharness.backends.llm import models

    calls: list[BaseException] = []
    real = models.rejection_text
    monkeypatch.setattr(models, "rejection_text", lambda e: (calls.append(e), real(e))[1])
    exc = _Status("Error code: 422 - ...", 422,
                  body={"detail": [{"loc": ["body", "zzz"], "msg": "nope", "input": {}}]})
    assert models.is_param_rejection(exc, "reasoning_effort", "reasoning.effort") is False
    assert len(calls) == 1


def test_is_model_refusal_rejection_reads_the_legacy_ai_message_shape():
    """The pre-1.7.5 shape (refused message on `.ai_message`) is detected."""
    from vvaharness.backends.llm.models import (
        is_model_refusal_rejection,
        model_refusal_from,
    )

    refused = types.SimpleNamespace(
        response_metadata={"stop_reason": "refusal", "stop_details": {"category": "cyber"}})

    class LegacyRefusal(Exception):
        def __init__(self, msg):
            super().__init__("refused")
            self.ai_message = msg

    exc = LegacyRefusal(refused)
    assert is_model_refusal_rejection(exc) is True
    refusal = model_refusal_from(exc, route="deepagents", stage="s8")
    assert refusal is not None
    assert refusal.category == "cyber"


def test_is_model_refusal_rejection_reads_langchain_cores_raw_message_shape():
    """langchain-core's ModelRefusalError (>=1.7.5) carries the refused message on `.raw_message`."""
    langchain_exceptions = pytest.importorskip("langchain_core.exceptions")
    ModelRefusalError = langchain_exceptions.ModelRefusalError
    from vvaharness.backends.llm.models import (
        is_model_refusal_rejection,
        model_refusal_from,
    )

    refused = types.SimpleNamespace(
        response_metadata={"stop_reason": "refusal",
                           "stop_details": {"category": "reasoning_extraction"}})
    exc = ModelRefusalError("model refused", raw_message=refused)

    assert is_model_refusal_rejection(exc) is True
    refusal = model_refusal_from(exc, route="deepagents", stage="s2")
    assert refusal is not None
    assert refusal.category == "reasoning_extraction"


# reply_finish / finish_truncated: the one cross-route reading of a reply's end marker

@pytest.mark.parametrize("meta, finish", [
    ({"stop_reason": "max_tokens"}, "max_tokens"),
    ({"finish_reason": "length"}, "length"),
    ({"status": "incomplete", "incomplete_details": {"reason": "max_output_tokens"}},
     "max_output_tokens"),
    ({"stop_reason": "end_turn"}, "end_turn"),
    ({}, None),
], ids=["anthropic", "openai-chat", "openai-responses", "clean", "empty"])
def test_reply_finish_reads_every_provider_shape(meta, finish):
    from vvaharness.backends.llm.models import reply_finish

    assert reply_finish(meta) == finish


@pytest.mark.parametrize("finish, truncated", [
    ("max_tokens", True), ("length", True), ("max_output_tokens", True),
    ("model_context_window_exceeded", True),   # a context-window cutoff, not a 400
    ("end_turn", False), ("content_filter", False), ("refusal", False), (None, False),
])
def test_finish_truncated_marks_only_the_output_cutoffs(finish, truncated):
    from vvaharness.backends.llm.models import finish_truncated

    assert finish_truncated(finish) is truncated


@pytest.mark.parametrize("finish", [{"type": "stop"}, ["length"], {"reason": "max_tokens"}])
def test_finish_truncated_tolerates_non_string_markers(finish):
    """Neither SDK validates the field (construct_type), so a structured value must not raise."""
    from vvaharness.backends.llm.models import finish_truncated

    assert finish_truncated(finish) is False


def test_reply_truncated_tolerates_structured_finish_reason():
    from langchain_core.messages import AIMessage

    from vvaharness.backends.harness.deepagents.translate import reply_truncated

    msg = AIMessage(content="x", response_metadata={"finish_reason": {"type": "stop"}})
    assert reply_truncated([msg]) is False


def test_effort_rejections_probe_once_claims_a_key_exactly_once():
    """The check-and-add is atomic: a second probe_once() on the same key must not re-claim it."""
    from vvaharness.backends.llm.models import EFFORT_REJECTIONS

    EFFORT_REJECTIONS.clear()
    try:
        assert EFFORT_REJECTIONS.probe_once(("m", "max")) is True
        assert ("m", "max") in EFFORT_REJECTIONS.server_error_probed
        assert EFFORT_REJECTIONS.probe_once(("m", "max")) is False
    finally:
        EFFORT_REJECTIONS.clear()


class _FakeTierRejection(Exception):
    def __init__(self, message, status_code=400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def test_step_down_takes_the_highest_listed_value_below_sent():
    """Step to the HIGHEST listed value below `sent`, not the blunt max->high rung."""
    from vvaharness.backends.llm.models import EFFORT_REJECTIONS, step_down

    EFFORT_REJECTIONS.clear()
    exc = _FakeTierRejection(
        "Unsupported value: 'reasoning_effort' does not support 'max' with this model. "
        "Supported values are: 'none', 'low', 'medium', 'high', and 'xhigh'.")
    try:
        assert step_down("m", "max", exc) == "xhigh"
    finally:
        EFFORT_REJECTIONS.clear()


def test_step_down_classifies_a_pydantic_truncated_literal_error_body_as_a_tier():
    """pydantic's truncated enum message ("'me...") must still be read as a value list, not a
    field-wide drop -- 'me' resolves unambiguously to 'medium' among the known tier names."""
    from vvaharness.backends.llm.models import EFFORT_REJECTIONS, step_down

    EFFORT_REJECTIONS.clear()
    exc = _FakeTierRejection(
        "1 validation error for ChatCompletion\nbody -> reasoning_effort\n  literal_error, "
        "Input should be 'none', 'low', 'me... (type=literal_error)", status_code=422)
    try:
        assert step_down("m", "medium", exc) == "low"
    finally:
        EFFORT_REJECTIONS.clear()


def test_step_down_does_not_treat_an_unrelated_quoted_token_as_a_listed_value():
    """A quoted token that happens to uniquely prefix a tier name, but was never offered as a
    gateway value (the body names no value list at all), must not be read as one."""
    from vvaharness.backends.llm.models import EFFORT_REJECTIONS, step_down

    EFFORT_REJECTIONS.clear()
    exc = _FakeTierRejection(
        "reasoning_effort rejected: parameter 'mini_batch_size' is not configurable")
    try:
        assert step_down("m", "high", exc) == "low"
    finally:
        EFFORT_REJECTIONS.clear()


def test_step_down_excludes_none_from_the_candidates_on_responses():
    """'none' must never be sent on the Responses transport, including as a
    gateway-listed value step_down would otherwise pick as the highest one below `sent`."""
    from vvaharness.backends.llm.models import (
        EFFORT_REJECTIONS,
        TRANSPORT_RESPONSES,
        step_down,
    )

    EFFORT_REJECTIONS.clear()
    exc = _FakeTierRejection(
        "Unsupported value: 'reasoning_effort' does not support 'low' with this model. "
        "Supported values are: 'none', 'low', 'medium', and 'high'.")
    try:
        assert step_down("m", "low", exc, TRANSPORT_RESPONSES) is None
    finally:
        EFFORT_REJECTIONS.clear()


def test_step_down_falls_back_to_the_blunt_ladder_with_no_value_list():
    """A body naming no values at all keeps today's max -> high ladder rung."""
    from vvaharness.backends.llm.models import EFFORT_REJECTIONS, step_down

    EFFORT_REJECTIONS.clear()
    exc = _FakeTierRejection("invalid value for reasoning_effort")
    try:
        assert step_down("m", "max", exc) == "high"
    finally:
        EFFORT_REJECTIONS.clear()


def test_effort_after_rejections_remembers_a_tier_per_transport():
    """A tier rejected on Responses must not retire it on Chat: the two legs' value lists
    differ, so a rejection learned on one must never silently retire that tier on the other."""
    from vvaharness.backends.llm.models import (
        EFFORT_REJECTIONS,
        TRANSPORT_CHAT,
        TRANSPORT_RESPONSES,
        effort_after_rejections,
        step_down,
    )

    EFFORT_REJECTIONS.clear()
    exc = _FakeTierRejection("invalid value for reasoning_effort")
    try:
        step_down("m", "max", exc, TRANSPORT_RESPONSES)
        assert effort_after_rejections("m", "max", TRANSPORT_RESPONSES) == "high"
        assert effort_after_rejections("m", "max", TRANSPORT_CHAT) == "max"
        assert effort_after_rejections("m", "max") == "max"  # default stays Chat
    finally:
        EFFORT_REJECTIONS.clear()


def test_is_responses_shape_rejection_excludes_an_effort_subject():
    """A reasoning_effort-field rejection must not ALSO read as a transport-shape rejection."""
    from vvaharness.backends.llm.models import is_responses_shape_rejection

    not_found = _FakeTierRejection("no such route", status_code=404)
    assert is_responses_shape_rejection(not_found) is True

    unsupported_param = _FakeTierRejection("Unsupported parameter: 'include' is not supported")
    assert is_responses_shape_rejection(unsupported_param) is True

    effort_field = _FakeTierRejection("Unknown parameter: 'reasoning_effort'")
    assert is_responses_shape_rejection(effort_field) is False


def test_turn_timeout_bounds_to_the_remaining_session_budget(monkeypatch):
    """The per-send timeout never exceeds what the session clock has left, floored at 1s."""
    import vvaharness.backends.llm.models as models_mod
    from vvaharness.backends.llm.models import turn_timeout

    assert turn_timeout(0.0, None, 900.0) == 900.0  # no session budget: unchanged (today's path)
    # session_t0=100, budget=150s: 40s elapsed by t=140 leaves 110s, under request_timeout.
    monkeypatch.setattr(models_mod.time, "monotonic", lambda: 140.0)
    assert turn_timeout(100.0, 150.0, 900.0) == 110.0
    # 300s elapsed by t=400 is past the 150s budget: floored at 1.0s, not <=0.
    monkeypatch.setattr(models_mod.time, "monotonic", lambda: 400.0)
    assert turn_timeout(100.0, 150.0, 900.0) == 1.0


def test_turn_timeout_treats_a_zero_session_budget_as_configured_not_absent():
    """A session budget of exactly 0.0 is a real, already-exhausted budget: it must floor at
    1.0s like any other past-deadline budget, not read as `None` and skip enforcement."""
    from vvaharness.backends.llm.models import turn_timeout

    assert turn_timeout(0.0, 0.0, 900.0) == 1.0


def test_transport_memory_chat_only_is_the_deepagents_alias():
    """One shared memory: the openai route and the deepagents client's own-named set are the
    SAME object, so a model learned Chat-only on either route is Chat-only on both."""
    from vvaharness.backends.harness.deepagents.options import model_building
    from vvaharness.backends.llm.models import TRANSPORT_MEMORY

    assert model_building._CHAT_COMPLETIONS_ONLY_MODELS is TRANSPORT_MEMORY.chat_only


def test_plain_http_connection_failure_is_not_a_proxy_failure():
    """TLS and proxies are optional: a refused plain-HTTP connect must stay retryable."""
    assert proxy_detail(ConnectionError("All connection attempts failed")) is None
    assert proxy_detail(ConnectionError("Tunnel connection failed: 403 Forbidden")) is not None
