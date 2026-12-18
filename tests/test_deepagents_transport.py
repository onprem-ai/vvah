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

"""OpenAI-branch transport selection on the deepagents route.

Covers the single resolution rule (config override, then the learned
``_CHAT_COMPLETIONS_ONLY_MODELS`` set, then the Responses default; N/A on the
Anthropic route), the Responses constructor trio
(``use_responses_api``/``store``/``include``) on a real ``ChatOpenAI``, and
the cache rule: the transport is resolved BEFORE the
cache key is built, so a learned flip is a cache miss that rebuilds the model
rather than an unbounded retry on the stale instance. The parent graph and
its subagent specs must resolve the same transport — a split would pass a
single-shot probe and fail only on dispatch.

The differential first-call fallback (client.py) is covered at both harness
seams: an unproven model falls back on ANY first-call error, a proven model
only on a Responses shape rejection (404, or 400 naming an unsupported
parameter), a config-pinned model never falls back, and a fallback whose
retry ALSO fails un-learns the model and surfaces the original error. No test
opens a socket — the autouse ``_deny_network`` fixture in conftest.py
enforces that.
"""

from __future__ import annotations

import asyncio
from collections.abc import Generator
from pathlib import Path
from typing import ClassVar, cast

import pytest
from fixtures.deepagents_scaffolding import fake_model
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_openai import ChatOpenAI
from langgraph.graph.state import CompiledStateGraph

from vvaharness.backends.harness.deepagents import client as da_client
from vvaharness.backends.harness.deepagents.limits import MODEL_MAX_RETRIES
from vvaharness.backends.harness.deepagents.models import CompiledGraph
from vvaharness.backends.harness.deepagents.options import (
    graph_builder as _da_graph_builder,
)
from vvaharness.backends.harness.deepagents.options import model_building
from vvaharness.backends.harness.deepagents.options import (
    subagents as _da_subagents,
)
from vvaharness.backends.harness.deepagents.options.model_building import (
    build_model,
    build_model_cached,
    resolve_use_responses_api,
)
from vvaharness.backends.harness.deepagents.options.streaming import (
    build_streaming_agent,
)
from vvaharness.backends.harness.deepagents.options.tool_call_state import (
    TOOL_CALL_STATE_KEY,
    TOOL_STATE_CAPTURED_COUNTER,
)
from vvaharness.backends.harness.models import (
    HarnessProcessError,
    HarnessSessionInit,
    OneShotOptions,
    StreamingOptions,
    SubagentDefinition,
    ToolPolicy,
)
from vvaharness.util.counters import COUNTERS
from vvaharness.util.exceptions import exception_chain

_ENV = {"OPENAI_API_KEY": "sk-test"}
_ANTHROPIC_ENV = {"ANTHROPIC_API_KEY": "sk-ant"}

_FALLBACK_COUNTER = da_client._RESPONSES_FALLBACK_COUNTER


@pytest.fixture(autouse=True)
def _clear_learned_transport_state() -> Generator[None]:
    """Reset the learned/proven transport sets and the model cache around each test."""
    for registry in (
        model_building._CHAT_COMPLETIONS_ONLY_MODELS,
        da_client._RESPONSES_PROVEN_MODELS,
        da_client._TRANSPORT_FALLBACK_WARNED,
    ):
        registry.clear()
    model_building._model_cache.clear()
    yield
    for registry in (
        model_building._CHAT_COMPLETIONS_ONLY_MODELS,
        da_client._RESPONSES_PROVEN_MODELS,
        da_client._TRANSPORT_FALLBACK_WARNED,
    ):
        registry.clear()
    model_building._model_cache.clear()


def _as_openai(chat: BaseChatModel) -> ChatOpenAI:
    """Narrow a built model to ChatOpenAI so field assertions typecheck."""
    assert isinstance(chat, ChatOpenAI)
    return chat


# Resolution rule


def test_resolve_defaults_to_responses_on_the_openai_route() -> None:
    """No override, nothing learned: an OpenAI-routed model resolves to Responses."""
    assert resolve_use_responses_api("gpt-5.5", "openai", None) is True


def test_resolve_override_false_pins_chat_completions() -> None:
    """A config ``use_responses_api: false`` wins over the default."""
    assert resolve_use_responses_api("gpt-5.5", "openai", False) is False


def test_resolve_override_true_beats_a_learned_rejection() -> None:
    """A config ``use_responses_api: true`` wins over the learned set, disabling learning."""
    model_building._CHAT_COMPLETIONS_ONLY_MODELS.add("gpt-5.5")
    assert resolve_use_responses_api("gpt-5.5", "openai", True) is True


def test_resolve_learned_model_falls_back_to_chat_completions() -> None:
    """A model in the learned set resolves to Chat Completions without an override."""
    model_building._CHAT_COMPLETIONS_ONLY_MODELS.add("gpt-5.5")
    assert resolve_use_responses_api("gpt-5.5", "openai", None) is False


def test_resolve_is_not_applicable_on_the_anthropic_route() -> None:
    """The Anthropic route has no OpenAI transport: None, whatever the override says."""
    assert resolve_use_responses_api("claude-sonnet-4-6", "anthropic", None) is None
    assert resolve_use_responses_api("claude-sonnet-4-6", None, False) is None


# Constructor fields, on real ChatOpenAI instances


def test_build_model_defaults_to_responses_with_store_off() -> None:
    """The default OpenAI-branch build carries the full Responses trio."""
    chat = _as_openai(build_model("gpt-5.5", _ENV, "openai"))
    assert chat.use_responses_api is True
    assert chat.store is False
    assert chat.include == ["reasoning.encrypted_content"]


def test_build_model_override_false_builds_chat_completions() -> None:
    """A pinned-off model is built on Chat Completions with no Responses extras."""
    chat = _as_openai(build_model("gpt-5.5", _ENV, "openai", use_responses_api=False))
    assert chat.use_responses_api is False
    assert chat.store is None
    assert chat.include is None


def test_build_model_learned_model_builds_chat_completions() -> None:
    """A learned rejection flips the built transport without any config change."""
    model_building._CHAT_COMPLETIONS_ONLY_MODELS.add("gpt-5.5")
    chat = _as_openai(build_model("gpt-5.5", _ENV, "openai"))
    assert chat.use_responses_api is False


def test_build_model_anthropic_route_is_untouched() -> None:
    """The Anthropic branch never sees the transport kwargs."""
    chat = build_model("claude-sonnet-4-6", _ANTHROPIC_ENV, "anthropic",
                       use_responses_api=True)
    assert not hasattr(chat, "use_responses_api")


def test_build_model_anthropic_streams() -> None:
    """The anthropic provider branch streams: a gateway or proxy can cut off a long non-streamed reply."""
    chat = build_model("claude-sonnet-4-6", _ANTHROPIC_ENV, "anthropic")
    assert chat.streaming is True
    assert chat._should_stream(async_api=True)


def test_build_model_anthropic_carries_the_429_retry_ladder() -> None:
    """The deepagents Anthropic client's SDK-layer retries match sdk.py/openai.py's
    own literal ``max_retries=2`` (each keeps its own literal deliberately, so this
    constant is checked against
    the shared 9-sends-worst-case budget, not against a second literal to drift
    against)."""
    chat = build_model("claude-sonnet-4-6", _ANTHROPIC_ENV, "anthropic")
    assert chat.max_retries == MODEL_MAX_RETRIES
    assert MODEL_MAX_RETRIES == 2

    # Parity check: this backend's own outer wrapper ladder (deepagents.py's
    # _run_with_retry, _TRANSIENT_ATTEMPTS=3) multiplies on top of every SDK-layer
    # send, exactly as sdk.py/openai.py's 3-attempt wrapper multiplies on top of
    # their own literal-2 client. Both land on the same worst case: raising
    # MODEL_MAX_RETRIES to 4 would silently blow that budget from 9 to 15.
    from vvaharness.backends.llm.deepagents import _TRANSIENT_ATTEMPTS

    worst_case_sends = _TRANSIENT_ATTEMPTS * (1 + MODEL_MAX_RETRIES)
    assert worst_case_sends == 9


# Cache rule — resolve BEFORE keying


def test_build_model_cached_misses_after_a_learned_flip() -> None:
    """Learning a rejection must invalidate the cache: same args, new instance."""
    first = _as_openai(build_model_cached("gpt-5.5", _ENV, "openai"))
    assert first.use_responses_api is True
    model_building._CHAT_COMPLETIONS_ONLY_MODELS.add("gpt-5.5")
    second = _as_openai(build_model_cached("gpt-5.5", _ENV, "openai"))
    assert second is not first
    assert second.use_responses_api is False


def test_build_model_cached_keys_on_the_override() -> None:
    """Two override values must not share a cached model instance."""
    on = _as_openai(build_model_cached("gpt-5.5", _ENV, "openai", None, True))
    off = _as_openai(build_model_cached("gpt-5.5", _ENV, "openai", None, False))
    assert on is not off
    assert on.use_responses_api is True
    assert off.use_responses_api is False


def test_build_model_cached_hits_when_the_resolution_is_stable() -> None:
    """Unchanged inputs keep sharing one instance — the cache still caches."""
    first = build_model_cached("gpt-5.5", _ENV, "openai")
    second = build_model_cached("gpt-5.5", _ENV, "openai")
    assert first is second


# Parent/subagent agreement


def test_parent_and_subagent_graphs_resolve_the_same_transport(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Every model resolution in one streaming build sees the same override.

    The parent graph, the persona subagents and the general-purpose shadow all
    resolve through ``build_model_cached``; a site that dropped the override
    would silently run a different transport than the rest of the session.
    """
    seen: list[bool | None] = []
    stub = fake_model([])

    def recording(
        _model_id: str,
        _env: dict[str, str],
        _provider: str | None = None,
        _effort: str | None = None,
        use_responses_api: bool | None = None,
        think_in_prompt: bool = False,
    ) -> BaseChatModel:
        seen.append(use_responses_api)
        return stub

    monkeypatch.setattr(_da_graph_builder, "build_model_cached", recording)
    monkeypatch.setattr(_da_subagents, "build_model_cached", recording)
    options = StreamingOptions(
        model="gpt-5.5",
        model_provider="openai",
        use_responses_api=False,
        cwd=tmp_path,
        env=dict(_ENV),
        tool_policy=ToolPolicy(),
        agents={
            "reviewer": SubagentDefinition(
                name="reviewer", description="reviews", prompt="review"
            ),
        },
    )
    build_streaming_agent(options)
    assert len(seen) >= 3  # parent + persona + general-purpose shadow
    assert set(seen) == {False}


# Differential first-call fallback — stubbed harness seams


class _GenericFailureError(Exception):
    """A first-call failure with no status_code: any error fells an unproven model."""


class _StatusFailureError(Exception):
    """A provider-shaped failure carrying an HTTP status code."""

    def __init__(self, message: str, status_code: int) -> None:
        """Carry the message and an OpenAI-SDK-shaped status_code."""
        super().__init__(message)
        self.status_code = status_code


class _ScriptedOneshotGraph:
    """Fake CompiledStateGraph raising scripted errors, then succeeding."""

    def __init__(self, errors: list[Exception]) -> None:
        """Raise each of *errors* in order; succeed afterwards."""
        self.errors = list(errors)
        self.calls = 0

    async def ainvoke(self, *_args: object, **_kwargs: object) -> dict[str, object]:
        """Replay the scripted failure, or an empty terminal state."""
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)
        return {"messages": []}


def _openai_oneshot_options(
    tmp_path: Path, use_responses_api: bool | None = None
) -> OneShotOptions:
    return OneShotOptions(
        model="gpt-5.5",
        model_provider="openai",
        use_responses_api=use_responses_api,
        cwd=tmp_path,
        env=dict(_ENV),
    )


def _patch_oneshot(
    monkeypatch: pytest.MonkeyPatch, graph: _ScriptedOneshotGraph
) -> None:
    compiled = CompiledGraph(
        graph=cast("CompiledStateGraph", graph),
        config={"configurable": {"thread_id": "t"}},
    )
    monkeypatch.setattr(da_client, "build_oneshot_options", lambda _options: compiled)


def test_oneshot_unproven_model_falls_back_on_any_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An unproven model's first-call failure learns, warns once, and retries."""
    graph = _ScriptedOneshotGraph([_GenericFailureError("boom")])
    _patch_oneshot(monkeypatch, graph)
    harness = da_client.DeepAgentHarness()

    result = asyncio.run(harness.run_oneshot("hi", _openai_oneshot_options(tmp_path)))
    assert graph.calls == 2
    assert not result.is_error
    assert "gpt-5.5" in model_building._CHAT_COMPLETIONS_ONLY_MODELS
    assert COUNTERS.get(_FALLBACK_COUNTER) == 1
    assert capsys.readouterr().err.count("Responses API") == 1


def test_oneshot_unproven_model_never_falls_back_on_a_cyber_policy_block(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from fixtures.gateway_errors import real_openai_error

    block = real_openai_error(400, {"code": 400, "error": (
        "Upstream request failed for model m. Error: Error code: 400 - {'error': "
        "{'message': 'This content was flagged for possible cybersecurity risk.', "
        "'type': 'invalid_request_error', 'param': None, 'code': 'cyber_policy'}}")})
    graph = _ScriptedOneshotGraph([block])
    _patch_oneshot(monkeypatch, graph)
    harness = da_client.DeepAgentHarness()

    with pytest.raises(type(block)):
        asyncio.run(harness.run_oneshot("hi", _openai_oneshot_options(tmp_path)))
    assert graph.calls == 1
    assert "gpt-5.5" not in model_building._CHAT_COMPLETIONS_ONLY_MODELS


def test_oneshot_both_transports_failing_raises_the_original_and_unlearns(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """When the Chat Completions retry also fails, the ORIGINAL error surfaces."""
    original = _GenericFailureError("responses outage")
    graph = _ScriptedOneshotGraph([original, _GenericFailureError("retry outage")])
    _patch_oneshot(monkeypatch, graph)
    harness = da_client.DeepAgentHarness()

    with pytest.raises(_GenericFailureError) as excinfo:
        asyncio.run(harness.run_oneshot("hi", _openai_oneshot_options(tmp_path)))
    assert excinfo.value is original
    assert graph.calls == 2
    assert "gpt-5.5" not in model_building._CHAT_COMPLETIONS_ONLY_MODELS


def test_oneshot_proven_model_does_not_retry_a_transient_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A proven Responses model keeps its transport through a 500."""
    da_client._RESPONSES_PROVEN_MODELS.add("gpt-5.5")
    graph = _ScriptedOneshotGraph([_StatusFailureError("upstream error", 500)])
    _patch_oneshot(monkeypatch, graph)
    harness = da_client.DeepAgentHarness()

    with pytest.raises(_StatusFailureError):
        asyncio.run(harness.run_oneshot("hi", _openai_oneshot_options(tmp_path)))
    assert graph.calls == 1
    assert "gpt-5.5" not in model_building._CHAT_COMPLETIONS_ONLY_MODELS


@pytest.mark.parametrize(
    "error",
    [
        _StatusFailureError("not found", 404),
        _StatusFailureError("Unsupported parameter: 'store'", 400),
        _StatusFailureError("Unknown parameter: 'include'", 400),
        _StatusFailureError("Unsupported parameter: 'store'", 422),
    ],
)
def test_oneshot_proven_model_falls_back_on_a_shape_rejection(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, error: Exception
) -> None:
    """Even a proven model falls back when the endpoint rejects the request shape."""
    da_client._RESPONSES_PROVEN_MODELS.add("gpt-5.5")
    graph = _ScriptedOneshotGraph([error])
    _patch_oneshot(monkeypatch, graph)
    harness = da_client.DeepAgentHarness()

    result = asyncio.run(harness.run_oneshot("hi", _openai_oneshot_options(tmp_path)))
    assert graph.calls == 2
    assert not result.is_error
    assert "gpt-5.5" in model_building._CHAT_COMPLETIONS_ONLY_MODELS


@pytest.mark.parametrize("pin", [True, False])
def test_oneshot_config_pinned_transport_never_falls_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, pin: bool
) -> None:
    """A config-pinned model propagates its failure; the operator chose the transport."""
    graph = _ScriptedOneshotGraph([_GenericFailureError("boom")])
    _patch_oneshot(monkeypatch, graph)
    harness = da_client.DeepAgentHarness()

    with pytest.raises(_GenericFailureError):
        asyncio.run(
            harness.run_oneshot("hi", _openai_oneshot_options(tmp_path, pin))
        )
    assert graph.calls == 1
    assert "gpt-5.5" not in model_building._CHAT_COMPLETIONS_ONLY_MODELS
    assert COUNTERS.get(_FALLBACK_COUNTER) == 0


def test_oneshot_success_marks_the_model_proven(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A completed Responses call promotes the model out of any-error fallback."""
    graph = _ScriptedOneshotGraph([])
    _patch_oneshot(monkeypatch, graph)
    harness = da_client.DeepAgentHarness()

    asyncio.run(harness.run_oneshot("hi", _openai_oneshot_options(tmp_path)))
    assert "gpt-5.5" in da_client._RESPONSES_PROVEN_MODELS


class _ScriptedStreamingGraph:
    """Fake CompiledStateGraph whose astream raises scripted errors, then completes."""

    def __init__(self, errors: list[Exception], events: list[tuple] | None = None) -> None:
        """Raise each of *errors* in order; complete with no events afterwards.

        *events* (default none, matching every caller before this parameter
        existed) are yielded, in order, on the call that raises the FIRST
        scripted error — modelling tokens the provider already streamed
        (and billed) before that attempt failed.
        """
        self.errors = list(errors)
        self.events = list(events) if events else []
        self.calls = 0

    async def astream(self, *_args: object, **_kwargs: object):
        """Replay the scripted failure before yielding, or complete empty."""
        self.calls += 1
        if self.errors:
            for event in self.events:
                yield event
            raise self.errors.pop(0)
        return
        yield  # pragma: no cover

    async def aget_state(self, *_args: object, **_kwargs: object) -> object:
        """Report no initialised state, matching a fresh checkpoint."""
        raise ValueError("no state")


def _openai_streaming_options(
    tmp_path: Path, use_responses_api: bool | None = None
) -> StreamingOptions:
    return StreamingOptions(
        model="gpt-5.5",
        model_provider="openai",
        use_responses_api=use_responses_api,
        cwd=tmp_path,
        env=dict(_ENV),
    )


def _drain_streaming(
    monkeypatch: pytest.MonkeyPatch,
    graph: _ScriptedStreamingGraph,
    options: StreamingOptions,
) -> list[object]:
    compiled = CompiledGraph(
        graph=cast("CompiledStateGraph", graph),
        config={"configurable": {"thread_id": "t"}},
    )
    monkeypatch.setattr(da_client, "build_streaming_agent", lambda _opts: compiled)
    harness = da_client.DeepAgentHarness()

    async def _drain() -> list[object]:
        return [msg async for msg in harness.run_streaming("hi", options)]

    return asyncio.run(_drain())


def test_streaming_unproven_model_falls_back_on_any_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The streaming seam learns and re-delegates; consumers see a second init."""
    graph = _ScriptedStreamingGraph([_GenericFailureError("boom")])
    messages = _drain_streaming(
        monkeypatch, graph, _openai_streaming_options(tmp_path)
    )
    assert graph.calls == 2
    assert "gpt-5.5" in model_building._CHAT_COMPLETIONS_ONLY_MODELS
    assert COUNTERS.get(_FALLBACK_COUNTER) == 1
    inits = [m for m in messages if isinstance(m, HarnessSessionInit)]
    assert len(inits) == 2


def test_streaming_both_transports_failing_raises_the_original_and_unlearns(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A failed retry surfaces the original failure in the wrapped process error."""
    graph = _ScriptedStreamingGraph(
        [_GenericFailureError("responses outage"), _GenericFailureError("retry outage")]
    )
    with pytest.raises(HarnessProcessError) as excinfo:
        _drain_streaming(monkeypatch, graph, _openai_streaming_options(tmp_path))
    assert graph.calls == 2
    assert "responses outage" in (excinfo.value.stderr or "")
    assert "gpt-5.5" not in model_building._CHAT_COMPLETIONS_ONLY_MODELS


def test_streaming_config_pinned_transport_never_falls_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A pinned streaming session propagates its failure without learning."""
    graph = _ScriptedStreamingGraph([_GenericFailureError("boom")])
    with pytest.raises(HarnessProcessError):
        _drain_streaming(
            monkeypatch, graph, _openai_streaming_options(tmp_path, False)
        )
    assert graph.calls == 1
    assert "gpt-5.5" not in model_building._CHAT_COMPLETIONS_ONLY_MODELS


def test_streaming_generic_failure_banks_the_tokens_already_streamed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """This arm reaches neither a re-delegated retry (which banks via
    `_bank_partial_usage`) nor `make_terminal_result` (which banks on its
    own) — a generic, non-fallback, non-recursion-limit failure used to
    drop the tokens this attempt already streamed and was billed for."""
    from vvaharness.util.tokens import TOKENS

    event = ((), {"agent": {"messages": [
        AIMessage(content="partial", id="m1",
                  usage_metadata={"input_tokens": 100, "output_tokens": 40,
                                  "total_tokens": 140}),
    ]}})
    graph = _ScriptedStreamingGraph([_GenericFailureError("boom")], events=[event])
    before = TOKENS.snapshot()

    with pytest.raises(HarnessProcessError):
        _drain_streaming(
            monkeypatch, graph, _openai_streaming_options(tmp_path, False)
        )

    after = TOKENS.snapshot()
    assert after["completion"] == before["completion"] + 40
    assert after["prompt"] == before["prompt"] + 100
    assert after["calls_with_usage"] == before["calls_with_usage"] + 1


def test_streaming_success_marks_the_model_proven(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A completed streaming session promotes the model out of any-error fallback."""
    graph = _ScriptedStreamingGraph([])
    _drain_streaming(monkeypatch, graph, _openai_streaming_options(tmp_path))
    assert "gpt-5.5" in da_client._RESPONSES_PROVEN_MODELS


# Non-stubbed regression — the retry must reach the real cache, not a graph stub


class _TransportProbeChatOpenAI(ChatOpenAI):
    """Real ChatOpenAI whose generation fails only on the Responses transport."""

    constructions: ClassVar[list[bool | None]] = []

    def __init__(self, **kwargs: object) -> None:
        """Construct normally and record the transport this instance carries."""
        super().__init__(**kwargs)  # type: ignore[arg-type]
        type(self).constructions.append(self.use_responses_api)

    async def _agenerate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: object = None,
        **kwargs: object,
    ) -> ChatResult:
        """Fail on the Responses transport; answer plainly on Chat Completions."""
        del messages, stop, run_manager, kwargs
        if self.use_responses_api:
            raise _StatusFailureError("Unsupported parameter: 'store'", 400)
        return ChatResult(
            generations=[ChatGeneration(message=AIMessage(content="ok"))]
        )


def test_first_call_fallback_rebuilds_through_the_real_model_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The retry must construct a SECOND model on the flipped transport.

    Runs the real option builders and ``build_model_cached`` — no graph stubs —
    so a cache that keys on the raw override instead of the resolved transport
    would serve the stale Responses instance
    back to the retry and fail this test by looping on the same error.
    """
    _TransportProbeChatOpenAI.constructions.clear()
    monkeypatch.setattr(model_building, "ToolCallStateChatOpenAI", _TransportProbeChatOpenAI)
    harness = da_client.DeepAgentHarness()

    options = OneShotOptions(
        model="gpt-5.5",
        model_provider="openai",
        cwd=tmp_path,
        env=dict(_ENV),
        tool_policy=ToolPolicy(),
    )
    result = asyncio.run(harness.run_oneshot("hi", options))
    assert not result.is_error
    assert _TransportProbeChatOpenAI.constructions == [True, False]
    assert "gpt-5.5" in model_building._CHAT_COMPLETIONS_ONLY_MODELS


# Per-call tool state — captured on Chat Completions ingest, replayed on the same call only


def test_build_model_replays_an_unknown_tool_call_field_on_chat_completions() -> None:
    """A reply without an extra field matches the stock request; an extra tool-call field
    replays on its own call only, is counted once, and never sends the state key."""
    chat = _as_openai(build_model("gpt-5.5", _ENV, "openai", use_responses_api=False))
    extra = {"vendor": {"signature": "c2ln"}}

    def reply(with_extra: bool) -> dict:
        calls = [{"id": cid, "type": "function", "function": {"name": "grep", "arguments": "{}"}}
                 for cid in ("call_a", "call_b")]
        if with_extra:
            calls[0]["extra_content"] = extra
        return {"id": "cc-1", "object": "chat.completion", "created": 0, "model": "gpt-5.5",
                "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
                    "role": "assistant", "content": None, "tool_calls": calls}}]}

    def history(ai: BaseMessage) -> list[BaseMessage]:
        return [HumanMessage("go"), ai, ToolMessage("a", tool_call_id="call_a"),
                ToolMessage("b", tool_call_id="call_b")]

    before = COUNTERS.get(TOOL_STATE_CAPTURED_COUNTER)
    plain = chat._create_chat_result(reply(False)).generations[0].message
    assert COUNTERS.get(TOOL_STATE_CAPTURED_COUNTER) == before
    stock_plain = ChatOpenAI._create_chat_result(chat, reply(False)).generations[0].message
    assert chat._get_request_payload(history(plain)) == ChatOpenAI._get_request_payload(
        chat, history(stock_plain))

    ai = chat._create_chat_result(reply(True)).generations[0].message
    assert COUNTERS.get(TOOL_STATE_CAPTURED_COUNTER) == before + 1
    wire = chat._get_request_payload(history(ai))["messages"]
    sent = wire[1]["tool_calls"]
    assert sent[0]["extra_content"] == extra
    assert "extra_content" not in sent[1]
    assert all(TOOL_CALL_STATE_KEY not in message for message in wire)


# _is_missing_thought_signature — detector shape, cause-chain-only, .stderr fallback


def test_thought_signature_detector_matches_a_400_in_the_cause_chain() -> None:
    wrapper = HarnessProcessError("DeepAgents stream failed: X", exit_code=1)
    wrapper.__cause__ = _StatusFailureError(
        "functionCall is missing a thought_signature", 400
    )
    assert da_client._is_missing_thought_signature(wrapper)


def test_thought_signature_detector_matches_via_stderr_when_chain_has_no_detail() -> None:
    # The wrapper's own str() names only the class; the useful body only
    # survives in .stderr (module docstring precedent: "OpenAIInvalidRequestError").
    wrapper = HarnessProcessError(
        "DeepAgents stream failed: OpenAIInvalidRequestError",
        exit_code=1,
        stderr="Error code: 400 - functionCall is missing a thought_signature",
    )
    assert da_client._is_missing_thought_signature(wrapper)


def test_thought_signature_detector_ignores_context_only_link() -> None:
    # A bare `raise` inside `except:` sets __context__, never __cause__ — the
    # detector must not walk it (tests/test_errlog.py pins this same distinction
    # for exception_chain's other consumers).
    inner = _StatusFailureError("functionCall is missing a thought_signature", 400)
    try:
        try:
            raise inner
        except Exception:
            raise RuntimeError("unrelated wrapper") from None
    except RuntimeError as outer:
        assert outer.__cause__ is None
        assert outer.__context__ is inner
        assert not da_client._is_missing_thought_signature(outer)


def test_thought_signature_detector_rejects_an_unrelated_400() -> None:
    assert not da_client._is_missing_thought_signature(
        _StatusFailureError("Unsupported parameter: 'store'", 400)
    )


def test_thought_signature_detector_rejects_a_non_400_thought_signature_mention() -> None:
    # The marker alone is not enough without the 400-shaped status: a 500 that
    # happens to echo the field name back is not this failure.
    assert not da_client._is_missing_thought_signature(
        _StatusFailureError("thought_signature echo", 500)
    )


# The second-failure seam — the informative Chat-Completions failure must
# survive the fallback race, not the (often uninformative) Responses-shape
# failure it retried past.


def test_streaming_second_failure_thought_signature_survives_the_fallback_race(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A Responses-shape rejection followed by a Chat-Completions 400 carrying
    the thought_signature body must surface the SECOND failure, not the first."""
    first = _StatusFailureError("Unsupported parameter: 'store'", 400)
    second = _StatusFailureError(
        "functionCall is missing a thought_signature", 400
    )
    graph = _ScriptedStreamingGraph([first, second])
    with pytest.raises(HarnessProcessError) as excinfo:
        _drain_streaming(monkeypatch, graph, _openai_streaming_options(tmp_path))
    assert graph.calls == 2
    assert "thought_signature" in (excinfo.value.stderr or "")
    # `second` is somewhere in the cause chain (the recursive call's own
    # non-fallback path wraps it once more before it reaches this seam) —
    # what matters is that it is reachable, not the exact nesting depth.
    assert second in exception_chain(excinfo.value)
    assert "gpt-5.5" not in model_building._CHAT_COMPLETIONS_ONLY_MODELS


def test_streaming_second_failure_without_thought_signature_keeps_the_original(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """When neither failure carries the marker, the ORIGINAL still wins (no regression)."""
    first = _GenericFailureError("responses outage")
    second = _GenericFailureError("retry outage")
    graph = _ScriptedStreamingGraph([first, second])
    with pytest.raises(HarnessProcessError) as excinfo:
        _drain_streaming(monkeypatch, graph, _openai_streaming_options(tmp_path))
    assert "responses outage" in (excinfo.value.stderr or "")
    assert excinfo.value.__cause__ is first


def test_oneshot_second_failure_thought_signature_survives_the_fallback_race(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Same race, one-shot seam: the second failure's exception is re-raised directly."""
    first = _StatusFailureError("Unsupported parameter: 'store'", 400)
    second = _StatusFailureError(
        "functionCall is missing a thought_signature", 400
    )
    graph = _ScriptedOneshotGraph([first, second])
    _patch_oneshot(monkeypatch, graph)
    harness = da_client.DeepAgentHarness()

    with pytest.raises(_StatusFailureError) as excinfo:
        asyncio.run(harness.run_oneshot("hi", _openai_oneshot_options(tmp_path)))
    assert excinfo.value is second
    assert excinfo.value.__cause__ is first
    assert "gpt-5.5" not in model_building._CHAT_COMPLETIONS_ONLY_MODELS
