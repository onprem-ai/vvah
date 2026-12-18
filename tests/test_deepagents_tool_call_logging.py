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

"""The deepagents route prints one stderr line per tool call, like
sdk.py/openai.py/tool_adapter.py, which all print `tool {name} -> {N} chars`,
so its tool activity is visible to a plain stderr read. ``LogToolCalls``
prints that line; these tests pin its own behaviour AND that every graph build
(oneshot and streaming) wires exactly one instance in, tagged with the
graph's own ``name``.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from langchain.agents.middleware import ModelRetryMiddleware
from langchain.agents.middleware.types import ModelResponse
from langchain_core.messages import AIMessage, ToolMessage

import vvaharness.backends.harness.deepagents.options.graph_builder as _da_graph_builder
from fixtures.deepagents_scaffolding import (
    fake_model,
    oneshot_options,
    patch_models,
)
from vvaharness.backends.harness.deepagents.invalid_tool_args import RepairInvalidToolArgs
from vvaharness.backends.harness.deepagents.options import build_oneshot_options
from vvaharness.util.counters import COUNTERS
from vvaharness.backends.harness.deepagents.options.graph_builder import (
    LogInvalidRequestShape,
    LogToolCalls,
)
from vvaharness.backends.harness.deepagents.options.streaming import _build_streaming_graph


def _streaming_options(cwd: Path, **overrides: object):
    from vvaharness.backends.harness.deepagents.options.streaming import StreamingOptions
    options = StreamingOptions(model="claude-test", cwd=cwd, env={})
    for key, value in overrides.items():
        setattr(options, key, value)
    return options


def _capture_create_agent_kwargs(monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    captured: dict[str, object] = {}
    real = _da_graph_builder.create_deep_agent

    def _capture(**kwargs: object) -> object:
        captured.update(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(_da_graph_builder, "create_deep_agent", _capture)
    return captured


def _our_instances(middleware: object, cls: type = LogToolCalls) -> list:
    assert isinstance(middleware, list)
    return [m for m in middleware if isinstance(m, cls)]


class _FakeReq:
    def __init__(self, name: str):
        self.tool_call = {"name": name}


def test_wrap_tool_call_prints_name_and_size(capsys):
    mw = LogToolCalls(tag="s2 threatmodel")
    result = ToolMessage(content="hello world", name="Read", tool_call_id="1")
    out = mw.wrap_tool_call(_FakeReq("Read"), lambda req: result)
    assert out is result
    err = capsys.readouterr().err
    assert "[deepagents] tool Read -> 11 chars [s2 threatmodel]" in err


def test_wrap_tool_call_never_logs_arguments_or_content(capsys):
    """Same rule PermitTools states for this layer: name and size only."""
    mw = LogToolCalls(tag="t")
    secret = "super-secret-file-content-do-not-log"
    result = ToolMessage(content=secret, name="Read", tool_call_id="1")
    mw.wrap_tool_call(_FakeReq("Read"), lambda req: result)
    err = capsys.readouterr().err
    assert secret not in err


def test_wrap_tool_call_logs_the_path_argument_only(capsys):
    mw = LogToolCalls(tag="s4-deepdive")
    req = _FakeReq("read_file")
    req.tool_call["args"] = {"file_path": "/app/views.py", "pattern": "secret-pattern"}
    mw.wrap_tool_call(req, lambda r: ToolMessage(content="abc", name="read_file", tool_call_id="1"))
    err = capsys.readouterr().err
    assert "[deepagents] tool read_file /app/views.py -> 3 chars [s4-deepdive]" in err
    assert "secret-pattern" not in err


def test_wrap_tool_call_counts_per_stage_and_tool():
    COUNTERS.reset_all()
    mw = LogToolCalls(tag="s6-verify")
    mw.wrap_tool_call(_FakeReq("grep"), lambda r: ToolMessage(content="x" * 300, name="grep", tool_call_id="1"))
    mw.wrap_tool_call(_FakeReq("grep"), lambda r: ToolMessage(content="", name="grep", tool_call_id="2"))
    snap = COUNTERS.snapshot()
    assert snap["tool_s6_grep_calls"] == 2
    assert snap["tool_s6_grep_chars"] == 300
    assert snap["tool_s6_grep_small"] == 1
    assert "tool_s6_grep_ms" in snap
    COUNTERS.reset_all()


def test_wrap_tool_call_silent_without_a_tag(capsys):
    mw = LogToolCalls(tag=None)
    result = ToolMessage(content="x", name="Read", tool_call_id="1")
    mw.wrap_tool_call(_FakeReq("Read"), lambda req: result)
    err = capsys.readouterr().err
    assert "[deepagents] tool Read -> 1 chars" in err
    assert "[" not in err.split("chars", 1)[1]  # no trailing " [tag]"


def test_wrap_tool_call_silent_when_stage_only(monkeypatch, capsys):
    monkeypatch.setattr(_da_graph_builder, "is_stage_only", lambda: True)
    mw = LogToolCalls(tag="t")
    result = ToolMessage(content="x", name="Read", tool_call_id="1")
    mw.wrap_tool_call(_FakeReq("Read"), lambda req: result)
    assert capsys.readouterr().err == ""


def test_awrap_tool_call_prints_the_same_line(capsys):
    mw = LogToolCalls(tag="t")
    result = ToolMessage(content="abcd", name="Grep", tool_call_id="1")

    async def _handler(req):
        return result

    out = asyncio.run(mw.awrap_tool_call(_FakeReq("Grep"), _handler))
    assert out is result
    assert "[deepagents] tool Grep -> 4 chars [t]" in capsys.readouterr().err


def test_oneshot_build_carries_exactly_one_instance_tagged_with_name(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
):
    captured = _capture_create_agent_kwargs(monkeypatch)
    patch_models(monkeypatch, fake_model([AIMessage(content="ok")]))
    build_oneshot_options(oneshot_options(tmp_path))
    ours = _our_instances(captured["middleware"])
    assert len(ours) == 1
    assert ours[0]._tag == captured["name"]
    assert len(_our_instances(captured["middleware"], cls=RepairInvalidToolArgs)) == 1
    shape = _our_instances(captured["middleware"], cls=LogInvalidRequestShape)
    assert len(shape) == 1
    assert shape[0]._tag == captured["name"]


def test_streaming_build_carries_exactly_one_instance_tagged_with_name(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
):
    captured = _capture_create_agent_kwargs(monkeypatch)
    patch_models(monkeypatch, fake_model([AIMessage(content="ok")]))
    _build_streaming_graph(_streaming_options(tmp_path))
    ours = _our_instances(captured["middleware"])
    assert len(ours) == 1
    assert ours[0]._tag == captured["name"]
    assert len(_our_instances(captured["middleware"], cls=RepairInvalidToolArgs)) == 1
    shape = _our_instances(captured["middleware"], cls=LogInvalidRequestShape)
    assert len(shape) == 1
    assert shape[0]._tag == captured["name"]


class _FakeStatusError(Exception):
    """Provider APIStatusError stand-in: carries .status_code, which vetoes the connection match."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


def test_streaming_build_carries_an_innermost_connection_retry(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
):
    """The connection-retry middleware is last (innermost), retries a dropped connection per
    call, and vetoes a status error or a TLS/proxy failure at once."""
    captured = _capture_create_agent_kwargs(monkeypatch)
    patch_models(monkeypatch, fake_model([AIMessage(content="ok")]))
    _build_streaming_graph(_streaming_options(tmp_path))
    middleware = captured["middleware"]
    retries = [m for m in middleware if isinstance(m, ModelRetryMiddleware)]
    assert len(retries) == 1
    assert middleware[-1] is retries[0]
    retry = retries[0]
    assert retry.on_failure == "error"
    _build_streaming_graph(_streaming_options(tmp_path, graph_name="preflight-agentic"))
    assert not any(isinstance(m, ModelRetryMiddleware) for m in captured["middleware"])

    class APIConnectionError(Exception):
        """Stand-in matching the provider class NAME the predicate recognises."""

    attempts: list[int] = []

    async def _flaky_handler(request: object) -> ModelResponse:
        attempts.append(1)
        if len(attempts) < 3:
            raise APIConnectionError("Connection error.")
        return ModelResponse(result=[AIMessage(content="ok")])

    async def _no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(asyncio, "sleep", _no_sleep)
    result = asyncio.run(retry.awrap_model_call(object(), _flaky_handler))
    assert len(attempts) == 3
    assert isinstance(result, ModelResponse)

    status_attempts: list[int] = []

    async def _status_handler(request: object) -> ModelResponse:
        status_attempts.append(1)
        raise _FakeStatusError(503, "Service Unavailable")

    with pytest.raises(_FakeStatusError):
        asyncio.run(retry.awrap_model_call(object(), _status_handler))
    assert len(status_attempts) == 1

    chained = APIConnectionError("Connection error.")
    chained.__cause__ = Exception("CERTIFICATE_VERIFY_FAILED")
    for cert_error in (chained, APIConnectionError("CERTIFICATE_VERIFY_FAILED")):
        cert_attempts: list[int] = []

        async def _cert_handler(request: object, err: Exception = cert_error,
                                attempts: list[int] = cert_attempts) -> ModelResponse:
            attempts.append(1)
            raise err

        with pytest.raises(APIConnectionError):
            asyncio.run(retry.awrap_model_call(object(), _cert_handler))
        assert len(cert_attempts) == 1
