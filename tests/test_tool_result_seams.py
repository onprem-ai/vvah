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

"""A finished tool call reaches the caller's middleware on every route.

Five seams, one contract: after a tool ran, the text the model sees reaches
``note_tool_result(name, args, result, is_error=...)`` on each middleware that defines it. A call
that never ran a tool (invalid arguments, an ungranted name, a refused budget) is never reported.
"""
from __future__ import annotations

import asyncio
import json

import pytest
from fixtures.ctx_builders import make_ctx
from test_backend_oai import (
    _ATC,
    _AMsg,
    _ARsp,
    _Outcome,
    _probe_anthropic_schema,
    _seq_oai_client,
    _submit_tc,
    _tool_msgs,
)
from test_backend_sdk import (
    _FakeBlock,
    _FakeMessage,
    _probe_schema,
    _seq_client,
    _tool_results,
    _ToolUseBlock,
    _Verdict,
)
from test_tool_adapter import Boom, Probe, _builder

from vvaharness.backends.harness.deepagents.file_coverage_gate import FileCoverageGate
from vvaharness.backends.harness.deepagents.sink_coverage_gate import SinkCoverageGate
from vvaharness.backends.harness.models import CoverageUnmetError
from vvaharness.backends.llm import cli_mcp, deepagents, sdk
from vvaharness.backends.llm import openai as oai
from vvaharness.models.scan.surface import Sink
from vvaharness.orchestrator import store

_CLI_SDK = pytest.mark.skipif(not cli_mcp.available(), reason="claude-agent-sdk not importable")


class _Recorder:
    """A middleware that only records what `note_tool_result` hands it."""

    def __init__(self):
        self.calls = []

    def note_tool_result(self, name, args, result, *, is_error=False):
        self.calls.append((name, args, result, is_error))


def _notifier(mw):
    legacy_kw = {}
    deepagents._chain_result_callback(legacy_kw, (mw,))
    return legacy_kw["on_tool_result"]


def _dispatch_probe(name, _args):
    return "TOOLOUT" if name == "probe" else None


def _expected(seen, *rows):
    """`(name, args, text the model saw, is_error)` for each row of `(name, args, is_error)`."""
    return [(name, args, text, is_error) for text, (name, args, is_error) in zip(seen, rows)]


def _drive_sdk_loop(monkeypatch, tmp_path, mw):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", "probe", {"q": "x"}),
                      _ToolUseBlock("t2", "Read", {"path": "a.py"}),
                      _ToolUseBlock("t3", "Read", {"path": "missing.py"}),
                      _ToolUseBlock("t4", "Glob", {"pattern": "*"})], stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "DONE")], stop_reason="end_turn"),
    ])
    sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                extra_tools=[_probe_schema()], extra_dispatch=_dispatch_probe,
                on_tool_result=_notifier(mw), max_turns=3)
    seen = [b["content"] for b in _tool_results(rec[-1])]
    assert seen[2].startswith("ERROR:")
    assert "not available" in seen[3]
    return _expected(seen, ("probe", {"q": "x"}, False), ("Read", {"path": "a.py"}, False),
                     ("Read", {"path": "missing.py"}, True))


def _drive_openai_loop(monkeypatch, tmp_path, mw):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[
            _ATC("t1", "probe", json.dumps({"q": "x"})),
            _ATC("t2", "Read", json.dumps({"path": "a.py"})),
            _ATC("t3", "Read", json.dumps({"path": "missing.py"})),
            _ATC("t4", "Glob", json.dumps({"pattern": "*"})),
            _ATC("t5", "probe", "{not json")])),
        _ARsp(_AMsg(content="DONE")),
    ])
    oai.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                extra_tools=[_probe_anthropic_schema()], extra_dispatch=_dispatch_probe,
                on_tool_result=_notifier(mw), max_turns=3)
    seen = [m["content"] for m in _tool_msgs(rec[-1])]
    assert seen[2].startswith("ERROR:")
    assert "not available" in seen[3]
    assert "not valid JSON" in seen[4]
    return _expected(seen, ("probe", {"q": "x"}, False), ("Read", {"path": "a.py"}, False),
                     ("Read", {"path": "missing.py"}, True))


def _drive_cli_bridge(monkeypatch, tmp_path, mw):
    tools = {t.name: t for t in cli_mcp._to_sdk_tools(
        [Probe, Boom], parent_middleware=(mw,), called=set())}
    ok = asyncio.run(tools["Probe"].handler({"file": "a.py"}))
    invalid = asyncio.run(tools["Probe"].handler({}))
    fault = asyncio.run(tools["Boom"].handler({"file": "a.py"}))
    assert invalid["is_error"] is True
    assert fault["is_error"] is True
    return _expected([ok["content"][0]["text"], fault["content"][0]["text"]],
                     ("Probe", {"file": "a.py"}, False), ("Boom", {"file": "a.py"}, True))


def _drive_cli_native_hook(monkeypatch, tmp_path, mw):
    opts = cli_mcp._build_options(
        model="m", system_prompt=None, allowed_tools=["Read", "Grep"], cwd=str(tmp_path),
        mcp_tool_names=[], max_turns=None, max_budget_usd=None, effort=None,
        allow_shell=False, server=None, parent_middleware=(mw,))
    matchers = opts.hooks["PostToolUse"]
    assert len(matchers) == 2, "the redaction matcher must survive next to the result matcher"
    hook = matchers[-1].hooks[0]

    def _fire(tool, tool_input, response):
        event = {"tool_name": tool, "tool_input": tool_input, "tool_response": response}
        assert asyncio.run(hook(event, "use-1", None)) == {}

    read = {"type": "text", "file": {"filePath": "a.py", "content": "1\tx = 1\n", "numLines": 1}}
    grep = {"mode": "content", "numFiles": 1, "filenames": [], "content": "a.py:1:x = 1"}
    failed = {"is_error": True, "content": [{"type": "text", "text": "ERROR: file not found"}]}
    _fire("Read", {"file_path": "a.py"}, read)
    _fire("Grep", {"pattern": "x"}, grep)
    _fire("Read", {"file_path": "missing.py"}, failed)
    _fire("Glob", {"pattern": "*"}, {"filenames": ["a.py"]})
    _fire("Read", {"file_path": "b.py"}, None)
    return _expected(["1\tx = 1\n", "a.py:1:x = 1", "ERROR: file not found"],
                     ("Read", {"file_path": "a.py"}, False), ("Grep", {"pattern": "x"}, False),
                     ("Read", {"file_path": "missing.py"}, True))


def _drive_adapter_chain(monkeypatch, tmp_path, mw):
    caller = []
    legacy_kw = {"on_tool_result": lambda name, args, text: caller.append((name, args, text))}
    deepagents._adapt_tools(
        _builder(Probe, Boom), model_id="m", cwd=str(tmp_path), fact_tools=("Probe", "Boom"),
        parent_middleware=(mw,), legacy_kw=legacy_kw, tag=None, via="sdk")
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", "Probe", {"file": "a.py"}),
                      _ToolUseBlock("t2", "Boom", {"file": "a.py"})], stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "DONE")], stop_reason="end_turn"),
    ])
    sdk.agentic("go", model="m", allowed_tools=[], cwd=str(tmp_path), max_turns=3, **legacy_kw)
    seen = [b["content"] for b in _tool_results(rec[-1])]
    assert seen[1].startswith("ERROR:")
    expected = _expected(seen, ("Probe", {"file": "a.py"}, False), ("Boom", {"file": "a.py"}, True))
    assert caller == [(name, args, text) for name, args, text, _ in expected]
    return expected


@pytest.mark.parametrize("drive", [
    pytest.param(_drive_sdk_loop, id="sdk-loop"),
    pytest.param(_drive_openai_loop, id="openai-loop"),
    pytest.param(_drive_cli_bridge, id="cli-bridged-handler", marks=_CLI_SDK),
    pytest.param(_drive_cli_native_hook, id="cli-native-post-tool-use", marks=_CLI_SDK),
    pytest.param(_drive_adapter_chain, id="adapter-callback-chain"),
])
def test_tool_result_reaches_the_middleware_on_every_route(drive, monkeypatch, tmp_path):
    mw = _Recorder()

    expected = drive(monkeypatch, tmp_path, mw)

    assert mw.calls == expected
    assert [is_error for *_, is_error in mw.calls].count(True) == 1


def test_sink_gate_credits_only_the_recorded_items_of_a_batch(monkeypatch, tmp_path):
    from vvaharness.pipeline.stages.s2.record_threat_tool import (
        build_record_threat_tools,
    )
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    sinks = (Sink(file="a.py", line=1, function="f"), Sink(file="b.py", line=2, function="g"))
    gate = SinkCoverageGate(sinks=sinks)
    tools = build_record_threat_tools(
        store.start_scan("repo"), make_ctx(unsafe_sinks=list(sinks), all_files=["a.py", "b.py"]))
    legacy_kw = {}
    deepagents._adapt_tools(
        _builder(*tools), model_id="m", cwd=str(tmp_path),
        fact_tools=("RecordThreat", "RecordThreats"), parent_middleware=(gate,),
        legacy_kw=legacy_kw, tag=None, via="sdk")
    item = {"actor": "remote_unauth", "surface": "GET /", "surface_files": ["a.py"], "asset": "db",
            "impact": "high", "likelihood": "likely", "threat": "SQL injection", "cwe": "CWE-89"}
    batch = [{**item, "related_sinks": [["a.py", 1]]}, {"related_sinks": [["b.py", 2]]}]
    _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", "RecordThreats", {"threats": batch})],
                     stop_reason="tool_use"),
        _FakeMessage([_FakeBlock("text", "DONE")], stop_reason="end_turn"),
    ])

    with pytest.raises(CoverageUnmetError):
        sdk.agentic("go", model="m", allowed_tools=[], cwd=str(tmp_path), max_turns=3, **legacy_kw)

    assert gate._uncovered() == [sinks[1].site_key()]


# -- the file gate's hold and turn-cap check on the sdk and openai loops ---------------------

def _gated_kw(tmp_path, gate, via):
    """The adapter's agentic kwargs for a session whose only fact tool is Probe and local tool Read."""
    legacy_kw = {}
    deepagents._adapt_tools(
        _builder(Probe), model_id="m", cwd=str(tmp_path), fact_tools=("Probe",),
        parent_middleware=(gate,), legacy_kw=legacy_kw, tag=None, via=via, allowed_tools=["Read"])
    return legacy_kw


def test_sdk_holds_the_verdict_listing_the_files_left_with_its_own_read_tool(monkeypatch, tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    submit = sdk._RESPONSE_MODEL_TOOL_NAME
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", submit, {"verdict": "early"})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t2", "Read", {"path": "a.py"})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t3", submit, {"verdict": "done"})], stop_reason="tool_use"),
    ])

    out = sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                      response_model=_Verdict, max_turns=5, **_gated_kw(tmp_path, gate, "sdk"))

    hold = _tool_results(rec[1])[0]["content"]
    assert 'Read("a.py")' in hold and "ReadFiles" not in hold and "Keep exploring" in hold
    assert json.loads(out) == {"verdict": "done"} and gate._uncovered() == []


def test_openai_holds_the_verdict_listing_the_files_left_with_its_own_read_tool(monkeypatch,
                                                                               tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", {"verdict": "early"})])),
        _ARsp(_AMsg(tool_calls=[_ATC("t2", "Read", json.dumps({"path": "a.py"}))])),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s3", {"verdict": "done"})])),
    ])

    out = oai.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                      response_model=_Outcome, max_turns=5, **_gated_kw(tmp_path, gate, "openai"))

    hold = _tool_msgs(rec[1])[0]["content"]
    assert 'Read("a.py")' in hold and "ReadFiles" not in hold and "Keep exploring" in hold
    assert json.loads(out)["verdict"] == "done" and gate._uncovered() == []


def test_sdk_turn_cap_with_files_left_raises_instead_of_a_forced_final(monkeypatch, tmp_path):
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    submit = sdk._RESPONSE_MODEL_TOOL_NAME
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", "Probe", {"file": "b.py"})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t2", submit, {"verdict": "forced"})], stop_reason="tool_use"),
    ])

    with pytest.raises(CoverageUnmetError) as raised:
        sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                    response_model=_Verdict, max_turns=1, **_gated_kw(tmp_path, gate, "sdk"))

    assert raised.value.missing == ("a.py",) and len(rec) == 1


def test_openai_turn_cap_with_files_left_raises_instead_of_a_forced_final(monkeypatch, tmp_path):
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("t1", "Probe", json.dumps({"file": "b.py"}))])),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s2", {"verdict": "forced"})])),
    ])

    with pytest.raises(CoverageUnmetError) as raised:
        oai.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                    response_model=_Outcome, max_turns=1, **_gated_kw(tmp_path, gate, "openai"))

    assert raised.value.missing == ("a.py",) and len(rec) == 1


def test_a_covered_session_still_gets_its_forced_final_at_the_turn_cap(monkeypatch, tmp_path):
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    gate.note_tool_result("ReadFiles", {}, json.dumps({"files": {"a.py": "x"}}))
    submit = sdk._RESPONSE_MODEL_TOOL_NAME
    _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", "Probe", {"file": "b.py"})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t2", submit, {"verdict": "forced"})], stop_reason="tool_use"),
    ])

    out = sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                      response_model=_Verdict, max_turns=1, **_gated_kw(tmp_path, gate, "sdk"))

    assert json.loads(out) == {"verdict": "forced"}


# -- the two exits that used to skip the gate: a submit the re-ask ladder gave up on, and prose --

def _user_texts(request, *, route):
    """Every user-turn text of one recorded request, either route's shape."""
    out = []
    for m in request["messages"]:
        if m.get("role") != "user":
            continue
        content = m["content"]
        if route == "openai":
            out.append(content if isinstance(content, str) else json.dumps(content))
        else:
            out.extend(b.get("text", "") for b in content if isinstance(b, dict))
    return out


def test_sdk_holds_a_malformed_submit_the_ladder_gave_up_on_while_files_are_left(monkeypatch,
                                                                                tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    submit = sdk._RESPONSE_MODEL_TOOL_NAME
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", submit, {"bad": 1})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t2", submit, {"bad": 1})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t3", "Read", {"path": "a.py"})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t4", submit, {"verdict": "done"})], stop_reason="tool_use"),
    ])

    out = sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                      response_model=_Verdict, max_turns=6, **_gated_kw(tmp_path, gate, "sdk"))

    hold = _tool_results(rec[2])[-1]["content"]
    assert "COVERAGE HOLD" in hold and 'Read("a.py")' in hold
    assert json.loads(out) == {"verdict": "done"} and gate._uncovered() == []


def test_openai_holds_a_malformed_submit_the_ladder_gave_up_on_while_files_are_left(monkeypatch,
                                                                                   tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", {"bad": 1})])),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s2", {"bad": 1})])),
        _ARsp(_AMsg(tool_calls=[_ATC("t3", "Read", json.dumps({"path": "a.py"}))])),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s4", {"verdict": "done"})])),
    ])

    out = oai.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                      response_model=_Outcome, max_turns=6, **_gated_kw(tmp_path, gate, "openai"))

    hold = _tool_msgs(rec[2])[-1]["content"]
    assert "COVERAGE HOLD" in hold and 'Read("a.py")' in hold
    assert json.loads(out)["verdict"] == "done" and gate._uncovered() == []


def test_sdk_a_malformed_submit_on_the_last_turn_with_files_left_raises(monkeypatch, tmp_path):
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    submit = sdk._RESPONSE_MODEL_TOOL_NAME
    _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", submit, {"bad": 1})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t2", submit, {"bad": 1})], stop_reason="tool_use"),
    ])

    with pytest.raises(CoverageUnmetError) as raised:
        sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                    response_model=_Verdict, max_turns=2, **_gated_kw(tmp_path, gate, "sdk"))

    assert raised.value.missing == ("a.py",) and "stayed malformed" in str(raised.value)


def test_openai_a_malformed_submit_on_the_last_turn_with_files_left_raises(monkeypatch, tmp_path):
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_submit_tc("s1", {"bad": 1})])),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s2", {"bad": 1})])),
    ])

    with pytest.raises(CoverageUnmetError) as raised:
        oai.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                    response_model=_Outcome, max_turns=2, **_gated_kw(tmp_path, gate, "openai"))

    assert raised.value.missing == ("a.py",) and "stayed malformed" in str(raised.value)


def test_sdk_holds_a_session_that_ends_on_text_while_files_are_left(monkeypatch, tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    submit = sdk._RESPONSE_MODEL_TOOL_NAME
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_FakeBlock("text", "Looks safe to me.")], stop_reason="end_turn"),
        _FakeMessage([_ToolUseBlock("t2", "Read", {"path": "a.py"})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t3", submit, {"verdict": "done"})], stop_reason="tool_use"),
    ])

    out = sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                      response_model=_Verdict, max_turns=5, **_gated_kw(tmp_path, gate, "sdk"))

    assert any("COVERAGE HOLD" in t and 'Read("a.py")' in t
               for t in _user_texts(rec[1], route="sdk"))
    assert json.loads(out) == {"verdict": "done"} and gate._uncovered() == []


def test_openai_holds_a_session_that_ends_on_text_while_files_are_left(monkeypatch, tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(content="Looks safe to me.")),
        _ARsp(_AMsg(tool_calls=[_ATC("t2", "Read", json.dumps({"path": "a.py"}))])),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s3", {"verdict": "done"})])),
    ])

    out = oai.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                      response_model=_Outcome, max_turns=5, **_gated_kw(tmp_path, gate, "openai"))

    assert any("COVERAGE HOLD" in t and 'Read("a.py")' in t
               for t in _user_texts(rec[1], route="openai"))
    assert json.loads(out)["verdict"] == "done" and gate._uncovered() == []


@pytest.mark.parametrize("route", ["sdk", "openai"])
def test_a_session_that_ends_on_text_on_its_last_turn_with_files_left_raises(route, monkeypatch,
                                                                             tmp_path):
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    if route == "sdk":
        _seq_client(monkeypatch, [_FakeMessage([_FakeBlock("text", "Looks safe.")],
                                               stop_reason="end_turn")])
        call, model = sdk.agentic, _Verdict
    else:
        _seq_oai_client(monkeypatch, [_ARsp(_AMsg(content="Looks safe."))])
        call, model = oai.agentic, _Outcome

    with pytest.raises(CoverageUnmetError) as raised:
        call("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path), response_model=model,
             max_turns=1, **_gated_kw(tmp_path, gate, route))

    assert raised.value.missing == ("a.py",) and "ended without submitting" in str(raised.value)


def test_a_covered_session_that_ends_on_text_still_returns_it(monkeypatch, tmp_path):
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    gate.note_tool_result("ReadFiles", {}, json.dumps({"files": {"a.py": "x"}}))
    _seq_client(monkeypatch, [_FakeMessage([_FakeBlock("text", "DONE")], stop_reason="end_turn")])

    out = sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path), max_turns=3,
                      **_gated_kw(tmp_path, gate, "sdk"))

    assert out == "DONE"


# -- a submit that shares its message with a read is judged on what earlier turns showed -------

def test_sdk_holds_a_submit_sent_with_the_read_that_would_cover_it(monkeypatch, tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    submit = sdk._RESPONSE_MODEL_TOOL_NAME
    rec = _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", "Read", {"path": "a.py"}),
                      _ToolUseBlock("t2", submit, {"verdict": "early"})], stop_reason="tool_use"),
        _FakeMessage([_ToolUseBlock("t3", submit, {"verdict": "done"})], stop_reason="tool_use"),
    ])

    out = sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                      response_model=_Verdict, max_turns=5, **_gated_kw(tmp_path, gate, "sdk"))

    results = _tool_results(rec[1])
    assert "x = 1" in results[0]["content"] and "COVERAGE HOLD" in results[1]["content"]
    assert json.loads(out) == {"verdict": "done"} and gate._uncovered() == []


def test_openai_holds_a_submit_sent_with_the_read_that_would_cover_it(monkeypatch, tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    rec = _seq_oai_client(monkeypatch, [
        _ARsp(_AMsg(tool_calls=[_ATC("t1", "Read", json.dumps({"path": "a.py"})),
                                _submit_tc("s2", {"verdict": "early"})])),
        _ARsp(_AMsg(tool_calls=[_submit_tc("s3", {"verdict": "done"})])),
    ])

    out = oai.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                      response_model=_Outcome, max_turns=5, **_gated_kw(tmp_path, gate, "openai"))

    results = _tool_msgs(rec[1])
    assert "x = 1" in results[0]["content"] and "COVERAGE HOLD" in results[1]["content"]
    assert json.loads(out)["verdict"] == "done" and gate._uncovered() == []


def test_a_submit_sent_with_a_read_ships_when_coverage_was_already_met(monkeypatch, tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    gate = FileCoverageGate(scope=frozenset({"a.py"}), repo_root=str(tmp_path))
    gate.note_tool_result("ReadFiles", {}, json.dumps({"files": {"a.py": "x"}}))
    submit = sdk._RESPONSE_MODEL_TOOL_NAME
    _seq_client(monkeypatch, [
        _FakeMessage([_ToolUseBlock("t1", "Read", {"path": "a.py"}),
                      _ToolUseBlock("t2", submit, {"verdict": "now"})], stop_reason="tool_use"),
    ])

    out = sdk.agentic("go", model="m", allowed_tools=["Read"], cwd=str(tmp_path),
                      response_model=_Verdict, max_turns=5, **_gated_kw(tmp_path, gate, "sdk"))

    assert json.loads(out) == {"verdict": "now"}
