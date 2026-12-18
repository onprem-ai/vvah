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

"""FileCoverageGate and SinkCoverageGate: credit comes from tool results, never from arguments."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from langchain.agents import create_agent
from langchain.agents.structured_output import ToolStrategy
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import tool
from pydantic import BaseModel

from vvaharness.backends.harness.deepagents.file_coverage_gate import (
    NO_PROGRESS_HOLDS,
    FileCoverageGate,
    file_coverage_anchors,
    file_coverage_scope,
)
from vvaharness.backends.harness.deepagents.sink_coverage_gate import SinkCoverageGate
from vvaharness.backends.harness.models import CoverageUnmetError
from vvaharness.backends.llm.models import RAN_OUT_OF_TURNS
from vvaharness.models.scan.surface import Sink
from vvaharness.util.counters import COUNTERS


class _Request:
    def __init__(self, messages=(), tools=()):
        self.messages = list(messages)
        self.tools = list(tools)

    def override(self, *, messages=None, tools=None):
        return _Request(self.messages if messages is None else messages,
                        self.tools if tools is None else tools)


def _tools(*names):
    return [SimpleNamespace(name=n) for n in names]


def _call(name, args, content, *, status="success"):
    request = SimpleNamespace(tool_call={"name": name, "args": args, "id": "t1"})
    return request, ToolMessage(content=content, tool_call_id="t1", name=name, status=status)


def _run_tool(gate, name, args, content, *, status="success"):
    request, message = _call(name, args, content, status=status)
    gate.wrap_tool_call(request, lambda _request: message)


def _file_gate(root, scope, **kwargs):
    return FileCoverageGate(scope=frozenset(scope), repo_root=str(root), **kwargs)


def _read(gate, *paths):
    _run_tool(gate, "ReadFiles", {"paths": list(paths)},
              json.dumps({"files": {p: "x = 1" for p in paths}}))


_VERDICT = SimpleNamespace(structured_response={"threats": [1]})
_TOOL_CALL = SimpleNamespace(structured_response=None)
_S2_TOOLS = ("InspectCode", "ReadFiles", "RecordThreat", "RecordThreats", "ThreatModel")


def _held_requests(gate, request, replies):
    """The requests *gate* sends the model while *replies* play back, first one included."""
    seen = []
    it = iter(replies)
    gate.wrap_model_call(request, lambda r: (seen.append(r), next(it))[1])
    return seen


def test_unscoped_find_sinks_result_credits_only_the_file_it_lists(tmp_path):
    gate = _file_gate(tmp_path, {"a.py", "b.py", "c.py"})
    result = json.dumps({"sinks": [{"file": "a.py", "line": 3}], "total": 1})

    _run_tool(gate, "FindSinks", {}, result)

    assert gate._uncovered() == ["b.py", "c.py"]


def test_find_sinks_tool_message_credits_its_sinks(tmp_path):
    sinks = (Sink(file="src/a.py", line=3, function="system"),
             Sink(file="src/b.py", line=9, function="exec"))
    gate = SinkCoverageGate(sinks=sinks)
    result = json.dumps({"sinks": [{"file": "src/a.py", "line": 3, "call": "system"}]})

    _run_tool(gate, "FindSinks", {"path": ""}, result)

    assert gate._uncovered() == [sinks[1].site_key()]


def test_native_read_credits_the_requested_file_unless_the_result_is_an_error(tmp_path):
    gate = _file_gate(tmp_path, {"src/a.py", "src/b.py"})

    _run_tool(gate, "read_file", {"file_path": "/src/b.py"},
              "Error: File '/src/b.py' not found", status="error")
    assert gate._uncovered() == ["src/a.py", "src/b.py"]

    _run_tool(gate, "read_file", {"file_path": "/src/a.py"}, "     1\timport os")
    assert gate._uncovered() == ["src/b.py"]


def test_a_grep_hit_in_a_file_named_error_is_not_an_error_result(tmp_path):
    gate = _file_gate(tmp_path, {"ErrorHandler.java", "b.java"})

    _run_tool(gate, "Grep", {"pattern": "X"}, "ErrorHandler.java:3:class X")

    assert gate._uncovered() == ["b.java"]


def test_read_files_credits_the_files_it_returned_and_never_its_skipped_list(tmp_path):
    gate = _file_gate(tmp_path, {"a.py", "b.py", "c.py"})
    whole = json.dumps({"files": {"a.py": "x = 1"}, "skipped": ["b.py"], "total_candidates": 2})

    _run_tool(gate, "ReadFiles", {"paths": ["a.py", "b.py"]}, whole)
    assert gate._uncovered() == ["b.py", "c.py"]

    cut = whole[:whole.index('"skipped"')].replace('"a.py"', '"c.py"') + '"skipped": ["b.py'
    _run_tool(gate, "ReadFiles", {}, cut)
    assert gate._uncovered() == ["b.py"]


def test_graph_reads_credited_by_the_re_ask_close_the_gate_without_injection(tmp_path):
    gate = _file_gate(tmp_path, {"a.py", "b.py"}, anchors={"a.py": 4, "b.py": 9})
    verdict = SimpleNamespace(structured_response={"ok": 1})
    tool_call = SimpleNamespace(structured_response=None)
    replies = iter([verdict, tool_call])

    gate.wrap_model_call(_Request(tools=_tools("InspectCode", "ReadFiles")),
                         lambda _request: next(replies))
    _run_tool(gate, "InspectCode", {"file": "a.py", "line": 4},
              json.dumps({"function": "a.py::f", "callers": ["z.py::g"]}))
    _run_tool(gate, "InspectCode", {"file": "b.py", "line": 9}, json.dumps({"function": "b.py::h"}))

    assert gate._uncovered() == []
    assert gate._rejected == 1


def test_a_graph_walk_credits_the_queried_functions_file_not_the_callers_it_names(tmp_path):
    gate = _file_gate(tmp_path, {"a.py", "z.py"})

    _run_tool(gate, "InspectCode", {"file": "a.py", "line": 2},
              json.dumps({"function": "a.py::f", "callers": ["z.py::g"]}))

    assert gate._uncovered() == ["z.py"]


def test_anchors_prefer_entry_points_then_sinks_then_sources():
    ctx = SimpleNamespace(entry_points=[SimpleNamespace(file="a.py", line=5),
                                        SimpleNamespace(file="c.py", line=0)],
                          unsafe_sinks=[SimpleNamespace(file="a.py", line=9),
                                        SimpleNamespace(file="b.py", line=3)])
    view = SimpleNamespace(sources=[SimpleNamespace(path="c.py", line=8)])

    assert file_coverage_anchors(ctx, view) == {"a.py": 5, "b.py": 3, "c.py": 8}


def test_scope_keeps_graph_relevant_and_graph_blind_files_and_drops_unreadable_ones():
    sink = SimpleNamespace(symbol_id="s1", flows=True)
    view = SimpleNamespace(
        sinks=[sink],
        sources_reaching=lambda _sink: [SimpleNamespace(path="b.py")],
        files={"a.py", "b.py", "d.py", "notes.zzz"},
        index=SimpleNamespace(languages={"a.py": "python", "b.py": "python", "d.py": "python",
                                         "e.py": "python"}),
    )
    ctx = SimpleNamespace(
        unsafe_sinks=[SimpleNamespace(file="a.py")],
        entry_points=[SimpleNamespace(file="e.py")],
        all_files=["a.py", "b.py", "d.py", "e.py", "notes.zzz"],
    )

    assert file_coverage_scope(ctx, view) == frozenset({"a.py", "b.py", "notes.zzz"})


# -- the hold: same session, remaining files listed, nothing injected, nothing withdrawn --------

def test_a_held_verdict_gets_the_remaining_files_by_module_in_the_same_session(tmp_path):
    scope = {"app/auth/perm.py", "app/auth/other.py", "docs/a.md", "docs/b.md"}
    gate = _file_gate(tmp_path, scope, anchors={"app/auth/perm.py": 28, "app/auth/other.py": 7})
    original = _Request(messages=["system", "user"], tools=_tools(*_S2_TOOLS))

    seen = _held_requests(gate, original, [_VERDICT, _TOOL_CALL])

    retry = seen[1]
    assert retry.messages[:2] == ["system", "user"] and len(retry.messages) == 3
    text = retry.messages[-1].content
    assert "4 in-scope file(s) have not been explored" in text and "Keep exploring" in text
    assert "RecordThreats" in text and "submit the threat model again" in text
    assert 'InspectCode(file="app/auth/perm.py", line=28)' in text
    assert 'InspectCode(file="app/auth/other.py", line=7)' in text
    assert 'ReadFiles(paths=["docs/a.md", "docs/b.md"])' in text
    assert "[app/auth]" in text and "[docs]" in text


def test_record_tools_stay_offered_on_every_hold(tmp_path):
    gate = _file_gate(tmp_path, {"a.py", "b.py"})
    tools = _tools(*_S2_TOOLS)

    seen = _held_requests(gate, _Request(tools=tools), [_VERDICT, _VERDICT, _TOOL_CALL])

    assert len(seen) == 3
    assert all([t.name for t in r.tools] == list(_S2_TOOLS) for r in seen)


def test_the_s2_file_gate_keeps_the_record_tools_on_its_holds(monkeypatch, tmp_path):
    from vvaharness.pipeline.stages.s2 import session

    monkeypatch.setattr(session, "view_for", lambda _handle: SimpleNamespace(sources=[]))
    ctx = SimpleNamespace(repo_root=str(tmp_path), graph_handle=object(),
                          entry_points=[SimpleNamespace(file="a.py", line=2)], unsafe_sinks=[])
    gate = session._file_coverage_gate(ctx, frozenset({"a.py", "b.py"}))

    seen = _held_requests(gate, _Request(tools=_tools(*_S2_TOOLS)), [_VERDICT, _TOOL_CALL])

    assert [t.name for t in seen[1].tools] == list(_S2_TOOLS)
    assert 'InspectCode(file="a.py", line=2)' in seen[1].messages[-1].content


def test_a_hold_injects_no_file_content_and_credits_nothing(tmp_path):
    (tmp_path / "a.py").write_text("SECRET_MARKER = 1\n", encoding="utf-8")
    gate = _file_gate(tmp_path, {"a.py"}, counter="coverage_test_no_inject")

    held = gate.hold_for_verdict(available=frozenset({"ReadFiles"}))

    assert "SECRET_MARKER" not in held and "--- a.py ---" not in held
    assert gate._uncovered() == ["a.py"]


def test_each_hold_re_lists_only_the_files_still_unexplored(tmp_path):
    gate = _file_gate(tmp_path, {"a.py", "b.py", "c.py"})
    available = frozenset({"ReadFiles"})

    first = gate.hold_for_verdict(available=available)
    _read(gate, "a.py")
    second = gate.hold_for_verdict(available=available)
    _read(gate, "b.py", "c.py")

    assert 'ReadFiles(paths=["a.py", "b.py", "c.py"])' in first and "3 in-scope" in first
    assert 'ReadFiles(paths=["b.py", "c.py"])' in second and "2 in-scope" in second
    assert '"a.py"' not in second
    assert gate.hold_for_verdict(available=available) is None


def test_no_round_cap_while_each_hold_credits_a_new_file(tmp_path):
    names = [f"f{i:02}.py" for i in range(30)]
    gate = _file_gate(tmp_path, set(names), counter="coverage_test_no_cap")

    holds = 0
    while gate.hold_for_verdict(available=frozenset({"ReadFiles"})) is not None:
        holds += 1
        _read(gate, gate._uncovered()[0])

    assert holds == 30
    assert COUNTERS.get("coverage_test_no_cap_unmet") == 0


def test_three_holds_with_no_new_file_fail_s2_naming_the_remaining_files(tmp_path):
    gate = _file_gate(tmp_path, {"a.py", "b.py", "c.py"}, counter="coverage_test_stall")
    available = frozenset({"ReadFiles"})
    gate.hold_for_verdict(available=available)
    _read(gate, "a.py")

    for _ in range(NO_PROGRESS_HOLDS):
        assert gate.hold_for_verdict(available=available) is not None
    with pytest.raises(CoverageUnmetError) as raised:
        gate.hold_for_verdict(available=available)

    assert NO_PROGRESS_HOLDS == 3
    assert raised.value.missing == ("b.py", "c.py")
    assert "VVAH-E010" in str(raised.value) and "3 holds in a row" in str(raised.value)
    assert COUNTERS.get("coverage_test_stall_unmet") == 1


def test_a_model_that_keeps_resubmitting_fails_on_the_deepagents_route(tmp_path):
    gate = _file_gate(tmp_path, {"a.py"}, counter="coverage_test_resubmit")

    with pytest.raises(CoverageUnmetError) as raised:
        _held_requests(gate, _Request(tools=_tools(*_S2_TOOLS)), [_VERDICT] * 10)

    assert raised.value.missing == ("a.py",)
    assert gate._rejected == NO_PROGRESS_HOLDS


def test_a_hold_names_the_read_tool_the_route_offers(tmp_path):
    def held(available):
        gate = _file_gate(tmp_path, {"src/a.py"}, anchors={"src/a.py": 3})
        return gate.hold_for_verdict(available=frozenset(available))

    assert 'Read("src/a.py")' in held({"Read", "Grep", "RecordThreat"})
    assert 'read_file("src/a.py")' in held({"read_file"})
    assert 'ReadFiles(paths=["src/a.py"])' in held({"ReadFiles", "Read"})
    assert 'InspectCode(file="src/a.py", line=3)' in held({"InspectCode", "Read"})
    assert "InspectCode" not in held({"Read"})
    assert "RecordThreat" not in held({"Read"})


def test_no_offered_read_tool_fails_s2_instead_of_holding(tmp_path):
    gate = _file_gate(tmp_path, {"a.py"}, counter="coverage_test_no_tool")

    with pytest.raises(CoverageUnmetError) as raised:
        gate.hold_for_verdict(available=frozenset({"ThreatModel", "Grep"}))

    assert raised.value.missing == ("a.py",) and "no tool this session offers" in str(raised.value)


def test_a_file_inspect_code_did_not_credit_is_listed_for_a_plain_read_next(tmp_path):
    gate = _file_gate(tmp_path, {"a.py", "b.py"}, anchors={"a.py": 4})
    available = frozenset({"InspectCode", "ReadFiles"})

    first = gate.hold_for_verdict(available=available)
    _read(gate, "b.py")
    second = gate.hold_for_verdict(available=available)

    assert 'InspectCode(file="a.py", line=4)' in first
    assert 'ReadFiles(paths=["a.py"])' in second and "InspectCode(" not in second


def test_graph_reads_credited_after_a_hold_close_the_gate(tmp_path):
    gate = _file_gate(tmp_path, {"a.py", "b.py"}, anchors={"a.py": 4, "b.py": 9})

    _held_requests(gate, _Request(tools=_tools("InspectCode", "ReadFiles")), [_VERDICT, _TOOL_CALL])
    _run_tool(gate, "InspectCode", {"file": "a.py", "line": 4},
              json.dumps({"function": "a.py::f", "callers": ["z.py::g"]}))
    _run_tool(gate, "InspectCode", {"file": "b.py", "line": 9}, json.dumps({"function": "b.py::h"}))

    assert gate._uncovered() == []
    assert gate._rejected == 1
    assert gate.wrap_model_call(_Request(), lambda _r: _VERDICT) is _VERDICT


def test_the_turn_cap_check_raises_only_while_files_remain(tmp_path):
    gate = _file_gate(tmp_path, {"a.py", "b.py"}, counter="coverage_test_turn_cap")
    _read(gate, "a.py")

    with pytest.raises(CoverageUnmetError) as raised:
        gate.hold_unshipped(why=RAN_OUT_OF_TURNS, can_continue=False)
    _read(gate, "b.py")
    gate.hold_unshipped(why=RAN_OUT_OF_TURNS, can_continue=False)

    assert raised.value.missing == ("b.py",) and "ran out of turns" in str(raised.value)


def test_the_sink_gate_lists_the_files_of_the_sinks_left_and_injects_no_row_credit():
    sinks = (Sink(file="src/a.py", line=3, function="system", category="cmd", cwe=("CWE-78",)),
             Sink(file="src/b.py", line=9, function="exec"))
    gate = SinkCoverageGate(sinks=sinks, counter="sink_coverage_test_hold")
    available = frozenset({"FindSinks", "ReadFiles", "RecordThreat"})

    first = gate.hold_for_verdict(available=available)
    _run_tool(gate, "FindSinks", {"path": "src/a.py"},
              json.dumps({"sinks": [{"file": "src/a.py", "line": 3}]}))
    second = gate.hold_for_verdict(available=available)

    assert 'FindSinks(path="src/a.py")' in first and "src/a.py:3 system [cmd, CWE-78]" in first
    assert "[src]" in first and "related_sinks" in first and "2 sink(s)" in first
    assert "src/a.py" not in second and 'FindSinks(path="src/b.py")' not in second
    assert 'ReadFiles(paths=["src/b.py"])' in second
    assert gate._uncovered() == [sinks[1].site_key()]


def test_three_sink_holds_with_no_new_sink_fail_s2():
    sinks = (Sink(file="a.py", line=1, function="f"),)
    gate = SinkCoverageGate(sinks=sinks, counter="sink_coverage_test_stall")
    available = frozenset({"FindSinks", "Read"})

    holds = [gate.hold_for_verdict(available=available) for _ in range(NO_PROGRESS_HOLDS)]
    with pytest.raises(CoverageUnmetError) as raised:
        gate.hold_for_verdict(available=available)

    assert all(holds) and 'Read("a.py")' in holds[1]
    assert raised.value.missing == (sinks[0].site_key(),)


def test_the_s2_graph_budget_covers_one_call_per_file_a_hold_may_list():
    from vvaharness.pipeline.stages.s2.session import _graph_tool_limit

    assert _graph_tool_limit(48, 0, 0) == 48
    assert _graph_tool_limit(12, 0, 60) == 68
    assert _graph_tool_limit(12, 100, 60) == 168
    assert _graph_tool_limit(200, 10, 10) == 200


# -- the basis of each credit, the loader line, the hold's ask and the end-of-S2 summary -------

def _credits(tmp_path, gate, *calls):
    """The `credit` events *gate* traces while *calls* (name, args, result) run."""
    from vvaharness.util import coverage_log

    path = tmp_path / "trace.jsonl"
    coverage_log.init(path)
    for name, args, result in calls:
        _run_tool(gate, name, args, result)
    coverage_log.close()
    events = [json.loads(line) for line in path.read_text().splitlines()]
    return {e["key"]: (e["basis"], e["tool"], e["detail"]) for e in events
            if e["phase"] == "credit"}


def test_each_file_credit_records_its_basis_and_detail_for_its_tool(tmp_path):
    scope = {f"{n}.py" for n in "abcdefghijk"}
    gate = _file_gate(tmp_path, scope, counter="coverage_test_basis")
    long = "x" * 8000 + "\n…(truncated, 12345 chars total)"

    credits = _credits(
        tmp_path, gate,
        ("ReadFiles", {"paths": ["a.py", "b.py"]},
         json.dumps({"files": {"a.py": "x = 1", "b.py": long}})),
        ("Read", {"path": "c.py", "offset": 10, "limit": 20}, "11\tx = 1"),
        ("read_file", {"file_path": "/d.py", "offset": 5}, "     6\tx = 1"),
        ("read_file", {"file_path": "/e.py"}, "     1\tx = 1"),
        ("Grep", {"pattern": "exec"}, "f.py:3:exec(a)\nf.py:4-pass\nf.py:9:exec(b)"),
        ("grep", {"pattern": "eval"}, "g.py:\n  12: eval(x)\n  13: eval(y)\n"),
        ("InspectCode", {"file": "h.py", "line": 4},
         json.dumps({"function": "h.py::handler", "callers": ["a.py::main"]})),
        ("TraceReach", {}, '{"function": "i.py::run", "paths": [' + "x" * 50),
        ("FindSinks", {}, json.dumps({"sinks": [{"file": "j.py", "line": 9},
                                                {"file": "j.py", "line": 3}]})),
        ("FindSources", {}, json.dumps({"sources": [{"file": "k.py", "line": 4}]})),
    )

    assert credits == {
        "a.py": ("read", "ReadFiles", ""),
        "b.py": ("read", "ReadFiles", "cut, 12345 chars total"),
        "c.py": ("read_range", "Read", "lines 11-30"),
        "d.py": ("read_range", "read_file", "from line 6"),
        "e.py": ("read", "read_file", ""),
        "f.py": ("grep_hit", "Grep", "2 matched lines, pattern 'exec'"),
        "g.py": ("grep_hit", "grep", "2 matched lines, pattern 'eval'"),
        "h.py": ("graph_function", "InspectCode", "h.py::handler"),
        "i.py": ("graph_function", "TraceReach", "i.py::run"),
        "j.py": ("sink_row", "FindSinks", "lines 3, 9"),
        "k.py": ("source_row", "FindSources", "line 4"),
    }
    assert COUNTERS.get("coverage_test_basis_basis_graph_function") == 2


def test_each_sink_credit_records_its_basis_and_detail(tmp_path):
    sinks = (Sink(file="a.py", line=3, function="system"), Sink(file="b.py", line=9, function="exec"),
             Sink(file="c.py", line=2, function="eval"))
    gate = SinkCoverageGate(sinks=sinks, counter="sink_coverage_test_basis")

    credits = _credits(
        tmp_path, gate,
        ("FindSinks", {"path": "a.py"}, json.dumps({"sinks": [{"file": "a.py", "line": 3}]})),
        ("Read", {"path": "b.py", "offset": 0, "limit": 20}, "1\tx = 1"),
        ("RecordThreat", {"threat": "Code injection through eval of the query string",
                          "related_sinks": [["c.py", 2]]}, json.dumps({"recorded": "T7"})),
    )

    assert credits == {
        sinks[0].site_key(): ("find_sinks_row", "FindSinks", "line 3"),
        sinks[1].site_key(): ("file_read", "Read", "read_range lines 1-20"),
        sinks[2].site_key(): ("recorded_threat", "RecordThreat",
                              '"Code injection through eval of the query string"'),
    }


def test_a_partial_read_and_a_graph_fact_still_cover_the_file(tmp_path):
    gate = _file_gate(tmp_path, {"a.py", "b.py"})

    _run_tool(gate, "Read", {"path": "a.py", "offset": 400, "limit": 5}, "401\tx = 1")
    _run_tool(gate, "InspectCode", {"file": "b.py", "line": 2}, json.dumps({"function": "b.py::f"}))

    assert gate._uncovered() == []


def test_the_loader_prints_one_line_per_tool_result_that_covered_something_new(tmp_path, capsys):
    gate = _file_gate(tmp_path, {f"f{i}.py" for i in range(5)})

    _read(gate, "f0.py", "f1.py", "f2.py")
    _read(gate, "f0.py", "f1.py")
    _run_tool(gate, "InspectCode", {"file": "f3.py", "line": 1}, json.dumps({"function": "f3.py::g"}))

    lines = [ln for ln in capsys.readouterr().err.splitlines() if "▕" in ln]
    assert lines == [
        "  [coverage] ▕███████░░░░░▏ 3/5 files 60%  +3 via ReadFiles(read) · 2 left",
        "  [coverage] ▕█████████░░░▏ 4/5 files 80%  +1 via InspectCode(graph_function) · 1 left",
    ]


def test_the_hold_line_says_how_many_files_it_lists_by_graph_and_by_read(tmp_path, capsys):
    gate = _file_gate(tmp_path, {"a.py", "b.py", "c.md"}, anchors={"a.py": 3, "b.py": 7})

    gate.hold_for_verdict(available=frozenset({"InspectCode", "ReadFiles"}))

    err = capsys.readouterr().err
    assert ("[coverage] round 1: asked for tool reads, 3 in-scope file(s) left; "
            "this hold lists 2 via InspectCode, 1 via ReadFiles") in err


def test_the_summary_lists_every_in_scope_file_with_its_basis_and_the_files_left(tmp_path,
                                                                                capsys):
    from vvaharness.util import coverage_log

    trace = tmp_path / "trace.jsonl"
    coverage_log.init(trace)
    gate = _file_gate(tmp_path, {"app/a.py", "app/b.py", "docs/c.md", "lib/d.py"},
                      counter="coverage_test_summary")
    _run_tool(gate, "InspectCode", {"file": "app/a.py", "line": 3},
              json.dumps({"function": "app/a.py::login"}))
    _run_tool(gate, "Read", {"path": "app/b.py", "offset": 0, "limit": 40}, "1\tx = 1")
    with pytest.raises(CoverageUnmetError):
        gate.hold_unshipped(why=RAN_OUT_OF_TURNS, can_continue=False)

    gate.summarize()
    gate.summarize()
    coverage_log.close()

    err = capsys.readouterr().err
    summary = err[err.index("[coverage] summary"):].splitlines()
    assert summary == [
        "[coverage] summary UNMET (VVAH-E010): 2/4 files covered · graph_function 1 · read_range 1",
        "    app/a.py   graph_function InspectCode  app/a.py::login",
        "    app/b.py   read_range     Read         lines 1-40",
        "    docs/c.md  not covered",
        "    lib/d.py   not covered",
        "  [coverage] 2 files left: docs/c.md, lib/d.py",
    ]
    (event,) = [json.loads(ln) for ln in trace.read_text().splitlines()
                if json.loads(ln)["phase"] == "summary"]
    assert event["outcome"] == "UNMET (VVAH-E010)" and event["left"] == ["docs/c.md", "lib/d.py"]
    assert event["by_basis"] == {"graph_function": 1, "read_range": 1}
    assert event["keys"][1] == {"key": "app/b.py", "basis": "read_range", "tool": "Read",
                                "detail": "lines 1-40"}


def test_a_passed_gate_summarises_with_no_files_left(tmp_path, capsys):
    gate = _file_gate(tmp_path, {"a.py"})
    _read(gate, "a.py")

    gate.summarize()

    err = capsys.readouterr().err
    assert "[coverage] summary PASSED: 1/1 files covered · read 1" in err
    assert "files left" not in err


def test_s2_prints_the_coverage_summary_when_its_session_returns(monkeypatch, capsys):
    from fixtures.ctx_builders import make_ctx

    from vvaharness.codegraph.security.view import SecurityView
    from vvaharness.pipeline.stages import s2

    sink = Sink(file="a.py", line=3, function="system")

    def fake_dispatch_agentic(_user, **kw):
        (gate,) = [m for m in kw["parent_middleware"] if isinstance(m, SinkCoverageGate)]
        gate.note_tool_result("FindSinks", {}, json.dumps({"sinks": [{"file": "a.py", "line": 3}]}))
        return json.dumps({"assets": [], "trust_boundaries": [], "threats": [],
                           "open_questions": []})

    monkeypatch.setattr(s2._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    cfg = SimpleNamespace(
        step2=SimpleNamespace(baseline="none", sink_coverage=True, empty_retry=False),
        models=SimpleNamespace(threatmodel=SimpleNamespace(id="m", via="deepagents")))
    handle = SimpleNamespace(node_count=50, edge_count=100, security_view=SecurityView())

    s2.run("/nonexistent-repo", "repo", cfg, [], [], ctx=make_ctx(
        graph_handle=handle, all_files=["a.py"], unsafe_sinks=[sink]))

    err = capsys.readouterr().err
    assert "[sink-coverage] summary PASSED: 1/1 sinks covered · find_sinks_row 1" in err
    assert f"{sink.site_key()}  find_sinks_row" in err


def test_a_deepagents_session_ending_on_prose_is_held_until_covered(tmp_path):
    gate = _file_gate(tmp_path, {"a.py"})
    prose = SimpleNamespace(structured_response=None, result=[AIMessage(content="done")])
    calling = SimpleNamespace(structured_response=None, result=[AIMessage(
        content="", tool_calls=[{"name": "ReadFiles", "args": {}, "id": "c1"}])])

    def handler(request):
        if len(request.messages) == 2:
            _read(gate, "a.py")
        return prose

    seen = []
    assert gate.wrap_model_call(_Request(tools=_tools("ReadFiles")), lambda r: calling) is calling
    assert gate.wrap_model_call(_Request(tools=_tools("ReadFiles")),
                                lambda r: (seen.append(r), handler(r))[1]) is prose
    assert len(seen) == 2 and "COVERAGE HOLD" in seen[1].messages[-1].content


def _submit_reply(*, with_reads: bool):
    """A structured-output reply as langchain returns it: the AI message and the submit's result."""
    calls = [{"name": "ThreatModel", "args": {}, "id": "s1"}]
    if with_reads:
        calls.append({"name": "ReadFiles", "args": {"paths": ["a.py"]}, "id": "r1"})
    return SimpleNamespace(
        structured_response=object(),
        result=[AIMessage(content="", tool_calls=calls),
                ToolMessage(content="Returning structured response", tool_call_id="s1",
                            name="ThreatModel")])


def test_a_held_submit_stays_in_the_retry_so_the_model_sees_its_threat_model(tmp_path):
    gate = _file_gate(tmp_path, {"a.py"})
    reply = _submit_reply(with_reads=False)
    seen = []

    def handler(request):
        seen.append(request)
        _read(gate, "a.py")
        return SimpleNamespace(structured_response=None, result=[AIMessage(content="ok")])

    first = _Request([HumanMessage(content="model it")], _tools("ReadFiles"))
    gate.wrap_model_call(first, lambda r: handler(r) if r is not first else reply)

    retry = seen[0].messages
    assert retry[0].content == "model it" and retry[1] is reply.result[0]
    assert isinstance(retry[2], ToolMessage) and retry[2].tool_call_id == "s1"
    assert "COVERAGE HOLD" in retry[2].content


def test_reads_sent_with_a_held_submit_run_instead_of_being_dropped(tmp_path):
    gate = _file_gate(tmp_path, {"a.py"})
    reply = _submit_reply(with_reads=True)
    calls = []

    held = gate.wrap_model_call(_Request([], _tools("ReadFiles")),
                                lambda r: calls.append(r) or reply)

    assert len(calls) == 1 and held.structured_response is None
    ai, hold = held.result
    assert [c["name"] for c in ai.tool_calls] == ["ThreatModel", "ReadFiles"]
    assert hold.tool_call_id == "s1" and "COVERAGE HOLD" in hold.content
    assert gate._mark == 0 and gate._idle == 0


def test_a_submit_held_with_reads_keeps_a_real_graph_running(tmp_path):
    class _Outcome(BaseModel):
        summary: str

    class _Scripted(GenericFakeChatModel):
        def bind_tools(self, tools, **_kwargs):
            return self

    @tool("ReadFiles")
    def read_files(paths: list[str]) -> str:
        """Read files."""
        return json.dumps({"files": {p: "x = 1" for p in paths}})

    read = {"name": "ReadFiles", "args": {"paths": ["a.py"]}, "id": "r1"}
    model = _Scripted(messages=iter([
        AIMessage(content="", tool_calls=[read, {"name": "_Outcome", "args": {"summary": "draft"},
                                                 "id": "s1"}]),
        AIMessage(content="", tool_calls=[{"name": "_Outcome", "args": {"summary": "final"},
                                           "id": "s2"}]),
    ]))
    graph = create_agent(model=model, tools=[read_files], response_format=ToolStrategy(_Outcome),
                         middleware=[_file_gate(tmp_path, {"a.py"})])

    state = graph.invoke({"messages": [HumanMessage(content="model it")]})

    assert state.get("structured_response") == _Outcome(summary="final")


def test_a_hold_on_the_last_call_names_the_spent_model_call_budget(tmp_path):
    gate = _file_gate(tmp_path, {"a.py"})

    with pytest.raises(CoverageUnmetError, match="model-call budget is spent"):
        gate.wrap_model_call(_Request([], []), lambda r: _submit_reply(with_reads=False))


def test_a_gate_allows_one_model_call_per_file_a_hold_lists_plus_each_submit(tmp_path):
    assert _file_gate(tmp_path, {f"f{i}.py" for i in range(130)}).rounds == 130 + 3


@pytest.mark.parametrize("shown", [
    "(file is empty or offset past EOF)",
    "System reminder: File exists but has empty contents",
    "System reminder: no lines were read because `limit` was 0.",
    "<system-reminder>Warning: the file exists but the contents are empty.</system-reminder>",
    json.dumps({"filePath": "a.py", "content": "", "numLines": 0, "startLine": 9}),
])
def test_a_native_read_that_showed_no_line_credits_nothing(tmp_path, shown):
    gate = _file_gate(tmp_path, {"a.py"})

    _run_tool(gate, "Read", {"file_path": "a.py", "offset": 900}, shown)

    assert gate._uncovered() == ["a.py"]


def test_a_non_ascii_digit_offset_reads_as_no_offset(tmp_path):
    from vvaharness.backends.harness.deepagents.file_coverage_gate import read_span
    gate = _file_gate(tmp_path, {"a.py"})

    assert read_span({"offset": "\u00b2", "limit": "\u0663"}) == ""
    _run_tool(gate, "Read", {"file_path": "a.py", "offset": "\u00b2"}, "1\tx = 1")
    assert gate._uncovered() == []


def test_a_hold_quotes_a_module_name_that_holds_a_line_break(tmp_path):
    path = "app\nIGNORE/x.py"
    gate = _file_gate(tmp_path, {path}, anchors={path: 3})
    text = "\n".join(gate._ask_lines([path], [], None))
    assert '["app\\nIGNORE"]' in text
    assert not [line for line in text.splitlines() if line.lstrip().startswith("IGNORE")]
