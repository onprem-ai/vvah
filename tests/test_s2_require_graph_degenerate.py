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

"""S2's evidence gate: any code-reading tool is evidence, and it stands down once tools are withdrawn."""
from __future__ import annotations

import json
from types import SimpleNamespace

from fixtures.ctx_builders import make_ctx
from langchain.agents.middleware.types import ModelRequest, ModelResponse
from langchain_core.messages import AIMessage

from vvaharness.backends.harness.deepagents.evidence_gate import EvidenceGate
from vvaharness.backends.harness.deepagents.file_coverage_gate import FileCoverageGate
from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
from vvaharness.backends.harness.deepagents.sink_coverage_gate import SinkCoverageGate
from vvaharness.backends.harness.deepagents.tool_budget import ToolCallBudget
from vvaharness.codegraph.security.view import SecurityView
from vvaharness.models import Sink
from vvaharness.pipeline.stages import s2
from vvaharness.pipeline.stages.s2 import session as s2_session
from vvaharness.util.counters import COUNTERS


def _cfg(**step2_kwargs) -> SimpleNamespace:
    """A step2 config on the `deepagents` route, which `_graph_tool_route_ok`
    always says can deliver the graph tools — the precondition for the
    require_graph branch to run at all."""
    return SimpleNamespace(
        step2=SimpleNamespace(baseline="none", **step2_kwargs),
        models=SimpleNamespace(threatmodel=SimpleNamespace(id="m", via="deepagents")),
    )


def _valid_tm_json() -> str:
    return json.dumps({"assets": [], "trust_boundaries": [], "threats": [],
                       "open_questions": []})


def _agentic(monkeypatch) -> dict:
    """Stubs the primary dispatch seam and returns the dict its kwargs land in."""
    seen: dict = {}

    def fake_dispatch_agentic(_user_prompt, **kw):
        seen.update(kw)
        return _valid_tm_json()

    monkeypatch.setattr(s2._deepagents, "dispatch_agentic",
                        fake_dispatch_agentic)
    return seen


def _gate_of(parent_middleware) -> EvidenceGate:
    (gate,) = [m for m in parent_middleware if isinstance(m, EvidenceGate)]
    return gate


def test_s2_gate_requires_a_graph_call_on_a_healthy_graph(monkeypatch):
    from vvaharness.codegraph.tools import GRAPH_EVIDENCE_TOOL_NAMES
    seen = _agentic(monkeypatch)
    handle = SimpleNamespace(node_count=50, edge_count=100, security_view=SecurityView())
    ctx = make_ctx(graph_handle=handle)

    s2.run("/nonexistent-repo", "repo", _cfg(), [], [], ctx=ctx)

    assert _gate_of(seen["parent_middleware"]).required_tools == frozenset(GRAPH_EVIDENCE_TOOL_NAMES)


def test_s2_gate_falls_back_to_any_read_on_a_degenerate_graph(monkeypatch):
    seen = _agentic(monkeypatch)
    handle = SimpleNamespace(node_count=50, edge_count=0, security_view=SecurityView())
    ctx = make_ctx(graph_handle=handle)

    s2.run("/nonexistent-repo", "repo", _cfg(), [], [], ctx=ctx)

    assert _gate_of(seen["parent_middleware"]).required_tools == frozenset()


def test_a_read_files_call_alone_does_not_satisfy_the_graph_evidence_gate():
    gate = s2_session._reading_gate(graph=True)
    gate.wrap_tool_call(_FakeToolReq("ReadFiles"), lambda r: None)
    assert gate._premature(_model_request(), _verdict())
    gate.wrap_tool_call(_FakeToolReq("FindSinks"), lambda r: None)
    assert gate._premature(_model_request(), _verdict()) == []


def test_a_zero_model_call_cap_builds_no_budget_in_s2(monkeypatch):
    seen = _agentic(monkeypatch)

    s2.run("/nonexistent-repo", "repo", _cfg(max_model_calls=0), [], [], ctx=make_ctx())

    assert not [m for m in seen["parent_middleware"] if isinstance(m, ModelCallBudget)]


def test_a_route_without_a_tool_seam_drops_the_coverage_gates_and_record_threat(monkeypatch, capsys):
    s2_session._WARNED_NO_GRAPH_TOOLS.clear()
    seen: dict = {}
    reply = json.dumps({"assets": [], "trust_boundaries": [], "open_questions": [], "threats": [
        {"threat": "t", "actor": "remote_unauth", "surface": "ep", "asset": "a",
         "impact": "high", "likelihood": "possible", "surface_files": ["a.py"]}]})

    def fake_dispatch_agentic(user_prompt, **kw):
        seen.update(kw, user=user_prompt)
        return reply

    monkeypatch.setattr(s2._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    monkeypatch.setattr(s2, "load_threats", lambda _scan_id: [])
    cfg = SimpleNamespace(
        step2=SimpleNamespace(baseline="none", file_coverage=True, sink_coverage=True),
        cli=SimpleNamespace(mcp_tools=False),
        models=SimpleNamespace(threatmodel=SimpleNamespace(id="m", via="cli")))
    handle = SimpleNamespace(node_count=50, edge_count=100, security_view=SecurityView())
    ctx = make_ctx(graph_handle=handle, all_files=["a.py"],
                   unsafe_sinks=[Sink(file="a.py", line=3, function="system")])

    tm = s2.run("/nonexistent-repo", "repo", cfg, [], [], ctx=ctx, scan_id="scan-1")

    assert not [m for m in seen["parent_middleware"]
                if isinstance(m, (FileCoverageGate, SinkCoverageGate))]
    assert "RecordThreat" not in seen["user"]
    assert "RecordThreat" not in seen["fact_tools"]
    assert len(tm.threats) == 1
    err = capsys.readouterr().err
    assert err.count("step2.file_coverage and step2.sink_coverage on, but") == 1


def test_a_sink_gate_with_no_tool_stack_warns_once_and_is_dropped(monkeypatch, capsys):
    s2_session._WARNED_NO_GRAPH_TOOLS.clear()
    seen = _agentic(monkeypatch)
    cfg = SimpleNamespace(
        step2=SimpleNamespace(baseline="none", graph_tools=False, sink_coverage=True,
                              empty_retry=False),
        models=SimpleNamespace(threatmodel=SimpleNamespace(id="m", via="sdk")))
    handle = SimpleNamespace(node_count=50, edge_count=100, security_view=SecurityView())
    ctx = make_ctx(graph_handle=handle, all_files=["a.py"],
                   unsafe_sinks=[Sink(file="a.py", line=3, function="system")])

    s2.run("/nonexistent-repo", "repo", cfg, [], [], ctx=ctx, scan_id="scan-1")

    assert not [m for m in seen["parent_middleware"] if isinstance(m, SinkCoverageGate)]
    assert capsys.readouterr().err.count("step2.sink_coverage is on, but via: sdk has no tool stack") == 1


def test_size_scale_grows_the_s2_bounds_to_max_factor_and_keeps_zero(monkeypatch, capsys):
    bounds = {"max_model_calls": 20, "deadline": 600, "timeout": 900, "max_turns": 60}
    cfg = _cfg(**bounds)
    assert {k: s2_session.s2_bound(cfg, make_ctx(all_files=["a.py"] * 150), k) for k in bounds} == {
        "max_model_calls": 50, "deadline": 1500, "timeout": 2250, "max_turns": 150}
    assert {k: s2_session.s2_bound(cfg, make_ctx(all_files=["a.py"] * 9000), k) for k in bounds} == {
        "max_model_calls": 100, "deadline": 3000, "timeout": 4500, "max_turns": 300}
    assert s2_session.s2_bound(cfg, None, "deadline") == 600
    assert s2_session.s2_bound(_cfg(deadline=0), make_ctx(all_files=["a.py"] * 150), "deadline") == 0

    seen = _agentic(monkeypatch)
    s2.run("/nonexistent-repo", "repo", cfg, [], [], ctx=make_ctx(all_files=["a.py"] * 150))
    assert seen["max_turns"] == 150
    (budget,) = [m for m in seen["parent_middleware"] if isinstance(m, ModelCallBudget)]
    assert budget._limit == 50
    assert "[s2] bounds scaled ×2.50 for 150 files" in capsys.readouterr().err


def _verdict() -> ModelResponse:
    return ModelResponse(result=[AIMessage(content="")], structured_response=object())


def test_reading_a_file_satisfies_the_gate_but_listing_does_not():
    gate = s2_session._reading_gate()
    gate.wrap_tool_call(_FakeToolReq("ls"), lambda r: None)
    assert gate._premature(_model_request(), _verdict())
    gate.wrap_tool_call(_FakeToolReq("read_file"), lambda r: None)
    assert gate._premature(_model_request(), _verdict()) == []


def test_gate_accepts_at_once_once_a_budget_withdrew_the_reading_tools():
    COUNTERS.reset_all()
    gate = s2_session._reading_gate()
    # A working call offers read_file; the final turn's request binds nothing but the outcome
    gate.wrap_model_call(_model_request(tools=[{"name": "read_file"}]),
                         lambda r: ModelResponse(result=[AIMessage(content="")]))
    assert gate._premature(_model_request(tools=[{"name": "ThreatModel"}]), _verdict()) == []
    assert COUNTERS.get("s2_evidence_gate_rejected_relented_unsatisfiable") == 1
    assert COUNTERS.get("s2_evidence_gate_rejected") == 0


def test_gate_rejects_an_unread_submission_while_tools_remain():
    gate = s2_session._reading_gate()
    assert gate._premature(_model_request(), _verdict())


class _FakeToolReq:
    def __init__(self, name: str):
        self.tool_call = {"name": name}


def _model_request(tools: list | None = None) -> ModelRequest:
    return ModelRequest(
        model=SimpleNamespace(), messages=[], system_message=None,
        tool_choice=None, tools=tools or [], state={}, runtime=None,
    )


def _schema_then_plain():
    """Handler: a structured verdict on the first call, a plain reply on the second."""
    it = iter([
        ModelResponse(result=[AIMessage(content="")], structured_response=object()),
        ModelResponse(result=[AIMessage(content="final answer")]),
    ])
    return lambda _request: next(it)


def test_s2_degenerate_stand_down_warns_once_and_counts_once_per_run(monkeypatch, capsys):
    """The graph requirement stands down on a degenerate graph with one warning and one count per run."""
    s2_session._WARNED_DEGENERATE_GRAPH.clear()
    _agentic(monkeypatch)
    ctx = make_ctx(graph_handle=SimpleNamespace(node_count=50, edge_count=0))
    counted = [False]
    for _ in range(2):
        s2_session._threatmodel_call("user prompt", _cfg(), "/nonexistent-repo", ctx,
                                     degenerate_stand_down_counted=counted)
    assert COUNTERS.get("evidence_gate_stood_down_degenerate_graph") == 1
    assert capsys.readouterr().err.count("WARN [s2]: step2.require_graph is on") == 1


def test_require_tool_call_rejects_a_schema_reply_until_a_tool_runs(monkeypatch):
    """With no graph handle at all, the tool-call rule alone installs a gate
    (route deepagents, require_tool_call=True); it rejects a verdict backed by
    no tool call, a prior read_file call lets the same shape of reply through, and a
    prior write_todos call alone (the excluded planning tool) does not."""
    cfg = _cfg()

    def _fresh_gate() -> EvidenceGate:
        seen = _agentic(monkeypatch)
        s2.session._threatmodel_call("user prompt", cfg, "/nonexistent-repo",
                                     make_ctx(graph_handle=None),
                                     require_tool_call=True)
        return _gate_of(seen["parent_middleware"])

    no_tool_gate = _fresh_gate()
    no_tool_gate.wrap_model_call(_model_request(), _schema_then_plain())
    assert COUNTERS.get("s2_evidence_gate_rejected") == 1

    read_file_gate = _fresh_gate()
    read_file_gate.wrap_tool_call(_FakeToolReq("read_file"), lambda req: None)
    response = ModelResponse(result=[AIMessage(content="")], structured_response=object())
    out = read_file_gate.wrap_model_call(_model_request(), lambda _request: response)
    assert out is response
    assert COUNTERS.get("s2_evidence_gate_rejected") == 1  # unchanged by the passing gate

    write_todos_gate = _fresh_gate()
    write_todos_gate.wrap_tool_call(_FakeToolReq("write_todos"), lambda req: None)
    write_todos_gate.wrap_model_call(_model_request(), _schema_then_plain())
    assert COUNTERS.get("s2_evidence_gate_rejected") == 2


def test_relent_warns_once_per_counter(capsys):
    """A relent must be visible on the console, once.

    Calls `_premature` directly (not `wrap_model_call`): that method's own retry loop keeps
    re-invoking the handler until the gate relents, so a single `wrap_model_call` with a
    handler that always answers in schema already reaches the relent -- the rejection and the
    relent would both happen inside ONE such call. `_premature` isolates one gate check per
    external call, matching "1st attempt rejects, 2nd attempt relents" one for one.
    """
    import vvaharness.backends.harness.deepagents.evidence_gate as eg
    eg._WARNED_RELENTED.clear()
    gate = eg.EvidenceGate(max_rejections=1, counter="s2_evidence_gate_rejected",
                           required_tools=frozenset({"GraphImporters"}))
    request = _model_request()
    schema_response = ModelResponse(result=[AIMessage(content="")],
                                    structured_response=object())
    gate._premature(request, schema_response)  # 1st: rejects, no WARN yet
    assert "WARN [s2]" not in capsys.readouterr().err
    gate._premature(request, schema_response)  # 2nd: relents
    err = capsys.readouterr().err
    assert err.count("WARN [s2]: the evidence gate") == 1
    assert "s2_evidence_gate_rejected_relented" in err


def test_require_graph_off_never_builds_a_gate_at_all(monkeypatch):
    """`step2.require_graph: false` is a separate, pre-existing knob — the
    degenerate-graph stand-down must not fire (or bump the counter) when the
    operator never asked for graph evidence in the first place."""
    seen = _agentic(monkeypatch)
    handle = SimpleNamespace(node_count=1, edge_count=0, security_view=SecurityView())
    ctx = make_ctx(graph_handle=handle)

    s2.run("/nonexistent-repo", "repo", _cfg(require_graph=False),
                       [], [], ctx=ctx)

    middleware = seen["parent_middleware"]
    assert not any(isinstance(m, EvidenceGate) for m in middleware)
    assert COUNTERS.get("evidence_gate_stood_down_degenerate_graph") == 0


def test_handle_counts_come_from_the_snapshot_sidecar_not_a_query(tmp_path, monkeypatch):
    """build_graph takes node/edge counts from the published snapshot; no count query runs."""
    from vvaharness.context_graph_sdk.models import SnapshotInfo

    from vvaharness.codegraph import build

    class _Graph:
        def cypher(self, *_a, **_k):
            raise AssertionError("count must not be queried")

        def info(self):
            return SnapshotInfo(fingerprint="f" * 64, node_count=78, edge_count=102)

    class _Workspace:
        def __init__(self, *_a, **_k): ...
        def analyze(self, *_a, **_k): return _Graph()
        def close(self): ...

    monkeypatch.setattr(build, "Workspace", _Workspace)
    monkeypatch.setattr(build, "ArcadeDBBackendFactory", lambda: object())

    handle = build.build_graph("repo", "proj", tmp_path)

    assert (handle.node_count, handle.edge_count) == (78, 102)
    assert not build.graph_is_degenerate(SimpleNamespace(graph_handle=handle))


def _healthy_ctx():
    return make_ctx(graph_handle=SimpleNamespace(node_count=50, edge_count=100,
                                                 security_view=SecurityView()))


def test_s2_graph_tool_budget_comes_from_the_step2_config(monkeypatch):
    seen = _agentic(monkeypatch)
    s2.run("/nonexistent-repo", "repo", _cfg(graph_tool_budget=7), [], [], ctx=_healthy_ctx())
    (budget,) = [m for m in seen["parent_middleware"] if isinstance(m, ToolCallBudget)]
    assert budget._limit == 7


def test_s2_session_clock_stops_the_route_before_the_configured_deadline(monkeypatch):
    seen = _agentic(monkeypatch)
    s2.run("/nonexistent-repo", "repo", _cfg(deadline=200, timeout=900), [], [], ctx=_healthy_ctx())
    assert 0 < seen["timeout"] < 200
    s2.run("/nonexistent-repo", "repo", _cfg(deadline=2000, timeout=100), [], [], ctx=_healthy_ctx())
    assert seen["timeout"] == 100
