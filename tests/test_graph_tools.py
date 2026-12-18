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

"""The graph-tool builder's gating and route gate; tool answers are tested on a real graph in test_security_enricher."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from vvaharness.backends.harness import StreamingOptions
from vvaharness.codegraph.security import reach
from vvaharness.codegraph.build import graph_is_degenerate
from vvaharness.codegraph.security.view import SecurityView, view_for
from vvaharness.codegraph.tools import (
    GRAPH_EVIDENCE_TOOL_NAMES,
    GRAPH_TOOL_NAMES,
    build_graph_tool_builder,
)
from vvaharness.util.counters import COUNTERS


def _options(fact_tools: tuple[str, ...] = ()) -> StreamingOptions:
    return StreamingOptions(model="stub-model", cwd=Path("."), fact_tools=fact_tools)


def _ctx(**overrides):
    return SimpleNamespace(**{"graph_handle": object(), **overrides})


def test_builder_yields_no_graph_tools_when_fact_tools_empty():
    builder = build_graph_tool_builder(_ctx())
    options = _options()
    tools = builder(options, allowed_tools=None)
    assert tools == []


def test_builder_yields_every_graph_tool_fact_tools_declares():
    builder = build_graph_tool_builder(_ctx())
    options = _options(GRAPH_TOOL_NAMES)
    tools = builder(options, allowed_tools=None)
    assert {t.name for t in tools} == set(GRAPH_TOOL_NAMES)


_ARGS = {"TraceReach": {"file": "app.js", "line": 6},
         "InspectCode": {"file": "app.js", "symbol": "register"},
         "TraceImpact": {"file": "app.js", "symbol": "register"},
         "FindSinks": {}, "FindSources": {}, "ReadFiles": {"path": ""}}


@pytest.mark.parametrize("name", GRAPH_TOOL_NAMES)
def test_an_unreadable_security_index_answers_with_an_error_not_an_empty_view(name):
    from vvaharness.codegraph import tools as graph_tools
    handle = SimpleNamespace(security_view=SecurityView(unreadable=True))
    (tool,) = build_graph_tool_builder(_ctx(graph_handle=handle))(_options((name,)),
                                                                   allowed_tools=None)
    before = COUNTERS.get("graph_tool_index_unavailable")
    assert tool.invoke(_ARGS[name]) == {"error": graph_tools.INDEX_UNAVAILABLE}
    assert COUNTERS.get("graph_tool_index_unavailable") == before + 1


def test_builder_yields_nothing_when_graph_handle_is_none():
    builder = build_graph_tool_builder(_ctx(graph_handle=None))
    options = _options(GRAPH_TOOL_NAMES)
    tools = builder(options, allowed_tools=None)
    assert tools == []


def test_every_granted_graph_tool_is_named_in_the_s2_prompt():
    """A granted-but-unadvertised tool is never called, so every granted graph tool
    must be named in the s2 prompt."""
    from vvaharness.pipeline.stages import s2

    line = s2._GRAPH_TOOLS_SYSTEM_LINE
    missing = [name for name in GRAPH_TOOL_NAMES if name not in line]
    assert not missing, (
        "these tools are granted to s2 but never named in its system prompt, "
        f"so the model cannot know they exist: {missing}"
    )
    assert f"{len(GRAPH_EVIDENCE_TOOL_NAMES)} read-only graph tools" in line and "plus ReadFiles" in line, (
        "the advertised tool COUNT drifted from GRAPH_EVIDENCE_TOOL_NAMES"
    )


def test_read_files_redacts_a_secret_in_a_file(tmp_path):
    from vvaharness.codegraph.tools_read_files import read_files

    (tmp_path / "cfg.py").write_text("key = AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    result = read_files(SimpleNamespace(files={"cfg.py"}), str(tmp_path), paths=["cfg.py"])
    assert "AKIAIOSFODNN7EXAMPLE" not in result.included["cfg.py"]
    assert "[REDACTED-AWS-KEY]" in result.included["cfg.py"]


def test_read_files_skips_a_file_in_an_always_excluded_dir(tmp_path):
    from vvaharness.codegraph.tools_read_files import read_files

    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    result = read_files(SimpleNamespace(files={".git/config"}), str(tmp_path), paths=[".git/config"])
    assert result.included == {}
    assert result.skipped == [".git/config"]


def test_read_files_reads_through_a_symlinked_or_relative_root(tmp_path, monkeypatch):
    from vvaharness.codegraph.tools_read_files import read_files

    real = tmp_path / "real"
    real.mkdir()
    (real / "a.py").write_text("x = 1\n", encoding="utf-8")
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    view = SimpleNamespace(files={"a.py"})

    assert "a.py" in read_files(view, str(link), paths=["a.py"]).included
    monkeypatch.chdir(real)
    assert "a.py" in read_files(view, ".", paths=["a.py"]).included


# ── route gate: never advertise a tool the session cannot call ────────────────
#
# The mirror image of the test above. That one pins "everything granted is
# named"; these pin "nothing is named unless the route can actually deliver it".
# S2 used to append _GRAPH_TOOLS_SYSTEM_LINE whenever a graph handle existed,
# regardless of via, so a via:cli / via:sdk / via:openai session was told about
# six tools it had no way to call — an open invitation to fabricate tool output.

def _route_cfg(via, *, mcp_tools=True):
    from types import SimpleNamespace as NS
    return NS(models=NS(threatmodel=NS(id="m", via=via)),
              cli=NS(mcp_tools=mcp_tools))


def _route_ok(via, *, mcp_tools=True):
    from vvaharness.pipeline.stages import s2

    s2._WARNED_NO_GRAPH_TOOLS.clear()
    return s2._graph_tool_route_ok(_route_cfg(via, mcp_tools=mcp_tools), via)


def test_deepagents_can_deliver_graph_tools():
    assert _route_ok("deepagents") is True


def test_cli_agentic_leg_can_deliver_via_the_mcp_bridge():
    assert _route_ok("cli") is True


def test_cli_with_the_bridge_knob_off_cannot(capsys):
    assert _route_ok("cli", mcp_tools=False) is False
    assert "cli.mcp_tools is off" in capsys.readouterr().err


@pytest.mark.parametrize("via", ["sdk", "openai"])
def test_sdk_and_openai_agentic_leg_now_carries_caller_tools(via, capsys):
    """The in-process tool adapter delivers the five graph tools on both raw loops.

    These two used to be refused, which withheld the builders AND the system-prompt
    paragraph — honest, but it meant step2.graph_tools simply did not exist on half the
    routes. Nothing is warned about now because nothing is withheld.
    """
    assert _route_ok(via) is True
    assert capsys.readouterr().err == ""


def test_the_withheld_warning_fires_once_per_route(capsys):
    from vvaharness.pipeline.stages import s2

    s2._WARNED_NO_GRAPH_TOOLS.clear()
    cfg = _route_cfg("cli", mcp_tools=False)
    s2._graph_tool_route_ok(cfg, "cli")
    assert "WARN [s2]" in capsys.readouterr().err
    s2._graph_tool_route_ok(cfg, "cli")
    assert capsys.readouterr().err == ""


def test_only_an_unreadable_view_makes_a_healthy_graph_degenerate():
    class _Broken:
        def cypher(self, *_args):
            raise RuntimeError("worker gone")

    broken = SimpleNamespace(graph=_Broken(), security_view=None, node_count=50, edge_count=100)
    view_for(broken)
    assert graph_is_degenerate(SimpleNamespace(graph_handle=broken)) is True
    readable = SimpleNamespace(node_count=50, edge_count=100,
                               security_view=SecurityView(files={"m.py"}))
    assert graph_is_degenerate(SimpleNamespace(graph_handle=readable)) is False


def _run_graph_build(monkeypatch, tmp_path, handle):
    """`run_graph_build` with the build itself stubbed to return *handle*."""
    from vvaharness.orchestrator.scan import core

    plugins = SimpleNamespace(install_graph_tools=lambda: None,
                              contribution=SimpleNamespace(enrichers=()))
    monkeypatch.setattr(core._scan, "load_plugin_set", lambda _cfg: plugins)
    monkeypatch.setattr(core._scan, "build_graph", lambda *_a, **_k: handle)
    monkeypatch.setattr(core._scan._store, "ensure_state_dir", lambda *_a: tmp_path)
    core.run_graph_build(None, "rid", tmp_path)


def test_the_graph_build_caches_the_view_before_any_stage_runs(monkeypatch, tmp_path):
    class _Broken:
        def cypher(self, *_args):
            raise RuntimeError("worker gone")

    handle = SimpleNamespace(graph=_Broken(), security_view=None, node_count=50, edge_count=100)
    _run_graph_build(monkeypatch, tmp_path, handle)
    assert graph_is_degenerate(SimpleNamespace(graph_handle=handle)) is True


def test_the_graph_build_reports_its_size_and_time(monkeypatch, tmp_path, capsys):
    from vvaharness.orchestrator.scan import core

    view = SecurityView(files={"a.py", "b.py"}, sinks=[object()])
    _run_graph_build(monkeypatch, tmp_path,
                     SimpleNamespace(security_view=view, node_count=50, edge_count=100))

    err = capsys.readouterr().err
    assert "[graph] built" in err
    for size in ("nodes 50", "edges 100", "files 2", "sinks 1"):
        assert size in err
    assert core._scan.STAGES.snapshot()["graph"]["duration_sec"] is not None


def test_sinks_and_sources_load_in_one_total_order(monkeypatch):
    from vvaharness.codegraph.security import view as view_mod

    rows = [{"path": "a.py", "line": 3, "callee": "run", "family": f, "how": h, "id": None}
            for f, h in (("sql", "x"), ("cmd", "y"), ("sql", "a"))]
    names = [{"path": "a.py", "line": 3, "name": n, "id": None} for n in ("q", "p")]
    outputs = []
    for flip in (False, True):
        sinks, sources = (rows[::-1], names[::-1]) if flip else (rows, names)
        monkeypatch.setattr(view_mod, "_rows",
                            lambda _h, cypher, *_a, _s=sinks, _o=sources:
                            _s if "SecuritySink" in cypher else _o)
        outputs.append((view_mod._load_sinks(None, {}), view_mod._load_sources(None, {})))
    assert outputs[0] == outputs[1]


def test_neighbours_come_in_sorted_order():
    index = reach.CodeIndex()
    index.calls["a"] = {f"id{i}" for i in (7, 3, 9, 1, 5, 0, 8, 2, 6, 4)}
    assert [n for n, _kind in reach.neighbours(index, "a", {})] == [f"id{i}" for i in range(10)]


def _chain_view(size: int = 3000) -> SecurityView:
    """A view over *size* functions, each calling the next three."""
    view = SecurityView()
    for i in range(size):
        view.index.symbols[f"s{i}"] = reach.Symbol(f"s{i}", f"f{i}", "a.py", i, i, "")
        view.index.calls[f"s{i}"] = {f"s{i + k}" for k in (1, 2, 3) if i + k < size}
    return view


def test_a_lookup_during_the_first_build_sees_the_full_reverse_index(monkeypatch):
    expected = _chain_view().callers("s2000")
    view, seen, calls = _chain_view(), [], []
    real = view.callees

    def callees(symbol_id):
        calls.append(symbol_id)
        if len(calls) == 1000:
            seen.append(view.callers("s2000"))
        return real(symbol_id)

    monkeypatch.setattr(view, "callees", callees)
    assert view.callers("s2000") == expected
    assert seen == [expected]


def test_a_shared_function_gets_the_same_entry_whatever_the_seed_order():
    index = reach.CodeIndex()
    for name in ("route_a", "route_b", "helper"):
        index.symbols[name] = reach.Symbol(name, name, "a.py", 1, 1, "")
    index.calls["route_a"], index.calls["route_b"] = {"helper"}, {"helper"}
    forward = reach.walk(index, {"route_a": "GET /a", "route_b": "GET /b"}, [])
    backward = reach.walk(index, {"route_b": "GET /b", "route_a": "GET /a"}, [])
    assert forward == backward
    assert forward["helper"].entry == "GET /a"
