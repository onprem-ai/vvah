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

"""The built-in SecurityEnricher, pinned against a real graph built from a small fixture repo."""
from __future__ import annotations

import logging
import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from vvaharness.backends.harness import StreamingOptions
from vvaharness.codegraph.build import build_graph
from vvaharness.codegraph.security import SecurityEnricher, reach
from vvaharness.codegraph.security.categories import GRAPH_LABELS, category_of
from vvaharness.codegraph.security.enricher import (
    CLASSIFIED_AS,
    CWE_LABEL,
    ENTRY_POINT_LABEL,
    INFERRED_CALL,
    SCAN_LABEL,
    SINK_LABEL,
    SOURCE_LABEL,
    security_mutation,
)
from vvaharness.codegraph.security.reach import CodeIndex, Symbol
from vvaharness.codegraph.security.ruleset import FAMILIES
from vvaharness.codegraph.security.view import (
    EntryPointNode,
    SecurityView,
    build_view,
    view_for,
)
from vvaharness.codegraph.security.view import Sink as ViewSink
from vvaharness.codegraph.security.view import Source as ViewSource
from vvaharness.codegraph.tools import GRAPH_TOOL_NAMES, build_graph_tool_builder
from vvaharness.context_graph_sdk.identity import ProjectId
from vvaharness.context_graph_sdk.models import GraphMutation
from vvaharness.context_graph_sdk.plugins import PluginPhase
from vvaharness.util.counters import COUNTERS
from vvaharness.util.events import Event

_SERVER = '''import sqlite3
import subprocess
import json
from http.server import BaseHTTPRequestHandler

from app import store


class Job:
    def execute(self, params):
        return ""


class SqlJob(Job):
    def execute(self, params):
        cursor = sqlite3.connect(":memory:").cursor()
        cursor.execute("SELECT * FROM users WHERE name = '" + params["name"] + "'")
        return cursor.fetchall()


class BoundSqlJob(Job):
    def execute(self, params):
        cursor = sqlite3.connect(":memory:").cursor()
        cursor.execute("SELECT * FROM users WHERE name = ?", (params["name"],))
        return cursor.fetchall()


class ShellJob(Job):
    def execute(self, params):
        return subprocess.check_output(
            "ping -c 1 " + params["host"],
            shell=True)


def frame_query(df, expr):
    return df.query(expr)


def parse(body):
    return json.loads(body)


JOBS = [SqlJob(), BoundSqlJob(), ShellJob()]


def dispatch(job, params):
    return job.execute(params)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        params = {"name": self.path}
        for job in JOBS:
            dispatch(job, params)
        store.save(params)

    def do_PURGE(self):
        return subprocess.check_output(["ls", self.path])
'''

_STORE = '''import os


def save(params):
    os.system("echo " + params["name"])


def orphan(cmd):
    os.system(cmd)
'''

_CLI = '''import pickle
import sys


def load_state(path):
    with open(path, "rb") as fh:
        return pickle.loads(fh.read())


if __name__ == "__main__":
    load_state(sys.argv[1])
'''

_DOC = '''# Notes

    os.system("rm " + user_input)
'''

_JOBS = '''import os


class Jobs:
    @staticmethod
    def purge(name):
        os.system("rm -rf /tmp/" + name)
'''

_FILES = {"app/__init__.py": "", "app/server.py": _SERVER, "app/store.py": _STORE,
          "app/cli.py": _CLI, "app/jobs.py": _JOBS, "docs/notes.md": _DOC}


class _Recording:
    """Wraps the enricher so the test can see the exact mutation it handed the SDK."""

    def __init__(self) -> None:
        self.inner = SecurityEnricher()
        self.mutations: list[GraphMutation] = []

    @property
    def metadata(self):
        return self.inner.metadata

    def enrich(self, context):
        mutation = self.inner.enrich(context)
        self.mutations.append(mutation)
        return mutation


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """One real graph over the fixture repo, shared by every test that reads it."""
    root = tmp_path_factory.mktemp("repo")
    for rel, text in _FILES.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    recorder = _Recording()
    handle = build_graph(str(root), "secfx", tmp_path_factory.mktemp("ws"), enrichers=[recorder])
    yield SimpleNamespace(handle=handle, mutation=recorder.mutations[0], root=root)
    handle.workspace.close()


def _rows(built, cypher: str) -> list[dict]:
    return [r.to_dict() for r in built.handle.graph.cypher(cypher, {}).rows]


def _sinks(built) -> dict[tuple[str, int], dict]:
    rows = _rows(built, "MATCH (s:SecuritySink) RETURN s.filePath AS f, s.line1 AS line, "
                       "s.callee AS callee, s.family AS family, s.construction AS how, "
                       "s.reachStatus AS status, s.reachEntry AS entry, s.reachPath AS path, "
                       "s.reachVia AS via, s.symbol AS symbol")
    return {(r["f"], r["line"]): r for r in rows}


def _line_of(text: str, needle: str) -> int:
    return next(i for i, line in enumerate(text.split("\n"), start=1) if needle in line)


def test_every_sink_line_is_the_1_based_line_of_the_call_in_the_file(built) -> None:
    """Graph rows are 0-based; an off-by-one here mis-describes the neighbouring statement."""
    sinks = _sinks(built)
    expected = {("app/server.py", _line_of(_SERVER, "'\" + params")),
                ("app/server.py", _line_of(_SERVER, "return subprocess.check_output(")),
                ("app/store.py", _line_of(_STORE, '"echo "')),
                ("app/cli.py", _line_of(_CLI, "pickle.loads"))}
    assert expected <= set(sinks)


def test_construction_is_read_from_the_call_site(built) -> None:
    sinks = _sinks(built)
    by_symbol = {(r["symbol"], r["family"]): r["how"] for r in sinks.values()}
    assert by_symbol[("SqlJob.execute", "sql")] == "query built by concatenation"
    assert ("BoundSqlJob.execute", "sql") not in by_symbol
    assert by_symbol[("ShellJob.execute", "command")] == "runs through a shell"
    assert by_symbol[("Handler.do_PURGE", "command")] == "argument list, no shell"
    assert by_symbol[("load_state", "deserialize")] == "deserializes its argument"


def test_name_only_lookalikes_are_not_sinks(built) -> None:
    """``df.query`` and ``json.loads`` match the detector's names but are not SQL or pickle."""
    symbols = {r["symbol"] for r in _sinks(built).values()}
    assert "frame_query" not in symbols
    assert "parse" not in symbols


def test_only_python_files_are_scanned_never_stored_documentation(built) -> None:
    assert not [k for k in _sinks(built) if k[0].endswith(".md")]


def test_polymorphic_dispatch_reaches_every_override(built) -> None:
    """The resolver binds ``job.execute()`` to one target; OVERRIDES widening reaches the others."""
    sinks = {r["symbol"]: r for r in _sinks(built).values()}
    for name in ("SqlJob.execute", "ShellJob.execute"):
        assert sinks[name]["status"] == reach.STATUS_REACHED
        assert sinks[name]["entry"] == "HTTP do_GET"
        assert sinks[name]["path"][0] == "Handler.do_GET"
        assert sinks[name]["path"][-1] == name
        assert "override" in sinks[name]["via"]


def test_entry_points_cover_do_handlers_and_main_blocks(built) -> None:
    entry_points = {(r["kind"], r["m"]) for r in _rows(
        built, "MATCH (d:SecurityEntryPoint)-[:OPENS]->(m) RETURN d.kind AS kind, m.name AS m")}
    assert {("do-handler", "do_GET"), ("do-handler", "do_PURGE"),
           ("cli", "load_state")} <= entry_points


def test_a_sink_nothing_calls_is_dispatch_unresolved_never_unreachable(built) -> None:
    sinks = {r["symbol"]: r for r in _sinks(built).values()}
    assert sinks["orphan"]["status"] == reach.STATUS_UNRESOLVED
    assert sinks["orphan"]["entry"] == ""


def test_the_enricher_adds_no_calls_edges_and_touches_no_existing_node(built) -> None:
    relationships = {e.relationship_type for e in built.mutation.edges}
    assert relationships <= {"IN_SYMBOL", "OPENS", INFERRED_CALL, CLASSIFIED_AS}
    labels = {label for n in built.mutation.nodes for label in n.labels}
    assert labels <= {SINK_LABEL, ENTRY_POINT_LABEL, SCAN_LABEL, CWE_LABEL, SOURCE_LABEL,
                      *GRAPH_LABELS.values()}
    assert not built.mutation.removed_node_ids
    assert not built.mutation.removed_edge_ids


def test_one_scan_node_reports_what_was_written(built) -> None:
    rows = _rows(built, "MATCH (s:SecurityScan) RETURN properties(s) AS p")
    assert len(rows) == 1
    scan = rows[0]["p"]
    assert scan["complete"] is True
    assert scan["sinkCount"] == len(_sinks(built))
    assert scan["entryPointCount"] >= 3


def test_a_capped_security_graph_is_counted_and_logged(monkeypatch, caplog) -> None:
    """A graph cut at the enricher's size caps says so: a counter and one WARN record."""
    monkeypatch.setattr("vvaharness.codegraph.security.enricher.MAX_SINKS", 1)
    source = "import os\n\n\ndef f(a, b):\n    os.system(a)\n    os.system(b)\n"
    index = CodeIndex(files={"a.py": source}, languages={"a.py": "python"})
    with caplog.at_level(logging.WARNING):
        security_mutation(ProjectId("p"), index)
    assert COUNTERS.get("security_enrich_dropped") == 1
    assert sum(Event.SECURITY_ENRICH_DROPPED.value in r.getMessage() for r in caplog.records) == 1


def test_the_enricher_runs_after_derivation() -> None:
    assert SecurityEnricher().metadata.phase is PluginPhase.POST_DERIVATION


def _context(graph: object, *, cancelled: bool = False, deadline: float = 1e12) -> object:
    return SimpleNamespace(
        graph=graph, cancellation=SimpleNamespace(is_cancelled=cancelled),
        deadline_monotonic=deadline,
        project=SimpleNamespace(project_id=ProjectId("p"), source_path=""))


class _Exploding:
    @property
    def nodes(self):
        raise RuntimeError("snapshot unreadable")


@pytest.mark.parametrize("context", [
    _context(_Exploding()),
    _context(_Exploding(), cancelled=True),
    _context(_Exploding(), deadline=time.monotonic() - 1),
])
def test_any_failure_degrades_to_a_scan_node_rather_than_raising(context, caplog) -> None:
    """A raising enricher wipes the whole graph, so every failure must become a node instead."""
    before = COUNTERS.get("security_enrich_degraded")
    with caplog.at_level(logging.WARNING):
        mutation = SecurityEnricher().enrich(context)
    assert [n.labels for n in mutation.nodes] == [(SCAN_LABEL,)]
    assert mutation.nodes[0].properties.to_dict()["complete"] is False
    assert COUNTERS.get("security_enrich_degraded") == before + 1


def test_inferred_calls_link_module_calls_the_resolver_dropped() -> None:
    index = reach.CodeIndex()
    index.files = {"pkg/views.py": "import accounts\n", "pkg/accounts.py": ""}
    index.symbols = {
        "v": reach.Symbol("v", "view", "pkg/views.py", 3, 5, "def view():\n    accounts.login(u)\n"),
        "l": reach.Symbol("l", "login", "pkg/accounts.py", 1, 4, "def login(u):\n    pass\n"),
    }
    assert reach.inferred_calls(index) == [("v", "l")]


def test_an_unimported_module_name_infers_nothing() -> None:
    index = reach.CodeIndex()
    index.files = {"pkg/views.py": "", "pkg/accounts.py": ""}
    index.symbols = {
        "v": reach.Symbol("v", "view", "pkg/views.py", 3, 5, "accounts.login(u)\n"),
        "l": reach.Symbol("l", "login", "pkg/accounts.py", 1, 4, ""),
    }
    assert reach.inferred_calls(index) == []


def test_an_unreadable_graph_degrades_to_an_empty_view(caplog) -> None:
    class _Broken:
        def cypher(self, *_args):
            raise RuntimeError("worker gone")

    before = COUNTERS.get("security_view_unavailable")
    with caplog.at_level(logging.WARNING):
        view = view_for(SimpleNamespace(graph=_Broken(), security_view=None))
    assert view.sinks == []
    assert COUNTERS.get("security_view_unavailable") == before + 1


def test_a_failing_graph_lookup_returns_an_error_object(built, monkeypatch) -> None:
    def explode(*_args):
        raise KeyError("gone")

    monkeypatch.setattr(SecurityView, "qualified", explode)
    before = COUNTERS.get("graph_tool_result_error"), COUNTERS.get("graph_tool_crashed")
    out = _tool(built, "InspectCode").invoke({"file": "app/server.py", "symbol": "Job.execute"})
    assert out == {"error": "KeyError: the graph could not answer this lookup"}
    assert (COUNTERS.get("graph_tool_result_error"), COUNTERS.get("graph_tool_crashed")) == (
        before[0] + 1, before[1] + 1)


def test_a_separator_only_symbol_is_a_miss_not_a_crash(built) -> None:
    before = COUNTERS.get("graph_tool_crashed")
    out = _tool(built, "InspectCode").invoke({"file": "app/server.py", "symbol": "."})
    assert "function" not in out and COUNTERS.get("graph_tool_crashed") == before


def test_the_view_is_built_once_per_handle(built, monkeypatch):
    first = view_for(built.handle)
    monkeypatch.setattr("vvaharness.codegraph.security.view.build_view",
                        lambda _h: pytest.fail("rebuilt"))
    assert view_for(built.handle) is first


def test_chains_pairs_the_http_source_with_every_sink_it_reaches(built):
    """``self.path`` (do_GET's own confirmed source) reaches SqlJob.execute and ShellJob.execute
    through the same dispatch the TraceImpact tests above confirm -- chains() must pair it with
    both, not just the sink nearest the source."""
    chains = view_for(built.handle).chains()
    pairs = {(c.source.name, c.sink.callee) for c in chains}
    assert ("self.path", "cursor.execute") in pairs
    assert ("self.path", "subprocess.check_output") in pairs


def _tool(built, name: str):
    """One built-in graph tool bound to the fixture graph."""
    ctx = SimpleNamespace(graph_handle=built.handle)
    options = StreamingOptions(model="stub-model", cwd=built.root, fact_tools=(name,))
    return next(t for t in build_graph_tool_builder(ctx)(options, allowed_tools=[])
                if t.name == name)


def test_trace_reach_names_the_entry_and_the_dispatch_path(built):
    out = _tool(built, "TraceReach").invoke({"file": "app/server.py",
                                             "symbol": "SqlJob.execute"})
    assert out["status"] == reach.STATUS_REACHED
    assert out["entry"] == "HTTP do_GET"
    assert out["path"] == ["Handler.do_GET", "dispatch", "Job.execute", "SqlJob.execute"]
    assert out["callers"] == ["app/server.py::Job.execute"]
    assert [(c["call"], c["argument"]) for c in out["dangerous_calls"]] == [
        ("cursor.execute", "query built by concatenation")]


def test_trace_reach_explains_a_missing_path_instead_of_claiming_unreachable(built):
    out = _tool(built, "TraceReach").invoke({"file": "app/store.py", "symbol": "orphan"})
    assert out["status"] == reach.STATUS_UNRESOLVED
    assert "no caller found" in out["why"]
    assert "unreachable" not in str(out)


def test_inspect_code_carries_the_sink_and_how_its_argument_is_built(built):
    out = _tool(built, "InspectCode").invoke({"file": "app/server.py",
                                              "symbol": "SqlJob.execute"})
    line = _line_of(_SERVER, "WHERE name = '\"")
    assert out["dangerous_calls"] == [{"line": line, "call": "cursor.execute", "kind": "sql",
                                       "category": "injection-sink",
                                       "argument": "query built by concatenation"}]
    assert out["overrides"] == "app/server.py::Job.execute"
    assert out["reach"]["entry"] == "HTTP do_GET"
    assert "CWE" not in str(out)


def test_inspect_code_marks_an_entry_point(built):
    out = _tool(built, "InspectCode").invoke({"file": "app/server.py",
                                              "symbol": "Handler.do_GET"})
    assert out["entry_point"] == "HTTP do_GET"
    assert "app/store.py::save" in out["callees"]


def test_a_symbol_in_the_wrong_file_is_found_and_the_move_is_noted(built):
    out = _tool(built, "InspectCode").invoke({"file": "app/server.py", "symbol": "save"})
    assert out["function"] == "app/store.py::save"
    assert out["note"] == "found in app/store.py, not app/server.py"


def test_a_bare_line_resolves_to_the_innermost_function(built):
    line = _line_of(_STORE, 'os.system("echo')
    out = _tool(built, "InspectCode").invoke({"file": "./store.py", "line": line})
    assert out["function"] == "app/store.py::save"


def test_a_misspelt_symbol_gets_suggestions_not_a_dead_end(built):
    out = _tool(built, "InspectCode").invoke({"file": "app/server.py", "symbol": "SqlJob.exectue"})
    assert "error" in out
    assert "SqlJob.execute" in out["did_you_mean"]


def test_a_class_name_lists_its_methods(built):
    out = _tool(built, "InspectCode").invoke({"file": "app/server.py", "symbol": "Handler"})
    assert "is a class" in out["error"]
    assert "app/server.py::Handler.do_GET" in out["did_you_mean"]


def test_trace_impact_downstream_lists_every_dangerous_call_the_entry_can_reach(built):
    out = _tool(built, "TraceImpact").invoke({"file": "app/server.py",
                                              "symbol": "Handler.do_GET"})
    reached = {(c["function"], c["call"]) for c in out["dangerous_calls"]}
    assert ("app/store.py::save", "os.system") in reached
    assert ("app/server.py::SqlJob.execute", "cursor.execute") in reached
    assert ("app/server.py::ShellJob.execute", "subprocess.check_output") in reached
    assert "app/store.py::orphan" not in out["reaches"]


def test_trace_impact_upstream_names_the_entry_points_that_lead_here(built):
    out = _tool(built, "TraceImpact").invoke({"file": "app/store.py", "symbol": "save",
                                              "direction": "upstream"})
    assert out["entry_points"] == [{"function": "app/server.py::Handler.do_GET",
                                    "entry": "HTTP do_GET", "hops": 1}]


def test_find_sinks_filters_by_directory_and_kind_reached_first(built):
    out = _tool(built, "FindSinks").invoke({"path": "app/store.py"})
    assert [s["function"] for s in out["sinks"]] == ["app/store.py::save", "app/store.py::orphan"]
    assert out["sinks"][0]["entry"] == "HTTP do_GET"
    sql = _tool(built, "FindSinks").invoke({"path": "app", "kind": "sql"})
    assert {s["kind"] for s in sql["sinks"]} == {"sql"}
    assert sql["total"] == 1


def test_find_sinks_rejects_an_unknown_kind_with_the_valid_ones(built):
    out = _tool(built, "FindSinks").invoke({"kind": "sqli"})
    assert "sql" in out["did_you_mean"]


def test_find_sinks_describes_every_rule_family(built):
    description = _tool(built, "FindSinks").description
    assert [f for f in sorted(FAMILIES) if f not in description] == []


def test_find_sinks_labels_and_filters_by_category(built):
    everything = _tool(built, "FindSinks").invoke({"path": "app"})
    assert all(s["category"] == category_of(s["kind"]) for s in everything["sinks"])
    assert sum(everything["by_category"].values()) == everything["total"]
    injection = _tool(built, "FindSinks").invoke({"path": "app", "category": "injection-sink"})
    assert injection["total"] and {s["category"] for s in injection["sinks"]} == {"injection-sink"}
    assert injection["total"] == everything["by_category"]["injection-sink"]
    bad = _tool(built, "FindSinks").invoke({"category": "injection"})
    assert "injection-sink" in bad["did_you_mean"] and "source" not in bad["did_you_mean"]


def test_every_sink_node_carries_its_category_as_property_and_label(built):
    rows = _rows(built, "MATCH (s:SecuritySink) RETURN s.family AS family, s.category AS category")
    assert rows and all(r["category"] == category_of(r["family"]) for r in rows)
    for category, label in GRAPH_LABELS.items():
        labelled = _rows(built, f"MATCH (s:{label}) RETURN s.category AS category")
        assert [r["category"] for r in labelled] == [r["category"] for r in rows
                                                     if r["category"] == category]


def test_view_loads_each_sink_category_from_the_graph(built):
    view = build_view(built.handle)
    assert view.sinks and {s.category for s in view.sinks} == {"injection-sink"}


def test_chains_and_reach_lists_end_only_at_data_flow_sites():
    index = CodeIndex(symbols={"h": Symbol(id="h", name="transfer", path="app/views.py",
                                           start=1, end=30, body="")})
    view = SecurityView(index=index,
                        sources=[ViewSource(path="app/views.py", line=2, name="request.form",
                                            symbol_id="h")],
                        sinks=[ViewSink(path="app/views.py", line=5, callee="execute",
                                        family="sql", construction="", symbol_id="h",
                                        status="reached", entry="e", cwe="CWE-89"),
                               ViewSink(path="app/views.py", line=1, callee="csrf_exempt",
                                        family="csrf", construction="", symbol_id="h",
                                        status="reached", entry="e", cwe="CWE-352")])
    assert [c.sink.family for c in view.chains()] == ["sql"]
    assert view.sources_reaching(view.sinks[1]) == []
    assert [s.family for s in view.sinks_reachable_from(view.sources[0])] == ["sql"]


def test_find_sinks_describes_every_category_and_its_question(built):
    description = _tool(built, "FindSinks").description
    assert [c for c in GRAPH_LABELS if c not in description] == []
    assert "is the control truly absent on this route?" in description


def test_an_unreadable_graph_gives_tool_answers_not_exceptions():
    def _raise(*_args, **_kwargs):
        raise RuntimeError("worker gone")

    handle = SimpleNamespace(graph=SimpleNamespace(cypher=_raise), security_view=None)
    ctx = SimpleNamespace(graph_handle=handle)
    options = StreamingOptions(model="stub-model", cwd=Path("."), fact_tools=GRAPH_TOOL_NAMES)
    tools = {t.name: t for t in build_graph_tool_builder(ctx)(options, allowed_tools=[])}
    assert "error" in tools["TraceReach"].invoke({"file": "a.py", "symbol": "f"})
    assert "error" in tools["FindSinks"].invoke({})


def test_tool_results_are_counted_by_kind(built):
    before = {k: COUNTERS.get(f"graph_tool_result_{k}") for k in ("hit", "empty", "error")}
    _tool(built, "TraceReach").invoke({"file": "app/store.py", "symbol": "save"})
    _tool(built, "FindSinks").invoke({"path": "docs"})
    _tool(built, "TraceReach").invoke({"file": "app/store.py", "symbol": "nope"})
    assert {k: COUNTERS.get(f"graph_tool_result_{k}") - v for k, v in before.items()} == {
        "hit": 1, "empty": 1, "error": 1}


def test_a_duplicate_node_for_the_same_definition_is_not_offered_as_another_match():
    view = SecurityView(files={"m.py"})
    for sid in ("a", "b"):
        view.index.symbols[sid] = reach.Symbol(sid, "get_user", "m.py", 3, 9, "")
    found = view.resolve("m.py", "get_user", None)
    assert found.symbol_id in {"a", "b"}
    assert found.suggestions == ()


def test_a_decorated_function_is_one_symbol_that_keeps_its_sinks(built):
    view = view_for(built.handle)
    assert len([s for s in view.index.symbols.values() if s.name == "purge"]) == 1
    out = _tool(built, "InspectCode").invoke({"file": "app/jobs.py", "symbol": "Jobs.purge"})
    assert [c["call"] for c in out["dangerous_calls"]] == ["os.system"]
    assert "also_named" not in out


def test_enricher_caps_fit_the_plugin_node_limit() -> None:
    from vvaharness.codegraph.security.enricher import (
        MAX_ENTRY_POINTS,
        MAX_SINKS,
        MAX_SOURCES,
    )
    from vvaharness.codegraph.security.ruleset import load_rules
    from vvaharness.context_graph_sdk.plugins.runner import LocalPluginLimits

    cwes = {rule.cwe for rule in load_rules() if rule.cwe}
    assert MAX_SINKS + MAX_SOURCES + MAX_ENTRY_POINTS + len(cwes) + 1 <= (
        LocalPluginLimits().max_nodes_per_plugin)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX named pipes")
def test_a_fifo_reads_as_empty(tmp_path: Path) -> None:
    from vvaharness.codegraph.security.enricher import _read_source

    fifo = tmp_path / ".env"
    os.mkfifo(fifo)
    result: list[str] = []
    reader = threading.Thread(target=lambda: result.append(_read_source(tmp_path, ".env")), daemon=True)
    reader.start()
    reader.join(2)
    if reader.is_alive():
        os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        reader.join(2)
        pytest.fail("reading a FIFO blocked")
    assert result == [""]


def test_find_sinks_reports_the_stored_reach(tmp_path):
    (tmp_path / "routes.js").write_text("""const express = require('express');
const { exec } = require('child_process');

function register(app) {
  app.get('/x', (req, res) => {
    exec('ls ' + req.query.dir);
    res.send('ok');
  });
}
module.exports = register;
""")
    (tmp_path / "app.js").write_text("""const express = require('express');
const register = require('./routes');
const app = express();
register(app);
app.listen(3000);
""")
    handle = build_graph(str(tmp_path), "stored", tmp_path / "ws", enrichers=[SecurityEnricher()])
    try:
        out = _tool(SimpleNamespace(handle=handle, root=tmp_path), "FindSinks").invoke({})
    finally:
        handle.workspace.close()
    assert [(row["call"], row["reach"], row.get("entry")) for row in out["sinks"]] == [
        ("exec", reach.STATUS_REACHED, "GET /x")]


def test_find_sinks_keeps_the_walked_reach_when_the_stored_one_is_not_reached(tmp_path):
    (tmp_path / "app.py").write_text("""import subprocess
from flask import Flask

app = Flask(__name__)


def deco(f):
    return f


class Handler:
    @staticmethod
    @deco
    def helper(x):
        subprocess.call(x, shell=True)


@app.route("/h")
def h():
    Handler.helper("ls")
    return "ok"
""")
    handle = build_graph(str(tmp_path), "twin", tmp_path / "ws", enrichers=[SecurityEnricher()])
    try:
        out = _tool(SimpleNamespace(handle=handle, root=tmp_path), "FindSinks").invoke({})
    finally:
        handle.workspace.close()
    assert [(row["call"], row["reach"], row.get("entry")) for row in out["sinks"]] == [
        ("subprocess.call", reach.STATUS_REACHED, "route /h")]


def _view_tools(view: SecurityView, names: tuple[str, ...], root: Path = Path(".")) -> dict:
    """The named graph tools over a hand-built view, keyed by tool name."""
    ctx = SimpleNamespace(graph_handle=SimpleNamespace(security_view=view), repo_root=str(root))
    options = StreamingOptions(model="stub-model", cwd=root, fact_tools=names)
    return {t.name: t for t in build_graph_tool_builder(ctx)(options, allowed_tools=[])}


def test_trace_impact_upstream_never_calls_an_entry_point_dead_code():
    view = SecurityView(files={"app.py"})
    view.index.symbols["h"] = Symbol(id="h", name="index", path="app.py", start=3, end=9, body="")
    view.entry_points["h"] = EntryPointNode(label="HTTP GET /", kind="network", path="app.py",
                                            line1=3, end1=9)
    out = _view_tools(view, ("TraceImpact",))["TraceImpact"].invoke(
        {"file": "app.py", "symbol": "index", "direction": "upstream"})
    assert "why" not in out and out["entry_points"][0]["hops"] == 0


def test_a_cut_list_carries_its_full_count():
    view = SecurityView(files={"app.py"})
    view.index.symbols["t"] = Symbol(id="t", name="target", path="app.py", start=1, end=5, body="")
    for n in range(20):
        sid = f"c{n}"
        view.index.symbols[sid] = Symbol(id=sid, name=f"caller{n:02d}", path="app.py",
                                         start=10 + n * 10, end=15 + n * 10, body="")
        view.index.calls[sid].add("t")
    view.sinks = [ViewSink(path="app.py", line=2, callee=f"execute{n}", family="sql",
                           construction="", symbol_id="t", status="reached", entry="e",
                           cwe="CWE-89") for n in range(45)]
    tools = _view_tools(view, ("InspectCode", "TraceImpact"))
    out = tools["InspectCode"].invoke({"file": "app.py", "symbol": "target"})
    assert len(out["callers"]) == 15 and out["callers_total"] == 20
    down = tools["TraceImpact"].invoke({"file": "app.py", "symbol": "caller00"})
    assert down["dangerous_calls_total"] == 45


@pytest.mark.parametrize("form", ["./src", "<root>/src", ".", "<root>"])
def test_find_sinks_and_sources_accept_relative_and_absolute_directories(tmp_path, form):
    view = SecurityView(files={"src/app.py"})
    view.index.symbols["h"] = Symbol(id="h", name="index", path="src/app.py", start=3, end=9, body="")
    view.sinks = [ViewSink(path="src/app.py", line=5, callee="execute", family="sql",
                           construction="", symbol_id="h", status="reached", entry="e",
                           cwe="CWE-89")]
    view.sources = [ViewSource(path="src/app.py", line=4, name="request.args", symbol_id="h")]
    tools = _view_tools(view, ("FindSinks", "FindSources"), tmp_path)
    path = form.replace("<root>", str(tmp_path))
    assert tools["FindSinks"].invoke({"path": path})["total"] == 1
    assert tools["FindSources"].invoke({"path": path})["total"] == 1
