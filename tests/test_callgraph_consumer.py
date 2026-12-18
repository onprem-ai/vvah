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

"""GraphView reads call edges, spans and def-sites from the scan's code graph, not a SQLite copy."""

from __future__ import annotations

from types import SimpleNamespace

from vvaharness.codegraph.security.reach import CodeIndex, Symbol
from vvaharness.codegraph.security.view import SecurityView
from vvaharness.pipeline.callgraph_consumer import GraphView, neighborhood, qnodes_at


def _ctx():
    index = CodeIndex()
    index.symbols["h"] = Symbol(id="h", name="h", path="app.py", start=10, end=30, body="")
    index.symbols["q"] = Symbol(id="q", name="q", path="db.py", start=5, end=9, body="")
    index.calls["h"].add("q")
    return SimpleNamespace(graph_handle=SimpleNamespace(security_view=SecurityView(index=index)))


def test_edges_come_from_the_graph_in_both_directions():
    view = GraphView(_ctx())
    assert view.forward == {"app.py::h": ["db.py::q"]}
    assert view.rev == {"db.py::q": ["app.py::h"]}
    assert neighborhood(view, ["db.py::q"]) == {"db.py::q": {"callers": ["app.py::h"], "callees": []}}


def test_qnodes_at_picks_the_function_whose_span_holds_the_line():
    view = GraphView(_ctx())
    assert qnodes_at(view, "app.py", 12, 12) == ["app.py::h"]
    assert qnodes_at(view, "app.py", 40, 40) == []
    assert qnodes_at(view, "app.py", 0, 0) == ["app.py::h"]


def test_def_sites_name_each_function_by_file_and_line():
    assert GraphView(_ctx()).def_sites == {"h": ["app.py:10"], "q": ["db.py:5"]}


def test_a_scan_without_a_graph_has_an_empty_view():
    view = GraphView(SimpleNamespace())
    assert (view.forward, view.rev, view.spans, view.def_sites) == ({}, {}, {}, {})


def test_overloads_sharing_a_name_keep_every_call_edge():
    index = CodeIndex()
    for sid, start in (("a1", 10), ("a2", 20)):
        index.symbols[sid] = Symbol(id=sid, name="run", path="A.java", start=start, end=start + 5, body="")
    index.symbols["q"] = Symbol(id="q", name="q", path="Db.java", start=1, end=3, body="")
    index.symbols["r"] = Symbol(id="r", name="r", path="Db.java", start=5, end=7, body="")
    index.calls["a1"].add("q")
    index.calls["a2"].add("r")
    view = GraphView(SimpleNamespace(graph_handle=SimpleNamespace(
        security_view=SecurityView(index=index))))
    assert view.forward == {"A.java::run": ["Db.java::q", "Db.java::r"]}
    assert view.rev["Db.java::q"] == ["A.java::run"]
