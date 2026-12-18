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

"""closure.py against a REAL built graph, not a fake.

Deliberately not mocked: a fake graph accepts `ImpactLimits(max_paths=1)`,
while a real two-edge call graph raises `StructuredQueryLimitError` for it,
which forces every diff scan to a full scan through spurious truncation. Only
the real `cypher()`/`impact()` contract shows that class of bug. The graph is
built once per module through a session-scoped fixture rather than once per
test.
"""
from __future__ import annotations

import pytest

from vvaharness.codegraph.build import build_graph
from vvaharness.codegraph.handle import GraphHandle
from vvaharness.diffscan.closure import closure_files, enclosing_symbol, symbols_in_files


@pytest.fixture(scope="module")
def graph(tmp_path_factory) -> GraphHandle:
    """A, b calls a (import + CALLS), isolated has no edges to anything."""
    repo = tmp_path_factory.mktemp("diffscan-closure-repo")
    (repo / "a.py").write_text(
        "def helper():\n    return 1\n\n\ndef caller():\n    return helper()\n",
        encoding="utf-8")
    (repo / "b.py").write_text(
        "from a import caller\n\n\ndef entry():\n    return caller()\n",
        encoding="utf-8")
    (repo / "isolated.py").write_text(
        "def lonely():\n    return 42\n", encoding="utf-8")
    ws_dir = tmp_path_factory.mktemp("diffscan-closure-ws")
    handle = build_graph(str(repo), "diffscan-closure-test", ws_dir)
    yield handle
    handle.close()


def test_symbols_in_files_returns_defined_symbols(graph):
    pairs, truncated = symbols_in_files(graph, ["a.py"])
    names = {graph.graph.cypher(
        "MATCH (s) WHERE s.id = $id RETURN s.name AS name", {"id": sid}
    ).rows[0].to_dict()["name"] for sid, _file in pairs}
    assert names == {"helper", "caller"}
    assert truncated is False


def test_symbols_in_files_empty_for_no_paths(graph):
    assert symbols_in_files(graph, []) == ([], False)


def test_closure_files_widens_across_calls_and_imports(graph):
    files, truncated = closure_files(graph, ["a.py"], depth=2)
    assert files == {"b.py"}
    assert truncated is False


def test_closure_files_depth_zero_disables_widening(graph):
    files, truncated = closure_files(graph, ["a.py"], depth=0)
    assert files == set()
    assert truncated is False


def test_closure_files_negative_depth_also_disables(graph):
    files, truncated = closure_files(graph, ["a.py"], depth=-1)
    assert files == set()
    assert truncated is False


def test_closure_files_isolated_file_has_empty_closure(graph):
    files, _truncated = closure_files(graph, ["isolated.py"], depth=3)
    assert files == set()


def test_closure_files_never_includes_the_seed_itself(graph):
    files, _truncated = closure_files(graph, ["a.py", "b.py"], depth=2)
    assert "a.py" not in files
    assert "b.py" not in files


def test_closure_files_empty_seed_list(graph):
    assert closure_files(graph, [], depth=2) == (set(), False)


def test_closure_files_truncates_on_a_timeout_sibling_exception(graph, monkeypatch):
    """QueryTimeoutError is a SIBLING of StructuredQueryLimitError (not a
    subclass of it) -- it must be caught the same way, truncated=True, rather than
    falling through to the broader except Exception path."""
    from vvaharness.context_graph_sdk.errors import QueryTimeoutError

    def _raise_timeout(*_a, **_k):
        raise QueryTimeoutError("deadline exceeded")

    monkeypatch.setattr(graph.graph, "impact", _raise_timeout)
    files, truncated = closure_files(graph, ["a.py"], depth=2)
    assert truncated is True
    assert files == set()


def test_closure_files_truncates_on_an_unexpected_impact_exception(graph, monkeypatch):
    """A genuinely unexpected exception from impact() must ALSO default to
    truncated=True, not False -- the safe default on something unanticipated is to
    assume the closure might be incomplete, triggering the same force-full fallback."""
    def _raise_weird(*_a, **_k):
        raise RuntimeError("boom")

    monkeypatch.setattr(graph.graph, "impact", _raise_weird)
    files, truncated = closure_files(graph, ["a.py"], depth=2)
    assert truncated is True


def test_enclosing_symbol_resolves_the_innermost_definition(graph):
    # "def entry():" is 1-based line 4 in b.py ("from a import caller\n\n\ndef entry():...").
    sym = enclosing_symbol(graph, "b.py", 4)
    assert sym is not None
    assert sym.name == "entry"
    assert sym.start_line == 4
    assert sym.end_line == 5


def test_enclosing_symbol_returns_none_outside_any_definition(graph):
    # Line 1 is the "from a import caller" line -- not inside any symbol.
    assert enclosing_symbol(graph, "b.py", 1) is None


def test_enclosing_symbol_returns_none_for_an_unknown_file(graph):
    assert enclosing_symbol(graph, "does_not_exist.py", 1) is None


def test_enclosing_symbol_lines_are_one_based_both_ends(graph):
    # helper() is 1-based lines 1-2 in a.py (0-based startLine=0, endLine=1).
    sym = enclosing_symbol(graph, "a.py", 1)
    assert sym is not None
    assert sym.name == "helper"
    assert sym.start_line == 1
    assert sym.end_line == 2


@pytest.fixture(scope="module")
def module_graph(tmp_path_factory) -> GraphHandle:
    """A Rust ``mod`` and a Ruby ``module``: graph nodes impact() cannot resolve as symbols."""
    repo = tmp_path_factory.mktemp("diffscan-closure-modules")
    (repo / "lib.rs").write_text(
        "mod tests;\n\nmod inner {\n    pub fn f() -> u32 {\n        1\n    }\n}\n\n"
        "pub fn g() -> u32 {\n    inner::f()\n}\n", encoding="utf-8")
    (repo / "m.rb").write_text(
        "module Greeter\n  def self.hello\n    'hi'\n  end\nend\n", encoding="utf-8")
    ws_dir = tmp_path_factory.mktemp("diffscan-closure-modules-ws")
    handle = build_graph(str(repo), "diffscan-closure-modules", ws_dir)
    yield handle
    handle.close()


def test_module_definitions_are_not_closure_seeds(module_graph):
    pairs, truncated = symbols_in_files(module_graph, ["lib.rs", "m.rb"])
    names = {module_graph.graph.cypher(
        "MATCH (s) WHERE s.id = $id RETURN s.name AS name", {"id": sid}
    ).rows[0].to_dict()["name"] for sid, _file in pairs}
    assert {"f", "g", "hello"} <= names
    assert not names & {"tests", "inner", "Greeter"}
    assert truncated is False


def test_a_changed_file_that_defines_a_module_keeps_its_closure(module_graph):
    """A module seed must not raise SymbolNotFoundError, which reads as truncated and forces a full scan."""
    _files, truncated = closure_files(module_graph, ["lib.rs", "m.rb"], depth=2)
    assert truncated is False


def _flaky(real, errors: list[Exception]):
    """*real*, raising each of *errors* on its first calls; ``calls`` counts every call."""
    def call(*a, **k):
        call.calls += 1
        if errors:
            raise errors.pop(0)
        return real(*a, **k)
    call.calls = 0
    return call


def test_a_timed_out_impact_query_is_retried_and_the_closure_stays_complete(graph, monkeypatch):
    """A host stall that times out one impact() query must not force a full scan."""
    from vvaharness.context_graph_sdk.errors import QueryTimeoutError
    flaky = _flaky(graph.graph.impact, [QueryTimeoutError("deadline exceeded")])
    monkeypatch.setattr(graph.graph, "impact", flaky)
    assert closure_files(graph, ["a.py"], depth=2) == ({"b.py"}, False)
    assert flaky.calls >= 2


def test_a_timeout_on_every_try_still_truncates_after_one_retry(graph, monkeypatch, caplog):
    from vvaharness.context_graph_sdk.errors import QueryTimeoutError
    flaky = _flaky(graph.graph.impact, [QueryTimeoutError("deadline exceeded") for _ in range(9)])
    monkeypatch.setattr(graph.graph, "impact", flaky)
    assert closure_files(graph, ["a.py"], depth=2) == (set(), True)
    # One seed, one direction: the first try and one retry, then the closure stops
    assert flaky.calls == 2
    assert "QueryTimeoutError" in caplog.text


@pytest.mark.parametrize("error_name", ["StructuredQueryLimitError", "QueryResourceLimitError"])
def test_a_query_bound_is_never_retried(graph, monkeypatch, caplog, error_name):
    """The same query exceeds the same bound again, so a retry would only double the cost."""
    from vvaharness.context_graph_sdk import errors
    flaky = _flaky(graph.graph.impact, [getattr(errors, error_name)("bound exceeded")])
    monkeypatch.setattr(graph.graph, "impact", flaky)
    assert closure_files(graph, ["a.py"], depth=2) == (set(), True)
    assert flaky.calls == 1
    assert error_name in caplog.text


def test_an_unexpected_impact_error_is_not_retried(graph, monkeypatch):
    flaky = _flaky(graph.graph.impact, [RuntimeError("boom")])
    monkeypatch.setattr(graph.graph, "impact", flaky)
    assert closure_files(graph, ["a.py"], depth=2) == (set(), True)
    assert flaky.calls == 1


def test_a_timed_out_cypher_query_is_retried_for_the_seed_and_importer_queries(graph, monkeypatch):
    from vvaharness.context_graph_sdk.errors import QueryTimeoutError
    real = graph.graph.cypher
    calls: list[str] = []

    def cypher(query, *a, **k):
        # The first seed query and the first importer query each fail once
        kind = "importers" if ":IMPORTS]->(target" in query else "seeds"
        calls.append(kind)
        if calls.count(kind) == 1:
            raise QueryTimeoutError("stall")
        return real(query, *a, **k)
    monkeypatch.setattr(graph.graph, "cypher", cypher)
    assert closure_files(graph, ["a.py"], depth=2) == ({"b.py"}, False)
    assert (calls.count("seeds"), calls.count("importers")) == (2, 2)
