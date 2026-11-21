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

from __future__ import annotations

from vvaharness.context_graph_sdk.models import LocalRelationshipType
from vvaharness.context_graph_sdk.resolution.calls import resolve_calls_spawns_delegates
from vvaharness.context_graph_sdk.resolution.context import ResolutionResult
from vvaharness.context_graph_sdk.resolution.imports import resolve_imports

from .conftest import Call, Delegate, Import, ProjectBuilder, Spawn, edges_of, make_symbol


def run(builder: ProjectBuilder) -> ResolutionResult:
    context = builder.build_context()
    result = ResolutionResult()
    resolve_imports(context, result)
    resolve_calls_spawns_delegates(context, result)
    return result


def test_same_file_call_beats_cross_file_and_records_confidence() -> None:
    builder = ProjectBuilder()
    caller = builder.symbol(make_symbol("bootstrap", "Function", "app.py", 1, 6))
    local = builder.symbol(make_symbol("compute", "Function", "app.py", 8, 10))
    builder.symbol(make_symbol("compute", "Function", "others/far.py", 1, 3))
    builder.add("app.py", "calls", Call("app.py", "compute", "", 3))
    result = run(builder)
    assert edges_of(result, "CALLS") == {(caller.id, local.id)}
    edge = next(e for e in result.edges if e.relationship is LocalRelationshipType.CALLS)
    assert dict(edge.properties) == {
        "confidence": 0.8,
        "reason": "tree-sitter call extraction",
    }


def test_imported_file_beats_unrelated_and_tie_breaks_by_id() -> None:
    builder = ProjectBuilder()
    caller = builder.symbol(make_symbol("main", "Function", "cmd/main.py", 1, 5))
    builder.add("cmd/main.py", "imports", Import("cmd/main.py", "service.engine"))
    imported = builder.symbol(make_symbol("spin", "Function", "service/engine.py", 1, 3))
    builder.symbol(make_symbol("spin", "Function", "others/noise.py", 1, 3))
    builder.add("cmd/main.py", "calls", Call("cmd/main.py", "spin", "", 2))
    result = run(builder)
    assert edges_of(result, "CALLS") == {(caller.id, imported.id)}

    # Pure ambiguity (two identical global candidates) resolves to the
    # smallest symbol id, deterministically.
    ambiguous = ProjectBuilder()
    caller2 = ambiguous.symbol(make_symbol("main", "Function", "main.py", 1, 4))
    a = ambiguous.symbol(make_symbol("perform", "Function", "aa/x.py", 1, 2))
    b = ambiguous.symbol(make_symbol("perform", "Function", "bb/y.py", 1, 2))
    ambiguous.add("main.py", "calls", Call("main.py", "perform", "", 2))
    winner = min(a.id, b.id)
    for _ in range(3):
        outcome = run(ambiguous)
        assert edges_of(outcome, "CALLS") == {(caller2.id, winner)}


def test_receiver_type_binding_narrows_to_owner_method() -> None:
    builder = ProjectBuilder()
    caller = builder.symbol(make_symbol("consume", "Function", "usage.py", 1, 6))
    builder.symbol(make_symbol("run", "Method", "usage.py", 8, 9, owner="Other"))
    target = builder.symbol(make_symbol("run", "Method", "engine.py", 2, 4, owner="Engine"))
    from .conftest import TypeBinding

    builder.add(
        "usage.py", "type_bindings", TypeBinding("usage.py", "m", "Engine", 2, "constructor")
    )
    builder.add("usage.py", "calls", Call("usage.py", "run", "m", 3))
    result = run(builder)
    assert edges_of(result, "CALLS") == {(caller.id, target.id)}


def test_built_in_noise_and_external_receivers_are_skipped() -> None:
    builder = ProjectBuilder()
    builder.symbol(make_symbol("main", "Function", "main.go", 1, 8, language="go"))
    builder.symbol(make_symbol("Println", "Function", "impostor.go", 1, 2, language="go"))
    builder.add("main.go", "imports", Import("main.go", "fmt"))
    builder.add("main.go", "calls", Call("main.go", "print", "", 2))  # builtin
    builder.add("main.go", "calls", Call("main.go", "Println", "fmt", 3))  # external pkg
    result = run(builder)
    assert edges_of(result, "CALLS") == set()


def test_import_alias_translates_callee_and_receiver() -> None:
    builder = ProjectBuilder()
    caller = builder.symbol(make_symbol("app", "Function", "app.ts", 2, 6, language="typescript"))
    target = builder.symbol(
        make_symbol("User", "Class", "models/user.ts", 1, 5, language="typescript")
    )
    from vvaharness.context_graph_sdk.extractors.records import ImportBinding

    builder.add(
        "app.ts",
        "imports",
        Import("app.ts", "./models/user", (ImportBinding("User", "U"),)),
    )
    builder.add("app.ts", "calls", Call("app.ts", "U", "", 3))
    result = run(builder)
    assert edges_of(result, "CALLS") == {(caller.id, target.id)}


def test_spawn_resolution_and_confidence() -> None:
    builder = ProjectBuilder()
    caller = builder.symbol(make_symbol("start", "Function", "srv.go", 1, 5, language="go"))
    worker = builder.symbol(make_symbol("work", "Function", "srv.go", 7, 9, language="go"))
    builder.add("srv.go", "spawns", Spawn("srv.go", "work", "", 2))
    result = run(builder)
    assert edges_of(result, "SPAWNS") == {(caller.id, worker.id)}
    edge = next(e for e in result.edges if e.relationship is LocalRelationshipType.SPAWNS)
    assert dict(edge.properties) == {"confidence": 0.9}


def test_delegate_cross_file_receiver_typed_match_is_rejected() -> None:
    # A receiver-typed candidate scores +200, but the direct same-file check
    # must still reject it.
    builder = ProjectBuilder()
    builder.symbol(make_symbol("enroll", "Function", "reg.py", 1, 6))
    builder.symbol(make_symbol("run", "Method", "far.py", 1, 3, owner="Engine"))
    from .conftest import TypeBinding

    builder.add("reg.py", "type_bindings", TypeBinding("reg.py", "m", "Engine", 2, "constructor"))
    builder.add("reg.py", "delegates", Delegate("reg.py", "run", "m", 3))
    result = run(builder)
    assert edges_of(result, "DELEGATES_TO") == set()


def test_symbolless_barrel_file_resolves_with_walker_language() -> None:
    builder = ProjectBuilder()
    builder.file("src/index.ts", "typescript")  # barrel: imports only
    builder.file("src/util.ts", "typescript")
    builder.add("src/index.ts", "imports", Import("src/index.ts", "./util"))
    result = run(builder)
    assert edges_of(result, "IMPORTS") == {("file:src/index.ts", "file:src/util.ts")}


def test_candidate_bound_holds() -> None:
    from vvaharness.context_graph_sdk.resolution.context import MAX_CANDIDATES_PER_NAME

    builder = ProjectBuilder()
    for index in range(MAX_CANDIDATES_PER_NAME + 25):
        builder.symbol(make_symbol("repeated", "Function", f"f{index:04d}.py", 1, 2))
    context = builder.build_context()
    assert len(context.symbols_by_name["repeated"]) == MAX_CANDIDATES_PER_NAME


def test_delegates_require_same_file_function_targets() -> None:
    builder = ProjectBuilder()
    caller = builder.symbol(make_symbol("enroll", "Function", "reg.go", 1, 6, language="go"))
    handler = builder.symbol(make_symbol("handle", "Function", "reg.go", 8, 10, language="go"))
    builder.symbol(make_symbol("distant", "Function", "other/far.go", 1, 3, language="go"))
    builder.symbol(make_symbol("Name", "Property", "reg.go", 12, 12, owner="Box"))
    builder.symbol(make_symbol("method", "Method", "reg.go", 14, 15, owner="Box"))
    builder.add("reg.go", "delegates", Delegate("reg.go", "handle", "", 2))  # ok
    builder.add("reg.go", "delegates", Delegate("reg.go", "distant", "", 3))  # cross-file
    builder.add("reg.go", "delegates", Delegate("reg.go", "Name", "", 4))  # not callable
    builder.add("reg.go", "delegates", Delegate("reg.go", "method", "", 5))  # bare owned method
    result = run(builder)
    assert edges_of(result, "DELEGATES_TO") == {(caller.id, handler.id)}
