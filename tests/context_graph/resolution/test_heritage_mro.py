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

import pytest

from vvaharness.context_graph_sdk.errors import ModelValidationError
from vvaharness.context_graph_sdk.resolution.bindings import (
    resolve_assignments,
    resolve_type_bindings,
)
from vvaharness.context_graph_sdk.resolution.context import ResolutionResult
from vvaharness.context_graph_sdk.resolution.heritage import (
    resolve_heritage,
    resolve_structural_interfaces,
)
from vvaharness.context_graph_sdk.resolution.mro import c3_linearize, compute_mro

from .conftest import (
    Assignment,
    Heritage,
    ProjectBuilder,
    TypeBinding,
    edges_of,
    make_symbol,
)


def test_heritage_extends_implements_and_interface_disambiguation() -> None:
    builder = ProjectBuilder()
    base = builder.symbol(make_symbol("Base", "Class", "m.py", 1, 2))
    child = builder.symbol(make_symbol("Child", "Class", "m.py", 4, 8))
    trait = builder.symbol(make_symbol("Shape", "Interface", "m.py", 10, 12))
    builder.add("m.py", "heritage", Heritage("m.py", "Child", "Base", "extends"))
    # Kotlin-style single syntax: extending an interface is IMPLEMENTS.
    builder.add("m.py", "heritage", Heritage("m.py", "Child", "Shape", "extends"))
    context = builder.build_context()
    result = ResolutionResult()
    resolve_heritage(context, result)
    assert edges_of(result, "INHERITS") == {(child.id, base.id)}
    assert edges_of(result, "IMPLEMENTS") == {(child.id, trait.id)}


def test_structural_interfaces_matched_by_method_sets() -> None:
    builder = ProjectBuilder()
    iface = builder.symbol(make_symbol("Handler", "Interface", "go/m.go", 1, 4, language="go"))
    builder.symbol(make_symbol("Serve", "Method", "go/m.go", 2, 2, owner="Handler"))
    builder.symbol(make_symbol("Close", "Method", "go/m.go", 3, 3, owner="Handler"))
    full = builder.symbol(make_symbol("Server", "Struct", "go/m.go", 6, 12, language="go"))
    builder.symbol(make_symbol("Serve", "Method", "go/m.go", 7, 8, owner="Server"))
    builder.symbol(make_symbol("Close", "Method", "go/m.go", 9, 10, owner="Server"))
    partial = builder.symbol(make_symbol("Partial", "Struct", "go/m.go", 14, 16, language="go"))
    builder.symbol(make_symbol("Serve", "Method", "go/m.go", 15, 15, owner="Partial"))
    context = builder.build_context()
    result = ResolutionResult()
    resolve_structural_interfaces(context, result)
    implements = edges_of(result, "IMPLEMENTS")
    assert (full.id, iface.id) in implements
    assert (partial.id, iface.id) not in implements


def test_c3_linearization_diamond_and_failures() -> None:
    diamond = {"D": ["B", "C"], "B": ["A"], "C": ["A"], "A": []}
    assert c3_linearize(diamond)["D"] == ["D", "B", "C", "A"]

    with pytest.raises(ModelValidationError, match="cycle"):
        c3_linearize({"A": ["B"], "B": ["A"]})

    # Classic C3 inconsistency: conflicting local precedence orders.
    with pytest.raises(ModelValidationError, match="merge order"):
        c3_linearize({"A": [], "B": [], "X": ["A", "B"], "Y": ["B", "A"], "Z": ["X", "Y"]})


def test_mro_shadowing_and_python_leftmost_ambiguity() -> None:
    builder = ProjectBuilder()
    builder.symbol(make_symbol("Left", "Class", "m.py", 1, 4))
    left_act = builder.symbol(make_symbol("act", "Method", "m.py", 2, 2, owner="Left"))
    left_paint = builder.symbol(make_symbol("paint", "Method", "m.py", 3, 3, owner="Left"))
    builder.symbol(make_symbol("Right", "Class", "m.py", 6, 9))
    builder.symbol(make_symbol("paint", "Method", "m.py", 7, 8, owner="Right"))
    child = builder.symbol(make_symbol("Child", "Class", "m.py", 11, 16))
    shadowing = builder.symbol(make_symbol("act", "Method", "m.py", 14, 15, owner="Child"))
    builder.add("m.py", "heritage", Heritage("m.py", "Child", "Left", "extends"))
    builder.add("m.py", "heritage", Heritage("m.py", "Child", "Right", "extends"))
    context = builder.build_context()
    result = ResolutionResult()
    resolve_heritage(context, result)
    computation = compute_mro(context, result)
    overrides = edges_of(result, "OVERRIDES")
    # Child.act shadows Left.act through the direct parent edge.
    assert (shadowing.id, left_act.id) in overrides
    # paint is inherited from both parents; Python resolves leftmost (Left).
    entry = next(e for e in computation.entries if e.class_name == "Child")
    ambiguity = next(a for a in entry.ambiguities if a.method_name == "paint")
    assert ambiguity.resolved_to == left_paint.id
    assert "Python C3" in ambiguity.reason
    assert (child.id, left_paint.id) in overrides


def test_mro_rust_trait_conflicts_stay_ambiguous() -> None:
    builder = ProjectBuilder()
    tr_a = builder.symbol(make_symbol("Fly", "Trait", "m.rs", 1, 3, language="rust"))
    builder.symbol(make_symbol("move", "Method", "m.rs", 2, 2, owner="Fly", language="rust"))
    tr_b = builder.symbol(make_symbol("Swim", "Trait", "m.rs", 5, 7, language="rust"))
    builder.symbol(make_symbol("move", "Method", "m.rs", 6, 6, owner="Swim", language="rust"))
    duck = builder.symbol(make_symbol("Duck", "Struct", "m.rs", 9, 10, language="rust"))
    builder.add("m.rs", "heritage", Heritage("m.rs", "Duck", "Fly", "trait"))
    builder.add("m.rs", "heritage", Heritage("m.rs", "Duck", "Swim", "trait"))
    context = builder.build_context()
    result = ResolutionResult()
    resolve_heritage(context, result)
    computation = compute_mro(context, result)
    entry = next(e for e in computation.entries if e.class_name == "Duck")
    assert entry.ambiguities[0].resolved_to == ""
    assert "qualified syntax" in entry.ambiguities[0].reason
    assert computation.ambiguity_count == 1
    assert (duck.id, tr_a.id) not in edges_of(result, "OVERRIDES")
    assert (duck.id, tr_b.id) not in edges_of(result, "OVERRIDES")


def test_java_class_beats_interface_default() -> None:
    builder = ProjectBuilder()
    builder.symbol(make_symbol("Base", "Class", "M.java", 1, 4, language="java"))
    base_method = builder.symbol(
        make_symbol("act", "Method", "M.java", 2, 3, owner="Base", language="java")
    )
    builder.symbol(make_symbol("Shape", "Interface", "M.java", 6, 9, language="java"))
    builder.symbol(make_symbol("act", "Method", "M.java", 7, 8, owner="Shape", language="java"))
    child = builder.symbol(make_symbol("Child", "Class", "M.java", 11, 12, language="java"))
    builder.add("M.java", "heritage", Heritage("M.java", "Child", "Base", "extends"))
    builder.add("M.java", "heritage", Heritage("M.java", "Child", "Shape", "implements"))
    context = builder.build_context()
    result = ResolutionResult()
    resolve_heritage(context, result)
    computation = compute_mro(context, result)
    entry = next(e for e in computation.entries if e.class_name == "Child")
    assert entry.ambiguities[0].resolved_to == base_method.id
    assert entry.ambiguities[0].reason == "class method wins over interface default"
    assert (child.id, base_method.id) in edges_of(result, "OVERRIDES")


def test_mro_grandparent_overrides_through_full_c3_chain() -> None:
    builder = ProjectBuilder()
    builder.symbol(make_symbol("Grandparent", "Class", "m.py", 1, 4))
    grandparent_method = builder.symbol(
        make_symbol("act", "Method", "m.py", 2, 3, owner="Grandparent")
    )
    builder.symbol(make_symbol("Parent", "Class", "m.py", 6, 7))
    builder.symbol(make_symbol("Child", "Class", "m.py", 9, 12))
    child_method = builder.symbol(make_symbol("act", "Method", "m.py", 10, 11, owner="Child"))
    builder.add("m.py", "heritage", Heritage("m.py", "Parent", "Grandparent", "extends"))
    builder.add("m.py", "heritage", Heritage("m.py", "Child", "Parent", "extends"))
    context = builder.build_context()
    result = ResolutionResult()
    resolve_heritage(context, result)
    compute_mro(context, result)
    # The grandparent method is only reachable through the linearization.
    assert (child_method.id, grandparent_method.id) in edges_of(result, "OVERRIDES")


def test_mro_diamond_resolves_leftmost_branch_via_c3() -> None:
    builder = ProjectBuilder()
    builder.symbol(make_symbol("Root", "Class", "m.py", 1, 2))
    builder.symbol(make_symbol("Left", "Class", "m.py", 4, 7))
    left_method = builder.symbol(make_symbol("paint", "Method", "m.py", 5, 6, owner="Left"))
    builder.symbol(make_symbol("Right", "Class", "m.py", 9, 12))
    builder.symbol(make_symbol("paint", "Method", "m.py", 10, 11, owner="Right"))
    child = builder.symbol(make_symbol("Leaf", "Class", "m.py", 14, 15))
    for child_name, parent_name in (
        ("Left", "Root"),
        ("Right", "Root"),
        ("Leaf", "Left"),
        ("Leaf", "Right"),
    ):
        builder.add("m.py", "heritage", Heritage("m.py", child_name, parent_name, "extends"))
    context = builder.build_context()
    result = ResolutionResult()
    resolve_heritage(context, result)
    computation = compute_mro(context, result)
    entry = next(e for e in computation.entries if e.class_name == "Leaf")
    ambiguity = next(a for a in entry.ambiguities if a.method_name == "paint")
    assert ambiguity.resolved_to == left_method.id
    assert (child.id, left_method.id) in edges_of(result, "OVERRIDES")


def test_mro_cycle_falls_back_deterministically_per_class() -> None:
    builder = ProjectBuilder()
    builder.symbol(make_symbol("Cycle1", "Class", "m.py", 1, 2))
    builder.symbol(make_symbol("Cycle2", "Class", "m.py", 4, 5))
    builder.add("m.py", "heritage", Heritage("m.py", "Cycle1", "Cycle2", "extends"))
    builder.add("m.py", "heritage", Heritage("m.py", "Cycle2", "Cycle1", "extends"))
    context = builder.build_context()
    result = ResolutionResult()
    resolve_heritage(context, result)
    # The cycle must not raise; both classes record a fallback reason.
    computation = compute_mro(context, result)
    for class_name in ("Cycle1", "Cycle2"):
        entry = next(e for e in computation.entries if e.class_name == class_name)
        assert any("linearization fallback" in a.reason for a in entry.ambiguities)


def test_heritage_child_and_parent_are_file_aware() -> None:
    builder = ProjectBuilder()
    local_child = builder.symbol(make_symbol("Child", "Class", "a.py", 4, 6))
    builder.symbol(make_symbol("Child", "Class", "zz_other.py", 1, 3))
    local_parent = builder.symbol(make_symbol("Base", "Class", "a.py", 1, 2))
    builder.symbol(make_symbol("Base", "Class", "zz_other.py", 5, 6))
    builder.add("a.py", "heritage", Heritage("a.py", "Child", "Base", "extends"))
    context = builder.build_context()
    result = ResolutionResult()
    resolve_heritage(context, result)
    assert edges_of(result, "INHERITS") == {(local_child.id, local_parent.id)}


def test_assignments_prefer_writer_owner_then_same_file() -> None:
    builder = ProjectBuilder()
    writer = builder.symbol(make_symbol("move", "Method", "m.py", 10, 14, owner="Box"))
    target = builder.symbol(make_symbol("weight", "Property", "m.py", 2, 2, owner="Box"))
    builder.symbol(make_symbol("weight", "Property", "other.py", 1, 1, owner="Parcel"))
    builder.add("m.py", "assignments", Assignment("m.py", "self", "weight", 12))
    context = builder.build_context()
    result = ResolutionResult()
    resolve_assignments(context, result)
    accesses = edges_of(result, "ACCESSES")
    assert accesses == {(writer.id, target.id)}
    edge = next(iter(result.edges))
    assert dict(edge.properties) == {"accessKind": "write"}


def test_parameter_types_stay_isolated_across_same_named_owners() -> None:
    builder = ProjectBuilder()
    first = builder.symbol(make_symbol("process", "Function", "a.py", 1, 5))
    second = builder.symbol(make_symbol("process", "Function", "b.py", 1, 5))
    builder.add(
        "a.py", "type_bindings", TypeBinding("a.py", "count", "int", 2, "parameter", "process")
    )
    builder.add(
        "b.py", "type_bindings", TypeBinding("b.py", "name", "str", 2, "parameter", "process")
    )
    context = builder.build_context()
    result = ResolutionResult()
    resolve_type_bindings(context, result)
    assert result.property_updates[first.id]["parameterTypes"] == "count:int"
    assert result.property_updates[second.id]["parameterTypes"] == "name:str"


def test_type_bindings_create_uses_and_property_updates() -> None:
    builder = ProjectBuilder()
    user = builder.symbol(make_symbol("User", "Class", "m.py", 1, 4))
    consumer = builder.symbol(make_symbol("process", "Function", "m.py", 6, 9))
    builder.add(
        "m.py", "type_bindings", TypeBinding("m.py", "u", "User", 7, "constructor", "process")
    )
    builder.add(
        "m.py", "type_bindings", TypeBinding("m.py", "count", "int", 8, "parameter", "process")
    )
    builder.add(
        "m.py", "type_bindings", TypeBinding("m.py", "@return", "str", 6, "comment", "process")
    )
    context = builder.build_context()
    result = ResolutionResult()
    resolve_type_bindings(context, result)
    uses = edges_of(result, "USES")
    assert uses == {(consumer.id, user.id)}
    updates = result.property_updates[consumer.id]
    assert updates["parameterTypes"] == "count:int"
    assert updates["returnType"] == "str"
