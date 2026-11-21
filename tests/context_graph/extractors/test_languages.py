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

"""Specialized construct coverage for the twelve non-core configurations."""

from __future__ import annotations

from vvaharness.context_graph_sdk.extractors.extract import extract_file
from vvaharness.context_graph_sdk.extractors.records import FileExtraction, Symbol

from .fixtures import BY_LANGUAGE


def run(language: str) -> FileExtraction:
    path, text = BY_LANGUAGE[language]
    return extract_file(path, text.encode(), language)


def by_name(
    extraction: FileExtraction, name: str, label: str | None = None, owner: str | None = None
) -> Symbol:
    return next(
        symbol
        for symbol in extraction.symbols
        if symbol.name == name
        and (label is None or symbol.label == label)
        and (owner is None or symbol.owner_name == owner)
    )


def heritage_set(extraction: FileExtraction) -> set[tuple[str, str, str]]:
    return {(h.class_name, h.parent_name, h.kind) for h in extraction.heritage}


def test_java_interfaces_constructors_method_references_visibility() -> None:
    extraction = run("java")
    assert by_name(extraction, "Shape").label == "Interface"
    constructor = by_name(extraction, "Circle", "Constructor")
    assert constructor.owner_name == "Circle"
    assert constructor.parameter_count == 1
    area = by_name(extraction, "area", owner="Circle")
    assert area.is_exported
    assert area.doc_comment == "Computes the area."
    # Interface method specs carry no modifiers, so they are not exported.
    assert not by_name(extraction, "area", owner="Shape").is_exported
    assert not by_name(extraction, "compute").is_exported
    assert not by_name(extraction, "radius").is_exported
    assert {call.callee_name for call in extraction.calls} >= {"submit", "compute", "Circle"}
    assert [spawn.target_name for spawn in extraction.spawns] == ["this::compute"]
    assert heritage_set(extraction) == {
        ("Circle", "Base", "extends"),
        ("Circle", "Shape", "implements"),
    }
    assert {imported.source for imported in extraction.imports} == {"java.util.List"}


def test_kotlin_interface_reclassification_primary_constructor_visibility() -> None:
    extraction = run("kotlin")
    # Kotlin interfaces parse as class_declaration plus a keyword, so the
    # post-processing pass reclassifies them.
    assert by_name(extraction, "Shape").label == "Interface"
    constructor = by_name(extraction, "Circle", "Constructor")
    assert constructor.parameter_count == 1
    assert not by_name(extraction, "secret").is_exported
    assert by_name(extraction, "compute").is_exported
    assert heritage_set(extraction) == {("Circle", "Base", "extends")}
    assert {imported.source for imported in extraction.imports} == {"kotlinx.coroutines.launch"}


def test_csharp_records_delegates_properties_and_spawn() -> None:
    extraction = run("csharp")
    assert by_name(extraction, "Registry").label == "Record"
    assert by_name(extraction, "Calculation").label == "Delegate"
    assert by_name(extraction, "IShape").label == "Interface"
    assert by_name(extraction, "Gate.Geometry").label == "Namespace"
    assert by_name(extraction, "Radius").is_exported
    assert not by_name(extraction, "Compute").is_exported
    record_constructor = by_name(extraction, "Registry", "Constructor")
    assert record_constructor.parameter_count == 1
    # The C# spawn pattern has no target capture, so Task.Run produces no
    # spawn record; the delegate pass records Compute.
    assert [spawn.target_name for spawn in extraction.spawns] == []
    assert "Compute" in {delegate.target_name for delegate in extraction.delegates}
    assert ("Circle", "Base", "extends") in heritage_set(extraction)
    assert ("Circle", "IShape", "extends") in heritage_set(extraction)


def test_scala_block_comments_survive_without_preprocessing() -> None:
    # The pinned Scala grammar parses block comments without preprocessing,
    # and symbols after a block comment must still extract.
    extraction = run("scala")
    assert by_name(extraction, "Shape").label == "Interface"
    assert by_name(extraction, "sides").label == "Property"
    # `private val secret = 1` is a val_definition; the query set only
    # captures abstract val/var declarations, so it is not a symbol.
    assert all(symbol.name != "secret" for symbol in extraction.symbols)
    assert by_name(extraction, "note").is_exported
    assert heritage_set(extraction) >= {
        ("Circle", "Base", "extends"),
        ("Registry", "Base", "extends"),
    }
    assert {imported.source for imported in extraction.imports} == {"scala"}


def test_c_structs_unions_typedefs_macros_pointers_static() -> None:
    extraction = run("c")
    # The more specific struct pattern wins over the typedef pattern for the
    # same name and line; repeated Point records keep distinct IDs.
    points = [symbol for symbol in extraction.symbols if symbol.name == "Point"]
    assert {symbol.label for symbol in points} == {"Struct"}
    assert len({symbol.id for symbol in points}) == len(points)
    assert by_name(extraction, "Value").label == "Union"
    assert by_name(extraction, "Color").label == "Enum"
    assert by_name(extraction, "MAXIMUM").label == "Macro"
    assert by_name(extraction, "SQUARE").label == "Macro"
    assert by_name(extraction, "create").label == "Function"  # pointer-returning
    assert not by_name(extraction, "hidden").is_exported  # static linkage
    assert by_name(extraction, "compute").is_exported
    assert [spawn.target_name for spawn in extraction.spawns] == ["worker"]
    assignment = extraction.assignments[0]
    assert (assignment.receiver_name, assignment.property_name) == ("p", "x")
    assert {imported.source for imported in extraction.imports} == {"<stdio.h>", "local.h"}


def test_cpp_templates_namespaces_destructors_and_modifier_annotations() -> None:
    extraction = run("cpp")
    assert by_name(extraction, "List").label == "Template"
    assert by_name(extraction, "geometry").label == "Namespace"
    # Destructor names contain '~', which the symbol-name filter rejects.
    assert all(symbol.name != "~Base" for symbol in extraction.symbols)
    assert by_name(extraction, "Value").label == "Union"
    assert by_name(extraction, "Real").label == "Typedef"
    virtual_area = next(
        symbol
        for symbol in extraction.symbols
        if symbol.name == "area" and "virtual" in symbol.annotations
    )
    assert virtual_area.owner_name == "Base"
    assert heritage_set(extraction) == {("Circle", "Base", "extends")}
    # std::async matches the spawn pattern without a target capture.
    assert extraction.spawns == ()
    assert (
        extraction.assignments[0].receiver_name,
        extraction.assignments[0].property_name,
    ) == ("c", "radius")


def test_rust_traits_impls_consts_macros_visibility() -> None:
    extraction = run("rust")
    assert by_name(extraction, "Shape").label == "Trait"
    assert by_name(extraction, "Circle", "Struct")
    assert by_name(extraction, "Circle", "Impl")
    assert by_name(extraction, "Alias").label == "TypeAlias"
    assert by_name(extraction, "MAXIMUM").label == "Const"
    assert by_name(extraction, "greet").label == "Macro"
    assert by_name(extraction, "util").label == "Module"
    assert by_name(extraction, "new").is_exported
    assert not by_name(extraction, "internal").is_exported
    assert by_name(extraction, "new").owner_name == "Circle"
    assert ("Circle", "Shape", "trait") in heritage_set(extraction)
    assert [spawn.target_name for spawn in extraction.spawns] == ["train"]
    assert {imported.source for imported in extraction.imports} == {"std::thread"}


def test_ruby_requires_mixins_attributes_and_owners() -> None:
    extraction = run("ruby")
    assert {imported.source for imported in extraction.imports} == {"json", "./helpers/util"}
    assert ("Engine", "Base", "extends") in heritage_set(extraction)
    assert ("Engine", "Registry", "trait") in heritage_set(extraction)
    routed = {
        symbol.name
        for symbol in extraction.symbols
        if symbol.label == "Property" and symbol.owner_name == "Engine"
    }
    assert {"power", "brand"} <= routed
    # Singleton methods extract as functions and are promoted to methods by
    # the enclosing-class walk.
    create = by_name(extraction, "create")
    assert (create.label, create.owner_name) == ("Method", "Engine")
    assert by_name(extraction, "ignite").owner_name == "Engine"
    callees = {call.callee_name for call in extraction.calls}
    # require/include/attr_* calls were rerouted and must not remain calls.
    assert "require" not in callees and "include" not in callees
    assert "attr_accessor" not in callees


def test_php_namespaces_traits_interfaces_visibility() -> None:
    extraction = run("php")
    # Multi-segment namespaces contain a backslash, which the symbol-name
    # filter rejects; single-segment names extract.
    assert by_name(extraction, "Geometry").label == "Namespace"
    assert by_name(extraction, "Recordable").label == "Trait"
    assert by_name(extraction, "Drawable").label == "Interface"
    assert by_name(extraction, "radius").is_exported
    assert not by_name(extraction, "secret").is_exported
    assert heritage_set(extraction) >= {
        ("Circle", "Base", "extends"),
        ("Circle", "Drawable", "implements"),
        ("Circle", "Recordable", "trait"),
    }
    assert {imported.source for imported in extraction.imports} == {"App\\Base\\Shape"}
    assert [spawn.target_name for spawn in extraction.spawns] == []  # pcntl_fork has no target


def test_swift_protocols_actors_extensions_visibility() -> None:
    extraction = run("swift")
    assert by_name(extraction, "Shape").label == "Interface"
    assert by_name(extraction, "Counter").label == "Class"  # actor
    assert by_name(extraction, "area", "Method").owner_name == "Shape"  # protocol method
    assert by_name(extraction, "compute").is_exported  # public
    assert not by_name(extraction, "bootstrap").is_exported  # internal default
    assert heritage_set(extraction) >= {
        ("Circle", "Base", "extends"),
        ("Circle", "Shape", "extends"),  # extension conformance
    }
    assert {imported.source for imported in extraction.imports} == {"Foundation"}


def test_dart_mixins_factories_getters_parts_visibility() -> None:
    extraction = run("dart")
    assert by_name(extraction, "Registry").label == "Trait"  # mixin
    assert by_name(extraction, "twice").label == "Constructor"  # factory
    assert by_name(extraction, "area").label == "Method"  # getter
    assert not by_name(extraction, "_hidden").is_exported
    assert by_name(extraction, "compute").is_exported
    assert heritage_set(extraction) >= {
        ("Circle", "Base", "extends"),
        ("Circle", "Registry", "trait"),
        ("Circle", "Comparable", "implements"),
    }
    sources = {imported.source for imported in extraction.imports}
    assert {"dart:async", "dart:math", "part.dart"} <= sources
    assert "retry" in {spawn.target_name for spawn in extraction.spawns}


def test_infix_calls_filter_operator_noise_but_keep_named_infix() -> None:
    scala = extract_file(
        "infix.scala",
        b"def trial(a: Int, b: Int): Int = {\n  val sum = a + b\n  val top = a max b\n  sum\n}\n",
        "scala",
    )
    scala_callees = {call.callee_name for call in scala.calls}
    assert "max" in scala_callees
    assert "+" not in scala_callees

    kotlin = extract_file(
        "infix.kt",
        b"infix fun Int.distance(other: Int): Int = this - other\n\n"
        b"fun trial(a: Int, b: Int): Int {\n"
        b"    val d = a distance b\n"
        b"    val s = a + b\n"
        b"    return d + s\n"
        b"}\n",
        "kotlin",
    )
    kotlin_callees = {call.callee_name for call in kotlin.calls}
    assert "distance" in kotlin_callees
    assert "+" not in kotlin_callees and "-" not in kotlin_callees


def test_nameless_constructor_captures_yield_no_symbols() -> None:
    # Symbol routing requires a name, so nameless Kotlin secondary constructors
    # and Swift initializers deliberately produce no symbols.
    kotlin = extract_file(
        "ctor.kt",
        b"class Circle(val radius: Double) {\n"
        b"    constructor(integer: Int) : this(integer.toDouble())\n"
        b"}\n",
        "kotlin",
    )
    constructors = [s for s in kotlin.symbols if s.label == "Constructor"]
    # Only the synthesized primary constructor; nothing from the secondary.
    assert [(c.name, c.parameter_count) for c in constructors] == [("Circle", 1)]
    secondary_line = 1
    assert all(c.start_line != secondary_line for c in constructors)

    swift = extract_file(
        "ctor.swift",
        b"public class Circle {\n"
        b"    var radius: Double = 1.0\n"
        b"    init(radius: Double) { self.radius = radius }\n"
        b"}\n",
        "swift",
    )
    assert [s for s in swift.symbols if s.label == "Constructor"] == []
    assert {s.name for s in swift.symbols} == {"Circle", "radius"}

    dart = run("dart")
    # Named factory constructors keep their symbols.
    assert by_name(dart, "twice").label == "Constructor"


def test_ruby_single_walk_index_handles_same_line_routing() -> None:
    extraction = extract_file(
        "box.rb",
        b'# fixture\nrequire "json"\nclass Box\n  include Util; attr_reader :mass, :height\nend\n',
        "ruby",
    )
    routed = {(s.name, s.owner_name) for s in extraction.symbols if s.label == "Property"}
    assert {("mass", "Box"), ("height", "Box")} <= routed
    assert ("Box", "Util", "trait") in heritage_set(extraction)
    assert [imported.source for imported in extraction.imports] == ["json"]
    assert extraction.calls == ()


def test_solidity_contracts_modifiers_events_errors_overloads() -> None:
    extraction = run("solidity")
    assert by_name(extraction, "Circle").label == "Class"  # contract
    event = by_name(extraction, "Adjusted")
    assert (event.label, event.kind) == ("CodeElement", "event")
    error = by_name(extraction, "InvalidRadius")
    assert (error.label, error.kind) == ("CodeElement", "error")
    assert by_name(extraction, "bounded").label == "Method"  # modifier definition
    assert not by_name(extraction, "secret").is_exported
    assert by_name(extraction, "radius").is_exported
    overloads = [symbol for symbol in extraction.symbols if symbol.name == "adjust"]
    assert len(overloads) == 2
    assert len({symbol.id for symbol in overloads}) == 2
    modifier_annotated = next(symbol for symbol in overloads if "bounded" in symbol.annotations)
    # Solidity parameters are direct children without a `parameters` field,
    # so the generic signature helper reports zero.
    assert modifier_annotated.parameter_count == 0
    assert modifier_annotated.signature.startswith("function adjust(uint256 v)")
    # Constructor modifier invocations survive only as parent-constructor
    # calls; the bounded modifier invocation is not a call.
    assert [call.callee_name for call in extraction.calls] == ["Base"]
    assert ("Circle", "Base", "extends") in heritage_set(extraction)
    assert {imported.source for imported in extraction.imports} == {"./Base.sol"}
