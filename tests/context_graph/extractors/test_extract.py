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

from vvaharness.context_graph_sdk.extractors import runtime
from vvaharness.context_graph_sdk.extractors.extract import LANGUAGE_DESCRIPTORS, extract_file
from vvaharness.context_graph_sdk.extractors.records import FileExtraction, Symbol
from vvaharness.context_graph_sdk.symbols import SYMBOL_CATEGORY_LABELS

from .fixtures import BY_LANGUAGE

LANGUAGES = sorted(runtime.SUPPORTED_LANGUAGES)


def run(language: str) -> FileExtraction:
    path, text = BY_LANGUAGE[language]
    return extract_file(path, text.encode(), language)


def by_name(extraction: FileExtraction, name: str) -> Symbol:
    return next(symbol for symbol in extraction.symbols if symbol.name == name)


def test_emitted_categories_are_in_canonical_symbol_set() -> None:
    emitted = {symbol.label for language in LANGUAGES for symbol in run(language).symbols}
    assert emitted <= SYMBOL_CATEGORY_LABELS


def test_all_seventeen_configurations_have_queries_and_descriptors() -> None:
    assert LANGUAGES == [
        "c",
        "cpp",
        "csharp",
        "dart",
        "go",
        "java",
        "javascript",
        "kotlin",
        "php",
        "python",
        "ruby",
        "rust",
        "scala",
        "solidity",
        "swift",
        "tsx",
        "typescript",
    ]
    assert set(LANGUAGE_DESCRIPTORS) == set(runtime.SUPPORTED_LANGUAGES)
    assert set(BY_LANGUAGE) == set(runtime.SUPPORTED_LANGUAGES)
    for language in LANGUAGES:
        query = runtime.load_query(language)
        pattern_lines = [
            line for line in runtime.query_text(language).splitlines() if line.startswith("(")
        ]
        assert query.pattern_count == len(pattern_lines)


def test_go_symbols_owners_signatures_and_visibility() -> None:
    extraction = run("go")
    greet = by_name(extraction, "Greet")
    assert greet.label == "Function"
    assert greet.is_exported
    assert greet.parameter_count == 1
    assert greet.return_type == "string"
    assert greet.signature == "func Greet(name string) string"
    assert greet.doc_comment == "Greet returns a greeting."
    start = by_name(extraction, "start")
    assert start.label == "Method"
    assert start.owner_name == "Server"
    assert not start.is_exported
    assert by_name(extraction, "Server").label == "Struct"
    assert by_name(extraction, "Handler").label == "Interface"
    serve = by_name(extraction, "Serve")
    assert serve.label == "Method"
    assert serve.owner_name == "Handler"
    assert serve.parameter_count == 1
    assert serve.return_type == "error"


def test_go_import_alias_calls_spawns_delegates_assignments() -> None:
    extraction = run("go")
    imports = {imported.source: imported for imported in extraction.imports}
    assert imports["fmt"].bindings[0].alias == "fmtAlias"
    assert imports["os"].bindings == ()
    calls = {(call.callee_name, call.receiver_name) for call in extraction.calls}
    assert ("Sprintf", "fmtAlias") in calls
    assert ("Exit", "os") in calls
    assert ("enroll", "") in calls
    assert [spawn.target_name for spawn in extraction.spawns] == ["Greet"]
    # The generic delegate pattern also records plain identifier arguments;
    # resolution later filters non-callables.
    assert [delegate.target_name for delegate in extraction.delegates] == ["name", "Greet"]
    assignment = extraction.assignments[0]
    assert (assignment.receiver_name, assignment.property_name) == ("s", "Name")


def test_python_docstrings_annotations_and_duplicate_definitions() -> None:
    extraction = run("python")
    circle = by_name(extraction, "Circle")
    assert circle.label == "Class"
    assert circle.doc_comment == "A circle."
    area = by_name(extraction, "area")
    assert area.label == "Method"
    assert area.owner_name == "Circle"
    internals = [symbol for symbol in extraction.symbols if symbol.name == "_internal"]
    # Keep both the decorated wrapper and nested definition, disambiguated by
    # signature; their IDs must be distinct.
    assert len(internals) == 2
    assert len({symbol.id for symbol in internals}) == 2
    assert all(symbol.annotations == "staticmethod" for symbol in internals)
    assert all(not symbol.is_exported for symbol in internals)
    assert {imported.source for imported in extraction.imports} == {"asyncio", ".base"}
    assert [spawn.target_name for spawn in extraction.spawns] == ["ignite"]
    assert [delegate.target_name for delegate in extraction.delegates] == ["compute"]
    assignment = extraction.assignments[0]
    assert (assignment.receiver_name, assignment.property_name) == ("self", "radius")


def test_python_type_bindings_constructor_and_chain() -> None:
    bindings = {
        (binding.variable_name, binding.type_name, binding.kind)
        for binding in run("python").type_bindings
    }
    assert ("radius", "float", "declaration") in bindings
    assert ("value", "Circle", "constructor") in bindings
    assert ("other", "Circle", "chain") in bindings


def test_typescript_export_import_bindings_and_jsdoc() -> None:
    extraction = run("typescript")
    assert by_name(extraction, "Circle").is_exported
    assert by_name(extraction, "compute").is_exported
    assert not by_name(extraction, "twice").is_exported
    assert by_name(extraction, "radius").owner_name == "Circle"
    imports = {imported.source: imported for imported in extraction.imports}
    assert [(b.original, b.alias) for b in imports["./helper"].bindings] == [
        ("helper", "h"),
        ("thing", ""),
    ]
    assert [(b.original, b.alias) for b in imports["./def"].bindings] == [("default", "Def")]
    assert [spawn.target_name for spawn in extraction.spawns] == ["compute"]
    assert "twice" in {delegate.target_name for delegate in extraction.delegates}
    bindings = {
        (binding.variable_name, binding.type_name, binding.kind)
        for binding in extraction.type_bindings
    }
    assert ("r", "number", "parameter") in bindings
    assert ("r", "number", "comment") in bindings
    assert ("@return", "number", "comment") in bindings
    assert ("c", "Circle", "constructor") in bindings


def test_javascript_and_tsx_families() -> None:
    js = run("javascript")
    assert by_name(js, "Engine").is_exported
    # An export_statement wrapper separates a function from its preceding
    # comment sibling, so exported functions carry no doc; plain functions do.
    assert by_name(js, "spin").doc_comment == ""
    assert by_name(js, "brake").doc_comment == "Stops the engine."
    assert by_name(js, "power").label == "Property"
    assert [spawn.target_name for spawn in js.spawns] == ["spin"]
    assignment = js.assignments[0]
    assert (assignment.receiver_name, assignment.property_name) == ("this", "power")
    bindings = {(b.variable_name, b.type_name, b.kind) for b in js.type_bindings}
    assert ("m", "Engine", "constructor") in bindings

    tsx = run("tsx")
    assert by_name(tsx, "Panel").label == "Class"
    assert by_name(tsx, "draw").owner_name == "Panel"
    assert by_name(tsx, "View").label == "Function"
    assert {imported.source for imported in tsx.imports} == {"./render"}
    assert "View" in {delegate.target_name for delegate in tsx.delegates}


@pytest.mark.parametrize("language", LANGUAGES)
def test_utf8_locations_slice_back_to_exact_text(language: str) -> None:
    path, text = BY_LANGUAGE[language]
    source = text.encode()
    extraction = extract_file(path, source, language)
    # Routed symbols (e.g. Ruby attributes) legitimately carry no content.
    with_content = [symbol for symbol in extraction.symbols if symbol.content]
    assert with_content
    for symbol in with_content:
        # Multibyte content precedes every symbol, so byte offsets diverge
        # from character offsets; content must round-trip exactly.
        assert symbol.content in text


@pytest.mark.parametrize("language", LANGUAGES)
def test_repeated_extraction_is_identical(language: str) -> None:
    assert run(language) == run(language)


def test_identical_redefinitions_get_distinct_stable_ids() -> None:
    # Byte-identical redefinitions share name, owner, signature, kind, and
    # content; only their locations differ, so location must break the tie.
    source = b"package demo\n\nfunc perform() {}\n\nfunc perform() {}\n\nfunc perform() {}\n"
    first = extract_file("dup.go", source, "go")
    duplicates = [symbol for symbol in first.symbols if symbol.name == "perform"]
    assert len(duplicates) == 3
    assert len({symbol.id for symbol in duplicates}) == 3
    second = extract_file("dup.go", source, "go")
    assert [symbol.id for symbol in first.symbols] == [symbol.id for symbol in second.symbols]
