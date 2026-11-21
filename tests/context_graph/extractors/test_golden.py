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

import json
from pathlib import Path

from vvaharness.context_graph_sdk.extractors.extract import extract_file

from .fixtures import BY_LANGUAGE


def normalized_extraction(language: str) -> dict[str, object]:
    path, text = BY_LANGUAGE[language]
    extraction = extract_file(path, text.encode(), language)
    return {
        "symbols": [
            [
                symbol.id,
                symbol.name,
                symbol.label,
                symbol.file_path,
                symbol.start_line,
                symbol.end_line,
                symbol.is_exported,
                symbol.language,
                symbol.kind,
                symbol.owner_name,
                symbol.signature,
                symbol.parameter_count,
                symbol.return_type,
            ]
            for symbol in extraction.symbols
        ],
        "imports": [
            [
                imported.file_path,
                imported.source,
                [[binding.original, binding.alias] for binding in imported.bindings],
            ]
            for imported in extraction.imports
        ],
        "calls": [
            [call.file_path, call.callee_name, call.receiver_name, call.line]
            for call in extraction.calls
        ],
        "assignments": [
            [
                assignment.file_path,
                assignment.receiver_name,
                assignment.property_name,
                assignment.line,
            ]
            for assignment in extraction.assignments
        ],
        "spawns": [
            [spawn.file_path, spawn.target_name, spawn.receiver_name, spawn.line]
            for spawn in extraction.spawns
        ],
        "delegates": [
            [delegate.file_path, delegate.target_name, delegate.receiver_name, delegate.line]
            for delegate in extraction.delegates
        ],
        "heritage": [
            [heritage.file_path, heritage.class_name, heritage.parent_name, heritage.kind]
            for heritage in extraction.heritage
        ],
        "typeBindings": [
            [
                binding.file_path,
                binding.variable_name,
                binding.type_name,
                binding.line,
                binding.kind,
                binding.owner_name,
            ]
            for binding in extraction.type_bindings
        ],
    }


def test_exact_normalized_all_language_extraction_golden() -> None:
    expected = json.loads(
        Path(__file__).with_name("all_languages.golden.json").read_text(encoding="utf-8")
    )
    expected.pop("_license")
    actual = {language: normalized_extraction(language) for language in sorted(BY_LANGUAGE)}
    assert actual == expected
