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

from vvaharness.context_graph_sdk.extractors.records import (
    Assignment,
    Call,
    Delegate,
    ExtractionResult,
    FileExtraction,
    Heritage,
    Import,
    Spawn,
    Symbol,
    TypeBinding,
    symbol_id,
)
from vvaharness.context_graph_sdk.project.config import ProjectConfig
from vvaharness.context_graph_sdk.resolution.context import ResolutionContext, ResolutionResult


def make_symbol(
    name: str,
    label: str,
    path: str,
    start: int,
    end: int,
    owner: str = "",
    language: str = "python",
    exported: bool = True,
    return_type: str = "",
) -> Symbol:
    return Symbol(
        id=symbol_id(label, path, name, owner),
        name=name,
        label=label,
        file_path=path,
        start_line=start,
        end_line=end,
        is_exported=exported,
        language=language,
        owner_name=owner,
        return_type=return_type,
    )


class ProjectBuilder:
    """Fluent fixture builder for resolution tests."""

    def __init__(self) -> None:
        self.per_file: dict[str, dict[str, list[object]]] = {}
        self.languages: dict[str, str] = {}
        self.folders: list[str] = []
        self.config = ProjectConfig()

    def _bucket(self, path: str, family: str) -> list[object]:
        return self.per_file.setdefault(
            path,
            {
                "symbols": [],
                "imports": [],
                "calls": [],
                "assignments": [],
                "spawns": [],
                "delegates": [],
                "heritage": [],
                "type_bindings": [],
            },
        )[family]

    def file(self, path: str, language: str = "python") -> ProjectBuilder:
        self._bucket(path, "symbols")
        self.languages[path] = language
        return self

    def symbol(self, symbol: Symbol) -> Symbol:
        self._bucket(symbol.file_path, "symbols").append(symbol)
        self.languages.setdefault(symbol.file_path, symbol.language)
        return symbol

    def add(self, path: str, family: str, record: object) -> None:
        self._bucket(path, family).append(record)

    def build_context(self) -> ResolutionContext:
        files = tuple(
            (
                path,
                FileExtraction(
                    symbols=tuple(buckets["symbols"]),  # type: ignore[arg-type]
                    imports=tuple(buckets["imports"]),  # type: ignore[arg-type]
                    calls=tuple(buckets["calls"]),  # type: ignore[arg-type]
                    assignments=tuple(buckets["assignments"]),  # type: ignore[arg-type]
                    spawns=tuple(buckets["spawns"]),  # type: ignore[arg-type]
                    delegates=tuple(buckets["delegates"]),  # type: ignore[arg-type]
                    heritage=tuple(buckets["heritage"]),  # type: ignore[arg-type]
                    type_bindings=tuple(buckets["type_bindings"]),  # type: ignore[arg-type]
                ),
            )
            for path, buckets in sorted(self.per_file.items())
        )
        pairs = [(path, self.languages.get(path, "")) for path in sorted(self.per_file)]
        return ResolutionContext(pairs, self.folders, ExtractionResult(files), self.config)


def edges_of(result: ResolutionResult, relationship: str) -> set[tuple[str, str]]:
    return {
        (edge.source_local_id, edge.target_local_id)
        for edge in result.edges
        if edge.relationship.value == relationship
    }


__all__ = [
    "Assignment",
    "Call",
    "Delegate",
    "Heritage",
    "Import",
    "ProjectBuilder",
    "Spawn",
    "TypeBinding",
    "edges_of",
    "make_symbol",
]
