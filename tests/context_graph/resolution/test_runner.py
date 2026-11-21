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

"""All-language cross-resolution and deterministic fingerprint checks."""

from __future__ import annotations

import importlib.util
import pathlib

from vvaharness.context_graph_sdk import (
    AnalysisVersion,
    GraphSnapshot,
    ProjectId,
    ProjectMetadata,
    SnapshotId,
    graph_fingerprint,
)
from vvaharness.context_graph_sdk.discovery.walker import RepositoryWalk, WalkedFile
from vvaharness.context_graph_sdk.extractors.extract import extract_file
from vvaharness.context_graph_sdk.extractors.records import ExtractionResult, FileExtraction
from vvaharness.context_graph_sdk.graph import build_structural_snapshot
from vvaharness.context_graph_sdk.project.config import ProjectConfig
from vvaharness.context_graph_sdk.resolution import resolve_project

_spec = importlib.util.spec_from_file_location(
    "extractor_fixtures",
    pathlib.Path(__file__).resolve().parent.parent / "extractors" / "fixtures.py",
)
assert _spec is not None and _spec.loader is not None
_fixtures = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fixtures)
BY_LANGUAGE: dict[str, tuple[str, str]] = _fixtures.BY_LANGUAGE  # pyright: ignore[reportAny]

PROJECT = ProjectMetadata(ProjectId("all"), "All", source_path="/repo")
VERSION = AnalysisVersion("0.1.0")


def build_all_language_snapshot() -> GraphSnapshot:
    extractions: list[tuple[str, FileExtraction]] = []
    files: list[WalkedFile] = []
    for language, (path, text) in sorted(BY_LANGUAGE.items()):
        extractions.append((path, extract_file(path, text.encode(), language)))
        files.append(WalkedFile(path, len(text.encode()), language, False))
    extraction = ExtractionResult(tuple(sorted(extractions)))
    file_paths = sorted(file.relative_path for file in files)
    folders = sorted({p.rsplit("/", 1)[0] for p in file_paths if "/" in p})
    walk = RepositoryWalk(
        "/repo",
        tuple(folders),
        tuple(sorted(files, key=lambda f: f.relative_path)),
        (),
    )
    config = ProjectConfig()
    pairs = [(file.relative_path, file.language) for file in files]
    resolution = resolve_project(pairs, folders, extraction, config)
    return build_structural_snapshot(
        PROJECT, SnapshotId("s1"), VERSION, walk, config, None, extraction, resolution
    )


def test_all_seventeen_languages_resolve_into_one_deterministic_graph() -> None:
    first = build_all_language_snapshot()
    second = build_all_language_snapshot()
    assert graph_fingerprint(first) == graph_fingerprint(second)

    by_type: dict[str, int] = {}
    for edge in first.edges:
        by_type[edge.relationship_type] = by_type.get(edge.relationship_type, 0) + 1
    # Every resolved relationship family appears across the mixed fixture set.
    for relationship in ("CALLS", "INHERITS", "IMPLEMENTS", "ACCESSES", "USES", "OVERRIDES"):
        assert by_type.get(relationship, 0) > 0, relationship
    assert by_type.get("SPAWNS", 0) > 0
    assert by_type.get("DELEGATES_TO", 0) > 0

    node_ids = {node.id for node in first.nodes}
    for edge in first.edges:
        assert edge.source_id in node_ids and edge.target_id in node_ids
