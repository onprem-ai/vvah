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

from vvaharness.context_graph_sdk import (
    AnalysisVersion,
    GraphSnapshot,
    ModelValidationError,
    ProjectId,
    ProjectMetadata,
    SnapshotId,
    graph_fingerprint,
)
from vvaharness.context_graph_sdk.discovery.walker import RepositoryWalk, WalkedFile
from vvaharness.context_graph_sdk.extractors.records import (
    ExtractionResult,
    FileExtraction,
    Symbol,
    symbol_id,
)
from vvaharness.context_graph_sdk.graph import build_structural_snapshot
from vvaharness.context_graph_sdk.project.config import (
    BuildProcessRecord,
    DependencyRecord,
    ManifestRecord,
    ProjectConfig,
)

PROJECT = ProjectMetadata(ProjectId("demo"), "Demo", source_path="/repo")
VERSION = AnalysisVersion("0.1.0")


def make_walk() -> RepositoryWalk:
    return RepositoryWalk(
        "/repo",
        ("packages", "packages/core", "src"),
        (
            WalkedFile("Makefile", 20, "make", False),
            WalkedFile("README.md", 10, "", True),
            WalkedFile("package.json", 50, "json", False),
            WalkedFile("packages/core/package.json", 40, "json", False),
            WalkedFile("src/index.ts", 30, "typescript", False),
        ),
        (),
    )


def make_config() -> ProjectConfig:
    config = ProjectConfig()
    config.add_dependency(DependencyRecord("react", "^18", "package.json"))
    config.add_dependency(DependencyRecord("react", "^18", "package.json"))
    config.add_dependency(DependencyRecord("ghost", "1", "not-discovered.json"))
    config.add_manifest(
        ManifestRecord("demo", "package.json", "javascript", "1.0.0", ("packages/core", "gone"))
    )
    config.add_manifest(ManifestRecord("core", "packages/core/package.json", "javascript"))
    config.add_build_process(BuildProcessRecord("build", "Makefile", "make", "make build"))
    return config


def build() -> GraphSnapshot:
    return build_structural_snapshot(
        PROJECT, SnapshotId("s1"), VERSION, make_walk(), make_config(), {"README.md": "# Demo"}
    )


def node_by_local_id(snapshot: GraphSnapshot, local_id: str):
    return next(node for node in snapshot.nodes if node.local_id == local_id)


def test_structural_nodes_edges_and_properties() -> None:
    snapshot = build()
    local_ids = {node.local_id for node in snapshot.nodes}
    assert local_ids == {
        "project",
        "folder:packages",
        "folder:packages/core",
        "folder:src",
        "file:Makefile",
        "file:README.md",
        "file:package.json",
        "file:packages/core/package.json",
        "file:src/index.ts",
        "dep:package.json:react",
        "dep:not-discovered.json:ghost",
        "module:package.json:demo",
        "module:packages/core/package.json:core",
        "module-workspace:package.json:gone",
        "proc:Makefile:build",
    }
    readme = node_by_local_id(snapshot, "file:README.md")
    assert readme.properties["content"] == "# Demo"
    assert readme.properties["size"] == 10
    module = node_by_local_id(snapshot, "module:package.json:demo")
    assert module.properties["version"] == "1.0.0"

    by_type: dict[str, set[tuple[str, str]]] = {}
    lookup = {node.id: node.local_id for node in snapshot.nodes}
    for edge in snapshot.edges:
        by_type.setdefault(edge.relationship_type, set()).add(
            (lookup[edge.source_id], lookup[edge.target_id])
        )
    assert by_type["CONTAINS"] == {
        ("project", "folder:packages"),
        ("project", "folder:src"),
        ("project", "file:Makefile"),
        ("project", "file:README.md"),
        ("project", "file:package.json"),
        ("folder:packages", "folder:packages/core"),
        ("folder:packages/core", "file:packages/core/package.json"),
        ("folder:src", "file:src/index.ts"),
    }
    # A dependency from an undiscovered manifest keeps its node but no edge.
    assert by_type["DEPENDS_ON"] == {("file:package.json", "dep:package.json:react")}
    # Workspace members resolve to existing member modules; unknown members
    # become synthetic modules defined by the workspace manifest. Direction is
    # root module -> member, so MEMBER_OF reads as "has member".
    assert by_type["MEMBER_OF"] == {
        ("module:package.json:demo", "module:packages/core/package.json:core"),
        ("module:package.json:demo", "module-workspace:package.json:gone"),
    }
    assert by_type["DEFINES"] == {
        ("file:package.json", "module:package.json:demo"),
        ("file:packages/core/package.json", "module:packages/core/package.json:core"),
        ("file:package.json", "module-workspace:package.json:gone"),
        ("file:Makefile", "proc:Makefile:build"),
    }


def test_snapshot_is_deterministic_across_runs_and_snapshot_ids() -> None:
    first = build()
    second = build_structural_snapshot(
        PROJECT, SnapshotId("s2"), VERSION, make_walk(), make_config(), {"README.md": "# Demo"}
    )
    assert graph_fingerprint(first) == graph_fingerprint(second)
    changed = build_structural_snapshot(
        PROJECT, SnapshotId("s3"), VERSION, make_walk(), make_config(), {"README.md": "changed"}
    )
    assert graph_fingerprint(first) != graph_fingerprint(changed)


def test_build_process_nodes_use_process_label() -> None:
    # Build and runtime flows intentionally share the Process query surface.
    snapshot = build()
    process = node_by_local_id(snapshot, "proc:Makefile:build")
    assert process.labels == ("Process",)
    assert process.properties["entryPoint"] == "make build"


def test_duplicate_dependency_records_collapse_to_first_record() -> None:
    config = make_config()
    # make_config adds the same dependency twice; a later conflicting record
    # is also dropped by first-record-wins, keeping one node with the first
    # version instead of failing analysis.
    config.add_dependency(DependencyRecord("react", "^19", "package.json", True, "dev"))
    snapshot = build_structural_snapshot(
        PROJECT, SnapshotId("s1"), VERSION, make_walk(), config, {}
    )
    react_nodes = [n for n in snapshot.nodes if n.local_id == "dep:package.json:react"]
    assert len(react_nodes) == 1
    assert react_nodes[0].properties["version"] == "^18"


def test_structural_node_conflicts_still_raise() -> None:
    conflicting = make_config()
    # Two manifest records for one source and name with different versions
    # collide on the module local id and must fail loudly.
    conflicting.add_manifest(ManifestRecord("demo", "package.json", "javascript", "9.9.9"))
    with pytest.raises(ModelValidationError, match="conflicting structural nodes"):
        build_structural_snapshot(PROJECT, SnapshotId("s1"), VERSION, make_walk(), conflicting, {})


def test_extracted_nodes_have_symbol_and_category_labels() -> None:
    symbol = Symbol(
        symbol_id("Function", "src/index.ts", "run", ""),
        "run",
        "Function",
        "src/index.ts",
        1,
        2,
        True,
        "typescript",
    )
    snapshot = build_structural_snapshot(
        PROJECT,
        SnapshotId("s1"),
        VERSION,
        make_walk(),
        make_config(),
        {},
        ExtractionResult((("src/index.ts", FileExtraction(symbols=(symbol,))),)),
    )
    node = node_by_local_id(snapshot, symbol.id)
    assert node.labels == ("Function",)
    assert node.properties["symbolLabels"] == ("Symbol", "Function")


def test_every_node_and_edge_is_project_local() -> None:
    snapshot = build()
    assert all(node.project_id == PROJECT.project_id for node in snapshot.nodes)
    node_ids = {node.id for node in snapshot.nodes}
    for edge in snapshot.edges:
        assert edge.project_id == PROJECT.project_id
        assert edge.source_id in node_ids and edge.target_id in node_ids
