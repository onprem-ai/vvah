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

# pyright: reportPrivateUsage=false

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import cast

import pytest

from vvaharness.context_graph_sdk import (
    AnalysisVersion,
    CorrelationEdge,
    CorrelationType,
    GraphEdge,
    GraphNode,
    GraphSnapshot,
    LifecycleError,
    ModelValidationError,
    NodeRef,
    ProjectId,
    ProjectMetadata,
    QueryCancelledError,
    QueryResourceLimitError,
    QueryTimeoutError,
    QueryValidationError,
    SnapshotId,
    SnapshotLifecycleError,
    SnapshotLocator,
    Workspace,
    WorkspaceClosedError,
    WorkspaceLockedError,
    freeze_properties,
    make_global_id,
)
from vvaharness.context_graph_sdk.backends import CatalogBackend, GraphBackend, GraphBackendFactory
from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory
from vvaharness.context_graph_sdk.query import (
    QueryLimits,
    QueryWorkerRequest,
    QueryWorkerResult,
    WorkerHealth,
    WorkerPoolLimits,
)


def snapshot(project_name: str, snapshot_name: str, *, extra: bool = False) -> GraphSnapshot:
    project_id = ProjectId(project_name)
    nodes = [
        GraphNode(project_id, "a", ("Symbol",), freeze_properties({"name": f"{project_name}-a"})),
        GraphNode(project_id, "b", ("Symbol",), freeze_properties({"name": f"{project_name}-b"})),
    ]
    if extra:
        nodes.append(GraphNode(project_id, "c", ("Symbol",), freeze_properties({"name": "new"})))
    edge = GraphEdge(project_id, nodes[0].id, "CALLS", nodes[1].id)
    return GraphSnapshot(
        ProjectMetadata(project_id, project_name.title()),
        SnapshotId(snapshot_name),
        AnalysisVersion("0.1.0"),
        tuple(nodes),
        (edge,),
    )


class DelegatingFactory:
    def __init__(self) -> None:
        self.delegate = ArcadeDBBackendFactory()

    def create_project(self, locator: SnapshotLocator) -> GraphBackend:
        return self.delegate.create_project(locator)

    def open_project(self, locator: SnapshotLocator) -> GraphBackend:
        return self.delegate.open_project(locator)

    def create_catalog(self, path: Path) -> CatalogBackend:
        return self.delegate.create_catalog(path)

    def open_catalog(self, path: Path) -> CatalogBackend:
        return self.delegate.open_catalog(path)

    def delete_project(self, locator: SnapshotLocator) -> None:
        self.delegate.delete_project(locator)


class FakeWorkerManager:
    limits = WorkerPoolLimits(1)

    def __init__(self) -> None:
        self.authorized: dict[str, str] = {}
        self.started = threading.Event()
        self.release = threading.Event()
        self.block_next = False
        self.closed = False

    def authorize(
        self, locator_path: str, fingerprint: str, node_count: int = 0, edge_count: int = 0
    ) -> None:
        del node_count, edge_count
        self.authorized[locator_path] = fingerprint

    def revoke(self, locator_path: str) -> None:
        self.authorized.pop(locator_path, None)

    def execute(self, request: QueryWorkerRequest) -> QueryWorkerResult:
        if self.block_next:
            self.block_next = False
            self.started.set()
            assert self.release.wait(5)
        count = 3 if request.snapshot.snapshot_id == SnapshotId("s2") else 2
        return QueryWorkerResult(request.request_id, (freeze_properties({"n": count}),), 8)

    def cancel(self, request_id: str) -> bool:
        return bool(request_id)

    def health(self) -> tuple[WorkerHealth, ...]:
        return ()

    def close(self) -> None:
        self.closed = True


def test_close_rejects_new_work_while_resources_are_draining(tmp_path: Path) -> None:
    workers = FakeWorkerManager()
    entered = threading.Event()
    release = threading.Event()
    original_close = workers.close

    def blocking_close() -> None:
        entered.set()
        assert release.wait(5)
        original_close()

    workers.close = blocking_close  # type: ignore[method-assign]
    workspace = Workspace(tmp_path / "closing", ArcadeDBBackendFactory(), worker_manager=workers)
    workspace._publish_snapshot(snapshot("alpha", "s1"))
    closer = threading.Thread(target=workspace.close)
    closer.start()
    assert entered.wait(2)
    with pytest.raises(WorkspaceClosedError):
        workspace.project("alpha")
    release.set()
    closer.join(5)
    assert not closer.is_alive()


def test_standalone_script_without_main_guard_can_query(tmp_path: Path) -> None:
    script = tmp_path / "quickstart.py"
    workspace_path = tmp_path / "standalone-workspace"
    script.write_text(
        "from vvaharness.context_graph_sdk import Workspace, AnalysisVersion, GraphNode, "
        "GraphSnapshot, ProjectId, ProjectMetadata, SnapshotId\n"
        "from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory\n"
        f"workspace = Workspace({str(workspace_path)!r}, ArcadeDBBackendFactory())\n"
        "project = ProjectId('standalone')\n"
        "snapshot = GraphSnapshot(ProjectMetadata(project, 'Standalone'), SnapshotId('s1'), "
        "AnalysisVersion('test'), (GraphNode(project, 'a', ('Symbol',)),))\n"
        "graph = workspace._publish_snapshot(snapshot)\n"
        "assert graph.cypher('MATCH (n) RETURN count(n) AS n').rows[0]['n'] == 1\n"
        "workspace.close()\n"
    )
    subprocess.run([sys.executable, str(script)], check=True, timeout=60)


def test_default_worker_requires_arcadedb_factory(tmp_path: Path) -> None:
    unsupported = cast(GraphBackendFactory, object())
    with pytest.raises(TypeError, match="explicit query worker"):
        Workspace(tmp_path / "workspace", unsupported)
    Workspace(
        tmp_path / "custom-workspace",
        cast(GraphBackendFactory, DelegatingFactory()),
        worker_manager=FakeWorkerManager(),
    ).close()


def test_workspace_canonicalizes_relative_path_across_cwd_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = tmp_path / "original"
    original.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.chdir(original)
    workspace = Workspace(
        Path("workspace"), ArcadeDBBackendFactory(), worker_manager=FakeWorkerManager()
    )
    assert workspace.path == (original / "workspace").resolve()
    workspace._publish_snapshot(snapshot("alpha", "s1"))
    monkeypatch.chdir(other)
    assert workspace.project("alpha").project_id == ProjectId("alpha")
    workspace.close()
    reopened = Workspace(
        original / "workspace", ArcadeDBBackendFactory(), worker_manager=FakeWorkerManager()
    )
    assert reopened.project("alpha").project_id == ProjectId("alpha")
    reopened.close()


def test_relocated_workspace_fails_closed_without_deleting_any_snapshot(tmp_path: Path) -> None:
    original = tmp_path / "original"
    workers = FakeWorkerManager()
    workspace = Workspace(original, ArcadeDBBackendFactory(), worker_manager=workers)
    workspace._publish_snapshot(snapshot("alpha", "s1"))
    workspace.close()
    relocated = tmp_path / "relocated"
    shutil.move(original, relocated)
    stale_snapshot = original / "projects" / "alpha" / "s1"
    relocated_snapshot = relocated / "projects" / "alpha" / "s1"
    unrelated = relocated / "projects" / "alpha" / "unrelated"
    unrelated.mkdir()

    with pytest.raises(SnapshotLifecycleError, match="stale"):
        Workspace(relocated, ArcadeDBBackendFactory(), worker_manager=FakeWorkerManager())

    assert relocated_snapshot.exists()
    assert unrelated.exists()
    assert not stale_snapshot.exists()


def test_foreign_catalog_locator_fails_closed_without_deletion(tmp_path: Path) -> None:
    workspace_path = tmp_path / "workspace"
    foreign_path = tmp_path / "foreign" / "alpha" / "s1"
    workspace = Workspace(
        workspace_path, ArcadeDBBackendFactory(), worker_manager=FakeWorkerManager()
    )
    workspace._publish_snapshot(snapshot("alpha", "s1"))
    accepted = workspace._catalog.accepted_snapshot(ProjectId("alpha"))
    assert accepted is not None
    inside_snapshot = Path(accepted.locator.database_path)
    workspace.close()
    foreign_path.parent.mkdir(parents=True)
    shutil.copytree(inside_snapshot, foreign_path)
    catalog = ArcadeDBBackendFactory().open_catalog(workspace_path / "catalog")
    database: object = catalog._database  # type: ignore[attr-defined]
    cast(object, database).command(  # type: ignore[attr-defined]
        "opencypher",
        "MATCH (s:ProjectSnapshot {projectId:'alpha'}) SET s.databasePath=$path",
        {"path": str(foreign_path)},
    )
    catalog.close()

    with pytest.raises(SnapshotLifecycleError, match="outside this workspace"):
        Workspace(workspace_path, ArcadeDBBackendFactory(), worker_manager=FakeWorkerManager())

    assert inside_snapshot.exists()
    assert foreign_path.exists()


def test_concurrent_close_callers_observe_same_cleanup_failure(tmp_path: Path) -> None:
    workers = FakeWorkerManager()
    entered = threading.Event()
    release = threading.Event()

    def failing_close() -> None:
        entered.set()
        assert release.wait(5)
        raise RuntimeError("worker cleanup failed")

    workers.close = failing_close  # type: ignore[method-assign]
    workspace = Workspace(tmp_path / "workspace", ArcadeDBBackendFactory(), worker_manager=workers)
    errors: list[BaseException] = []

    def close() -> None:
        try:
            workspace.close()
        except BaseException as exc:
            errors.append(exc)

    first = threading.Thread(target=close)
    second = threading.Thread(target=close)
    first.start()
    assert entered.wait(2)
    second.start()
    release.set()
    first.join(5)
    second.join(5)
    assert len(errors) == 2
    assert all(isinstance(error, LifecycleError) for error in errors)
    assert all("worker cleanup failed" in str(error) for error in errors)


def test_workspace_publication_latest_view_rollback_and_reconciliation(tmp_path: Path) -> None:
    factory = ArcadeDBBackendFactory()
    workers = FakeWorkerManager()
    workspace_path = tmp_path / "workspace"
    workspace = Workspace(workspace_path, factory, worker_manager=workers)
    first = snapshot("alpha", "s1")
    graph = workspace._publish_snapshot(first)
    assert workspace.project("alpha").project_id == ProjectId("alpha")
    assert graph.cypher("MATCH (n) RETURN count(n) AS n").rows[0]["n"] == 2

    workers.block_next = True
    old_result: list[int] = []

    def read_old() -> None:
        value = graph.cypher("MATCH (n) RETURN count(n) AS n").rows[0]["n"]
        assert isinstance(value, int)
        old_result.append(value)

    reader = threading.Thread(target=read_old)
    reader.start()
    assert workers.started.wait(2)
    accepted = workspace._catalog.accepted_snapshot(ProjectId("alpha"))
    assert accepted is not None
    old_path = Path(accepted.locator.database_path)
    workspace._publish_snapshot(snapshot("alpha", "s2", extra=True))
    assert old_path.exists()
    workers.release.set()
    reader.join(5)
    assert old_result == [2]
    assert graph.cypher("MATCH (n) RETURN count(n) AS n").rows[0]["n"] == 3
    assert not old_path.exists()

    with pytest.raises(RuntimeError, match="injected"):
        workspace._publish_snapshot(snapshot("alpha", "s3"), fail_before_commit=True)
    invalid = GraphSnapshot(
        ProjectMetadata(ProjectId("alpha"), "Alpha"),
        SnapshotId("invalid"),
        AnalysisVersion("0.1.0"),
        (GraphNode(ProjectId("alpha"), "bad", ("invalid label",)),),
    )
    with pytest.raises(ModelValidationError, match="identifier"):
        workspace._publish_snapshot(invalid)
    assert not (workspace_path / "candidates" / "alpha-invalid").exists()
    accepted = workspace._catalog.accepted_snapshot(ProjectId("alpha"))
    assert accepted is not None
    assert accepted.snapshot_id == SnapshotId("s2")
    assert not (workspace_path / "projects" / "alpha" / "s3").exists()

    with pytest.raises(WorkspaceLockedError):
        Workspace(workspace_path, factory, worker_manager=FakeWorkerManager())
    workspace.close()
    assert workers.closed
    with pytest.raises(WorkspaceClosedError):
        graph.cypher("RETURN 1")

    orphan_candidate = workspace_path / "candidates" / "orphan"
    orphan_project = workspace_path / "projects" / "alpha" / "orphan"
    orphan_candidate.mkdir(parents=True)
    orphan_project.mkdir(parents=True)
    reopened = Workspace(workspace_path, factory, worker_manager=FakeWorkerManager())
    assert not orphan_candidate.exists()
    assert not orphan_project.exists()
    assert (workspace_path / "projects" / "alpha" / "s2").exists()
    reopened.close()


def test_workspace_maps_lock_contention_to_public_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class ContendedLock:
        def __init__(self, path: Path) -> None:
            del path
            raise BlockingIOError("injected contention")

    monkeypatch.setattr("vvaharness.context_graph_sdk.api.WorkspaceFileLock", ContendedLock)
    with pytest.raises(WorkspaceLockedError, match="already owned"):
        Workspace(tmp_path / "workspace", ArcadeDBBackendFactory())


def test_workspace_releases_lock_when_default_worker_creation_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace_path = tmp_path / "workspace"

    def fail_worker_creation(limits: WorkerPoolLimits) -> FakeWorkerManager:
        del limits
        raise RuntimeError("injected worker construction failure")

    monkeypatch.setattr(
        "vvaharness.context_graph_sdk.api.SpawnQueryWorkerManager", fail_worker_creation
    )
    with pytest.raises(RuntimeError, match="worker construction"):
        Workspace(workspace_path, ArcadeDBBackendFactory())

    reopened = Workspace(
        workspace_path,
        ArcadeDBBackendFactory(),
        worker_manager=FakeWorkerManager(),
    )
    reopened.close()


@pytest.mark.parametrize("project_count", (1, 10, 100))
def test_production_publication_lifecycle_is_bounded(tmp_path: Path, project_count: int) -> None:
    workers = FakeWorkerManager()
    with Workspace(
        tmp_path / "workspace", ArcadeDBBackendFactory(), worker_manager=workers
    ) as workspace:
        for index in range(project_count):
            workspace._publish_snapshot(snapshot(f"project-{index}", "s1"))
        assert len(workspace._catalog.accepted_snapshots()) == project_count
        assert len(workers.authorized) == project_count


def test_catalog_round_trips_metadata_and_nodes_have_snapshot_provenance(tmp_path: Path) -> None:
    project = ProjectId("metadata")
    enriched = GraphSnapshot(
        ProjectMetadata(
            project,
            "Metadata",
            source_path="/source/repository",
            source_url="https://example.invalid/repository",
            revision="abc123",
        ),
        SnapshotId("s1"),
        AnalysisVersion("0.1.0", (("extractors", "1"),)),
        (GraphNode(project, "node", ("Symbol",)),),
    )
    with Workspace(
        tmp_path / "workspace", ArcadeDBBackendFactory(), worker_manager=FakeWorkerManager()
    ) as workspace:
        workspace._publish_snapshot(enriched)
        accepted = workspace._catalog.accepted_snapshot(project)
        assert accepted is not None
        assert accepted.project == enriched.project
        assert accepted.analysis_version == enriched.analysis_version

    with Workspace(tmp_path / "real", ArcadeDBBackendFactory()) as workspace:
        graph = workspace._publish_snapshot(enriched)
        provenance = graph.cypher(
            "MATCH (n) RETURN n.snapshotId AS snapshot,n.analysisVersion AS version"
        ).rows[0]
        assert provenance["snapshot"] == "s1"
        assert provenance["version"] == "0.1.0"


def test_catalog_correlation_refresh_removes_old_refs(tmp_path: Path) -> None:
    factory = ArcadeDBBackendFactory()
    workspace = Workspace(tmp_path / "workspace", factory, worker_manager=FakeWorkerManager())
    workspace._publish_snapshot(snapshot("alpha", "s1"))
    workspace._publish_snapshot(snapshot("beta", "s1"))

    beta_id = make_global_id(ProjectId("beta"), "a")
    beta_ref = NodeRef(ProjectId("beta"), SnapshotId("s1"), "a", beta_id)
    alpha_ref = NodeRef(
        ProjectId("alpha"), SnapshotId("s2"), "a", make_global_id(ProjectId("alpha"), "a")
    )
    correlation = CorrelationEdge(
        alpha_ref,
        CorrelationType.CROSS_REPO_CALLS,
        beta_ref,
        "fixture",
        "1",
        1.0,
        "authoritative identity",
    )
    workspace._publish_snapshot(
        snapshot("alpha", "s2"), node_refs=(alpha_ref, beta_ref), correlations=(correlation,)
    )
    found = workspace._catalog.correlations_touching(ProjectId("alpha"))
    assert len(found) == 1
    assert found[0].source.snapshot_id == SnapshotId("s2")

    alpha_ref_3 = NodeRef(
        ProjectId("alpha"), SnapshotId("s3"), "a", make_global_id(ProjectId("alpha"), "a")
    )
    refreshed = CorrelationEdge(
        alpha_ref_3,
        CorrelationType.CROSS_REPO_CALLS,
        beta_ref,
        "fixture",
        "1",
        0.9,
        "refreshed identity",
    )
    workspace._publish_snapshot(
        snapshot("alpha", "s3"), node_refs=(alpha_ref_3, beta_ref), correlations=(refreshed,)
    )
    found = workspace._catalog.correlations_touching(ProjectId("alpha"))
    assert len(found) == 1
    assert found[0].source.snapshot_id == SnapshotId("s3")
    assert workspace._catalog.project_snapshot_count(ProjectId("alpha")) == 1

    alpha_ref_4 = NodeRef(
        ProjectId("alpha"), SnapshotId("s4"), "a", make_global_id(ProjectId("alpha"), "a")
    )
    workspace._publish_snapshot(snapshot("alpha", "s4"), node_refs=(alpha_ref_4,))
    assert workspace._catalog.correlations_touching(ProjectId("alpha")) == ()
    assert workspace._catalog.node_ref_count(ProjectId("alpha")) == 0
    assert workspace._catalog.node_ref_count(ProjectId("beta")) == 0
    assert workspace._catalog.project_snapshot_count(ProjectId("alpha")) == 1

    missing_endpoint = CorrelationEdge(
        NodeRef(
            ProjectId("alpha"),
            SnapshotId("s5"),
            "a",
            make_global_id(ProjectId("alpha"), "a"),
        ),
        CorrelationType.CROSS_REPO_CALLS,
        beta_ref,
        "fixture",
        "1",
        1.0,
        "missing endpoint",
    )
    with pytest.raises(ModelValidationError, match="persisted NodeRefs"):
        workspace._publish_snapshot(
            snapshot("alpha", "s5"),
            node_refs=(missing_endpoint.source,),
            correlations=(missing_endpoint,),
        )
    accepted = workspace._catalog.accepted_snapshot(ProjectId("alpha"))
    assert accepted is not None and accepted.snapshot_id == SnapshotId("s4")
    assert not (tmp_path / "workspace" / "projects" / "alpha" / "s5").exists()

    duplicate_edge = CorrelationEdge(
        NodeRef(
            ProjectId("alpha"),
            SnapshotId("s6"),
            "a",
            make_global_id(ProjectId("alpha"), "a"),
        ),
        CorrelationType.CROSS_REPO_CALLS,
        beta_ref,
        "fixture",
        "1",
        1.0,
        "duplicate",
    )
    with pytest.raises(RuntimeError, match="exactly once"):
        workspace._publish_snapshot(
            snapshot("alpha", "s6"),
            node_refs=(duplicate_edge.source, beta_ref),
            correlations=(duplicate_edge, duplicate_edge),
        )
    accepted = workspace._catalog.accepted_snapshot(ProjectId("alpha"))
    assert accepted is not None and accepted.snapshot_id == SnapshotId("s4")
    assert not (tmp_path / "workspace" / "projects" / "alpha" / "s6").exists()
    workspace.close()


def test_real_worker_parent_cancellation_restarts_cleanly(tmp_path: Path) -> None:
    workspace = Workspace(tmp_path / "workspace", ArcadeDBBackendFactory())
    workspace._publish_snapshot(snapshot("alpha", "s1"))
    accepted = workspace._catalog.accepted_snapshot(ProjectId("alpha"))
    assert accepted is not None
    request = QueryWorkerRequest(
        "cancel-me",
        accepted.locator,
        "UNWIND range(1,5000) AS a UNWIND range(1,5000) AS b RETURN count(a*b) AS n",
        freeze_properties(),
        QueryLimits(10.0, 1024 * 1024 * 1024, 1, 4096),
    )
    errors: list[BaseException] = []

    def execute() -> None:
        try:
            workspace._workers.execute(request)
        except BaseException as exc:  # captured for assertion in the test thread
            errors.append(exc)

    thread = threading.Thread(target=execute)
    thread.start()
    deadline = threading.Event()
    cancelled = False
    for _ in range(200):
        if workspace._workers.cancel("cancel-me"):
            cancelled = True
            break
        deadline.wait(0.01)
    thread.join(10)
    assert cancelled
    assert not thread.is_alive()
    assert len(errors) == 1 and isinstance(errors[0], QueryCancelledError)
    assert workspace.project("alpha").cypher("RETURN 1 AS ok").rows[0]["ok"] == 1
    workspace.close()


def test_recovery_rejects_logical_count_mismatch(tmp_path: Path) -> None:
    workspace = Workspace(tmp_path / "workspace", ArcadeDBBackendFactory())
    graph = workspace._publish_snapshot(snapshot("alpha", "s1"))
    accepted = workspace._catalog.accepted_snapshot(ProjectId("alpha"))
    assert accepted is not None
    sidecar = json.loads(
        Path(accepted.locator.database_path, ".context-graph-sdk-fingerprint").read_text()
    )
    sidecar["nodeCount"] = int(sidecar["nodeCount"]) + 1
    Path(accepted.locator.database_path, ".context-graph-sdk-fingerprint").write_text(
        json.dumps(sidecar)
    )
    workspace._workers.authorize(
        accepted.locator.database_path,
        str(sidecar["fingerprint"]),
        int(sidecar["nodeCount"]),
        int(sidecar["edgeCount"]),
    )
    with pytest.raises(SnapshotLifecycleError, match="logical counts"):
        graph.cypher(
            "UNWIND range(1,5000) AS a UNWIND range(1,5000) AS b RETURN count(a*b) AS n",
            limits=QueryLimits(0.1, 1024 * 1024 * 1024, 1, 4096),
        )
    workspace.close()


def test_real_worker_timeout_reopens_immutable_snapshot(tmp_path: Path) -> None:
    workspace = Workspace(tmp_path / "workspace", ArcadeDBBackendFactory())
    graph = workspace._publish_snapshot(snapshot("alpha", "s1"))
    assert graph.cypher("MATCH (n:Symbol) RETURN count(n) AS n").rows[0]["n"] == 2
    schema = graph.schema()
    assert "Symbol" in schema.labels
    assert "CALLS" in schema.relationship_types
    assert "name" in schema.node_property_keys
    assert "id" in schema.relationship_property_keys
    assert schema.node_count == 2
    assert schema.relationship_count == 1
    assert any(pattern.relationship_type == "CALLS" for pattern in schema.patterns)

    limited = graph.cypher(
        "UNWIND range(1,100) AS x RETURN x",
        limits=QueryLimits(2.0, 1024 * 1024 * 1024, 5, 4096),
    )
    assert len(limited.rows) == 5
    assert limited.truncated

    byte_limited = graph.cypher(
        "RETURN $value AS value",
        {"value": "x" * 5000},
        QueryLimits(2.0, 1024 * 1024 * 1024, 5, 1024),
    )
    assert byte_limited.rows == ()
    assert byte_limited.truncated

    assert graph.cypher("RETURN 'CREATE' AS text").rows[0]["text"] == "CREATE"
    with pytest.raises(QueryValidationError, match="not read-only"):
        graph.cypher("CREATE (:Symbol {id:'bad'})")
    assert graph.cypher("MATCH (n:Symbol {id:'bad'}) RETURN count(n) AS n").rows[0]["n"] == 0

    with pytest.raises(QueryTimeoutError):
        graph.cypher(
            "UNWIND range(1,5000) AS a UNWIND range(1,5000) AS b RETURN count(a*b) AS n",
            limits=QueryLimits(0.1, 1024 * 1024 * 1024, 1, 4096),
        )
    assert graph.cypher("MATCH (n:Symbol) RETURN count(n) AS n").rows[0]["n"] == 2

    with pytest.raises(QueryResourceLimitError, match="memory"):
        graph.cypher(
            "RETURN 1 AS value",
            limits=QueryLimits(2.0, 1, 1, 4096),
        )
    assert graph.cypher("MATCH (n:Symbol) RETURN count(n) AS n").rows[0]["n"] == 2
    assert len(workspace._workers.health()) == 1
    workspace.close()
    assert workspace._workers.health() == ()
