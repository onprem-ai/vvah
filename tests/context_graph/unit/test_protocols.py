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

from collections.abc import Iterator
from contextlib import AbstractContextManager
from pathlib import Path
from types import TracebackType
from typing import cast

from vvaharness.context_graph_sdk import (
    AnalysisVersion,
    CorrelationEdge,
    FrozenMap,
    GraphEdge,
    GraphMutation,
    GraphNode,
    ProjectId,
    ProjectMetadata,
    ProjectSnapshot,
    SnapshotId,
    SnapshotLocator,
    freeze_properties,
)
from vvaharness.context_graph_sdk.backends import (
    CatalogBackend,
    CatalogWriteTransaction,
    GraphBackend,
    GraphBackendFactory,
    GraphSchema,
    GraphWriteTransaction,
)
from vvaharness.context_graph_sdk.ingestion import BuiltinLanguageExtractor, BuiltinProjectExtractor
from vvaharness.context_graph_sdk.models import (
    CatalogPublication,
    ProviderManifest,
    ResolvedCorrelation,
)
from vvaharness.context_graph_sdk.pipeline import (
    AcceptedGraphReader,
    CancellationState,
    CorrelationContext,
    IndexContext,
    PluginContext,
    PluginDiagnostic,
    PluginLogLevel,
    PluginReporter,
    SourceReader,
)
from vvaharness.context_graph_sdk.plugins import (
    CorrelationProvider,
    GraphEnricher,
    IndexProvider,
    LanguageExtractor,
    PluginMetadata,
    PluginPhase,
    ProjectExtractor,
)
from vvaharness.context_graph_sdk.query import (
    QueryLimits,
    QueryWorkerRequest,
    QueryWorkerResult,
    WorkerHealth,
    WorkerPoolLimits,
)
from vvaharness.context_graph_sdk.query.worker import QueryWorkerManager
from vvaharness.context_graph_sdk.workspace import SnapshotLease, SnapshotLeaseManager


class FakeTransaction(AbstractContextManager["FakeTransaction"]):
    committed = False
    rolled_back = False

    def __enter__(self) -> FakeTransaction:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if exc_type is not None:
            self.rollback()

    def write_nodes(self, nodes: tuple[GraphNode, ...]) -> None:
        self.nodes = nodes

    def write_edges(self, edges: tuple[GraphEdge, ...]) -> None:
        self.edges = edges

    def commit(self) -> None:
        self.committed = True

    def rollback(self) -> None:
        self.rolled_back = True


class FakeBackend:
    closed = False

    def begin_write(self) -> FakeTransaction:
        return FakeTransaction()

    def query_readonly(
        self, cypher: str, parameters: FrozenMap, row_limit: int
    ) -> Iterator[FrozenMap]:
        del cypher, parameters
        yield from (freeze_properties({"row": index}) for index in range(row_limit))

    def schema(self) -> GraphSchema:
        return GraphSchema(("Symbol",), ("CALLS",), ("id",))

    def close(self) -> None:
        self.closed = True


class FakeCatalogTransaction(FakeTransaction):
    def publish(self, publication: CatalogPublication) -> None:
        self.publication = publication


class FakeCatalogBackend(FakeBackend):
    def begin_publication(self) -> AbstractContextManager[CatalogWriteTransaction]:
        return cast(AbstractContextManager[CatalogWriteTransaction], FakeCatalogTransaction())

    def accepted_snapshot(self, project_id: ProjectId) -> ProjectSnapshot | None:
        del project_id
        return None

    def accepted_snapshots(self) -> tuple[ProjectSnapshot, ...]:
        return ()

    def correlations_touching(self, project_id: ProjectId) -> tuple[CorrelationEdge, ...]:
        del project_id
        return ()

    def project_snapshot_count(self, project_id: ProjectId) -> int:
        del project_id
        return 0

    def node_ref_count(self, project_id: ProjectId) -> int:
        del project_id
        return 0

    def provider_manifests(self, project_id: ProjectId) -> tuple[ProviderManifest, ...]:
        del project_id
        return ()

    def resolve_correlations(
        self, node_id: str, result_limit: int
    ) -> tuple[ResolvedCorrelation, ...]:
        del node_id, result_limit
        return ()


class FakeFactory:
    def __init__(self) -> None:
        self.backend = FakeBackend()

    def create_project(self, locator: SnapshotLocator) -> FakeBackend:
        self.locator = locator
        return self.backend

    def open_project(self, locator: SnapshotLocator) -> FakeBackend:
        self.locator = locator
        return self.backend

    def create_catalog(self, path: Path) -> FakeCatalogBackend:
        self.path = path
        return FakeCatalogBackend()

    def open_catalog(self, path: Path) -> FakeCatalogBackend:
        self.path = path
        return FakeCatalogBackend()

    def delete_project(self, locator: SnapshotLocator) -> None:
        self.deleted = locator


class FakeWorkerManager:
    closed = False
    limits = WorkerPoolLimits(1)

    def authorize(
        self, locator_path: str, fingerprint: str, node_count: int = 0, edge_count: int = 0
    ) -> None:
        self.authorized = (locator_path, fingerprint, node_count, edge_count)

    def revoke(self, locator_path: str) -> None:
        self.revoked = locator_path

    def execute(self, request: QueryWorkerRequest) -> QueryWorkerResult:
        return QueryWorkerResult(request.request_id, (freeze_properties({"ok": True}),), 11)

    def cancel(self, request_id: str) -> bool:
        return bool(request_id)

    def health(self) -> tuple[WorkerHealth, ...]:
        return (WorkerHealth(1, 1024, 1, 4),)

    def close(self) -> None:
        self.closed = True


class FakeSourceReader:
    def read_text(self, relative_path: str, max_bytes: int) -> str:
        return relative_path[:max_bytes]


class FakeGraphReader:
    def query(
        self,
        locator: SnapshotLocator,
        cypher: str,
        parameters: FrozenMap,
        row_limit: int,
    ) -> tuple[FrozenMap, ...]:
        del locator, cypher, parameters
        return tuple(freeze_properties({"row": index}) for index in range(row_limit))


class FakeReporter:
    def __init__(self) -> None:
        self.messages: list[str] = []
        self.diagnostics: list[PluginDiagnostic] = []

    def log(self, level: PluginLogLevel, message: str, details: FrozenMap) -> None:
        del level, details
        self.messages.append(message)

    def diagnostic(self, diagnostic: PluginDiagnostic) -> None:
        self.diagnostics.append(diagnostic)


class FakeCancellation:
    is_cancelled = False


class FakeLease(AbstractContextManager["FakeLease"]):
    def __init__(self, locator: SnapshotLocator) -> None:
        self.locator = locator
        self.released = False

    def __enter__(self) -> FakeLease:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.release()

    def release(self) -> None:
        self.released = True


class FakeLeaseManager:
    closed = False

    def acquire(self, locator: SnapshotLocator) -> FakeLease:
        return FakeLease(locator)

    def active_count(self, locator: SnapshotLocator) -> int:
        del locator
        return 0

    def close(self) -> None:
        self.closed = True


class FakePlugin:
    metadata = PluginMetadata(PluginPhase.POST_DERIVATION, 10, "fake", "1")
    languages = ("python",)

    def enrich(self, context: PluginContext) -> GraphMutation:
        return GraphMutation(context.project.project_id)

    def correlate(self, context: CorrelationContext) -> tuple[CorrelationEdge, ...]:
        del context
        return ()

    def build(self, context: IndexContext) -> None:
        self.indexed = context.snapshot


def test_fake_backend_satisfies_runtime_contracts() -> None:
    factory: GraphBackendFactory = FakeFactory()
    backend: GraphBackend = FakeBackend()
    transaction: GraphWriteTransaction = FakeTransaction()
    catalog: CatalogBackend = FakeCatalogBackend()
    catalog_transaction: CatalogWriteTransaction = FakeCatalogTransaction()
    assert isinstance(factory, GraphBackendFactory)
    assert isinstance(backend, GraphBackend)
    assert isinstance(transaction, GraphWriteTransaction)
    assert isinstance(catalog, CatalogBackend)
    assert isinstance(catalog_transaction, CatalogWriteTransaction)


def test_fake_worker_and_plugins_satisfy_runtime_contracts() -> None:
    worker: QueryWorkerManager = FakeWorkerManager()
    plugin = FakePlugin()
    enricher: GraphEnricher = plugin
    correlation_provider: CorrelationProvider = plugin
    index_provider: IndexProvider = plugin
    assert isinstance(worker, QueryWorkerManager)
    assert isinstance(enricher, GraphEnricher)
    assert isinstance(correlation_provider, CorrelationProvider)
    assert isinstance(index_provider, IndexProvider)


def test_builtin_extractors_satisfy_advertised_capabilities() -> None:
    language: LanguageExtractor = BuiltinLanguageExtractor()
    project: ProjectExtractor = BuiltinProjectExtractor()
    assert isinstance(language, LanguageExtractor)
    assert isinstance(project, ProjectExtractor)
    assert language.metadata.phase is PluginPhase.EXTRACTION
    assert project.metadata.phase is PluginPhase.EXTRACTION


def test_plugin_metadata_orders_by_phase_priority_and_name() -> None:
    plugins = [
        PluginMetadata(PluginPhase.POST_DERIVATION, 20, "z", "1"),
        PluginMetadata(PluginPhase.PRE_DERIVATION, 100, "pre", "1"),
        PluginMetadata(PluginPhase.POST_DERIVATION, 10, "a", "1"),
    ]
    assert [item.name for item in sorted(plugins, key=lambda item: item.ordering_key)] == [
        "pre",
        "a",
        "z",
    ]


def test_project_snapshot_is_usable_by_future_index_context(tmp_path: Path) -> None:
    project_id = ProjectId("alpha")
    snapshot_id = SnapshotId("s1")
    locator = SnapshotLocator(project_id, snapshot_id, "projects/alpha/s1")
    snapshot = ProjectSnapshot(
        ProjectMetadata(project_id, "Alpha"), snapshot_id, locator, AnalysisVersion("0.1.0"), True
    )
    graph_reader = FakeGraphReader()
    source_reader = FakeSourceReader()
    reporter = FakeReporter()
    context = IndexContext(
        snapshot,
        locator,
        tmp_path / "index",
        "a" * 64,
        graph_reader,
        source_reader,
        reporter,
        freeze_properties({"index": "fixture"}),
        FakeCancellation(),
        100.0,
    )
    assert context.locator == snapshot.locator
    assert isinstance(context.graph_reader, AcceptedGraphReader)
    assert isinstance(context.source_reader, SourceReader)
    assert isinstance(context.reporter, PluginReporter)


def test_plugin_reporting_and_accepted_graph_read_contracts() -> None:
    reporter = FakeReporter()
    reporter.log(PluginLogLevel.INFO, "started", freeze_properties({"phase": "test"}))
    reporter.diagnostic(PluginDiagnostic("fixture", "message", "src/a.py", 3))
    assert reporter.messages == ["started"]
    assert reporter.diagnostics[0].line == 3
    assert isinstance(reporter, PluginReporter)
    assert isinstance(FakeGraphReader(), AcceptedGraphReader)
    assert isinstance(FakeCancellation(), CancellationState)


def test_workspace_lease_contracts() -> None:
    locator = SnapshotLocator(ProjectId("alpha"), SnapshotId("s1"), "projects/alpha/s1")
    lease_manager: SnapshotLeaseManager = FakeLeaseManager()
    lease = lease_manager.acquire(locator)
    assert isinstance(lease, SnapshotLease)
    lease.release()
    assert lease.released


def test_worker_request_round_trip_contract() -> None:
    project_id = ProjectId("alpha")
    request = QueryWorkerRequest(
        "request-1",
        SnapshotLocator(project_id, SnapshotId("s1"), "projects/alpha/s1"),
        "MATCH (n) RETURN n",
        freeze_properties({"name": "handler"}),
        QueryLimits(2.0, 256 * 1024 * 1024, 100, 64 * 1024),
    )
    result = FakeWorkerManager().execute(request)
    assert result.rows[0]["ok"] is True
