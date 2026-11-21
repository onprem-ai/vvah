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

from typing import Never, cast

import pytest

from vvaharness.context_graph_sdk import (
    AnalysisVersion,
    ModelValidationError,
    ProjectId,
    ProjectMetadata,
    ProjectSnapshot,
    QueryResourceLimitError,
    QueryTimeoutError,
    SnapshotId,
    SnapshotLocator,
    StructuredQueryLimitError,
    Workspace,
)
from vvaharness.context_graph_sdk.code_graph import CodeGraph
from vvaharness.context_graph_sdk.query import (
    DEFAULT_SYMBOL_CANDIDATE_LIMIT,
    ContextLimits,
    CorrelationLimits,
    EntityReference,
    ImpactDirection,
    ImpactLimits,
    QueryLimits,
    QueryWorkerRequest,
    QueryWorkerResult,
    RelationshipDirection,
    RelationshipGroup,
    SymbolSelector,
    TraversalPath,
    TruncationReason,
)
from vvaharness.context_graph_sdk.query.context import is_symbol_entity, project_context
from vvaharness.context_graph_sdk.query.impact import project_impact
from vvaharness.context_graph_sdk.symbols import SYMBOL_LABELS


def entity(identifier: str = "id") -> EntityReference:
    return EntityReference(identifier, identifier, "name", ("Function",), "a.py", 1, 2)


@pytest.mark.parametrize("label", sorted(SYMBOL_LABELS.difference({"Module"})))
def test_every_unambiguous_symbol_label_is_selectable(label: str) -> None:
    assert is_symbol_entity(EntityReference("id", "local", "name", (label,), "a.py", 1, 2))


def test_module_category_requires_canonical_symbol_marker() -> None:
    assert not is_symbol_entity(EntityReference("id", "local", "name", ("Module",), None))
    assert is_symbol_entity(
        EntityReference("id", "local", "name", ("Module", "Symbol"), "a.py", 1, 2)
    )


def test_selector_and_limits_validate_boundaries() -> None:
    with pytest.raises(ModelValidationError, match="required"):
        SymbolSelector("")
    with pytest.raises(ModelValidationError, match="negative"):
        SymbolSelector("name", line=-1)
    assert ContextLimits().candidate_limit == DEFAULT_SYMBOL_CANDIDATE_LIMIT
    assert ImpactLimits().candidate_limit == DEFAULT_SYMBOL_CANDIDATE_LIMIT
    assert CorrelationLimits().candidate_limit == DEFAULT_SYMBOL_CANDIDATE_LIMIT
    ContextLimits(call_depth=0)
    with pytest.raises(ModelValidationError, match="call_depth"):
        ContextLimits(call_depth=11)
    with pytest.raises(ModelValidationError, match="max_depth"):
        ImpactLimits(max_depth=0)
    with pytest.raises(ModelValidationError, match="candidate_limit"):
        ImpactLimits(candidate_limit=101)
    with pytest.raises(ModelValidationError, match="max_results"):
        CorrelationLimits(max_results=0)


def test_timeout_and_resource_errors_propagate() -> None:
    selector = SymbolSelector("symbol")

    def timeout(*args: object) -> Never:
        del args
        raise QueryTimeoutError("timeout")

    def resource(*args: object) -> Never:
        del args
        raise QueryResourceLimitError("memory")

    with pytest.raises(QueryTimeoutError):
        project_context(timeout, selector, ContextLimits())
    with pytest.raises(QueryResourceLimitError):
        project_impact(resource, selector, ImpactDirection.DOWNSTREAM, ImpactLimits())


def test_entity_groups_and_paths_are_immutable_and_validated() -> None:
    first = entity("a")
    second = entity("b")
    group = RelationshipGroup("CALLS", RelationshipDirection.OUTGOING, (second,))
    assert group.entities == (second,)
    path = TraversalPath((first, second), ("CALLS",))
    assert path.depth == 1
    with pytest.raises(ModelValidationError, match="align"):
        TraversalPath((first, second), ())


class StubWorkers:
    def __init__(self, *, truncate_bytes: bool = False) -> None:
        self.truncate_bytes = truncate_bytes
        self.calls: list[QueryWorkerRequest] = []

    def execute(self, request: QueryWorkerRequest) -> QueryWorkerResult:
        self.calls.append(request)
        if self.truncate_bytes:
            return QueryWorkerResult(
                request.request_id,
                (),
                0,
                True,
                TruncationReason.BYTES,
            )
        return QueryWorkerResult(request.request_id, (), 0)


class StubWorkspace:
    def __init__(self, workers: StubWorkers) -> None:
        self.default_query_limits = QueryLimits(5.0, 1024, 100, 1024)
        self._workers = workers
        self._counter = 0

    def _next_request_id(self) -> str:
        self._counter += 1
        return f"request-{self._counter}"


def project_snapshot() -> ProjectSnapshot:
    project = ProjectId("alpha")
    snapshot = SnapshotId("s1")
    return ProjectSnapshot(
        ProjectMetadata(project, "Alpha"),
        snapshot,
        SnapshotLocator(project, snapshot, "projects/alpha/s1"),
        AnalysisVersion("0.1.0"),
        True,
    )


def test_operation_deadline_expiry_branch(monkeypatch: pytest.MonkeyPatch) -> None:
    moments = iter((100.0, 106.0))
    monkeypatch.setattr(
        "vvaharness.context_graph_sdk.code_graph.time.monotonic", lambda: next(moments)
    )
    workspace = StubWorkspace(StubWorkers())
    graph = CodeGraph(cast(Workspace, workspace), ProjectId("alpha"))
    execute = graph._structured_executor(project_snapshot())
    with pytest.raises(QueryTimeoutError, match="operation"):
        execute("RETURN 1", {}, 1)
    assert workspace._workers.calls == []


def test_operation_bytes_truncation_branch() -> None:
    workspace = StubWorkspace(StubWorkers(truncate_bytes=True))
    graph = CodeGraph(cast(Workspace, workspace), ProjectId("alpha"))
    execute = graph._structured_executor(project_snapshot())
    with pytest.raises(StructuredQueryLimitError, match="bytes"):
        execute("RETURN 1", {}, 1)


def test_operation_row_truncation_branch() -> None:
    workers = StubWorkers()
    workspace = StubWorkspace(workers)
    graph = CodeGraph(cast(Workspace, workspace), ProjectId("alpha"))
    execute = graph._structured_executor(project_snapshot())
    workers.execute = lambda request: QueryWorkerResult(
        request.request_id, (), 0, True, TruncationReason.ROWS
    )
    with pytest.raises(StructuredQueryLimitError, match="rows"):
        execute("RETURN 1", {}, 1)
