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

from pathlib import Path

import pytest

from vvaharness.context_graph_sdk import (
    GraphEdge,
    GraphNode,
    ProjectId,
    SnapshotId,
    SnapshotLocator,
    freeze_properties,
)
from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory


def locator(tmp_path: Path, name: str = "db") -> SnapshotLocator:
    return SnapshotLocator(ProjectId("alpha"), SnapshotId("s1"), str(tmp_path / name))


def test_adapter_import_does_not_start_jvm() -> None:
    import subprocess
    import sys

    code = (
        "import jpype; import vvaharness.context_graph_sdk; "
        "import vvaharness.context_graph_sdk.backends.arcadedb; "
        "print(jpype.isJVMStarted())"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    assert result.stdout.strip() == "False"


def test_project_round_trip_transaction_and_readonly_query(tmp_path: Path) -> None:
    factory = ArcadeDBBackendFactory()
    target = locator(tmp_path)
    backend = factory.create_project(target)
    project = ProjectId("alpha")
    source = GraphNode(
        project,
        "source",
        ("PluginFinding", "Security"),
        freeze_properties({"line": 7, "score": 0.5}),
    )
    destination = GraphNode(project, "target", ("Symbol",), freeze_properties({"name": "handler"}))
    edge = GraphEdge(
        project,
        source.id,
        "FLAGGED_BY",
        destination.id,
        properties=freeze_properties({"provider": "scanner"}),
    )
    with backend.begin_write() as transaction:
        transaction.write_nodes((source, destination))
        transaction.write_edges((edge,))
        transaction.commit()

    result = tuple(
        backend.query_readonly(
            "MATCH (a:PluginFinding)-[r:FLAGGED_BY]->(b:Symbol) "
            "RETURN a.line AS line,a.score AS score,r.provider AS provider,b.name AS name",
            freeze_properties(),
            10,
        )
    )
    assert result[0].to_dict() == {
        "line": 7,
        "score": 0.5,
        "provider": "scanner",
        "name": "handler",
    }
    for label in ("PluginFinding", "Security"):
        matched = tuple(
            backend.query_readonly(
                f"MATCH (n:{label} {{id:$id}}) RETURN n.id AS id,"
                "labels(n) AS labels,n.labels AS canonical",
                freeze_properties({"id": source.id}),
                1,
            )
        )
        assert matched[0]["id"] == source.id
        assert matched[0]["labels"] == ("PluginFinding", "Security")
        assert matched[0]["canonical"] == ("PluginFinding", "Security")
    with backend.begin_write() as transaction:
        transaction.write_nodes((GraphNode(project, "rolled", ("Symbol",)),))
        transaction.rollback()
    assert (
        next(
            backend.query_readonly(
                "MATCH (n {localId:'rolled'}) RETURN count(n) AS n", freeze_properties(), 1
            )
        )["n"]
        == 0
    )

    with pytest.raises(Exception, match="not idempotent"):
        tuple(backend.query_readonly("CREATE (:Symbol {id:'bad'})", freeze_properties(), 1))
    backend.close()
    backend = factory.open_project(target)
    assert (
        next(
            backend.query_readonly(
                "MATCH (n:Security {id:$id}) RETURN n.id AS id",
                freeze_properties({"id": source.id}),
                1,
            )
        )["id"]
        == source.id
    )
    backend.close()
    factory.delete_project(target)
    assert not Path(target.database_path).exists()
