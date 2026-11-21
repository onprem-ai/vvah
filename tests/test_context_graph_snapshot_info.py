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
"""SnapshotInfo is the sidecar the publisher wrote, read back through Workspace and CodeGraph."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from vvaharness.context_graph_sdk import SnapshotInfo, Workspace
from vvaharness.context_graph_sdk.code_graph import CodeGraph
from vvaharness.context_graph_sdk.errors import SnapshotLifecycleError
from vvaharness.context_graph_sdk.identity import ProjectId


class _Lease:
    def __init__(self) -> None:
        self.released = False

    def release(self) -> None:
        self.released = True


def _workspace_over(database_path: Path, lease: _Lease) -> Workspace:
    """A Workspace whose accepted snapshot resolves to *database_path*, bypassing the backend."""
    ws = object.__new__(Workspace)
    snapshot = SimpleNamespace(locator=SimpleNamespace(database_path=str(database_path)))
    ws._resolve_with_lease = lambda _project_id: (snapshot, lease)  # type: ignore[method-assign]
    return ws


def test_info_is_the_sidecar_the_publisher_wrote(tmp_path: Path) -> None:
    (tmp_path / ".context-graph-sdk-fingerprint").write_text(json.dumps(
        {"fingerprint": "ab" * 32, "nodeCount": 78, "edgeCount": 102}))
    lease = _Lease()
    ws = _workspace_over(tmp_path, lease)

    got = ws.snapshot_info("proj")

    assert got == SnapshotInfo(fingerprint="ab" * 32, node_count=78, edge_count=102)
    assert lease.released


def test_code_graph_info_delegates_to_its_workspace(tmp_path: Path) -> None:
    (tmp_path / ".context-graph-sdk-fingerprint").write_text(json.dumps(
        {"fingerprint": "cd" * 32, "nodeCount": 3, "edgeCount": 3}))
    ws = _workspace_over(tmp_path, _Lease())

    assert CodeGraph(ws, ProjectId("proj")).info().node_count == 3


def test_a_missing_or_malformed_sidecar_is_a_lifecycle_error(tmp_path: Path) -> None:
    lease = _Lease()
    ws = _workspace_over(tmp_path, lease)

    with pytest.raises(SnapshotLifecycleError):
        ws.snapshot_info("proj")
    assert lease.released

    (tmp_path / ".context-graph-sdk-fingerprint").write_text('{"fingerprint": 1}')
    with pytest.raises(SnapshotLifecycleError):
        ws.snapshot_info("proj")
