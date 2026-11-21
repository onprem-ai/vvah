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

from vvaharness.context_graph_sdk import ProjectId, SnapshotId, SnapshotLocator
from vvaharness.context_graph_sdk.workspace import SnapshotLeaseRegistry


def locator(snapshot: str) -> SnapshotLocator:
    return SnapshotLocator(ProjectId("alpha"), SnapshotId(snapshot), f"projects/alpha/{snapshot}")


def test_snapshot_lease_counts_and_idempotent_release() -> None:
    registry = SnapshotLeaseRegistry()
    target = locator("s1")
    lease_context = registry.acquire(target)
    lease = lease_context.__enter__()
    assert registry.active_count(target) == 1
    lease.release()
    lease.release()
    assert registry.active_count(target) == 0
    registry.close()
