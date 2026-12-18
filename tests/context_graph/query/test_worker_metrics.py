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

import os
import subprocess
from pathlib import Path
from typing import Never, cast

import pytest
from pytest import MonkeyPatch

from vvaharness.context_graph_sdk import (
    ProjectId,
    QueryCancelledError,
    SnapshotId,
    SnapshotLifecycleError,
    SnapshotLocator,
    Workspace,
    freeze_properties,
)
from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory
from vvaharness.context_graph_sdk.query import (
    QueryLimits,
    QueryWorkerRequest,
    QueryWorkerResult,
    WorkerPoolLimits,
)
from vvaharness.context_graph_sdk.query import worker as worker_module
from vvaharness.context_graph_sdk.query.worker import (
    SpawnQueryWorkerManager,
    _fd_count,
    _rss_bytes,
    _thread_count,
)


def test_process_metrics_use_available_platform_sources() -> None:
    import os

    assert (_rss_bytes(os.getpid()) or 0) > 0
    assert _thread_count(os.getpid()) >= 1
    assert _fd_count(os.getpid()) >= 1


@pytest.mark.skipif(os.name == "nt", reason="Windows reads the memory from the process API")
def test_rss_reads_a_status_file_whose_process_name_is_not_utf8(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    status = tmp_path / "status"
    status.write_bytes(b"Name:\tw\xff\nVmRSS:\t    1234 kB\n")
    monkeypatch.setattr(worker_module, "Path", lambda _path: status)
    assert _rss_bytes(1) == 1234 * 1024


@pytest.mark.skipif(os.name == "nt", reason="POSIX signal semantics")
def test_terminated_worker_exits_through_the_jvm(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    (repository / "app.py").write_text("def main():\n    return 1\n")
    with Workspace(tmp_path / "workspace", ArcadeDBBackendFactory()) as workspace:
        workspace.analyze(repository, "app").cypher("MATCH (n) RETURN count(n) AS n")
        process = cast(SpawnQueryWorkerManager, workspace._workers)._process
        assert process is not None
        process.terminate()
        # 128 + SIGTERM: the JVM's shutdown hooks ended the worker, not a native crash
        assert process.wait(10) == 143


def test_unexpected_worker_exit_verifies_snapshot_before_worker_error(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    manager = SpawnQueryWorkerManager(WorkerPoolLimits(1))
    locator = SnapshotLocator(ProjectId("alpha"), SnapshotId("s1"), str(tmp_path))
    manager.authorize(locator.database_path, "expected", 1, 0)
    request = QueryWorkerRequest(
        "crash", locator, "RETURN 1", freeze_properties(), QueryLimits(1.0, 1024, 1, 1024)
    )

    class ExitedProcess:
        returncode = 17

        def poll(self) -> int:
            return 17

    class WaitingConnection:
        def send_bytes(self, frame: bytes) -> None:
            del frame

        def poll(self, timeout: float) -> bool:
            del timeout
            return False

    manager._process = cast(subprocess.Popen[bytes], ExitedProcess())
    manager._connection = cast(object, WaitingConnection())  # type: ignore[assignment]
    monkeypatch.setattr(manager, "_close_worker", lambda: None)
    verified: list[str] = []

    def fail_verification(candidate: QueryWorkerRequest) -> None:
        verified.append(candidate.request_id)
        raise SnapshotLifecycleError("verification failed")

    monkeypatch.setattr(manager, "_verify_after_kill", fail_verification)
    with pytest.raises(SnapshotLifecycleError, match="verification failed"):
        manager._exchange(request)
    assert verified == ["crash"]


def test_cancelled_request_retains_deadline_backstop(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    manager = SpawnQueryWorkerManager(WorkerPoolLimits(1))
    locator = SnapshotLocator(ProjectId("alpha"), SnapshotId("s1"), str(tmp_path))
    request = QueryWorkerRequest(
        "cancelled",
        locator,
        "RETURN 1",
        freeze_properties(),
        QueryLimits(0.01, 1024, 1, 1024),
    )

    class RunningProcess:
        pid = 1
        returncode = None

        def poll(self) -> None:
            return None

    class WaitingConnection:
        def send_bytes(self, frame: bytes) -> None:
            del frame

        def poll(self, timeout: float) -> bool:
            del timeout
            return False

    manager._process = cast(subprocess.Popen[bytes], RunningProcess())
    manager._connection = cast(object, WaitingConnection())  # type: ignore[assignment]
    manager._cancelled_requests.add("cancelled")
    terminated: list[bool] = []
    verified: list[str] = []
    monkeypatch.setattr(manager, "_terminate_worker", lambda: terminated.append(True))

    def verify(candidate: QueryWorkerRequest) -> None:
        verified.append(candidate.request_id)

    monkeypatch.setattr(manager, "_verify_after_kill", verify)

    with pytest.raises(QueryCancelledError, match="exceeded deadline"):
        manager._exchange(request)
    assert terminated == [True]
    assert verified == ["cancelled"]


def test_execute_clears_late_cancellation_marker(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    manager = SpawnQueryWorkerManager(WorkerPoolLimits(1))
    locator = SnapshotLocator(ProjectId("alpha"), SnapshotId("s1"), str(tmp_path))
    manager.authorize(locator.database_path, "expected")
    request = QueryWorkerRequest(
        "late-cancel",
        locator,
        "RETURN 1",
        freeze_properties(),
        QueryLimits(1.0, 1024, 1, 1024),
    )
    monkeypatch.setattr(manager, "_ensure_worker", lambda: None)

    def exchange(candidate: QueryWorkerRequest) -> QueryWorkerResult:
        manager._cancelled_requests.add(candidate.request_id)
        return QueryWorkerResult(candidate.request_id, (), 2)

    monkeypatch.setattr(manager, "_exchange", exchange)
    manager.execute(request)
    assert "late-cancel" not in manager._cancelled_requests


def test_process_metrics_fail_safe_when_platform_tools_are_missing(
    monkeypatch: MonkeyPatch,
) -> None:
    def unavailable(*args: object, **kwargs: object) -> Never:
        del args, kwargs
        raise FileNotFoundError

    def unavailable_path(path: Path) -> bool:
        del path
        return False

    monkeypatch.setattr(Path, "exists", unavailable_path)
    monkeypatch.setattr(Path, "is_dir", unavailable_path)
    monkeypatch.setattr(subprocess, "run", unavailable)
    assert _rss_bytes(999_999) is None
    assert _thread_count(999_999) == 0
    assert _fd_count(999_999) == 0
