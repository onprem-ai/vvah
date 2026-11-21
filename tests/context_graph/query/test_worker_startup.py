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
import time
from pathlib import Path

import pytest
from pytest import MonkeyPatch

from vvaharness.context_graph_sdk import (
    ProjectId,
    QueryTimeoutError,
    QueryWorkerError,
    SnapshotId,
    SnapshotLocator,
    freeze_properties,
)
from vvaharness.context_graph_sdk.backends import arcadedb
from vvaharness.context_graph_sdk.query import (
    QueryLimits,
    QueryWorkerRequest,
    QueryWorkerResult,
    WorkerPoolLimits,
)
from vvaharness.context_graph_sdk.query.protocol import decode_request, encode_ready, encode_result
from vvaharness.context_graph_sdk.query.worker import SpawnQueryWorkerManager, run_worker_loop

_STARTUP_SECONDS = 0.3


class _Process:
    """A live worker process; its pid is this test's, so memory sampling succeeds."""

    pid = os.getpid()
    returncode: int | None = None

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.returncode = -15

    def kill(self) -> None:
        self.returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        del timeout
        return self.returncode or 0


class _Channel:
    """A worker that sends *first_frame* after *startup* seconds, then answers each query."""

    def __init__(self, first_frame: bytes | None, startup: float = 0.0) -> None:
        self._first_frame = first_frame
        self._first_at = time.monotonic() + startup
        self._started = False
        self._pending: bytes | None = None

    def poll(self, timeout: float) -> bool:
        if self._started:
            return self._pending is not None
        if self._first_frame is None:
            time.sleep(timeout)
            return False
        time.sleep(min(timeout, max(0.0, self._first_at - time.monotonic())))
        return time.monotonic() >= self._first_at

    def recv_bytes(self, maximum: int) -> bytes:
        del maximum
        if not self._started:
            self._started = True
            assert self._first_frame is not None
            return self._first_frame
        frame, self._pending = self._pending, None
        assert frame is not None
        return frame

    def send_bytes(self, frame: bytes) -> None:
        request = decode_request(frame)
        self._pending = encode_result(QueryWorkerResult(request.request_id, (), 2))

    def close_request(self) -> None:
        pass

    def close(self) -> None:
        pass


def _manager(
    monkeypatch: MonkeyPatch, channel: _Channel, startup_timeout: float = 60.0
) -> SpawnQueryWorkerManager:
    monkeypatch.setattr(
        "vvaharness.context_graph_sdk.query.worker.spawn_stdio_worker",
        lambda *args, **kwargs: (_Process(), channel),
    )
    return SpawnQueryWorkerManager(WorkerPoolLimits(1, startup_timeout_seconds=startup_timeout))


def _request(
    manager: SpawnQueryWorkerManager, tmp_path: Path, timeout: float
) -> QueryWorkerRequest:
    locator = SnapshotLocator(ProjectId("alpha"), SnapshotId("s1"), str(tmp_path))
    manager.authorize(locator.database_path, "fingerprint")
    limits = QueryLimits(timeout, 1 << 50, 1, 1024)
    return QueryWorkerRequest("first", locator, "RETURN 1", freeze_properties(), limits)


def test_the_first_query_deadline_does_not_pay_for_worker_startup(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    manager = _manager(monkeypatch, _Channel(encode_ready(), startup=_STARTUP_SECONDS))
    request = _request(manager, tmp_path, timeout=_STARTUP_SECONDS / 3)

    started = time.monotonic()
    result = manager.execute(request)

    assert result.request_id == "first"
    assert time.monotonic() - started >= _STARTUP_SECONDS


def test_a_startup_over_its_budget_is_a_worker_error_not_a_query_timeout(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    manager = _manager(monkeypatch, _Channel(None), startup_timeout=0.05)
    request = _request(manager, tmp_path, timeout=60.0)

    with pytest.raises(QueryWorkerError, match="did not start") as raised:
        manager.execute(request)

    assert not isinstance(raised.value, QueryTimeoutError)
    assert manager._process is None


def test_a_worker_that_cannot_start_its_engine_reports_why(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    def failing_start() -> None:
        raise RuntimeError("JVM failed to start")

    class StoppedByManager:
        def recv_bytes(self, maximum: int) -> bytes:
            raise EOFError

        def close(self) -> None:
            pass

    sent: list[bytes] = []

    class Responses:
        def send_bytes(self, payload: bytes) -> None:
            sent.append(payload)

        def close(self) -> None:
            pass

    monkeypatch.setattr(arcadedb, "start_engine", failing_start)
    run_worker_loop(StoppedByManager(), Responses(), 1024)
    assert len(sent) == 1

    manager = _manager(monkeypatch, _Channel(sent[0]))
    with pytest.raises(
        QueryWorkerError, match="failed to start: RuntimeError: JVM failed to start"
    ):
        manager.execute(_request(manager, tmp_path, timeout=60.0))
