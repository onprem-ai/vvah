# Copyright 2026 Visa, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from __future__ import annotations

import io
import os
import pickle
import subprocess
import threading
from pathlib import Path
from typing import cast

import pytest
from vvaharness.context_graph_sdk._process import FrameReader, FrameWriter
from vvaharness.context_graph_sdk.extractors.runtime import (
    WorkItem,
    _load_worker_message,
    run_bounded,
)
from vvaharness.context_graph_sdk.query.contracts import WorkerPoolLimits
from vvaharness.context_graph_sdk.query.worker import (
    SpawnQueryWorkerManager,
    _fd_count,
    _rss_bytes,
)


class PartialBuffer(io.BytesIO):
    """Exercise framing against streams that complete I/O in small chunks."""

    def read(self, size: int = -1) -> bytes:
        return super().read(min(size, 2) if size >= 0 else 2)

    def write(self, data: bytes | bytearray | memoryview) -> int:
        return super().write(bytes(data[:3]))


def test_framed_stream_round_trip_handles_partial_io() -> None:
    stream = PartialBuffer()
    FrameWriter(stream).send_bytes(b"bounded worker payload")
    stream.seek(0)
    assert FrameReader(stream).recv_bytes(1_024) == b"bounded worker payload"


def test_frame_reader_rejects_oversize_before_payload_read() -> None:
    stream = io.BytesIO((100).to_bytes(4, "big") + b"short")
    with pytest.raises(OSError, match="exceeds 10 byte bound"):
        FrameReader(stream).recv_bytes(10)
    assert stream.tell() == 4


def test_extraction_unpickler_rejects_unapproved_globals() -> None:
    with pytest.raises(pickle.UnpicklingError, match="unsupported extraction result type"):
        _load_worker_message(pickle.dumps(Path("untrusted")))


def test_worker_pool_reuses_processes_and_releases_reader_threads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Workers start with -P, so the helper module needs an explicit, trusted import root.
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parent))
    before = {thread.ident for thread in threading.enumerate()}
    items = [WorkItem(f"{index}.py", "python") for index in range(12)]

    successes, failures = run_bounded(
        ".",
        items,
        max_workers=2,
        worker_module="context_graph_ipc_worker",
    )

    assert failures == []
    assert [item for item, _ in successes] == items
    assert 1 <= len({result[2] for _, result in successes}) <= 2
    assert not [
        thread.name
        for thread in threading.enumerate()
        if thread.ident not in before and thread.name == "context-graph-worker-reader"
    ]


def test_cancel_terminates_only_the_captured_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    manager = SpawnQueryWorkerManager(WorkerPoolLimits(1))

    class Process:
        def poll(self) -> None:
            return None

    first = cast(subprocess.Popen[bytes], Process())
    replacement = cast(subprocess.Popen[bytes], Process())
    manager._current_request_id = "first"
    manager._process = first
    terminated: list[subprocess.Popen[bytes]] = []

    def terminate(process: subprocess.Popen[bytes]) -> None:
        terminated.append(process)
        manager._process = replacement

    monkeypatch.setattr("vvaharness.context_graph_sdk.query.worker._terminate_process", terminate)

    assert manager.cancel("first")
    assert terminated == [first]
    assert manager._process is replacement


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows process APIs")
def test_windows_worker_metrics_measure_current_process() -> None:
    assert (_rss_bytes(os.getpid()) or 0) > 0
    assert _fd_count(os.getpid()) > 0
