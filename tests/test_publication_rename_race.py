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

"""Publication rename must survive a transient Windows file lock,
but must never retry a real, non-transient error."""
from __future__ import annotations

import os
import tempfile
import threading
import time
import types
from pathlib import Path

import pytest

from vvaharness.context_graph_sdk.api import (
    _PUBLISH_RETRY_TIMEOUT_SECONDS,
    _replace_with_windows_lock_retry,
)


def _make_candidate_with_locked_file() -> tuple[Path, Path, Path]:
    root = Path(tempfile.mkdtemp())
    candidate = root / "candidate"
    final = root / "final"
    candidate.mkdir()
    locked_file = candidate / "graph.db"
    locked_file.write_bytes(b"fake graph data")
    return candidate, final, locked_file


@pytest.mark.skipif(os.name != "nt", reason="Windows-specific lock-retry behavior")
def test_transient_lock_retries_and_succeeds() -> None:
    candidate, final, locked_file = _make_candidate_with_locked_file()
    opened = threading.Event()
    release = threading.Event()

    def hold_lock() -> None:
        handle = open(locked_file, "r+b")
        opened.set()
        release.wait(2.0)
        handle.close()

    holder = threading.Thread(target=hold_lock)
    holder.start()
    opened.wait(2.0)
    try:
        # Release the lock well inside the retry window, from another thread,
        # while the replace call below is actively retrying.
        threading.Timer(0.2, release.set).start()
        _replace_with_windows_lock_retry(candidate, final)
    finally:
        holder.join(timeout=2.0)

    assert final.exists()
    assert not candidate.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows-specific lock-retry behavior")
def test_lock_held_past_timeout_eventually_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("vvaharness.context_graph_sdk.api._PUBLISH_RETRY_TIMEOUT_SECONDS", 0.15)
    candidate, final, locked_file = _make_candidate_with_locked_file()
    opened = threading.Event()
    release = threading.Event()

    def hold_lock() -> None:
        handle = open(locked_file, "r+b")
        opened.set()
        release.wait(2.0)
        handle.close()

    holder = threading.Thread(target=hold_lock)
    holder.start()
    opened.wait(2.0)
    try:
        with pytest.raises(PermissionError):
            _replace_with_windows_lock_retry(candidate, final)
    finally:
        release.set()
        holder.join(timeout=2.0)

    assert candidate.exists()
    assert not final.exists()


def test_non_lock_error_is_never_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[Path, Path]] = []

    def fake_replace(source: Path, destination: Path) -> None:
        calls.append((source, destination))
        error = OSError("path not found")
        error.winerror = 3  # ERROR_PATH_NOT_FOUND -- not in the transient-lock set
        raise error

    # Stub the module's own `os`: patching os.name globally makes every Path a WindowsPath on POSIX
    monkeypatch.setattr("vvaharness.context_graph_sdk.api.os",
                        types.SimpleNamespace(name="nt", replace=fake_replace))

    with pytest.raises(OSError):
        _replace_with_windows_lock_retry(Path("source"), Path("dest"))

    assert len(calls) == 1  # no retry loop iteration for a non-lock error


def test_timeout_constant_is_bounded() -> None:
    assert 0 < _PUBLISH_RETRY_TIMEOUT_SECONDS <= 15.0  # guards a runaway value, not tuning
