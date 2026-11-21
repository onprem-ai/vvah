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

import errno
import subprocess
import sys
from pathlib import Path

import pytest

import vvaharness.context_graph_sdk.workspace.locking as workspace_locking
from vvaharness.context_graph_sdk.workspace.locking import WorkspaceFileLock


def test_workspace_file_lock_is_exclusive_and_reusable(tmp_path: Path) -> None:
    lock_path = tmp_path / ".workspace.lock"
    first = WorkspaceFileLock(lock_path)
    try:
        with pytest.raises(BlockingIOError):
            WorkspaceFileLock(lock_path)
    finally:
        first.release()

    reopened = WorkspaceFileLock(lock_path)
    reopened.release()
    reopened.release()


@pytest.mark.parametrize("contention_errno", (errno.EACCES, errno.EAGAIN))
def test_posix_lock_normalizes_contention(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    contention_errno: int,
) -> None:
    class ContendedPosixLocking:
        LOCK_EX = 1
        LOCK_NB = 2
        LOCK_UN = 4

        def flock(self, file_descriptor: object, operation: int) -> None:
            del file_descriptor, operation
            raise OSError(contention_errno, "lock violation")

    contended_posix_locking = ContendedPosixLocking()
    monkeypatch.setattr(workspace_locking, "_load_posix_locking", lambda: contended_posix_locking)

    with (
        (tmp_path / ".workspace.lock").open("a+b") as lock_file,
        pytest.raises(BlockingIOError) as raised,
    ):
        workspace_locking._acquire_posix_lock(lock_file)
    assert raised.value.errno == errno.EWOULDBLOCK


def test_release_failure_closes_file_and_releases_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / ".workspace.lock"
    lock = WorkspaceFileLock(lock_path)

    def fail_release(lock_file: object) -> None:
        del lock_file
        raise OSError("injected unlock failure")

    release_file_lock = workspace_locking._release_file_lock
    monkeypatch.setattr(workspace_locking, "_release_file_lock", fail_release)
    with pytest.raises(OSError, match="injected"):
        lock.release()
    assert lock._file.closed
    lock.release()

    monkeypatch.setattr(workspace_locking, "_release_file_lock", release_file_lock)
    reopened = WorkspaceFileLock(lock_path)
    reopened.release()


def test_package_import_does_not_require_fcntl() -> None:
    code = "import sys; sys.modules['fcntl'] = None; import vvaharness.context_graph_sdk"
    subprocess.run([sys.executable, "-c", code], check=True)


def test_windows_lock_uses_one_initialized_byte(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[int, int, int, int]] = []

    class FakeWindowsLocking:
        LK_NBLCK = 1
        LK_UNLCK = 2

        def locking(self, file_descriptor: int, mode: int, byte_count: int) -> None:
            calls.append((file_descriptor, mode, byte_count, lock_file.tell()))

    fake_windows_locking = FakeWindowsLocking()
    monkeypatch.setattr(workspace_locking, "_load_windows_locking", lambda: fake_windows_locking)

    with (tmp_path / ".workspace.lock").open("a+b") as lock_file:
        workspace_locking._acquire_windows_lock(lock_file)
        workspace_locking._release_windows_lock(lock_file)
        lock_file.seek(0)
        assert lock_file.read() == b"\0"

    assert [(mode, byte_count, position) for _, mode, byte_count, position in calls] == [
        (1, 1, 0),
        (2, 1, 0),
    ]


def test_windows_lock_normalizes_contention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class ContendedWindowsLocking:
        LK_NBLCK = 1
        LK_UNLCK = 2

        def locking(self, file_descriptor: int, mode: int, byte_count: int) -> None:
            del file_descriptor, mode, byte_count
            raise OSError(errno.EACCES, "lock violation")

    contended_windows_locking = ContendedWindowsLocking()
    monkeypatch.setattr(
        workspace_locking, "_load_windows_locking", lambda: contended_windows_locking
    )

    with (
        (tmp_path / ".workspace.lock").open("a+b") as lock_file,
        pytest.raises(BlockingIOError),
    ):
        workspace_locking._acquire_windows_lock(lock_file)
