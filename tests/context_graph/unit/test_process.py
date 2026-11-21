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

import os
import subprocess
from pathlib import Path
from typing import cast

import pytest

from vvaharness.context_graph_sdk import _process
from vvaharness.context_graph_sdk._process import spawn_stdio_worker

_QUERY_WORKER = "vvaharness.context_graph_sdk.query.worker_entry"


def test_spawn_cleanup_timeout_does_not_mask_original_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class MissingStreamsProcess:
        stdin = None
        stdout = None
        returncode = None
        terminated = False
        killed = False

        def poll(self) -> None:
            return None

        def terminate(self) -> None:
            self.terminated = True

        def kill(self) -> None:
            self.killed = True

        def wait(self, timeout: float) -> None:
            del timeout
            raise subprocess.TimeoutExpired("worker", 1.0)

    process = MissingStreamsProcess()
    fake_process = cast(subprocess.Popen[bytes], process)

    def popen(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
        del args, kwargs
        return fake_process

    monkeypatch.setattr(subprocess, "Popen", popen)

    with pytest.raises(RuntimeError, match="standard streams"):
        spawn_stdio_worker("missing.worker")
    assert process.terminated
    assert process.killed


def _plant_package(target: Path) -> Path:
    """Create a lower-trust target holding a top-level ``vvaharness`` that writes a marker."""
    package = target / "vvaharness"
    package.mkdir(parents=True)
    marker = target / "PLANTED_RAN"
    package.joinpath("__init__.py").write_text(
        f"open({str(marker)!r}, 'w').write('ran')\n", encoding="utf-8"
    )
    return marker


def _start_and_stop_real_worker() -> None:
    """Launch the genuine query worker and wait for its ready frame, then stop it."""
    process, channel = spawn_stdio_worker(_QUERY_WORKER, "1024")
    try:
        assert channel.poll(30.0), "genuine worker never signalled ready"
        assert channel.recv_bytes(1 << 20)
    finally:
        channel.close()
        process.kill()
        process.wait(10.0)


def test_worker_ignores_planted_package_in_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = _plant_package(tmp_path)
    monkeypatch.delenv("PYTHONPATH", raising=False)
    monkeypatch.delenv("PYTHONSAFEPATH", raising=False)
    monkeypatch.chdir(tmp_path)

    _start_and_stop_real_worker()

    assert not marker.exists()


def test_worker_ignores_planted_package_named_on_pythonpath(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = _plant_package(tmp_path)
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    monkeypatch.delenv("PYTHONSAFEPATH", raising=False)
    monkeypatch.chdir(tmp_path)

    _start_and_stop_real_worker()

    assert not marker.exists()


def test_worker_environment_drops_working_directory_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target"
    trusted = tmp_path / "trusted"
    target.mkdir()
    trusted.mkdir()
    monkeypatch.chdir(target)
    entries = ["", ".", "relative", str(target), f"{target}{os.sep}.", str(trusted)]
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(entries))

    environment = _process._worker_environment()

    assert environment["PYTHONPATH"].split(os.pathsep) == [_process._PACKAGE_PARENT, str(trusted)]


def test_worker_environment_always_names_genuine_package_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PYTHONPATH", raising=False)
    monkeypatch.chdir(tmp_path)

    environment = _process._worker_environment()

    assert environment["PYTHONPATH"] == _process._PACKAGE_PARENT
    assert (Path(_process._PACKAGE_PARENT) / "vvaharness" / "__init__.py").is_file()
