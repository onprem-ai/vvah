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

"""Per-repo advisory run lock that gc and contained commands take."""

from __future__ import annotations

import pytest

from vvaharness.orchestrator import store


@pytest.fixture(autouse=True)
def _isolate_state(monkeypatch, tmp_path):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")


# ── store.run_lock ────────────────────────────────────────────────────────────

def test_run_lock_refuses_second_holder_then_reacquires_after_release():
    """A second acquire on the same repo_id, while the first fd is still open,
    must NOT block and must yield False; after release, it succeeds again."""
    with store.run_lock("abc123") as first:
        assert first is True
        with store.run_lock("abc123") as second:
            assert second is False
    with store.run_lock("abc123") as again:
        assert again is True


def test_run_lock_is_scoped_per_repo_id():
    with store.run_lock("target-a") as a, store.run_lock("target-b") as b:
        assert a is True and b is True


def test_run_lock_file_lives_under_the_state_dir(tmp_path):
    with store.run_lock("abc123") as held:
        assert held is True
        assert (tmp_path / "state" / "locks" / "abc123.lock").is_file()


def test_run_lock_is_released_when_the_body_raises():
    """The lock must not outlive a crashed scan: `with` covers every exit path."""
    with pytest.raises(RuntimeError):
        with store.run_lock("abc123") as held:
            assert held is True
            raise RuntimeError("stage blew up")
    with store.run_lock("abc123") as again:
        assert again is True
