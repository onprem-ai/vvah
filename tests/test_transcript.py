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

"""Transcript creation and append permission regressions."""
import json
import os
import stat

import pytest

from vvaharness.backends.harness.transcript import Transcript, open_transcript


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permissions")
def test_transcript_creates_private_directory_and_file(tmp_path, monkeypatch):
    root = tmp_path / "transcripts"
    monkeypatch.setenv("VVAHARNESS_TRANSCRIPT_DIR", str(root))
    previous = os.umask(0)
    try:
        transcript = open_transcript(tag="permissions", model="offline")
        assert transcript is not None
        transcript.add("synthetic message")
        transcript.close()
    finally:
        os.umask(previous)
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    assert stat.S_IMODE(transcript.path.stat().st_mode) == 0o600
    rows = [json.loads(line) for line in transcript.path.read_text(encoding="utf-8").splitlines()]
    assert rows[0]["kind"] == "transcript_open"
    assert rows[-1]["kind"] == "transcript_close"
    assert rows[-1]["messages"] == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permissions")
def test_transcript_append_preserves_existing_mode(tmp_path):
    path = tmp_path / "existing.jsonl"
    path.write_text('{}\n', encoding="utf-8")
    path.chmod(0o640)
    previous = os.umask(0)
    try:
        transcript = Transcript(path, meta={"model": "offline"})
        transcript.close()
    finally:
        os.umask(previous)
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert len(path.read_text(encoding="utf-8").splitlines()) == 3
