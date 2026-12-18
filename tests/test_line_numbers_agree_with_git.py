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

"""Cited line numbers must count only "\\n" breaks, the way git and every editor do."""

from __future__ import annotations

from pathlib import Path

import pytest

from vvaharness.backends.harness.deepagents.options.filesystem import _ScopedReadBackend
from vvaharness.backends.llm import tools as lt
from vvaharness.pipeline.stages.s4_deepdive import _load_files_full

_EXTRA_BREAKS = ["\f", "\v", "\x1c", "\x85", "\u2028", "\u2029"]


def _write(root: Path, sep: str) -> Path:
    path = root / "app.py"
    path.write_text(f"line1\nline2 has {sep} inside\nline3\nTARGET = 1\n", encoding="utf-8")
    return path


@pytest.mark.parametrize("sep", _EXTRA_BREAKS)
def test_s4_numbered_source_counts_only_newlines(tmp_path, sep):
    _write(tmp_path, sep)
    text = _load_files_full(["app.py"], tmp_path)
    assert "    4| TARGET = 1" in text


@pytest.mark.parametrize("sep", _EXTRA_BREAKS)
def test_read_tool_counts_only_newlines(tmp_path, sep):
    _write(tmp_path, sep)
    assert "4\tTARGET = 1" in lt._read(tmp_path, "app.py")


@pytest.mark.parametrize("sep", _EXTRA_BREAKS)
def test_grep_tool_counts_only_newlines(tmp_path, sep):
    _write(tmp_path, sep)
    assert "app.py:4:TARGET = 1" in lt._grep(tmp_path, "TARGET")


@pytest.mark.parametrize("sep", _EXTRA_BREAKS)
def test_deepagents_read_window_counts_only_newlines(tmp_path, sep):
    _write(tmp_path, sep)
    result = _ScopedReadBackend(root_dir=tmp_path, virtual_mode=True).read("/app.py", 3, 1)
    assert result.error is None
    assert result.start_line == 4
    assert result.total_lines == 4
    assert result.file_data["content"].startswith("TARGET = 1")


def test_deepagents_read_without_extra_breaks_is_unchanged(tmp_path):
    (tmp_path / "app.py").write_text("a\r\nb\r\nc\n", encoding="utf-8")
    result = _ScopedReadBackend(root_dir=tmp_path, virtual_mode=True).read("/app.py", 1, 1)
    assert (result.start_line, result.total_lines, result.file_data["content"]) == (2, 3, "b\n")
