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

"""S8's repo file-line reader: regular files only, ast-true line splits, one read per version."""
from __future__ import annotations

import os

import pytest

from vvaharness.pipeline.stages.s8 import facts as _facts_mod


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_a_fifo_yields_no_lines_instead_of_blocking(tmp_path):
    os.mkfifo(tmp_path / "pipe.py")
    assert _facts_mod._file_lines(tmp_path, "pipe.py") == []


def test_file_lines_agree_with_ast_line_numbers(tmp_path):
    """split_lines, not str.splitlines(): a form feed inside a line must not
    shift every cited/decorator/comment read below it by one."""
    (tmp_path / "mod.py").write_text("a = 1\x0cb = 2\nsecond = True\n",
                                     encoding="utf-8")
    assert _facts_mod._file_lines(tmp_path, "mod.py") == [
        "a = 1\x0cb = 2", "second = True"]


def test_repeat_reads_of_one_file_share_one_disk_read(tmp_path):
    (tmp_path / "mod.py").write_text("@dec\ndef h():\n    pass\n",
                                     encoding="utf-8")
    _facts_mod._lines_cached.cache_clear()
    for _ in range(3):
        _facts_mod._file_lines(tmp_path, "mod.py")
    info = _facts_mod._lines_cached.cache_info()
    assert info.misses == 1 and info.hits == 2


def test_an_edited_file_is_reread_not_served_stale(tmp_path):
    p = tmp_path / "mod.py"
    p.write_text("old = 1\n", encoding="utf-8")
    _facts_mod._lines_cached.cache_clear()
    assert _facts_mod._file_lines(tmp_path, "mod.py") == ["old = 1"]
    p.write_text("new = 2\n", encoding="utf-8")
    os.utime(p, ns=(0, p.stat().st_mtime_ns + 1_000_000_000))
    assert _facts_mod._file_lines(tmp_path, "mod.py") == ["new = 2"]


