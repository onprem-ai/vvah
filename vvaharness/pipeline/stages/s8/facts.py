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


"""Repo file lines for the chain gates' citation checks, cached per (mtime, size)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from stat import S_ISREG

from vvaharness.util.textlines import split_lines


def _file_lines(repo_root: str | Path, file: str) -> list[str]:
    """``file``'s lines, or [] when it is unreadable or escapes the repo."""
    try:
        root = Path(repo_root).resolve()
        target = (root / file).resolve()
        target.relative_to(root)
        st = target.stat()
        if not S_ISREG(st.st_mode):
            # A FIFO would BLOCK the read, not fail it.
            return []
        return list(_lines_cached(str(target), st.st_mtime_ns, st.st_size))
    except (OSError, ValueError, RuntimeError):
        return []


# Keying on (mtime, size) re-reads an edited file, so a long-lived process never serves a stale scan
@lru_cache(maxsize=256)
def _lines_cached(path: str, mtime_ns: int, size: int) -> tuple[str, ...]:
    # split_lines, not str.splitlines(): its extra breaks (\f, U+2028) shift ast/git line numbers
    return tuple(split_lines(
        Path(path).read_text(encoding="utf-8", errors="replace")))
