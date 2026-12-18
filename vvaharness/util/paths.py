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

"""One containment rule: resolve every symlink and `..`, refuse what lands outside, case as the filesystem decides."""
from __future__ import annotations

import os
import re
from pathlib import Path

_TOOL_ARG_TRIMMED_EDGES = re.compile(r"^[\s\ufeff]+|[\s\ufeff]+$")
_TOOL_ARG_HOME_PREFIXES = ("~/", "~\\")


def resolve_within_root(
    root: Path, raw: object, *, follow_final_link: bool = False,
) -> Path | None:
    """A tool's path argument *raw* resolved inside *root*, or None (escape, ``~``, bad input, unflagged final symlink)."""
    if not isinstance(raw, str):
        return None
    text = _TOOL_ARG_TRIMMED_EDGES.sub("", raw)
    if not text or text == "~" or text.startswith(_TOOL_ARG_HOME_PREFIXES):
        return None
    try:
        candidate = Path(text) if os.path.isabs(text) else (root / text)
        if not follow_final_link and candidate.is_symlink():
            return None
        target = candidate.resolve()
        target.relative_to(root)
    except (OSError, RuntimeError, ValueError):
        return None
    return target


def within_repo(root: str | Path, path: str | Path) -> Path | None:
    """*path*'s real location re-rooted on *root*'s real path, or None when it resolves outside."""
    raw = Path(path)
    real_root = _real(Path(root))
    real = _real(raw if raw.is_absolute() else Path(root) / raw)
    if real_root is None or real is None:
        return None
    anchor = _root_ancestor(real, real_root)
    return None if anchor is None else real_root / real.relative_to(anchor)


def _real(path: Path) -> Path | None:
    """*path* with every symlink and ``..`` resolved, or None when it cannot be."""
    try:
        return path.resolve()
    except (OSError, RuntimeError, ValueError):
        return None


def _root_ancestor(real: Path, real_root: Path) -> Path | None:
    """The spelling of *real_root* among *real* and its parents, by name first, else on disk."""
    if real.is_relative_to(real_root):
        return real_root
    root_stat = _stat(real_root)
    if root_stat is None:
        return None
    return next((p for p in (real, *real.parents)
                 if (st := _stat(p)) is not None and os.path.samestat(st, root_stat)), None)


def _stat(path: Path) -> os.stat_result | None:
    """*path*'s stat, or None when it cannot be read."""
    try:
        return path.stat()
    except (OSError, ValueError):
        return None
