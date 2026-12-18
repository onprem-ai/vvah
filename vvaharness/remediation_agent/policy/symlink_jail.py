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

"""Pre-dispatch, read-only detection of symlinks escaping the scanned repo; this reports and the caller refuses."""
from __future__ import annotations

import os
from pathlib import Path
from typing import NamedTuple

#: Bounded like the post-gate's own worktree scan, so a huge tree cannot pin the pre-dispatch check
_SCAN_FILE_MAX = 20000
_SCAN_DIR_MAX = 20000

#: Skipped: vendored trees hold thousands of legitimate links (a venv's python links out of the
#: tree) and S10 never patches them. A write through one is refused at write time instead.
_SKIP_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
})


class SymlinkScan(NamedTuple):
    """The links found, and why the walk stopped short (``""`` when it covered the tree)."""

    escapes: dict[str, str]
    incomplete: str = ""


def scan_symlinks(repo: Path) -> SymlinkScan:
    """Every repo-relative link not proven to resolve inside *repo*, mapped to its target; never raises."""
    # A walk cut short proves nothing about what it did not reach: a caller must treat a
    # non-empty `incomplete` like an escape.
    repo = Path(repo)
    found: dict[str, str] = {}
    unreadable: list[OSError] = []
    files_seen = 0
    dirs_seen = 0
    try:
        root = repo.resolve()
        # followlinks=False: never descend THROUGH a link while looking for links.
        for dirpath, dirnames, filenames in os.walk(repo, onerror=unreadable.append,
                                                    followlinks=False):
            dirs_seen += 1
            if dirs_seen > _SCAN_DIR_MAX:
                return SymlinkScan(found, f"more than {_SCAN_DIR_MAX:,} directories")
            # A symlinked dir is itself a candidate; followlinks=False lists it without descending
            for name in list(dirnames):
                if name in _SKIP_DIRS:
                    dirnames.remove(name)
                    continue
                _record(root, repo, Path(dirpath) / name, found)
            for name in filenames:
                files_seen += 1
                if files_seen > _SCAN_FILE_MAX:
                    return SymlinkScan(found, f"more than {_SCAN_FILE_MAX:,} files")
                _record(root, repo, Path(dirpath) / name, found)
    except Exception as exc:  # noqa: BLE001 — a scan must never break a run; it fails closed
        return SymlinkScan(found, f"the scan failed ({type(exc).__name__})")
    if unreadable:
        return SymlinkScan(found, f"{len(unreadable)} unreadable path(s), first "
                                  f"{unreadable[0].filename!s} ({unreadable[0].strerror})")
    return SymlinkScan(found)


def _record(root: Path, repo: Path, path: Path, out: dict[str, str]) -> None:
    """Add *path* to *out* when it is a symlink not proven to resolve inside *root*, in-tree links included because of TOCTOU."""
    try:
        is_link = path.is_symlink()
    except OSError:
        is_link = True       # unknown is not proven in-tree
    if not is_link:
        return
    try:
        rel = path.relative_to(repo).as_posix()
    except ValueError:
        return
    try:
        target = path.resolve()
    except (OSError, RuntimeError):
        # A resolution loop (ELOOP) raises; it cannot be proven in-tree.
        out[rel] = _raw_target(path)
        return
    try:
        target.relative_to(root)
    except ValueError:
        out[rel] = str(target)
        return
    if not target.exists():
        out[rel] = f"{_raw_target(path)} (dangling)"


def _raw_target(path: Path) -> str:
    """The link's literal target text, for a link we could not resolve to a real path."""
    try:
        return os.readlink(path)
    except OSError:
        return "<unreadable>"


def describe_escapes(escapes: dict[str, str], limit: int = 5) -> str:
    """A bounded, single-line rendering of *escapes* for an operator message."""
    items = sorted(escapes.items())
    shown = ", ".join(f"{link} -> {target}" for link, target in items[:limit])
    if len(items) > limit:
        shown += f", … (+{len(items) - limit} more)"
    return shown


__all__ = ["SymlinkScan", "describe_escapes", "scan_symlinks"]
