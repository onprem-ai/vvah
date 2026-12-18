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

"""Captures a finding's file contents before the agent edits them, for later diff synthesis and post-gate restoration."""
from __future__ import annotations

import os
from collections.abc import Iterable, Iterator
from pathlib import Path, PurePosixPath

from vvaharness.remediation_agent.artifacts.diff.paths import (
    _norm_path,
    _resolve_ref,
    _safe_repo_path,
)
from vvaharness.util import logs

log = logs.get_logger(__name__)

# Snapshot text codec: bytes that are not UTF-8 round-trip as lone surrogates, so a Latin-1 or
# binary file snapshots as its content (restorable byte for byte), never as ``None`` (= absent).
SNAPSHOT_ENCODING = "utf-8"
SNAPSHOT_ERRORS = "surrogateescape"


def read_snapshot_text(p: Path) -> str | None:
    """*p*'s content in the snapshot codec, or ``None`` when it is not a file; raises ``OSError``."""
    # From bytes, not read_text: universal newlines would turn CRLF and CR into LF
    return p.read_bytes().decode(SNAPSHOT_ENCODING, SNAPSHOT_ERRORS) if p.is_file() else None


def snapshot_bytes(text: str) -> bytes:
    """The on-disk bytes of snapshot *text*, line endings and non-UTF-8 bytes included."""
    return text.encode(SNAPSHOT_ENCODING, SNAPSHOT_ERRORS)


# A non-git tree is snapshotted whole, once per case; past either bound, fix mode is refused
TREE_SNAPSHOT_MAX_FILES = 20000
TREE_SNAPSHOT_MAX_BYTES = 64 * 1024 * 1024

#: Not snapshotted: vendored trees and caches S10 never patches, so they do not spend the budget.
#: The symlink check skips the same set; git status skips them too where they are ignored.
_TREE_SKIP_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
})


class TreeSnapshot(dict):
    """Every regular file of a non-git tree (``path -> text``), plus every path that existed."""

    # With no git status to consult, this is the whole proof of what a run did: a path it lacks
    # that exists afterwards was created by the run, and rollback removes it. A path that existed
    # but is not a regular file it could read (a link, a special or unreadable file) is in
    # `present` only: it is never read through, rewritten or removed.

    def __init__(self, files: dict[str, str], present: Iterable[str]) -> None:
        super().__init__(files)
        self.present: frozenset[str] = frozenset(present)

    @staticmethod
    def covers(rel: str) -> bool:
        """False for a path under a skipped directory, which the snapshot never looked at."""
        return not any(part in _TREE_SKIP_DIRS for part in PurePosixPath(rel).parts[:-1])


def _tree_paths(repo: Path) -> Iterator[tuple[str, Path]]:
    """``(repo-relative label, path)`` of every non-directory entry under *repo*, links not followed."""
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        base = Path(dirpath)
        dirnames[:] = [d for d in dirnames if d not in _TREE_SKIP_DIRS]
        # a link to a directory is listed with the directories, and never walked into
        for name in [*filenames, *(d for d in dirnames if (base / d).is_symlink())]:
            p = base / name
            yield p.relative_to(repo).as_posix(), p


def snapshot_tree(repo: Path) -> TreeSnapshot | None:
    """Every regular file under *repo*, or ``None`` when the tree is over the snapshot budget."""
    repo = Path(repo)
    files: dict[str, str] = {}
    present: set[str] = set()
    total = 0
    try:
        for rel, p in _tree_paths(repo):
            present.add(rel)
            if p.is_symlink() or not p.is_file():
                continue
            total += p.stat().st_size
            if len(files) >= TREE_SNAPSHOT_MAX_FILES or total > TREE_SNAPSHOT_MAX_BYTES:
                return None
            try:
                text = read_snapshot_text(p)
            except OSError:
                continue  # unreadable: present, so never removed, but not restorable
            if text is not None:
                files[rel] = text
    except OSError:
        return None
    return TreeSnapshot(files, present)


def created_since_tree(repo: Path, tree: TreeSnapshot) -> list[str]:
    """Paths under *repo* that did not exist when *tree* was taken: the run created them."""
    return sorted(rel for rel, _ in _tree_paths(Path(repo))
                  if rel not in tree and rel not in tree.present)


def changed_since_snapshot(repo: Path, before: dict[str, str | None] | None) -> list[str]:
    """Repo-relative paths whose contents differ from the pre-edit *before* snapshot (plus the paths created since, for a :class:`TreeSnapshot`); the non-git counterpart to :func:`changed_files_whole_tree`."""
    repo = Path(repo)
    changed: list[str] = []
    for rel, old in (before or {}).items():
        p = _safe_repo_path(repo, rel)
        if p is None:
            continue
        try:
            now = read_snapshot_text(p)
        except Exception:  # noqa: BLE001 — unreadable → treat as absent, as snapshot does
            now = None
        if now != old:
            changed.append(rel)
    if isinstance(before, TreeSnapshot):
        changed.extend(created_since_tree(repo, before))
    return changed


def snapshot_files(repo: Path, files: list[str]) -> dict[str, str | None]:
    """Capture the current contents of *files* (repo-relative) under *repo*, mapping a not-yet-existing path to ``None``."""
    repo = Path(repo)
    snap: dict[str, str | None] = {}
    for f in files or []:
        if not _norm_path(f):
            continue
        # Fail closed on an out-of-repo reference so it can't leak host/CI files into the diff artifact (CWE-22).
        resolved = _resolve_ref(repo, f)
        if resolved is None:
            log.warning("snapshot: refusing out-of-repo file reference %r "
                        "(escapes %s)", f, repo)
            continue
        rel, p = resolved
        if rel in snap:
            continue
        try:
            snap[rel] = read_snapshot_text(p)
        except Exception:  # noqa: BLE001 — unreadable → treat as absent
            snap[rel] = None
    return snap
