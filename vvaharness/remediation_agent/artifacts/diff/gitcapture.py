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

"""Real ``git diff`` capture: a scoped diff for a file set, plus the unscoped whole-tree changed set."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from vvaharness.remediation_agent.artifacts.diff.paths import (
    _norm_path,
    _safe_repo_path,
)
from vvaharness.remediation_agent.artifacts.diff.snapshot import snapshot_bytes
from vvaharness.util import logs
from vvaharness.util.events import Event
from vvaharness.util.git_hardening import GitHardeningError, host_git

log = logs.get_logger(__name__)


def git_path(repo: Path, name: str, env: dict[str, str] | None = None) -> Path | None:
    """``git rev-parse --git-path <name>`` made absolute, or ``None`` when git cannot say."""
    # --git-path, not --git-dir/<name>: a linked worktree keeps `objects` in the common dir
    try:
        git = host_git(repo)
    except GitHardeningError:
        return None
    r = subprocess.run([*git.argv, "rev-parse", "--git-path", name],
                       capture_output=True, timeout=15, env=env or git.env)
    out = os.fsdecode(r.stdout).strip()
    if r.returncode != 0 or not out:
        return None
    path = Path(out)
    return path if path.is_absolute() else Path(repo) / path


def changed_files_whole_tree(repo: Path) -> list[str]:
    """Return EVERY changed path in *repo*'s working tree (repo-relative)."""
    # Post-gate ground truth for edits omitted from verdict.changes; NEVER git add -N (writes index)
    repo = Path(repo)
    root = repo.resolve()
    try:
        # `status` compares files, so it would run a driver or fsmonitor program the target's own
        # git config names; the hardened prefix and environment turn each into a no-op.
        git = host_git(repo)
        # Bytes, not text: git prints a path in the bytes the OS gave it, which os.fsdecode reads
        # back as the same path on every host, whatever the locale
        chk = subprocess.run(
            [*git.argv, "rev-parse", "--is-inside-work-tree"],
            capture_output=True, timeout=15, env=git.env)
        if chk.returncode != 0 or chk.stdout.strip() != b"true":
            return []
        top = subprocess.run(
            [*git.argv, "rev-parse", "--show-toplevel"],
            capture_output=True, timeout=15, env=git.env)
        toplevel_text = os.fsdecode(top.stdout).strip()
        if top.returncode != 0 or not toplevel_text:
            return []
        toplevel = Path(toplevel_text).resolve()
        out = subprocess.run(
            # Pathspec confines the scan to repo's own subtree even when repo has no
            # .git of its own and sits nested inside a larger enclosing work tree --
            # without it, git silently reports the WHOLE enclosing tree's changes.
            # `dirty`: a submodule's own config is not the one `host_git` read, so its worktree is
            # not entered; a moved submodule commit is still reported
            [*git.argv, "status", "--porcelain", "-z", "--ignore-submodules=dirty",
             "--untracked-files=all", "--", "."],
            capture_output=True, timeout=60, env=git.env)
        if out.returncode != 0:
            return []
    except Exception:  # noqa: BLE001 — never break a run
        return []

    files: list[str] = []
    seen: set[str] = set()

    def _add(path: str) -> None:
        if not path:
            return
        # git status reports paths relative to the discovered toplevel, which is
        # repo itself only when repo is its own git root. Re-relativize to repo so
        # a nested (non-own-git) repo never leaks an enclosing-tree-relative path,
        # and drop anything that still falls outside repo as a defensive no-op.
        try:
            rel = (toplevel / path).resolve().relative_to(root).as_posix()
        except ValueError:
            return
        if rel not in seen:
            seen.add(rel)
            files.append(rel)

    # Rename/copy's bare NUL token has no `XY ` prefix: a 3-char strip mangles it and escapes revert
    records = os.fsdecode(out.stdout).split("\0")
    i, n = 0, len(records)
    while i < n:
        rec = records[i]
        i += 1
        if not rec:
            continue
        _add(rec[3:] if len(rec) > 3 else "")
        if ("R" in rec[:2] or "C" in rec[:2]) and i < n:
            _add(records[i])
            i += 1
    return files


def capture_git_diff(repo: Path, files: list[str], *,
                     baseline: dict[str, str | None] | None = None) -> str | None:
    """Return a unified ``git diff`` for *files* in *repo* (scoped to *baseline*'s pre-edit content when given), or ``None`` when no diff can be produced."""
    # Runs against a throwaway copy of the index (GIT_INDEX_FILE) so the repo's real index is never touched.
    repo = Path(repo)
    # Confine LLM-controlled refs before git: a UNC ref leaks the runner's NetNTLMv2 hash via SMB
    root = repo.resolve()
    paths: list[str] = []
    for f in (files or []):
        safe = _safe_repo_path(repo, f)
        if safe is not None:
            paths.append(safe.relative_to(root).as_posix())
    if not paths:
        return None
    try:
        # `add -N` and `diff` run the clean filter and textconv the target's own git config names;
        # see `host_git`. `diff` also passes --no-textconv, which `-c` cannot name away.
        hardened = host_git(repo)
    except GitHardeningError:
        return None
    env = {**hardened.env, "LC_ALL": "C"}
    # A quoted header names no file the policy gate can read, so a non-ASCII path prints as is
    git = [*hardened.argv, "-c", "color.ui=false", "-c", "core.quotepath=false"]
    try:
        chk = subprocess.run(
            [*git, "rev-parse", "--is-inside-work-tree"],
            capture_output=True, timeout=15, env=env)
        if chk.returncode != 0 or chk.stdout.strip() != b"true":
            return None

        gd = subprocess.run([*git, "rev-parse", "--git-dir"],
                            capture_output=True, timeout=15, env=env)
        git_dir_text = os.fsdecode(gd.stdout).strip()
        git_dir = Path(git_dir_text) if gd.returncode == 0 and git_dir_text else None
        if git_dir is not None and not git_dir.is_absolute():
            git_dir = (repo / git_dir).resolve()
        real_index = (git_dir / "index") if git_dir is not None else None

        with tempfile.TemporaryDirectory() as tmp:
            tmp_index = Path(tmp) / "index"
            if real_index is not None and real_index.exists():
                # copy2 keeps the index mtime, which git compares to spot an edit made in the
                # second the index was written; a new mtime hides a same-size edit
                shutil.copy2(real_index, tmp_index)
            scoped_env = {**env, "GIT_INDEX_FILE": str(tmp_index)}
            objects = git_path(repo, "objects", env) if baseline else None
            if objects is not None and not os.access(objects, os.W_OK):
                # A read-only object store (the sandbox mounts .git read-only) refuses the
                # baseline blobs below: write them to scratch and keep reading the real ones.
                scratch = Path(tmp) / "objects"
                scratch.mkdir()
                scoped_env |= {"GIT_OBJECT_DIRECTORY": str(scratch),
                               "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(objects)}

            if baseline:
                # --cacheinfo names its path from the git toplevel, not from -C's directory as a
                # pathspec does, so a repo nested in a larger checkout (a monorepo) prefixes it
                shown = subprocess.run([*git, "rev-parse", "--show-prefix"],
                                       capture_output=True, timeout=15, env=env, check=False)
                prefix = os.fsdecode(shown.stdout).removesuffix("\n") if shown.returncode == 0 else ""
                if shown.returncode != 0:
                    log.warning(Event.REMEDIATION_BASELINE_PREFIX_UNKNOWN, repo=str(repo),
                                returncode=shown.returncode,
                                detail=os.fsdecode(shown.stderr).strip()[:200])
                baseline_norm = {_norm_path(k): v for k, v in baseline.items()}
                for rel in paths:
                    if rel not in baseline_norm:
                        continue
                    old = baseline_norm[rel]
                    if old is None:
                        # Didn't exist pre-case: drop it so it diffs as a brand-new file.
                        subprocess.run([*git, "update-index", "--force-remove", "--", rel],
                                       capture_output=True, timeout=30, env=scoped_env)
                        continue
                    # The baseline's on-disk bytes, cleaned for *rel* as `diff` cleans the worktree
                    # side (eol, autocrlf), so a CRLF file diffs line for line. host_git has already
                    # made every filter driver a no-op, so --path runs no target program.
                    blob = subprocess.run([*git, "hash-object", f"--path={rel}", "-w", "--stdin"],
                                          input=snapshot_bytes(old),
                                          capture_output=True, timeout=30, env=scoped_env)
                    sha = blob.stdout.decode("ascii", "replace").strip()
                    if blob.returncode == 0 and sha:
                        subprocess.run(
                            [*git, "update-index", "--add", "--cacheinfo",
                             f"100644,{sha},{prefix}{rel}"],
                            capture_output=True, timeout=30, env=scoped_env)

            # Intent-to-add only for a path on disk: one path that matches nothing fails the
            # whole call, and a deleted path must stay in the index so its removal shows.
            # --no-renames: the old path of a renamed file shows as removed lines. --text: the
            # target's own attributes (`-diff`, `binary`) or a NUL byte must not hide a line.
            # --relative: headers name repo-relative paths, as changed_files_whole_tree does, even
            # when repo is a subdirectory of the git toplevel (a monorepo checkout)
            on_disk = [p for p in paths if os.path.lexists(root / p)]
            if on_disk:
                subprocess.run([*git, "add", "-N", "--", *on_disk],
                               capture_output=True, timeout=30, env=scoped_env)
            # UTF-8 on every host, not the locale's code page: a file that is not UTF-8 then gets
            # no diff on any host, and the post-gate reverts its edit
            out = subprocess.run(
                [*git, "diff", "--text", "--no-renames", "--no-ext-diff", "--no-textconv",
                 "--relative", "--", *paths],
                capture_output=True, text=True, encoding="utf-8", timeout=60, env=scoped_env)
            diff = out.stdout
            return diff if diff.strip() else None
    except Exception:  # noqa: BLE001 — diff capture must never break a run
        return None
