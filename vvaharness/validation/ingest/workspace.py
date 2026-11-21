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

"""Stage a pre-patched copy of the target repo and gate on applied remediation."""

from __future__ import annotations

import shutil
from collections.abc import Callable, Sequence
from pathlib import Path

from vvaharness.util import console
from vvaharness.util.git_paths import first_folded_part, fold_name
from vvaharness.validation.constants.artifacts import (
    AGENT_INSTRUCTION_FILENAMES,
    APP_DIRNAME,
    DIFF_FILENAME,
    MCP_CONFIG_FILENAME,
    REMEDIATION_DIRNAME,
    SCAN_DIRNAME,
)
from vvaharness.validation.ingest.errors import IngestError
from vvaharness.validation.session.setup import validation_log_dir

# fold_name: on a case-insensitive volume a copied `claude.md` opens as `CLAUDE.md`
_IGNORE_NAMES = frozenset(fold_name(n) for n in (
    ".git",
    ".hg",
    ".svn",
    ".vvaharness",
    "venv",
    ".venv",
    "checkpoints",
    SCAN_DIRNAME,
    REMEDIATION_DIRNAME,
    "__pycache__",
    "node_modules",
    MCP_CONFIG_FILENAME,
    *AGENT_INSTRUCTION_FILENAMES,
))
_IGNORE_GLOBS = shutil.ignore_patterns("*.pyc")


def _link_rel(repo: Path, candidate: Path) -> Path:
    """*candidate*'s path relative to *repo*, falling back to the absolute path.

    Only used to format a log line, so a candidate outside *repo* (which ``relative_to``
    refuses) still gets a usable message instead of raising.
    """
    try:
        return candidate.relative_to(repo)
    except ValueError:
        return candidate


_LEFT_OUT_REASON = "points into {part!r}, which the staged copy leaves out"


def _link_escape_reason(candidate: Path, root: Path) -> str | None:
    """Why *candidate* (already known to be a symlink) must be skipped, or ``None``.

    ``root`` is *repo*, already resolved once by the caller.
    """
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return "dangling (missing target)"
    if not resolved.is_relative_to(root):
        return "outside repository"
    left_out = first_folded_part(resolved.relative_to(root).parts, _IGNORE_NAMES)
    return None if left_out is None else _LEFT_OUT_REASON.format(part=left_out)


def _ignore_escaping_links(repo: Path) -> Callable[[str, list[str]], set[str]]:
    """Build a ``copytree`` ``ignore`` callback.

    Returns the static exclude names (``_IGNORE_NAMES``, folded) and globs (``_IGNORE_GLOBS``)
    above, plus any symlink that is dangling or resolves outside *repo*. ``shutil.copytree``
    with ``symlinks=False`` (the default, unchanged here) DEREFERENCES every symlink it
    copies, so without this a link pointing outside the repo (or at nothing) either leaks
    foreign content into the staged workspace or raises mid-copy. A link that resolves inside
    the repo is copied by value, unless its target lies under a name this copy leaves out:
    copying it would stage that content under the link's name.
    """
    root = repo.resolve()

    def ignore(src_dir: str, names: list[str]) -> set[str]:
        skip = set(_IGNORE_GLOBS(src_dir, names))
        skip.update(n for n in names if fold_name(n) in _IGNORE_NAMES)
        candidates = (Path(src_dir) / name for name in names if name not in skip)
        links = [c for c in candidates if c.is_symlink()]
        for candidate in links:
            reason = _link_escape_reason(candidate, root)
            if reason is not None:
                rel = _link_rel(repo, candidate)
                console.write(f"  [s11] staging: skipped link {rel} -> {reason}")
                skip.add(candidate.name)
        return skip

    return ignore


def stage_workspace(repo: Path, workspace: Path, diff: str) -> None:
    """Copy the repo into the workspace by value (never hardlinks); drop the diff at its root."""
    if workspace.exists():
        shutil.rmtree(workspace)
    shutil.rmtree(validation_log_dir(workspace), ignore_errors=True)
    shutil.copytree(repo, workspace, ignore=_ignore_escaping_links(repo))
    (workspace / DIFF_FILENAME).write_text(diff, encoding="utf-8", newline="")


def _under_repo(repo: Path, candidate: Path) -> Path | None:
    """Return *candidate* resolved iff within *repo* (fail closed); reject symlink escapes."""
    try:
        resolved = candidate.resolve()
        resolved.relative_to(repo.resolve())
    except (ValueError, OSError):
        return None
    return resolved


def _resolve_touched(repo: Path, touched: str) -> Path | None:
    """Resolve a touched path under repo (``app/`` fallback); reject an escape (CWE-22)."""
    if Path(touched).is_absolute():
        return None
    for base in (repo / touched, repo / APP_DIRNAME / touched):
        candidate = _under_repo(repo, base)
        if candidate is not None and candidate.exists():
            return candidate
    return None


def _any_touched_exists(repo: Path, files_touched: Sequence[str]) -> bool:
    """Return True if at least one declared touched file resolves on disk under *repo*."""
    return any(_resolve_touched(repo, touched) is not None for touched in files_touched)


def assert_remediation_applied(repo: Path, files_touched: Sequence[str]) -> None:
    """Refuse validation when the fix didn't land: no touched file resolves in the staged repo."""
    if not _any_touched_exists(repo, files_touched):
        raise IngestError(f"no touched files found under {repo}: {files_touched}")
