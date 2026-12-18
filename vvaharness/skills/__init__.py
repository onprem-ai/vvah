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

"""Detection skill packages, and the injection that makes them reachable from a session."""

from __future__ import annotations

import os
import re
import shutil
import stat
import sys
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache, partial, wraps
from pathlib import Path

import yaml

from vvaharness.rules.cwe import norm_cwe
from vvaharness.util.counters import COUNTERS
from vvaharness.util.warn_once import warn_once

PACKAGED_SKILLS = Path(__file__).parent

#: Repo-relative location for temporary skill copies.
INJECTED_SUBDIR = Path(".vvaharness") / "skills"

_INJECTED: dict[str, Path | None] = {}
_TEMP_COPIES: dict[str, tuple[Path, bool]] = {}
_INJECT_LOCK = threading.Lock()
_WARNED_INJECT: set[str] = set()


def skill_names() -> tuple[str, ...]:
    """Every packaged skill name, sorted."""
    return tuple(sorted(
        d.name for d in PACKAGED_SKILLS.iterdir()
        if d.is_dir() and (d / "SKILL.md").is_file()
    ))


def _inject(repo_root: Path) -> Path | None:
    """Copy the packaged skills under *repo_root*, or None when the copy fails."""
    parent = Path(repo_root) / INJECTED_SUBDIR.parent
    if parent.is_symlink():
        return None
    parent_existed = parent.exists()
    try:
        parent.mkdir(exist_ok=True)
        dst = Path(repo_root) / INJECTED_SUBDIR
        dst.mkdir()
    except OSError:
        return None
    _TEMP_COPIES[str(repo_root.resolve())] = (dst, parent_existed)
    try:
        shutil.copytree(PACKAGED_SKILLS, dst, dirs_exist_ok=True)
    except OSError:
        return None
    for leftover in (dst / "__init__.py", dst / "__pycache__"):
        if leftover.is_dir():
            shutil.rmtree(leftover, ignore_errors=True)
        elif leftover.exists():
            leftover.unlink(missing_ok=True)
    return dst


def _warn_inject_failed(root: str) -> None:
    """Say once per repository root that its sessions run without the packaged skill list."""
    COUNTERS.bump("skills_inject_failed")
    warn_once(_WARNED_INJECT, root,
              f"WARN [skills]: could not copy the packaged skills into {root}/{INJECTED_SUBDIR} "
              "(a leftover copy from a killed scan, a symlinked .vvaharness, or a read-only tree); "
              "S2/S4 sessions run without the native skill list. Remove that directory and re-run.")


def inject_skills(repo_root: Path) -> Path | None:
    """The skill_root for *repo_root*, copying the packaged tree there on first call only."""
    key = str(Path(repo_root).resolve())
    with _INJECT_LOCK:
        if key not in _INJECTED:
            _INJECTED[key] = _inject(Path(repo_root))
            if _INJECTED[key] is None:
                _warn_inject_failed(key)
        return _INJECTED[key]


def _make_deletable(root: Path, function, target, error, *, nested: bool = False) -> None:
    """``rmtree`` error handler: clear what blocks deleting *target* under *root*, then retry."""
    # The copy keeps its source's attributes, so a read-only packaged file is a read-only file
    # here (Windows refuses to delete it) and a read-only packaged directory will not give up its
    # entries (POSIX). Only paths inside the copy are touched, never the repository's own folders.
    # *error* is exc_info under ``onerror`` and the exception under ``onexc``.
    owner_all = stat.S_IRWXU
    parent = Path(os.path.dirname(target))
    if parent == root or root in parent.parents:
        os.chmod(parent, os.stat(parent).st_mode | owner_all)
    if os.path.lexists(target) and not os.path.islink(target):
        mode = os.stat(target).st_mode
        os.chmod(target, mode | (owner_all if stat.S_ISDIR(mode) else stat.S_IWUSR))
    # Retry only a delete: a failed open or listing (os.open, os.scandir) can't be re-called as
    # function(target). A directory that couldn't be opened is now openable, so it is removed
    # as a tree, once; anything else re-raises the original OSError for _remove_copy to report.
    if function in (os.unlink, os.remove, os.rmdir):
        function(target)
    elif not nested and os.path.isdir(target) and not os.path.islink(target):
        _remove_tree(Path(target), root, nested=True)
    else:
        raise error[1] if isinstance(error, tuple) else error


def _remove_tree(path: Path, root: Path, *, nested: bool = False) -> None:
    """``rmtree`` *path* with :func:`_make_deletable` as its error handler, on every Python."""
    handler = partial(_make_deletable, root, nested=nested)
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=handler)
    else:
        shutil.rmtree(path, onerror=handler)


def _remove_copy(destination: Path) -> None:
    """Delete the temporary skills copy; report a failure instead of raising it over the scan."""
    try:
        if os.path.islink(destination):
            # A link in place of the copy is removed, never followed: what it points to is not ours
            os.unlink(destination)
        else:
            _remove_tree(Path(destination), Path(destination))
    except OSError as error:
        COUNTERS.bump("skills_cleanup_failed")
        warn_once(_WARNED_INJECT, f"cleanup:{destination}",
                  f"WARN [skills]: could not remove the temporary skills copy {destination} "
                  f"({error}); delete it, or the next scan of this repository runs without "
                  "the native skill list.")


def with_injected_skills(function):
    """Remove this scan's temporary skills on return, failure or interruption."""
    @wraps(function)
    def scoped(repo: Path, *args, **kwargs):
        try:
            return function(repo, *args, **kwargs)
        finally:
            key = str(Path(repo).resolve())
            with _INJECT_LOCK:
                _INJECTED.pop(key, None)
                copy = _TEMP_COPIES.pop(key, None)
                if copy is not None:
                    destination, parent_existed = copy
                    _remove_copy(destination)
                    if not parent_existed:
                        try:
                            (Path(repo) / INJECTED_SUBDIR.parent).rmdir()
                        except OSError:
                            pass
    return scoped


_FRONTMATTER = re.compile(r"\A---\n(.*?)\n---\n", re.DOTALL)
_LICENSE_COMMENT = re.compile(r"\A\s*<!--.*?-->\s*", re.DOTALL)


@dataclass(frozen=True)
class SkillCard:
    """One packaged skill's frontmatter: its kind and the CWEs it declares."""

    name: str
    kind: str
    cwes: frozenset[str]
    body: str


def _card(path: Path) -> SkillCard:
    """The SkillCard parsed from one SKILL.md."""
    text = path.read_text(encoding="utf-8")
    match = _FRONTMATTER.match(text)
    front = yaml.safe_load(match.group(1)) if match else {}
    meta = front.get("metadata") or {}
    cwes = frozenset(c for c in (norm_cwe(t) for t in str(meta.get("cwes", "")).split()) if c)
    body = _LICENSE_COMMENT.sub("", text[match.end():] if match else text).strip()
    return SkillCard(name=str(front.get("name", path.parent.name)), kind=str(meta.get("kind", "")),
                     cwes=cwes, body=body)


@lru_cache(maxsize=1)
def skill_cards() -> dict[str, SkillCard]:
    """Every packaged skill's card, keyed by name."""
    return {n: _card(PACKAGED_SKILLS / n / "SKILL.md") for n in skill_names()}


def skill_body(name: str) -> str:
    """A packaged skill's markdown, without its frontmatter or license comment."""
    return skill_cards()[name].body


def _skills_declaring(cwe: str) -> list[str]:
    """Detection skills whose frontmatter lists *cwe* itself."""
    return [c.name for c in skill_cards().values() if cwe in c.cwes]


def _skills_for_one(cwe: str) -> list[str]:
    """Skills for *cwe*, else for its nearest MITRE ancestors that any skill declares."""
    from vvaharness.orchestrator.store.cwe_relationships import ancestor_levels
    for level in [[cwe], *ancestor_levels(cwe)]:
        found = [s for c in level for s in _skills_declaring(c)]
        if found:
            return found
    return []


def skills_for(cwes: Iterable[str]) -> tuple[str, ...]:
    """The detection skills covering *cwes*, in the order the CWEs are given."""
    names = (s for raw in cwes if (c := norm_cwe(raw)) for s in _skills_for_one(c))
    return tuple(dict.fromkeys(names))


__all__ = ["INJECTED_SUBDIR", "PACKAGED_SKILLS", "SkillCard", "inject_skills", "skill_body",
           "skill_cards", "skill_names", "skills_for", "with_injected_skills"]
