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

"""Repo-relative path normalisation + repo confinement (CWE-22) shared by every diff artifact."""
from __future__ import annotations

import os
import re
from pathlib import Path

from vvaharness.util import logs

log = logs.get_logger(__name__)

# Path.is_absolute() only sees UNC/drive prefixes ON Windows; a POSIX runner would leak NetNTLMv2
_UNC_OR_DRIVE = re.compile(r"^(?:[\\/]{2}|[A-Za-z]:)")


def _norm_path(ref: str) -> str:
    """Normalise a finding/verdict file reference to a clean repo-relative path."""
    ref = (ref or "").strip()
    if not ref:
        return ""
    # Strip only a trailing ``:<line>`` / ``:<start-end>`` suffix — a drive-letter colon must survive.
    return re.sub(r":\d+(?:-\d+)?$", "", ref)


def _is_rooted(rel: str) -> bool:
    return rel.startswith("/") or (os.name == "nt" and rel.startswith("\\")) or Path(rel).is_absolute()


def _resolve_ref(repo: Path, ref: str) -> tuple[str, Path] | None:
    """Resolve a file reference to ``(repo-relative label, path)`` confined to *repo*, or ``None`` when it escapes."""
    # LLM refs: abs/../symlink escape reads arbitrary files (CWE-22); revert_files reuses this.
    # A caller that joins the reference onto the repo itself must join the label, never the raw
    # reference: ``repo / "/x"`` is ``/x``, a host path.
    # A rooted reference is how a model writes "the file at the repo root" (``/app.py``), so it is
    # read as repo-relative unless it names something that exists on the host outside the repo
    # (``/etc/passwd``), which is an escape attempt. An absolute path inside the repo is accepted too.
    rel = _norm_path(ref)
    if not rel or _UNC_OR_DRIVE.match(rel):
        return None
    try:
        root = repo.resolve()
        if _is_rooted(rel):
            absolute = Path(rel).resolve()
            if absolute != root and absolute.is_relative_to(root):
                return absolute.relative_to(root).as_posix(), absolute
            if os.path.lexists(rel):
                return None
            rel = rel.lstrip("/\\" if os.name == "nt" else "/")
            if not rel:
                return None
        target = (root / rel).resolve()
        target.relative_to(root)
    except (ValueError, OSError):
        return None
    return rel, target


def _safe_repo_path(repo: Path, ref: str) -> Path | None:
    """Resolve a file reference to a path confined to *repo*, or ``None`` when it escapes."""
    resolved = _resolve_ref(repo, ref)
    return None if resolved is None else resolved[1]


def split_repo_prefix(repo: Path, ref: str) -> tuple[str, str]:
    """``(prefix, repo_relative)`` for a finding file *ref*: the longest tail of it that is a file in *repo*, and the leading part it drops."""
    # A batch scan puts the module name in front of every finding path (``mod/app/main.py``) so reports
    # from several repos stay apart. Whatever reads or compares the path against THIS repo, such as the
    # dispatch guard, the snapshot key, the diff scope and the deny globs, needs the path as the repo
    # has it. The ref itself wins when it is a file, so a repo that really has ``mod/app/main.py`` is
    # unaffected, and a ref that matches nothing is left as it came. The label comes from
    # ``_resolve_ref``, so a rooted ref (``/app.py``) comes back without its slash.
    rel = _norm_path(ref)
    parts = rel.split("/")
    for i in range(len(parts)):
        tail = "/".join(parts[i:])
        resolved = _resolve_ref(repo, tail) if tail else None
        if resolved is not None and resolved[1].is_file():
            return "/".join(parts[:i]) + "/" if i else "", resolved[0]
    return "", rel
