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

"""Synthesized unified diff (stdlib :mod:`difflib`) from a pre-edit snapshot, for non-git targets."""
from __future__ import annotations

import difflib
from pathlib import Path

from vvaharness.remediation_agent.artifacts.diff.paths import (
    _norm_path,
    _resolve_ref,
)
from vvaharness.remediation_agent.artifacts.diff.snapshot import (
    TreeSnapshot,
    created_since_tree,
    read_snapshot_text,
)
from vvaharness.util import logs

log = logs.get_logger(__name__)


# Marks a synthesized patch so reviewers can tell it is not a true VCS diff.
SYNTH_HEADER = "# (synthesized diff — target is not a git repository)\n"


def _is_utf8(text: str) -> bool:
    """False for snapshot text holding non-UTF-8 bytes (lone surrogates from the snapshot codec)."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def synth_unified_diff(repo: Path, before: dict[str, str | None],
                       extra_files: list[str] | None = None) -> str | None:
    """Synthesize a git-style unified diff for a **non-git** target."""
    # extra_files paths have no snapshot baseline, so they render as newly added; never raises
    repo = Path(repo)
    before = before or {}
    created: list[str] = []
    if isinstance(before, TreeSnapshot):
        # the whole pre-edit tree: a file the run created is in the diff even if unreported
        created = created_since_tree(repo, before)
        extra_files = [*(extra_files or []), *created]
    # extra_files refs are LLM-controlled: an abs/../symlink escape must NOT enter the diff (CWE-22)
    paths: list[str] = []
    safe: dict[str, Path] = {}
    for ref in list(before.keys()) + list(extra_files or []):
        if not _norm_path(ref):
            continue
        resolved = _resolve_ref(repo, ref)
        if resolved is None:
            log.warning("synth diff: refusing out-of-repo file reference %r "
                        "(escapes %s)", ref, repo)
            continue
        # The label, not the reference: ``/app.py`` and ``app.py`` are one file and one diff header.
        rel, p = resolved
        if rel in safe:
            continue
        safe[rel] = p
        paths.append(rel)
    if not paths:
        return None

    chunks: list[str] = []
    for rel in paths:
        old = before.get(rel)
        if old is not None and not _is_utf8(old):
            continue  # a non-UTF-8 baseline is binary here, as non-UTF-8 new content is below
        old_text = "" if old is None else old
        p = safe[rel]
        try:
            # the snapshot's own codec, so CRLF on both sides compares equal
            new_text = read_snapshot_text(p) or ""
        except Exception:  # noqa: BLE001 — unreadable → skip this file
            continue
        if not _is_utf8(new_text):
            continue  # binary

        if old_text == new_text:
            if rel in created:
                # an empty new file has no line to diff, only its header
                chunks.append(f"diff --git a/{rel} b/{rel}\nnew file mode 100644\n")
            elif old is not None and not p.is_file():
                # nor has an empty file the fixer deleted
                chunks.append(f"diff --git a/{rel} b/{rel}\ndeleted file mode 100644\n")
            continue
        from_label = "/dev/null" if old is None else f"a/{rel}"
        to_label = f"b/{rel}" if new_text != "" else "/dev/null"
        diff = difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=from_label, tofile=to_label)
        body = "".join(diff)
        if not body:
            continue
        # difflib omits the final newline when the source lacked one; concatenated chunks need it
        if not body.endswith("\n"):
            body += "\n"
        chunks.append(f"diff --git a/{rel} b/{rel}\n{body}")

    if not chunks:
        return None
    return SYNTH_HEADER + "".join(chunks)
