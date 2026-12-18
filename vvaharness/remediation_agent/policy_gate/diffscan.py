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

"""Changed-file extraction from a unified diff, plus the ACCEPT/REJECT verdict cap."""
from __future__ import annotations

import re
from typing import NamedTuple

from vvaharness.remediation_agent.policy_gate.action import Action

# Matches git diffs and the synthesized non-git diffs the artifacts writer emits (same headers).
_DIFF_GIT_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)\s*$")
_PLUS_RE = re.compile(r"^\+\+\+ (?:b/)?(.+?)\s*$")
_MINUS_RE = re.compile(r"^--- (?:a/)?(.+?)\s*$")
_HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")
# Directories the harness itself writes; an edit there is not the fixer's patch
_HARNESS_OUTPUT_PREFIXES = ("security-scan/", "security-remediation/")


def inspect_diff(diff_text: str | None) -> list[str]:
    """Extract the changed-file set (repo-relative paths) from a unified diff."""
    if not diff_text:
        return []
    out: list[str] = []
    seen: set[str] = set()

    def _add(p: str) -> None:
        p = (p or "").strip()
        if not p or p == "/dev/null":
            return
        if p not in seen:
            seen.add(p)
            out.append(p)

    for line in diff_text.splitlines():
        m = _DIFF_GIT_RE.match(line)
        if m:
            _add(m.group(2) or m.group(1))
            continue
        m = _PLUS_RE.match(line)
        if m:
            _add(m.group(1))
            continue
        m = _MINUS_RE.match(line)
        if m:
            _add(m.group(1))
    return out


class DiffStats(NamedTuple):
    files: list[str]   # repo-relative paths the diff changes, in order
    changed: int       # lines added plus lines removed


def diff_stats(diff_text: str | None) -> DiffStats:
    """The files a unified diff changes and how many lines it adds or removes."""
    # Hunk-aware: the ``@@`` header says how many lines follow, so a removed line whose own text
    # starts with ``--`` is a line, not a file header. The harness's own output directories are
    # left out of both counts.
    if not diff_text:
        return DiffStats([], 0)
    files: dict[str, None] = {}
    changed = 0
    old_left = new_left = 0
    counts = True
    for line in diff_text.splitlines():
        if old_left > 0 or new_left > 0:
            if line.startswith("+"):
                new_left -= 1
                changed += counts
            elif line.startswith("-"):
                old_left -= 1
                changed += counts
            elif not line.startswith("\\"):  # "\ No newline at end of file" is not a line
                old_left -= 1
                new_left -= 1
            continue
        m = _DIFF_GIT_RE.match(line) or _PLUS_RE.match(line)
        if m:
            path = m.group(m.lastindex).strip()
            if path != "/dev/null":
                counts = not path.startswith(_HARNESS_OUTPUT_PREFIXES)
                if counts:
                    files[path] = None
            continue
        m = _HUNK_RE.match(line)
        if m:
            old_left = int(m.group(1)) if m.group(1) is not None else 1
            new_left = int(m.group(2)) if m.group(2) is not None else 1
    return DiffStats(list(files), changed)


def cap_verdict(action: Action, all_gates_passed: bool) -> str:
    """Map the binary policy decision + gate status to a clean ACCEPT/REJECT verdict."""
    if action == Action.GUIDANCE_ONLY:
        return "REJECT"
    return "ACCEPT" if all_gates_passed else "REJECT"
