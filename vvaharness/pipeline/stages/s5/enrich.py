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

"""The fields s4 cannot produce, filled from the repo on disk."""
from __future__ import annotations

import stat
from pathlib import Path

from vvaharness.models import Finding, VulnClass
from vvaharness.util.config import knob, registered_default
from vvaharness.util.paths import within_repo
from vvaharness.util.textlines import split_lines

# Capped: s4 spans whole handlers, and the snippet rides in the checkpoint and s6's prompt.
MAX_SNIPPET_LINES = 40


def _small_regular_file(path: Path, max_bytes: int) -> bool:
    """Whether *path* is a regular file of at most *max_bytes*, judged by stat so a FIFO never blocks."""
    try:
        st = path.stat()
    except (OSError, ValueError):
        return False
    return stat.S_ISREG(st.st_mode) and st.st_size <= max_bytes


def _read_lines(path: Path | None) -> list[str] | None:
    """*path* split into lines, or None if absent or unreadable."""
    if path is None:
        return None
    try:
        return split_lines(path.read_text(encoding="utf-8", errors="replace"))
    # MemoryError: _safe_path's cap is stat-based, so a file growing between stat and read is caught
    except (OSError, ValueError, MemoryError):
        return None


class FileCache:
    """Repo files read at most once each, since many findings share a file."""

    def __init__(self, repo_root: str | Path, max_kb: int | None = None):
        self.root = Path(repo_root)
        kb = registered_default("step1.max_file_kb") if max_kb is None else max_kb
        self._max_bytes = max(1, int(kb)) * 1024
        self._lines: dict[str, list[str] | None] = {}

    @classmethod
    def for_scan(cls, repo_root: str | Path, cfg) -> FileCache:
        """The cache S5 and S6 both read through, capped at step1.max_file_kb."""
        return cls(repo_root, max_kb=int(knob(cfg, "step1.max_file_kb")))

    def _safe_path(self, rel: str) -> Path | None:
        """*rel* resolved for reading, or None unless it is safely contained."""
        target = None if Path(rel).is_absolute() else within_repo(self.root, rel)
        return target if target is not None and _small_regular_file(target, self._max_bytes) else None

    def lines(self, rel: str) -> list[str] | None:
        """*rel*'s lines, or None when it cannot be read; cached either way."""
        if rel not in self._lines:
            self._lines[rel] = _read_lines(self._safe_path(rel))
        return self._lines[rel]

    def line_count(self, rel: str) -> int | None:
        """*rel*'s line count, or None when it cannot be read (s6's EOF gate)."""
        lines = self.lines(rel)
        return None if lines is None else len(lines)


def snippet(f: Finding, lines: list[str]) -> str:
    """The real text of *f*'s span, capped."""
    start = max(1, int(f.line_start))
    if start > len(lines):
        return ""
    want = max(start, int(f.line_end or start))
    end = min(want, start + MAX_SNIPPET_LINES - 1, len(lines))
    body = "\n".join(lines[start - 1:end])
    return f"{body}\n… (span continues past line {end})" if want > end else body


def _sink_ref(f: Finding) -> str:
    """*f*'s own sink ref, else its reported location."""
    return (f.sink_ref or "").strip() or f"{f.file}:{max(1, int(f.line_start))}"


def _origin_ref(f: Finding, sink: str, anchors: dict[str, list[int]]) -> str:
    """*f*'s own origin ref, else the nearest entry anchor, else empty."""
    own = (f.source_ref or "").strip()
    if own:
        return own
    if f.vuln_class == VulnClass.INFO_LEAK:
        return sink
    near = anchors.get(f.file) or ()
    if not near:
        return ""
    return f"{f.file}:{min(near, key=lambda ln: abs(ln - int(f.line_start)))}"


def refs(f: Finding, anchors: dict[str, list[int]]) -> dict:
    """The evidence-ref update for *f*, with provenance for whatever was synthesized."""
    sink = _sink_ref(f)
    origin = _origin_ref(f, sink, anchors)
    empty = [name for name, own in (("sink_ref", f.sink_ref), ("source_ref", f.source_ref))
             if not (own or "").strip()]
    new = {"sink_ref": sink or None, "source_ref": origin or None}
    # Provenance only for synthesized values: a source_ref that STAYS empty is not backfilled
    filled = [name for name in empty if new[name]]
    if not filled:
        return {}
    return {**{name: new[name] for name in empty},
            "backfilled_refs": sorted(set(f.backfilled_refs) | set(filled))}


def enrich(f: Finding, cache: FileCache, anchors: dict[str, list[int]],
           reanchorer=None) -> Finding:
    """*f* with its snippet and evidence refs filled in."""
    if reanchorer is not None:
        f = reanchorer.apply(f)
    update: dict = {}
    lines = cache.lines(f.file)
    if lines is not None and not f.code_snippet.strip():
        body = snippet(f, lines)
        if body:
            update["code_snippet"] = body
    update.update(refs(f, anchors))
    return f.model_copy(update=update) if update else f
