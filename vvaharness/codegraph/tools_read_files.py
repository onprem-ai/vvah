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


"""ReadFiles: many files' content in one call, under a hard total-byte budget."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from langchain_core.tools import BaseTool, tool

from vvaharness.backends.llm.tools import _read
from vvaharness.codegraph.security.view import SecurityView
from vvaharness.report.redact import redact_counts
from vvaharness.scope import resolve_inventory_path

#: Hard ceiling on one call's total returned content, independent of what the caller asks for.
DEFAULT_MAX_TOTAL_CHARS = 40_000
#: Per-file cap within that budget, so one huge file cannot crowd out every other candidate.
DEFAULT_MAX_CHARS_PER_FILE = 8_000
#: Candidates considered when *path* names a directory prefix rather than explicit *paths*.
DEFAULT_LIMIT = 20


@dataclass(frozen=True)
class ReadFilesResult:
    """One ``ReadFiles`` call's answer: what was read, what was not, and why."""

    included: dict[str, str]
    skipped: list[str]
    chars_returned: int
    total_candidates: int


def _candidates(view: SecurityView, repo_root: str, paths: list[str] | None,
                path: str, limit: int) -> list[str]:
    """In-scope repo-relative paths to attempt: *paths* resolved, else *path* as a prefix."""
    if paths:
        resolved = (resolve_inventory_path(repo_root, p, view.files) for p in paths)
        return sorted({p for p in resolved if p in view.files})
    prefix = path.strip().rstrip("/")
    matches = sorted(p for p in view.files
                      if not prefix or p == prefix or p.startswith(prefix + "/"))
    return matches[:limit]


def _read_one(repo_root: Path, rel: str, max_chars: int) -> str | None:
    """*rel*'s redacted content, capped at *max_chars*; None when the native read refuses it."""
    body = _read(repo_root, rel)
    if body.startswith("ERROR:"):
        return None
    text = redact_counts(body)[0]
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + f"\n…(truncated, {len(text)} chars total)"


def _batched_read(repo_root: Path, candidates: list[str], max_chars_per_file: int,
                  max_total_chars: int) -> ReadFilesResult:
    """Reads *candidates* in order until *max_total_chars* would be exceeded."""
    included: dict[str, str] = {}
    skipped: list[str] = []
    budget = max_total_chars
    for rel in candidates:
        if budget <= 0:
            skipped.append(rel)
            continue
        text = _read_one(repo_root, rel, min(max_chars_per_file, budget))
        if text is None:
            skipped.append(rel)
            continue
        included[rel] = text
        budget -= len(text)
    return ReadFilesResult(included, skipped, max_total_chars - max(budget, 0), len(candidates))


def read_files(view: SecurityView, repo_root: str, *, paths: list[str] | None = None,  # noqa: PLR0913
               path: str = "", limit: int = DEFAULT_LIMIT,
               max_chars_per_file: int = DEFAULT_MAX_CHARS_PER_FILE,
               max_total_chars: int = DEFAULT_MAX_TOTAL_CHARS) -> ReadFilesResult:
    """The function behind ``ReadFiles``; the coverage gate also calls it for its injections."""
    candidates = _candidates(view, repo_root, paths, path, limit)
    return _batched_read(Path(repo_root).resolve(), candidates, max_chars_per_file, max_total_chars)


def build_read_files_tool(view_fn, repo_root_fn, on_unreadable=None) -> BaseTool:  # noqa: ANN001
    """Builds ``ReadFiles`` with late-bound view/root thunks matching other graph tools."""

    @tool
    def ReadFiles(  # noqa: N802
        paths: list[str] | None = None, path: str = "", limit: int = DEFAULT_LIMIT,
    ) -> dict:
        """Read many files at once; pass `paths` list or a directory `path` prefix; returns up to ~40,000 chars total, skipped files listed separately."""  # noqa: E501
        view = view_fn()
        if view.unreadable:
            if on_unreadable is not None:
                return on_unreadable()
            return {"error": "security index unavailable"}
        result = read_files(view, repo_root_fn(), paths=paths, path=path, limit=limit)
        return {"files": result.included, "skipped": result.skipped,
                "chars_returned": result.chars_returned,
                "total_candidates": result.total_candidates}

    return ReadFiles


__all__ = ["ReadFilesResult", "build_read_files_tool", "read_files"]
