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


"""Deterministic gates over a proposed chain that only drop or annotate it, never promote."""
from __future__ import annotations

import itertools
from pathlib import Path

from vvaharness.pipeline.stages.s8 import facts as _facts
from vvaharness.util.counters import COUNTERS


def _repo_root(repo_root: str | Path) -> Path | None:
    """*repo_root* resolved, or None when it cannot be (a symlink loop raises RuntimeError)."""
    try:
        return Path(repo_root).resolve()
    except (OSError, ValueError, RuntimeError):
        return None


def _relative(root: Path, file: str) -> str | None:
    """Absolute *file* as a path under *root*, or None when it lies outside or cannot resolve."""
    try:
        return str(Path(file).resolve().relative_to(root))
    except (OSError, ValueError, RuntimeError):
        return None


def resolve_citation(repo_root: str | Path, file: str, line: int) -> bool:
    """Whether *file*:*line* is a real line of a real file inside the repo."""
    root = _repo_root(repo_root) if file and line >= 1 else None
    if root is None:
        return False

    def _ok(rel: str) -> bool:
        # _file_lines does containment and caches per run: one read per file, not per link
        return len(_facts._file_lines(root, rel)) >= line

    # Only these deterministic rewrites: anything else unresolved IS the fabrication signal wanted
    candidates = [file]
    stripped = file.lstrip("/\\")
    if stripped != file:
        candidates.append(stripped)
    if file.startswith(("/", "\\")) and (rel := _relative(root, file)) is not None:
        candidates.append(rel)
    for cand in (file, stripped):
        head, _, tail = cand.partition("/")
        if tail and head == root.name:
            candidates.append(tail)
    return any(_ok(c) for c in dict.fromkeys(candidates))


def link_ok(link_evidence, steps,
            repo_root: str | Path) -> tuple[bool, int, int]:
    """``(ok, resolved, hops)`` — the one canonical link-coverage predicate, rendered as "N/M"."""
    links = list(link_evidence or [])
    # steps must be the HYDRATED path (else "1/2" beside one hop); resolved uncapped so "3/2" shows
    hops = max(len(steps) - 1, 0)
    resolved = sum(1 for ln in links if resolve_citation(repo_root, ln.file, ln.line))
    return len(links) >= hops and resolved == len(links), resolved, hops


# Prefix-only: a whole-comment line ("# TODO: sanitize") is intention; detect/matcher.py is sibling
_COMMENT_PREFIXES = ("#", "//", "/*", "*", "<!--")


def _line_text(repo_root: str | Path, file: str, line: int) -> str | None:
    """The cited line's text, or None when it cannot be read."""
    # Only plain and leading-slash spellings, never more permissive than the citation gate
    lines = _facts._file_lines(repo_root, file.lstrip("/\\"))
    return lines[line - 1] if 1 <= line <= len(lines) else None


def cited_comment_lines(link_evidence, repo_root: str | Path) -> list[str]:
    """``["file:line", …]`` for citations whose line is wholly a comment."""
    out: list[str] = []
    for ln in (link_evidence or []):
        text = _line_text(repo_root, ln.file, ln.line)
        if text is None:
            continue
        if text.strip().startswith(_COMMENT_PREFIXES):
            out.append(f"{ln.file}:{ln.line}")
    return out


def hardening_steps(steps: list[int], ranked) -> list[int]:
    """Positions in *steps* that are NON-TERMINAL stamped control absences."""
    # The terminal step is exempt: a chain whose OUTCOME is a missing control is legitimate
    return [i for i, s in enumerate(steps[:-1])
            if getattr(ranked[s].finding, "control_absence", False)]


_HARDENING_NOTE = ("Step(s) {pos} of this path describe a missing control "
                   "rather than a capability the attacker carries forward, so "
                   "the path may be a grouping of related findings rather "
                   "than a sequence.")

_LINK_COVERAGE_NOTE = ("{n} of {m} step-to-step hop(s) carry a citation this "
                       "scan could check.")

_COMMENT_CITATION_NOTE = ("Link evidence cites a line that is wholly a comment "
                          "({where}), which documents an intention rather than "
                          "the mechanism.")

# Formatted before the caller's sort, when chain ordinals do not exist yet: it names a finding
NEAR_DUPLICATE_NOTE = ("Ends at the same final step (finding #{n}) as "
                       "{others} other proposed path(s) with a different "
                       "first step.")


def quality_annotations(links, repo_root: str | Path, *, links_ok: bool,
                        resolved: int, hops: int,
                        hardening: list[int]) -> list[str]:
    """The deterministic quality notes for one chain, worst-first, one per failed check."""
    # One entry per CHECK (the report counts them); inputs passed in, not recomputed; counters/site
    out: list[str] = []
    if hardening:
        COUNTERS.bump("s8_chain_hardening_step", len(hardening))
        out.append(_HARDENING_NOTE.format(
            pos=", ".join(str(p + 1) for p in hardening)))
    if not links_ok:
        COUNTERS.bump("s8_chain_link_coverage_short")
        # Two distinct defects: wrong COUNT vs unresolvable citation; empty is a third thing
        if links:
            COUNTERS.bump("s8_chain_link_evidence_missing"
                          if len(links) != hops
                          else "s8_chain_citation_unresolved")
        out.append(_LINK_COVERAGE_NOTE.format(n=resolved, m=hops))
    comment_cites = cited_comment_lines(links, repo_root)
    if comment_cites:
        # Capped: an oversized evidence list must not balloon one note.
        out.append(_COMMENT_CITATION_NOTE.format(
            where=", ".join(comment_cites[:3])))
    return out


# ── near-duplicate chains ────────────────────────────────────────────────────


def near_duplicates(chains: list) -> list[tuple[int, int]]:
    """Index pairs of chains that end at one final step from different first steps."""
    return [(a, b) for (a, ca), (b, cb) in itertools.combinations(enumerate(chains), 2)
            if ca.steps[-1] == cb.steps[-1] and ca.steps[0] != cb.steps[0]]
