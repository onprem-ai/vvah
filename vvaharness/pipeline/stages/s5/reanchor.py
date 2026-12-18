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

"""Deterministic sink-line re-anchor for header-anchored findings."""
from __future__ import annotations

import ast
from dataclasses import dataclass

from vvaharness.codegraph.handle import GraphHandle
from vvaharness.codegraph.security import ruleset
from vvaharness.codegraph.security.view import view_for
from vvaharness.models import Finding
from vvaharness.models.scan._coerce import _coerce_int
from vvaharness.pipeline import reconcile
from vvaharness.pipeline.stages.s5.enrich import FileCache, snippet
from vvaharness.rules.cwe import same_weakness
from vvaharness.util.counters import COUNTERS


def sink_lines_by_family(graph_handle: GraphHandle | None) -> dict[tuple[str, str], list[int]]:
    """``(file, family) -> sorted sink lines``, read from the graph's SecuritySink nodes."""
    by_family: dict[tuple[str, str], list[int]] = {}
    if graph_handle is None:
        return by_family
    for s in view_for(graph_handle).sinks:
        by_family.setdefault((s.path, s.family), []).append(s.line)
    for lines in by_family.values():
        lines.sort()
    return by_family


def sink_ref_line(f: Finding) -> int:
    """The line of *f*'s same-file `sink_ref`, or 0."""
    path, _, ln = (f.sink_ref or "").strip().rpartition(":")
    # int() of a non-ASCII digit or a 4,300-digit string raises, and sink_ref is the model's text
    return _coerce_int(ln, 0) if path == f.file else 0


def site_keys_by_line(graph_handle: GraphHandle | None) -> dict[tuple[str, int], str]:
    """``(file, line) -> Sink.site_key()`` for every sink in the graph."""
    by_line: dict[tuple[str, int], str] = {}
    if graph_handle is None:
        return by_line
    for s in view_for(graph_handle).sinks:
        by_line[(s.path, s.line)] = s.as_model().site_key()
    return by_line


def _header_start(node: ast.AST) -> int:
    """The scope's first header line — its earliest decorator, else its keyword line."""
    decorators = getattr(node, "decorator_list", [])
    linenos = [d.lineno for d in decorators] + [node.lineno]
    return min(linenos)


def _first_body_line(scope: ast.AST) -> int:
    """The first line of *scope*'s body — its first statement's own header."""
    return _header_start(scope.body[0])


_SCOPE_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _innermost_scope(scopes: list[tuple[int, int, ast.AST]],
                     line: int) -> tuple[ast.AST | None, int, int]:
    """The innermost scope whose header..end range contains *line*, plus its header and end."""
    best: ast.AST | None = None
    best_header = best_end = 0
    for header, end, node in scopes:
        if header <= line <= end and (best is None or header >= best_header):
            best, best_header, best_end = node, header, end
    return best, best_header, best_end


def _sink_lines_in_scope(all_lines: list[int], opaque: list[tuple[int, int, ast.AST]],
                        scope: ast.AST, header: int, end: int) -> list[int]:
    """Graph-known sink lines in *scope*'s own body, excluding nested functions, lambdas and classes other than its own methods."""
    body_start = _first_body_line(scope)
    direct_methods = set(scope.body) if isinstance(scope, ast.ClassDef) else set()
    nested = [(h, e) for h, e, node in opaque
             if node is not scope and header < h and e <= end and node not in direct_methods]
    return [ln for ln in all_lines
            if body_start <= ln <= end and not any(h <= ln <= e for h, e in nested)]


def families_for(cwe: str) -> list[str]:
    """Shipped sink families *cwe* could belong to, direct match first, since several rule CWEs share one MITRE weakness key."""
    index = ruleset.cwe_family_index()
    families = [index[cwe]] if cwe in index else []
    families += [f for c, f in index.items() if c != cwe and f not in families
                and same_weakness(cwe, c)]
    return families


# Findings arrive grouped by file, so a small window keeps the hit rate while capping live trees.
_MAX_PARSED_FILES = 16


@dataclass
class _ParsedFile:
    """One file's scope index, evicted as a unit."""

    # (header_start, end_lineno, node) per scope: FunctionDef/AsyncFunctionDef/ClassDef only.
    scopes: list[tuple[int, int, ast.AST]]
    # `scopes` plus every Lambda -- never itself an anchor target, always opaque to its parent.
    opaque: list[tuple[int, int, ast.AST]]


class Reanchorer:
    """Applies the re-anchor rule to one finding at a time; all state is per-run caches."""

    def __init__(self, cache: FileCache, by_family: dict[tuple[str, str], list[int]],
                 max_move: int,
                 by_line_site_key: dict[tuple[str, int], str] | None = None):
        self._cache = cache
        self._by_family = by_family
        self._max_move = max_move
        self._by_line_site_key = by_line_site_key or {}
        # LRU-bounded; a failure caches None so a bad file is parsed once, not once per finding.
        self._parsed: dict[str, _ParsedFile | None] = {}

    def _recomputed_site_key(self, f: Finding, line: int) -> str:
        """*f*'s key at its corrected line: a known sink there, else S4's `file:line:category` shape."""
        key = self._by_line_site_key.get((f.file, line), "")
        if key:
            return key
        return reconcile.category_site_key(f.file, line, f.cwe, f.vuln_class.value)

    def _file(self, rel: str) -> _ParsedFile | None:
        """*rel*'s scope index, or None when unreadable, non-Python, or pathological."""
        if rel in self._parsed:
            self._parsed[rel] = parsed = self._parsed.pop(rel)  # LRU touch
            return parsed
        lines = self._cache.lines(rel)
        parsed = None
        if lines is not None:
            try:
                tree = ast.parse("\n".join(lines))
                nodes = list(ast.walk(tree))
                scopes = [(_header_start(n), getattr(n, "end_lineno", None) or n.lineno, n)
                         for n in nodes if isinstance(n, _SCOPE_NODES)]
                lambdas = [(n.lineno, getattr(n, "end_lineno", None) or n.lineno, n)
                          for n in nodes if isinstance(n, ast.Lambda)]
                parsed = _ParsedFile(scopes=scopes, opaque=scopes + lambdas)
            # SyntaxError covers python2-only files; the rest are ast.parse's hostile-input modes
            except (SyntaxError, ValueError, MemoryError, RecursionError):
                parsed = None
        self._parsed[rel] = parsed
        if len(self._parsed) > _MAX_PARSED_FILES:
            del self._parsed[next(iter(self._parsed))]
        return parsed

    def _own_sink_line(self, f: Finding) -> int | None:
        """The line of *f*'s s4-provided same-file sink_ref, or None (use the patterns)."""
        line = sink_ref_line(f)
        lines = self._cache.lines(f.file)
        if lines is None or not 1 <= line <= len(lines):
            return None
        return line

    def _family_lines(self, file: str, cwe: str) -> list[int] | None:
        """Graph-known sink lines for whichever of *cwe*'s candidate families this file has."""
        for family in families_for(cwe):
            lines = self._by_family.get((file, family))
            if lines:
                return lines
        return None

    def apply(self, f: Finding) -> Finding:
        """*f* re-anchored to its nearest in-scope sink call, or *f* unchanged."""
        # A same-file sink_ref is a CANDIDATE, never a veto: header gate and move cap still bound it
        own_sink = self._own_sink_line(f)
        family_lines = None
        if own_sink is None:
            family_lines = self._family_lines(f.file, f.cwe)
            if not family_lines:
                COUNTERS.bump("s5_reanchor_no_pattern")
                return f
        parsed = self._file(f.file) if f.file.endswith(".py") else None
        if parsed is None:
            COUNTERS.bump("s5_reanchor_unparsed")
            return f
        line = max(1, int(f.line_start))
        scope, header, end = _innermost_scope(parsed.scopes, line)
        if scope is None:
            COUNTERS.bump("s5_reanchor_no_scope")
            return f
        # Upper bound EXCLUSIVE (first body stmt is deliberate); max(header+1) keeps one-line suites
        if not header <= line < max(_first_body_line(scope), header + 1):
            COUNTERS.bump("s5_reanchor_body_anchored")
            return f
        # own_sink on a header IS the mis-anchor to fix; `<` exempts a one-line suite (header=body)
        if own_sink is not None and own_sink == line and line < _first_body_line(scope):
            COUNTERS.bump("s5_reanchor_own_sink_is_header")
            own_sink = None
            family_lines = self._family_lines(f.file, f.cwe)
            if not family_lines:
                COUNTERS.bump("s5_reanchor_no_pattern")
                return f
        if own_sink is not None:
            COUNTERS.bump("s5_reanchor_own_sink_ref")
            candidates = [own_sink]
        else:
            candidates = _sink_lines_in_scope(family_lines, parsed.opaque, scope, header, end)
        if not candidates:
            COUNTERS.bump("s5_reanchor_no_sink")
            return f
        sink = min(candidates, key=lambda ln: (abs(ln - line), ln))
        if sink == line:
            COUNTERS.bump("s5_reanchor_already_at_sink")
            return f
        if abs(sink - line) > self._max_move:
            COUNTERS.bump("s5_reanchor_capped")
            return f
        update: dict = {"line_start": sink, "line_end": max(int(f.line_end), sink)}
        if not (f.sink_ref or "").strip():
            # Marked backfilled to carry the same provenance enrich's own ref fill mints.
            update["sink_ref"] = f"{f.file}:{sink}"
            update["backfilled_refs"] = sorted(set(f.backfilled_refs) | {"sink_ref"})
        moved = f.model_copy(update=update)
        # Recenter the snippet so s6 reads the sink statement, not the header.
        moved.code_snippet = snippet(moved, self._cache.lines(f.file) or [])
        # The key was built at the old coordinates; rebuild it at the sink the finding now names.
        moved.site_key = self._recomputed_site_key(moved, sink)
        COUNTERS.bump("s5_sink_reanchored")
        return moved
