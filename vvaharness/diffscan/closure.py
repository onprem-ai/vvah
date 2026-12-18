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

"""Code-graph closure: widen a changed-file set, and resolve a file:line to its enclosing symbol."""
# Both operations are genuinely new surface over the live ``context_graph_sdk``
# graph: the data and the exact enclosing-range predicate already exist (the
# same ``File-[:DEFINES]->(Symbol)`` join and ``startLine``/``endLine``
# properties ``codegraph/queries.py`` already uses nearby), but no VVAH query
# asked for either shape before this. ``codegraph.build.graph_is_degenerate``
# is reused rather than reimplemented for the degenerate-graph fallback.
#
# Fault-tolerance contract: every graph query here is wrapped so a timeout,
# resource-limit, or genuinely unexpected failure never crashes the whole scan.
# For the closure-widening path (:func:`closure_files` and everything it
# calls), the SAFE default on any such failure is ``truncated=True`` -- an
# incomplete closure must read the same as a known-truncated one, since both
# mean "this widening cannot be trusted," and the caller (``diffscan/plan.py``)
# responds to either by forcing a full scan rather than silently narrowing
# scope. :func:`enclosing_symbol` (tier-1 matching, not closure widening) has
# its own natural "nothing found" sentinel (``None``) to fall back to instead.
from __future__ import annotations

from collections.abc import Callable, Collection
from dataclasses import dataclass
from functools import partial
from typing import TypeVar

from vvaharness.codegraph.handle import GraphHandle
from vvaharness.context_graph_sdk import ImpactDirection, ImpactLimits, SymbolSelector
from vvaharness.context_graph_sdk.errors import (
    QueryResourceLimitError,
    QueryTimeoutError,
    StructuredQueryLimitError,
)
from vvaharness.context_graph_sdk.query.context import symbol_label_predicate
from vvaharness.context_graph_sdk.query.contracts import QueryLimits
from vvaharness.context_graph_sdk.symbols import SYMBOL_LABELS
from vvaharness.util import logs

log = logs.get_logger(__name__)

_T = TypeVar("_T")

#: A timeout can come from the host (a stall, a laptop waking from sleep, load), not from the
#: graph, so a closure query gets this many more tries, each with a fresh deadline, before the
#: closure reads as truncated. A resource limit (``QueryResourceLimitError``: worker memory,
#: rows, response bytes) and a structured traversal bound (``StructuredQueryLimitError``) are
#: properties of the query, so they are never retried.
_TRANSIENT_RETRIES = 1

#: The SDK's own ImpactLimits.max_depth bound is 1-10; closure_depth: 0 means
#: "closure disabled" at the VVAH config layer and must short-circuit before
#: ever constructing an ImpactLimits (passing 0 there raises ModelValidationError).
MAX_CLOSURE_DEPTH = 10

# Only nodes impact() can resolve: the same symbol test as the SDK's select_symbol
_SYMBOLS_IN_FILES_QUERY = f"""
MATCH (f:File)-[:DEFINES]->(s)
WHERE f.filePath IN $paths AND s.startLine IS NOT NULL
  AND {symbol_label_predicate("s")}
RETURN s.id AS id, s.name AS name, f.filePath AS file,
       s.startLine AS startLine, s.endLine AS endLine
"""

_IMPORTERS_OF_QUERY = """
MATCH (importer:File)-[:IMPORTS]->(target:File {filePath: $file})
RETURN DISTINCT importer.filePath AS path
"""

# Innermost (smallest span) wins when ranges nest, matching the semgrep
# enricher's own span-match convention (plugins/semgrep/enricher.py).
# Start line and local id break a span tie, so every scan gets the same symbol
_ENCLOSING_TEMPLATE = """
MATCH (s)
WHERE s.filePath = $file AND s.startLine <= $line0 AND s.endLine >= $line0{labels}
RETURN s.id AS id, s.localId AS localId, s.name AS name, s.startLine AS startLine,
       s.endLine AS endLine
ORDER BY s.endLine - s.startLine, s.startLine, s.localId
LIMIT 1
"""
_ENCLOSING_SYMBOL_QUERY = _ENCLOSING_TEMPLATE.format(labels="")
_ENCLOSING_LABELLED_QUERY = _ENCLOSING_TEMPLATE.format(
    labels="\n  AND any(label IN labels(s) WHERE label IN $labels)")

#: Wide enough for a closure BFS fan-out without approaching the SDK's own
#: MAX_QUERY_ROWS (100_000); well above the 1_000-row workspace default.
_CLOSURE_ROW_LIMIT = 20_000
_CLOSURE_QUERY_LIMITS = QueryLimits(
    timeout_seconds=30.0, memory_bytes=1024 * 1024 * 1024,
    row_limit=_CLOSURE_ROW_LIMIT, byte_limit=1024 * 1024)


def _retrying(call: Callable[[], _T], what: str) -> _T:
    """*call*'s result, tried again on a query timeout; the last error is raised."""
    for attempt in range(1, _TRANSIENT_RETRIES + 1):
        try:
            return call()
        except QueryTimeoutError as exc:
            log.warning("closure: %s raised %s (%s), try %d of %d", what, type(exc).__name__,
                        exc, attempt, _TRANSIENT_RETRIES + 1)
    return call()


@dataclass(frozen=True)
class EnclosingSymbol:
    """The innermost symbol enclosing a file:line, 1-based on both ends."""
    name: str
    start_line: int
    end_line: int
    local_id: str = ""


def symbols_in_files(handle: GraphHandle, paths: list[str]) -> tuple[list[tuple[str, str]], bool]:
    """``(symbol_id, file)`` pairs for every symbol ``DEFINES``-joined to a path in *paths*."""
    # Returns ``(pairs, truncated)``. A query failure of any kind (timeout, resource
    # limit, or otherwise) is treated the same as a truncated result -- an incomplete
    # seed-symbol set must never read as "there were no symbols here at all".
    if not paths:
        return [], False
    try:
        result = _retrying(partial(
            handle.graph.cypher, _SYMBOLS_IN_FILES_QUERY,
            {"paths": paths, "symbolLabels": sorted(SYMBOL_LABELS)}, limits=_CLOSURE_QUERY_LIMITS),
            "symbols_in_files query")
    except Exception:
        log.warning("closure: symbols_in_files query failed", exc_info=True)
        return [], True
    out: list[tuple[str, str]] = []
    for row in result.rows:
        values = row.to_dict()
        sid, file = values.get("id"), values.get("file")
        if isinstance(sid, str) and isinstance(file, str):
            out.append((sid, file))
    return out, result.truncated


def _impact_files(handle: GraphHandle, symbol_id: str, direction: ImpactDirection,
                  depth: int) -> tuple[set[str], bool]:
    """Files reachable from *symbol_id* in *direction*, and whether the query hit a limit."""
    # ``impact()`` only ever RAISES ``StructuredQueryLimitError`` on an
    # exceeded bound; it has no truncated-result return path the way
    # ``cypher()`` does. A limit hit here means the closure for this seed is
    # incomplete, which the caller must treat the same as a truncated
    # ``cypher()`` call -- force a full scan rather than silently under-widen.
    try:
        res = _retrying(partial(
            handle.graph.impact, SymbolSelector(symbol_id), direction,
            limits=ImpactLimits(max_depth=depth, candidate_limit=1,
                                max_nodes=5_000, max_edges=10_000, max_paths=2_000),
            relationship_types=("CALLS", "IMPORTS")), f"impact() for symbol {symbol_id}")
    except (StructuredQueryLimitError, QueryTimeoutError, QueryResourceLimitError) as exc:
        # Sibling limit-exceeded types, not subclasses of one another -- all three mean
        # the same thing here: this seed's closure could not be computed in full. The log
        # names which one, since a deadline and a graph bound need different remedies
        log.warning("closure: impact() for symbol %s gave up on %s (%s)", symbol_id,
                    type(exc).__name__, exc)
        return set(), True
    except Exception:
        # Any other, genuinely unexpected failure: one bad seed symbol must not sink
        # the whole closure -- but the safe default on something unanticipated is to
        # assume the closure MIGHT be incomplete, not that it's known-complete, so
        # this reads as truncated too (triggering the same force-full fallback).
        log.warning("closure: impact() failed for symbol %s", symbol_id, exc_info=True)
        return set(), True
    files = {e.file_path for e in res.affected if e.file_path}
    return files, False


def _call_closure(handle: GraphHandle, seeds: list[tuple[str, str]],
                  depth: int) -> tuple[set[str], bool]:
    """Files reachable from every seed symbol via CALLS/IMPORTS, both directions."""
    # Stops checking further seeds/directions as soon as one comes back truncated --
    # the eventual outcome (force a full scan) is already determined at that point, so
    # there's nothing to gain from running the remaining queries.
    widened: set[str] = set()
    truncated = False
    for symbol_id, _file in seeds:
        if truncated:
            break
        for direction in (ImpactDirection.UPSTREAM, ImpactDirection.DOWNSTREAM):
            files, trunc = _impact_files(handle, symbol_id, direction, depth)
            widened |= files
            if trunc:
                truncated = True
                break
    return widened, truncated


def _importer_closure(handle: GraphHandle,  # noqa: PLR0912
                      seed_paths: list[str]) -> tuple[set[str], bool]:
    """Files that directly import any of *seed_paths* (one hop, file-level)."""
    # A query failure for one seed path (timeout, resource limit, or otherwise) marks
    # the whole result truncated -- an incomplete importer closure is unsafe to trust
    # for the paths it DID cover too, same reasoning as :func:`_impact_files`.
    widened: set[str] = set()
    truncated = False
    for seed_path in seed_paths:
        if truncated:
            break
        try:
            result = _retrying(partial(
                handle.graph.cypher, _IMPORTERS_OF_QUERY, {"file": seed_path},
                limits=_CLOSURE_QUERY_LIMITS), f"importer query for {seed_path}")
        except Exception:
            log.warning("closure: importer query failed for %s", seed_path, exc_info=True)
            truncated = True
            break
        truncated = truncated or result.truncated
        for row in result.rows:
            path = row.to_dict().get("path")
            if isinstance(path, str):
                widened.add(path)
    return widened, truncated


def closure_files(handle: GraphHandle, seed_paths: list[str],  # noqa: PLR0911
                  depth: int) -> tuple[set[str], bool]:
    """Files reachable from *seed_paths* within *depth* hops of CALLS/IMPORTS."""
    # Returns ``(files, truncated)``. ``depth <= 0`` returns an empty closure
    # (no widening) without touching the graph at all -- the caller's own
    # ``changed UNION closure`` union already carries *seed_paths* themselves.
    if depth <= 0 or not seed_paths:
        return set(), False
    depth = min(depth, MAX_CLOSURE_DEPTH)
    seeds, seeds_truncated = symbols_in_files(handle, seed_paths)
    # Minor perf: the eventual outcome (force full) is already determined once
    # anything upstream came back truncated -- skip the remaining queries rather than
    # running them only to discard the result.
    if seeds_truncated:
        return set(), True
    calls_widened, calls_truncated = _call_closure(handle, seeds, depth)
    if calls_truncated:
        return set(), True
    imports_widened, imports_truncated = _importer_closure(handle, seed_paths)
    widened = calls_widened | imports_widened
    return widened - set(seed_paths), imports_truncated


def query_enclosing_symbol(handle: GraphHandle, file: str, line1: int,
                           labels: Collection[str] = ()) -> EnclosingSymbol | None:
    """The innermost symbol enclosing 1-based *line1* in *file*, of one of *labels* when given."""
    # ``None`` when nothing encloses it. A query error reaches the caller.
    params: dict[str, object] = {"file": file, "line0": line1 - 1}
    query = _ENCLOSING_SYMBOL_QUERY
    if labels:
        query, params["labels"] = _ENCLOSING_LABELLED_QUERY, sorted(labels)
    rows = handle.graph.cypher(query, params, limits=_CLOSURE_QUERY_LIMITS).rows
    if not rows:
        return None
    values = rows[0].to_dict()
    name, start, end = values.get("name"), values.get("startLine"), values.get("endLine")
    if not isinstance(name, str) or not isinstance(start, int) or not isinstance(end, int):
        return None
    local_id = values.get("localId")
    # SDK symbol lines are 0-based; EnclosingSymbol's contract is 1-based on both ends,
    # matching Finding.line_start/line_end and SARIF.
    return EnclosingSymbol(name=name, start_line=start + 1, end_line=end + 1,
                           local_id=local_id if isinstance(local_id, str) else "")


def enclosing_symbol(handle: GraphHandle, file: str, line1: int) -> EnclosingSymbol | None:
    """The innermost symbol enclosing 1-based *line1* in *file*."""
    # ``None`` when nothing encloses it.
    try:
        return query_enclosing_symbol(handle, file, line1)
    except Exception:
        # Not closure-widening -- this is tier-1 matching, which already has its own
        # fallback-to-tier-2 contract (reconcile.py's _enclosing_key). "nothing
        # encloses it" (None) is this function's own natural, pre-existing sentinel
        # for exactly this situation, so there's no need to invent another one.
        log.warning("closure: enclosing_symbol query failed for %s:%s", file, line1,
                   exc_info=True)
        return None
