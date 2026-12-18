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

"""The graph's code and security facts as one in-memory view the model-facing tools query."""
from __future__ import annotations

import difflib
from collections import defaultdict
from dataclasses import astuple, dataclass, field
from pathlib import PurePosixPath

from vvaharness.codegraph.handle import GraphHandle
from vvaharness.codegraph.security import reach
from vvaharness.codegraph.security.categories import carries_flow, category_of
from vvaharness.models.scan.surface import Sink as SiteModel
from vvaharness.util import logs
from vvaharness.util.counters import COUNTERS
from vvaharness.util.events import Event

log = logs.get_logger(__name__)

_SYMBOLS = ("MATCH (m) WHERE m:Method OR m:Function RETURN m.id AS id, m.name AS name, "
            "m.filePath AS path, m.startLine AS first, m.endLine AS last")
_CLASSES = "MATCH (c:Class) RETURN c.id AS id, c.name AS name"
_FILES = "MATCH (f:File) RETURN f.filePath AS path"
_EDGE = "MATCH (a)-[:{kind}]->(b) RETURN a.id AS a, b.id AS b"
_FLOWS = ("MATCH (s)-[e:STEP_IN_PROCESS]->(p:Process) WHERE p.entryPointScore >= $floor "
          "RETURN s.id AS s, p.id AS p, p.name AS flow, e.step AS step")
_ENTRY_POINTS_QUERY = ("MATCH (d:SecurityEntryPoint) OPTIONAL MATCH (d)-[:OPENS]->(m) RETURN "
                       "m.id AS id, d.name AS label, d.kind AS kind, d.filePath AS path, "
                       "d.line1 AS line1, d.end1 AS end1")
_SINKS = ("MATCH (s:SecuritySink) OPTIONAL MATCH (s)-[:IN_SYMBOL]->(m) "
          "OPTIONAL MATCH (s)-[:CLASSIFIED_AS]->(w:Cwe) RETURN m.id AS id, "
          "s.filePath AS path, s.line1 AS line, s.callee AS callee, s.family AS family, "
          "s.construction AS how, s.reachStatus AS status, s.reachEntry AS entry, "
          "w.cwe AS cwe, s.category AS category")
_SOURCES = ("MATCH (s:SecuritySource) OPTIONAL MATCH (s)-[:IN_SYMBOL]->(m) RETURN "
            "m.id AS id, s.filePath AS path, s.line1 AS line, s.name AS name")

IMPACT_DEPTH = 6
IMPACT_NODES = 400

UNREACHED = {
    reach.STATUS_UNRESOLVED: "no caller found in the graph: dispatched by a framework, by "
                             "name or reflection, or dead code",
    reach.STATUS_INTERNAL: "has callers, but no path from any entry point was found",
    reach.STATUS_IMPORT: "runs at import time, outside any function",
}


@dataclass(frozen=True)
class Sink:
    """One confirmed sink as the enricher stored it."""

    path: str
    line: int
    callee: str
    family: str
    construction: str
    symbol_id: str
    status: str
    entry: str
    cwe: str = ""
    category: str = ""

    def __post_init__(self) -> None:
        """Fill the category from the family for a graph written before categories were stored."""
        if not self.category:
            object.__setattr__(self, "category", category_of(self.family))

    @property
    def flows(self) -> bool:
        """Whether a source reaching this sink is the question, rather than the site's own one."""
        return carries_flow(self.family)

    def as_model(self, *, snippet: bool = False) -> SiteModel:
        """This sink as the pipeline's Sink, carrying its family and category."""
        return SiteModel(file=self.path, line=self.line, function=self.callee,
                         snippet=self.construction if snippet else "",
                         cwe=[self.cwe] if self.cwe else [], family=self.family,
                         category=self.category)


@dataclass(frozen=True)
class Source:
    """One confirmed taint source as the enricher stored it."""

    path: str
    line: int
    name: str
    symbol_id: str


@dataclass(frozen=True)
class Chain:
    """One source the call graph confirms can reach one sink."""

    source: Source
    sink: Sink


@dataclass(frozen=True)
class EntryPointNode:
    """An entry point the enricher found, on a symbol or over an anonymous handler's lines."""

    label: str
    kind: str
    path: str
    line1: int
    end1: int


@dataclass(frozen=True)
class Resolved:
    """A symbol lookup's answer: the symbol, a note on how it was found, or suggestions."""

    symbol_id: str | None
    note: str = ""
    suggestions: tuple[str, ...] = ()


@dataclass
class SecurityView:
    """Everything the tools read, loaded from the graph once per scan."""

    index: reach.CodeIndex = field(default_factory=reach.CodeIndex)
    reached: dict[str, reach.Reach] = field(default_factory=dict)
    entry_points: dict[str, EntryPointNode] = field(default_factory=dict)
    spans: list[EntryPointNode] = field(default_factory=list)
    sinks: list[Sink] = field(default_factory=list)
    sources: list[Source] = field(default_factory=list)
    files: set[str] = field(default_factory=set)
    inferred: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    reverse: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    unreadable: bool = False

    def qualified(self, symbol_id: str) -> str:
        """``path::Class.method``, the form every tool answer names a symbol by."""
        return f"{self.index.symbols[symbol_id].path}::{self.index.label(symbol_id)}"

    def sinks_in(self, symbol_id: str) -> list[Sink]:
        """The confirmed sinks inside *symbol_id*, in line order."""
        return sorted((s for s in self.sinks if s.symbol_id == symbol_id), key=lambda s: s.line)

    def sources_in(self, symbol_id: str) -> list[Source]:
        """The confirmed taint sources inside *symbol_id*, in line order."""
        return sorted((s for s in self.sources if s.symbol_id == symbol_id), key=lambda s: s.line)

    def sources_reaching(self, sink: Sink) -> list[Source]:
        """Taint sources in *sink*'s function or a transitive caller; none for a non-flow site."""
        if not sink.flows or sink.symbol_id not in self.index.symbols:
            return []
        upstream = {sink.symbol_id} | {sid for sid, _h in self.impact(sink.symbol_id, False)}
        return [s for s in self.sources if s.symbol_id in upstream]

    def sinks_reachable_from(self, source: Source) -> list[Sink]:
        """Confirmed data-flow sinks *source*'s own function reaches, or transitively calls."""
        if source.symbol_id not in self.index.symbols:
            return []
        downstream = {source.symbol_id} | {sid for sid, _h in self.impact(source.symbol_id, True)}
        return [s for s in self.sinks if s.flows and s.symbol_id in downstream]

    def chains(self) -> list[Chain]:
        """Every confirmed source the call graph shows reaching a data-flow sink."""
        return [Chain(src, sink) for sink in self.sinks for src in self.sources_reaching(sink)]

    def reach_of(self, symbol_id: str) -> reach.Reach:
        """The walk's answer for *symbol_id*, or the anonymous handler that holds it."""
        found = self.reached.get(symbol_id, reach.Reach(reach.STATUS_UNRESOLVED))
        if found.status == reach.STATUS_REACHED:
            return found
        sym = self.index.symbols[symbol_id]
        span = next((d for d in self.spans if d.path == sym.path
                     and d.line1 <= sym.start <= d.end1), None)
        return reach.handler_reach(span.label) if span else found

    def _callers_of(self) -> dict[str, set[str]]:
        """The reverse of every walkable edge, built on first use."""
        if not self.reverse:
            built: dict[str, set[str]] = defaultdict(set)
            for sid in self.index.symbols:
                for nxt in self.callees(sid):
                    built[nxt].add(sid)
            self.reverse = built
        return self.reverse

    def callees(self, symbol_id: str) -> list[str]:
        """Where execution goes next from *symbol_id*: calls, inferred calls and dispatch."""
        return sorted({n for n, _kind in reach.neighbours(self.index, symbol_id, self.inferred)})

    def callers(self, symbol_id: str) -> list[str]:
        """What can run *symbol_id* next: the reverse of :meth:`callees`."""
        return sorted(self._callers_of().get(symbol_id, ()))

    def impact(self, symbol_id: str, downstream: bool) -> list[tuple[str, int]]:
        """Symbols *symbol_id* can reach (or that reach it), nearest first, bounded."""
        step = self.callees if downstream else self.callers
        depth, queue = {symbol_id: 0}, [symbol_id]
        for current in queue:
            if depth[current] >= IMPACT_DEPTH or len(depth) >= IMPACT_NODES:
                continue
            for nxt in step(current):
                if nxt in self.index.symbols and nxt not in depth:
                    depth[nxt] = depth[current] + 1
                    queue.append(nxt)
        return [(s, depth[s]) for s in queue[1:]]

    def sink_reach(self, sink: Sink) -> reach.Reach:
        """Reached if the enricher stored it so, else the view's walk, else the stored status."""
        if sink.status == reach.STATUS_REACHED:
            return reach.Reach(sink.status, sink.entry)
        if sink.symbol_id in self.index.symbols:
            return self.reach_of(sink.symbol_id)
        return reach.Reach(sink.status or reach.STATUS_UNRESOLVED, sink.entry)

    def normalize(self, file: str) -> str | None:
        """A repo-relative path the graph knows, from whatever form the model passed."""
        clean = file.strip().lstrip("/").removeprefix("./")
        if clean in self.files:
            return clean
        tails = [p for p in self.files if p.endswith("/" + clean) or clean.endswith("/" + p)]
        return tails[0] if len(tails) == 1 else None

    def resolve(self, file: str, symbol: str | None, line: int | None) -> Resolved:
        """The symbol the model means, tolerant of ``Class.method``, a wrong file or a line only."""
        path = self.normalize(file) if file else None
        if path and line and not symbol:
            return self._at_line(path, line)
        if not symbol:
            return Resolved(None, f"pass `symbol` or `line`; {file!r} is "
                                  f"{'known' if path else 'not a file the graph holds'}")
        return self._by_name(path, file, symbol, line)

    def _at_line(self, path: str, line: int) -> Resolved:
        """The innermost function or method around *line* in *path*."""
        sym = reach.innermost((s for s in self.index.symbols.values() if s.path == path), line)
        if sym is None:
            return Resolved(None, f"line {line} of {path} is outside every function the graph "
                                  "holds (module-level code, a template, or config)")
        return Resolved(sym.id)

    def _candidates(self, symbol: str) -> list[str]:
        """Symbols named like *symbol*, honouring a ``Class.`` or ``module::`` qualifier."""
        parts = [p for p in symbol.replace("::", ".").split(".") if p]
        if not parts:
            return []
        name, owner = parts[-1], parts[-2] if len(parts) > 1 else ""
        named = [i for i, s in self.index.symbols.items() if s.name == name]
        owned = [i for i in named if self.index.owner_name(i) == owner]
        return owned or named

    def _by_name(self, path: str | None, file: str, symbol: str, line: int | None) -> Resolved:
        """Same file first, then its directory, then a unique repo-wide match."""
        candidates = self._candidates(symbol)
        here = str(PurePosixPath(path).parent) if path else ""
        tiers = ([c for c in candidates if self.index.symbols[c].path == path],
                 [c for c in candidates if str(PurePosixPath(self.index.symbols[c].path).parent)
                  == here],
                 candidates if len(candidates) == 1 else [])
        found = next((tier for tier in tiers if tier), [])
        if found:
            chosen = min(found, key=lambda c: abs(self.index.symbols[c].start - (line or 0)))
            moved = self.index.symbols[chosen].path != path
            note = f"found in {self.index.symbols[chosen].path}, not {file}" if moved else ""
            others = dict.fromkeys(self.qualified(c) for c in found)
            others.pop(self.qualified(chosen), None)
            return Resolved(chosen, note, tuple(others))
        return self._missing(path, file, symbol, candidates)

    def _missing(self, path: str | None, file: str, symbol: str, candidates: list[str]
                 ) -> Resolved:
        """No unique match: say why, and offer the nearest names the graph does hold."""
        if candidates:
            return Resolved(None, f"{symbol!r} is defined in several files; pass the file",
                            tuple(self.qualified(c) for c in candidates[:8]))
        classes = [cid for cid, name in self.index.class_names.items() if name == symbol]
        if classes:
            methods = [self.qualified(m) for cid in classes
                       for m in self.index.methods_of.get(cid, {}).values()]
            return Resolved(None, f"{symbol!r} is a class; ask about one of its methods",
                            tuple(methods[:12]))
        ids = [i for i, s in self.index.symbols.items() if s.path == path] or list(
            self.index.symbols)
        pool = {self.index.label(i) for i in ids} | {self.index.symbols[i].name for i in ids}
        close = difflib.get_close_matches(symbol.replace("::", "."), sorted(pool), n=5)
        return Resolved(None, f"no function or method {symbol!r} in "
                              f"{path or file}; the graph holds functions, methods and classes "
                              "only", tuple(close))


def _rows(handle: GraphHandle, cypher: str, params: dict | None = None) -> list[dict]:
    """One query's rows as dicts."""
    return [r.to_dict() for r in handle.graph.cypher(cypher, params or {}).rows]


def _int(value: object, default: int = 0) -> int:
    """An int-valued graph property, tolerating its absence."""
    return value if isinstance(value, int) else default


def _twins(symbols: dict[str, reach.Symbol]) -> dict[str, str]:
    """Each extra node the SDK emits for one decorated definition, mapped onto the outer span."""
    groups: dict[tuple[str, str, int], list[reach.Symbol]] = defaultdict(list)
    for sym in symbols.values():
        groups[(sym.path, sym.name, sym.end)].append(sym)
    aliases = {}
    for group in groups.values():
        outer = min(group, key=lambda s: (s.start, s.id))
        aliases.update({s.id: outer.id for s in group if s.id != outer.id})
    return aliases


def _load_symbols(handle: GraphHandle, index: reach.CodeIndex) -> dict[str, str]:
    """Functions, methods, classes and the walkable edges between them; graph rows are 0-based."""
    for row in _rows(handle, _SYMBOLS):
        if isinstance(row.get("path"), str) and isinstance(row.get("first"), int):
            first = row["first"]
            index.symbols[row["id"]] = reach.Symbol(row["id"], str(row.get("name") or ""),
                                                    row["path"], first + 1,
                                                    _int(row.get("last"), first) + 1, "")
    aliases = _twins(index.symbols)
    for twin in aliases:
        del index.symbols[twin]
    index.class_names = {r["id"]: str(r.get("name") or "") for r in _rows(handle, _CLASSES)}
    _load_edges(handle, index, aliases)
    return aliases


def _canon(aliases: dict[str, str], value: object) -> str:
    """A row's node id moved onto its canonical twin."""
    key = str(value or "")
    return aliases.get(key, key)


def _load_edges(handle: GraphHandle, index: reach.CodeIndex, aliases: dict[str, str]) -> None:
    """The walkable edges, each end moved onto its canonical node; twin-to-twin edges dropped."""
    for kind in ("CALLS", "OVERRIDES", "INHERITS", "HAS_METHOD"):
        for row in _rows(handle, _EDGE.format(kind=kind)):
            src, dst = _canon(aliases, row["a"]), _canon(aliases, row["b"])
            if src != dst:
                reach.add_edge(index, kind, src, dst)


def _load_flows(handle: GraphHandle, index: reach.CodeIndex, aliases: dict[str, str]) -> None:
    """High-score Process steps, keeping step 1 as the flow's own entry."""
    for row in _rows(handle, _FLOWS, {"floor": reach.ENTRY_SCORE_MIN}):
        reach.add_flow_step(index, _canon(aliases, row["s"]), str(row.get("flow") or ""),
                            row.get("step"))


def _load_entry_points(handle: GraphHandle, view: SecurityView, aliases: dict[str, str]
                       ) -> dict[str, str]:
    """Entry points by symbol, and the anonymous-handler spans no symbol carries."""
    labels: dict[str, str] = {}
    for row in _rows(handle, _ENTRY_POINTS_QUERY):
        entry_point = EntryPointNode(str(row.get("label") or ""), str(row.get("kind") or ""),
                                     str(row.get("path") or ""), _int(row.get("line1")),
                                     _int(row.get("end1"), _int(row.get("line1"))))
        sid = _canon(aliases, row.get("id"))
        if sid in view.index.symbols:
            view.entry_points.setdefault(sid, entry_point)
            labels.setdefault(sid, entry_point.label)
        elif row.get("id") is None:
            view.spans.append(entry_point)
    return labels


def _load_sinks(handle: GraphHandle, aliases: dict[str, str]) -> list[Sink]:
    """Every SecuritySink the enricher wrote, in a total order, on its symbol's canonical node."""
    return sorted((Sink(str(r.get("path") or ""), _int(r.get("line")), str(r.get("callee") or ""),
                 str(r.get("family") or ""), str(r.get("how") or ""),
                 _canon(aliases, r.get("id")),
                 str(r.get("status") or ""), str(r.get("entry") or ""), str(r.get("cwe") or ""),
                 str(r.get("category") or ""))
            for r in _rows(handle, _SINKS)), key=astuple)


def _load_sources(handle: GraphHandle, aliases: dict[str, str]) -> list[Source]:
    """Every SecuritySource the enricher wrote, in a total order, on its symbol's canonical node."""
    return sorted((Source(str(r.get("path") or ""), _int(r.get("line")), str(r.get("name") or ""),
                  _canon(aliases, r.get("id")))
           for r in _rows(handle, _SOURCES)), key=astuple)


def build_view(handle: GraphHandle) -> SecurityView:
    """The whole view from a built graph: symbols, edges, entry points, sinks, and reach."""
    view = SecurityView()
    aliases = _load_symbols(handle, view.index)
    _load_flows(handle, view.index, aliases)
    labels = _load_entry_points(handle, view, aliases)
    inferred = [(_canon(aliases, r["a"]), _canon(aliases, r["b"]))
                for r in _rows(handle, _EDGE.format(kind="INFERRED_CALL"))]
    view.reached = reach.walk(view.index, reach.find_entry_points(view.index, labels), inferred)
    for src, dst in inferred:
        view.inferred[src].add(dst)
    view.sinks = _load_sinks(handle, aliases)
    view.sources = _load_sources(handle, aliases)
    view.files = {r["path"] for r in _rows(handle, _FILES) if isinstance(r.get("path"), str)}
    return view


def _build_or_none(handle: GraphHandle) -> SecurityView | None:
    """The view, or None (warned once and counted) when the graph cannot be read."""
    try:
        return build_view(handle)
    except Exception as exc:
        COUNTERS.bump("security_view_unavailable")
        log.warning(Event.SECURITY_INDEX_UNAVAILABLE, reason=f"{type(exc).__name__}: {exc}"[:500])
        return None


def view_for(handle: GraphHandle) -> SecurityView:
    """The scan's view, built on first use and cached on the handle; empty when unreadable."""
    if handle.security_view is None:
        handle.security_view = _build_or_none(handle) or SecurityView(unreadable=True)
    return handle.security_view


__all__ = ["UNREACHED", "Chain", "EntryPointNode", "Resolved", "SecurityView", "Sink", "Source",
           "build_view", "view_for"]
