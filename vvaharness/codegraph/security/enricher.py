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

"""The built-in GraphEnricher writing confirmed sinks, entry points and their reach to the graph."""
from __future__ import annotations

import os
import re
import stat
import time
from dataclasses import dataclass
from pathlib import Path

from vvaharness.codegraph.security import engine, reach, ruleset
from vvaharness.codegraph.security import entry_points as entry_point_map
from vvaharness.codegraph.security.categories import GRAPH_LABELS, category_of
from vvaharness.codegraph.security.engine import RawEntryPoint, RawSink, RawSource
from vvaharness.context_graph_sdk.identity import ProjectId, make_local_id
from vvaharness.context_graph_sdk.models import (
    GraphEdge,
    GraphMutation,
    GraphNode,
    freeze_properties,
)
from vvaharness.context_graph_sdk.pipeline import PluginContext
from vvaharness.context_graph_sdk.plugins import PluginMetadata, PluginPhase
from vvaharness.util import logs
from vvaharness.util.counters import COUNTERS
from vvaharness.util.events import Event
from vvaharness.util.paths import within_repo

log = logs.get_logger(__name__)

SINK_LABEL = "SecuritySink"
ENTRY_POINT_LABEL = "SecurityEntryPoint"
SCAN_LABEL = "SecurityScan"
CWE_LABEL = "Cwe"
SOURCE_LABEL = "SecuritySource"

IN_SYMBOL = "IN_SYMBOL"
OPENS = "OPENS"
INFERRED_CALL = "INFERRED_CALL"
CLASSIFIED_AS = "CLASSIFIED_AS"

MAX_SINKS = 4_000
MAX_ENTRY_POINTS = 2_400
MAX_SOURCES = 3_500
MAX_EDGES = 18_000
_MAX_NOTE_CHARS = 1_000
MAX_SOURCE_BYTES = 1_000_000
MAX_LINE_CHARS = 1_000
MAX_SCRIPT_LINE_CHARS = 300
MAX_DOTFILES = 200
_DOTFILE = re.compile(r"^\.env(\..+)?$")
_PRUNED_DIRS = frozenset({".git", "node_modules", "vendor", "dist", "build", ".venv", "venv",
                          "__pycache__", "third_party"})
_SKIPPED_PATHS = re.compile(
    r"(^|/)(tests?|__tests__|spec|testdata|node_modules|bower_components|vendor|third_party|dist|"
    r"build)/|(^|/)(static|public|assets)/(.+/)?(lib|libs|vendors?)/"
    r"|(^|/)src/test/|(^|/)test_[^/]*\.py$|(^|/)(tests|conftest)\.py$|_tests?\.(py|go)$"
    r"|\.(test|spec)\.[jt]sx?$"
    r"|\.min\.js$|\.bundle\.js$")
_LIBRARY_BANNER = re.compile(
    r"(?is)\A\s*/\*(?:(?=(?:(?!\*/).)*?\bv?\d+\.\d+\.\d+)(?=(?:(?!\*/).)*?(?:license|^!))"
    r"|!(?=(?:(?!\*/).)*?\d+\.\d+))")
_SCRIPT = re.compile(r"\.(js|mjs|cjs)$")



@dataclass(frozen=True)
class _Site:
    """One confirmed sink at one 1-based line, with the symbol that encloses it, if any."""

    path: str
    line1: int
    call: str
    family: str
    construction: str
    symbol_id: str | None
    cwe: str = ""


def _scannable(path: str, text: str) -> bool:
    """Skips tests, vendored code, bannered library builds and minified bundles."""
    if not text or _SKIPPED_PATHS.search(path):
        return False
    if _SCRIPT.search(path) and _LIBRARY_BANNER.search(text[:600]):
        return False
    # Mean, not max: one embedded template string must not hide a whole hand-written file
    lines = text.split("\n")
    limit = MAX_SCRIPT_LINE_CHARS if _SCRIPT.search(path) else MAX_LINE_CHARS
    return len(text) / len(lines) <= limit


def scan_sources(
    index: reach.CodeIndex,
) -> tuple[list[RawSink], list[RawEntryPoint], list[RawSource]]:
    """Runs the shipped rules over every file a grammar covers, and the text rules over the rest."""
    scannable = {p: t for p, t in sorted(index.files.items()) if _scannable(p, t)}
    disabled = engine.repo_disabled(t for p, t in scannable.items()
                                    if p in index.languages or engine.text_applies(p))
    sinks: list[RawSink] = []
    found_entry_points: list[RawEntryPoint] = []
    found_taint_sources: list[RawSource] = []
    for path in sorted(index.languages):
        language, text = index.languages[path], index.files.get(path, "")
        if ruleset.supported(language) and path in scannable:
            file_sinks, file_entry_points, file_sources = engine.scan_file(path, language, text,
                                                                           disabled)
            sinks += file_sinks
            found_entry_points += file_entry_points
            found_taint_sources += file_sources
    for path, text in scannable.items():
        if engine.text_applies(path):
            sinks += engine.scan_text(path, text, disabled)
    return sinks, found_entry_points, found_taint_sources


def find_sites(index: reach.CodeIndex, raw: list[RawSink]) -> list[_Site]:
    """Each confirmed sink tied to the innermost graph symbol around it."""
    spans = reach.symbols_by_path(index)
    sites = []
    for sink in raw:
        sym = reach.innermost(spans.get(sink.path, []), sink.line1)
        sites.append(_Site(sink.path, sink.line1, sink.callee, sink.family, sink.construction,
                           sym.id if sym else None, sink.cwe))
    return sites


@dataclass(frozen=True)
class _SourceSite:
    """One confirmed taint source at one 1-based line, with the symbol that encloses it, if any."""

    path: str
    line1: int
    name: str
    symbol_id: str | None


def find_source_sites(index: reach.CodeIndex, raw: list[RawSource]) -> list[_SourceSite]:
    """Each confirmed taint source tied to the innermost graph symbol around it."""
    spans = reach.symbols_by_path(index)
    sites = []
    for s in raw:
        sym = reach.innermost(spans.get(s.path, []), s.line1)
        sites.append(_SourceSite(s.path, s.line1, s.name, sym.id if sym else None))
    return sites


def _read_source(root: Path, rel: str) -> str:
    """A repo file's text, or "" if missing, unreadable, special, too large or outside *root*."""
    path = within_repo(root, rel)
    if path is None:
        return ""
    try:
        st = path.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SOURCE_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _dotfiles(root: Path) -> list[str]:
    """Repo-relative ``.env``-style files the graph walk skips, outside tests and vendored trees."""
    found: list[str] = []
    for current, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _PRUNED_DIRS]
        rel = Path(current).relative_to(root)
        found += [(rel / n).as_posix() for n in names if _DOTFILE.match(n)]
        if len(found) >= MAX_DOTFILES:
            break
    return [p for p in sorted(found)[:MAX_DOTFILES] if not _SKIPPED_PATHS.search(p)]


def load_sources(index: reach.CodeIndex, root: Path) -> None:
    """Fills each code and text-rule file's text from the tree the graph was built from."""
    for path in index.languages:
        if not index.files.get(path):
            index.files[path] = _read_source(root, path)
    for path in [*index.files, *_dotfiles(root)]:
        if not index.files.get(path) and engine.text_applies(path):
            index.files[path] = _read_source(root, path)


class _Builder:
    """Accumulates nodes and edges under one explicit edge budget, since a breach is rejected."""

    def __init__(self, project_id: ProjectId) -> None:
        self.project_id = project_id
        self.nodes: dict[str, GraphNode] = {}
        self.edges: dict[str, GraphEdge] = {}
        self.dropped = 0

    def node(self, local_id: str, labels: tuple[str, ...], properties: dict) -> str:
        """Adds a node unless its identity is already present, returning its global id."""
        node = GraphNode(project_id=self.project_id, local_id=local_id, labels=labels,
                         properties=freeze_properties(properties))
        self.nodes.setdefault(node.id, node)
        return node.id

    def edge(self, source: str, relationship: str, target: str, properties: dict | None = None
             ) -> bool:
        """Adds one edge, or counts it dropped once the edge budget is spent."""
        if len(self.edges) >= MAX_EDGES:
            self.dropped += 1
            return False
        edge = GraphEdge(project_id=self.project_id, source_id=source,
                         relationship_type=relationship, target_id=target,
                         properties=freeze_properties(properties or {}))
        self.edges.setdefault(edge.id, edge)
        return True

    def mutation(self) -> GraphMutation:
        """Everything accumulated, as the single mutation the SDK applies or rejects whole."""
        return GraphMutation(project_id=self.project_id, nodes=tuple(self.nodes.values()),
                             edges=tuple(self.edges.values()))


def _reach_properties(found: reach.Reach) -> dict:
    """The reach summary a sink carries, so a read needs no walk of its own."""
    return {"reachStatus": found.status, "reachEntry": found.entry, "reachHops": found.hops,
            "reachVia": list(found.via), "reachPath": list(found.path)}


def _span_reach(index: reach.CodeIndex, site: _Site,
                spans: list[RawEntryPoint]) -> reach.Reach | None:
    """Reach for a sink written directly inside an anonymous handler no symbol is narrower than."""
    sym = index.symbols.get(site.symbol_id or "")
    for span in spans:
        inside = span.path == site.path and span.line1 <= site.line1 <= span.end1
        if inside and (sym is None or sym.start <= span.line1):
            return reach.handler_reach(span.label)
    return None


def _site_reach(index: reach.CodeIndex, site: _Site, reached: dict[str, reach.Reach],
                spans: list[RawEntryPoint]) -> reach.Reach:
    """The walk's answer for the sink's symbol, unless an anonymous handler holds the sink."""
    found = reached.get(site.symbol_id or "", reach.Reach(reach.STATUS_IMPORT))
    if found.status == reach.STATUS_REACHED:
        return found
    return _span_reach(index, site, spans) or found


def _cwe_node(builder: _Builder, cwe: str, family: str) -> str:
    """One Cwe node per distinct CWE id, reused across every sink that shares it."""
    # "id" is reserved -- GraphNode already has its own system id; a property named "id" is
    # silently shadowed by it, never the value stored here. Use "cwe" instead.
    return builder.node(make_local_id("security-cwe", cwe), (CWE_LABEL,),
                        {"cwe": cwe, "family": family})


def _add_sites(builder: _Builder, index: reach.CodeIndex, sites: list[_Site],
               reached: dict[str, reach.Reach], spans: list[RawEntryPoint]) -> None:
    """Up to MAX_SINKS SecuritySinks, each labelled, IN_SYMBOL its symbol, CLASSIFIED_AS its CWE."""
    for site in sites[:MAX_SINKS]:
        found = _site_reach(index, site, reached, spans)
        sink = builder.node(
            make_local_id("security-sink", site.path, str(site.line1), site.call),
            (SINK_LABEL, GRAPH_LABELS[category_of(site.family)]),
            {"name": site.call, "filePath": site.path, "line1": site.line1, "callee": site.call,
             "family": site.family, "category": category_of(site.family),
             "construction": site.construction,
             "symbol": index.label(site.symbol_id) if site.symbol_id else "",
             **_reach_properties(found)})
        if site.symbol_id:
            builder.edge(sink, IN_SYMBOL, site.symbol_id)
        if site.cwe:
            builder.edge(sink, CLASSIFIED_AS, _cwe_node(builder, site.cwe, site.family))
    builder.dropped += max(0, len(sites) - MAX_SINKS)


def _add_source_sites(builder: _Builder, index: reach.CodeIndex,
                      sites: list[_SourceSite]) -> None:
    """One SecuritySource per site, tied to its enclosing symbol by IN_SYMBOL."""
    for site in sites[:MAX_SOURCES]:
        source = builder.node(
            make_local_id("security-source", site.path, str(site.line1), site.name),
            (SOURCE_LABEL,),
            {"name": site.name, "filePath": site.path, "line1": site.line1,
             "symbol": index.label(site.symbol_id) if site.symbol_id else ""})
        if site.symbol_id:
            builder.edge(source, IN_SYMBOL, site.symbol_id)
    builder.dropped += max(0, len(sites) - MAX_SOURCES)


def _entry_point_rows(index: reach.CodeIndex, found: entry_point_map.EntryPoints
                      ) -> list[tuple[str, dict, str | None]]:
    """``(local id, properties, opened symbol)`` for every entry point worth a node."""
    entries = {s: f for s, f in index.process_steps.items() if s in index.process_entries}
    rows: list[tuple[str, dict, str | None]] = []
    for sym_id, label in {**entries, **found.labels}.items():
        sym = index.symbols[sym_id]
        rows.append((make_local_id("entry-point", sym_id),
                     {"name": label, "kind": found.kinds.get(sym_id, "process"), "basis": label,
                      "filePath": sym.path, "line1": sym.start, "end1": sym.end,
                      "symbol": index.label(sym_id)},
                     sym_id))
    rows += [(make_local_id("entry-point", span.path, str(span.line1)),
              {"name": span.label, "kind": span.kind, "basis": span.rule_id,
               "filePath": span.path, "line1": span.line1, "end1": span.end1, "symbol": ""},
              None)
             for span in found.spans]
    return rows


def _add_entry_points(builder: _Builder, index: reach.CodeIndex,
                      found: entry_point_map.EntryPoints) -> int:
    """One SecurityEntryPoint node per entry point, capped; OPENS its symbol. Returns the count."""
    rows = _entry_point_rows(index, found)
    for local_id, props, sym_id in rows[:MAX_ENTRY_POINTS]:
        entry_point = builder.node(local_id, (ENTRY_POINT_LABEL,), props)
        if sym_id is not None:
            builder.edge(entry_point, OPENS, sym_id)
    builder.dropped += max(0, len(rows) - MAX_ENTRY_POINTS)
    return min(len(rows), MAX_ENTRY_POINTS)


def _scan_node(project_id: ProjectId, note: str, counts: dict[str, int] | None = None
               ) -> GraphNode:
    """The one node that says what the enricher wrote, or why it wrote nothing."""
    counts = counts or {}
    return GraphNode(
        project_id=project_id,
        local_id=make_local_id("security-scan", project_id.value),
        labels=(SCAN_LABEL,),
        properties=freeze_properties({
            "complete": bool(counts) and not counts.get("dropped"),
            "sinkCount": counts.get("sinks", 0), "entryPointCount": counts.get("entry_points", 0),
            "inferredCallCount": counts.get("inferred", 0),
            "droppedCount": counts.get("dropped", 0),
            "note": note[:_MAX_NOTE_CHARS], "tool": "vvah-security"}))


def security_mutation(project_id: ProjectId, index: reach.CodeIndex) -> GraphMutation:
    """The whole security subgraph for one snapshot: sinks, entry points, inferred calls, scan."""
    builder = _Builder(project_id)
    raw_sinks, raw_entry_points, raw_sources = scan_sources(index)
    found = entry_point_map.resolve(index, raw_entry_points)
    inferred = reach.inferred_calls(index)
    reached = reach.walk(index, reach.find_entry_points(index, found.labels), inferred)
    sites = find_sites(index, raw_sinks)
    _add_sites(builder, index, sites, reached, found.spans)
    source_sites = find_source_sites(index, raw_sources)
    _add_source_sites(builder, index, source_sites)
    entry_point_count = _add_entry_points(builder, index, found)
    for src, dst in inferred:
        builder.edge(src, INFERRED_CALL, dst, {"basis": "import-text"})
    counts = {"sinks": min(len(sites), MAX_SINKS), "entry_points": entry_point_count,
              "sources": len(source_sites), "inferred": len(inferred), "dropped": builder.dropped}
    note = f"{builder.dropped} elements dropped at the caps" if builder.dropped else "ok"
    if builder.dropped:
        COUNTERS.bump("security_enrich_dropped", builder.dropped)
        log.warning(Event.SECURITY_ENRICH_DROPPED, dropped=builder.dropped,
                    sinks_found=len(sites), sources_found=len(source_sites),
                    max_sinks=MAX_SINKS, max_sources=MAX_SOURCES,
                    max_entry_points=MAX_ENTRY_POINTS, max_edges=MAX_EDGES)
    scan = _scan_node(project_id, note, counts)
    builder.nodes.setdefault(scan.id, scan)
    return builder.mutation()


@dataclass(frozen=True)
class SecurityEnricher:
    """Always on: confirms sinks in stored graph source and records how attackers reach them."""

    priority: int = 90

    @property
    def metadata(self) -> PluginMetadata:
        """Post-derivation, so symbols, spans and Process flows already exist to walk."""
        return PluginMetadata(phase=PluginPhase.POST_DERIVATION, priority=self.priority,
                              name="vvah-security", version="1")

    def enrich(self, context: PluginContext) -> GraphMutation:
        """The security subgraph, or a scan node saying why there is none; never raises."""
        project_id = context.project.project_id
        if context.cancellation.is_cancelled or time.monotonic() >= context.deadline_monotonic:
            return _degrade(project_id, "cancelled or out of time before the security pass")
        try:
            index = reach.index_snapshot(context.graph)
            if context.project.source_path:
                load_sources(index, Path(context.project.source_path))
            return security_mutation(project_id, index)
        except Exception as exc:
            return _degrade(project_id, f"{type(exc).__name__}: {exc}")


def _degrade(project_id: ProjectId, note: str) -> GraphMutation:
    """Record the absence on the graph AND where an operator will see it."""
    COUNTERS.bump("security_enrich_degraded")
    log.warning(Event.SECURITY_ENRICH_DEGRADED, reason=note[:_MAX_NOTE_CHARS])
    return GraphMutation(project_id=project_id, nodes=(_scan_node(project_id, note),))


__all__ = [
    "CLASSIFIED_AS",
    "CWE_LABEL",
    "ENTRY_POINT_LABEL",
    "INFERRED_CALL",
    "IN_SYMBOL",
    "MAX_EDGES",
    "MAX_ENTRY_POINTS",
    "MAX_SINKS",
    "MAX_SOURCES",
    "OPENS",
    "SCAN_LABEL",
    "SINK_LABEL",
    "SOURCE_LABEL",
    "SecurityEnricher",
    "find_sites",
    "find_source_sites",
    "load_sources",
    "scan_sources",
    "security_mutation",
]
