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

"""Attacker reachability over a code-graph snapshot: find the entry points, then walk outward."""
from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from vvaharness.context_graph_sdk.models import GraphEdge, GraphNode, GraphSnapshot

ENTRY_SCORE_MIN = 5.0
MAX_DEPTH = 12
MAX_REACHED = 20_000
MAX_PATH = 6
VIEW_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "dispatch"})
_IMPORT_MODULE = re.compile(r"^[ \t]*import\s+([\w, ]+)", re.MULTILINE)
_IMPORT_FROM = re.compile(r"^[ \t]*from\s+\S+\s+import\s+([\w, ]+)", re.MULTILINE)
_MODULE_CALL = re.compile(r"\b(\w+)\.(\w+)\s*\(")

STATUS_REACHED = "reached"
STATUS_UNRESOLVED = "dispatch-unresolved"
STATUS_INTERNAL = "internal-only"
STATUS_IMPORT = "import-time"


@dataclass(frozen=True)
class Symbol:
    """One Method or Function node, with its span converted to 1-based lines."""

    id: str
    name: str
    path: str
    start: int
    end: int
    body: str


@dataclass
class CodeIndex:
    """The snapshot's symbols and the relationships the walk follows, indexed once."""

    symbols: dict[str, Symbol] = field(default_factory=dict)
    files: dict[str, str] = field(default_factory=dict)
    languages: dict[str, str] = field(default_factory=dict)
    class_names: dict[str, str] = field(default_factory=dict)
    owners: dict[str, str] = field(default_factory=dict)
    calls: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    caller_count: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    overriders: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    base_of: dict[str, str] = field(default_factory=dict)
    subclasses: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    methods_of: dict[str, dict[str, str]] = field(default_factory=lambda: defaultdict(dict))
    flows: dict[str, str] = field(default_factory=dict)
    process_steps: dict[str, str] = field(default_factory=dict)
    process_entries: set[str] = field(default_factory=set)

    def owner_name(self, symbol_id: str) -> str:
        """The enclosing class name of a method, or "" for a function."""
        return self.class_names.get(self.owners.get(symbol_id, ""), "")

    def label(self, symbol_id: str) -> str:
        """``Class.method`` for a method, the bare name for a function."""
        owner = self.owner_name(symbol_id)
        name = self.symbols[symbol_id].name
        return f"{owner}.{name}" if owner else name


@dataclass(frozen=True)
class Reach:
    """How an attacker reaches one symbol, or why the walk could not establish it."""

    status: str
    entry: str = ""
    hops: int = 0
    via: tuple[str, ...] = ()
    path: tuple[str, ...] = ()


def innermost(symbols: Iterable[Symbol], line1: int) -> Symbol | None:
    """The smallest of *symbols* whose 1-based span contains *line1*."""
    inside = [s for s in symbols if s.start <= line1 <= s.end]
    return min(inside, key=lambda s: s.end - s.start) if inside else None


def handler_reach(label: str) -> Reach:
    """Reach for code written directly inside the anonymous handler named *label*."""
    return Reach(STATUS_REACHED, label, 0, (), (label,))


def symbols_by_path(index: CodeIndex) -> dict[str, list[Symbol]]:
    """Every symbol in *index*, grouped by the file that holds it."""
    out: dict[str, list[Symbol]] = {}
    for sym in index.symbols.values():
        out.setdefault(sym.path, []).append(sym)
    return out


def _flow_name(process_name: str) -> str:
    """``do_GET`` from a Process name such as ``pkg.Handler.do_GET-flow``."""
    return process_name.rsplit(".", 1)[-1].removesuffix("-flow")


def _add_process(index: CodeIndex, node: GraphNode, props: dict) -> None:
    """Keeps a Process only when the graph scored it as a real entry flow."""
    if float(props.get("entryPointScore") or 0.0) >= ENTRY_SCORE_MIN:
        index.flows[node.id] = _flow_name(str(props.get("name") or ""))


def _add_file(index: CodeIndex, _node: GraphNode, props: dict) -> None:
    """A File's stored text, keyed by its repo-relative path; code files store none."""
    if isinstance(props.get("filePath"), str):
        index.files[props["filePath"]] = str(props.get("content") or "")
        if props.get("language"):
            index.languages[props["filePath"]] = str(props["language"])


def _add_class(index: CodeIndex, node: GraphNode, props: dict) -> None:
    """A Class's name, which a framework may route to."""
    index.class_names[node.id] = str(props.get("name") or "")


def _add_symbol(index: CodeIndex, node: GraphNode, props: dict) -> None:
    """A Method or Function, its 0-based graph rows shifted to 1-based lines."""
    start, path = props.get("startLine"), props.get("filePath")
    if isinstance(start, int) and isinstance(path, str):
        end = props.get("endLine")
        end = end if isinstance(end, int) else start
        index.symbols[node.id] = Symbol(node.id, str(props.get("name") or ""), path,
                                        start + 1, end + 1, str(props.get("content") or ""))


_NODE_HANDLERS = (("Process", _add_process), ("File", _add_file), ("Class", _add_class),
                  ("Method", _add_symbol), ("Function", _add_symbol))


def _on_calls(index: CodeIndex, edge: GraphEdge) -> None:
    """A resolved call."""
    index.calls[edge.source_id].add(edge.target_id)
    index.caller_count[edge.target_id] += 1


def _on_overrides(index: CodeIndex, edge: GraphEdge) -> None:
    """A subclass method that replaces a base method."""
    index.overriders[edge.target_id].add(edge.source_id)
    index.base_of[edge.source_id] = edge.target_id


def _on_inherits(index: CodeIndex, edge: GraphEdge) -> None:
    """A subclass of a class."""
    index.subclasses[edge.target_id].add(edge.source_id)


def _on_has_method(index: CodeIndex, edge: GraphEdge) -> None:
    """A method's owning class."""
    sym = index.symbols.get(edge.target_id)
    if sym is not None:
        index.owners[sym.id] = edge.source_id
        index.methods_of[edge.source_id][sym.name] = sym.id


def _on_step(index: CodeIndex, edge: GraphEdge) -> None:
    """A step of a high-score entry flow; step 1 is the flow's own entry."""
    flow = index.flows.get(edge.target_id)
    if flow is not None and edge.source_id in index.symbols:
        index.process_steps.setdefault(edge.source_id, f"flow {flow}")
        if edge.properties.to_dict().get("step") == 1:
            index.process_entries.add(edge.source_id)


_EDGE_HANDLERS = {"CALLS": _on_calls, "OVERRIDES": _on_overrides, "INHERITS": _on_inherits,
                  "HAS_METHOD": _on_has_method, "STEP_IN_PROCESS": _on_step}


@dataclass(frozen=True)
class _Endpoints:
    """The two ids an edge handler reads, for edges that arrive without a snapshot."""

    source_id: str
    target_id: str
    properties: object = None


def add_edge(index: CodeIndex, kind: str, source_id: str, target_id: str) -> None:
    """Records one walkable edge read from a graph query rather than a snapshot."""
    handler = _EDGE_HANDLERS.get(kind)
    if handler is not None and kind != "STEP_IN_PROCESS":
        handler(index, _Endpoints(source_id, target_id))  # type: ignore[arg-type]


def add_flow_step(index: CodeIndex, symbol_id: str, process_name: str, step: object) -> None:
    """Records one step of a high-score entry flow read from a graph query."""
    if symbol_id in index.symbols:
        index.process_steps.setdefault(symbol_id, f"flow {_flow_name(process_name)}")
        if step == 1:
            index.process_entries.add(symbol_id)


def index_snapshot(graph: GraphSnapshot) -> CodeIndex:
    """Every symbol, file and walkable relationship in *graph*; graph rows are 0-based."""
    index = CodeIndex()
    for node in graph.nodes:
        handler = next((h for label, h in _NODE_HANDLERS if label in node.labels), None)
        if handler is not None:
            handler(index, node, node.properties.to_dict())
    for edge in graph.edges:
        on_edge = _EDGE_HANDLERS.get(edge.relationship_type)
        if on_edge is not None:
            on_edge(index, edge)
    return index


def find_entry_points(index: CodeIndex, framework: dict[str, str]) -> dict[str, str]:
    """Symbol id → why it is an entry point: the graph's own flows, then framework rules."""
    return {**framework, **index.process_steps}


def _imported_modules(file_text: str) -> set[str]:
    """Module and name bindings a Python file's import statements create."""
    names: set[str] = set()
    for group in (*_IMPORT_MODULE.findall(file_text), *_IMPORT_FROM.findall(file_text)):
        names |= {part.strip().split(" ")[0] for part in group.split(",") if part.strip()}
    return names


def _module_file(by_stem: dict[str, list[str]], module: str, here: str) -> str:
    """The file an imported *module* most likely names: same package first, then shortest path."""
    paths = sorted(by_stem.get(module, ()),
                   key=lambda p: (str(PurePosixPath(p).parent) != here, len(p)))
    return paths[0] if paths else ""


def _calls_from(index: CodeIndex, sym: Symbol, by_stem: dict[str, list[str]],
                functions: dict[tuple[str, str], str]) -> list[str]:
    """Functions *sym* calls as ``module.f(`` through an import the resolver left unlinked."""
    imported = _imported_modules(index.files.get(sym.path, ""))
    here = str(PurePosixPath(sym.path).parent)
    targets = (functions.get((_module_file(by_stem, module, here), name))
               for module, name in _MODULE_CALL.findall(sym.body) if module in imported)
    known = index.calls.get(sym.id, set())
    return [t for t in targets if t and t != sym.id and t not in known]


def inferred_calls(index: CodeIndex) -> list[tuple[str, str]]:
    """``module.f(`` calls the resolver dropped, matched to an imported module's file."""
    by_stem: dict[str, list[str]] = defaultdict(list)
    for path in index.files:
        by_stem[PurePosixPath(path).stem].append(path)
    functions = {(sym.path, sym.name): sym_id for sym_id, sym in index.symbols.items()
                 if sym_id not in index.owners}
    pairs = [(sym_id, target) for sym_id, sym in index.symbols.items()
             for target in _calls_from(index, sym, by_stem, functions)]
    return list(dict.fromkeys(pairs))


def _same_name_in_subclasses(index: CodeIndex, current: str) -> list[str]:
    """Same-named methods on subclasses the graph recorded no OVERRIDES edge for."""
    owner = index.owners.get(current)
    if owner is None:
        return []
    name = index.symbols[current].name
    explicit = index.overriders.get(current, set())
    subclasses = sorted(index.subclasses.get(owner, ()))
    candidates = (index.methods_of[sub].get(name) for sub in subclasses)
    return [m for m in candidates if m and m not in explicit]


def neighbours(index: CodeIndex, current: str, added: dict[str, set[str]]
                ) -> list[tuple[str, str]]:
    """Where execution can go from *current*, tagged by relationship, each group sorted."""
    calls, imported = sorted(index.calls.get(current, ())), sorted(added.get(current, ()))
    out = [(base, "call") for n in (*calls, *imported)
           if (base := index.base_of.get(n)) is not None]
    out += [(n, "call") for n in calls]
    out += [(n, "import-inferred") for n in imported]
    out += [(n, "override") for n in sorted(index.overriders.get(current, ()))]
    out += [(n, "inferred") for n in _same_name_in_subclasses(index, current)]
    return out


@dataclass
class _Walk:
    """Breadth-first state: each reached symbol's predecessor, depth, seed and edge kinds."""

    prev: dict[str, str | None]
    depth: dict[str, int]
    seed: dict[str, str]
    how: dict[str, tuple[str, ...]]

    def visit(self, nxt: str, current: str, kind: str) -> None:
        """Records *nxt* as first reached from *current* over a *kind* edge."""
        self.prev[nxt], self.depth[nxt] = current, self.depth[current] + 1
        self.seed[nxt], self.how[nxt] = self.seed[current], (*self.how[current], kind)


def _bfs(index: CodeIndex, entry_points: dict[str, str], added: dict[str, set[str]]) -> _Walk:
    """Breadth-first walk from the real entry points, then from flow steps nothing reached."""
    primary = sorted(d for d in entry_points
                     if not entry_points[d].startswith("flow ") or d in index.process_entries)
    state = _Walk({}, {}, {}, {})
    _drain(index, state, primary, added)
    _drain(index, state, sorted(d for d in entry_points if d not in state.prev), added)
    return state


def _drain(index: CodeIndex, state: _Walk, seeds: list[str], added: dict[str, set[str]]) -> None:
    """Seeds *seeds* into *state* and walks until the queue empties or a cap is hit."""
    for seed in seeds:
        state.prev[seed], state.depth[seed], state.seed[seed], state.how[seed] = None, 0, seed, ()
    queue = deque(seeds)
    while queue and len(state.prev) < MAX_REACHED:
        current = queue.popleft()
        if state.depth[current] < MAX_DEPTH:
            queue.extend(_expand(index, state, current, added))


def _expand(index: CodeIndex, state: _Walk, current: str, added: dict[str, set[str]]
            ) -> list[str]:
    """Visits every not-yet-reached neighbour of *current*; returns them in visit order."""
    fresh = []
    for nxt, kind in neighbours(index, current, added):
        if nxt in index.symbols and nxt not in state.prev:
            state.visit(nxt, current, kind)
            fresh.append(nxt)
    return fresh


def reachable_from(index: CodeIndex, seed: str, added: dict[str, set[str]]) -> frozenset[str]:
    """Every symbol the bounded walk reaches from *seed* alone, *seed* included."""
    state = _Walk({}, {}, {}, {})
    _drain(index, state, [seed], added)
    return frozenset(state.prev)


def _path(index: CodeIndex, prev: dict[str, str | None], target: str) -> tuple[str, ...]:
    """Entry-first symbol labels from the seed to *target*, keeping both ends when capped."""
    chain = []
    node: str | None = target
    while node is not None:
        chain.append(index.label(node))
        node = prev[node]
    chain.reverse()
    return tuple(chain) if len(chain) <= MAX_PATH else (chain[0], "…", *chain[-(MAX_PATH - 2):])


def walk(index: CodeIndex, entry_points: dict[str, str], extra: list[tuple[str, str]]
         ) -> dict[str, Reach]:
    """Reach for every symbol, by a bounded breadth-first walk from the entry points."""
    added: dict[str, set[str]] = defaultdict(set)
    for src, dst in extra:
        added[src].add(dst)
    called = {dst for _, dst in extra} | {s for s, n in index.caller_count.items() if n}
    state = _bfs(index, entry_points, added)
    unreached = {False: Reach(STATUS_UNRESOLVED), True: Reach(STATUS_INTERNAL)}
    return {
        sym_id: Reach(STATUS_REACHED, entry_points[state.seed[sym_id]], state.depth[sym_id],
                      tuple(dict.fromkeys(state.how[sym_id])), _path(index, state.prev, sym_id))
        if sym_id in state.prev else unreached[sym_id in called]
        for sym_id in index.symbols
    }


__all__ = [
    "ENTRY_SCORE_MIN", "STATUS_IMPORT", "STATUS_INTERNAL", "STATUS_REACHED",
    "STATUS_UNRESOLVED", "VIEW_METHODS", "CodeIndex", "Reach", "Symbol", "add_edge",
    "add_flow_step", "find_entry_points", "handler_reach", "index_snapshot",
    "inferred_calls", "innermost", "neighbours", "reachable_from", "symbols_by_path", "walk",
]
