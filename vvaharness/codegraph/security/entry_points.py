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

"""Maps rule-found entry points onto graph symbols: by name, by span, or by a callback's callee."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from vvaharness.codegraph.security import reach
from vvaharness.codegraph.security.engine import RawEntryPoint


@dataclass
class EntryPoints:
    """Entry symbols with their labels and kinds, plus anonymous handler spans."""

    labels: dict[str, str] = field(default_factory=dict)
    kinds: dict[str, str] = field(default_factory=dict)
    spans: list[RawEntryPoint] = field(default_factory=list)

    def add(self, symbol_id: str, entry_point: RawEntryPoint) -> None:
        """Records *symbol_id* as opened by *entry_point*, keeping the first one that named it."""
        self.labels.setdefault(symbol_id, entry_point.label)
        self.kinds.setdefault(symbol_id, entry_point.kind)


@dataclass(frozen=True)
class _Lookup:
    """Symbols by name and by file, built once per resolution."""

    by_name: dict[str, list[str]]
    starts: dict[tuple[str, int], str]


def _lookup(index: reach.CodeIndex) -> _Lookup:
    """Indexes every symbol by bare name and by its file and first line."""
    by_name: dict[str, list[str]] = defaultdict(list)
    starts: dict[tuple[str, int], str] = {}
    for sym_id, sym in index.symbols.items():
        by_name[sym.name].append(sym_id)
        starts.setdefault((sym.path, sym.start), sym_id)
    return _Lookup(by_name, starts)


def _named(index: reach.CodeIndex, lookup: _Lookup, name: str, path: str) -> list[str]:
    """Symbols called *name*: in *path*, else in its directory, else the one repo-wide match."""
    candidates = lookup.by_name.get(name, [])
    here = str(PurePosixPath(path).parent)
    local = [c for c in candidates if index.symbols[c].path == path]
    sibling = [c for c in candidates if str(PurePosixPath(index.symbols[c].path).parent) == here]
    return local or sibling or (candidates if len(candidates) == 1 else [])


def _class_views(index: reach.CodeIndex, name: str) -> list[str]:
    """The HTTP-verb methods of every class called *name*: a routed class-based view."""
    classes = [cid for cid, cname in index.class_names.items() if cname == name]
    return [mid for cid in classes for mname, mid in index.methods_of.get(cid, {}).items()
            if mname in reach.VIEW_METHODS]


def _at(lookup: _Lookup, entry_point: RawEntryPoint) -> str | None:
    """The graph symbol that starts where the entry point's handler starts, one line of slack."""
    return lookup.starts.get((entry_point.path, entry_point.line1)) or lookup.starts.get(
        (entry_point.path, entry_point.line1 + 1))


def _add_span(index: reach.CodeIndex, lookup: _Lookup, entry_points: EntryPoints,
             entry_point: RawEntryPoint) -> None:
    """An anonymous handler: its span is an entry point, and so is every symbol it calls by name."""
    entry_points.spans.append(entry_point)
    for name in entry_point.called:
        for sym_id in _named(index, lookup, name, entry_point.path):
            entry_points.add(sym_id, entry_point)


def resolve(index: reach.CodeIndex, raw: list[RawEntryPoint]) -> EntryPoints:
    """Every rule-found entry point mapped onto the graph; unresolvable named ones are dropped."""
    lookup = _lookup(index)
    entry_points = EntryPoints()
    for entry_point in raw:
        targets = _targets(index, lookup, entry_point)
        for sym_id in targets:
            entry_points.add(sym_id, entry_point)
        if not targets and not entry_point.name:
            _add_span(index, lookup, entry_points, entry_point)
    return entry_points


def _targets(index: reach.CodeIndex, lookup: _Lookup, entry_point: RawEntryPoint) -> list[str]:
    """The symbols an entry point opens directly: by name, or the one starting at its handler."""
    if entry_point.name:
        return (_named(index, lookup, entry_point.name, entry_point.path)
                or _class_views(index, entry_point.name))
    found = _at(lookup, entry_point)
    return [found] if found is not None else []


__all__ = ["EntryPoints", "resolve"]
