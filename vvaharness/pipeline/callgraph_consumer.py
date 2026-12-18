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

"""Read-only, deterministic call-graph helpers shared by S5 and exploit verification, built from the scan's code graph."""
from __future__ import annotations

import weakref
from collections import defaultdict

from vvaharness.codegraph.security.reach import CodeIndex
from vvaharness.codegraph.security.view import view_for
from vvaharness.models import ContextPackage


def entry_anchor_lines(ctx: ContextPackage) -> dict[str, list[int]]:
    """Entry-point def-site line anchors by file."""
    del ctx
    return {}


def qnodes_at(view: GraphView, file: str, line_start: int, line_end: int,
              *, limit: int = 6) -> list[str]:
    """Qnodes of the functions in *file* whose span overlaps the line range, or all of *file*'s when no line is given."""
    file = (file or "").replace("\\", "/")
    spans = view.spans.get(file, ())
    if line_start:
        hi = line_end or line_start
        hits = [qn for start, end, qn in spans if start <= hi and line_start <= end]
    else:
        hits = [qn for _start, _end, qn in spans]
    return list(dict.fromkeys(hits))[:limit]


def neighborhood(view: GraphView, qnodes, *, max_edges: int = 8) -> dict:
    """Shared callers/callees view for s6/s7/s8."""
    return {qn: {"callers": (view.rev.get(qn) or [])[:max_edges],
                 "callees": (view.forward.get(qn) or [])[:max_edges]}
            for qn in qnodes}


def _index(ctx: ContextPackage) -> CodeIndex:
    """The scan's code-graph index, empty when the scan has no graph."""
    handle = getattr(ctx, "graph_handle", None)
    return view_for(handle).index if handle is not None else CodeIndex()


class GraphView:
    """Memoized per-scan call edges, function spans and def-sites from the code graph."""

    __slots__ = ("def_sites", "forward", "rev", "spans")

    def __init__(self, ctx: ContextPackage) -> None:
        index = _index(ctx)
        names = {sid: f"{sym.path}::{index.label(sid)}" for sid, sym in index.symbols.items()}
        forward: dict[str, set[str]] = defaultdict(set)
        for caller, callees in index.calls.items():
            if caller in names:
                forward[names[caller]].update(names[c] for c in callees if c in names)
        self.forward: dict[str, list[str]] = {name: sorted(c) for name, c in forward.items()}
        rev: dict[str, list[str]] = defaultdict(list)
        for caller, callees in self.forward.items():
            for callee in callees:
                rev[callee].append(caller)
        self.rev = dict(rev)
        spans: dict[str, list[tuple[int, int, str]]] = defaultdict(list)
        sites: dict[str, list[str]] = defaultdict(list)
        for sid, sym in sorted(index.symbols.items(), key=lambda kv: (kv[1].path, kv[1].start)):
            spans[sym.path].append((sym.start, sym.end, names[sid]))
            for key in dict.fromkeys((sym.name, index.label(sid))):
                sites[key].append(f"{sym.path}:{sym.start}")
        self.spans = dict(spans)
        self.def_sites = dict(sites)


# weakref-validated id() key: a reused id cannot return a stale view; pydantic ctx bars WeakKeyDict
_VIEW_CACHE: dict[int, tuple] = {}


def graph_view(ctx: ContextPackage) -> GraphView:
    """Return the memoized :class:`GraphView` for ``ctx`` (built once)."""
    key = id(ctx)
    entry = _VIEW_CACHE.get(key)
    if entry is not None:
        ref, view = entry
        if ref() is ctx:
            return view
    view = GraphView(ctx)
    try:
        ref = weakref.ref(ctx)
    except TypeError:  # pragma: no cover - pydantic models are weakref-able
        def ref(_c=ctx):
            return _c
    _VIEW_CACHE[key] = (ref, view)
    return view
