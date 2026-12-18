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

"""Read-only code-graph tools over ``ctx.graph_handle``; S2, S4 and S6 each build these."""
from __future__ import annotations

import functools
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from langchain_core.tools import BaseTool, tool

from vvaharness.backends.harness import StreamingOptions
from vvaharness.backends.harness.deepagents.tools import (
    build_tools as build_reader_tools,
)
from vvaharness.backends.harness.tool_registry import ToolSpec
from vvaharness.backends.harness.tool_registry import get as _registry_get
from vvaharness.backends.harness.tool_registry import names_for as _registry_names_for
from vvaharness.backends.harness.tool_registry import register as _registry_register
from vvaharness.backends.harness.tool_registry import unregister as _registry_unregister
from vvaharness.codegraph.handle import GraphHandle
from vvaharness.codegraph.security import reach
from vvaharness.codegraph.security.categories import (
    CATEGORY_OF_FAMILY,
    DATA_EXPOSURE,
    GRAPH_LABELS,
    INJECTION_SINK,
    INSECURE_SETTING,
    MISSING_CONTROL,
    SECRET,
    WEAK_CRYPTO,
)
from vvaharness.codegraph.security.ruleset import FAMILIES
from vvaharness.codegraph.security.view import (
    IMPACT_DEPTH,
    IMPACT_NODES,
    UNREACHED,
    Resolved,
    SecurityView,
    Sink,
    Source,
    view_for,
)
from vvaharness.codegraph.tools_read_files import build_read_files_tool
from vvaharness.models import ContextPackage
from vvaharness.scope import resolve_inventory_path
from vvaharness.util import errlog as _errlog
from vvaharness.util.counters import COUNTERS
from vvaharness.util.warn_once import warn_once

_WARNED_TOOL_FAILED: set[str] = set()
_LIST_CAP = 15
_SINK_CAP = 40
#: Sink rows one ``FindSinks`` call lists; callers that budget its pages use this.
SINK_PAGE = _SINK_CAP
_REF_CAP = 5
_SINK_CATEGORIES = tuple(GRAPH_LABELS)
_SINK_QUESTIONS = {
    INJECTION_SINK: "does untrusted input reach it without a working defence?",
    MISSING_CONTROL: "is the control truly absent on this route?",
    INSECURE_SETTING: "is it effective in the deployed config?",
    SECRET: "is it a real credential, and what does it unlock?",
    WEAK_CRYPTO: "is it used for a security purpose?",
    DATA_EXPOSURE: "does sensitive or unescaped data reach the caller, a log or the page?",
}


def _find_sinks_description() -> str:
    """FindSinks' model-facing description, each category's kinds read off its rule families."""
    per_category = "; ".join(
        f"{c} ({_SINK_QUESTIONS[c]}) has {'kinds ' if i == 0 else ''}"
        + ", ".join(sorted(f for f, fc in CATEGORY_OF_FAMILY.items() if fc == c))
        for i, c in enumerate(_SINK_CATEGORIES))
    return ("Where else does this code run SQL, shell commands, eval, deserialization, file paths, "
            "outbound URLs or templates, and where does it weaken a control (CSRF, login "
            "throttling, session rotation, ownership checks, route authentication, cookies, CORS, "
            "headers, TLS, crypto, secrets, error detail, data exposure)? Lists confirmed sites "
            "under `path` (a file or directory; empty for the whole repo), optionally one "
            "`category` or one `kind`. Each site has a category, and each category asks its own "
            f"question: {per_category}. Each comes with its function, how its argument is built, "
            "how it is reached, and (as `tainted_from`) any confirmed untrusted input that can "
            "reach it by the call graph; attacker-reachable ones first."
            f" Lists at most {_SINK_CAP} sites and at most {_REF_CAP} `tainted_from` inputs per "
            "site; `total`, `by_kind` and `by_category` count every match, so when `total` is "
            "larger, call again with a narrower `path`, one `category` or one `kind`.")


_TRACE_REACH_DESCRIPTION = (
    "Can an attacker reach this code? Gives the entry point (HTTP route, request handler, CLI, "
    "task, Lambda) and the call path from it to the function, or why the graph found no path, "
    "plus the function's dangerous calls and confirmed taint sources it reads. Name the function "
    "as `name` or `Class.method`, or give just a `line` in `file`."
    f" `callers` names at most {_LIST_CAP} direct callers; for more, use TraceImpact with "
    'direction="upstream".')

_INSPECT_CODE_DESCRIPTION = (
    "What does this function touch? Gives its callers, callees and overrides, whether it is an "
    "entry point, its dangerous calls (SQL, shell, eval, deserialization, file, URL, template) "
    "with how each argument is built, the confirmed taint sources (untrusted input) it reads, "
    "and how an attacker reaches it. Name the function as `name` or `Class.method`, or give just "
    "a `line` in `file`."
    f" `callers` and `callees` name at most {_LIST_CAP} functions each; for more, use TraceImpact.")

_TRACE_IMPACT_DESCRIPTION = (
    "What can this function end up running, or what ends up calling it? \"downstream\" lists "
    "the functions it transitively reaches and the dangerous calls (SQL, shell, eval, "
    "deserialization, file, URL, template) among them; \"upstream\" lists the functions that "
    "transitively call it and the entry points among those. Name the function as `name` or "
    "`Class.method`, or give just a `line` in `file`."
    f" The walk stops {IMPACT_DEPTH} calls deep or at {IMPACT_NODES} functions, so `total` "
    f"counts only what it reached; `reaches`, `reached_from` and `entry_points` show at most "
    f"{_LIST_CAP} names and `dangerous_calls` at most {_SINK_CAP}. To look further, call it "
    "again on a function it lists.")

_FIND_SOURCES_DESCRIPTION = (
    "Where does untrusted input enter this code -- request params/headers/cookies, environment "
    "variables, CLI args, stdin? Lists confirmed taint sources under `path` (a file or "
    "directory; empty for the whole repo). Each comes with its function and the confirmed "
    "dangerous calls (SQL, shell, eval, deserialization, file, URL, template) it can reach by "
    "the call graph, so you can see which raw inputs actually matter without reading every "
    "function in between."
    f" Lists at most {_SINK_CAP} sources in path order and at most {_REF_CAP} `reaches_sinks` "
    "per source; `total` counts every match, so when it is larger, call again with a narrower "
    "`path`.")


def _is_empty_result(result: object) -> bool:
    """``None``, an empty list, or a dict whose list-valued entries are all empty."""
    if isinstance(result, dict):
        return all(not v for v in result.values() if isinstance(v, list))
    return result is None or (isinstance(result, list) and not result)


def _count_result(result: object) -> None:
    """Bumps exactly one ``graph_tool_result_{error,empty,hit}`` counter for *result*."""
    if isinstance(result, dict) and "error" in result:
        COUNTERS.bump("graph_tool_result_error")
    elif _is_empty_result(result):
        COUNTERS.bump("graph_tool_result_empty")
    else:
        COUNTERS.bump("graph_tool_result_hit")


def _counted(fn: Callable[..., object]) -> Callable[..., object]:
    """Counts a graph tool's return value via :func:`_count_result`; place under ``@tool``."""
    @functools.wraps(fn)
    def _wrapper(*args: object, **kwargs: object) -> object:
        try:
            result = fn(*args, **kwargs)
        except Exception as exc:
            COUNTERS.bump("graph_tool_crashed")
            _errlog.log("graph-tools", fn.__name__, exc, recovered=True)
            warn_once(_WARNED_TOOL_FAILED, fn.__name__,
                      f"WARN [graph]: {fn.__name__} could not answer a lookup "
                      f"({type(exc).__name__}); the model got an error object and the session "
                      "continues. Every failure is counted in graph_tool_result_error.")
            result = {"error": f"{type(exc).__name__}: the graph could not answer this lookup"}
        _count_result(result)
        return result
    return _wrapper


@dataclass(frozen=True)
class GraphToolContext:
    """Everything a graph-tool factory may read; grows by field, not by signature change."""

    handle: GraphHandle
    ctx: ContextPackage


def _unresolved(found: Resolved) -> dict:
    """A lookup miss as a usable answer: why, and the names the graph does hold."""
    return {"error": found.note, "did_you_mean": list(found.suggestions)}


def _noted(found: Resolved) -> dict:
    """The lookup's note and any other same-named symbols, when there is something to say."""
    out: dict = {"note": found.note} if found.note else {}
    if found.suggestions:
        out["also_named"] = list(found.suggestions)
    return out


INDEX_UNAVAILABLE = (
    "security index unavailable: this scan could not read the code graph's security index, so "
    "this tool cannot answer. The result says nothing about the code; read the code with the "
    "file tools instead."
)


def index_unavailable() -> dict:
    """A graph tool's answer while the security index is unreadable: an error, not an empty view."""
    COUNTERS.bump("graph_tool_index_unavailable")
    return {"error": INDEX_UNAVAILABLE}


def _reach(view: SecurityView, symbol_id: str) -> dict:
    """How an attacker reaches *symbol_id*, or why the walk could not establish it."""
    found = view.reach_of(symbol_id)
    if found.status != reach.STATUS_REACHED:
        return {"status": found.status, "why": UNREACHED.get(found.status, "")}
    return {"status": found.status, "entry": found.entry, "path": list(found.path),
            "via": list(found.via)}


def _cut(key: str, items: list, cap: int) -> dict:
    """*items* under *key*, cut to *cap*, with ``<key>_total`` when the cut dropped any."""
    return {key: items[:cap], **({f"{key}_total": len(items)} if len(items) > cap else {})}


def _named(view: SecurityView, symbol_ids: list[str]) -> list[str]:
    """Distinct qualified names for *symbol_ids*, sorted."""
    return sorted({view.qualified(s) for s in symbol_ids if s in view.index.symbols})


def _sinks(view: SecurityView, symbol_id: str) -> list[dict]:
    """The confirmed dangerous calls inside *symbol_id* and how each argument is built."""
    return [{"line": s.line, "call": s.callee, "kind": s.family, "category": s.category,
             **({"argument": s.construction} if s.construction else {})}
            for s in view.sinks_in(symbol_id)]


def _sources(view: SecurityView, symbol_id: str) -> list[dict]:
    """The confirmed taint sources (untrusted input) read inside *symbol_id*."""
    return [{"line": s.line, "name": s.name} for s in view.sources_in(symbol_id)]


def _trace_reach_tool(gtx: GraphToolContext) -> BaseTool:
    """Builds ``TraceReach``, the attacker-reachability question in one call."""

    @tool(description=_TRACE_REACH_DESCRIPTION)
    @_counted
    def TraceReach(file: str, symbol: str | None = None,  # noqa: N802
                   line: int | None = None) -> dict:
        view = view_for(gtx.handle)
        if view.unreadable:
            return index_unavailable()
        found = view.resolve(file, symbol, line)
        if found.symbol_id is None:
            return _unresolved(found)
        sid = found.symbol_id
        return {"function": view.qualified(sid), **_reach(view, sid),
                "dangerous_calls": _sinks(view, sid), "tainted_inputs": _sources(view, sid),
                **_cut("callers", _named(view, view.callers(sid)), _LIST_CAP), **_noted(found)}

    return TraceReach


def _inspect_code_tool(gtx: GraphToolContext) -> BaseTool:
    """Builds ``InspectCode``, one function's surroundings and its security facts."""

    @tool(description=_INSPECT_CODE_DESCRIPTION)
    @_counted
    def InspectCode(file: str, symbol: str | None = None,  # noqa: N802
                    line: int | None = None) -> dict:
        view = view_for(gtx.handle)
        if view.unreadable:
            return index_unavailable()
        found = view.resolve(file, symbol, line)
        if found.symbol_id is None:
            return _unresolved(found)
        sid = found.symbol_id
        sym, index = view.index.symbols[sid], view.index
        entry_point = view.entry_points.get(sid)
        base = index.base_of.get(sid)
        return {
            "function": view.qualified(sid), "lines": f"{sym.start}-{sym.end}",
            "entry_point": entry_point.label if entry_point else None,
            "dangerous_calls": _sinks(view, sid), "tainted_inputs": _sources(view, sid),
            "reach": _reach(view, sid),
            **_cut("callers", _named(view, view.callers(sid)), _LIST_CAP),
            **_cut("callees", _named(view, view.callees(sid)), _LIST_CAP),
            "overrides": view.qualified(base) if base in index.symbols else None,
            "overridden_by": sorted(view.qualified(o) for o in index.overriders.get(sid, ())
                                    if o in index.symbols),
            **_noted(found),
        }

    return InspectCode


def _downstream(view: SecurityView, symbol_id: str) -> dict:
    """Everything *symbol_id* can end up running, and the dangerous calls among it."""
    hit = [(symbol_id, 0), *view.impact(symbol_id, downstream=True)]
    calls = [{"function": view.qualified(sid), "hops": hops, **sink}
             for sid, hops in hit for sink in _sinks(view, sid)]
    return {"reaches": [view.qualified(s) for s, _h in hit[1:_LIST_CAP + 1]],
            "total": len(hit) - 1, **_cut("dangerous_calls", calls, _SINK_CAP)}


def _upstream(view: SecurityView, symbol_id: str) -> dict:
    """Everything that can end up calling *symbol_id*, and the entry points among it."""
    hit = [(symbol_id, 0), *view.impact(symbol_id, downstream=False)]
    entry_points = [{"function": view.qualified(sid), "entry": view.entry_points[sid].label,
                     "hops": hops} for sid, hops in hit if sid in view.entry_points]
    out = {"reached_from": [view.qualified(s) for s, _h in hit[1:_LIST_CAP + 1]],
           "total": len(hit) - 1, **_cut("entry_points", entry_points, _LIST_CAP)}
    if len(hit) == 1 and not entry_points:
        out["why"] = UNREACHED[reach.STATUS_UNRESOLVED]
    return out


def _trace_impact_tool(gtx: GraphToolContext) -> BaseTool:
    """Builds ``TraceImpact``, the transitive blast radius in either direction."""

    @tool(description=_TRACE_IMPACT_DESCRIPTION)
    @_counted
    def TraceImpact(file: str, symbol: str | None = None,  # noqa: N802
                    line: int | None = None, direction: str = "downstream") -> dict:
        view = view_for(gtx.handle)
        if view.unreadable:
            return index_unavailable()
        found = view.resolve(file, symbol, line)
        if found.symbol_id is None:
            return _unresolved(found)
        down = not str(direction).lower().startswith("up")
        sid = found.symbol_id
        walk = _downstream(view, sid) if down else _upstream(view, sid)
        return {"function": view.qualified(sid),
                "direction": "downstream" if down else "upstream", **walk, **_noted(found)}

    return TraceImpact


def _matches(path: str, prefix: str) -> bool:
    """True when *path* is *prefix* itself or lies under it as a directory."""
    return not prefix or path == prefix or path.startswith(prefix.rstrip("/") + "/")


def _prefix(gtx: GraphToolContext, view: SecurityView, path: str) -> str:
    """The repo-relative file or directory *path* names, in any form; "" means the whole repo."""
    # The trailing slash lets the repo root itself, with or without one, resolve to ""
    rel = resolve_inventory_path(getattr(gtx.ctx, "repo_root", "") or "",
                                 path.strip().rstrip("/") + "/", view.files).rstrip("/")
    return "" if rel in ("", ".") else (view.normalize(rel) or rel)


def _source_ref(s: Source) -> dict:
    """One source as a sink row's own ``tainted_from``, or FindSources' own listing entry."""
    return {"file": s.path, "line": s.line, "name": s.name}


def _sink_ref(sink: Sink) -> dict:
    """One sink as a source row's own ``reaches_sinks`` entry -- no nested reachability walk."""
    return {"file": sink.path, "line": sink.line, "call": sink.callee, "kind": sink.family,
            "category": sink.category}


def _sink_row(view: SecurityView, sink: Sink) -> dict:
    """One sink as FindSinks lists it."""
    owner = view.qualified(sink.symbol_id) if sink.symbol_id in view.index.symbols else None
    found = view.sink_reach(sink)
    sources = [_source_ref(s) for s in view.sources_reaching(sink)]
    return {"file": sink.path, "line": sink.line, "call": sink.callee, "kind": sink.family,
            "category": sink.category, "function": owner,
            **({"argument": sink.construction} if sink.construction else {}),
            "reach": found.status, **({"entry": found.entry} if found.entry else {}),
            **(_cut("tainted_from", sources, _REF_CAP) if sources else {})}


def _find_sinks_tool(gtx: GraphToolContext) -> BaseTool:
    """Builds ``FindSinks``, the repo's confirmed dangerous calls, filterable."""

    @tool(description=_find_sinks_description())
    @_counted
    def FindSinks(path: str = "", kind: str = "", category: str = "") -> dict:  # noqa: N802, PLR0911
        if kind and kind not in FAMILIES:
            return {"error": f"unknown kind {kind!r}", "did_you_mean": sorted(FAMILIES)}
        if category and category not in _SINK_CATEGORIES:
            return {"error": f"unknown category {category!r}",
                    "did_you_mean": list(_SINK_CATEGORIES)}
        view = view_for(gtx.handle)
        if view.unreadable:
            return index_unavailable()
        prefix = _prefix(gtx, view, path)
        picked = sorted((s for s in view.sinks if _matches(s.path, prefix)
                         and (not kind or s.family == kind)
                         and (not category or s.category == category)),
                        key=lambda s: (view.sink_reach(s).status != reach.STATUS_REACHED,
                                       s.path, s.line))
        return {"sinks": [_sink_row(view, s) for s in picked[:_SINK_CAP]], "total": len(picked),
                "by_kind": dict(Counter(s.family for s in picked)),
                "by_category": dict(Counter(s.category for s in picked))}

    return FindSinks


def _find_sources_tool(gtx: GraphToolContext) -> BaseTool:
    """Builds ``FindSources``, the repo's confirmed untrusted-input entry points, filterable."""

    @tool(description=_FIND_SOURCES_DESCRIPTION)
    @_counted
    def FindSources(path: str = "") -> dict:  # noqa: N802
        view = view_for(gtx.handle)
        if view.unreadable:
            return index_unavailable()
        prefix = _prefix(gtx, view, path)
        picked = sorted((s for s in view.sources if _matches(s.path, prefix)),
                        key=lambda s: (s.path, s.line))
        rows = []
        for s in picked[:_SINK_CAP]:
            owner = view.qualified(s.symbol_id) if s.symbol_id in view.index.symbols else None
            reaches = view.sinks_reachable_from(s)
            rows.append({**_source_ref(s), "function": owner,
                        **_cut("reaches_sinks", [_sink_ref(sk) for sk in reaches], _REF_CAP)})
        return {"sources": rows, "total": len(picked)}

    return FindSources


def _read_files_tool(gtx: GraphToolContext) -> BaseTool:
    """Builds ``ReadFiles``; the one graph tool that reaches disk, for sites no rule anchors."""
    return build_read_files_tool(lambda: view_for(gtx.handle), lambda: gtx.ctx.repo_root,
                                  index_unavailable)


ToolFactory = Callable[[GraphToolContext], BaseTool]

#: Keyed by the model-facing tool name; insertion order fixes the order tools are built in.
GRAPH_TOOLS: dict[str, ToolFactory] = {
    "TraceReach": _trace_reach_tool,
    "InspectCode": _inspect_code_tool,
    "TraceImpact": _trace_impact_tool,
    "FindSinks": _find_sinks_tool,
    "FindSources": _find_sources_tool,
    "ReadFiles": _read_files_tool,
}

#: The built-ins only. Stages must call :func:`graph_tool_names`, which also sees plugin tools.
GRAPH_TOOL_NAMES: tuple[str, ...] = tuple(GRAPH_TOOLS)
#: The built-ins that count as graph evidence and spend the graph tool budget; ReadFiles reads only.
GRAPH_EVIDENCE_TOOL_NAMES: tuple[str, ...] = tuple(n for n in GRAPH_TOOL_NAMES if n != "ReadFiles")

def _register_builtin_graph_tools() -> None:
    """Registers built-in graph tools; schema comes from the built BaseTool, not a static one."""
    for name, factory in GRAPH_TOOLS.items():
        _registry_register(ToolSpec(name=name, description="", as_langchain=factory,
                                    families=frozenset({"graph"})))


_register_builtin_graph_tools()


def register_graph_tools(tools: Mapping[str, ToolFactory]) -> None:
    """Adds plugin graph tools; call before any stage opens a session, since names are read then."""
    for name, build in tools.items():
        if name == "ReadFiles":
            warn_once(_WARNED_TOOL_FAILED, f"plugin:{name}",
                      f"WARN [graph]: plugin graph tool {name} ignored; "
                      f"the built-in {name} is used")
            continue
        if _registry_get(name) is not None:
            raise ValueError(f"graph tool already registered: {name}")
        _registry_register(ToolSpec(name=name, description="", as_langchain=build,
                                    families=frozenset({"graph"})))


def clear_plugin_graph_tools() -> None:
    """Drops every registered plugin tool, leaving the built-ins; for tests and repeated scans."""
    for name in graph_tool_names():
        if name not in GRAPH_TOOLS:
            _registry_unregister(name)


def graph_tool_names() -> tuple[str, ...]:
    """Built-in names then plugin names; a call, not a constant, so registration is not too late."""
    return _registry_names_for("graph")


def _graph_tools(ctx: ContextPackage, allowed: set[str]) -> list[BaseTool]:
    """The graph tools named in *allowed*; empty when ``ctx`` carries no graph handle."""
    handle = getattr(ctx, "graph_handle", None)
    if handle is None:
        return []
    gtx = GraphToolContext(handle=handle, ctx=ctx)
    # Both registration paths pass a factory, so a missing one must raise, never drop the tool
    return [spec.as_langchain(gtx)  # pyright: ignore[reportOptionalCall]
            for name in graph_tool_names()
            if name in allowed and (spec := _registry_get(name)) is not None]


def build_graph_tool_builder(ctx: ContextPackage) -> Callable[..., list[BaseTool]]:
    """A ``ToolBuilder`` returning the generic reader tools followed by the graph tools."""

    def _build(options: StreamingOptions, *,
               allowed_tools: Sequence[str] | None) -> list[BaseTool]:
        """Gates on ``options.fact_tools``; streaming.py's parent_tools strips fact names out of allowed_tools, so gating on that alone builds nothing."""  # noqa: E501
        reader_tools = build_reader_tools(options, allowed_tools=allowed_tools)
        return reader_tools + _graph_tools(ctx, set(options.fact_tools))

    return _build


__all__ = ["GRAPH_EVIDENCE_TOOL_NAMES", "GRAPH_TOOLS", "GRAPH_TOOL_NAMES", "INDEX_UNAVAILABLE",
           "SINK_PAGE", "GraphToolContext", "ToolFactory", "build_graph_tool_builder",
           "clear_plugin_graph_tools", "graph_tool_names", "index_unavailable",
           "register_graph_tools"]
