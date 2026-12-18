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


"""Hold a structured verdict, in the same session, until every in-scope file reached the model."""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping
from typing import Any

from langchain.agents.middleware.types import AgentMiddleware, ModelRequest, ModelResponse
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from vvaharness.backends.harness.models import CoverageUnmetError
from vvaharness.codegraph.security import engine, ruleset
from vvaharness.codegraph.security.view import SecurityView
from vvaharness.models.scan.context import ContextPackage
from vvaharness.scope import resolve_inventory_path
from vvaharness.util import console, coverage_log
from vvaharness.util.counters import COUNTERS
from vvaharness.util.repo_text import quoted
from vvaharness.util.scan_progress import is_stage_only

#: One credit a parser reads off a tool result: (path as the result names it, basis, detail).
Found = tuple[str, str, str]
Parser = Callable[[dict[str, Any], str], Iterable[Found]]

#: Tools whose result shows the content of the files they name, by their route's own spelling.
READ_TOOLS = frozenset({"ReadFiles", "Read", "read_file"})
_ERROR_PREFIXES = ("ERROR:", "Error:")
_UNPARSED = object()
_FILE_FIELD = re.compile(r'"file":\s*"([^"\\]+)"(?:,\s*"line":\s*(\d+))?')
_QUALIFIED = re.compile(r'"([^"\\\n]+?)::([^"\\\n]*)')
_STRING_KEY = re.compile(r'"([^"\\]+)":\s*"')
_GREP_ROW = re.compile(r"^([^\s:][^:\n]*):\d+[:-]", re.MULTILINE)
_GREP_HEADER = re.compile(r"^(\S[^\n]*):\n[ \t]+\d+[:-]", re.MULTILINE)
_GREP_MATCH = re.compile(r"^([^\s:][^:\n]*):\d+:", re.MULTILINE)
_GREP_FILE = re.compile(r"^(\S[^\n]*):$")
_GREP_HIT = re.compile(r"^[ \t]+\d+:")
_TRUNCATED = re.compile(r"…\(truncated, (\d+) chars total\)\s*$")
#: A whole single-file read result that shows no line (localtools, deepagents, cli reminders).
_NO_CONTENT = re.compile(r"\A\s*(?:\(file is empty or offset past EOF\)"
                         r"|System reminder: (?:File exists but has empty contents"
                         r"|no lines were read)"
                         r"|<system-reminder>.*</system-reminder>\s*\Z)", re.S)
#: Row lines a detail names before it says how many more; cells of the loader's bar.
_LINES_SHOWN = 5
_BAR = 12
#: Widest key and detail the end-of-S2 summary prints before it cuts them.
_KEY_WIDTH = 60
_DETAIL_WIDTH = 80
#: Keys the summary's closing `left` line names before it says how many more.
_LEFT_SHOWN = 10

#: Most files one hold names through InspectCode, one call each.
_ASK_GRAPH = 40
#: Files per ReadFiles call in a hold, and the most such calls one hold names.
_ASK_READ_CHUNK = 5
_ASK_READ_CALLS = 4
#: Holds in a row that may pass with nothing newly credited before the gate fails S2 (VVAH-E010).
NO_PROGRESS_HOLDS = 3
#: The plain read tools a hold can name, by preference: the graph's, deepagents', sdk/openai/cli's.
_READ_ORDER = ("ReadFiles", "read_file", "Read")
#: Why a hold finds no tool to name when the budget withdrew every tool on the session's last call.
_WITHDRAWN = ("the session's model-call budget is spent and its last call offers no tool: "
              "raise the stage's max_model_calls")
#: Tools that can cover a file; a request offering none of them has had its tools withdrawn.
_COVERING_TOOLS = frozenset({"InspectCode", "FindSinks", *_READ_ORDER})
#: What a caller that names no tools is taken to offer.
_ASSUMED_TOOLS = frozenset({"ReadFiles"})


def _loads(text: str) -> Any:
    """*text* as JSON, or ``_UNPARSED`` when it is not whole JSON (a capped result is cut off)."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return _UNPARSED


def result_rows(text: str, key: str) -> list[tuple[str, int | None]]:
    """(file, line) of each *key* row of a FindSinks/FindSources result; line is None if absent."""
    data = _loads(text)
    if data is _UNPARSED:
        return [(path, int(line) if line else None) for path, line in _FILE_FIELD.findall(text)]
    rows = data.get(key) if isinstance(data, dict) else None
    found: list[tuple[str, int | None]] = []
    for row in rows if isinstance(rows, list) else ():
        if isinstance(row, dict) and isinstance(row.get("file"), str):
            line = row.get("line")
            found.append((row["file"], line if isinstance(line, int) else None))
    return found


def lines_detail(lines: Iterable[int | None]) -> str:
    """*lines* as `line 3` or `lines 3, 9`, the first few only; "" when none is known."""
    known = sorted({n for n in lines if n is not None})
    if not known:
        return ""
    more = len(known) - _LINES_SHOWN
    return (f"line{'s' if len(known) > 1 else ''} {', '.join(map(str, known[:_LINES_SHOWN]))}"
            + (f" +{more} more" if more > 0 else ""))


def _row_files(key: str, basis: str) -> Parser:
    """A parser for the files of the rows under *key*, each with the lines of its rows."""
    def parse(_args: dict[str, Any], text: str) -> Iterable[Found]:
        by_path: dict[str, list[int | None]] = {}
        for path, line in result_rows(text, key):
            by_path.setdefault(path, []).append(line)
        return [(path, basis, lines_detail(lines)) for path, lines in by_path.items()]
    return parse


def _qualified_paths(_args: dict[str, Any], text: str) -> Iterable[Found]:
    """The file and function a graph-walk result describes; none for an error."""
    data = _loads(text)
    if data is _UNPARSED:
        match = _QUALIFIED.search(text)
        return () if match is None else [(match[1], "graph_function", f"{match[1]}::{match[2]}")]
    if not isinstance(data, dict) or "error" in data or not isinstance(data.get("function"), str):
        return ()
    return [(data["function"].partition("::")[0], "graph_function", data["function"])]


def _cut_detail(body: Any) -> str:
    """How much of a ReadFiles file body was cut, or "" for a whole file."""
    cut = _TRUNCATED.search(body) if isinstance(body, str) else None
    return "" if cut is None else f"cut, {cut[1]} chars total"


def _read_files_keys(_args: dict[str, Any], text: str) -> Iterable[Found]:
    """The files a ReadFiles result carries content for, never its ``skipped`` list."""
    data = _loads(text)
    if data is _UNPARSED:
        return [(path, "read", "result cut off") for path in _STRING_KEY.findall(text)]
    files = data.get("files") if isinstance(data, dict) else None
    if not isinstance(files, dict):
        return ()
    return [(path, "read", _cut_detail(body)) for path, body in files.items()]


def _count(value: Any) -> int:
    """*value* as a non-negative int when it is an int or a string of digits, else 0."""
    if isinstance(value, int) and not isinstance(value, bool):
        return max(value, 0)
    return int(value) if isinstance(value, str) and value.isascii() and value.isdigit() else 0


def read_span(args: dict[str, Any]) -> str:
    """The line range a native read's arguments asked for, or "" for a whole-file read."""
    start, end = _count(args.get("start_line")), _count(args.get("end_line"))
    if start or end:
        return f"lines {start or 1}-{end or 'end'}"
    offset, limit = _count(args.get("offset")), _count(args.get("limit"))
    if not (offset or limit):
        return ""
    return f"lines {offset + 1}-{offset + limit}" if limit else f"from line {offset + 1}"


def _shows_nothing(text: str) -> bool:
    """Whether a single-file read result shows no line: an empty file, or an offset past its end."""
    if _NO_CONTENT.match(text):
        return True
    data = _loads(text)
    return isinstance(data, dict) and (data.get("content") == "" or data.get("numLines") == 0)


def _requested_path(args: dict[str, Any], text: str) -> Iterable[Found]:
    """The file a native single-file read asked for, a range when offset/limit narrowed it."""
    if _shows_nothing(text):
        return ()
    paths = [v for v in (args.get("file_path"), args.get("path")) if isinstance(v, str)][:1]
    span = read_span(args)
    return [(path, "read_range" if span else "read", span) for path in paths]


def _grep_hits(text: str) -> Counter[str]:
    """Matched lines per file of a grep result, in `path:line:` rows or under `path:` headers."""
    hits = Counter(_GREP_MATCH.findall(text))
    header: str | None = None
    for line in text.splitlines():
        if _GREP_FILE.match(line):
            header = line[:-1]
        elif header is not None and _GREP_HIT.match(line):
            hits[header] += 1
        elif not line.startswith((" ", "\t")):
            header = None
    return hits


def _grep_paths(args: dict[str, Any], text: str) -> Iterable[Found]:
    """Files named on grep lines that carry matched content; never a bare path or count list."""
    hits = _grep_hits(text)
    pattern = args.get("pattern")
    tail = f", pattern '{pattern}'" if isinstance(pattern, str) and pattern else ""
    named = dict.fromkeys([*_GREP_ROW.findall(text), *_GREP_HEADER.findall(text)])
    return [(path, "grep_hit",
             (f"{hits[path]} matched line{'s' if hits[path] != 1 else ''}" if hits[path]
              else "matched") + tail) for path in named]


_PARSERS: dict[str, Parser] = {
    "FindSinks": _row_files("sinks", "sink_row"),
    "FindSources": _row_files("sources", "source_row"),
    "TraceReach": _qualified_paths,
    "InspectCode": _qualified_paths,
    "TraceImpact": _qualified_paths,
    "ReadFiles": _read_files_keys,
    "Read": _requested_path,
    "read_file": _requested_path,
    "Grep": _grep_paths,
    "grep": _grep_paths,
}


def result_credits(name: str, args: dict[str, Any], text: str, inventory: Collection[str],
                   repo_root: str) -> dict[str, tuple[str, str]]:
    """(basis, detail) of each file of *inventory* whose content or facts a tool result carried."""
    parse = _PARSERS.get(name)
    if parse is None or not isinstance(text, str) or not text:
        return {}
    found: dict[str, tuple[str, str]] = {}
    for path, basis, detail in parse(args if isinstance(args, dict) else {}, text):
        if isinstance(path, str) and path:
            resolved = resolve_inventory_path(repo_root, path, inventory)
            if resolved in inventory:
                found.setdefault(resolved, (basis, detail))
    return found


def _result_text(result: Any) -> str | None:
    """The text a tool message shows the model; None for a result without ``content``."""
    content = getattr(result, "content", None)
    if isinstance(content, str):
        return content
    if isinstance(content, (list, dict)):
        return json.dumps(content, default=str)
    return None


class _CoverageGate(AgentMiddleware):
    """Hold each verdict in the same session, re-listing what is uncovered, until all is covered."""

    _tag = "coverage"
    _unit = "file(s)"
    _noun = "files"

    def __init__(self, *, keys: frozenset[str], counter: str, rounds: int) -> None:
        """Track *keys*; *rounds* is the re-asks' model-call allowance, never a gate bound."""
        super().__init__()
        self._all = keys
        self._counter = counter
        self._metric = counter.removesuffix("_gate_rejected")
        self.rounds = rounds
        self._covered: set[str] = set()
        self._basis: dict[str, tuple[str, str, str]] = {}
        self._rejected = 0
        self._idle = 0
        self._mark: int | None = None
        self._closed = False
        self._failed = False
        self._summarized = False
        self._holding = False
        self._buffered: list[tuple[str, dict[str, Any], str, bool]] = []
        self._trace(phase="start", tracked=len(keys))

    @property
    def name(self) -> str:
        """Per-instance name; langchain asserts middleware names are unique per agent."""
        return f"{self.__class__.__name__}[{self._counter}]"

    def _credits_of(self, name: str, args: dict[str, Any], text: str) -> dict[str, tuple[str, str]]:
        """(basis, detail) of each tracked key that tool *name*'s result *text* credits."""
        raise NotImplementedError

    def _ask(self, uncovered: list[str],
             available: frozenset[str]) -> tuple[str, dict[str, int]] | None:
        """The hold listing *uncovered*, and how many it lists per tool, else None."""
        raise NotImplementedError

    def _uncovered(self) -> list[str]:
        return sorted(self._all - self._covered)

    def _trace(self, **event: Any) -> None:
        """Append *event* to the scan's coverage trace when one is open."""
        coverage_log.write({"stage": "s2", "gate": self._tag, **event})

    def _settle(self) -> None:
        """Announce PASSED, once, the moment every key is covered."""
        if self._closed or not self._covered >= self._all:
            return
        self._closed = True
        self._trace(phase="passed", covered=len(self._covered))
        console.write(f"  [{self._tag}] PASSED: all {len(self._all)} {self._unit} covered")

    def _loader(self, tool: str, fresh: Mapping[str, tuple[str, str]]) -> None:
        """One progress line for one tool result that credited *fresh*: a bar, the count and why."""
        if is_stage_only():
            return
        done, total = len(self._covered), len(self._all)
        filled = _BAR * done // total if total else _BAR
        bases = Counter(basis for basis, _detail in fresh.values())
        why = ", ".join(basis if len(bases) == 1 else f"{basis} {n}"
                        for basis, n in sorted(bases.items()))
        console.write(f"  [{self._tag}] ▕{'█' * filled}{'░' * (_BAR - filled)}▏ {done}/{total} "
                      f"{self._noun} {100 * done // total if total else 100}%  "
                      f"+{len(fresh)} via {tool}({why}) · {total - done} left")

    def _credit(self, found: Mapping[str, tuple[str, str]], *, tool: str = "",
                result_bytes: int = 0) -> None:
        fresh = {key: found[key] for key in sorted(found.keys() & self._all - self._covered)}
        for key, (basis, detail) in fresh.items():
            self._basis[key] = (basis, tool, detail)
            COUNTERS.bump(f"{self._metric}_basis_{basis}")
            self._trace(phase="credit", key=key, tool=tool, result_bytes=result_bytes,
                        basis=basis, detail=detail)
        if fresh:
            self._covered |= fresh.keys()
            self._loader(tool, fresh)
            self._settle()

    def note_tool_result(self, name: str, args: dict[str, Any], result: str, *,
                         is_error: bool = False) -> None:
        """Credit what one finished tool call showed the model; an error credits nothing."""
        if self._holding:
            self._buffered.append((name, args, result, is_error))
            return
        if self._closed or is_error or not isinstance(result, str):
            return
        if result.startswith(_ERROR_PREFIXES):
            return
        self._credit(self._credits_of(name, args if isinstance(args, dict) else {}, result),
                     tool=name, result_bytes=len(result))

    def hold_credits(self) -> None:
        """Keep every result noted until :meth:`release_credits`, while a submit is judged."""
        self._holding = True

    def release_credits(self) -> None:
        """Credit what :meth:`hold_credits` kept, the submit it came with being judged."""
        self._holding = False
        buffered, self._buffered = self._buffered, []
        for name, args, result, is_error in buffered:
            self.note_tool_result(name, args, result, is_error=is_error)

    def _note_message(self, request: Any, result: Any) -> None:
        text = _result_text(result)
        if text is None:
            return
        call = request.tool_call
        failed = getattr(result, "status", None) == "error"
        self.note_tool_result(call["name"], call.get("args") or {}, text, is_error=failed)

    def wrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        """Run the call, then credit what its result showed the model."""
        result = handler(request)
        self._note_message(request, result)
        return result

    async def awrap_tool_call(self, request: Any,
                              handler: Callable[[Any], Awaitable[Any]]) -> Any:
        """Async counterpart of :meth:`wrap_tool_call`."""
        result = await handler(request)
        self._note_message(request, result)
        return result

    def _unmet(self, uncovered: list[str], why: str) -> CoverageUnmetError:
        COUNTERS.bump(f"{self._counter}_unmet")
        self._failed = True
        self._trace(phase="unmet", missing=list(uncovered), why=why)
        console.write(f"  [{self._tag}] UNMET: {len(uncovered)} of {len(self._all)} "
                      f"{self._unit} cannot reach the model ({why})")
        return CoverageUnmetError(
            f"{len(uncovered)} of {len(self._all)} {self._unit} cannot reach the model: {why}",
            stage="s2", missing=tuple(uncovered))

    def _check_progress(self, uncovered: list[str]) -> None:
        """Raise VVAH-E010 once NO_PROGRESS_HOLDS holds in a row passed with no new credit."""
        if self._mark is not None:
            self._idle = self._idle + 1 if len(self._covered) == self._mark else 0
        self._mark = len(self._covered)
        if self._idle >= NO_PROGRESS_HOLDS:
            raise self._unmet(uncovered,
                              f"{NO_PROGRESS_HOLDS} holds in a row credited none of them")

    def _round(self, available: frozenset[str],
               none_offered: str = "no tool this session offers can read them") -> str | None:
        """The next hold, listing only what is still uncovered; None once every key is covered."""
        uncovered = self._uncovered()
        if self._closed or not uncovered:
            return None
        self._check_progress(uncovered)
        asked = self._ask(uncovered, available)
        if asked is None:
            raise self._unmet(uncovered, none_offered)
        text, listed = asked
        self._rejected += 1
        COUNTERS.bump(self._counter)
        how = ", ".join(f"{n} via {tool}" for tool, n in listed.items() if n)
        console.write(f"  [{self._tag}] round {self._rejected}: asked for tool reads, "
                      f"{len(uncovered)} {self._unit} left; this hold lists {how}")
        self._trace(phase="round", kind="ask", round=self._rejected, left=len(uncovered),
                    asked={tool: n for tool, n in listed.items() if n})
        return text

    def hold_for_verdict(self, response: Any = None,  # noqa: ARG002 — never needs content
                         available: frozenset[str] | None = None) -> str | None:
        """The sdk/openai/cli form of the hold, naming only the tools *available* on that route."""
        return self._round(_ASSUMED_TOOLS if available is None else frozenset(available))

    def hold_unshipped(self, response: Any = None, available: frozenset[str] | None = None, *,
                       why: str, can_continue: bool) -> str | None:
        """The hold for a reply that would end the session uncovered, else VVAH-E010."""
        uncovered = self._uncovered()
        if not uncovered:
            return None
        if not can_continue:
            raise self._unmet(uncovered, why)
        return self.hold_for_verdict(response, available)

    def _outcome(self) -> str:
        if self._covered >= self._all:
            return "PASSED"
        return "UNMET (VVAH-E010)" if self._failed else "OPEN"

    def summarize(self) -> None:
        """Print and trace, once, the basis each key was covered under and what is left."""
        if self._summarized:
            return
        self._summarized = True
        self.release_credits()
        by_basis = Counter(basis for basis, _tool, _detail in self._basis.values())
        left = self._uncovered()
        self._trace(phase="summary", outcome=self._outcome(), covered=len(self._covered),
                    tracked=len(self._all), by_basis=dict(by_basis), left=left,
                    keys=[{"key": key, "basis": basis, "tool": tool, "detail": detail}
                          for key, (basis, tool, detail) in sorted(self._basis.items())])
        counts = " · ".join(f"{basis} {n}" for basis, n in by_basis.most_common())
        console.write(f"  [{self._tag}] summary {self._outcome()}: {len(self._covered)}/"
                      f"{len(self._all)} {self._noun} covered" + (f" · {counts}" if counts else ""))
        width = min(max((len(k) for k in self._all), default=0), _KEY_WIDTH)
        for key in sorted(self._all):
            label = _cut(key, _KEY_WIDTH).ljust(width)
            if key not in self._basis:
                console.write(f"    {label}  not covered")
                continue
            basis, tool, detail = self._basis[key]
            line = f"    {label}  {basis:<14} {tool:<12} {_cut(detail, _DETAIL_WIDTH)}"
            console.write(line.rstrip())
        if left:
            more = len(left) - _LEFT_SHOWN
            console.write(f"  [{self._tag}] {len(left)} {self._noun} left: "
                          + ", ".join(left[:_LEFT_SHOWN])
                          + (f" and {more} more" if more > 0 else ""))

    def _verdict_hold(self, response: Any, request: Any) -> str | None:
        """The hold for *response* when it ends the session with keys uncovered."""
        if not _ends_session(response):
            return None
        names = frozenset(getattr(t, "name", "") for t in (getattr(request, "tools", None) or []))
        return self._round(names, none_offered=(
            "no tool this session offers can read them" if names & _COVERING_TOOLS else _WITHDRAWN))

    def wrap_model_call(self, request: ModelRequest,
                        handler: Callable[[ModelRequest], ModelResponse]) -> ModelResponse:
        """Call the model, holding every verdict that leaves keys uncovered."""
        response = handler(request)
        while (held := self._verdict_hold(response, request)) is not None:
            messages, pending = _held_exchange(response, held)
            if pending:
                return ModelResponse(result=messages)
            response = handler(request.override(messages=[*request.messages, *messages]))
        return response

    async def awrap_model_call(self, request: ModelRequest,
                               handler: Callable[[ModelRequest], Awaitable[ModelResponse]]
                               ) -> ModelResponse:
        """Async counterpart of :meth:`wrap_model_call`."""
        response = await handler(request)
        while (held := self._verdict_hold(response, request)) is not None:
            messages, pending = _held_exchange(response, held)
            if pending:
                return ModelResponse(result=messages)
            response = await handler(request.override(messages=[*request.messages, *messages]))
        return response


def _held_exchange(response: Any, text: str) -> tuple[list[Any], bool]:
    """The held reply with *text* as its submit's result, and whether sibling calls await a run."""
    result: list[Any] = list(getattr(response, "result", None) or [])
    reply = next((m for m in reversed(result) if isinstance(m, AIMessage)), None)
    if reply is None:
        return [HumanMessage(content=text)], False
    called = {call["id"] for call in reply.tool_calls}
    submits = [m for m in result if isinstance(m, ToolMessage) and m.tool_call_id in called]
    if not submits:
        return [reply, HumanMessage(content=text)], False
    # An error status, as for a refused call: a successful submit result ends the graph run
    held = [ToolMessage(content=text, tool_call_id=m.tool_call_id, name=m.name, status="error")
            for m in submits]
    return [reply, *held], len(called) > len(held)


def _ends_session(response: Any) -> bool:
    """Whether *response* ends the agent loop: a verdict, or a last AI message calling no tool."""
    if getattr(response, "structured_response", None) is not None:
        return True
    messages = getattr(response, "result", None) or ()
    return bool(messages) and isinstance(messages[-1], AIMessage) and not messages[-1].tool_calls


def _cut(text: str, width: int) -> str:
    """*text*, cut to *width* characters with a trailing `...` when longer."""
    return text if len(text) <= width else text[:width - 3] + "..."


def _module(path: str) -> str:
    """The first two directories of *path*, the unit a hold groups files by."""
    return "/".join(path.split("/")[:-1][:2]) or "."


def allowance(files: int, per_hold: int) -> int:
    """Model calls a gate's holds may need: one per file listed, plus the submit after each hold."""
    return files + math.ceil(files / per_hold)


def read_tool(available: Collection[str]) -> str | None:
    """The plain read tool a hold names on a route offering *available*, or None."""
    return next((t for t in _READ_ORDER if t in available), None)


def read_calls(read: str, paths: list[str]) -> list[str]:
    """The *read* tool calls that read *paths*: chunks of ReadFiles, else one call per file."""
    if read == "ReadFiles":
        return [f"ReadFiles(paths={json.dumps(paths[i:i + _ASK_READ_CHUNK])})"
                for i in range(0, len(paths), _ASK_READ_CHUNK)]
    return [f"{read}({quoted(p)})" for p in paths]


def record_clause(available: Collection[str]) -> str:
    """How a hold tells the model to record what it finds, by the record tools *available*."""
    if "RecordThreats" in available or "RecordThreat" in available:
        return "record each threat they show with RecordThreats (or RecordThreat for one)"
    return "add each threat they show to your threat model"


def hold_text(missing: int, listed: int, unit: str, available: Collection[str]) -> str:
    """The lead of a hold: what is left, to keep exploring it now, and to record as it goes."""
    rest = (f" The first {listed} are listed; the rest follow at your next submit."
            if listed < missing else "")
    return (f"COVERAGE HOLD. Your threat model is not accepted yet: {missing} {unit} have not "
            "been explored. Keep exploring them now, in this session, with the tool calls below "
            f"(parallel calls are fine); {record_clause(available)} as you go; then, once their "
            f"results are back, submit the threat model again in a later message.{rest} Every "
            "submit is held until all of them are covered, and a submit sent alongside other "
            "tool calls is held too.\n\n")


class FileCoverageGate(_CoverageGate):
    """Hold a structured verdict until every in-scope file has reached the model."""

    _unit = "in-scope file(s)"

    def __init__(self, *, scope: frozenset[str], repo_root: str,
                 anchors: Mapping[str, int] | None = None,
                 counter: str = "file_coverage_gate_rejected") -> None:
        """Gate *scope*; *anchors* name a line per graph file for its InspectCode call."""
        super().__init__(keys=scope, counter=counter,
                         rounds=allowance(len(scope),
                                          _ASK_GRAPH + _ASK_READ_CHUNK * _ASK_READ_CALLS))
        self._repo_root = repo_root
        self._anchors = dict(anchors or {})
        self._inspected: set[str] = set()

    def _credits_of(self, name: str, args: dict[str, Any], text: str) -> dict[str, tuple[str, str]]:
        return result_credits(name, args, text, self._all, self._repo_root)

    def _ask_lines(self, graph: list[str], plain: list[str], read: str | None) -> list[str]:
        """The tool calls a hold names, grouped under the module they read."""
        by_module: dict[str, list[str]] = {}
        for path in graph:
            by_module.setdefault(_module(path), []).append(
                f'InspectCode(file={quoted(path)}, line={self._anchors[path]})')
        reads: dict[str, list[str]] = {}
        for path in plain:
            reads.setdefault(_module(path), []).append(path)
        for module, paths in reads.items():
            by_module.setdefault(module, []).extend(read_calls(read or "", paths))
        return [f"[{m if m.isprintable() else quoted(m)}]\n  " + "\n  ".join(calls)
                for m, calls in sorted(by_module.items())]

    def _ask(self, uncovered: list[str],
             available: frozenset[str]) -> tuple[str, dict[str, int]] | None:
        read = read_tool(available)
        # A file InspectCode did not credit once is listed for a plain read from then on
        graph = [f for f in uncovered if "InspectCode" in available and f in self._anchors
                 and f not in self._inspected][:_ASK_GRAPH]
        rest = [f for f in uncovered if f not in graph]
        plain = rest[:_ASK_READ_CHUNK * _ASK_READ_CALLS] if read else []
        if not graph and not plain:
            return None
        self._inspected |= set(graph)
        return (hold_text(len(uncovered), len(graph) + len(plain), self._unit, available)
                + "\n".join(self._ask_lines(graph, plain, read)),
                {"InspectCode": len(graph), read or "": len(plain)})


def _relevant_files(ctx: ContextPackage, view: SecurityView) -> set[str]:
    """Files of the sinks and entry points, and of every source that reaches a sink."""
    files = {s.file for s in ctx.unsafe_sinks} | {e.file for e in ctx.entry_points}
    walked: set[str] = set()
    for sink in view.sinks:
        # Sources reaching a sink depend only on its function, so walk each function once.
        if sink.flows and sink.symbol_id not in walked:
            walked.add(sink.symbol_id)
            files |= {src.path for src in view.sources_reaching(sink)}
    return files


def _analysed(view: SecurityView, path: str) -> bool:
    """Whether the security engine runs rules over *path*, by grammar or by text rule."""
    return ruleset.supported(view.index.languages.get(path, "")) or engine.text_applies(path)


def file_coverage_scope(ctx: ContextPackage, view: SecurityView) -> frozenset[str]:
    """Graph-relevant plus graph-blind files of *ctx* that ``read_files`` can read."""
    every = frozenset(ctx.all_files)
    relevant = _relevant_files(ctx, view) & every
    blind = {f for f in every if not _analysed(view, f)}
    wanted = relevant | blind
    scope = frozenset(f for f in wanted if f in view.files)
    console.write(f"  [coverage] scope: {len(scope)} file(s) ({len(relevant & scope)} "
                  f"graph-relevant, {len(blind & scope)} graph-blind, "
                  f"{len(wanted - scope)} unreadable dropped)")
    coverage_log.write({"stage": "s2", "gate": "coverage", "phase": "scope",
                        "files": [{"path": f, "graph_relevant": f in relevant,
                                   "graph_blind": f in blind} for f in sorted(scope)],
                        "unreadable": sorted(wanted - scope)})
    return scope


def file_coverage_anchors(ctx: ContextPackage, view: SecurityView) -> dict[str, int]:
    """One line per file the graph resolves a function in: entry point, else sink, else source."""
    anchors: dict[str, int] = {}
    for path, line in (*((e.file, e.line) for e in ctx.entry_points),
                       *((s.file, s.line) for s in ctx.unsafe_sinks),
                       *((s.path, s.line) for s in view.sources)):
        if line > 0:
            anchors.setdefault(path, line)
    return anchors


__all__ = ["NO_PROGRESS_HOLDS", "READ_TOOLS", "FileCoverageGate", "file_coverage_anchors",
           "file_coverage_scope", "hold_text", "lines_detail", "read_calls", "read_span",
           "read_tool", "result_credits", "result_rows"]
