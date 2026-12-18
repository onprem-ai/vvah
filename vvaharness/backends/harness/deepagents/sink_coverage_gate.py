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


"""Hold a structured verdict, in the same session, while an unsafe sink never reached the model."""
from __future__ import annotations

import json
from collections import Counter
from typing import Any

from vvaharness.backends.harness.deepagents.file_coverage_gate import (
    READ_TOOLS,
    _CoverageGate,
    _module,
    allowance,
    hold_text,
    lines_detail,
    read_calls,
    read_tool,
    result_credits,
    result_rows,
)
from vvaharness.models.scan._coerce import _coerce_decimal
from vvaharness.models.scan.surface import Sink
from vvaharness.scope import resolve_inventory_path
from vvaharness.util import console
from vvaharness.util.repo_text import quoted

_SITE_PAIR = 2
#: Widest threat title a recorded_threat detail carries.
_THREAT_WIDTH = 60
#: Most files one hold names, one call each, and most sink rows it shows under one file.
_ASK_FILES = 20
_ROWS_PER_FILE = 10


def _line_of(value: Any) -> int | None:
    """*value* as a line number when it is an int or a string of digits, else None."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return _coerce_decimal(value) if isinstance(value, str) else None


def _json_list(value: Any) -> list:
    """*value* as a list, or the list a JSON string holds, else an empty list."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return []
    return value if isinstance(value, list) else []


class SinkCoverageGate(_CoverageGate):
    """Hold a verdict until each sink has a FindSinks row, a file read or a recorded threat."""

    _tag = "sink-coverage"
    _unit = "sink(s)"
    _noun = "sinks"

    def __init__(self, *, sinks: tuple[Sink, ...], counter: str = "sink_coverage_gate_rejected",
                 repo_root: str = "") -> None:
        """Gate *sinks*; each hold lists the files of what is left, as many holds as it takes."""
        by_key = {s.site_key(): s for s in sinks}
        files = {s.file for s in by_key.values()}
        super().__init__(keys=frozenset(by_key), counter=counter,
                         rounds=allowance(len(files), _ASK_FILES))
        self._by_key = by_key
        self._by_site: dict[tuple[str, int], set[str]] = {}
        self._by_file: dict[str, set[str]] = {}
        for key, sink in by_key.items():
            self._by_site.setdefault((sink.file, sink.line), set()).add(key)
            self._by_file.setdefault(sink.file, set()).add(key)
        self._repo_root = repo_root
        self._found: set[str] = set()
        console.write(f"  [sink-coverage] tracking {len(self._all)} sink(s)")

    def _resolve(self, path: str) -> str:
        return resolve_inventory_path(self._repo_root, path, self._by_file)

    def _site_of(self, pair: Any) -> tuple[str, int] | None:
        """The (file, line) a RecordThreat related_sinks entry names, or None if malformed."""
        if not (isinstance(pair, (list, tuple)) and len(pair) == _SITE_PAIR
                and isinstance(pair[0], str)):
            return None
        line = _line_of(pair[1])
        return None if line is None else (self._resolve(pair[0]), line)

    def _from_rows(self, text: str) -> dict[str, tuple[str, str]]:
        keys: dict[str, tuple[str, str]] = {}
        for path, line in result_rows(text, "sinks"):
            if line is not None:
                for key in self._by_site.get((self._resolve(path), line), set()):
                    keys.setdefault(key, ("find_sinks_row", lines_detail([line])))
        return keys

    def _from_record(self, args: dict[str, Any]) -> dict[str, tuple[str, str]]:
        pairs = args.get("related_sinks")
        title = args.get("threat")
        detail = _threat_detail(title if isinstance(title, str) else "", args.get("ref"))
        keys: dict[str, tuple[str, str]] = {}
        for pair in pairs if isinstance(pairs, (list, tuple)) else ():
            site = self._site_of(pair)
            if site is not None:
                for key in self._by_site.get(site, set()):
                    keys.setdefault(key, ("recorded_threat", detail))
        return keys

    def _from_batch(self, args: dict[str, Any], text: str) -> dict[str, tuple[str, str]]:
        """The sinks of each RecordThreats item its result lists as recorded; none on error."""
        try:
            data = json.loads(text)
        except ValueError:
            return {}
        recorded = _json_list(data.get("recorded")) if isinstance(data, dict) else []
        keys: dict[str, tuple[str, str]] = {}
        for item, ref in zip(_json_list(args.get("threats")), recorded, strict=False):
            if ref is not None and isinstance(item, dict):
                for key, credit in self._from_record({**item, "ref": ref}).items():
                    keys.setdefault(key, credit)
        return keys

    def _from_reads(self, name: str, args: dict[str, Any], text: str) -> dict[str, tuple[str, str]]:
        if name not in READ_TOOLS:
            return {}
        files = result_credits(name, args, text, self._by_file, self._repo_root)
        return {key: ("file_read", " ".join(filter(None, (basis, detail))))
                for path, (basis, detail) in files.items() for key in self._by_file[path]}

    def _credits_of(self, name: str, args: dict[str, Any], text: str) -> dict[str, tuple[str, str]]:
        if name == "FindSinks":
            return self._from_rows(text)
        if name in ("RecordThreat", "RecordThreats"):
            batch = name == "RecordThreats"
            return self._from_batch(args, text) if batch else self._from_record(args)
        return self._from_reads(name, args, text)

    def _row(self, key: str) -> str:
        sink = self._by_key[key]
        cwe = ",".join(sink.cwe) if sink.cwe else "unknown"
        return f"{sink.file}:{sink.line} {sink.function} [{sink.category}, {cwe}]"

    def _file_lines(self, keys: list[str], call: str) -> list[str]:
        """*call*, then the rows of the uncovered sinks *keys* of its file."""
        rows = [f"    {self._row(k)}" for k in keys[:_ROWS_PER_FILE]]
        more = len(keys) - _ROWS_PER_FILE
        return [call, *rows, *([f"    ... and {more} more"] if more > 0 else [])]

    def _call(self, path: str, available: frozenset[str], read: str | None) -> str:
        """FindSinks on *path* the first time, the plain *read* of it after."""
        if "FindSinks" in available and path not in self._found:
            self._found.add(path)
            return f'FindSinks(path={quoted(path)})'
        return read_calls(read or "", [path])[0]

    def _ask(self, uncovered: list[str],
             available: frozenset[str]) -> tuple[str, dict[str, int]] | None:
        by_file: dict[str, list[str]] = {}
        for key in uncovered:
            by_file.setdefault(self._by_key[key].file, []).append(key)
        read = read_tool(available)
        # A file FindSinks did not credit whole once is listed for a plain read from then on
        listable = [f for f in sorted(by_file)
                    if ("FindSinks" in available and f not in self._found) or read][:_ASK_FILES]
        if not listable:
            return None
        by_module: dict[str, list[str]] = {}
        tools: Counter[str] = Counter()
        for path in listable:
            call = self._call(path, available, read)
            tools[call.partition("(")[0]] += 1
            by_module.setdefault(_module(path), []).extend(self._file_lines(by_file[path], call))
        listed = sum(len(by_file[f]) for f in listable)
        return (hold_text(len(uncovered), listed, self._unit, available)
                + "A threat whose related_sinks names a sink also covers it.\n\n"
                + "\n".join(f"[{m}]\n  " + "\n  ".join(lines)
                            for m, lines in sorted(by_module.items())), dict(tools))


def _threat_detail(title: str, ref: Any) -> str:
    """A recorded threat as its ref and its title, cut to `_THREAT_WIDTH`."""
    cut = title if len(title) <= _THREAT_WIDTH else title[:_THREAT_WIDTH - 3] + "..."
    return " ".join(filter(None, (ref if isinstance(ref, str) else "", f'"{cut}"' if cut else "")))


__all__ = ["SinkCoverageGate"]
