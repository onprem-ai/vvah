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

"""The ``content_id`` of a finding: a digest of its statement, so lines added elsewhere in its file keep it."""

from __future__ import annotations

import hashlib
import re
from typing import TYPE_CHECKING, Final

from vvaharness.context_graph_sdk.extractors.records import CALLABLE_LABELS
from vvaharness.diffscan.closure import EnclosingSymbol, query_enclosing_symbol
from vvaharness.orchestrator.identity import repo_relative, weakness_group
from vvaharness.report.redact import redact_counts
from vvaharness.util import logs
from vvaharness.util.counters import COUNTERS
from vvaharness.util.events import Event
from vvaharness.util.warn_once import warn_once

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from vvaharness.codegraph.handle import GraphHandle
    from vvaharness.models import Finding

__all__ = [
    "CONTENT_ID_PREFIX",
    "GRAPH_FAILED_COUNTER",
    "NO_FUNCTION_COUNTER",
    "SHAPE_KEY_PREFIX",
    "STATEMENT_KEY_PREFIX",
    "content_id_for",
    "content_material",
    "normalise_code",
    "place_id_for",
    "stamp_content_ids",
    "statement_keys",
]

log = logs.get_logger(__name__)

#: Versioned prefix, so a later formula is distinguishable rather than ambiguous.
CONTENT_ID_PREFIX: Final = "vvac1_"

#: Findings whose function field is empty because the code graph is missing or failed.
NO_FUNCTION_COUNTER: Final = "s5_content_id_no_function"

#: Of those, the findings a failed graph query left without a function, apart from a scan with no graph
GRAPH_FAILED_COUNTER: Final = "s5_content_id_no_function_graph_failed"

#: Findings left without a content id because their line could not be read.
NO_LINE_COUNTER: Final = "s5_content_id_no_line"

#: Failed files that stop the queries for the scan, in a row or in total: two failed files can be
#: bad luck, and each one costs two queries of up to 30 s and two worker starts
_FAILED_FILES_BREAKER: Final = 3
_FAILED_FILES_MAX: Final = 10

_DIGEST_CHARS: Final = 32

#: A longer line (minified code) is hashed unmasked: the redactor's cost grows faster than the line
_MASK_MAX_CHARS: Final = 8000

#: The two line keys of a candidate row: the masked line alone, and its shape with literals folded
STATEMENT_KEY_PREFIX: Final = "vvas1_"
SHAPE_KEY_PREFIX: Final = "vvah1_"

#: A shorter masked line, such as a brace or `else:`, names no statement of its own; a longer
#: one (minified code) gets no key, which also bounds the literal fold's cost
_KEY_MIN_CHARS: Final = 8
_KEY_MAX_CHARS: Final = 1000

_LITERAL: Final = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|\b\d+(?:\.\d+)?\b")

_WARNED: set[str] = set()


def normalise_code(text: str) -> str:
    """*text* with every run of whitespace as one space and the ends trimmed, so a change in indentation or in the spacing between tokens keeps the id."""
    return " ".join(text.split())


def content_material(path: str, family: str, function: str, code_line: str, ordinal: int) -> str:
    """The five fields the content id hashes, in order, one per line; *code_line* is masked and normalised."""
    return f"{path}\n{family}\n{function}\n{code_line}\n{ordinal}"


def _hex(material: str) -> str:
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:_DIGEST_CHARS]


def _digest(material: str) -> str:
    """The prefixed id of *material*."""
    return CONTENT_ID_PREFIX + _hex(material)


def content_id_for(path: str, family: str, function: str, code_line: str, ordinal: int) -> str:
    """The id of one statement and one weakness family."""
    return _digest(content_material(path, family, function, code_line, ordinal))


def place_id_for(path: str, function: str, code_line: str, ordinal: int) -> str:
    """The content id without the weakness family: the statement alone."""
    # weakness_group is never empty, so this material equals no content id's material
    return _digest(content_material(path, "", function, code_line, ordinal))


class _Callables:
    """The innermost callable around each file and line, one graph query each."""

    # A failed query is tried once more; a second failure ends the queries for that file, and
    # _FAILED_FILES_BREAKER failed files in a row or _FAILED_FILES_MAX in total end them for the scan

    def __init__(self, handle: GraphHandle | None) -> None:
        self._handle = handle
        self._found: dict[tuple[str, int], EnclosingSymbol | None] = {}
        self._failed_files: set[str] = set()
        self._failed_in_a_row = 0

    def at(self, file: str, line: int) -> tuple[EnclosingSymbol | None, bool]:
        """The callable around *file*:*line*, None outside every callable, and whether the graph answered."""
        key = (file, line)
        if key not in self._found and self._handle is not None and file not in self._failed_files:
            for attempt in (1, 2):
                try:
                    self._found[key] = query_enclosing_symbol(self._handle, file, line, CALLABLE_LABELS)
                except Exception:  # one query has a 30 s limit: a failed graph must not cost it per finding
                    log.warning(Event.S5_CONTENT_ID_GRAPH_FAILED, file=file, line=line, attempt=attempt,
                                exc_info=attempt == 2)
                    continue
                self._failed_in_a_row = 0
                break
            else:
                self._fail(file)
        return self._found.get(key), key in self._found

    def _fail(self, file: str) -> None:
        """Stop the queries for *file*, and for the scan once enough files have failed."""
        self._failed_files.add(file)
        self._failed_in_a_row += 1
        if self._failed_in_a_row >= _FAILED_FILES_BREAKER or len(self._failed_files) >= _FAILED_FILES_MAX:
            log.warning(Event.S5_CONTENT_ID_GRAPH_STOPPED, in_a_row=self._failed_in_a_row,
                        files=len(self._failed_files))
            self._handle = None


def _hashed_lines(lines: list[str] | None) -> list[str]:
    """Each line as the id hashes it: the secrets the redactor finds on that line masked, then normalised."""
    # One line at a time, so a line's id never depends on its neighbours; carry=False reads no process state
    return [normalise_code(redact_counts(text, carry=False)[0] if len(text) <= _MASK_MAX_CHARS else text)
            for text in lines or ()]


def statement_keys(places: Iterable[tuple[str, int]], lines_of: Callable[[str], list[str] | None]
                   ) -> dict[tuple[str, int], tuple[str | None, str | None]]:
    """The statement key and the shape key of each file and line, from the line the content id hashes; a short, long or absent line gets neither."""
    keys: dict[tuple[str, int], tuple[str | None, str | None]] = {}
    for file, line in places:
        src = lines_of(file) or []
        text = src[line - 1] if 1 <= line <= len(src) else ""
        code = _hashed_lines([text])[0] if len(text) <= _KEY_MAX_CHARS else ""
        keys[(file, line)] = ((None, None) if not _KEY_MIN_CHARS <= len(code) <= _KEY_MAX_CHARS
                              else (STATEMENT_KEY_PREFIX + _hex(code),
                                    SHAPE_KEY_PREFIX + _hex(_LITERAL.sub("_", code))))
    return keys


def _ordinal(codes: list[str], line: int, symbol: EnclosingSymbol | None) -> int:
    """The 1-based position of *line* among the equal normalised lines from the callable's start, or the file's."""
    start = max(1, symbol.start_line) if symbol is not None else 1
    return codes[start - 1:line].count(codes[line - 1])


def stamp_content_ids(findings: list[Finding], lines_of: Callable[[str], list[str] | None],
                      graph_handle: GraphHandle | None, repo_root: str) -> None:
    """Set ``content_id`` and ``place_id`` in place on each finding without a content id; a second call changes nothing."""
    callables = _Callables(graph_handle)
    normalised: dict[str, list[str]] = {}
    blind = unread = 0
    for f in findings:
        if f.content_id:
            continue
        codes = normalised.get(f.file)
        if codes is None:
            codes = normalised[f.file] = _hashed_lines(lines_of(f.file))
        if not 1 <= f.line_start <= len(codes):
            unread += 1
            continue
        # The graph keys the file as the scan walked it; the material folds it, so every machine agrees
        symbol, answered = callables.at(f.file, f.line_start)
        blind += not answered
        path = repo_relative(repo_root, f.file)
        function = symbol.local_id if symbol is not None else ""
        code, ordinal = codes[f.line_start - 1], _ordinal(codes, f.line_start, symbol)
        f.content_id = content_id_for(path, weakness_group(f.cwe), function, code, ordinal)
        f.place_id = place_id_for(path, function, code, ordinal)
    # With a graph handed in, an unanswered line is one whose query failed
    if blind and graph_handle is not None:
        COUNTERS.bump(GRAPH_FAILED_COUNTER, blind)
    if blind:
        COUNTERS.bump(NO_FUNCTION_COUNTER, blind)
        warn_once(_WARNED, NO_FUNCTION_COUNTER,
                  f"WARN [s5]: {blind} finding(s) have a content id without their function, because "
                  "the code graph is missing or failed; a scan with a graph gives them other ids. "
                  f"Count in {NO_FUNCTION_COUNTER}; those a failed graph query caused also in "
                  f"{GRAPH_FAILED_COUNTER}.")
    if unread:
        COUNTERS.bump(NO_LINE_COUNTER, unread)
        warn_once(_WARNED, NO_LINE_COUNTER,
                  f"WARN [s5]: {unread} finding(s) have no content id, because their line could not "
                  "be read; a diff scan links them by their other ids and lines only. Count in "
                  f"{NO_LINE_COUNTER}.")
