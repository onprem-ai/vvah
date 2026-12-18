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

"""A per-scan JSONL trace of what the S2 coverage gates tracked, credited and asked for."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any, TextIO

from vvaharness.report.redact import redact_tree
from vvaharness.util import logs
from vvaharness.util.events import Event

_log = logs.get_logger(__name__)

#: Event fields that hold repository paths: redacted without the value carry, so they stay readable.
_PATH_FIELDS = frozenset({"key", "missing", "left", "unreadable"})


class _Trace:
    """The scan's trace path, and its file once the first event opened it."""

    def __init__(self) -> None:
        """No trace until :func:`init` names one."""
        self.path: Path | None = None
        self.file: TextIO | None = None
        self.lock = threading.Lock()


_TRACE = _Trace()


def init(path: Path) -> None:
    """Name *path* as the scan's trace, opened at the first event; a later call replaces it."""
    close()
    with _TRACE.lock:
        _TRACE.path = path


def _redacted(event: dict[str, Any]) -> dict[str, Any]:
    """*event* with every string value redacted; path fields keep their literal names."""
    return {k: redact_tree(v, carry=k not in _PATH_FIELDS) for k, v in event.items()}


def _append(line: str) -> None:
    """Write *line*, opening the trace first; an OSError is logged and ends the trace."""
    try:
        if _TRACE.file is None:
            _TRACE.file = _TRACE.path.open("a", encoding="utf-8", buffering=1)
        _TRACE.file.write(line)
    except OSError as exc:
        _log.warning(Event.COVERAGE_TRACE_WRITE_FAILED, path=str(_TRACE.path), detail=str(exc))
        _TRACE.path = None


def write(event: dict[str, Any]) -> None:
    """Append *event*, redacted, as one JSON line stamped with `ts_ns`; a no-op with no trace."""
    with _TRACE.lock:
        if _TRACE.path is None:
            return
        _append(json.dumps({"ts_ns": time.time_ns(), **_redacted(event)}, default=str) + "\n")


def close() -> None:
    """Close the trace if one is open; an OSError on close is logged and dropped."""
    with _TRACE.lock:
        handle, _TRACE.file, _TRACE.path = _TRACE.file, None, None
        if handle is not None:
            _close(handle)


def _close(handle: TextIO) -> None:
    """Close *handle*, logging an OSError (a buffered line that cannot reach the disk)."""
    try:
        handle.close()
    except OSError as exc:
        _log.warning(Event.COVERAGE_TRACE_WRITE_FAILED, detail=str(exc))


__all__ = ["close", "init", "write"]
