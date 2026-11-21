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

"""Index and inspect a local repository with the code-graph engine, without running a scan.

Maintainer tool: analyze a project into a workspace, then reopen it to print its schema,
a summary, a symbol context or impact, or read-only Cypher results.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import fields, is_dataclass
from enum import Enum
from pathlib import Path
from typing import cast

from vvaharness.context_graph_sdk import (
    AnalysisProgress,
    CodeGraph,
    ContextGraphError,
    ContextLimits,
    FrozenMap,
    ImpactDirection,
    ImpactLimits,
    ProjectId,
    QueryLimits,
    SnapshotId,
    SymbolSelector,
    Workspace,
)
from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory

_DEFAULT_WORKSPACE = str(Path(tempfile.gettempdir()) / "context-graph-workspace")
_DEFAULT_QUERY = (
    "MATCH (f:File)-[:DEFINES]->(s) "
    "RETURN f.filePath AS path, s.name AS name, labels(s) AS labels "
    "ORDER BY path, name LIMIT 25"
)


def _jsonable(value: object) -> object:
    if isinstance(value, FrozenMap):
        return _jsonable(value.to_dict())
    if isinstance(value, ProjectId | SnapshotId):
        return value.value
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Path):
        return str(value)
    if is_dataclass(value) and not isinstance(value, type):
        return {field.name: _jsonable(getattr(value, field.name)) for field in fields(value)}
    if isinstance(value, Mapping):
        mapping = cast(Mapping[object, object], value)
        return {str(key): _jsonable(item) for key, item in mapping.items()}
    if isinstance(value, tuple):
        return [_jsonable(item) for item in cast(tuple[object, ...], value)]
    if isinstance(value, list):
        return [_jsonable(item) for item in cast(list[object], value)]
    return value


def _print_json(value: object) -> None:
    print(json.dumps(_jsonable(value), indent=2, sort_keys=True, ensure_ascii=False))


def _workspace(path: str) -> Workspace:
    return Workspace(path, ArcadeDBBackendFactory())


def _elapsed(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, secs = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m{secs:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02d}m{secs:02d}s"


class _ProgressRenderer:
    """Analysis progress on stderr: each finished step with its duration, plus a live block.

    Some steps run for minutes without a progress event (derivation on a large graph), so on a
    terminal a ticker redraws the current step and the running total ("Took") every second; when
    stderr is not a terminal it prints a still-running line every 30 seconds instead.
    """

    _HEARTBEAT_SECONDS = 30.0
    # Extraction reports every file; redrawing on each one makes the terminal flicker
    _MIN_REDRAW_SECONDS = 0.1
    # Fits the longest step label ("[6/8] Running plugins and derived analysis") so times align
    _LABEL_WIDTH = 44

    def __init__(self, started_at: float, *, verbose: bool = False) -> None:
        self._started_at = started_at
        self._is_tty = sys.stderr.isatty()
        self._verbose = verbose
        self._lock = threading.Lock()
        self._stopped = threading.Event()
        self._event: AnalysisProgress | None = None
        self._step_started_at = time.monotonic()
        self._last_output_at = self._step_started_at
        self._block_lines = 0
        self._drawn_at = 0.0
        self._ticker = threading.Thread(target=self._tick, name="progress-ticker", daemon=True)
        self._ticker.start()

    def __call__(self, event: AnalysisProgress) -> None:
        with self._lock:
            now = time.monotonic()
            if event.finished:
                # Shares the publication step's number, so it closes that step
                self._finish_step(now)
                self._event = None
                return
            is_new_step = self._event is None or event.step != self._event.step
            if is_new_step:
                self._finish_step(now)
                self._step_started_at = now
            self._event = event
            if self._verbose or (not self._is_tty and (
                    is_new_step or (event.total is not None and event.completed == event.total))):
                self._write_line(self._line("▸", now))
            elif self._is_tty and (is_new_step or now - self._drawn_at >= self._MIN_REDRAW_SECONDS):
                self._draw(now)

    def _line(self, marker: str, now: float) -> str:
        event = self._event
        assert event is not None
        label = f"[{event.step}/{event.step_count}] {event.message}"
        if event.completed is not None and event.total is not None:
            label += f" ({event.completed}/{event.total})"
        return f"  {marker} {label:<{self._LABEL_WIDTH}} {_elapsed(now - self._step_started_at):>9}"

    def _draw(self, now: float) -> None:
        # Overwrite the block in place, clearing only each line's tail: erasing it first flickers
        lines = (self._line("▸", now), "", f"Took {_elapsed(now - self._started_at)}")
        sys.stderr.write(self._block_start() + "\n".join(f"{line}\033[K" for line in lines))
        sys.stderr.flush()
        self._block_lines = len(lines)
        self._drawn_at = now

    def _write_line(self, line: str) -> None:
        """Print a permanent line where the live block starts and clear what is left of the block."""
        if self._is_tty:
            sys.stderr.write(f"{self._block_start()}{line}\033[K\n\033[J")
        else:
            sys.stderr.write(f"{line}\n")
        sys.stderr.flush()
        self._block_lines = 0
        self._last_output_at = time.monotonic()

    def _block_start(self) -> str:
        """Cursor movement from the end of the live block back to its first column."""
        if not self._block_lines:
            return ""
        return f"\r\033[{self._block_lines - 1}A" if self._block_lines > 1 else "\r"

    def _erase_block(self) -> None:
        if self._block_lines:
            sys.stderr.write(f"{self._block_start()}\033[J")
            sys.stderr.flush()
            self._block_lines = 0

    def _finish_step(self, now: float) -> None:
        event = self._event
        if event is None:
            return
        self._write_line(self._line("✓", now))

    def _tick(self) -> None:
        while not self._stopped.wait(1.0):
            with self._lock:
                if self._event is None:
                    continue
                now = time.monotonic()
                if self._is_tty and not self._verbose:
                    self._draw(now)
                elif now - self._last_output_at >= self._HEARTBEAT_SECONDS:
                    self._write_line(self._line("…", now))

    def stop(self) -> None:
        self._stopped.set()
        self._ticker.join(timeout=2.0)
        with self._lock:
            self._erase_block()


def _selector(args: argparse.Namespace) -> str | SymbolSelector:
    if args.file is None and args.line is None:
        return str(args.symbol)
    return SymbolSelector(str(args.symbol), args.file, args.line)


def _summary(graph: CodeGraph, limit: int) -> dict[str, object]:
    schema = graph.schema()
    processes = graph.cypher(
        "MATCH (p:Process) WHERE p.importance IS NOT NULL "
        "RETURN p.name AS name, p.importance AS importance, "
        "p.stepCount AS stepCount, p.heuristicLabel AS heuristicLabel "
        "ORDER BY p.importance DESC, p.name LIMIT $limit",
        {"limit": limit},
    )
    communities = graph.cypher(
        "MATCH (c:Community) RETURN c.name AS name, c.size AS size, "
        "c.modularity AS modularity ORDER BY c.size DESC, c.name LIMIT $limit",
        {"limit": limit},
    )
    return {
        "projectId": graph.project_id.value,
        "schema": schema,
        "topProcesses": processes.rows,
        "topCommunities": communities.rows,
    }


def _analyze(args: argparse.Namespace) -> None:
    repository = Path(args.repository).expanduser().resolve()
    project_id = args.project_id or ProjectId(repository.name).value
    started_at = time.monotonic()
    renderer = None if args.no_progress else _ProgressRenderer(started_at, verbose=args.verbose)
    if not args.json_output:
        print(f"Analyzing {repository}")
    try:
        with _workspace(args.workspace) as workspace:
            graph = workspace.analyze(args.repository, project_id, progress=renderer)
            if args.json_output:
                _print_json(_summary(graph, args.limit))
            else:
                # info() reads the snapshot's sidecar; schema() scans the whole graph
                info = graph.info()
                print(f"  Graph: {info.node_count} nodes, {info.edge_count} edges")
                print(f"\nTook {_elapsed(time.monotonic() - started_at)}")
    finally:
        if renderer is not None:
            renderer.stop()


def _show_summary(args: argparse.Namespace) -> None:
    with _workspace(args.workspace) as workspace:
        _print_json(_summary(workspace.project(args.project_id), args.limit))


def _show_schema(args: argparse.Namespace) -> None:
    with _workspace(args.workspace) as workspace:
        _print_json(workspace.project(args.project_id).schema())


def _run_cypher(args: argparse.Namespace) -> None:
    parameters_value: object = json.loads(args.params)
    if not isinstance(parameters_value, dict):
        raise ValueError("--params must decode to a JSON object")
    parameters = cast(dict[str, object], parameters_value)
    limits = QueryLimits(
        timeout_seconds=args.timeout,
        memory_bytes=args.memory_mib * 1024 * 1024,
        row_limit=args.rows,
        byte_limit=args.bytes_mib * 1024 * 1024,
    )
    with _workspace(args.workspace) as workspace:
        result = workspace.project(args.project_id).cypher(args.query, parameters, limits)
        _print_json(result)


def _show_context(args: argparse.Namespace) -> None:
    limits = ContextLimits(call_depth=args.depth)
    with _workspace(args.workspace) as workspace:
        result = workspace.project(args.project_id).context(_selector(args), limits)
        _print_json(result)


def _show_impact(args: argparse.Namespace) -> None:
    limits = ImpactLimits(max_depth=args.depth)
    with _workspace(args.workspace) as workspace:
        result = workspace.project(args.project_id).impact(
            _selector(args), ImpactDirection(args.direction), limits
        )
        _print_json(result)


def _add_selector_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("project_id", help="Stable project ID used during analyze")
    parser.add_argument("symbol", help="Symbol name, local ID, or global node ID")
    parser.add_argument("--file", help="Repository-relative file path for disambiguation")
    parser.add_argument("--line", type=int, help="Zero-based source line for disambiguation")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "--workspace",
        default=os.environ.get("CONTEXT_GRAPH_WORKSPACE", _DEFAULT_WORKSPACE),
        help=f"Workspace directory (default: $CONTEXT_GRAPH_WORKSPACE or {_DEFAULT_WORKSPACE})",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    analyze = commands.add_parser("analyze", help="Analyze and publish a repository snapshot")
    analyze.add_argument("repository", help="Local repository path")
    analyze.add_argument(
        "project_id",
        nargs="?",
        help="Stable project ID (default: repository directory name)",
    )
    analyze.add_argument("--limit", type=int, default=10, help="JSON summary row limit")
    analyze.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Print the full JSON summary instead of concise status",
    )
    analyze.add_argument(
        "--verbose",
        action="store_true",
        help="Print every progress update as a separate stderr line",
    )
    analyze.add_argument(
        "--no-progress",
        action="store_true",
        help="Disable detailed stderr progress",
    )
    analyze.set_defaults(handler=_analyze)

    summary = commands.add_parser("summary", help="Show schema and top derived results")
    summary.add_argument("project_id", help="Previously analyzed project ID")
    summary.add_argument("--limit", type=int, default=10, help="Result row limit")
    summary.set_defaults(handler=_show_summary)

    schema = commands.add_parser("schema", help="Show labels, properties, patterns, and counts")
    schema.add_argument("project_id", help="Previously analyzed project ID")
    schema.set_defaults(handler=_show_schema)

    cypher = commands.add_parser("cypher", help="Run project-local read-only Cypher")
    cypher.add_argument("project_id", help="Previously analyzed project ID")
    cypher.add_argument("query", nargs="?", default=_DEFAULT_QUERY, help="Read-only Cypher query")
    cypher.add_argument("--params", default="{}", help="Query parameters as a JSON object")
    cypher.add_argument("--timeout", type=float, default=5.0, help="Wall-clock limit in seconds")
    cypher.add_argument("--memory-mib", type=int, default=1024, help="Worker RSS limit in MiB")
    cypher.add_argument("--rows", type=int, default=1_000, help="Maximum returned rows")
    cypher.add_argument("--bytes-mib", type=int, default=1, help="Maximum result size in MiB")
    cypher.set_defaults(handler=_run_cypher)

    context = commands.add_parser("context", help="Show a symbol and its graph neighborhood")
    _add_selector_arguments(context)
    context.add_argument("--depth", type=int, default=3, help="Call-tree depth (0-10)")
    context.set_defaults(handler=_show_context)

    impact = commands.add_parser("impact", help="Traverse upstream or downstream impact")
    _add_selector_arguments(impact)
    impact.add_argument("direction", choices=[item.value for item in ImpactDirection])
    impact.add_argument("--depth", type=int, default=3, help="Traversal depth (1-10)")
    impact.set_defaults(handler=_show_impact)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.handler(args)
    except (ContextGraphError, json.JSONDecodeError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("cancelled", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
