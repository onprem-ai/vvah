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

"""Group findings into verification sessions: one place, then one file, then one folder together."""
from __future__ import annotations

import heapq
from collections.abc import Collection, Iterable
from pathlib import PurePosixPath

from vvaharness.backends.llm.models import (
    TIMEOUT_STOP_GRACE_SECONDS,
    ClockKind,
    effort_scaled_seconds,
)
from vvaharness.models import Finding
from vvaharness.pipeline.reconcile import statement_or_route
from vvaharness.util.config import effort_tier, knob, registered_default

Item = tuple[str, Finding]


def label(findings: list[Finding]) -> list[Item]:
    """Pair each finding with the short id the model echoes back in its outcome."""
    return [(f"f{i}", f) for i, f in enumerate(findings)]


def by_place(items: list[Item], route_keys: Collection[str]) -> dict[str, list[Item]]:
    """*items* grouped by `statement_or_route`, in input order, each group at its first member."""
    places: dict[str, list[Item]] = {}
    for item in items:
        places.setdefault(statement_or_route(item[1], route_keys), []).append(item)
    return places


def _order(item: Item) -> tuple[str, int, int, str, str, str, str]:
    f = item[1]
    return f.file, f.line_start, f.line_end, f.cwe or "", f.vuln_class or "", f.title, f.chunk_id


def _count(parts: list[list[Item]]) -> int:
    return sum(map(len, parts))


def _flat(parts: list[list[Item]]) -> list[Item]:
    return [item for part in parts for item in part]


def _fill(parts: Iterable[list[Item]], size: int, *, fullest: bool = False) -> list[list[list[Item]]]:
    """Bins of at most *size* findings: each of *parts* joins the first bin with room (the fullest when *fullest*), else opens one."""
    bins: list[list[list[Item]]] = []
    # Bin indexes by free room, lowest first: a part looks only at the bins it fits, so a large folder stays fast
    rooms: list[list[int]] = [[] for _ in range(size)]
    for part in parts:
        fits = [room for room in range(len(part), size) if rooms[room]]
        if fits:
            k = heapq.heappop(rooms[fits[0] if fullest else min(fits, key=lambda room: rooms[room][0])])
            bins[k].append(part)
        else:
            k = len(bins)
            bins.append([part])
        free = size - _count(bins[k])
        if free:
            heapq.heappush(rooms[free], k)
    return bins


def _pack_file(groups: list[list[Item]], size: int) -> list[list[Item]]:
    """The sessions of one file: its places in line order, or largest first when that leaves fewer sessions or fewer unfilled ones."""
    def shape(bins: list[list[list[Item]]]) -> tuple[int, int]:
        return len(bins), sum(_count(b) < size for b in bins)
    # Line order puts neighbouring code in one session; it wins a tie
    by_line = _fill(sorted(groups, key=lambda g: _order(g[0])), size, fullest=True)
    largest = _fill(sorted(groups, key=len, reverse=True), size)
    return [_flat(b) for b in min(by_line, largest, key=shape)]


def _folder(batch: list[Item]) -> tuple[str, ...]:
    return PurePosixPath(batch[0][1].file.replace("\\", "/")).parts[:-1]


def _join_up_folders(batches: list[list[Item]], size: int) -> list[list[Item]]:
    """Unfilled *batches* joined into full sessions, each in the deepest folder that completes it; the rest joined at the root."""
    waiting: dict[tuple[str, ...], list[list[Item]]] = {}
    for batch in batches:
        waiting.setdefault(_folder(batch), []).append(batch)
    joined: list[list[Item]] = []
    for depth in range(max(map(len, waiting), default=0), -1, -1):
        for folder in sorted(f for f in waiting if len(f) == depth):
            fullest_first = sorted(waiting.pop(folder), key=lambda b: (-len(b), _order(b[0])))
            for parts in _fill(fullest_first, size):
                if depth == 0 or _count(parts) == size:
                    joined.append(_flat(parts))
                else:
                    waiting.setdefault(folder[:-1], []).extend(parts)
    return joined


def plan_batches(items: list[Item], size: int,
                 route_keys: Collection[str] = frozenset()) -> list[list[Item]]:
    """Pack up to *size* findings per session: one place together, then one file in line order, then partners up the folder tree."""
    if size <= 1:
        return [[item] for item in items]
    files: dict[str, list[list[Item]]] = {}
    place_of: dict[int, int] = {}
    # Sorted first, so the sessions do not depend on the order the findings arrive in
    for rank, group in enumerate(by_place(sorted(items, key=_order), route_keys).values()):
        place_of.update((id(item), rank) for item in group)
        # S6 judges two findings as one control only in one session; a group too large is cut
        for start in range(0, len(group), size):
            files.setdefault(group[start][1].file, []).append(group[start:start + size])
    # A file fills its own sessions before it shares one; a place that spans files goes with its first
    batches = [b for groups in files.values() for b in _pack_file(groups, size)]
    full = [b for b in batches if len(b) == size]
    joined = _join_up_folders([b for b in batches if len(b) < size], size)
    # A place stays together inside its session, so a halved retry keeps it whole when it can
    def in_session(item: Item) -> tuple[int, tuple]:
        return place_of[id(item)], _order(item)
    return sorted((sorted(b, key=in_session) for b in full + joined), key=lambda b: min(map(_order, b)))


def ceiling_secs(cfg) -> int:
    """`step6_verify.batch_wall_clock_ceiling` in seconds (<= 0 disables); config-driven so tests can shrink the real-time sweep."""
    # One reader so pool and dispatch agree on <=0 -> off
    try:
        return max(0, int(knob(cfg, "step6_verify.batch_wall_clock_ceiling")))
    except (TypeError, ValueError, OverflowError):
        return registered_default("step6_verify.batch_wall_clock_ceiling")


def sweep_effort(cfg, *, via: str | None, cli_effort: str | None) -> str | None:
    """The tier `sweep_ceiling_secs` scales by: `step6_verify.effort`, else cli's global tier on via:cli."""
    return effort_tier(cfg, "step6_verify.effort") or (cli_effort if via == "cli" else None)


def sweep_ceiling_secs(cfg, *, via: str | None, cli_effort: str | None) -> int:
    """Pool-sweep ceiling: sweep >= any backend clock armed for the same batch."""
    scaled = effort_scaled_seconds(
        ceiling_secs(cfg), sweep_effort(cfg, via=via, cli_effort=cli_effort),
        kind=ClockKind.SESSION)
    return 0 if scaled is None else scaled + TIMEOUT_STOP_GRACE_SECONDS
