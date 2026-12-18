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

"""Where a finding sits in the code: the statement S5 and S6 key it by, not the line the model named."""
from __future__ import annotations

import threading
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from typing import NamedTuple

from vvaharness.codegraph.handle import GraphHandle
from vvaharness.codegraph.security import reach
from vvaharness.codegraph.security.view import view_for
from vvaharness.context_graph_sdk.discovery.languages import detect_language
from vvaharness.context_graph_sdk.extractors.runtime import (
    WorkItem,
    is_supported_language,
    run_bounded,
)
from vvaharness.models import Finding
from vvaharness.models.scan.surface import EntryPoint, Sink
from vvaharness.pipeline.reconcile import (
    TIER_CALL,
    TIER_KEYED,
    TIER_LINE,
    TIER_SINK,
    category_site_key,
    entry_keys,
)
from vvaharness.pipeline.stages.s5 import reanchor
from vvaharness.rules.cwe import norm_cwe
from vvaharness.util import logs
from vvaharness.util.counters import COUNTERS
from vvaharness.util.paths import within_repo
from vvaharness.util.warn_once import warn_once

log = logs.get_logger(__name__)

_CALL_SITES_WORKER = "vvaharness.context_graph_sdk.extractors.worker"

#: One call as the SDK worker reports it: first row, last row, byte length, name row (0-based).
CallSite = tuple[int, int, int, int]

_TIER_NAME = {TIER_KEYED: "keyed", TIER_SINK: "sink", TIER_CALL: "call", TIER_LINE: "line"}

_WARNED_CALL_SITES: set[str] = set()


class Anchor(NamedTuple):
    """A finding's tier, `site_key` and anchor line."""

    tier: int
    site_key: str
    line: int


@dataclass
class AnchorIndex:
    """The scan's code facts an anchor reads, built once per stage."""

    repo_root: str
    graph_handle: GraphHandle | None = None
    entry_keys: frozenset[str] = frozenset()
    by_family: dict[tuple[str, str], list[int]] = field(default_factory=dict)
    key_at: dict[tuple[str, int], str] = field(default_factory=dict)
    spans: dict[str, list[tuple[int, int]]] = field(default_factory=dict)
    call_sites: dict[str, tuple[CallSite, ...]] = field(default_factory=dict)
    # The counter prefix: S5 anchors the deep dive's findings, S6 its own discoveries
    stage: str = "s5"
    lock: threading.Lock = field(default_factory=threading.Lock)


def anchor_index(repo_root: str, graph_handle: GraphHandle | None, sinks: Collection[Sink],
                 entry_points: Collection[EntryPoint] = (), *, stage: str = "s5") -> AnchorIndex:
    """The anchor index for one stage over the scan's known *sinks*; it parses each file's call sites at most once."""
    idx = AnchorIndex(repo_root, graph_handle,
                      entry_keys=entry_keys(entry_points), stage=stage)
    for s in sinks:
        idx.by_family.setdefault((s.file, s.family), []).append(s.line)
        idx.key_at[(s.file, s.line)] = s.site_key()
    if graph_handle is None:
        return idx
    view = view_for(graph_handle)
    by_path = reach.symbols_by_path(view.index)
    for path, symbols in by_path.items():
        idx.spans[path] = [(s.start, s.end) for s in symbols]
    for d in view.spans:
        idx.spans.setdefault(d.path, []).append((d.line1, d.end1))
    return idx


def load_call_sites(idx: AnchorIndex, files: Iterable[str]) -> None:
    """Parse each file not yet seen in one bounded worker pool; a file that fails reads as no call sites."""
    files = set(files)
    if files <= idx.call_sites.keys():
        return
    with idx.lock:
        todo = sorted(files - idx.call_sites.keys())
        items = []
        for rel in todo:
            language = detect_language(rel)
            if is_supported_language(language) and within_repo(idx.repo_root, rel) is not None:
                items.append(WorkItem(rel, language))
            else:
                idx.call_sites[rel] = ()
        if not items:
            return
        try:
            ok, failed = run_bounded(idx.repo_root, items, worker_module=_CALL_SITES_WORKER)
        except Exception as exc:  # noqa: BLE001 — a failed pool must not fail the stage
            # Every finding then falls back to the model's own line
            ok, failed = [], [(item, f"{type(exc).__name__}: {exc}") for item in items]
        for item, sites in ok:
            idx.call_sites[item.relative_path] = sites  # pyright: ignore[reportArgumentType]
        for item, reason in failed:
            idx.call_sites[item.relative_path] = ()
            log.debug("anchor: call sites unavailable for %s: %s", item.relative_path, reason)
        if failed:
            counter = f"{idx.stage}_anchor_call_sites_failed"
            COUNTERS.bump(counter, len(failed))
            warn_once(_WARNED_CALL_SITES, counter,
                      f"WARN [{idx.stage}]: call sites could not be read for {len(failed)} file(s) "
                      f"({failed[0][1]}); their findings anchor at the model's line. "
                      f"Count in {counter}.")


def _named_line(f: Finding) -> tuple[int, int]:
    """(the statement the model named, the line it reported): `sink_line` when same-file, else the reported line."""
    reported = f.pre_anchor_line or f.line_start
    return reanchor.sink_ref_line(f) or reported, reported


def _sink_anchor(f: Finding, named: int, reported: int, idx: AnchorIndex) -> int:
    """The line of the graph sink of *f*'s family this finding is about, or 0 when none is certain."""
    cwe = norm_cwe(f.cwe)
    if not cwe:
        return 0
    lines = {ln for fam in reanchor.families_for(cwe) for ln in idx.by_family.get((f.file, fam), ())}
    for line in (named, reported):
        if line in lines:
            return line
    spans = idx.spans.get(f.file, ())
    inside = [s for s in spans if s[0] <= named <= s[1]]
    if not inside:
        return 0
    scope = min(inside, key=lambda s: s[1] - s[0])
    # A sink inside a nested function or handler is another code path
    nested = [s for s in spans if scope[0] <= s[0] and s[1] <= scope[1] and s != scope]
    here = [ln for ln in lines if scope[0] <= ln <= scope[1]
            and not any(a <= ln <= b for a, b in nested)]
    # Two sinks of the family and no exact hit: picking the nearest merges distinct sinks
    return here[0] if len(here) == 1 else 0


def _call_anchor(f: Finding, named: int, idx: AnchorIndex) -> int:
    """The name line of the smallest call that holds *named*, or 0 when the file has no such call."""
    row = named - 1
    # A call around a function or handler body that holds the line, a callback, is not its statement
    bodies = [s for s in idx.spans.get(f.file, ()) if s[0] <= named <= s[1]]
    holding = [c for c in idx.call_sites.get(f.file, ()) if c[0] <= row <= c[1]
               and not any(c[0] < s[0] and s[1] <= c[1] + 1 for s in bodies)]
    return min(holding, key=lambda c: (c[2], c[0], c[3]))[3] + 1 if holding else 0


def _statement_line(f: Finding, named: int, reported: int, idx: AnchorIndex) -> int:
    """The named statement when it lies in the span after its first line and no repeat site precedes it, else *f*'s line."""
    stage = idx.stage
    if named == reported:
        return f.line_start
    if f.line_end <= reported:
        COUNTERS.bump(f"{stage}_anchor_line_no_span")
        return f.line_start
    if not reported < named <= f.line_end:
        COUNTERS.bump(f"{stage}_anchor_line_kept_outside_span")
        return f.line_start
    # A repeat site before the named line means the span covers several sites, not one statement
    if any(reported < r <= named for r in f.repeat_site_lines):
        COUNTERS.bump(f"{stage}_anchor_line_kept_repeat_site")
        return f.line_start
    return named


def anchor_of(f: Finding, idx: AnchorIndex) -> Anchor:
    """Where *f* is anchored; the same result when applied to an already anchored finding."""
    if f.site_key and f.site_key in idx.entry_keys:
        return Anchor(TIER_KEYED, f.site_key, f.line_start)
    named, reported = _named_line(f)
    line = _sink_anchor(f, named, reported, idx)
    if line and (key := idx.key_at.get((f.file, line))):
        return Anchor(TIER_SINK, key, line)
    if line := _call_anchor(f, named, idx):
        return Anchor(TIER_CALL, category_site_key(f.file, line, f.cwe, f.vuln_class.value), line)
    line = _statement_line(f, named, reported, idx)
    return Anchor(TIER_LINE, category_site_key(f.file, line, f.cwe, f.vuln_class.value), line)


def _entry_of(f: Finding, cwe: str | None) -> tuple[str, str, int, str, str | None]:
    """The S4 entry that *f* came from, named by unit, file, reported line, title and *cwe*."""
    return f.chunk_id, f.file, f.pre_anchor_line, f.title, norm_cwe(cwe)


def place_aliases(findings: list[Finding], tiers: list[int]) -> None:
    """Move each alias finding, in place, to the place and tier of its one kept main finding."""
    mains: dict[tuple[str, str, int, str, str | None], list[int]] = {}
    for i, f in enumerate(findings):
        if not f.alias_of:
            mains.setdefault(_entry_of(f, f.cwe), []).append(i)
    for k, f in enumerate(findings):
        if not f.alias_of:
            continue
        # No main, or two that match: the alias keeps its own place and its alias_of
        found = mains.get(_entry_of(f, f.alias_of), [])
        if len(found) != 1:
            COUNTERS.bump("s5_alias_main_ambiguous" if found else "s5_alias_main_not_kept")
            continue
        i = found[0]
        main = findings[i]
        # A route or graph-sink key names the place for every weakness; a family key names one
        key = (main.site_key if tiers[i] in (TIER_KEYED, TIER_SINK)
               else category_site_key(f.file, main.line_start, f.cwe, f.vuln_class.value))
        findings[k] = f.model_copy(update={
            "line_start": main.line_start, "line_end": main.line_end, "site_key": key,
            "sink_ref": main.sink_ref, "source_ref": main.source_ref,
            "backfilled_refs": list(main.backfilled_refs), "code_snippet": main.code_snippet,
            "anchor_tier": main.anchor_tier})
        tiers[k] = tiers[i]
        COUNTERS.bump("s5_alias_placed")


def anchored(f: Finding, idx: AnchorIndex) -> tuple[Finding, int]:
    """*f* moved onto its anchor, with the tier that placed it."""
    load_call_sites(idx, [f.file])
    tier, key, line = anchor_of(f, idx)
    COUNTERS.bump(f"{idx.stage}_anchor_{_TIER_NAME[tier]}")
    update: dict = {"pre_anchor_line": f.pre_anchor_line or f.line_start, "site_key": key,
                    "anchor_tier": _TIER_NAME[tier]}
    # The line tier writes only a move, so a second anchoring keeps the header re-anchor's line
    if tier in (TIER_SINK, TIER_CALL) or line != f.line_start:
        update.update(line_start=line, line_end=max(f.line_end, line))
        if line != f.line_start:
            moved = "line_moved" if tier == TIER_LINE else "moved"
            COUNTERS.bump(f"{idx.stage}_anchor_{moved}")
    return f.model_copy(update=update), tier

