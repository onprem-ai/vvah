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

"""The deterministic (no-LLM) threat-model evidence snapshot: ThreatEvidence DTO + gather()."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from pydantic import BaseModel, ConfigDict

from vvaharness.codegraph.security.categories import category_order
from vvaharness.codegraph.security.view import view_for
from vvaharness.evidence.api_artefacts import gather_api_artefacts
from vvaharness.evidence.configs import (
    body_reps,
    file_type,
    gather_config_reps,
    is_config,
    no_body_reason,
    read_ceiling,
)
from vvaharness.evidence.docs import gather_docs
from vvaharness.evidence.manifests import gather_manifests
from vvaharness.lang.detect import EXT_TO_LANG, LANG_DISPLAY
from vvaharness.models import ContextPackage
from vvaharness.util import logs
from vvaharness.util.counters import COUNTERS
from vvaharness.util.events import Event

log = logs.get_logger(__name__)

_LANG_BY_EXT = {ext: LANG_DISPLAY.get(key, key) for ext, key in EXT_TO_LANG.items()}


@dataclass(frozen=True)
class _Caps:
    """Every size cap `gather()` enforces -- hardcoded, not operator-tunable."""

    doc_cap: int = 32000
    manifest_cap: int = 4000
    manifest_total_cap: int = 32000
    max_manifest_depth: int = 3
    max_manifests: int = 12
    max_manifests_per_kind: int = 2
    max_graph_files: int = 220
    max_entry_points: int = 400
    max_graph_sinks: int = 100
    max_modules: int = 100
    max_graph_chains: int = 80
    max_config_reps: int = 80
    max_config_rep_chars: int = 2000
    max_config_rep_bodies: int = 12
    max_api_artefacts: int = 100
    # Prompt caps are separate from the frontier caps above.
    max_sinks_prompt: int = 80
    max_inventory_files: int = 1200


class ThreatEvidence(BaseModel):
    """The deterministic snapshot s2's prompt is built from."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    file_count: int
    original_file_count: int
    primary_language: str
    languages: tuple[tuple[str, int], ...] = ()
    top_dirs: tuple[str, ...] = ()
    modules: tuple[tuple[str, str, int], ...] = ()             # (name, purpose, loc)
    entry_points: tuple[tuple[str, bool, str, str], ...] = ()  # (kind, unauth, file, function)
    sinks: tuple[tuple[str, str, str, int, str], ...] = ()     # (category, cwe, file, line, callee)
    sinks_truncated: bool = False
    # (source_name, source_file, source_line, sink_file, sink_line, sink_callee, cwe)
    chains: tuple[tuple[str, str, int, str, int, str, str], ...] = ()
    config_reps: tuple[tuple[str, str], ...] = ()              # (rel_path, body or "")
    api_artefacts: tuple[str, ...] = ()
    docs: tuple[tuple[str, str], ...] = ()                     # (name, capped body)
    manifests: tuple[tuple[str, str], ...] = ()                # (rel_path, truncated body)
    inventory: tuple[str, ...] = ()
    inventory_truncated: bool = False
    s1_notes: str = ""


def _build_frontier(ctx: ContextPackage | None, caps: _Caps) -> ContextPackage | None:
    """The AST-relevant sample of `ctx`; graph-derived blocks read this, not `ctx` directly."""
    if not ctx:
        return None
    frontier = ctx.ast_context_view(
        max_files=caps.max_graph_files,
        max_entry_points=caps.max_entry_points,
        max_sinks=caps.max_graph_sinks,
        max_modules=caps.max_modules,
    )
    _note_frontier_cuts(ctx, frontier, caps)
    return frontier


def note_cut(kind: str, total: int, kept: int, caps: list[str], counter: str | None = None) -> None:
    """Warn, and count when *counter* is given, that an S2 kind lost items to the named cap(s)."""
    if kept >= total:
        return
    if counter:
        COUNTERS.bump(counter, total - kept)
    log.warning(Event.S2_CAP_TRUNCATED, kind=kind, kept=kept, total=total,
                excluded=total - kept, cap=",".join(caps))


def _prompt_cut(rows: list, limit: int, kind: str, counter: str, field: str) -> tuple[list, bool]:
    """The first *limit* rows and whether any were cut, reported against ``_Caps.<field>``."""
    note_cut(kind, len(rows), min(len(rows), limit), [f"_Caps.{field}"], counter)
    return rows[:limit], len(rows) > limit


def _note_frontier_cuts(ctx: ContextPackage, frontier: ContextPackage, caps: _Caps) -> None:
    """Surface every item ast_context_view kept out of the S2 evidence, per kind."""
    # Entry points, sinks and modules lose items two ways: their file fell outside the
    # max_graph_files frontier, or their own cap; name whichever actually bound
    allowed = set(frontier.all_files)
    note_cut("files", len(ctx.all_files), len(frontier.all_files), ["_Caps.max_graph_files"],
             "s2_frontier_files_excluded")
    for kind, files, kept, key, limit in (
        ("entry_points", [e.file for e in ctx.entry_points], len(frontier.entry_points),
         "max_entry_points", caps.max_entry_points),
        ("sinks", [s.file for s in ctx.unsafe_sinks], len(frontier.unsafe_sinks),
         "max_graph_sinks", caps.max_graph_sinks),
    ):
        inside = sum(f in allowed for f in files)
        note_cut(kind, len(files), kept,
                 [f"_Caps.{k}" for k, hit in (("max_graph_files", inside < len(files)),
                                              (key, inside > limit)) if hit],
                 f"s2_frontier_{kind}_excluded")
    inside = sum(any(p in allowed for p in m.files) for m in ctx.modules)
    note_cut("modules", len(ctx.modules), len(frontier.modules),
             [f"_Caps.{k}" for k, hit in (("max_graph_files", inside < len(ctx.modules)),
                                          ("max_modules", inside > caps.max_modules)) if hit],
             "s2_frontier_modules_excluded")


def _language_counts(full_files: list[str]) -> Counter[str]:
    counts: Counter[str] = Counter()
    for rel in full_files:
        lang = _LANG_BY_EXT.get(PurePosixPath(rel).suffix.lower())
        if lang:
            counts[lang] += 1
    return counts


def _sorted_entry_points(active_ctx: ContextPackage | None) -> list[tuple[str, bool, str, str]]:
    eps = [(e.kind, e.reachable_from_unauth, e.file, e.function)
           for e in (active_ctx.entry_points if active_ctx else [])]
    eps.sort(key=lambda t: (t[0] != "network", not t[1], t[0], t[2]))
    return eps


def _by_category(rows: list[tuple[str, str, str, int, str]]
                 ) -> dict[str, list[tuple[str, str, str, int, str]]]:
    """Each category's rows, one per (CWE, file) before any second one, each pass sorted."""
    seen: Counter[tuple[str, str]] = Counter()
    ranked: dict[str, list[tuple[int, tuple[str, str, str, int, str]]]] = {}
    for row in sorted(rows):
        ranked.setdefault(row[0], []).append((seen[row[1:3]], row))
        seen[row[1:3]] += 1
    return {c: [row for _, row in sorted(items)] for c, items in ranked.items()}


def _sorted_sinks(ctx: ContextPackage | None, files: list[str]
                  ) -> list[tuple[str, str, str, int, str]]:
    """The sinks in *files*, interleaved across categories so any cap gives each a fair share."""
    keep = set(files)
    rows = [(s.category, s.cwe[0] if s.cwe else "unknown", s.file, s.line, s.function)
            for s in (ctx.unsafe_sinks if ctx else []) if s.file in keep]
    by_category = sorted(_by_category(rows).items(), key=lambda kv: category_order(kv[0]))
    queues = [q for _, q in by_category]
    depth = max((len(q) for q in queues), default=0)
    return [q[i] for i in range(depth) for q in queues if i < len(q)]


def _prompt_order(row: tuple[str, str, str, int, str]) -> tuple:
    """A kept sink's place in the prompt: grouped by category in table order, then sorted."""
    return (category_order(row[0]), *row[1:])


def _sorted_chains(ctx: ContextPackage | None, max_graph_chains: int
                   ) -> list[tuple[str, str, int, str, int, str, str]]:
    """Every confirmed source->sink chain the graph shows, read straight off the graph handle."""
    if not ctx or not ctx.graph_handle:
        return []
    chains = view_for(ctx.graph_handle).chains()
    rows = [(c.source.name, c.source.path, c.source.line, c.sink.path, c.sink.line, c.sink.callee,
             c.sink.cwe) for c in chains]
    rows.sort(key=lambda t: (t[3], t[4], t[1], t[2]))
    return rows[:max_graph_chains]


#: The config file types the S2 evidence tally names; the rest share one row
_TALLY_TYPES = 12


def config_evidence(repo_root: str, ctx: ContextPackage | None, ev: ThreatEvidence
                    ) -> tuple[dict[str, dict[str, int]], Counter[str]]:
    """What `gather` gave the S2 prompt of each config file type, and why a body went missing."""
    caps, root = _Caps(), Path(repo_root)
    bodies, shown = dict(ev.config_reps), set(ev.inventory)
    by_type: dict[str, Counter[str]] = {}
    for rel in filter(is_config, ctx.all_files if ctx else []):
        seen = (("body" if bodies[rel] else "name_only") if rel in bodies
                else "inventory_only" if rel in shown else "absent")
        by_type.setdefault(file_type(rel), Counter())[seen] += 1
    ranked = sorted(by_type, key=lambda t: (-sum(by_type[t].values()), t))
    tally = {t: dict(by_type[t]) for t in ranked[:_TALLY_TYPES]}
    rest = sum((by_type[t] for t in ranked[_TALLY_TYPES:]), Counter())
    if rest:
        tally["(other)"] = dict(rest)
    cap = caps.max_config_rep_chars
    missing = Counter(no_body_reason(root, rel, read_ceiling(cap))
                      for rel in body_reps(list(bodies), caps.max_config_rep_bodies, cap)
                      if not bodies[rel])
    return tally, missing


def gather(repo_root: str, ctx: ContextPackage | None) -> ThreatEvidence:
    """Assemble ThreatEvidence: graph blocks read the AST frontier, shape blocks read all files."""
    return _gather_with_caps(repo_root, ctx, _Caps())


def _gather_with_caps(repo_root: str, ctx: ContextPackage | None, caps: _Caps) -> ThreatEvidence:
    root = Path(repo_root)

    frontier = _build_frontier(ctx, caps)
    active_ctx = frontier or ctx
    frontier_files = list(active_ctx.all_files) if active_ctx else []
    full_files = list(ctx.all_files) if ctx else frontier_files

    modules = [(m.name, m.purpose, m.loc) for m in (active_ctx.modules if active_ctx else [])]
    eps = _sorted_entry_points(active_ctx)
    sinks, sinks_truncated = _prompt_cut(_sorted_sinks(ctx, frontier_files), caps.max_sinks_prompt,
                                         "prompt_sinks", "s2_prompt_sinks_truncated",
                                         "max_sinks_prompt")
    chains = _sorted_chains(ctx, caps.max_graph_chains)

    docs = gather_docs(root, full_files, caps.doc_cap)
    manifests = gather_manifests(
        root, (caps.max_manifest_depth, caps.max_manifests, caps.max_manifests_per_kind),
        caps.manifest_cap, caps.manifest_total_cap)
    cfg_reps = gather_config_reps(root, full_files, caps.max_config_reps,
                                  caps.max_config_rep_chars, caps.max_config_rep_bodies)
    api_artefacts = gather_api_artefacts(full_files, caps.max_api_artefacts)
    top_dirs = sorted({rel.split("/", 1)[0] for rel in full_files if "/" in rel})
    inventory, inventory_truncated = _prompt_cut(sorted(full_files), caps.max_inventory_files,
                                                 "inventory_files", "s2_inventory_files_truncated",
                                                 "max_inventory_files")

    return ThreatEvidence(
        file_count=len(frontier_files),
        original_file_count=len(full_files),
        primary_language=ctx.language if ctx else "",
        languages=tuple(_language_counts(full_files).most_common()),
        top_dirs=tuple(top_dirs),
        modules=tuple(modules),
        entry_points=tuple(eps),
        sinks=tuple(sorted(sinks, key=_prompt_order)),
        sinks_truncated=sinks_truncated,
        chains=tuple(chains),
        config_reps=tuple(cfg_reps),
        api_artefacts=tuple(api_artefacts),
        docs=tuple(docs),
        manifests=tuple(manifests),
        inventory=tuple(inventory),
        inventory_truncated=inventory_truncated,
        s1_notes=getattr(ctx, "notes", "") if ctx else "",
    )
