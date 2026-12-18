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

"""Step 5 — enrich s4's findings for s6, and refuse only coordinates that do not exist."""
from __future__ import annotations

from vvaharness.models import ContextPackage, DroppedFinding, Finding
from vvaharness.pipeline.callgraph_consumer import entry_anchor_lines
from vvaharness.pipeline.stages.s5 import anchor, dedup, reanchor
from vvaharness.pipeline.stages.s5.enrich import FileCache, enrich
from vvaharness.pipeline.stages.s5.gates import reject, reject_path
from vvaharness.util import console, logs
from vvaharness.util.config import knob
from vvaharness.util.counters import COUNTERS

log = logs.get_logger(__name__)


def _breakdown(dropped: list[DroppedFinding]) -> str:
    """Drop reasons as one countable line for the operator."""
    by: dict[str, int] = {}
    for d in dropped:
        by[d.reason] = by.get(d.reason, 0) + 1
    return ", ".join(f"{n} {k.lower()}" for k, n in sorted(by.items()))


def run(findings: list[Finding], ctx: ContextPackage, cfg,
        ) -> tuple[list[Finding], list[DroppedFinding]]:
    """Enrich every finding, drop those whose coordinates do not exist, dedupe the rest."""
    log.info("s5/enrich: starting - findings=%d", len(findings))
    cache = FileCache.for_scan(ctx.repo_root, cfg)
    valid_files = set(ctx.all_files) if ctx.all_files else None
    anchors = entry_anchor_lines(ctx)

    reanchorer = None
    if knob(cfg, "step5_prefilter.sink_reanchor"):
        reanchorer = reanchor.Reanchorer(
            cache, reanchor.sink_lines_by_family(ctx.graph_handle),
            int(knob(cfg, "step5_prefilter.sink_reanchor_max_move_lines")),
            by_line_site_key=reanchor.site_keys_by_line(ctx.graph_handle))

    # Path gate first: anchor, enrich and reanchor read disk, so an out-of-inventory path must do no I/O
    gated = [(raw, reject_path(raw, valid_files)) for raw in findings]
    anchor_idx = anchor.anchor_index(ctx.repo_root, ctx.graph_handle, ctx.unsafe_sinks,
                                     ctx.entry_points)
    anchor.load_call_sites(anchor_idx, {raw.file for raw, verdict in gated if verdict is None})

    keep: list[Finding] = []
    tiers: list[int] = []
    dropped: list[DroppedFinding] = []
    for raw, verdict in gated:
        # The model's own line must exist, so an anchor cannot rescue a fabricated coordinate;
        # the anchor reads this copy, whose line_end the gate clamps to the end of the file
        f = raw.model_copy()
        if verdict is None:
            verdict = reject(f, valid_files, cache.lines(raw.file))
        if verdict is None:
            f, tier = anchor.anchored(f, anchor_idx)
            f = enrich(f, cache, anchors, reanchorer)
            verdict = reject(f, valid_files, cache.lines(f.file))
        if verdict is None:
            keep.append(f)
            tiers.append(tier)
            continue
        reason, detail = verdict
        COUNTERS.bump(f"s5_dropped_{detail.split()[0].lower()}")
        dropped.append(DroppedFinding.of(f, reason, detail))

    anchor.place_aliases(keep, tiers)
    # Read at call time: the orchestrator package imports the stages that import this module
    from vvaharness.orchestrator.content_id import stamp_content_ids
    stamp_content_ids(keep, cache.lines, ctx.graph_handle, ctx.repo_root)
    keep, dup_dropped = dedup.prefilter(keep, cfg, tiers=tiers)
    dropped.extend(dup_dropped)

    tail = f" ({_breakdown(dropped)})" if dropped else " (nothing dropped)"
    console.write(f"  [s5-enrich] {len(findings)} → {len(keep)}{tail}")
    log.info("s5/enrich: complete - input=%d output=%d dropped=%d",
             len(findings), len(keep), len(dropped))
    return keep, dropped
