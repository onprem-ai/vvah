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

"""Step 0 — seeds entry points and sinks, from the security graph when one is already built."""
from __future__ import annotations

import time

from vvaharness.codegraph.handle import GraphHandle
from vvaharness.codegraph.security.view import view_for
from vvaharness.lang.detect import detect_languages
from vvaharness.models.scan import SeedPackage
from vvaharness.models.scan.surface import EntryPoint, Sink
from vvaharness.scope import _walk_repo, excluded_total
from vvaharness.util import console, logs

log = logs.get_logger(__name__)


def _graph_seed(graph_handle: GraphHandle) -> tuple[list[EntryPoint], list[Sink]]:
    """Entry points and sinks read back from the security graph's SecuritySink/SecurityEntryPoint nodes."""
    view = view_for(graph_handle)
    sinks = [s.as_model(snippet=True) for s in view.sinks]
    raw_entry_points = list(view.entry_points.values()) + view.spans
    entry_points = [EntryPoint(file=d.path, function=d.label, kind=d.kind, line=d.line1,
                               end_line=d.end1)
                    for d in raw_entry_points]
    return entry_points, sinks


def run(repo_root: str, cfg, graph_handle: GraphHandle) -> SeedPackage:
    """Execute the static seed: walk the repo, then seed entry points/sinks from the graph."""
    log.info("s0/seed: starting seed generation for %s", repo_root)
    t0 = time.monotonic()
    all_files, excluded = _walk_repo(repo_root, cfg)
    n_excluded = excluded_total(excluded)
    in_scope = set(all_files)
    langs = detect_languages(all_files)
    log.info("s0/seed: file walk complete - total=%d excluded=%d in_scope=%d langs=%s",
             len(all_files) + n_excluded, n_excluded, len(in_scope), langs)
    console.counts("s0", "walk", in_scope=len(all_files), excluded=n_excluded,
                   secs=f"{time.monotonic() - t0:.1f}")
    entry_points, unsafe_sinks = _graph_seed(graph_handle)
    seed = SeedPackage(
        entry_points=entry_points,
        unsafe_sinks=unsafe_sinks,
        languages=langs,
        all_files=all_files,
        excluded=excluded,
    )
    log.info("s0/seed: seed generation complete - entry_points=%d sinks=%d",
             len(seed.entry_points), len(seed.unsafe_sinks))
    return seed




