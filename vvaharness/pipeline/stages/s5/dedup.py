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


"""Step 5 — deduplication: the deterministic pass that collapses findings of one weakness at one anchor."""
from __future__ import annotations

from vvaharness.models import DroppedFinding, Finding
from vvaharness.pipeline.reconcile import merge_row
from vvaharness.pipeline.stages.s5.collapse import (
    TRIVIAL_REASON,
    attach_duplicates,
    collapse_trivial,
    root,
)
from vvaharness.util.config import knob


def prefilter(findings: list[Finding], cfg=None, *, tiers: list[int] | None = None,
              ) -> tuple[list[Finding], list[DroppedFinding]]:
    """Collapse findings of one weakness at one anchor with no model call: the single dedup pass, run at S5 after every finding is anchored."""
    if len(findings) <= 1:
        return list(findings), []

    rules: dict[int, str] = {}
    canonical_of = collapse_trivial(findings, tiers, rules)

    # None tells attach_duplicates to discard duplicate sites rather than retain them.
    keep_same_site: set[int] | None = (
        set() if knob(cfg, "step7_dedup.per_sink_keep") else None)
    if keep_same_site is not None:
        # A merged pair has two anchors: discarding the lower one can lose a real site
        keep_same_site.update(canonical_of)

    attach_duplicates(
        findings, canonical_of,
        {j: TRIVIAL_REASON for j in canonical_of},
        keep_same_site=keep_same_site,
    )

    keep = [f for i, f in enumerate(findings) if i not in canonical_of]
    # Built after attach_duplicates, so each row holds the survivor's final CWE and key
    dropped = [merge_row(f, findings[root(canonical_of, i)], rules[i])
               for i, f in enumerate(findings) if i in canonical_of]
    return keep, dropped
