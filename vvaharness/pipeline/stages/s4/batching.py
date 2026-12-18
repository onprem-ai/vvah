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

"""Group units into shared sessions, preferring units whose files overlap."""

from __future__ import annotations

from vvaharness.models import InvestigationUnit, UnitSize
from vvaharness.pipeline.stages.s3.claims import unit_class


def _class_of(unit: InvestigationUnit) -> str:
    """The unit's weakness class; a unit with no CWE is a class of its own, since it may ask about any."""
    return unit_class(unit) or f"unit:{unit.id}"


def _best_partner(seed: list[InvestigationUnit], pool: list[InvestigationUnit],
                  max_classes: int) -> InvestigationUnit | None:
    """The pooled unit sharing most files with *seed*, a same-class one first under a class cap; None when none fits the cap."""
    classes = {_class_of(u) for u in seed}
    fits = [u for u in pool if not max_classes or len(classes | {_class_of(u)}) <= max_classes]
    seed_files = {f for u in seed for f in u.files}
    return min(fits, key=lambda u: (bool(max_classes) and _class_of(u) not in classes,
                                    -len(seed_files & set(u.files)), u.risk_rank, u.id),
               default=None)


def plan_batches(units: list[InvestigationUnit], size: int,
                 max_classes: int = 0) -> list[list[InvestigationUnit]]:
    """Partition *units* into batches of at most *size*, co-locating file-sharing units and holding each batch to *max_classes* weakness classes (0 = no cap)."""
    if size <= 1:
        return [[u] for u in units]
    ordered = sorted(units, key=lambda u: (u.risk_rank, u.id))
    # LARGE units run alone: a shared session re-sends every member's code every turn.
    large = [[u] for u in ordered if u.size == UnitSize.LARGE]
    pool = [u for u in ordered if u.size != UnitSize.LARGE]
    batches: list[list[InvestigationUnit]] = []
    while pool:
        batch = [pool.pop(0)]
        while pool and len(batch) < size:
            partner = _best_partner(batch, pool, max_classes)
            if partner is None:
                break
            batch.append(pool.pop(pool.index(partner)))
        batches.append(batch)
    return batches + large
