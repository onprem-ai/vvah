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

"""Narrow the investigation list, not the file inventory."""
# Filters at the S3->S4 boundary (the existing ``manifest.sorted_units()``
# call site) -- never inside S4 itself. S2/S3 still see the whole repo; only
# the units that reach S4 are narrowed.
from __future__ import annotations

from vvaharness.models import InvestigationUnit


def in_scope(unit: InvestigationUnit, scope: set[str]) -> bool:
    """Whether *unit* touches the diff-scan *scope* (``changed UNION closure``)."""
    # Any of its files, sink files, or entry-point files being in scope is
    # enough -- a unit with files outside scope but a sink inside it (or vice
    # versa) still gets investigated, since the finding could anchor on
    # either side.
    if any(f in scope for f in unit.files):
        return True
    if any(s.file in scope for s in unit.sinks):
        return True
    return any(e.file in scope for e in unit.entry_points)


def split_units(units: list[InvestigationUnit],
                scope: set[str]) -> tuple[list[InvestigationUnit], list[str]]:
    """Partition *units* into ``(in_scope, out_of_scope_ids)``, preserving order."""
    # The caller is responsible for recording ``"out_of_diff_scope"`` as the
    # outcome for every id in the second list -- mirroring S3's own
    # ``threats_without_unit`` "drop a unit and record why" pattern (never a
    # silent drop).
    kept: list[InvestigationUnit] = []
    skipped: list[str] = []
    for unit in units:
        if in_scope(unit, scope):
            kept.append(unit)
        else:
            skipped.append(unit.id)
    return kept, skipped
