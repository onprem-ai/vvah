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

"""A finding's fallback site key and the audit row of a merge."""
from __future__ import annotations

from collections.abc import Collection, Iterable

from vvaharness.models import DroppedFinding, EntryPoint, Finding
from vvaharness.models.scan.findings import MERGE_RULES
from vvaharness.rules.cwe import norm_cwe, weakness_key

__all__ = ["TIER_CALL", "TIER_KEYED", "TIER_LINE", "TIER_SINK", "category_site_key", "entry_keys",
           "merge_row", "statement_or_route"]

#: How a finding was anchored, strongest first: keyed by its route, at a graph sink, at the call
#: that holds its line, or at the model's own line.
TIER_KEYED, TIER_SINK, TIER_CALL, TIER_LINE = range(4)


def category_site_key(file: str, line: int, cwe: str | None, vuln_class: str) -> str:
    """The `file:line:category` key for a finding with no sink or entry point of its own."""
    return f"{file}:{line}:{weakness_key(cwe) or vuln_class}"


def entry_keys(entry_points: Iterable[EntryPoint]) -> frozenset[str]:
    """The route keys of *entry_points*: a finding whose site key is one of them is route-keyed."""
    return frozenset(ep.site_key() for ep in entry_points)


def statement_or_route(f: Finding, keys: Collection[str]) -> str:
    """The place of *f*: its route key when it is route-keyed, else its file and anchored line."""
    # A route-keyed finding keeps its reported line, so two reports of one route can sit apart
    return f.site_key if f.site_key and f.site_key in keys else f"{f.file}:{f.line_start}"


def merge_row(dup: Finding, survivor: Finding, rule: str, *, keep: bool = False) -> DroppedFinding:
    """The DUPLICATE audit row of *dup*: the `MERGE_RULES` *rule* that merged it and the *survivor* it merged into; *keep* holds *dup* itself."""
    # Read at call time: the orchestrator package imports the stages that import this module
    from vvaharness.orchestrator.identity import identity_of
    row = DroppedFinding.of(
        dup, "DUPLICATE", f"merged into the finding at line {survivor.line_start}: {MERGE_RULES[rule]}",
        identity=True, keep=keep)
    row.merge_rule, row.survivor_site_key = rule, identity_of(survivor).key
    row.survivor_candidate_id = survivor.candidate_id
    row.survivor_line, row.survivor_cwe = survivor.line_start, norm_cwe(survivor.cwe)
    return row
