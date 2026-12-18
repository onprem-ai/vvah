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

"""Claim scoping: the one weakness class a threat names, and the enriched sites that class owns."""
from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Iterable

from vvaharness.codegraph.security.categories import (
    category_for_cwe,
    category_order,
    weakness_class,
)
from vvaharness.models import InvestigationUnit, Sink, Threat
from vvaharness.rules.cwe import VAGUE_LABEL_CWES, norm_cwe


def claim_cwe(t: Threat, sites: Iterable[Sink]) -> str:
    """The CWE a threat claims: its own unless it is a vague label, else the commonest first CWE of the sites it cites, else its label."""
    own = norm_cwe(t.cwe)
    if own and own not in VAGUE_LABEL_CWES:
        return own
    cited = {(file, line) for file, line in t.related_sinks}
    votes: Counter[str] = Counter()
    for s in sites:
        first = norm_cwe(s.cwe[0]) if s.cwe else None
        if first and (s.file, s.line) in cited:
            votes[first] += 1
    return min(votes, key=lambda c: (-votes[c], category_order(category_for_cwe(c)), c),
               default=own or "")


def claim_category(t: Threat, cwe: str) -> str:
    """The site category of a claim: its CWE's, else the one S2 stamped on a threat with no specific CWE."""
    if cwe and cwe not in VAGUE_LABEL_CWES:
        return category_for_cwe(cwe)
    return t.category or category_for_cwe(cwe or None)


def unit_class(unit: InvestigationUnit) -> str:
    """The weakness class a unit asks about, '' when its claim names none."""
    return weakness_class(unit.cwes[0] if unit.cwes else None)


def claim_sinks(pool: list[Sink], cwe: str,
                cited: Collection[tuple[str, int]] = ()) -> list[Sink]:
    """The *pool* sites a threat owns: those it cites, and those of its class."""
    if not cwe:
        return [s for s in pool if (s.file, s.line) in cited]
    # Lazy: the orchestrator package imports the stages, so a module-level import would cycle
    from vvaharness.orchestrator.store.cwe_relationships import is_parent_child
    cls = weakness_class(cwe)

    def owned(s: Sink) -> bool:
        # rules.cwe.same_weakness is not used: it matches a vague label to every CWE, which would own every site
        return (s.file, s.line) in cited or s.family == cls or any(
            n and (weakness_class(n) == cls or is_parent_child(n, cwe)) for n in map(norm_cwe, s.cwe))

    return [s for s in pool if owned(s)]
