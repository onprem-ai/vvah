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

"""MITRE's own CWE hierarchy, read from the reference DB `vvaharness setup` builds: parents, abstraction, mapping guidance and one ancestor walk."""
from __future__ import annotations

from collections import defaultdict
from functools import cache

from vvaharness.orchestrator.store.reference import fetch_reference

ALL_NATURES: frozenset[str] = frozenset({
    "ChildOf", "ParentOf", "PeerOf", "CanAlsoBe", "CanPrecede", "CanFollow",
    "Requires", "RequiredBy", "StartsWith",
})

PILLAR = "Pillar"

#: MITRE Mapping_Notes usages that permit labelling a real vulnerability with the CWE.
MAPPABLE_USAGES: frozenset[str] = frozenset({"Allowed", "Allowed-with-Review"})

_MAX_LEVELS = 10

#: A parent with this many research-view children is a broad grouping, not one weakness's family.
_BROAD_MIN_CHILDREN = 8


def _fetch(sql: str, params: tuple, what: str, cwe_id: str) -> list[tuple] | None:
    """Rows for *sql*, or None when the reference DB cannot be opened or queried."""
    return fetch_reference(sql, params, f"cwe_relationships {what} for {cwe_id}")


@cache
def _edges(nature: str) -> dict[str, tuple[str, ...]]:
    """``{cwe: targets}`` for every *nature* relationship, read once."""
    rows = _fetch("SELECT cwe_id, related_cwe_id FROM cwe_relationships WHERE nature = ? "
                  "ORDER BY cwe_id, related_cwe_id", (nature,), "edge load", nature)
    out: dict[str, list[str]] = defaultdict(list)
    for cwe, other in rows or []:
        out[cwe].append(other)
    return {k: tuple(v) for k, v in out.items()}


@cache
def _entries() -> dict[str, tuple[str, str, str]]:
    """``{cwe: (abstraction, status, mapping usage)}`` for every weakness, read once."""
    rows = _fetch("SELECT cwe_id, abstraction, status, mapping_usage FROM cwe_weaknesses",
                  (), "entry load", "*")
    return {cwe: (abstraction, status, usage) for cwe, abstraction, status, usage in rows or []}


def abstraction(cwe_id: str) -> str:
    """MITRE's abstraction level for *cwe_id* (Pillar/Class/Base/Variant/Compound), "" if unknown."""
    return _entries().get(cwe_id, ("", "", ""))[0]


def status(cwe_id: str) -> str:
    """MITRE's status for *cwe_id* (Draft/Incomplete/Stable/Deprecated), "" if unknown."""
    return _entries().get(cwe_id, ("", "", ""))[1]


def mapping_usage(cwe_id: str) -> str:
    """MITRE's Mapping_Notes usage for *cwe_id*, "" if unknown."""
    return _entries().get(cwe_id, ("", "", ""))[2]


def is_mappable(cwe_id: str) -> bool:
    """True when MITRE allows *cwe_id* as the label of a real vulnerability."""
    return mapping_usage(cwe_id) in MAPPABLE_USAGES


def parents_of(cwe_id: str) -> list[str]:
    """CWE ids *cwe_id* is a ChildOf in MITRE's Research Concepts view."""
    return list(_edges("ChildOf").get(cwe_id, ()))


@cache
def _child_counts() -> dict[str, int]:
    """``{cwe: number of research-view ChildOf children}``, computed once."""
    counts: dict[str, int] = defaultdict(int)
    for parents in _edges("ChildOf").values():
        for parent in parents:
            counts[parent] += 1
    return dict(counts)


def is_broad(cwe_id: str) -> bool:
    """True when *cwe_id* groups many research-view children rather than naming one weakness family."""
    return _child_counts().get(cwe_id, 0) >= _BROAD_MIN_CHILDREN


def is_parent_child(cwe_a: str, cwe_b: str) -> bool:
    """True when one id is a direct research-view ChildOf the other and that parent is allowed as a label and is not a broad grouping."""
    return any(parent in parents_of(child) and is_mappable(parent) and not is_broad(parent)
               for child, parent in ((cwe_a, cwe_b), (cwe_b, cwe_a)))


def precedes(cwe_id: str) -> frozenset[str]:
    """CWE ids MITRE says *cwe_id* CanPrecede."""
    return frozenset(_edges("CanPrecede").get(cwe_id, ()))


def ancestor_levels(cwe_id: str, depth: int = _MAX_LEVELS) -> list[list[str]]:
    """*cwe_id*'s research-view ancestors by distance (nearest first), never entering a Pillar."""
    levels: list[list[str]] = []
    frontier, seen = [cwe_id], {cwe_id}
    for _ in range(depth):
        frontier = [p for c in frontier for p in parents_of(c)
                    if p not in seen and abstraction(p) != PILLAR]
        if not frontier:
            break
        seen.update(frontier)
        levels.append(list(dict.fromkeys(frontier)))
    return levels


def pillars_of(cwe_id: str) -> list[str]:
    """The Pillar CWEs *cwe_id* (or any of its ancestors) is a research-view ChildOf, nearest first."""
    lineage = [cwe_id, *ancestors(cwe_id)]
    return list(dict.fromkeys(p for c in lineage for p in parents_of(c) if abstraction(p) == PILLAR))


def ancestors(cwe_id: str, depth: int = _MAX_LEVELS) -> list[str]:
    """*cwe_id*'s research-view ancestors, nearest first, stopping before Pillar-level parents."""
    return [c for level in ancestor_levels(cwe_id, depth) for c in level]


def related(cwe_id: str, natures: frozenset[str] = ALL_NATURES) -> list[str]:
    """CWE ids linked to *cwe_id* by any of *natures*, in either direction."""
    marks = ",".join("?" * len(natures))
    rows = _fetch(f"SELECT related_cwe_id FROM cwe_relationships "
                  f"WHERE cwe_id = ? AND nature IN ({marks}) "
                  f"UNION "
                  f"SELECT cwe_id FROM cwe_relationships "
                  f"WHERE related_cwe_id = ? AND nature IN ({marks})",
                  (cwe_id, *natures, cwe_id, *natures), "lookup", cwe_id)
    return sorted({r[0] for r in rows or []})


__all__ = ["ALL_NATURES", "MAPPABLE_USAGES", "PILLAR", "abstraction", "ancestor_levels",
           "ancestors", "is_broad", "is_mappable", "is_parent_child", "mapping_usage", "parents_of",
           "pillars_of", "precedes", "related", "status"]
