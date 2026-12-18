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

"""The coverage ledger: groups the enriched sites no threat owns into single-class sweeps."""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Collection, Iterable

from vvaharness.codegraph.security.categories import weakness_class
from vvaharness.codegraph.security.ruleset import load_families
from vvaharness.models import Sink

_OTHER_CLASS = "other"


def site_class(site: Sink) -> str:
    """The weakness class of a site: its first CWE's, else its rule family, else 'other'."""
    return weakness_class(site.cwe[0] if site.cwe else None) or site.family or _OTHER_CLASS


def cwe_order(cwe: str) -> tuple[int, str]:
    """A sort key that puts CWE-79 before CWE-1004."""
    digits = cwe.rpartition("-")[2]
    return (int(digits) if digits.isdigit() else 0, cwe)


def family_cwe(cls: str) -> str:
    """The lowest-numbered CWE rule family *cls* declares, '' when *cls* is no family."""
    family = load_families().get(cls)
    return min(family.cwes, key=cwe_order, default="") if family else ""


def owner_key(site: Sink) -> tuple[str, str]:
    """A site's ledger identity: its call site and the rule family that flagged it, since two families can flag one call."""
    return site.site_key(), site.family


def unowned_sites(sites: Iterable[Sink], owned: Collection[tuple[str, str]]) -> list[Sink]:
    """The *sites* whose identity is in no unit's list, one per identity, in the order given."""
    seen = set(owned)
    out = []
    for s in sites:
        key = owner_key(s)
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out


def sweep_groups(sites: Iterable[Sink], max_sites: int) -> list[tuple[str, list[Sink]]]:
    """Single-class groups of at most *max_sites* sites each, in (class, file, line) order."""
    by_class: dict[str, list[Sink]] = defaultdict(list)
    for s in sites:
        by_class[site_class(s)].append(s)
    groups = []
    for cls in sorted(by_class, key=str.casefold):
        ordered = sorted(by_class[cls], key=lambda s: (s.file, s.line, s.function))
        groups += [(cls, ordered[i:i + max_sites]) for i in range(0, len(ordered), max_sites)]
    return groups


def sweep_slug(cls: str) -> str:
    """The id-safe form of a class name; callers number sweeps per slug, so ids never collide."""
    return re.sub(r"[^a-z0-9]+", "-", cls.lower()).strip("-") or _OTHER_CLASS
