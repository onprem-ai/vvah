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


"""Step 2's reply parsing and the deterministic finalisation of its threats."""
from __future__ import annotations

import itertools

from vvaharness.codegraph.security.categories import category_for_cwe
from vvaharness.models import ContextPackage, Threat, ThreatModel
from vvaharness.report.redact import redact
from vvaharness.rules.cwe import norm_cwe
from vvaharness.scope import resolve_inventory_path
from vvaharness.util import console, logs
from vvaharness.util import errlog as _errlog
from vvaharness.util.counters import COUNTERS
from vvaharness.util.events import Event
from vvaharness.util.json_extract import extract_json

log = logs.get_logger(__name__)


def _parse_threat_model(raw: str) -> ThreatModel:
    """Extracts and schema-validates a ThreatModel from a raw model reply, in one step."""
    data = extract_json(raw)
    # All fields default so model_validate takes ANY dict; bare {} stays accepted (pinned by a test)
    if isinstance(data, dict) and data \
            and not (data.keys() & ThreatModel.model_fields.keys()):
        raise ValueError(
            "extracted JSON object has none of the threat-model fields "
            f"(got keys: {sorted(data.keys())[:8]}) — likely a sub-object "
            "of a truncated or malformed response")
    return ThreatModel.model_validate(data)


def _threat_category(t: Threat, sites: dict[tuple[str, int], list[tuple[str, list[str]]]]) -> str:
    """The category of *t*'s cited sites, preferring one of its own CWE, else its CWE's category."""
    cited = [site for file, line in t.related_sinks for site in sites.get((file, line), [])]
    own = norm_cwe(t.cwe)
    same = [category for category, cwes in cited if own and own in map(norm_cwe, cwes)]
    return (same or [category for category, _ in cited] or [category_for_cwe(t.cwe)])[0]


def _stamp_categories(tm: ThreatModel, ctx: ContextPackage | None) -> None:
    """Sets every threat's site category from the sites it cites, falling back to its CWE."""
    sites: dict[tuple[str, int], list[tuple[str, list[str]]]] = {}
    for s in (ctx.unsafe_sinks if ctx else []):
        sites.setdefault((s.file, s.line), []).append((s.category, s.cwe))
    for t in tm.threats:
        t.category = _threat_category(t, sites)


def _renumber(tm: ThreatModel, keep_ids: bool = False) -> None:
    """Ids every threat T1..Tn (with *keep_ids*, only an empty id is named, the next free T<n>) and points each ``enables`` at its targets' new ids, dropping unknown and self edges."""
    taken = {t.id for t in tm.threats if t.id} if keep_ids else set()
    free = (f"T{i}" for i in itertools.count(1) if f"T{i}" not in taken)
    new_ids = [t.id if keep_ids and t.id else next(free) for t in tm.threats]
    renamed = {new: new for t, new in zip(tm.threats, new_ids, strict=True) if not t.id}
    for t, new in zip(tm.threats, new_ids, strict=True):
        if t.id:
            renamed[t.id] = new
    position = {new: i for i, new in enumerate(new_ids, 1)}
    dropped = backward = 0
    for i, (t, new) in enumerate(zip(tm.threats, new_ids, strict=True), 1):
        t.id = new
        kept = tuple(dict.fromkeys(renamed[e] for e in t.enables if renamed.get(e, new) != new))
        dropped += len(t.enables) - len(kept)
        backward += sum(1 for e in kept if position[e] < i)
        t.enables = kept
    COUNTERS.bump("s2_enables_dropped", dropped)
    COUNTERS.bump("s2_enables_backward", backward)


def _finalize_threats(tm: ThreatModel, ctx: ContextPackage | None, keep_ids: bool = False) -> None:
    """Assigns ids (kept when *keep_ids*) and site categories, and resolves surface_files to inventory form, dropping what ctx cannot validate."""
    _renumber(tm, keep_ids)
    _stamp_categories(tm, ctx)
    if ctx is None or not tm.threats:
        return
    valid = set(ctx.all_files)
    emitted = 0
    dropped: list[str] = []
    for t in tm.threats:
        pairs = [(raw, resolve_inventory_path(ctx.repo_root, raw, valid)) for raw in t.surface_files]
        t.surface_files = list(dict.fromkeys(rel for _, rel in pairs if rel in valid))
        dropped += [raw for raw, rel in pairs if rel not in valid]
        emitted += len(pairs)
    console.write(f"  [s2] surface_files: {emitted - len(dropped)} of {emitted} path(s) across "
                  f"{len(tm.threats)} threat(s) resolved to an in-scope file")
    if not dropped:
        return
    COUNTERS.bump("s2_surface_files_dropped", len(dropped))
    # Model text: redact the whole sample BEFORE the cap
    sample = redact(", ".join(dropped))[:300]
    log.warning(Event.S2_SURFACE_FILES_DROPPED, dropped=len(dropped), sample=sample)
    if len(dropped) == emitted:
        # DELIBERATELY UNMARKED (no recovered=True), like the zero-threats record in run():
        # every threat lost its whole surface, so s3 mints nothing
        _errlog.log("s2", "threatmodel",
                    "every surface_files path was rejected — no threat keeps a "
                    "validated surface; s3 will mint no investigation unit",
                    dropped=sample)
