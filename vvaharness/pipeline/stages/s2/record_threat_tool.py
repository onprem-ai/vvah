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

"""RecordThreat and RecordThreats: threats saved as the model finds them, instead of held for one final JSON reply."""
from __future__ import annotations

import itertools
import json
from typing import Any

from langchain_core.tools import BaseTool, tool

from vvaharness.models.scan.context import ContextPackage
from vvaharness.models.scan.threat import Threat
from vvaharness.orchestrator.store.threats import save_threats

#: Tool names, named like the graph tools so a route's prefix/binding logic treats them the same.
RECORD_THREAT_TOOL_NAME = "RecordThreat"
RECORD_THREATS_TOOL_NAME = "RecordThreats"
RECORD_THREATS_MAX = 5

_PLAIN_FIELDS = ("threat", "cwe", "actor", "surface", "surface_files", "asset", "impact",
                 "likelihood", "controls", "evidence", "stride_type")
_LINKS_SENTENCE = (
    "Fill related_sinks ([file, line] from KNOWN SITES), related_entry_points ([file, function] "
    "of its handlers) and enables (ids of threats it makes possible) whenever they apply.")
#: A batched call can merge several handlers into one threat, which S3 then gives one unit
ONE_THREAT_PER_ITEM = (
    "Record every threat you find, one per weakness class per surface: never merge several "
    "handlers, files or sinks into one threat to fill a batch. Batching saves calls; it does "
    "not shorten the list.")
_RETRY_HINT = (f"split the list into calls of at most {RECORD_THREATS_MAX}, "
               f"or call {RECORD_THREAT_TOOL_NAME}")


def _threat_from(fields: dict[str, Any], default_id: str) -> Threat:
    """The `Threat` of one RecordThreat-shaped *fields* dict, under its ref or else *default_id*."""
    if "cwe" not in fields:  # RecordThreat requires it; Threat itself leaves it optional
        raise ValueError("cwe is required")
    kwargs: dict[str, Any] = {key: fields[key] for key in _PLAIN_FIELDS if key in fields}
    for key in ("related_sinks", "related_entry_points"):
        kwargs[key] = tuple(tuple(p) for p in (fields.get(key) or ()))
    return Threat(id=fields.get("ref") or default_id, enables=fields.get("enables") or (),
                  **kwargs)


def _batch_of(threats: Any) -> list | str:
    """The list inside *threats* (a list, or a JSON string holding one), else the reason it is not."""
    if isinstance(threats, str):
        try:
            threats = json.loads(threats)
        except ValueError:
            return "threats is a string that is not a JSON list"
    if not isinstance(threats, list):
        return "threats must be a list of threat objects"
    if not 0 < len(threats) <= RECORD_THREATS_MAX:
        return f"got {len(threats)} threats; send 1 to {RECORD_THREATS_MAX}"
    return threats


def build_record_threat_tools(scan_id: str, ctx: ContextPackage) -> list[BaseTool]:
    """RecordThreat and RecordThreats bound to one S2 session's *scan_id* and *ctx*; every call writes through."""
    counter = itertools.count(1)

    @tool(RECORD_THREAT_TOOL_NAME,
          description=f"Record one threat now, not held for the final reply; ref is optional. {_LINKS_SENTENCE}")
    def _record_threat(
        threat: str, cwe: str, actor: str, surface: str, surface_files: list[str],
        asset: str, impact: str, likelihood: str, controls: str = "", evidence: str = "",
        stride_type: str = "tampering", enables: list[str] | None = None,
        related_sinks: list[list] | None = None, related_entry_points: list[list] | None = None,
        ref: str = "",
    ) -> dict:
        """Save one threat."""
        t = _threat_from(dict(locals()), f"RT{next(counter)}")
        (stored,) = save_threats(scan_id, [t], ctx.entry_points, ctx.unsafe_sinks)
        return {"recorded": stored}

    @tool(RECORD_THREATS_TOOL_NAME,
          description=(f"Record up to {RECORD_THREATS_MAX} threats now, each an object with the "
                       f"fields of {RECORD_THREAT_TOOL_NAME}; set ref on each (T1, T2, ...) so "
                       f"enables can name a threat in the same call. A bad item is rejected "
                       f"alone. {ONE_THREAT_PER_ITEM} {_LINKS_SENTENCE}"))
    def _record_threats(threats: list[dict] | str) -> dict:
        """Save a batch of threats."""
        batch = _batch_of(threats)
        if isinstance(batch, str):
            return {"error": f"{batch}; {_RETRY_HINT}"}
        built: list[tuple[int, Threat]] = []
        rejected: list[dict] = []
        for index, item in enumerate(batch):
            try:
                built.append((index, _threat_from(item, f"RT{next(counter)}")))
            except (ValueError, TypeError, AttributeError) as exc:
                reason = " ".join(f"{type(exc).__name__}: {exc}".split())[:300]
                rejected.append({"index": index, "error": reason})
        stored = save_threats(scan_id, [t for _, t in built], ctx.entry_points, ctx.unsafe_sinks)
        recorded: list[str | None] = [None] * len(batch)
        for (index, _), ref in zip(built, stored, strict=True):
            recorded[index] = ref
        return {"recorded": recorded, "rejected": rejected}

    return [_record_threat, _record_threats]


__all__ = ["ONE_THREAT_PER_ITEM", "RECORD_THREATS_MAX", "RECORD_THREATS_TOOL_NAME", "RECORD_THREAT_TOOL_NAME",
           "build_record_threat_tools"]
