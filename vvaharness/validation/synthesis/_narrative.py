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

"""Compose a verdict's conditions, recommendations and rationale from the persona reports."""

from __future__ import annotations

from collections.abc import Sequence
from typing import NamedTuple

from vvaharness.models import GateStatus
from vvaharness.report.redact import redact
from vvaharness.validation.models.persona_report import PersonaReport
from vvaharness.validation.synthesis._consensus import SynthesizedGate

__all__ = ["Narrative", "compose_narrative"]

#: Per-item cap on persona prose carried into the verdict.
MAX_ITEM_CHARS = 400
MAX_RECOMMENDATIONS = 3

_NON_PASS = (GateStatus.FAIL, GateStatus.INVALID, GateStatus.PARTIAL)


class Narrative(NamedTuple):
    """The prose half of a verdict; the host's gates and score are the other half."""

    conditions: list[str]
    recommendations: list[str]
    rationale: str


def _clip(text: str) -> str:
    """One line of persona prose, redacted BEFORE it is capped so no secret is bisected."""
    flat = " ".join(redact(text).split())
    return flat if len(flat) <= MAX_ITEM_CHARS else flat[: MAX_ITEM_CHARS - 3] + "..."


def _dedupe(items: Sequence[str]) -> list[str]:
    """Order-preserving, case- and whitespace-insensitive dedupe."""
    seen: set[str] = set()
    kept: list[str] = []
    for item in items:
        key = " ".join(item.casefold().split())
        if item and key not in seen:
            seen.add(key)
            kept.append(item)
    return kept


def _voices(gate: SynthesizedGate, reports: Sequence[PersonaReport]) -> list[tuple[str, str]]:
    """(persona, summary) for each persona whose own vote on *gate* matches the consensus."""
    return [
        (report.persona, entry.summary)
        for report in reports
        for entry in report.gates
        if entry.gate_name == gate.gate_name and entry.status == gate.status
        and entry.summary.strip()
    ]


def compose_narrative(
    gates: Sequence[SynthesizedGate],
    reports: Sequence[PersonaReport],
    missing: Sequence[str],
) -> Narrative:
    """Conditions and recommendations from non-pass gates, plus a rationale; no model call."""
    # Worst first: fail, invalid, partial; *reports* arrive in panel order.
    rank = {status: i for i, status in enumerate(_NON_PASS)}
    non_pass = sorted((g for g in gates if g.status in rank), key=lambda g: rank[g.status])
    conditions: list[str] = []
    recommendations: list[str] = []
    for gate in non_pass:
        voices = _voices(gate, reports)
        lead = voices[0][1] if voices else (gate.details or gate.summary or "not resolved")
        conditions.append(_clip(f"{gate.gate_name} ({gate.status.value}): {lead}"))
        recommendations += [_clip(f"{gate.gate_name} ({persona}): {summary}")
                            for persona, summary in voices]
    consensus = "; ".join(f"{g.gate_name}={g.status.value}" for g in gates) or "no gates"
    reporters = ", ".join(r.persona for r in reports) or "none"
    parts = [f"Panel reports: {reporters}. Gate consensus: {consensus}."]
    if missing:
        parts.append(f"No report from: {', '.join(missing)}.")
    return Narrative(
        conditions=_dedupe(conditions),
        recommendations=_dedupe(recommendations)[:MAX_RECOMMENDATIONS],
        rationale=" ".join(parts),
    )
