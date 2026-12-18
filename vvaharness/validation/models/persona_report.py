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

"""Wire shape of one persona report; FROZEN -- names match the schema personas fill."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from vvaharness.models import EvidenceAnchor, GateStatus

__all__ = ["PersonaGateEntry", "PersonaReport"]


class PersonaGateEntry(BaseModel):
    """One gate verdict emitted by a single persona."""

    # Tolerate stray fields: gpt-5.5 and peers add unknown keys; dropping beats aborting the run.
    model_config = ConfigDict(extra="ignore")

    gate_name: str
    # Fails closed to INVALID: scores 0.0, stays in the denominator; safer than dropping the report
    status: GateStatus
    summary: str
    details: str = ""
    evidence: list[EvidenceAnchor] = Field(default_factory=list)


class PersonaReport(BaseModel):
    """Structured response from one validation subagent / persona."""

    # A persona must NOT emit synthesis-level fields; ignore so an appended one is not fatal.
    model_config = ConfigDict(extra="ignore")

    persona: str
    tracking_id: str
    gates: list[PersonaGateEntry]
