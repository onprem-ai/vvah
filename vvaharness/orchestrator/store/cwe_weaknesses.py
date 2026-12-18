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

"""MITRE's own CWE weakness text (name, description, mitigations), read from the reference DB `vvaharness setup` builds."""
from __future__ import annotations

from vvaharness.orchestrator.store.reference import fetch_reference


def weakness_for(cwe_id: str) -> dict | None:
    """MITRE's own ``{name, description, mitigations}`` for *cwe_id*; None on a miss."""
    rows = fetch_reference(
        "SELECT name, description, mitigations FROM cwe_weaknesses WHERE cwe_id = ?",
        (cwe_id,), f"cwe_weaknesses lookup for {cwe_id}")
    if not rows:
        return None
    name, description, mitigations = rows[0]
    return {
        "name": name,
        "description": description,
        "mitigations": [m for m in mitigations.split("\n\n") if m],
    }


__all__ = ["weakness_for"]
