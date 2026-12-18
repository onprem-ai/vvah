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

"""MITRE's own CWE-to-CAPEC mapping and CAPEC attack-pattern text, read from the reference DB `vvaharness setup` builds."""
from __future__ import annotations

from vvaharness.orchestrator.store.reference import fetch_reference

#: MITRE's Domain of Attack (CAPEC-513) for patterns against software, the only kind a code finding can be
SOFTWARE_DOMAIN = "Software"

#: MITRE's Mechanism of Attack (CAPEC-118) for information gathering, which never exploits a code weakness
RECONNAISSANCE = "Collect and Analyze Information"

#: Detailed patterns are too narrow to guide a lookup, so only these two tiers are returned
_TIERS = ("Standard", "Meta")
#: Standard names the technique a CWE is exploited by; Meta is more abstract
_RANK_BY_ABSTRACTION = "CASE p.abstraction WHEN 'Standard' THEN 0 ELSE 1 END"

#: How many patterns any one lookup shows
MAX_ATTACK_PATTERNS = 2


def attack_patterns_for(cwe_id: str, limit: int | None = None) -> list[dict]:
    """MITRE's live software-domain, non-reconnaissance Standard or Meta CAPEC patterns for *cwe_id*."""
    query = ("SELECT p.capec_id, p.name, p.description, p.prerequisites, p.execution_flow, "
             "p.abstraction, p.domains FROM cwe_capec c "
             "JOIN capec_attack_patterns p ON p.capec_id = c.capec_id "
             "WHERE c.cwe_id = ? AND p.status NOT IN ('Deprecated', 'Obsolete') "
             f"AND (';' || p.domains || ';') LIKE '%;{SOFTWARE_DOMAIN};%' "
             f"AND (';' || p.mechanisms || ';') NOT LIKE '%;{RECONNAISSANCE};%' "
             f"AND p.abstraction IN {_TIERS} "
             f"ORDER BY {_RANK_BY_ABSTRACTION}, CAST(SUBSTR(p.capec_id, 7) AS INTEGER)")
    params: tuple = (cwe_id,)
    if limit is not None:
        query += " LIMIT ?"
        params = (cwe_id, limit)
    rows = fetch_reference(query, params, f"cwe_capec lookup for {cwe_id}")
    if rows is None:
        return []
    return [{
        "id": capec_id,
        "name": name,
        "description": description,
        "prerequisites": [p for p in prerequisites.split("\n") if p],
        "execution_flow": [s for s in execution_flow.split("\n") if s],
        "abstraction": abstraction,
        "domains": domains.split(";"),
    } for capec_id, name, description, prerequisites, execution_flow, abstraction, domains in rows]


__all__ = ["MAX_ATTACK_PATTERNS", "RECONNAISSANCE", "SOFTWARE_DOMAIN", "attack_patterns_for"]
