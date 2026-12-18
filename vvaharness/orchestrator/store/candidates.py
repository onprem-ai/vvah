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

"""The candidates store: one row per S4 candidate of a scan, written once and read by no product code."""
from __future__ import annotations

from dataclasses import astuple, dataclass, fields

from vvaharness.orchestrator.store._db import connect


@dataclass(frozen=True)
class CandidateRow:
    """One S4 candidate as its scan ended it; the prose arrives redacted, the code snippet is never kept."""

    candidate_id: str
    description_key: str
    unit_id: str | None
    threat_id: str | None
    role: str
    first_line: int | None
    alias_of: str | None
    file: str
    line: int
    line_end: int | None
    model_line: int | None
    site_key: str | None
    anchor_tier: str | None
    sink_ref: str | None
    source_ref: str | None
    content_id: str | None
    place_id: str | None
    statement_key: str | None
    shape_key: str | None
    cwe: str | None
    weakness_group: str | None
    vuln_class: str | None
    category: str | None
    outcome: str
    merge_rule: str | None
    merged_into: str | None
    verdict: str | None
    verdict_confidence: int | None
    verdict_reason: str | None
    same_control_as: str | None
    tags: str
    finding_key: str | None
    case_id: str | None
    severity: str | None
    cvss_vector: str | None
    cvss_score: float | None
    channel: str | None
    title: str
    description: str | None
    impact: str | None
    exploit_scenario: str | None
    recommendation: str | None
    preconditions: str


_COLUMNS = tuple(f.name for f in fields(CandidateRow))
_INSERT = (f"INSERT INTO candidates(scan_id, repo_id, {', '.join(_COLUMNS)}) "
           f"VALUES ({', '.join('?' * (len(_COLUMNS) + 2))}) "
           "ON CONFLICT(scan_id, candidate_id) DO NOTHING")


def record_candidates(repo_id: str, scan_id: str, rows: list[CandidateRow]) -> int:
    """Insert this scan's candidates in one transaction, each once; returns the rows written."""
    con = connect()
    try:
        with con:
            return con.executemany(_INSERT, [(scan_id, repo_id, *astuple(r)) for r in rows]).rowcount
    finally:
        con.close()


__all__ = ["CandidateRow", "record_candidates"]
