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
"""The findings store: append-only, one row per finding per scan, never updated or deleted."""
from __future__ import annotations

import uuid
from dataclasses import dataclass

from vvaharness.orchestrator.identity import finding_key, weakness_group
from vvaharness.orchestrator.store._db import connect
from vvaharness.orchestrator.store._schema import SITE_CATEGORIES

_COLUMNS = ("finding_id", "scan_id", "repo_id", "finding_key", "weakness_group", "file", "line",
            "title", "cwe", "vuln_class", "severity", "category", "verdict",
            "verdict_confidence", "verdict_reason", "evidence_json", "origin",
            "content_id", "place_id", "created_at")
_SELECT = f"SELECT {', '.join('f.' + c for c in _COLUMNS)} FROM findings f "


@dataclass(frozen=True)
class FindingRow:
    """One finding as a scan concluded it, ready to be written once."""

    finding_key: str
    file: str
    line: int
    title: str
    cwe: str | None = None
    vuln_class: str = ""
    severity: str = ""
    category: str = ""
    verdict: str | None = None
    verdict_confidence: int | None = None
    verdict_reason: str = ""
    evidence_json: str = ""
    origin: str = ""
    content_id: str = ""
    place_id: str = ""


def start_scan(repo_id: str, *, repo_head: str | None = None,
               config_sha256: str | None = None, stop_after: str | None = None,
               resumed_from: str | None = None) -> str:
    """Open one scan of *repo_id*, inheriting checkpoints from *resumed_from*, and return its `scan_id`."""
    scan_id = uuid.uuid4().hex
    con = connect()
    try:
        with con:
            con.execute(
                "INSERT OR IGNORE INTO repos(repo_id, repo_root) VALUES (?, '')", (repo_id,))
            con.execute(
                "INSERT INTO scans(scan_id, repo_id, repo_head, config_sha256, stop_after, "
                "resumed_from) VALUES (?, ?, ?, ?, ?, ?)",
                (scan_id, repo_id, repo_head, config_sha256, stop_after, resumed_from),
            )
        return scan_id
    finally:
        con.close()


def finish_scan(scan_id: str) -> None:
    """Stamp *scan_id*'s `finished_at` now that the scan has ended."""
    con = connect()
    try:
        with con:
            con.execute(
                "UPDATE scans SET finished_at = datetime('now') WHERE scan_id = ?", (scan_id,))
    finally:
        con.close()


def record_findings(repo_id: str, scan_id: str, rows: list[FindingRow], *,
                    complete: bool = True) -> int:
    """Insert this scan's findings once each; mark the scan recorded only when *complete*, so a partial scan never becomes the next scan's baseline; returns rows written."""
    con = connect()
    try:
        with con:
            written = 0
            for r in rows:
                cur = con.execute(
                    "INSERT INTO findings(scan_id, repo_id, finding_key, weakness_group, "
                    "file, line, title, cwe, vuln_class, severity, category, verdict, "
                    "verdict_confidence, verdict_reason, evidence_json, origin, content_id, "
                    "place_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(scan_id, finding_key, weakness_group) DO NOTHING",
                    (scan_id, repo_id, r.finding_key, weakness_group(r.cwe), r.file, r.line,
                     r.title, r.cwe, r.vuln_class or None, r.severity or None,
                     r.category if r.category in SITE_CATEGORIES else None, r.verdict,
                     r.verdict_confidence, r.verdict_reason, r.evidence_json,
                     r.origin or None, r.content_id or None, r.place_id or None),
                )
                written += cur.rowcount or 0
            if complete:
                con.execute(
                    "UPDATE scans SET findings_recorded_at = datetime('now') "
                    "WHERE scan_id = ? AND findings_recorded_at IS NULL", (scan_id,))
        return written
    finally:
        con.close()


def _recorded_scans(con, repo_id: str, exclude: str | None = None, *,
                    before: str | None = None) -> list[str]:
    """The ids of *repo_id*'s complete scans that wrote their findings, newest started first; with *before*, only those that started earlier."""
    bound = "" if before is None else "AND started_at < ? "
    rows = con.execute(
        "SELECT scan_id FROM scans "
        "WHERE repo_id = ? AND findings_recorded_at IS NOT NULL AND scan_id != ? " + bound
        + "ORDER BY started_at DESC, rowid DESC",
        (repo_id, exclude or "", *(() if before is None else (before,)))).fetchall()
    return [r[0] for r in rows]


def recorded_scans(repo_id: str) -> list[str]:
    """The ids of *repo_id*'s complete scans that wrote their findings, newest started first."""
    con = connect()
    try:
        return _recorded_scans(con, repo_id)
    finally:
        con.close()


def baseline_scans(scan_id: str) -> list[str]:
    """The complete scans of *scan_id*'s repo that started before it, newest first; empty when there are none."""
    con = connect()
    try:
        target = con.execute(
            "SELECT repo_id, started_at FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        return [] if target is None else _recorded_scans(con, target[0], scan_id, before=target[1])
    finally:
        con.close()


def _dicts(rows) -> list[dict]:
    """Rows from :data:`_SELECT` as dicts keyed by column name, each with `reported`: whether the scan's report carried it."""
    # Only a reported finding is written with evidence; a drop is recorded with its reason as the verdict
    return [{**dict(zip(_COLUMNS, row, strict=True)), "reported": bool(row[_COLUMNS.index("evidence_json")])}
            for row in rows]


def findings_for_scan(scan_id: str) -> list[dict]:
    """Every finding *scan_id* recorded, in file and line order."""
    con = connect()
    try:
        return _dicts(con.execute(_SELECT + "WHERE f.scan_id = ? ORDER BY f.file, f.line",
                                  (scan_id,)).fetchall())
    finally:
        con.close()


__all__ = ["FindingRow", "baseline_scans", "finding_key", "findings_for_scan", "finish_scan",
           "record_findings", "recorded_scans", "start_scan", "weakness_group"]
