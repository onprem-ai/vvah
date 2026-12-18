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
"""Per-scan persistence of S2's threat model; purely additive, S3 still reads the checkpoint."""
from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Collection
from itertools import takewhile
from typing import cast

from vvaharness.models.scan.surface import EntryPoint, Sink
from vvaharness.models.scan.threat import Threat
from vvaharness.orchestrator.identity import anchor_of, threat_identity
from vvaharness.orchestrator.store._db import connect
from vvaharness.orchestrator.store._schema import SITE_CATEGORIES
from vvaharness.util import logs
from vvaharness.util.counters import COUNTERS

log = logs.get_logger(__name__)

_RESOLVED_SITE = ("CASE WHEN EXISTS (SELECT 1 FROM threat_sites ts WHERE ts.threat_id = threats.threat_id "
                  "AND ts.site_key = threats.site_key) THEN site_key ELSE '' END")


def _resolved_sites(threat: Threat, sinks: Collection[Sink],
                    entry_points: Collection[EntryPoint]) -> list[tuple[str, str]]:
    """[(site_key, kind)] for citations that match a real known sink or entry point; others are dropped and counted."""
    by_sink = {(s.file, s.line): s for s in sinks}
    by_ep = {(e.file, e.function.strip().casefold()): e for e in entry_points}
    out: list[tuple[str, str]] = []
    for file, line in threat.related_sinks:
        s = by_sink.get((file, line))
        if s is not None:
            out.append((s.site_key(), "sink"))
        else:
            COUNTERS.bump("s2_threat_sink_ref_invented")
    for file, func in threat.related_entry_points:
        e = by_ep.get((file, func.strip().casefold()))
        if e is not None:
            out.append((e.site_key(), "entry_point"))
    return out


def _best_site(resolved: list[tuple[str, str]]) -> str:
    """The sink key, else the entry-point key, with the least (anchor, key); "" when nothing resolved."""
    for kind in ("sink", "entry_point"):
        keys = [key for key, k in resolved if k == kind]
        if keys:
            return min(keys, key=lambda key: (anchor_of(key), key))
    return ""


def threat_site_key(threat: Threat, sinks: Collection[Sink],
                    entry_points: Collection[EntryPoint]) -> str:
    """The threat's own resolved site key, the same on every run for the same citations; "" when none resolved."""
    return _best_site(_resolved_sites(threat, sinks, entry_points))


def _next_ref(con: sqlite3.Connection, scan_id: str, prefix: str) -> str:
    """*prefix* plus one more than the highest number any ref of *scan_id* with that prefix carries."""
    refs = (r[0] for r in con.execute("SELECT threat_ref FROM threats WHERE scan_id = ?", (scan_id,)))
    taken = [int(m.group(1)) for m in (re.fullmatch(re.escape(prefix) + r"(\d+)", r) for r in refs) if m]
    return f"{prefix}{max(taken, default=0) + 1}"


def _insert(con: sqlite3.Connection, scan_id: str, ref: str, t: Threat, site_key: str,
            resolved: list[tuple[str, str]]) -> bool:
    """Insert *t* under *ref* with its resolved sites; False when *ref* is already taken in *scan_id*."""
    cur = con.execute(
        "INSERT INTO threats"
        "(scan_id, threat_ref, site_key, title, stride_type, impact, evidence, "
        " controls, enables, cwe, surface, surface_files, asset, actor, "
        " likelihood, category, related_sinks, related_entry_points) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(scan_id, threat_ref) DO NOTHING",
        (scan_id, ref, site_key, t.threat, t.stride_type,
         t.impact, t.evidence, t.controls, json.dumps(list(t.enables)),
         t.cwe, t.surface, json.dumps(t.surface_files), t.asset, t.actor,
         t.likelihood, t.category if t.category in SITE_CATEGORIES else None,
         json.dumps([list(p) for p in t.related_sinks]),
         json.dumps([list(p) for p in t.related_entry_points])),
    )
    if cur.rowcount == 0:
        return False
    _write_sites(con, cast(int, cur.lastrowid), resolved)
    return True


def _write_sites(con: sqlite3.Connection, threat_id: int, resolved: list[tuple[str, str]]) -> None:
    con.executemany("INSERT INTO threat_sites (threat_id, site_key, kind) VALUES (?, ?, ?)",
                    [(threat_id, key, kind) for key, kind in resolved])


def _refresh(con: sqlite3.Connection, threat_id: int, t: Threat, site_key: str,
             resolved: list[tuple[str, str]]) -> None:
    """Bring the mutable columns and site citations of a stored threat up to *t*."""
    con.execute(
        "UPDATE threats SET surface_files = ?, related_sinks = ?, related_entry_points = ?, "
        "controls = ?, evidence = ?, enables = ?, asset = ?, likelihood = ?, site_key = ? "
        "WHERE threat_id = ?",
        (json.dumps(t.surface_files), json.dumps([list(p) for p in t.related_sinks]),
         json.dumps([list(p) for p in t.related_entry_points]), t.controls, t.evidence,
         json.dumps(list(t.enables)), t.asset, t.likelihood, site_key, threat_id))
    con.execute("DELETE FROM threat_sites WHERE threat_id = ?", (threat_id,))
    _write_sites(con, threat_id, resolved)


def _save_one(con: sqlite3.Connection, scan_id: str, t: Threat, sinks: Collection[Sink],
              entry_points: Collection[EntryPoint]) -> str:
    """Store *t* and return its ref: *t.id* (or the next free ref) unless a different threat holds it."""
    resolved = _resolved_sites(t, sinks, entry_points)
    best = _best_site(resolved)
    site_key = best or f"{t.asset.strip().casefold()}:{t.stride_type}"
    ref = t.id or _next_ref(con, scan_id, "T")
    if _insert(con, scan_id, ref, t, site_key, resolved):
        return ref
    threat_id, title, cwe, stride_type, actor, stored_site = con.execute(
        f"SELECT threat_id, title, cwe, stride_type, actor, {_RESOLVED_SITE} FROM threats "
        "WHERE scan_id = ? AND threat_ref = ?", (scan_id, ref)).fetchone()
    stored = Threat.model_construct(cwe=cwe, stride_type=stride_type, actor=actor, site_key=stored_site)
    if title == t.threat and threat_identity(t.model_copy(update={"site_key": best})) == threat_identity(stored):
        _refresh(con, threat_id, t, site_key, resolved)
        return ref
    new_ref = _next_ref(con, scan_id, "".join(takewhile(str.isalpha, ref)) or "T")
    _insert(con, scan_id, new_ref, t, site_key, resolved)
    log.warning("threat_ref_reassigned", scan_id=scan_id, old_ref=ref, new_ref=new_ref)
    return new_ref


def save_threats(scan_id: str, threats: list[Threat],
                 entry_points: Collection[EntryPoint] = (),
                 sinks: Collection[Sink] = ()) -> list[str]:
    """Store each threat under *scan_id* with its site citations and return the refs, in input order."""
    if not threats:
        return []
    con = connect()
    try:
        with con:
            con.execute("BEGIN IMMEDIATE")
            return [_save_one(con, scan_id, t, sinks, entry_points) for t in threats]
    finally:
        con.close()


_THREAT_ROW_COLUMNS = ("threat_ref", "site_key", "title", "cwe", "actor", "surface", "asset", "impact",
                       "likelihood", "stride_type", "category", "surface_files",
                       "related_sinks", "related_entry_points")
#: JSON-encoded columns in _THREAT_ROW_COLUMNS, decoded by threats_for_scan.
_THREAT_JSON_COLUMNS = ("surface_files", "related_sinks", "related_entry_points")


def threats_for_scan(scan_id: str) -> list[dict]:
    """Every threat row for *scan_id* (any scan, not just the latest), as plain dicts, `site_key` empty unless it resolved to a known site."""
    select = ", ".join(f"{_RESOLVED_SITE} AS site_key" if c == "site_key" else c for c in _THREAT_ROW_COLUMNS)
    con = connect()
    try:
        rows = con.execute(f"SELECT {select} FROM threats WHERE scan_id = ?", (scan_id,)).fetchall()
        out = [dict(zip(_THREAT_ROW_COLUMNS, row, strict=True)) for row in rows]
        for row in out:
            for col in _THREAT_JSON_COLUMNS:
                row[col] = json.loads(row[col] or "[]")
        return out
    finally:
        con.close()


def load_threats(scan_id: str) -> list[Threat]:
    """Every threat recorded for *scan_id*, reconstructed from its own row -- no LLM reply involved."""
    con = connect()
    try:
        rows = con.execute(
            "SELECT threat_ref, title, cwe, actor, surface, surface_files, asset, impact, "
            "likelihood, controls, evidence, enables, stride_type, related_sinks, "
            f"related_entry_points, category, {_RESOLVED_SITE} "
            "FROM threats WHERE scan_id = ? ORDER BY threat_id",
            (scan_id,),
        ).fetchall()
    finally:
        con.close()
    return [
        Threat(
            id=ref, threat=title, cwe=cwe or "", actor=actor, surface=surface or "",
            surface_files=json.loads(surface_files or "[]"), asset=asset or "", impact=impact,
            likelihood=likelihood, controls=controls or "", evidence=evidence or "",
            enables=tuple(json.loads(enables or "[]")), stride_type=stride_type,
            related_sinks=tuple(tuple(p) for p in json.loads(related_sinks or "[]")),
            related_entry_points=tuple(tuple(p) for p in json.loads(related_entry_points or "[]")),
            category=category or "", site_key=site_key or "",
        )
        for (ref, title, cwe, actor, surface, surface_files, asset, impact, likelihood,
             controls, evidence, enables, stride_type, related_sinks, related_entry_points,
             category, site_key) in rows
    ]
