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
"""Exploit-verification replay bundles and probe logs, per scan."""
from __future__ import annotations

import sqlite3
from contextlib import closing

from vvaharness.orchestrator.store._db import _REPLAY_MAX_BYTES, connect, ensure_scan
from vvaharness.util import logs
from vvaharness.util.events import Event

log = logs.get_logger(__name__)


def save_replays(scan_id: str, items: list[tuple[str, bytes]]) -> int:
    """Store this scan's exploit-verification replay bundles; earlier scans keep their own."""
    con = connect()
    written = 0
    try:
        with con:
            ensure_scan(con, scan_id)
            for key, blob in items:
                if len(blob) > _REPLAY_MAX_BYTES:
                    log.warning(Event.REPLAY_TOO_LARGE, key=key[:12], size=len(blob),
                                cap=_REPLAY_MAX_BYTES)
                    continue
                con.execute(
                    "INSERT OR REPLACE INTO ev_replays(scan_id, replay_key, payload, size) "
                    "VALUES (?, ?, ?, ?)", (scan_id, key, blob, len(blob)))
                written += 1
    finally:
        con.close()
    return written


def prune_replays(scan_id: str, keep_keys) -> int:
    """Drop this scan's replay bundles whose ``replay_key`` is not in ``keep_keys``."""
    # save_replays runs end of S6, BEFORE S7 dedup; call only post-dedup, so empty keep_keys clears
    keep = set(keep_keys or ())
    stale: list[str] = []
    con = connect()
    try:
        with con:
            rows = con.execute("SELECT replay_key FROM ev_replays WHERE scan_id = ?",
                               (scan_id,)).fetchall()
            stale = [r[0] for r in rows if r[0] not in keep]
            con.executemany("DELETE FROM ev_replays WHERE scan_id = ? AND replay_key = ?",
                            [(scan_id, key) for key in stale])
    finally:
        con.close()
    return len(stale)


_LATEST_REPLAY_SCAN = (
    "SELECT e.scan_id FROM ev_replays e JOIN scans s ON s.scan_id = e.scan_id"
    " WHERE s.repo_id = ? ORDER BY s.started_at DESC, s.rowid DESC LIMIT 1"
)

_SCAN_REPLAYS = ("SELECT replay_key, payload, size FROM ev_replays WHERE scan_id = ?"
                 " ORDER BY created_at, replay_key")

_LATEST_REPLAYS = (
    "SELECT replay_key, payload, size FROM ev_replays WHERE scan_id = ("
    + _LATEST_REPLAY_SCAN + ") ORDER BY created_at, replay_key"
)


def latest_replay_scan(repo_id: str) -> str | None:
    """The newest scan of *repo_id* that stored replay bundles, the one :func:`load_replays` reads."""
    with closing(connect()) as con:
        row = con.execute(_LATEST_REPLAY_SCAN, (repo_id,)).fetchone()
    return row[0] if row else None


def load_replays(repo_id: str, scan_id: str | None = None) -> list[tuple[str, bytes]]:
    """The replay bundles of *scan_id*, else of *repo_id*'s newest scan that stored any, as ``[(replay_key, payload_bytes), …]``, oldest first."""
    con = connect()
    try:
        rows = (con.execute(_SCAN_REPLAYS, (scan_id,)) if scan_id
                else con.execute(_LATEST_REPLAYS, (repo_id,))).fetchall()
    finally:
        con.close()
    out: list[tuple[str, bytes]] = []
    for key, payload, _size in rows:
        # The payload's own length, not the stored `size`, which a direct INSERT sets independently
        if len(payload or b"") > _REPLAY_MAX_BYTES:
            log.warning(Event.REPLAY_STORED_TOO_LARGE, key=key[:12], cap=_REPLAY_MAX_BYTES)
            continue
        out.append((key, payload))
    return out


#: ``ev_probes`` columns in insert order; omitted -> NULL, extra -> ignored (caller is not trusted)
_EV_PROBE_COLS = (
    "replay_key", "finding_title", "file", "line_start", "line_end", "cwe", "vuln_class",
    "ev_class", "ev_subtype", "ev_verdict", "endpoint_method", "endpoint_path",
    "payload_label", "injection_point", "req_method", "req_url", "req_query", "req_body",
    "authed", "auth_applied", "resp_status", "resp_ms", "resp_snippet")


def save_ev_probes(scan_id: str, rows: list[dict]) -> int:
    """Store this scan's exploit-verification probe log."""
    # Call ONLY when EV ran; router._probe_rows redacts, auth_applied has no token
    cols = ", ".join(_EV_PROBE_COLS)
    ph = ", ".join("?" for _ in _EV_PROBE_COLS)
    con = connect()
    try:
        with con:
            ensure_scan(con, scan_id)
            con.executemany(
                f"INSERT INTO ev_probes(scan_id, {cols}) VALUES (?, {ph})",
                [(scan_id, *(r.get(c) for c in _EV_PROBE_COLS)) for r in rows])
    finally:
        con.close()
    return len(rows)


def load_ev_probes(scan_id: str) -> list[dict]:
    """Every stored probe for *scan_id* as column dicts, in insertion order."""
    con = connect()
    try:
        con.row_factory = sqlite3.Row
        cur = con.execute(
            f"SELECT id, scan_id, {', '.join(_EV_PROBE_COLS)}, created_at "
            f"FROM ev_probes WHERE scan_id = ? ORDER BY id", (scan_id,))
        return [dict(row) for row in cur.fetchall()]
    finally:
        con.close()
