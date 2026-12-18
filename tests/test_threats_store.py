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

"""The threats store: per-scan persistence of S2's threat model."""
from __future__ import annotations

import json

import pytest

from vvaharness.models.scan.surface import EntryPoint, Sink
from vvaharness.models.scan.threat import Threat
from vvaharness.orchestrator import store
from vvaharness.util.counters import COUNTERS

RID = "testrun"


@pytest.fixture(autouse=True)
def _state_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    yield tmp_path


def _threat(**kw) -> Threat:
    base = {
        "id": "T1", "threat": "SSRF via webhook URL", "actor": "remote_auth",
        "surface": "POST /webhooks", "surface_files": ["app.py"],
        "asset": "internal network", "impact": "high", "likelihood": "possible",
    }
    base.update(kw)
    return Threat(**base)


def test_save_threats_inserts_one_row_per_threat():
    scan_id = store.start_scan(RID)
    store.save_threats(scan_id, [_threat(id="T1"), _threat(id="T2")])
    con = store.connect()
    try:
        rows = con.execute("SELECT threat_ref FROM threats WHERE scan_id = ?",
                           (scan_id,)).fetchall()
    finally:
        con.close()
    assert sorted(r[0] for r in rows) == ["T1", "T2"]


def test_save_threats_round_trips_enables_through_json():
    scan_id = store.start_scan(RID)
    store.save_threats(scan_id, [_threat(id="T1", enables=("T2",))])
    con = store.connect()
    try:
        row = con.execute("SELECT enables FROM threats WHERE scan_id = ? AND threat_ref = 'T1'",
                          (scan_id,)).fetchone()
    finally:
        con.close()
    assert json.loads(row[0]) == ["T2"]


def test_save_threats_falls_back_to_the_asset_with_no_citation():
    scan_id = store.start_scan(RID)
    store.save_threats(scan_id, [_threat(asset="internal network", stride_type="tampering")])
    con = store.connect()
    try:
        row = con.execute("SELECT site_key FROM threats WHERE scan_id = ?",
                          (scan_id,)).fetchone()
    finally:
        con.close()
    assert row == ("internal network:tampering",)


def test_save_threats_resolves_entry_point_citation_and_writes_threat_sites():
    scan_id = store.start_scan(RID)
    ep = EntryPoint(file="app.py", function="handle_webhook", kind="network", line=12)
    store.save_threats(scan_id, [_threat(related_entry_points=(("app.py", "handle_webhook"),))],
                       entry_points=[ep])
    con = store.connect()
    try:
        row = con.execute("SELECT threat_id, site_key FROM threats "
                          "WHERE scan_id = ?", (scan_id,)).fetchone()
        sites = con.execute("SELECT site_key, kind FROM threat_sites WHERE threat_id = ?",
                            (row[0],)).fetchall()
    finally:
        con.close()
    assert row[1] == ep.site_key()
    assert sites == [(ep.site_key(), "entry_point")]


def test_save_threats_resolves_sink_citation_preferred_over_entry_point():
    scan_id = store.start_scan(RID)
    sink = Sink(file="app.py", line=42, function="subprocess.run")
    ep = EntryPoint(file="app.py", function="handle_webhook", kind="network", line=12)
    store.save_threats(
        scan_id,
        [_threat(related_sinks=(("app.py", 42),), related_entry_points=(("app.py", "handle_webhook"),))],
        entry_points=[ep], sinks=[sink],
    )
    con = store.connect()
    try:
        row = con.execute("SELECT threat_id, site_key FROM threats "
                          "WHERE scan_id = ?", (scan_id,)).fetchone()
        sites = {s for s in con.execute(
            "SELECT site_key, kind FROM threat_sites WHERE threat_id = ?", (row[0],))}
    finally:
        con.close()
    assert row[1] == sink.site_key()  # sink wins the single primary key
    assert sites == {(sink.site_key(), "sink"), (ep.site_key(), "entry_point")}  # both still linked


def test_save_threats_drops_an_invented_citation_without_fabricating_a_key():
    scan_id = store.start_scan(RID)
    before = COUNTERS.get("s2_threat_sink_ref_invented")
    store.save_threats(scan_id, [_threat(related_sinks=(("nope.py", 999),))], sinks=[])
    con = store.connect()
    try:
        row = con.execute("SELECT site_key FROM threats WHERE scan_id = ?",
                          (scan_id,)).fetchone()
        n_sites = con.execute("SELECT COUNT(*) FROM threat_sites").fetchone()[0]
    finally:
        con.close()
    assert COUNTERS.get("s2_threat_sink_ref_invented") == before + 1
    assert n_sites == 0
    assert row[0].startswith("internal network:")  # fell through to the guaranteed fallback, never NULL


def _stored(scan_id):
    con = store.connect()
    try:
        return con.execute("SELECT threat_ref, title, surface_files FROM threats "
                           "WHERE scan_id = ? ORDER BY threat_id", (scan_id,)).fetchall()
    finally:
        con.close()


def test_two_different_threats_under_one_ref_are_both_stored():
    scan_id = store.start_scan(RID)
    first = store.save_threats(scan_id, [_threat(id="RT1", threat="SSRF via webhook URL")])
    second = store.save_threats(scan_id, [_threat(id="RT1", threat="Open redirect on login")])
    assert [(r[0], r[1]) for r in _stored(scan_id)] == [
        ("RT1", "SSRF via webhook URL"), ("RT2", "Open redirect on login")]
    assert (first, second) == (["RT1"], ["RT2"])


def test_the_same_threat_saved_twice_is_stored_once_and_refreshed():
    scan_id = store.start_scan(RID)
    store.save_threats(scan_id, [_threat(id="T1", surface_files=["app.py"])])
    refs = store.save_threats(scan_id, [_threat(id="T1", surface_files=["app.py", "b.py"])])
    assert [(r[0], json.loads(r[2])) for r in _stored(scan_id)] == [("T1", ["app.py", "b.py"])]
    assert refs == ["T1"]


def test_save_threats_is_a_noop_for_an_empty_list():
    scan_id = store.start_scan(RID)
    store.save_threats(scan_id, [])
    con = store.connect()
    try:
        n = con.execute("SELECT COUNT(*) FROM threats WHERE scan_id = ?",
                        (scan_id,)).fetchone()[0]
    finally:
        con.close()
    assert n == 0


def test_threats_for_scan_blanks_a_fallback_site_key_and_keeps_a_resolved_one():
    scan_id = store.start_scan(RID)
    sink = Sink(file="app.py", line=3, function="execute")
    store.save_threats(scan_id, [_threat(id="T1", related_sinks=(("app.py", 3),)), _threat(id="T2")],
                       sinks=[sink])
    con = store.connect()
    try:
        stored = dict(con.execute("SELECT threat_ref, site_key FROM threats WHERE scan_id = ?",
                                  (scan_id,)).fetchall())
    finally:
        con.close()
    assert stored["T2"]
    assert {r["threat_ref"]: r["site_key"] for r in store.threats_for_scan(scan_id)} == {
        "T1": "app.py:3:execute", "T2": ""}
