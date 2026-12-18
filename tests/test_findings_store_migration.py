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

"""v3 -> v5: each run instance becomes a scan its checkpoints move under; the old DB is backed up."""
from __future__ import annotations

import sqlite3
import threading

import pytest

from vvaharness.orchestrator import store
from vvaharness.orchestrator.store import _db, _schema


@pytest.fixture
def v3_db(tmp_path, monkeypatch):
    """A released v3 state DB: one repo with a checkpoint and its recorded HEAD."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    path = tmp_path / "vvaharness.db"
    con = sqlite3.connect(path)
    con.executescript(_schema._DDL_BASE)
    con.executescript("""
        INSERT INTO runs(run_id, repo_root) VALUES ('r1', '/repo');
        INSERT INTO checkpoints(run_id, step, payload, size) VALUES ('r1', 's1', x'00', 1);
        INSERT INTO checkpoints(run_id, step, payload, size)
          VALUES ('r1', 'repo_identity', x'2261626331323322', 8);
    """)
    con.execute("PRAGMA user_version = 3")
    con.commit()
    con.close()
    return path


@pytest.fixture
def v2_db(v3_db):
    """A v2 store: the v3 tables without the exploit-verification ones."""
    con = sqlite3.connect(v3_db)
    con.executescript("DROP TABLE ev_probes; DROP TABLE ev_replays;")
    con.execute("PRAGMA user_version = 2")
    con.commit()
    con.close()
    return v3_db


def _fatten(path, nbytes):
    """Add one checkpoint of *nbytes* so the store spans many pages."""
    con = sqlite3.connect(path)
    con.execute("INSERT INTO checkpoints(run_id, step, payload, size) "
                "VALUES ('r1', 'big', zeroblob(?), ?)", (nbytes, nbytes))
    con.commit()
    con.close()


def test_runs_become_repos_and_checkpoints_reference_their_scan(v3_db):
    con = store.connect()
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        repo = con.execute("SELECT repo_id, repo_root FROM repos").fetchall()
        fk = con.execute("PRAGMA foreign_key_list(checkpoints)").fetchall()
        version = con.execute("PRAGMA user_version").fetchone()[0]
    finally:
        con.close()
    assert {"repos", "scans", "findings"} <= tables
    assert "runs" not in tables
    assert repo == [("r1", "/repo")]
    assert {(row[2], row[4]) for row in fk} == {("scans", "scan_id")}
    assert version == store._SCHEMA_VERSION


def test_the_old_db_is_backed_up_before_migrating(v3_db):
    store.connect().close()
    backup = sqlite3.connect(v3_db.with_name(f"vvaharness.db.pre-v{store._SCHEMA_VERSION}.bak"))
    try:
        assert backup.execute("PRAGMA user_version").fetchone()[0] == 3
        assert backup.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
    finally:
        backup.close()


def test_a_failed_upgrade_leaves_the_v3_store_untouched(v3_db, monkeypatch):
    monkeypatch.setattr(_db, "_DDL_V4", _schema._DDL_V4 + "\nSELECT no_such_function();")
    with pytest.raises(store.StoreError):
        store.connect()
    con = sqlite3.connect(v3_db)
    try:
        assert con.execute("PRAGMA user_version").fetchone()[0] == 3
        assert con.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
        assert con.execute("SELECT COUNT(*) FROM sqlite_master WHERE name = 'repos'"
                           ).fetchone()[0] == 0
    finally:
        con.close()
    monkeypatch.setattr(_db, "_DDL_V4", _schema._DDL_V4)
    con = store.connect()
    try:
        assert con.execute("PRAGMA user_version").fetchone()[0] == store._SCHEMA_VERSION
        assert con.execute("SELECT repo_head FROM scans").fetchall() == [("abc123",)]
    finally:
        con.close()
    backup = sqlite3.connect(v3_db.with_name(f"vvaharness.db.pre-v{store._SCHEMA_VERSION}.bak"))
    try:
        assert backup.execute("PRAGMA user_version").fetchone()[0] == 3
    finally:
        backup.close()


@pytest.mark.parametrize("stamp", [2, 3])
def test_an_older_release_restamp_is_repaired(v3_db, stamp):
    store.connect().close()
    con = sqlite3.connect(v3_db)
    con.execute(f"PRAGMA user_version = {stamp}")
    con.close()
    con = store.connect()
    try:
        assert con.execute("PRAGMA user_version").fetchone()[0] == store._SCHEMA_VERSION
        assert con.execute("SELECT repo_head FROM scans").fetchall() == [("abc123",)]
        assert con.execute("SELECT COUNT(*) FROM sqlite_master WHERE name = 'runs'"
                           ).fetchone()[0] == 0
    finally:
        con.close()
    backup = sqlite3.connect(v3_db.with_name(f"vvaharness.db.pre-v{store._SCHEMA_VERSION}.bak"))
    try:
        assert backup.execute("PRAGMA user_version").fetchone()[0] == 3
    finally:
        backup.close()


def test_an_unwritable_backup_raises_store_error(v3_db, monkeypatch):
    def refuse(*_args):
        raise OSError("disk full")

    monkeypatch.setattr(_db, "_backup_before", refuse)
    with pytest.raises(store.StoreError, match="copy before the upgrade") as raised:
        store.connect()
    assert isinstance(raised.value.__cause__, OSError)
    con = sqlite3.connect(v3_db)
    try:
        assert con.execute("PRAGMA user_version").fetchone()[0] == 3
        assert con.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
    finally:
        con.close()


def test_the_copy_before_an_upgrade_is_of_the_store_being_upgraded(v3_db):
    stale = v3_db.with_name(f"vvaharness.db.pre-v{store._SCHEMA_VERSION}.bak")
    con = sqlite3.connect(stale)
    con.execute("CREATE TABLE marker (x)")
    con.commit()
    con.close()
    store.connect().close()
    con = sqlite3.connect(stale)
    try:
        names = {r[0] for r in con.execute("SELECT name FROM sqlite_master")}
        assert "runs" in names and "marker" not in names
    finally:
        con.close()


def test_a_copy_of_an_already_upgraded_store_is_not_kept(v3_db):
    store.connect().close()
    upgraded = sqlite3.connect(v3_db)
    try:
        _db._backup_before(upgraded, v3_db, store._SCHEMA_VERSION)
    finally:
        upgraded.close()
    con = sqlite3.connect(v3_db.with_name(f"vvaharness.db.pre-v{store._SCHEMA_VERSION}.bak"))
    try:
        assert con.execute("PRAGMA user_version").fetchone()[0] == 3
    finally:
        con.close()
    assert list(v3_db.parent.glob("*.part")) == []


def test_threads_of_one_process_can_back_up_at_once(v3_db):
    _fatten(v3_db, 4_000_000)
    errors = []

    def back_up():
        con = sqlite3.connect(v3_db)
        try:
            _db._backup_before(con, v3_db, 4)
        except Exception as exc:  # noqa: BLE001 — any failure must reach the assert below
            errors.append(exc)
        finally:
            con.close()

    for _ in range(3):
        threads = [threading.Thread(target=back_up) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert errors == []


def test_a_failed_upgrade_leaves_a_v2_store_untouched(v2_db, monkeypatch):
    monkeypatch.setattr(_db, "_DDL_V4", _schema._DDL_V4 + "\nSELECT no_such_function();")
    with pytest.raises(store.StoreError):
        store.connect()
    con = sqlite3.connect(v2_db)
    try:
        assert con.execute("PRAGMA user_version").fetchone()[0] == 2
        assert con.execute("SELECT COUNT(*) FROM sqlite_master WHERE name = 'ev_replays'"
                           ).fetchone()[0] == 0
    finally:
        con.close()
    monkeypatch.setattr(_db, "_DDL_V4", _schema._DDL_V4)
    con = store.connect()
    try:
        assert con.execute("PRAGMA user_version").fetchone()[0] == store._SCHEMA_VERSION
        assert con.execute("SELECT repo_head FROM scans").fetchall() == [("abc123",)]
    finally:
        con.close()


def test_repo_exists_reads_a_store_an_older_release_restamped(v3_db):
    store.connect().close()
    con = sqlite3.connect(v3_db)
    con.execute("PRAGMA user_version = 3")
    con.close()
    assert store.repo_exists("r1") is True


def test_a_stale_stamp_read_does_not_report_a_reset_version(v3_db, monkeypatch):
    store.connect().close()
    seen = []
    monkeypatch.setattr(_db.console, "write", lambda text, **_kw: seen.append(text))
    con = sqlite3.connect(v3_db)
    try:
        _db._upgrade(con, 3, v3_db)
    finally:
        con.close()
    assert seen == []


def _shape(con: sqlite3.Connection) -> dict[str, tuple]:
    """Each table's columns, foreign keys and indexes, order-free, so two schemas compare equal."""
    tables = [r[0] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")]
    return {t: (sorted(tuple(c[1:]) for c in con.execute(f"PRAGMA table_info({t})")),
                sorted(tuple(k[2:]) for k in con.execute(f"PRAGMA foreign_key_list({t})")),
                sorted(i[1] for i in con.execute(f"PRAGMA index_list({t})")))
            for t in tables}


def test_a_migrated_db_matches_a_fresh_one(v3_db, tmp_path):
    fresh = sqlite3.connect(tmp_path / "fresh.db")
    migrated = store.connect()
    try:
        fresh.executescript(_schema._DDL)
        assert _shape(migrated) == _shape(fresh)
        rebuilt = ("checkpoints", "ev_replays", "ev_probes", "findings", "threats", "threat_sites")
        sql = "SELECT name, sql FROM sqlite_master WHERE name IN ({})".format(
            ", ".join("?" * len(rebuilt)))
        assert dict(migrated.execute(sql, rebuilt)) == dict(fresh.execute(sql, rebuilt))
    finally:
        fresh.close()
        migrated.close()


def test_checkpoints_move_under_the_migrated_scan(v3_db):
    con = store.connect()
    try:
        assert con.execute("SELECT scan_id, stage FROM checkpoints").fetchall() == [
            ("migrated-r1", "s1")]
        assert con.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        con.close()


def test_a_repo_with_checkpoints_gets_a_migrated_scan(v3_db):
    con = sqlite3.connect(v3_db)
    con.executescript("""
        INSERT INTO runs(run_id, repo_root) VALUES ('r2', '/other');
        INSERT INTO checkpoints(run_id, step, payload, size) VALUES ('r2', 's9', x'00', 1);
    """)
    con.close()
    con = store.connect()
    try:
        assert con.execute("SELECT scan_id, stage FROM checkpoints WHERE scan_id != 'migrated-r1'"
                           ).fetchall() == [("migrated-r2", "s9")]
    finally:
        con.close()


@pytest.mark.parametrize("stamp", [3, 4])
def test_an_instance_keyed_store_keeps_each_instance_as_its_own_scan(v3_db, stamp):
    con = sqlite3.connect(v3_db)
    con.executescript(f"""
        CREATE TABLE keyed (run_id TEXT NOT NULL, instance_id TEXT NOT NULL DEFAULT 'legacy',
          step TEXT NOT NULL, payload BLOB NOT NULL, size INTEGER NOT NULL,
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          PRIMARY KEY (run_id, instance_id, step));
        INSERT INTO keyed(run_id, step, payload, size, created_at)
          SELECT run_id, step, payload, size, '2026-01-01 00:00:00' FROM checkpoints;
        DROP TABLE checkpoints;
        ALTER TABLE keyed RENAME TO checkpoints;
        INSERT INTO checkpoints(run_id, instance_id, step, payload, size, created_at)
          VALUES ('r1', 'legacy', 's4', x'00', 1, '2026-01-01 00:00:00'),
                 ('r1', 'i1', 's4', x'01', 1, '2026-02-01 00:00:00');
        CREATE TABLE run_instances (run_id TEXT NOT NULL, instance_id TEXT NOT NULL,
          started_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL DEFAULT 'running',
          PRIMARY KEY (run_id, instance_id));
        INSERT INTO run_instances(run_id, instance_id, started_at, status)
          VALUES ('r1', 'i1', '2026-02-01 00:00:00', 'completed');
        PRAGMA user_version = {stamp};
    """)
    con.close()
    con = store.connect()
    try:
        rows = con.execute("SELECT scan_id, stage FROM checkpoints ORDER BY 1, 2").fetchall()
        heads = con.execute("SELECT scan_id, repo_head FROM scans ORDER BY 1").fetchall()
        assert con.execute("PRAGMA user_version").fetchone()[0] == store._SCHEMA_VERSION
    finally:
        con.close()
    assert rows == [("migrated-r1", "s1"), ("migrated-r1", "s4"), ("migrated-r1-i1", "s4")]
    assert heads == [("migrated-r1", "abc123"), ("migrated-r1-i1", None)]
    assert store.latest_scan("r1", with_checkpoints=True) == "migrated-r1-i1"


@pytest.mark.parametrize("column, value", [("verdict", "MAYBE"), ("severity", "High"),
                                           ("category", "sink"), ("vuln_class", "sqli")])
def test_the_findings_checks_refuse_a_value_the_code_never_writes(tmp_path, monkeypatch,
                                                                  column, value):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "fresh"))
    scan = store.start_scan("r")
    con = store.connect()
    try:
        with pytest.raises(sqlite3.IntegrityError):
            con.execute(f"INSERT INTO findings(scan_id, repo_id, finding_key, weakness_group, file, "
                        f"line, title, {column}) VALUES (?, 'r', 'k', 'g', 'f', 1, 't', ?)",
                        (scan, value))
    finally:
        con.close()


def test_the_migration_hands_back_the_pages_its_table_rebuilds_freed(v3_db):
    _fatten(v3_db, 400_000)
    con = store.connect()
    try:
        assert con.execute("PRAGMA freelist_count").fetchone()[0] == 0
    finally:
        con.close()


def test_two_openers_upgrading_one_v5_store_do_not_raise(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    store.connect().close()
    con = sqlite3.connect(tmp_path / "vvaharness.db")
    for column, _ddl in _schema._THREAT_V6_COLUMNS:
        con.execute(f"ALTER TABLE threats DROP COLUMN {column}")
    con.execute("PRAGMA user_version = 5")
    con.commit()
    con.close()
    take_backup, racing = _db._take_backup, []

    def backup_then_race(con, path):
        bak = take_backup(con, path)
        if not racing:
            racing.append(True)
            store.connect().close()
        return bak

    monkeypatch.setattr(_db, "_take_backup", backup_then_race)
    con = store.connect()
    try:
        assert con.execute("PRAGMA user_version").fetchone()[0] == store._SCHEMA_VERSION
        assert "cwe" in {c[1] for c in con.execute("PRAGMA table_info(threats)")}
    finally:
        con.close()


def _drop_content_id_columns(path, stamp: int) -> None:
    """Turn a fresh store at *path* into one of stamp *stamp* whose findings table predates the content ids, with one row."""
    con = sqlite3.connect(path)
    try:
        con.execute("INSERT INTO repos(repo_id, repo_root) VALUES ('r', '/w')")
        con.execute("INSERT INTO scans(scan_id, repo_id) VALUES ('s', 'r')")
        con.execute("INSERT INTO findings(scan_id, repo_id, finding_key, weakness_group, file, line, "
                    "title) VALUES ('s', 'r', 'a.py:3:sqli', 'g', 'a.py', 3, 't')")
        con.execute("DROP TABLE candidates")
        for column, _ddl in _schema._FINDINGS_V7_COLUMNS:
            con.execute(f"ALTER TABLE findings DROP COLUMN {column}")
        if stamp < 6:
            for column, _ddl in _schema._THREAT_V6_COLUMNS:
                con.execute(f"ALTER TABLE threats DROP COLUMN {column}")
        con.execute(f"PRAGMA user_version = {stamp}")
        con.commit()
    finally:
        con.close()


@pytest.fixture
def v6_db(tmp_path, monkeypatch):
    """A version 6 store: the current tables, and a findings table without the content-id columns."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    store.connect().close()
    path = tmp_path / "vvaharness.db"
    _drop_content_id_columns(path, 6)
    return path


def _findings_columns(con: sqlite3.Connection) -> set[str]:
    return {c[1] for c in con.execute("PRAGMA table_info(findings)")}


def test_a_v6_store_gets_the_content_id_columns_and_keeps_its_rows(v6_db, tmp_path):
    con = store.connect()
    fresh = sqlite3.connect(tmp_path / "fresh.db")
    try:
        fresh.executescript(_schema._DDL)
        assert con.execute("PRAGMA user_version").fetchone()[0] == store._SCHEMA_VERSION == 7
        assert {"content_id", "place_id"} <= _findings_columns(con)
        assert con.execute("SELECT file, line, content_id, place_id FROM findings").fetchall() == [
            ("a.py", 3, None, None)]
        assert _shape(con) == _shape(fresh)
    finally:
        fresh.close()
        con.close()
    backup = sqlite3.connect(v6_db.with_name("vvaharness.db.pre-v7.bak"))
    try:
        assert backup.execute("PRAGMA user_version").fetchone()[0] == 6
        assert "content_id" not in _findings_columns(backup)
    finally:
        backup.close()


def test_a_v6_store_gets_the_candidates_table_inside_its_upgrade(v6_db, monkeypatch):
    def no_open_time_add(_con, _path):
        raise AssertionError("the upgrade left the candidates table to the open-time add")

    monkeypatch.setattr(_db, "_add_candidates", no_open_time_add)
    con = store.connect()
    try:
        assert con.execute("PRAGMA user_version").fetchone()[0] == store._SCHEMA_VERSION
        assert "candidates" in _db._table_names(con)
    finally:
        con.close()


def test_a_second_open_of_an_upgraded_store_changes_nothing(v6_db):
    store.connect().close()
    bak = v6_db.with_name("vvaharness.db.pre-v7.bak")
    before = (bak.stat().st_mtime_ns, v6_db.read_bytes())
    con = store.connect()
    try:
        assert _db._column_steps(con) == ""
    finally:
        con.close()
    assert (bak.stat().st_mtime_ns, v6_db.read_bytes()) == before


def test_an_unstamped_store_with_older_tables_gets_the_columns(v6_db):
    con = sqlite3.connect(v6_db)
    con.execute("PRAGMA user_version = 0")
    con.commit()
    con.close()
    con = store.connect()
    try:
        assert con.execute("PRAGMA user_version").fetchone()[0] == store._SCHEMA_VERSION
        assert {"content_id", "place_id"} <= _findings_columns(con)
        assert con.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1
    finally:
        con.close()


def test_a_v5_store_gets_the_threats_and_the_findings_columns(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    store.connect().close()
    _drop_content_id_columns(tmp_path / "vvaharness.db", 5)
    con = store.connect()
    try:
        assert con.execute("PRAGMA user_version").fetchone()[0] == store._SCHEMA_VERSION
        assert "cwe" in {c[1] for c in con.execute("PRAGMA table_info(threats)")}
        assert {"content_id", "place_id"} <= _findings_columns(con)
    finally:
        con.close()


def test_a_failed_upgrade_leaves_the_v6_store_untouched_and_the_next_open_completes_it(
        v6_db, monkeypatch):
    real = _db._column_steps
    monkeypatch.setattr(_db, "_column_steps",
                        lambda con: real(con) and real(con) + "\nSELECT no_such_function();")
    with pytest.raises(store.StoreError):
        store.connect()
    con = sqlite3.connect(v6_db)
    try:
        assert con.execute("PRAGMA user_version").fetchone()[0] == 6
        assert "content_id" not in _findings_columns(con)
        assert con.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1
    finally:
        con.close()
    monkeypatch.setattr(_db, "_column_steps", real)
    con = store.connect()
    try:
        assert con.execute("PRAGMA user_version").fetchone()[0] == store._SCHEMA_VERSION
        assert {"content_id", "place_id"} <= _findings_columns(con)
    finally:
        con.close()


def test_a_v7_store_without_the_candidates_table_gets_it_and_keeps_its_rows(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    store.start_scan("r1")
    con = store.connect()
    con.execute("DROP TABLE candidates")
    con.commit()
    con.close()
    con = store.connect()
    try:
        assert con.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 1
        assert con.execute("SELECT COUNT(*) FROM candidates").fetchone()[0] == 0
        assert con.execute("PRAGMA user_version").fetchone()[0] == store._SCHEMA_VERSION == 7
    finally:
        con.close()
    assert not list(tmp_path.rglob("*.bak"))
