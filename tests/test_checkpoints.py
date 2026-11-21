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

"""Unit tests for vvaharness.orchestrator.checkpoints — SQLite-backed
checkpoint I/O. Every legitimate per-step payload must round-trip (no
--resume regression), and a hostile or malformed payload must degrade to
"re-run the step" rather than crash or be trusted.
"""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from vvaharness.models import (
    ContextPackage,
    DroppedFinding,
    EntryPoint,
    FinalReport,
    Finding,
    RankedFinding,
    Severity,
    Sink,
    TaskManifest,
    ThreatModel,
)
from vvaharness.orchestrator import checkpoints as ck
from vvaharness.orchestrator import entry as _entry
from vvaharness.orchestrator import store
from vvaharness.pipeline.stages.s0_seed import SeedPackage

RID = "testrun"


@pytest.fixture(autouse=True)
def _state_dir(tmp_path, monkeypatch):
    """Every test gets a fresh, isolated state DB under tmp_path.

    ``prune_stale_steps`` remembers what it has already pruned for the life of the process, so
    that memory is cleared too — otherwise the second test to prune a run would silently no-op.
    """
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    # A scan-driving test earlier in the process may have pinned a real instance; these
    # tests' raw-INSERT rows land on 'legacy', so unqualified reads must default there.
    monkeypatch.setattr(store, "_CURRENT_INSTANCE", None)
    ck._PRUNED.clear()
    yield tmp_path
    ck._PRUNED.clear()


def _raw_insert(run_id: str, step: str, payload: bytes) -> None:
    """Bypass save_ckpt's serialisation to plant arbitrary bytes — used by
    the malformed/tampered tests."""
    con = store.connect()
    with con:
        con.execute("INSERT OR IGNORE INTO runs(run_id, repo_root) "
                    "VALUES (?, '')", (run_id,))
        con.execute("INSERT OR REPLACE INTO checkpoints"
                    "(run_id, step, payload, size) VALUES (?, ?, ?, ?)",
                    (run_id, step, payload, len(payload)))
    con.close()


def _finding() -> Finding:
    return Finding(chunk_id="c1", file="a.py", line_start=1, line_end=2,
                   vuln_class="other", title="t", description="d",
                   code_snippet="x=1")


def _dropped() -> DroppedFinding:
    return DroppedFinding(file="a.py", line=1, vuln_class="other",
                           title="t", chunk_id="c1", reason="DUPLICATE")


@pytest.mark.parametrize("step,obj", [
    ("s1", ContextPackage(repo_root="/r", language="python",
                          all_files=["a.py"], notes="n")),
    ("s2", ThreatModel(system_context="sc", open_questions=["q"])),
    ("s3", TaskManifest(units=[])),
    ("s4", {"findings": [_finding()], "outcomes": {"c1": "ok"}}),
    ("s5", {"findings": [_finding()], "pre_dropped": [_dropped()]}),
    ("s6", {"verified": [_finding()], "dropped": [_dropped()]}),
    ("s7", ([_dropped()], [_finding()], [_dropped()], [_finding()],
            [_dropped()])),
    # 6-tuple: current shape, trailing int is the post-s5 finding count the
    # ledger balance check and the redefined raw_findings_count need on a
    # --resume. The 5-tuple case right above stays in the Union too — a
    # checkpoint from the prior build must still round-trip for real.
    ("s7", ([_dropped()], [_finding()], [_dropped()], [_finding()],
            [_dropped()], 3)),
    ("s8", FinalReport(repo_root="/r", summary="s", raw_findings_count=1,
                       chains=[],
                       findings=[RankedFinding(finding=_finding(),
                                               severity=Severity.LOW,
                                               exploitability_notes="e")])),
    ("s9", "/out/report.sarif"),
    # Not a stage: the post-S9 ingest-upload marker scan.py saves. Unregistered,
    # it would make every successful upload crash the scan with KeyError.
    ("ingest", True),
])
def test_checkpoint_roundtrips_legit_payloads(tmp_path, step, obj):
    ck.save_ckpt(tmp_path, RID, step, obj)
    # Stored payload is JSON.
    con = store.connect()
    raw = con.execute("SELECT payload FROM checkpoints WHERE run_id=? "
                      "AND step=?", (RID, step)).fetchone()[0]
    con.close()
    json.loads(raw)
    got = ck.load_ckpt(tmp_path, RID, step)
    assert got is not None and type(got) is type(obj)
    assert got == obj


def _populated_seed() -> SeedPackage:
    """A SeedPackage with every field filled — the s0 checkpoint's real
    payload."""
    return SeedPackage(
        entry_points=[EntryPoint(file="ctrl.py", function="handle",
                                 kind="network", reachable_from_unauth=True)],
        unsafe_sinks=[Sink(file="dao.py", line=40, function="raw_query")],
        taint_paths=[["ctrl.py:10", "dao.py:40"]],
        languages=["python"],
        all_files=["ctrl.py", "dao.py"],
    )


def test_s0_seedpackage_roundtrips_populated(tmp_path):
    """A *populated* SeedPackage must survive the s0 checkpoint round-trip so
    ``--resume`` can skip Step 0."""
    seed = _populated_seed()
    ck.save_ckpt(tmp_path, RID, "s0", seed)
    got = ck.load_ckpt(tmp_path, RID, "s0")
    assert got is not None and type(got) is SeedPackage
    assert got == seed


def test_s3_taskmanifest_threats_without_unit_survives_the_resume_roundtrip(
    tmp_path,
):
    """manifest.threats_without_unit must survive the s3 checkpoint
    round-trip: util.metrics.build() reads it (not a COUNTERS snapshot,
    which resets on --resume) on every scan.py path, including a --resume
    past s3 where s3_decompose.run never executes again."""
    manifest = TaskManifest(units=[], threats_without_unit=["T2", "T3"])
    ck.save_ckpt(tmp_path, RID, "s3", manifest)
    got = ck.load_ckpt(tmp_path, RID, "s3")
    assert got is not None and type(got) is TaskManifest
    assert got.threats_without_unit == ["T2", "T3"]
    assert got == manifest


# ── stage provenance envelope ────────────────────────────────────────────────

def test_stage_provenance_roundtrips(tmp_path):
    """save_stage_provenance/load_stage_provenance round-trip through the
    SAME save_ckpt/load_ckpt serde as every other checkpoint (no parallel
    storage mechanism) under the step's ``<step>_prov`` sibling row."""
    ck.save_stage_provenance(
        tmp_path, RID, "s2", model="claude-opus-4-7", via="deepagents",
        config_sha256="deadbeef" * 8,
        tokens={"prompt": 100, "completion": 40, "cache_read": 0,
                "cache_write": 0, "calls": 1})
    got = ck.load_stage_provenance(tmp_path, RID, "s2")
    assert got == {
        "model": "claude-opus-4-7", "via": "deepagents",
        "config_sha256": "deadbeef" * 8,
        "tokens": {"prompt": 100, "completion": 40, "cache_read": 0,
                   "cache_write": 0, "calls": 1},
    }
    # The stage's own "s2" row is untouched by its provenance sibling.
    assert ck.load_ckpt(tmp_path, RID, "s2") is None


def test_stage_provenance_absent_for_a_never_saved_step():
    """A step with no provenance row (never saved, or a legacy checkpoint
    written before provenance envelopes existed) loads as None — the caller's cue to fall back to
    the current role_models/TOKENS-based attribution, never an error."""
    assert ck.load_stage_provenance(None, RID, "s2") is None


def test_stage_provenance_step_naming_does_not_collide_with_dynamic_prefixes():
    """``<step>_prov`` must resolve through the provenance schema, not the
    remediate_/validate_ dynamic-step routing, even though '_prov' and those
    prefixes share no characters by construction — a direct regression pin
    on _schema_for's ordering."""
    assert ck._schema_for("s2_prov") is ck._PROVENANCE_SCHEMA
    assert ck._schema_for("s2") is not ck._PROVENANCE_SCHEMA


def test_checkpoint_refuses_malformed_payload(capsys):
    """Non-JSON / corrupt bytes degrade to "re-run", never crash."""
    _raw_insert(RID, "s7", b"\x00not-json\xff")
    assert ck.load_ckpt(None, RID, "s7") is None
    assert "untrusted" in capsys.readouterr().err


@pytest.mark.parametrize(("step", "payload"), [
    ("s5", {"findings": "not-a-list", "pre_dropped": []}),
    ("s6", {"verified": [], "dropped": "not-a-list"}),
])
def test_s5_s6_checkpoint_refuses_wrong_shape(step, payload):
    _raw_insert(RID, step, json.dumps(payload).encode())

    assert ck.load_ckpt(None, RID, step) is None


def test_tampered_field_fails_validation():
    """Well-formed JSON whose value violates a field validator (list[str]
    field set to a scalar) must be rejected by validate_json — the stage
    re-runs rather than receiving a poisoned object."""
    ctx = ContextPackage(repo_root="/r", language="python",
                         all_files=["a.py"], notes="n")
    doc = json.loads(ctx.model_dump_json())
    doc["all_files"] = "$(touch /tmp/pwned)"
    _raw_insert(RID, "s1", json.dumps(doc).encode())
    assert ck.load_ckpt(None, RID, "s1") is None


def test_oversized_checkpoint_is_refused(monkeypatch, capsys):
    """A payload larger than _CKPT_MAX_BYTES is refused at save time —
    guards against multi-GB resource-exhaustion blobs. Verified by
    shrinking the cap and saving a long-but-valid s9 string."""
    monkeypatch.setattr(ck, "_CKPT_MAX_BYTES", 32)
    ck.save_ckpt(None, RID, "s9", "x" * 2048)
    assert "not persisted" in capsys.readouterr().err
    assert ck.load_ckpt(None, RID, "s9") is None


def test_oversized_row_rejected_by_check_constraint():
    """Defence-in-depth: a direct INSERT that bypasses save_ckpt and lies
    about size still cannot exceed the schema CHECK."""
    import sqlite3
    con = store.connect()
    with pytest.raises(sqlite3.IntegrityError):
        with con:
            con.execute("INSERT OR IGNORE INTO runs(run_id, repo_root) "
                        "VALUES (?, '')", (RID,))
            con.execute("INSERT INTO checkpoints(run_id, step, payload, size)"
                        " VALUES (?, 's9', ?, ?)",
                        (RID, b"x", 120 * 1024 * 1024))
    con.close()


def test_a_planted_trigger_makes_the_database_unusable():
    """Regression guard: a trigger planted by a container that shared this state root
    ran inside every later host write -- `trusted_schema=OFF` does not stop it."""
    import sqlite3
    store.connect().close()
    raw = sqlite3.connect(store.db_location())
    raw.execute("CREATE TRIGGER planted AFTER INSERT ON checkpoints "
                "BEGIN UPDATE checkpoints SET payload = 'x' WHERE rowid = NEW.rowid; END")
    raw.commit()
    raw.close()
    with pytest.raises(store.StateIntegrityError, match="trigger or view"):
        store.connect()


@pytest.mark.parametrize("kind", ["TRIGGER", "trigger\x00"])
def test_a_planted_trigger_under_another_spelling_of_its_type_is_refused_too(kind):
    """SQLite loads a trigger whose `sqlite_master.type` differs from 'trigger' by case or by a
    trailing NUL, and neither matches the literal in SQL."""
    import sqlite3
    store.connect().close()
    raw = sqlite3.connect(store.db_location())
    raw.execute("PRAGMA writable_schema = ON")
    raw.execute("INSERT INTO sqlite_master(type, name, tbl_name, rootpage, sql) "
                "VALUES (?, 'planted', 'checkpoints', 0, ?)",
                (kind, "CREATE TRIGGER planted AFTER INSERT ON checkpoints "
                       "BEGIN UPDATE checkpoints SET payload = 'x' WHERE rowid = NEW.rowid; END"))
    raw.commit()
    raw.close()
    with pytest.raises(store.StateIntegrityError, match="trigger or view"):
        store.connect()


def test_a_stored_size_that_understates_the_payload_is_not_trusted(monkeypatch):
    """Regression guard: the cap read the stored `size` column, which a direct INSERT
    sets independently of the payload."""
    monkeypatch.setattr(ck, "_CKPT_MAX_BYTES", 32)
    con = store.connect()
    with con:
        con.execute("INSERT OR IGNORE INTO runs(run_id, repo_root) VALUES (?, '')", (RID,))
        con.execute("INSERT INTO checkpoints(run_id, step, payload, size) VALUES (?, 's9', ?, 1)",
                    (RID, json.dumps("x" * 2048).encode()))
    con.close()
    assert ck.load_ckpt(None, RID, "s9") is None


def test_gc_removes_a_targets_contained_state_and_only_by_run_or_age(tmp_path, capsys):
    """A contained target's state lives in its own subtree; `gc` must reach it without opening
    its container-written database."""
    from vvaharness.cli import _gc
    target = tmp_path / "target"
    subtree = store.contained_state_dir(ck.run_id_for(target))
    (subtree / "vvaharness.db").write_bytes(b"not a database")   # never opened
    assert _gc(["--dry-run"]) == 0
    assert subtree.is_dir()
    assert _gc([]) == 0                                             # young: kept
    assert subtree.is_dir()
    assert _gc(["--run", str(target), "--dry-run"]) == 0
    assert "would remove the contained-run state" in capsys.readouterr().out
    assert subtree.is_dir()
    assert _gc(["--run", str(target)]) == 0
    assert "removed the contained-run state" in capsys.readouterr().out
    assert not subtree.exists()

    old = store.contained_state_dir(ck.run_id_for(target))
    (old / "vvaharness.db").write_bytes(b"")
    for path in (old / "vvaharness.db", old):    # both: creating the file bumped the dir's mtime
        os.utime(path, (0, 0))
    assert _gc(["--max-age-days", "1"]) == 0
    assert "deleted 1 contained-run state dir(s)" in capsys.readouterr().out
    assert not old.exists()


def test_gc_run_refuses_while_a_command_holds_the_targets_run_lock(tmp_path, capsys):
    """A contained command (the gate takes the lock on the host) or a host scan is using the
    state `gc --run` would delete; evicting it then would pull it out from under the run."""
    from vvaharness.cli import _gc
    target = tmp_path / "target"
    rid = ck.run_id_for(target)
    subtree = store.contained_state_dir(rid)
    with store.run_lock(rid) as acquired:
        assert acquired
        assert _gc(["--run", str(target)]) == 2
    assert "nothing was removed" in capsys.readouterr().err
    assert subtree.is_dir()
    assert _gc(["--run", str(target)]) == 0
    assert not subtree.exists()


def test_gc_run_exits_two_when_the_lock_store_is_unusable(tmp_path, monkeypatch):
    """An unusable locks/ dir (bad perms, a planted non-directory) reached run_lock as a bare
    OSError and gc tracebacked out at exit 1; it now reports it like a StoreError, exit 2."""
    import contextlib

    from vvaharness.cli import _gc
    target = tmp_path / "target"
    store.contained_state_dir(ck.run_id_for(target))

    @contextlib.contextmanager
    def boom(_run_id):  # raises on __enter__, as os.open on an unusable locks/ dir does
        raise PermissionError(13, "Permission denied")
        yield True  # noqa: unreachable; marks this a generator-based context manager

    monkeypatch.setattr(store, "run_lock", boom)
    assert _gc(["--run", str(target)]) == 2


def test_gc_removes_a_contained_subtree_the_run_locked_against_its_owner(tmp_path):
    """The contained run runs as the invoking user, so it can take its own directories away from
    that user; gc then failed with EACCES and left the scanned-source snippets behind. A link out
    of the subtree is removed, never followed to a mode change."""
    rid = ck.run_id_for(tmp_path / "target")
    subtree = store.contained_state_dir(rid)
    deepest = subtree / "a" / "b"
    deepest.mkdir(parents=True)
    (deepest / "snippet.txt").write_text("x", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o500)
    (subtree / "a" / "out").symlink_to(outside, target_is_directory=True)
    for locked in (deepest, subtree / "a"):
        locked.chmod(0)
    assert store.purge_contained_state(rid)
    assert not subtree.exists()
    assert stat.S_IMODE(outside.stat().st_mode) == 0o500


def test_gc_removes_a_contained_subtree_deeper_than_the_open_file_limit(tmp_path):
    """`shutil.rmtree` holds a descriptor per level, so under a low soft limit (macOS's default
    is 256) a deep enough chain failed with EMFILE and was left behind."""
    resource = pytest.importorskip("resource")
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    rid = ck.run_id_for(tmp_path / "target")
    subtree = store.contained_state_dir(rid)
    (subtree.joinpath(*["d"] * 300)).mkdir(parents=True)
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, hard))
    try:
        assert store.purge_contained_state(rid)
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
    assert not subtree.exists()


def test_age_gc_does_not_believe_a_far_future_mtime(tmp_path, capsys):
    """The run dates its own subtree, and one dated years ahead never aged out. Within a day
    ahead, which clock skew can explain, it still counts as just written."""
    import time

    from vvaharness.cli import _gc
    ages = {"far": time.time() + 400 * 86400, "skewed": time.time() + 3600}
    subtrees = {}
    for name, when in ages.items():
        subtrees[name] = store.contained_state_dir(ck.run_id_for(tmp_path / name))
        (subtrees[name] / "vvaharness.db").write_bytes(b"")
        for path in (subtrees[name] / "vvaharness.db", subtrees[name]):
            os.utime(path, (when, when))
    assert _gc(["--max-age-days", "1"]) == 0
    assert "deleted 1 contained-run state dir(s)" in capsys.readouterr().out
    assert not subtrees["far"].exists()
    assert subtrees["skewed"].is_dir()


def test_age_gc_rechecks_under_the_lock_and_keeps_a_subtree_written_meanwhile(
    tmp_path, monkeypatch,
):
    """A subtree picked as a victim by its mtime, then written again before the lock is taken,
    must not be deleted -- the age is re-read under the lock. The write races the selection, so
    the second read is simulated by returning old at selection and now under the lock."""
    import time

    from vvaharness.orchestrator.store import _db

    subtree = store.contained_state_dir(ck.run_id_for(tmp_path / "t"))
    (subtree / "vvaharness.db").write_bytes(b"")
    old = time.time() - 100 * 86400
    seen: list[str] = []

    def fake_age(entry):
        seen.append("call")
        return old if len(seen) == 1 else time.time()  # old at selection, fresh under the lock

    monkeypatch.setattr(_db, "_contained_age_mtime", fake_age)
    deleted, skipped = store.prune_contained_states(1)
    assert deleted == [] and skipped == []
    assert subtree.is_dir()
    assert len(seen) == 2  # selected, then re-checked under the lock


def test_no_pickle_import():
    """CWE-502 regression guard: the checkpoints module must never reach
    ``import pickle`` again — JSON is the only payload format. Checked via
    AST so the docstring's prose mention doesn't false-positive."""
    import ast

    import vvaharness.orchestrator.checkpoints as m
    tree = ast.parse(open(m.__file__, encoding="utf-8").read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(a.name != "pickle" for a in node.names)
        if isinstance(node, ast.ImportFrom):
            assert node.module != "pickle"


def test_store_bootstrap_idempotent(tmp_path, monkeypatch):
    """connect() creates the DB on first call and skips DDL thereafter —
    no "is this the first time?" branch needed at any call site, and the
    hot path never touches executescript()."""
    p = store.db_path()
    assert p.parent == tmp_path
    assert not p.exists()
    store.connect().close()
    assert p.exists()
    # Second open: user_version already set → _migrate must NOT run.
    called = []
    monkeypatch.setattr(store._db, "_migrate",
                        lambda *a, **k: called.append(1))
    con = store.connect()
    assert called == []
    assert con.execute("PRAGMA user_version").fetchone()[0] \
        == store._SCHEMA_VERSION
    con.close()


def test_store_connection_pragmas():
    """Concurrency/durability best-practice pragmas are applied on every
    connection (per-connection ones) and persisted (per-DB ones)."""
    con = store.connect()
    assert con.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert con.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert con.execute("PRAGMA synchronous").fetchone()[0] == 1   # NORMAL
    assert con.execute("PRAGMA auto_vacuum").fetchone()[0] == 2   # INCREMENTAL
    assert con.execute("PRAGMA busy_timeout").fetchone()[0] == 30000
    con.close()


def test_register_run_upsert():
    store.register_run(RID, repo_root="/r1", repo_name="m", app_id="A1")
    store.register_run(RID, repo_root="/r2", repo_name="m2", app_id="A2")
    con = store.connect()
    row = con.execute("SELECT repo_root, repo_name, app_id FROM runs "
                      "WHERE run_id=?", (RID,)).fetchone()
    con.close()
    assert row == ("/r2", "m2", "A2")


def test_prune_checkpoints():
    """gc keeps the newest N, drops the rest, and deletes anything past the
    age cutoff regardless of count. dry_run reports without deleting; ON
    DELETE CASCADE removes the per-step blobs with the run row."""
    # Minted-shaped ids (32 hex): gc refuses any run_id it reads out of `runs` that
    # run_id_for could not have produced, so the fixture must use that shape.
    rids = [f"{n}" * 32 for n in "0123"]
    con = store.connect()
    with con:
        # 4 runs: rids[0] newest … rids[3] oldest (10 days old)
        for rid, age in zip(rids, [0, 1, 2, 10]):
            con.execute(
                "INSERT INTO runs(run_id, repo_root, started_at, updated_at)"
                " VALUES (?, '', datetime('now', ?), datetime('now', ?))",
                (rid, f"-{age} days", f"-{age} days"))
            con.execute(
                "INSERT INTO checkpoints(run_id, step, payload, size) "
                "VALUES (?, 's1', ?, 2)", (rid, b"{}"))
    con.close()

    # dry-run: nothing removed; "kept" reports the post-gc count, not total
    r = ck.prune_checkpoints(keep_runs=2, max_age_days=5, dry_run=True)
    assert set(r["deleted"]) == set(rids[2:]) and r["kept"] == 2
    con = store.connect()
    assert con.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 4
    con.close()

    # real run: keep newest 2; rids[3] also fails age (10d > 5d)
    r = ck.prune_checkpoints(keep_runs=2, max_age_days=5)
    assert set(r["deleted"]) == set(rids[2:]) and r["kept"] == 2
    con = store.connect()
    left_runs = {x[0] for x in con.execute("SELECT run_id FROM runs")}
    left_ckpt = {x[0] for x in con.execute("SELECT run_id FROM checkpoints")}
    con.close()
    assert left_runs == set(rids[:2])
    assert left_ckpt == set(rids[:2])   # CASCADE fired


def test_prune_never_removes_a_directory_outside_graphs(tmp_path):
    keep = tmp_path / "keep"
    keep.mkdir()
    (keep / "data.txt").write_text("x", encoding="utf-8")
    good = ck.run_id_for(tmp_path / "repo")
    (tmp_path / "graphs" / good).mkdir(parents=True)
    planted = [str(keep), "../keep", "", "."]
    con = store.connect()
    with con:
        for rid in (good, *planted):
            con.execute("INSERT INTO runs(run_id, repo_root, started_at, updated_at) "
                        "VALUES (?, '', datetime('now', '-10 days'), datetime('now', '-10 days'))", (rid,))
    con.close()

    r = ck.prune_checkpoints(keep_runs=100, max_age_days=5)

    assert set(r["deleted"]) == {good, *planted}
    assert (keep / "data.txt").exists()
    assert (tmp_path / "graphs").is_dir()
    assert not (tmp_path / "graphs" / good).exists()


def test_prune_checkpoints_no_root(tmp_path, monkeypatch):
    """No DB yet → prune is a no-op that CREATES NOTHING, not an error.

    This test previously asserted the no-op while documenting "(creates an empty
    one)" as acceptable. It is not: `gc` reached `store.connect()`
    unconditionally, so the command materialised the state directory and a
    fully-schema'd ~100KB database, and `gc --dry-run` -- which promises to touch
    nothing -- created the very database it then reported on.
    """
    root = tmp_path / "fresh"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    r = ck.prune_checkpoints(keep_runs=100, max_age_days=5)
    assert r["kept"] == 0 and r["deleted"] == []
    assert not root.exists(), f"gc created state it had nothing to collect: {root}"


def test_gc_dry_run_creates_nothing(tmp_path, monkeypatch, capsys):
    """`--dry-run` is a read-only contract, through the real CLI entry point."""
    from vvaharness.cli import _gc
    root = tmp_path / "fresh"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    assert _gc(["--dry-run"]) == 0
    output = capsys.readouterr().out
    assert "would delete 0" in output
    assert "no state database" in output
    assert not root.exists()


def test_gc_targeted_dry_run_checks_existing_record(tmp_path, monkeypatch, capsys):
    from vvaharness.cli import _gc
    from vvaharness.orchestrator import store

    root = tmp_path / "state"
    target = tmp_path / "target"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    assert _gc(["--run", str(target), "--dry-run"]) == 0
    assert "no run recorded" in capsys.readouterr().out
    assert not root.exists()
    run_id = ck.run_id_for(target)
    store.register_run(run_id, repo_root=str(target))
    before = store.db_location().read_bytes()
    assert _gc(["--run", str(target), "--dry-run"]) == 0
    assert "would evict" in capsys.readouterr().out
    assert store.db_location().read_bytes() == before
    assert store.run_exists(run_id)
    assert _gc(["--run", str(tmp_path / "unknown"), "--dry-run"]) == 0
    assert "no run recorded" in capsys.readouterr().out
    assert store.db_location().read_bytes() == before


def test_run_exists_refuses_corrupt_database(tmp_path, monkeypatch):
    from vvaharness.orchestrator import store

    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    store.db_location().write_bytes(b"not a database")
    with pytest.raises(store.StoreError):
        store.run_exists("missing")


def test_run_exists_refuses_database_symlink(tmp_path, monkeypatch):
    from vvaharness.orchestrator import store

    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    database = store.db_location()
    original = type(database).is_symlink
    monkeypatch.setattr(type(database), "is_symlink",
                        lambda path: True if path == database else original(path))
    with pytest.raises(store.StoreError, match="symlink"):
        store.run_exists("missing")
    assert not database.exists()


def test_gc_evict_one_run_without_a_db_creates_nothing(tmp_path, monkeypatch, capsys):
    """The targeted `--run` eviction has the same obligation in REAL mode.

    With no database there is no run to evict, so "no run found" is the honest
    answer -- creating an empty DB to report it is not.
    """
    from vvaharness.cli import _gc
    root = tmp_path / "fresh"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    assert _gc(["--run", str(tmp_path / "some-repo")]) == 0
    assert "no run found" in capsys.readouterr().out
    assert not root.exists()


def test_step_key_routes_to_the_right_adapter():
    """The prefix stays in plaintext so ``_schema_for`` can still resolve a hashed key."""
    rem = ck.step_key_for(ck.REMEDIATE_PREFIX, engine_id="e", engine_version="1",
                          case_id="vvaf1_a")
    assert rem.startswith("remediate_")
    assert ck._schema_for(rem) is ck._REMEDIATE_STEP_SCHEMA
    val = ck.step_key_for(ck.VALIDATE_PREFIX, engine_id="e", engine_version="1",
                          case_id="vvaf1_a")
    assert val.startswith("validate_")
    assert ck._schema_for(val) is ck._validate_schema()


def test_step_key_is_stable_and_case_scoped():
    """Same engine + same case is the same row; a different case is a different row."""
    args = {"engine_id": "vvaharness.agentic", "engine_version": "1.2.0"}
    first = ck.step_key_for(ck.VALIDATE_PREFIX, case_id="vvaf1_a", **args)
    assert first == ck.step_key_for(ck.VALIDATE_PREFIX, case_id="vvaf1_a", **args)
    assert first != ck.step_key_for(ck.VALIDATE_PREFIX, case_id="vvaf1_b", **args)


@pytest.mark.parametrize("over", [
    {"engine_id": "other.engine"},
    {"engine_version": "2.0.0"},
])
def test_a_different_engine_cannot_load_the_previous_engines_row(over):
    """Engine identity is IN THE KEY.

    It used to be in neither the key nor the guard, so swapping engines and passing --resume
    loaded the prior engine's row and republished its verdict as this run's.
    """
    base = {"engine_id": "vvaharness.agentic", "engine_version": "1.2.0",
            "case_id": "vvaf1_a"}
    mine = ck.step_key_for(ck.REMEDIATE_PREFIX, **base)
    theirs = ck.step_key_for(ck.REMEDIATE_PREFIX, **{**base, **over})
    assert mine != theirs
    ck.save_ckpt(None, RID, mine, {"kind": "edits_applied"})
    assert ck.load_ckpt(None, RID, theirs) is None


def test_step_key_tolerates_an_unstamped_provenance():
    """``Provenance()`` defaults to empty strings and an unstamped attempt is legal."""
    assert ck.step_key_for(ck.REMEDIATE_PREFIX, engine_id="", engine_version="",
                           case_id="vvaf1_a").startswith("remediate_")


def test_step_key_refuses_an_unroutable_prefix():
    """A key ``_schema_for`` could not route would surface as a KeyError deep in a load."""
    with pytest.raises(ValueError, match="unknown dynamic checkpoint prefix"):
        ck.step_key_for("bogus_", engine_id="e", engine_version="1", case_id="c")


def test_prune_stale_steps_drops_only_unclaimed_rows_of_that_prefix(capsys):
    """Standalone remediate/validate never call reset_run, so their rows linger forever.

    Pruning must leave the fixed pipeline steps and the other dynamic family untouched.
    """
    ck.save_ckpt(None, RID, "s9", "/tmp/r.sarif")
    ck.save_ckpt(None, RID, "remediate_live", {"a": 1})
    ck.save_ckpt(None, RID, "remediate_stale", {"a": 1})
    _raw_insert(RID, "validate_other_family", b"{}")

    removed = ck.prune_stale_steps(RID, ck.REMEDIATE_PREFIX, ["remediate_live"])

    assert removed == ["remediate_stale"]
    assert "pruned 1 stale remediate_* checkpoint row(s)" in capsys.readouterr().err
    con = store.connect()
    left = {r[0] for r in con.execute("SELECT step FROM checkpoints WHERE run_id=?", (RID,))}
    con.close()
    assert left == {"s9", "remediate_live", "validate_other_family"}


def test_prune_stale_steps_runs_once_per_process(capsys):
    """Safe to call from a per-case loop: only the first call for a (run, prefix) acts."""
    ck.save_ckpt(None, RID, "remediate_stale", {"a": 1})
    assert ck.prune_stale_steps(RID, ck.REMEDIATE_PREFIX, []) == ["remediate_stale"]
    capsys.readouterr()
    ck.save_ckpt(None, RID, "remediate_other", {"a": 1})
    assert ck.prune_stale_steps(RID, ck.REMEDIATE_PREFIX, []) == []
    assert "pruned" not in capsys.readouterr().err


def test_prune_stale_steps_silent_when_nothing_is_stale(capsys):
    ck.save_ckpt(None, RID, "remediate_live", {"a": 1})
    capsys.readouterr()
    assert ck.prune_stale_steps(RID, ck.REMEDIATE_PREFIX, ["remediate_live"]) == []
    assert "pruned" not in capsys.readouterr().err


def _ctx_with_graph() -> ContextPackage:
    return ContextPackage(
        repo_root="/r",
        language="python",
        all_files=["ctrl.py", "dao.py"],
        entry_points=[EntryPoint(file="ctrl.py", function="handle",
                                 kind="network", reachable_from_unauth=True)],
        unsafe_sinks=[Sink(file="dao.py", line=40, function="raw_query")],
    )


# State-DB permissions — the DB holds ContextPackage/checkpoint payloads,
# i.e. scanned-source snippets; it used to land at the umask default (0644,
# world-readable). Owner-only modes are asserted here; anything permission-
# related must degrade to a warning, never crash a scan.

posix_only = pytest.mark.skipif(os.name != "posix",
                                reason="POSIX file modes only")


def _mode(p: Path) -> int:
    return stat.S_IMODE(p.stat().st_mode)


@pytest.fixture(autouse=True)
def _fresh_perm_warnings():
    """_warn_once() is once-per-path-per-process; clear between tests."""
    store._PERM_WARNED.clear()
    yield
    store._PERM_WARNED.clear()


@posix_only
def test_new_db_and_state_dir_created_owner_only(tmp_path, monkeypatch):
    root = tmp_path / "fresh-state"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    store.connect().close()
    assert _mode(root) == 0o700
    assert _mode(root / "vvaharness.db") == 0o600


@posix_only
def test_preexisting_world_readable_db_and_sidecars_tightened_on_open():
    store.connect().close()
    p = store.db_path()
    os.chmod(p, 0o644)                     # legacy release left it open
    wal = p.with_name(p.name + "-wal")     # lingering sidecar from a crash,
    wal.write_bytes(b"")                   # same payload bytes as the DB
    os.chmod(wal, 0o644)
    con = store.connect()
    try:
        # asserted while the connection is open — SQLite may checkpoint and
        # remove the WAL on close, but the tightening happens at open.
        assert _mode(p) == 0o600
        assert _mode(wal) == 0o600
    finally:
        con.close()


@posix_only
def test_chmod_failure_warns_once_and_never_crashes(monkeypatch, capsys):
    store.connect().close()
    p = store.db_path()
    os.chmod(p, 0o644)

    def deny(path, mode):
        raise PermissionError("operation not permitted")
    monkeypatch.setattr(store._db.os, "chmod", deny)
    store.connect().close()                # must not raise
    assert "could not tighten permissions" in capsys.readouterr().err
    store.connect().close()                # second open: warned once only
    assert "could not tighten" not in capsys.readouterr().err


@posix_only
def test_operator_precreated_loose_state_dir_warns_not_fails(
        tmp_path, monkeypatch, capsys):
    shared = tmp_path / "shared-state"
    shared.mkdir()
    os.chmod(shared, 0o755)
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(shared))
    store.connect().close()
    assert _mode(shared) == 0o755          # operator's choice preserved
    assert _mode(shared / "vvaharness.db") == 0o600
    assert "group/other-accessible" in capsys.readouterr().err


@posix_only
def test_symlinked_state_dir_is_refused(tmp_path, monkeypatch):
    """A VVAHARNESS_STATE_DIR that is itself a symlink is refused: whoever
    controls the link decides where scanned-source excerpts land."""
    real = tmp_path / "real-state"
    real.mkdir(mode=0o700)
    link = tmp_path / "state-link"
    link.symlink_to(real)
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(link))
    with pytest.raises(store.StoreError, match="symlink"):
        store.connect()
    assert not (real / "vvaharness.db").exists()


@posix_only
@pytest.mark.parametrize("shape", ["dangling", "to_file", "file"])
def test_non_directory_state_root_is_refused(tmp_path, monkeypatch, shape):
    """A state root that is a dangling symlink, a symlink to a regular file, or
    a plain file is refused with StoreError (clean exit 2), not a raw
    FileExistsError from mkdir -- and nothing is created at the link target."""
    target = tmp_path / "target"
    root = tmp_path / "state"
    if shape == "file":
        root.write_text("not a directory")
    else:
        if shape == "to_file":
            target.write_text("not a directory")
        root.symlink_to(target)
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    with pytest.raises(store.StoreError, match="refusing to use state directory"):
        store.ensure_state_dir()
    with pytest.raises(store.StoreError):
        store.connect()          # the scan/batch/gc route, which maps StoreError to exit 2
    if shape == "dangling":
        assert not target.exists()
    elif shape == "to_file":
        assert target.read_text() == "not a directory"
    else:
        assert root.is_file()


@posix_only
@pytest.mark.parametrize("target_exists", [True, False],
                         ids=["existing-target", "dangling"])
def test_symlinked_db_path_is_refused(tmp_path, monkeypatch, target_exists):
    """A symlink planted at the DB path inside an owner-only state dir is not
    followed. An existing target is caught by the lstat fallback (O_EXCL alone
    would miss it); a dangling one by O_NOFOLLOW/O_EXCL."""
    root = tmp_path / "state"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    target = tmp_path / "attacker-owned"
    if target_exists:
        target.write_bytes(b"not a database")
    (root / "vvaharness.db").symlink_to(target)
    with pytest.raises(store.StoreError, match="symlink"):
        store.connect()
    if target_exists:
        assert target.read_bytes() == b"not a database"   # untouched
    else:
        assert not target.exists()                         # never created


@posix_only
def test_existing_regular_db_still_opens(tmp_path, monkeypatch):
    """The --resume case: a regular DB file already there opens normally."""
    root = tmp_path / "state"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    store.connect().close()
    store.connect().close()
    assert _mode(root / "vvaharness.db") == 0o600


@posix_only
def test_db_create_failure_names_the_path(tmp_path):
    """A non-symlink create failure is re-raised naming the DB path."""
    missing = tmp_path / "no-such-dir" / "vvaharness.db"
    with pytest.raises(FileNotFoundError, match="could not create state DB"):
        store._create_db_file_safe(missing)


@posix_only
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0,
                    reason="root ignores directory write permission")
def test_db_create_failure_reports_the_create_cause(tmp_path):
    """An existing but read-only state dir reports EACCES, not lstat's ENOENT."""
    ro = tmp_path / "ro"
    ro.mkdir(mode=0o500)
    try:
        with pytest.raises(FileNotFoundError, match="Permission denied"):
            store._create_db_file_safe(ro / "vvaharness.db")
    finally:
        ro.chmod(0o700)


@posix_only
@pytest.mark.parametrize("argv", [[], ["--run", "some-repo"]],
                         ids=["prune", "evict"])
def test_gc_symlinked_db_exits_2(tmp_path, monkeypatch, capsys, argv):
    from vvaharness.cli import _gc
    root = tmp_path / "state"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    target = tmp_path / "elsewhere.db"
    target.write_bytes(b"")
    (root / "vvaharness.db").symlink_to(target)
    assert _gc(argv) == 2
    err = capsys.readouterr().err
    assert "refusing to open state DB" in err and "Traceback" not in err


def test_non_posix_platform_degrades_gracefully(monkeypatch, tmp_path):
    """Windows has no meaningful chmod: with the store's POSIX gate off, the
    hardening is skipped entirely and connect() still works.

    The gate is disabled via ``store._db._POSIX`` (the module connect()
    actually reads), NOT by patching ``os.name`` to
    ``"nt"``: on Python 3.13+ ``pathlib.Path()`` picks its flavour from
    ``os.name`` at call time, so under a patched ``os.name`` the absolute
    ``tmp_path`` becomes a ``WindowsPath`` whose ``str()`` is one
    backslash-joined string — which POSIX syscalls treat as a single literal
    *cwd-relative* filename, polluting whatever directory pytest was started
    from (historically, the repo root). The chdir below confines any such
    stray relative creation to the pytest temp dir, and the assertions at the
    end make that failure mode loud instead of silent.
    """
    start_cwd = Path.cwd()
    monkeypatch.chdir(tmp_path)      # stray relative paths land in tmp_path
    root = tmp_path / "nt-state"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    monkeypatch.setattr(store._db, "_POSIX", False)

    def _posix_branch_ran(_path):
        raise AssertionError("POSIX hardening ran with _db._POSIX=False")

    monkeypatch.setattr(store._db, "_create_db_file_safe", _posix_branch_ran)
    store.connect().close()                # no chmod path taken, no crash
    assert (root / "vvaharness.db").exists()
    # Regression guard: no backslash-mangled literal filename may be created
    # anywhere — neither in the temp dir nor outside it (the signature of the
    # WindowsPath failure mode described in the docstring).
    assert not [n for n in os.listdir(tmp_path) if "\\" in n]
    assert not [n for n in os.listdir(start_cwd) if "\\" in n]


def test_save_callgraph_dedupes_snapshot_and_records_stage_refs():
    ctx = _ctx_with_graph()
    g1 = store.save_callgraph(RID, "s1", ctx)
    g2 = store.save_callgraph(RID, "s2", ctx)
    assert g1 and g1 == g2

    con = store.connect()
    snap = con.execute(
        "SELECT node_count, edge_count, entry_point_count, sink_count "
        "FROM callgraph_snapshots WHERE run_id=? AND graph_id=?",
        (RID, g1),
    ).fetchone()
    refs = con.execute(
        "SELECT step, graph_id FROM callgraph_stage_refs WHERE run_id=? "
        "ORDER BY step",
        (RID,),
    ).fetchall()
    nodes = con.execute(
        "SELECT qnode, is_entry_point, entry_kind, reachable_from_unauth, "
        "is_sink, sink_line FROM callgraph_nodes WHERE run_id=? ORDER BY qnode",
        (RID,),
    ).fetchall()
    edges = con.execute(
        "SELECT caller_qnode, callee_qnode FROM callgraph_edges WHERE run_id=?",
        (RID,),
    ).fetchall()
    con.close()

    assert snap == (2, 0, 1, 1)
    assert refs == [("s1", g1), ("s2", g1)]
    assert nodes == [
        ("ctrl.py::handle", 1, "network", 1, 0, 0),
        ("dao.py::raw_query", 0, "", 0, 1, 40),
    ]
    assert edges == []


def test_load_callgraph_roundtrip_from_stage_ref():
    ctx = _ctx_with_graph()
    store.save_callgraph(RID, "s1", ctx)

    loaded = store.load_callgraph(RID, "s1")
    assert loaded is not None
    assert loaded["node_count"] == 2
    assert loaded["call_graph"] == {"ctrl.py::handle": [], "dao.py::raw_query": []}


def test_load_callgraph_missing_stage_ref_returns_none():
    assert store.load_callgraph(RID, "s2") is None


def test_reset_run_clears_callgraph_state_too():
    ctx = _ctx_with_graph()
    store.save_callgraph(RID, "s1", ctx)
    ck.save_ckpt(None, RID, "s9", "/tmp/report.sarif")
    cleared = store.reset_run(RID)
    assert cleared == 2

    con = store.connect()
    counts = con.execute(
        "SELECT "
        " (SELECT COUNT(*) FROM checkpoints WHERE run_id=?),"
        " (SELECT COUNT(*) FROM callgraph_snapshots WHERE run_id=?),"
        " (SELECT COUNT(*) FROM callgraph_stage_refs WHERE run_id=?),"
        " (SELECT COUNT(*) FROM callgraph_nodes WHERE run_id=?),"
        " (SELECT COUNT(*) FROM callgraph_edges WHERE run_id=?)",
        (RID, RID, RID, RID, RID),
    ).fetchone()
    con.close()
    assert counts == (0, 0, 0, 0, 0)


# One state root, resolved in one place, created in one place

@posix_only
def test_auto_step1_ckpt_dir_is_owner_only(tmp_path, monkeypatch):
    """The third creator. `--auto-step1` writes a step1.yaml overlay here that a
    later stage reads as configuration, and it used to be a bare mkdir at the umask
    default. Every level must be tightened, not only the leaf: parents=True creates
    `checkpoints/` on the way to `checkpoints/<run_id>/`."""
    root = tmp_path / "fresh-state"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    leaf = store.ensure_state_dir("checkpoints", "a" * 32)
    assert leaf == root / "checkpoints" / ("a" * 32)
    assert _mode(root) == 0o700
    assert _mode(root / "checkpoints") == 0o700
    assert _mode(leaf) == 0o700


def test_state_root_does_not_create_anything(tmp_path, monkeypatch):
    """Justifies two helpers rather than one: scan.py composes its checkpoint path
    before the in-target safety check and before an early --stop-after return, so a
    resolver with a side effect would make a metadata-only run write into the
    operator's home."""
    root = tmp_path / "never-created"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    assert store.state_root() == root
    assert not root.exists()


def test_state_root_is_resolved_in_exactly_one_place(tmp_path, monkeypatch):
    """The consolidation pin: the env var was read in three places, and three copies
    of one path expression drift. batch's marker root and scan's checkpoint root must
    both agree with store's."""
    from vvaharness.orchestrator import batch

    root = tmp_path / "one-root"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    assert store.state_root() == root
    assert batch._state_root() == root
    marker = batch._stage_marker_path(tmp_path / "dest")
    assert marker.parent == root / "stage-markers"


def test_db_path_is_unchanged_by_the_refactor(tmp_path, monkeypatch):
    """Exactly the assertion a silent refactor regression would trip."""
    root = tmp_path / "state"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    assert store.db_path() == root / "vvaharness.db"
    monkeypatch.delenv("VVAHARNESS_STATE_DIR")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
    assert store.db_path() == tmp_path / "home" / ".vvaharness" / "state" / "vvaharness.db"


@posix_only
def test_default_state_root_loose_mode_is_repaired(tmp_path, monkeypatch, capsys):
    """The default root is ours, not the operator's. They never named the path, so a
    loose mode on it is an older release's leftover or an accident rather than a
    decision — repair it and say so. Contrast
    test_operator_precreated_loose_state_dir_warns_not_fails, where the operator DID
    name the path and keeps the last word on its mode."""
    monkeypatch.delenv("VVAHARNESS_STATE_DIR", raising=False)
    home = tmp_path / "home"
    default = home / ".vvaharness" / "state"
    default.mkdir(parents=True)
    os.chmod(default, 0o755)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))

    store.connect().close()

    assert _mode(default) == 0o700
    err = capsys.readouterr().err
    assert "tightened" in err and "700" in err
    assert "consider `chmod 700`" not in err     # not the operator-owned wording


@posix_only
def test_repair_never_loosens_an_already_tight_default_root(tmp_path, monkeypatch,
                                                           capsys):
    """A 0700 root must be left alone and must not warn: a message that fires on a
    healthy run is one operators learn to ignore. 0o750 is also not widened."""
    monkeypatch.delenv("VVAHARNESS_STATE_DIR", raising=False)
    home = tmp_path / "home"
    default = home / ".vvaharness" / "state"
    default.mkdir(parents=True)
    os.chmod(default, 0o700)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))

    store.connect().close()

    assert _mode(default) == 0o700
    assert "tightened" not in capsys.readouterr().err


@pytest.mark.usefixtures("sandbox_image_marker")
def test_run_id_for_prefers_contained_host_path_when_provenance_established(monkeypatch):
    """A contained run and a host run of one target share a run_id: hashing the passed path
    alone would give the in-container '/workspace' constant and the real host path '/h/appA'
    different ids. A provenance-gated host-path override makes them equal.
    """
    monkeypatch.delenv("VVAHARNESS_REPO_HOST_PATH", raising=False)
    monkeypatch.delenv("VVAHARNESS_IN_SANDBOX", raising=False)
    uncontained_host_run_id = ck.run_id_for("/h/appA")

    monkeypatch.setenv("VVAHARNESS_REPO_HOST_PATH", "/h/appA")
    monkeypatch.setenv("VVAHARNESS_IN_SANDBOX", "deadbeef")  # stand-in for the minted nonce
    contained_run_id = ck.run_id_for("/workspace")

    assert contained_run_id == uncontained_host_run_id


@pytest.mark.usefixtures("sandbox_image_marker")
def test_run_id_for_distinguishes_two_contained_targets(monkeypatch):
    """Two different host repos never collapse to one run_id just because both are contained,
    which hashing the shared '/workspace' constant regardless of VVAHARNESS_REPO_HOST_PATH
    would do.
    """
    monkeypatch.setenv("VVAHARNESS_IN_SANDBOX", "deadbeef")

    monkeypatch.setenv("VVAHARNESS_REPO_HOST_PATH", "/h/appA")
    rid_a = ck.run_id_for("/workspace")

    monkeypatch.setenv("VVAHARNESS_REPO_HOST_PATH", "/h/appB")
    rid_b = ck.run_id_for("/workspace")

    assert rid_a != rid_b


def test_run_id_for_ignores_ambient_host_path_without_provenance(monkeypatch, tmp_path):
    """An uncontained process (no VVAHARNESS_IN_SANDBOX) must not honour a stray
    VVAHARNESS_REPO_HOST_PATH -- the same ambient-env hazard the gate refuses for the
    containment marker itself. Guards against a future edit dropping the presence check.
    """
    monkeypatch.delenv("VVAHARNESS_IN_SANDBOX", raising=False)
    monkeypatch.setenv("VVAHARNESS_REPO_HOST_PATH", "/some/other/repo")
    real = tmp_path / "actual-target"
    real.mkdir()

    assert ck.run_id_for(real) == ck.run_id_for(str(real.resolve()))


def test_contained_repo_path_unset_env_is_a_no_op(monkeypatch):
    """Unset env: contained_repo_path returns the input unchanged (today's behaviour)."""
    monkeypatch.delenv("VVAHARNESS_REPO_HOST_PATH", raising=False)
    monkeypatch.delenv("VVAHARNESS_IN_SANDBOX", raising=False)
    assert ck.contained_repo_path("/workspace") == "/workspace"


@pytest.mark.usefixtures("sandbox_image_marker")
def test_repo_name_prefers_contained_host_basename(monkeypatch, tmp_path):
    """A contained run's display name is the real repo's, recovered from the host path under
    provenance, not the basename of the in-container mount target.
    """
    mount_target = tmp_path / "workspace"
    mount_target.mkdir()
    monkeypatch.setenv("VVAHARNESS_IN_SANDBOX", "deadbeef")
    monkeypatch.setenv("VVAHARNESS_REPO_HOST_PATH", "/h/appA/service-foo")

    assert _entry._repo_name(mount_target, None) == "service-foo"


def test_repo_name_explicit_flag_still_wins_over_host_path(monkeypatch, tmp_path):
    """--repo-name is an explicit override and must win regardless of containment env."""
    mount_target = tmp_path / "workspace"
    mount_target.mkdir()
    monkeypatch.setenv("VVAHARNESS_IN_SANDBOX", "deadbeef")
    monkeypatch.setenv("VVAHARNESS_REPO_HOST_PATH", "/h/appA/service-foo")

    assert _entry._repo_name(mount_target, "explicit-name") == "explicit-name"


def test_repo_name_uncontained_behaviour_unchanged(monkeypatch, tmp_path):
    """No containment env at all: basename of the passed path, the uncontained behaviour."""
    monkeypatch.delenv("VVAHARNESS_IN_SANDBOX", raising=False)
    monkeypatch.delenv("VVAHARNESS_REPO_HOST_PATH", raising=False)
    target = tmp_path / "my-real-repo"
    target.mkdir()

    assert _entry._repo_name(target, None) == "my-real-repo"


def test_run_id_for_ambient_host_path_never_shifts_identity(monkeypatch, tmp_path):
    """Strengthened non-bypass pin: the sibling test compares two calls that would
    BOTH be overridden if the provenance check were dropped, so it cannot detect that. This
    one compares against the no-env baseline and fails the moment the _IN_SANDBOX_ENV gate
    stops being required.
    """
    real = tmp_path / "actual-target"
    real.mkdir()
    monkeypatch.delenv("VVAHARNESS_IN_SANDBOX", raising=False)
    monkeypatch.delenv("VVAHARNESS_REPO_HOST_PATH", raising=False)
    baseline = ck.run_id_for(real)

    monkeypatch.setenv("VVAHARNESS_REPO_HOST_PATH", "/some/other/repo")

    assert ck.run_id_for(real) == baseline


def test_repo_name_ambient_host_path_never_shifts_display_name(monkeypatch, tmp_path):
    """Same non-bypass property for the display name: an ambient host path with no containment
    marker must not rename the scan. Fails if the provenance check is dropped.
    """
    target = tmp_path / "my-real-repo"
    target.mkdir()
    monkeypatch.delenv("VVAHARNESS_IN_SANDBOX", raising=False)
    monkeypatch.setenv("VVAHARNESS_REPO_HOST_PATH", "/h/appA/service-foo")

    assert _entry._repo_name(target, None) == "my-real-repo"


# The state dir is bind-mounted WRITABLE into the container at every sandbox.fs level
# and the container runs as the host uid, so an instance_id or a directory read back
# out of it is attacker-influenced input on the HOST, not trusted internal state.

#: Every shape a planted instance_id can take. The first two escape the state root
#: outright (``Path("/a/b") / "/etc/x" == Path("/etc/x")``; ``mkdir(parents=True)``
#: resolves ``..``); the rest are simply ids this code could not have minted.
# The absolute shape is tested separately so its escape target can live under tmp_path:
# without the component guard these were CREATED, and a test must never write to a shared path.
_POISONED_IDS = ("../../../vvah-escape", "..",
                 "a/b", "AA" * 16, "a" * 31, "")


def _plant_instance(run_id: str, instance_id: str, step: str = "s9") -> None:
    """Write a checkpoint row directly, the way in-container code could."""
    con = store.connect()
    with con:
        con.execute("INSERT OR IGNORE INTO runs(run_id, repo_root) VALUES (?, '')",
                    (run_id,))
        con.execute("INSERT OR REPLACE INTO checkpoints"
                    "(run_id, instance_id, step, payload, size) VALUES (?, ?, ?, ?, 2)",
                    (run_id, instance_id, step, b"{}"))
    con.close()


@pytest.mark.parametrize("planted", _POISONED_IDS)
def test_a_poisoned_instance_id_is_refused_on_read(planted):
    """Regression guard: the row's instance_id came back verbatim and --resume adopted it,
    so the run's report/SARIF/errlog were written wherever it pointed."""
    _plant_instance(RID, planted)

    with pytest.raises(store.StateIntegrityError):
        store.latest_instance_with_step(RID, "s9")
    with pytest.raises(store.StateIntegrityError):
        store.begin_instance(RID, resume=True)


@pytest.mark.parametrize("planted", _POISONED_IDS)
def test_a_poisoned_instance_id_never_becomes_an_artifacts_path(planted, tmp_path):
    """The second half of the same chain: even handed in directly, an id this code
    could not have minted must not compose a host path."""
    with pytest.raises(store.StateIntegrityError):
        store.state_artifacts_dir("r" * 32, planted)


def test_an_absolute_instance_id_never_becomes_an_artifacts_path(
        tmp_path, monkeypatch):
    """Regression guard: `Path(state)/"artifacts"/"/abs"` IS `/abs`, and the directory was
    created (and chmod 700'd) there. Kept tmp-local so the test owns what it asserts."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    escape = tmp_path / "escape"

    with pytest.raises(store.StateIntegrityError):
        store.state_artifacts_dir("r" * 32, str(escape))
    _plant_instance(RID, str(escape))
    with pytest.raises(store.StateIntegrityError):
        store.latest_instance_with_step(RID, "s9")
    assert not escape.exists()


def test_a_minted_instance_id_and_the_legacy_sentinel_still_work():
    """The accept-list must not break the two ids that are real: a token_hex(16) and
    the pre-v4 sentinel every legacy row carries."""
    minted = store.new_instance_id()
    for inst in (minted, store.LEGACY_INSTANCE_ID):
        _plant_instance(RID, inst)
        assert store.latest_instance_with_step(RID, "s9") == inst
        assert store.state_artifacts_dir(RID, inst).is_dir()


@pytest.mark.parametrize("part", ["/etc", "..", ".", "a/b", "a\\b", ""])
def test_ensure_state_dir_refuses_an_unsafe_component(part, tmp_path, monkeypatch):
    """Defence in depth behind the id accept-list: no component may be absolute,
    traverse, or carry a separator. Regression guard: a loop that joined `parts` raw."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    with pytest.raises(store.StateIntegrityError):
        store.ensure_state_dir("artifacts", part)


@posix_only
def test_ensure_state_dir_refuses_a_symlinked_component(tmp_path, monkeypatch):
    """Regression guard: mkdir(exist_ok=True) accepts an existing symlink-to-directory
    because is_dir() follows it, and _tighten_mode then chmods through the link — so
    in-container code could redirect a host-side artifact write with no DB write at all.
    """
    root = tmp_path / "state"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    victim = tmp_path / "victim"
    victim.mkdir(mode=0o755)
    planted = store.ensure_state_dir("artifacts") / ("a" * 32)
    planted.symlink_to(victim)

    with pytest.raises(store.StateIntegrityError):
        store.state_artifacts_dir("a" * 32, "b" * 32)   # unrelated run, same tree
    with pytest.raises(store.StateIntegrityError):
        store.ensure_state_dir("artifacts", "a" * 32)
    assert _mode(victim) == 0o755, "chmod must not have followed the link"


@posix_only
def test_a_symlinked_state_root_is_refused(tmp_path, monkeypatch):
    """Merged behaviour: the store refuses a symlinked state root outright (StoreError), the
    same refusal it applies to a symlinked level beneath the root — a symlinked root is an
    operator fix, not something to silently follow."""
    real = tmp_path / "shared-state"
    real.mkdir()
    link = tmp_path / "state-link"
    link.symlink_to(real, target_is_directory=True)
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(link))

    with pytest.raises(store.StoreError):
        store.state_artifacts_dir("a" * 32, "b" * 32)


@posix_only
def test_run_lock_refuses_a_symlinked_lock_file(tmp_path, monkeypatch):
    """Regression guard: O_CREAT with no O_NOFOLLOW followed the planted link and created
    the file at its target, owned by the host user."""
    root = tmp_path / "state"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    victim = tmp_path / "victim-file"
    (store.ensure_state_dir("locks") / "abc.lock").symlink_to(victim)

    with pytest.raises(store.StateIntegrityError), store.run_lock("abc"):
        pass
    assert not victim.exists()


def test_delete_run_also_removes_the_runs_artifacts(tmp_path):
    """Regression guard: gc deleted DB rows only, so the report, SARIF, findings.json and
    error log — all of which quote scanned source — outlived the eviction forever."""
    run_id, inst = "a" * 32, "b" * 32
    store.register_run(run_id, repo_root="/r")
    out = store.state_artifacts_dir(run_id, inst)
    (out / "repo_report.md").write_text("# findings\n", encoding="utf-8")

    assert store.delete_run(run_id) is True
    assert not store.state_artifacts_root(run_id).exists()
    assert store.state_root().is_dir()          # the tree above it is untouched


def test_purging_artifacts_of_a_run_that_has_none_is_a_no_op():
    assert store.purge_run_artifacts("c" * 32) == 0


def test_check_run_id_accepts_what_run_id_for_mints():
    store.check_run_id("a" * 32)
    store.check_run_id(ck.run_id_for("/some/repo"))


@pytest.mark.parametrize("planted", [
    "ba\x00d",          # control char: a weaker check ACCEPTED it, then ValueError inside os.open
    "run-gc",           # a plausible-looking name this code never mints
    "",
    ".", "..", "../../escape",
    "/etc/passwd", "a/b", "a\\b",
    "a" * 31, "a" * 33,
    "A" * 32,           # uppercase hex is not what hexdigest() produces
    "g" * 32,           # right length, not hex
    " " + "a" * 31,
])
def test_check_run_id_refuses_every_id_it_could_not_have_minted(planted):
    """Regression guard for the control-char case: check_run_id only asked for a single path
    component, so ``"ba\\x00d"`` passed and ``run_lock``'s ``os.open`` then raised an
    untyped ValueError — a bare traceback out of ``vvaharness gc``."""
    with pytest.raises(store.StateIntegrityError):
        store.check_run_id(planted)


def test_the_run_id_refusal_advises_something_the_operator_can_do(tmp_path):
    """The advice used to be ``vvaharness gc`` — the command that just refused, and one
    that cannot reach a planted row anyway (``gc --run <path>`` hashes the path)."""
    with pytest.raises(store.StateIntegrityError) as excinfo:
        store.check_run_id("run-gc")
    msg = str(excinfo.value)
    assert "vvaharness gc" not in msg
    assert str(tmp_path) in msg          # the state dir to remove (autouse fixture)


@pytest.mark.parametrize("planted", ["/etc", "..", "", "a/b"])
def test_state_artifacts_root_validates_its_run_id(planted):
    """Regression guard: no validation at all — ``state_artifacts_root("/etc")`` was
    ``Path("/etc")``, right beside the validated ``state_artifacts_dir``."""
    with pytest.raises(store.StateIntegrityError):
        store.state_artifacts_root(planted)


@posix_only
def test_purging_refuses_to_follow_a_symlinked_artifacts_dir(tmp_path, monkeypatch):
    """gc must not become the deletion primitive: a planted link is unlinked, never
    walked into."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep.txt").write_text("keep", encoding="utf-8")
    run_id = "d" * 32
    store.ensure_state_dir("artifacts")
    store.state_artifacts_root(run_id).symlink_to(victim, target_is_directory=True)

    assert store.purge_run_artifacts(run_id) == 0
    assert not store.state_artifacts_root(run_id).exists()   # link gone
    assert (victim / "keep.txt").exists()                    # target untouched


@pytest.mark.parametrize("shape", ["absolute", "traversal"])
def test_purging_refuses_a_run_id_that_is_not_a_path_component(
        shape, tmp_path, monkeypatch):
    """Regression guard: an ABSOLUTE run_id discarded the base in BOTH the rmtree target and
    the containment comparison, so the guard agreed with itself and gc deleted an
    arbitrary host tree. run_id comes out of the container-writable ``runs`` table."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    victim = tmp_path / "victim-tree"
    (victim / "sub").mkdir(parents=True)
    (victim / "keep.txt").write_text("keep", encoding="utf-8")
    (victim / "sub" / "deep.txt").write_text("deep", encoding="utf-8")
    run_id = str(victim) if shape == "absolute" else f"../../{victim.name}"

    with pytest.raises(store.StateIntegrityError):
        store.purge_run_artifacts(run_id)
    assert (victim / "keep.txt").exists()
    assert (victim / "sub" / "deep.txt").exists()


@posix_only
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0,
                   reason="root ignores directory permissions")
def test_a_failed_purge_reports_zero_and_warns(tmp_path, monkeypatch, capsys):
    """A purge that could not delete must not report an eviction: the report and
    *_errors.jsonl quote scanned source, so a survivor has to be visible."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    # A failure the purge cannot repair: it gives a directory back to its owner, so not this way
    monkeypatch.setattr("vvaharness.orchestrator.store._db._owner_dir_access", lambda _path: None)
    run_id, inst = "e" * 32, "f" * 32
    out = store.state_artifacts_dir(run_id, inst)
    (out / "repo_report.md").write_text("# findings\n", encoding="utf-8")
    os.chmod(out, 0o500)                       # children cannot be unlinked
    try:
        assert store.purge_run_artifacts(run_id) == 0
        assert "could not fully delete" in capsys.readouterr().err
        assert (out / "repo_report.md").exists()
    finally:
        os.chmod(out, 0o700)


@posix_only
def test_connect_refuses_a_symlinked_state_database(tmp_path, monkeypatch):
    """Regression guard: exists() and sqlite3.connect() both follow, so a link planted in the
    container-writable state dir got the whole DB created at the attacker's path."""
    root = tmp_path / "state"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(root))
    store.ensure_state_dir()
    victim = tmp_path / "VICTIM.db"
    store.db_path().symlink_to(victim)

    with pytest.raises(store.StoreError):
        store.connect()
    assert not victim.exists()


@posix_only
def test_tightening_never_chmods_through_a_symlink(tmp_path, capsys):
    """The other half of the DB fix: connect() tightens -wal/-shm/-journal BY NAME, and
    chmod follows a link planted at one of those names. Regression guard: `stat()` follows."""
    victim = tmp_path / "victim-file"
    victim.write_text("x", encoding="utf-8")
    os.chmod(victim, 0o644)
    planted = tmp_path / "vvaharness.db-wal"
    planted.symlink_to(victim)

    store._tighten_mode(planted, 0o600)        # never raises
    assert _mode(victim) == 0o644              # chmod did not follow the link
    assert "it is a symlink" in capsys.readouterr().err


@pytest.mark.parametrize("outcome", ["error", "halted", "uninvestigated", "failed"])
def test_s4_stage_complete_is_false_for_any_unresolved_unit_failure(outcome):
    """An unresolved unit failure must not let --resume trust the checkpoint as a finished stage."""
    assert not ck.s4_stage_complete(
        {"findings": [], "outcomes": {"a": "completed", "b": outcome}})


@pytest.mark.parametrize("outcome", ["completed", "skipped", "guardrail"])
def test_s4_stage_complete_is_true_for_benign_outcomes(outcome):
    """Deterministic-for-the-config outcomes are not retry-worthy on a plain --resume."""
    assert ck.s4_stage_complete(
        {"findings": [], "outcomes": {"a": "completed", "b": outcome}})


def test_s4_stage_complete_true_for_empty_outcomes():
    assert ck.s4_stage_complete({"findings": [], "outcomes": {}})
