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

"""Per-run_id advisory lock: refuse a second concurrent scan of the same target,
plus the per-invocation instance wiring the locked body owns."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from vvaharness import config as config_mod
from vvaharness.models import (
    ContextPackage,
    FinalReport,
    Finding,
    RankedFinding,
    Severity,
    TaskManifest,
)
from vvaharness.orchestrator import scan, store
from vvaharness.orchestrator.checkpoints import load_ckpt, run_id_for, save_ckpt


def _args(config_path: Path, *, resume: bool = False,
          stop_after: str | None = "s6") -> SimpleNamespace:
    return SimpleNamespace(
        resume=resume,
        stop_after=stop_after,
        config=str(config_path),
        auto_step1=False,
    )


def _cfg():
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["step2"]["enabled"] = False
    cfg._data["scan_progress"]["enabled"] = False
    return cfg, config_path


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    return repo


@pytest.fixture(autouse=True)
def _isolate_state(monkeypatch, tmp_path):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    # No instance begun: the legacy default every unqualified read/write falls back to.
    monkeypatch.setattr(store, "_CURRENT_INSTANCE", None)


def _status(run_id: str, instance_id: str) -> str | None:
    con = store.connect()
    try:
        row = con.execute(
            "SELECT status FROM run_instances WHERE run_id = ? AND instance_id = ?",
            (run_id, instance_id)).fetchone()
    finally:
        con.close()
    return row[0] if row else None


def _stub_through_s8(monkeypatch, repo: Path) -> None:
    """Stub S0-S8 so the locked body reaches the report write (and the instance
    lifecycle calls around it) with one verified finding."""
    finding = Finding(
        chunk_id="chunk-01", file="app.py", line_start=1, line_end=1,
        vuln_class="other", title="finding", description="description",
        code_snippet="sink(value)", confidence=0.9,
    )
    report = FinalReport(
        repo_root=str(repo),
        findings=[RankedFinding(finding=finding, severity=Severity.HIGH,
                                exploitability_notes="notes")],
        chains=[], raw_findings_count=1, summary="test",
    )
    monkeypatch.setattr(scan, "load_cves", lambda *a, **k: [])
    monkeypatch.setattr(scan, "load_controls", lambda *a, **k: [])
    monkeypatch.setattr(scan, "_load_app_profile", lambda *a: (None, None))
    monkeypatch.setattr(scan, "_ev_prep", lambda *a, **k: None)
    monkeypatch.setattr(scan, "_enrich_findings", lambda *a, **k: None)
    monkeypatch.setattr(scan, "_prune_ev_replays", lambda *a, **k: None)
    monkeypatch.setattr(scan.s0_seed, "run",
                        lambda *a, **k: scan.s0_seed.SeedPackage())
    monkeypatch.setattr(
        scan.s1_preprocess, "run",
        lambda *a, **k: ContextPackage(repo_root=str(repo), language="python",
                                      all_files=["app.py"]))
    monkeypatch.setattr(scan.s3_decompose, "run",
                        lambda *a, **k: TaskManifest(units=[]))
    monkeypatch.setattr(scan.s4_deepdive, "run",
                        lambda *a, **k: ([finding], {"chunk-01": "completed"}))
    monkeypatch.setattr(scan.s5, "run", lambda *a, **k: ([finding], []))
    monkeypatch.setattr(scan.s6_verify, "run", lambda *a, **k: ([finding], []))
    monkeypatch.setattr(scan.s7_dedup, "run",
                        lambda *a, **k: ([finding], []))
    monkeypatch.setattr(scan.s8_chain, "run", lambda *a, **k: report)


# ── store.run_lock ────────────────────────────────────────────────────────────

def test_run_lock_refuses_second_holder_then_reacquires_after_release():
    """A second acquire on the same run_id, while the first fd is still open,
    must NOT block and must yield False; after release, it succeeds again."""
    with store.run_lock("abc123") as first:
        assert first is True
        with store.run_lock("abc123") as second:
            assert second is False
    with store.run_lock("abc123") as again:
        assert again is True


def test_run_lock_is_scoped_per_run_id():
    with store.run_lock("target-a") as a, store.run_lock("target-b") as b:
        assert a is True and b is True


def test_run_lock_file_lives_under_the_state_dir(tmp_path):
    with store.run_lock("abc123") as held:
        assert held is True
        assert (tmp_path / "state" / "locks" / "abc123.lock").is_file()


def test_run_lock_is_released_when_the_body_raises():
    """The lock must not outlive a crashed scan: `with` covers every exit path."""
    with pytest.raises(RuntimeError):
        with store.run_lock("abc123") as held:
            assert held is True
            raise RuntimeError("stage blew up")
    with store.run_lock("abc123") as again:
        assert again is True


# ── scan_repo gating ──────────────────────────────────────────────────────────

def test_concurrent_scan_of_same_repo_is_refused_not_raced(tmp_path, monkeypatch,
                                                           capsys):
    """Regression guard: without locking in scan_repo, a second call while the first
    "holds" the run proceeds and runs every stage a second time instead of being
    refused with exit_code=2.

    Simulates the second scan by holding the lock manually (as if another
    process already had it) and then calling the public entry point.
    """
    repo = _repo(tmp_path)
    cfg, config_path = _cfg()
    run_id = run_id_for(repo)

    calls: list[str] = []
    monkeypatch.setattr(
        scan, "_scan_repo_locked",
        lambda *a, **kw: calls.append("ran") or scan.ScanOutcome(None, 0))

    with store.run_lock(run_id) as held:
        assert held is True
        outcome = scan.scan_repo(repo, "repo", None, _args(config_path), cfg)

    assert calls == [], "the locked body must not run while another holder has the lock"
    assert outcome.exit_code == 2
    assert outcome.report_path is None
    assert "scan already in progress for this repo" in capsys.readouterr().err


@pytest.mark.usefixtures("sandbox_image_marker")
def test_a_contained_scan_leaves_the_run_lock_to_the_host_gate(tmp_path, monkeypatch):
    """Contained, the gate holds the lock on the host; on Linux the mount shares it, so
    taking it again inside would refuse every contained scan."""
    repo = _repo(tmp_path)
    cfg, config_path = _cfg()
    monkeypatch.setenv("VVAHARNESS_IN_SANDBOX", "ab" * 16)

    calls: list[str] = []
    monkeypatch.setattr(
        scan, "_scan_repo_locked",
        lambda *a, **kw: calls.append("ran") or scan.ScanOutcome(None, 0))

    with store.run_lock(run_id_for(repo)):
        outcome = scan.scan_repo(repo, "repo", None, _args(config_path), cfg)

    assert calls == ["ran"]
    assert outcome.exit_code == 0


def test_lock_releases_after_scan_so_a_later_scan_proceeds(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    cfg, config_path = _cfg()

    calls: list[str] = []
    monkeypatch.setattr(
        scan, "_scan_repo_locked",
        lambda *a, **kw: calls.append("ran") or scan.ScanOutcome(Path("r.md"), 0))

    first = scan.scan_repo(repo, "repo", None, _args(config_path), cfg)
    second = scan.scan_repo(repo, "repo", None, _args(config_path), cfg)

    assert calls == ["ran", "ran"]
    assert first.exit_code == 0
    assert second.exit_code == 0


def test_a_scan_of_another_target_is_not_blocked(tmp_path, monkeypatch):
    """The lock is per-target intent, not a global mutex: a batch of different
    repos must still run while one run_id is held."""
    repo = _repo(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    cfg, config_path = _cfg()

    calls: list[str] = []
    monkeypatch.setattr(
        scan, "_scan_repo_locked",
        lambda *a, **kw: calls.append("ran") or scan.ScanOutcome(None, 0))

    with store.run_lock(run_id_for(repo)):
        outcome = scan.scan_repo(other, "other", None, _args(config_path), cfg)

    assert calls == ["ran"]
    assert outcome.exit_code == 0


# ── instance wiring inside the locked body ─────────────────────────────────────

def test_a_fresh_scan_mints_its_own_instance_and_completes_it(tmp_path, monkeypatch):
    """Regression guard: when nothing called begin_instance, every scan
    wrote under the ``legacy`` instance and no run_instances row existed at all."""
    repo = _repo(tmp_path)
    cfg, config_path = _cfg()
    run_id = run_id_for(repo)
    _stub_through_s8(monkeypatch, repo)

    outcome = scan.scan_repo(repo, "repo", None,
                             _args(config_path, stop_after="s8"), cfg)

    inst = store.current_instance_id()
    assert inst != store.LEGACY_INSTANCE_ID
    assert outcome.report_path is not None
    assert load_ckpt(None, run_id, "s8", quiet=True, instance_id=inst) is not None
    # Report written ⇒ the instance is finished, so a later --resume prefers it.
    assert _status(run_id, inst) == str(store.InstanceStatus.COMPLETED)


def test_a_second_fresh_scan_gets_its_own_instance_and_purges_the_first(tmp_path,
                                                                       monkeypatch):
    """Two sequential fresh scans: separate instances (so neither overwrites the
    other's rows mid-write), and the second's reset really does clear the first's —
    Regression guard: reset_run deleted only the just-minted empty instance
    and every prior instance's rows accumulated until age-based gc."""
    repo = _repo(tmp_path)
    cfg, config_path = _cfg()
    run_id = run_id_for(repo)
    _stub_through_s8(monkeypatch, repo)

    scan.scan_repo(repo, "repo", None, _args(config_path, stop_after="s8"), cfg)
    first = store.current_instance_id()
    scan.scan_repo(repo, "repo", None, _args(config_path, stop_after="s8"), cfg)
    second = store.current_instance_id()

    assert first != second
    assert load_ckpt(None, run_id, "s8", quiet=True, instance_id=first) is None
    assert load_ckpt(None, run_id, "s8", quiet=True, instance_id=second) is not None
    # Nothing stale left for --resume to adopt: only the surviving instance.
    assert store.begin_instance(run_id, resume=True) == second


def test_resume_adopts_the_instance_the_checkpoints_belong_to(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    cfg, config_path = _cfg()
    run_id = run_id_for(repo)
    _stub_through_s8(monkeypatch, repo)

    scan.scan_repo(repo, "repo", None, _args(config_path, stop_after="s8"), cfg)
    fresh = store.current_instance_id()
    monkeypatch.setattr(store, "_CURRENT_INSTANCE", None)

    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s8"), cfg)

    assert store.current_instance_id() == fresh
    assert load_ckpt(None, run_id, "s8", quiet=True, instance_id=fresh) is not None


def test_stop_after_ev_adopts_the_existing_instance(tmp_path, monkeypatch):
    """`--stop-after ev` is a preflight that writes only the ev_collection row.

    Minting a fresh instance there would leave the newest instance holding that row
    alone, and a later ``--resume`` — which adopts the newest instance with
    checkpoints — would lose the prior scan's s1..s9. Red with a plain
    ``begin_instance(run_id, resume=args.resume)`` at the wiring site.
    """
    repo = _repo(tmp_path)
    cfg, config_path = _cfg()
    run_id = run_id_for(repo)

    prior = store.begin_instance(run_id)
    save_ckpt(None, run_id, "s1",
              ContextPackage(repo_root=str(repo), language="python",
                             all_files=["app.py"]), quiet=True)
    store.finish_instance(run_id, prior)
    monkeypatch.setattr(store, "_CURRENT_INSTANCE", None)

    seen: list[str] = []
    monkeypatch.setattr(scan, "_ev_prep",
                        lambda *a, **k: seen.append(store.current_instance_id()))

    outcome = scan.scan_repo(repo, "repo", None,
                             _args(config_path, stop_after="ev"), cfg)

    assert outcome.exit_code == 0
    assert seen == [prior], "the preflight must write into the instance holding s1..s9"
    # A preflight computes nothing, so it must not rewrite the run's lifecycle either.
    assert _status(run_id, prior) == str(store.InstanceStatus.COMPLETED)
    assert store.begin_instance(run_id, resume=True) == prior
