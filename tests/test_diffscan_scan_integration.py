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

"""End-to-end diff-scan wiring in scan_repo(): the S3->S4 unit filter,
checkpoint identity on --resume, and the ledger/metrics
seams that must not break. Uses a real git repo and a real build_graph
rather than mocking the graph away, because a fake graph
cannot catch what a real one does."""
from __future__ import annotations

import json
import shlex
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from vvaharness import config as config_mod
from vvaharness.models import (
    ContextPackage,
    FinalReport,
    Finding,
    InvestigationUnit,
    RankedFinding,
    TaskManifest,
    Threat,
    ThreatModel,
)
from vvaharness.models.scan import SeedPackage
from vvaharness.codegraph import build as graph_build
from vvaharness.diffscan.plan import load_reference
from vvaharness.orchestrator import scan
from vvaharness.orchestrator import store as _store
from vvaharness.orchestrator.checkpoints import DIFF_PLAN_STEP, load_ckpt, repo_id_for, save_ckpt
from vvaharness.orchestrator.entry import build_parser


def _latest_scan(repo: Path) -> str:
    """The scan the repo's most recent invocation opened, which holds that run's checkpoints."""
    scan_id = _store.latest_scan(repo_id_for(repo))
    assert scan_id is not None
    return scan_id


@pytest.fixture(autouse=True)
def _tiny_graph_is_not_degenerate(monkeypatch):
    # The real graph of these 2-3 file repos has a handful of nodes, under the gate's floor of
    # 10 -- without this every test here would force a full scan via graph_degenerate before it
    # ever reached the unit filter it means to exercise.
    monkeypatch.setattr(graph_build, "MIN_GRAPH_NODES_FOR_GATE", 1)


def _git(repo: Path, *args: str) -> str:
    out = subprocess.run(["git", "-C", str(repo), *args], check=True,
                         capture_output=True, text=True)
    return out.stdout.strip()


def _git_init(repo: Path) -> None:
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "init"], check=True, capture_output=True)


def _args(config_path: Path, *, resume: bool = False, stop_after: str = "s9",
         diff_base: str | None = None, diff_file: str | None = None,
         diff_reference: str | None = None, force_full: bool = False) -> SimpleNamespace:
    return SimpleNamespace(
        resume=resume, stop_after=stop_after, config=str(config_path), auto_step1=False,
        diff_base=diff_base, diff_file=diff_file, diff_reference=diff_reference,
        force_full=force_full,
    )


def _finding(**kw) -> Finding:
    base = dict(chunk_id="chunk-01", file="a.py", line_start=1, line_end=1,
               vuln_class="other", title="finding", description="d", code_snippet="x()")
    base.update(kw)
    return Finding(**base)


def _unit(uid: str, files: list[str]) -> InvestigationUnit:
    return InvestigationUnit(
        id=uid, threat="t", surface="s", actor="external", asset="a",
        impact="low", likelihood="low", files=files,
    )


@pytest.fixture
def repo_with_two_commits(tmp_path, monkeypatch):
    """A git repo with a_file.py and unrelated.py, both committed, then a_file.py
    modified in the working tree. Returns (repo, base_sha)."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "unrelated.py").write_text("y = 1\n", encoding="utf-8")
    _git_init(repo)
    base_sha = _git(repo, "rev-parse", "HEAD")
    (repo / "a.py").write_text("x = 2\n", encoding="utf-8")
    return repo, base_sha


def _stub_units_and_findings(monkeypatch, calls: list[str], *,
                             units: list[InvestigationUnit]) -> None:
    """Stubs S0-S3 and S4/S5/S6/S7, with REAL units (so the diff-scan unit filter has
    something to partition)."""
    monkeypatch.setattr(scan, "load_cves", lambda *a, **k: [])
    monkeypatch.setattr(scan, "load_controls", lambda *a, **k: [])
    monkeypatch.setattr(scan, "_load_app_profile", lambda *a: (None, None))
    monkeypatch.setattr(scan, "_ev_prep", lambda *a, **k: None)
    monkeypatch.setattr(scan, "_enrich_findings", lambda *a, **k: None)
    monkeypatch.setattr(scan, "_prune_ev_replays", lambda *a, **k: None)
    monkeypatch.setattr(scan.s0_seed, "run",
                        lambda *a, **k: calls.append("s0") or SeedPackage(
                            all_files=["a.py", "unrelated.py"]))
    monkeypatch.setattr(scan.s2, "run", lambda *a, **k: ThreatModel(threats=[
        Threat(id="t1", threat="t", actor="remote_unauth", surface="s",
              surface_files=["a.py", "unrelated.py"], asset="x",
              impact="high", likelihood="likely")]))
    monkeypatch.setattr(scan.s1_preprocess, "run",
                        lambda repo, cfg, cves, controls, seed=None, graph_handle=None:
                            calls.append("s1") or ContextPackage(
                                repo_root=str(repo), language="python",
                                all_files=["a.py", "unrelated.py"]))
    monkeypatch.setattr(scan.s3_decompose, "run",
                        lambda *a, **k: calls.append("s3") or TaskManifest(units=units))

    def _s4_run(sorted_units, ctx, cfg, **kwargs):
        calls.append("s4")
        outcomes = {u.id: "completed" for u in sorted_units}
        s4_findings = [_finding(file=u.files[0], chunk_id=f"chunk-{u.id}", origin="investigation")
                      for u in sorted_units]
        return s4_findings, outcomes

    monkeypatch.setattr(scan.s4_deepdive, "run", _s4_run)
    monkeypatch.setattr(scan.s5, "run",
                        lambda findings, ctx, cfg, **kw: (calls.append("s5") or (findings, [])))
    monkeypatch.setattr(scan.s6_verify, "run",
                        lambda findings, ctx, cfg, **k:
                            (calls.append("s6") or (findings, [])))
    monkeypatch.setattr(scan.s7_dedup, "run",
                        lambda findings, cfg, ctx=None, **k:
                            (calls.append("s7") or (findings, [])))

    def _s8_run(findings, ctx, cfg, *, dropped=None, raw_findings_count=0, metrics=None, **k):
        calls.append("s8")
        ranked = [RankedFinding(finding=f, severity=f.severity, exploitability_notes="")
                 for f in findings]
        return FinalReport(repo_root=ctx.repo_root, findings=ranked, chains=[],
                           dropped=dropped or [], raw_findings_count=raw_findings_count,
                           metrics=metrics, summary="test")

    monkeypatch.setattr(scan.s8_chain, "run", _s8_run)

    def _s9_run(report, sarif_path, **k):
        calls.append("s9")
        Path(sarif_path).write_text("{}", encoding="utf-8")
        return sarif_path

    monkeypatch.setattr(scan.s9_sarif, "run", _s9_run)


def _cfg(config_path: Path, **diff_scan_overrides) -> config_mod.Config:
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    cfg._data.setdefault("diff_scan", {}).update(diff_scan_overrides)
    return cfg


_DEFAULT_PROFILE = Path("vvaharness/config/profiles/default.yaml").resolve()


def test_diff_scan_filters_out_of_scope_units(repo_with_two_commits, monkeypatch):
    repo, base_sha = repo_with_two_commits
    calls: list[str] = []
    in_scope_unit = _unit("u-in", files=["a.py"])
    out_of_scope_unit = _unit("u-out", files=["unrelated.py"])
    _stub_units_and_findings(monkeypatch, calls, units=[in_scope_unit, out_of_scope_unit])

    cfg = _cfg(_DEFAULT_PROFILE, closure_depth=0, max_changed_ratio=0.9)
    outcome = scan.scan_repo(
        repo, "repo", None,
        _args(_DEFAULT_PROFILE, diff_base=base_sha, stop_after="s8"), cfg)

    scan_id = _latest_scan(repo)
    s4_ckpt = load_ckpt(None, scan_id, "s4")
    assert s4_ckpt["outcomes"]["u-in"] == "completed"
    assert s4_ckpt["outcomes"]["u-out"] == "out_of_diff_scope"

    # Only the in-scope unit was investigated, so only it produced a finding
    s5_ckpt = load_ckpt(None, scan_id, "s5")
    assert {f.file for f in s5_ckpt["findings"]} == {"a.py"}
    assert outcome.exit_code == 0


def test_diff_plan_checkpoint_is_saved_and_resumable(repo_with_two_commits, monkeypatch):
    # Stops at s4, BEFORE findings.json is written (~scan.py:1035): a diff scan's own
    # output would otherwise become the next bare --resume's auto-detected
    # --diff-reference default (the untracked-default rule in
    # _resolve_diff_reference), which correctly invalidates the cached plan on its
    # own merits -- a different scenario from the one this test means to isolate,
    # which is "nothing about the inputs changed, so the cached plan must be reused
    # as-is."
    repo, base_sha = repo_with_two_commits
    calls: list[str] = []
    unit = _unit("u1", files=["a.py"])
    _stub_units_and_findings(monkeypatch, calls, units=[unit])
    cfg = _cfg(_DEFAULT_PROFILE, closure_depth=0, max_changed_ratio=0.9)

    scan.scan_repo(repo, "repo", None,
                   _args(_DEFAULT_PROFILE, diff_base=base_sha, stop_after="s4"), cfg)
    scan_id = _latest_scan(repo)
    plan1 = load_ckpt(None, scan_id, DIFF_PLAN_STEP)
    assert plan1.mode == "diff"
    assert plan1.changed == ["a.py"]

    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(_DEFAULT_PROFILE, resume=True, diff_base=base_sha, stop_after="s4"),
                   cfg)
    plan2 = load_ckpt(None, _latest_scan(repo), DIFF_PLAN_STEP)
    assert plan2.identity == plan1.identity
    # s0-s4 fully resumed from checkpoint: a cached, non-stale plan must not force
    # s0/s3/s4 to re-run.
    assert calls == []


def test_the_printed_resume_command_resumes_the_diff_scan(repo_with_two_commits, monkeypatch,
                                                          capsys):
    """Run as printed, from another directory and after the named branch moved, the resume
    command reuses every stage of the diff scan."""
    repo, base_sha = repo_with_two_commits
    calls: list[str] = []
    _stub_units_and_findings(monkeypatch, calls, units=[_unit("u1", files=["a.py"])])
    cfg = _cfg(_DEFAULT_PROFILE, closure_depth=0, max_changed_ratio=0.9)
    (repo.parent / "reference findings.json").write_text(
        FinalReport(repo_root=str(repo), findings=[], chains=[], summary="reference",
                    git_sha=base_sha).model_dump_json(), encoding="utf-8")
    _git(repo, "branch", "base", base_sha)
    monkeypatch.chdir(repo.parent)

    scan.scan_repo(repo, "repo", None,
                   _args(_DEFAULT_PROFILE, diff_base="base",
                         diff_reference="reference findings.json", stop_after="s7"), cfg)
    hint = capsys.readouterr().err.split("resume with: ", 1)[1].splitlines()[0]
    tokens = shlex.split(hint)
    assert tokens[:2] == ["vvaharness", "scan"]
    parsed = build_parser().parse_args(tokens[2:])
    moved = _git(repo, "-c", "user.email=t@t", "-c", "user.name=t",
                 "commit-tree", "HEAD^{tree}", "-m", "moved")
    _git(repo, "branch", "-f", "base", moved)
    (repo.parent / "elsewhere").mkdir()
    monkeypatch.chdir(repo.parent / "elsewhere")

    calls.clear()
    outcome = scan.scan_repo(repo, "repo", None, _args(
        Path(parsed.config), resume=parsed.resume, diff_base=parsed.diff_base,
        diff_file=parsed.diff_file, diff_reference=parsed.diff_reference,
        force_full=parsed.force_full, stop_after="s7"), cfg)
    assert (outcome.exit_code, calls) == (0, [])


def test_a_resume_refuses_a_reference_that_holds_the_scans_own_report(repo_with_two_commits,
                                                                       monkeypatch):
    """The scan writes its report over the default reference, so a resume exits 2: a new diff
    scan against that report would read the changes as existing."""
    repo, base_sha = repo_with_two_commits
    calls: list[str] = []
    _stub_units_and_findings(monkeypatch, calls, units=[_unit("u1", files=["a.py"])])
    cfg = _cfg(_DEFAULT_PROFILE, closure_depth=0, max_changed_ratio=0.9)
    (repo / "security-scan").mkdir()
    (repo / "security-scan" / "findings.json").write_text(
        FinalReport(repo_root=str(repo), findings=[], chains=[], summary="reference",
                    git_sha=base_sha).model_dump_json(), encoding="utf-8")

    scan.scan_repo(repo, "repo", None, _args(_DEFAULT_PROFILE, diff_base=base_sha), cfg)
    calls.clear()
    outcome = scan.scan_repo(repo, "repo", None,
                             _args(_DEFAULT_PROFILE, resume=True, diff_base=base_sha), cfg)
    assert (outcome.exit_code, calls) == (2, [])


def _diff_scan_over_a_full_report(repo, base_sha, monkeypatch, calls: list[str]):
    """One diff scan against a full scan's report at the default reference; returns the cfg."""
    _stub_units_and_findings(monkeypatch, calls, units=[_unit("u1", files=["a.py"])])
    cfg = _cfg(_DEFAULT_PROFILE, closure_depth=0, max_changed_ratio=0.9)
    (repo / "security-scan").mkdir()
    (repo / "security-scan" / "findings.json").write_text(
        FinalReport(repo_root=str(repo), findings=[], chains=[], summary="reference",
                    git_sha=base_sha).model_dump_json(), encoding="utf-8")
    first = scan.scan_repo(repo, "repo", None, _args(_DEFAULT_PROFILE, diff_base=base_sha), cfg)
    assert first.exit_code == 0
    return cfg


def test_a_rerun_of_one_diff_refuses_the_report_the_first_run_wrote(repo_with_two_commits,
                                                                     monkeypatch):
    """The first run writes its report over the default reference, so a new scan of the same
    base and head exits 2 before any stage: it would read what the first run found as existing."""
    repo, base_sha = repo_with_two_commits
    calls: list[str] = []
    cfg = _diff_scan_over_a_full_report(repo, base_sha, monkeypatch, calls)
    assert load_reference(repo / "security-scan" / "findings.json").diff_scan is not None

    calls.clear()
    outcome = scan.scan_repo(repo, "repo", None, _args(_DEFAULT_PROFILE, diff_base=base_sha), cfg)
    assert (outcome.exit_code, calls) == (2, [])


def test_a_chain_of_diff_scans_still_takes_the_last_report_as_its_reference(
        repo_with_two_commits, monkeypatch):
    """A diff scan of a later head compares against the report the last one wrote."""
    repo, base_sha = repo_with_two_commits
    calls: list[str] = []
    cfg = _diff_scan_over_a_full_report(repo, base_sha, monkeypatch, calls)
    first_head = _git(repo, "rev-parse", "HEAD")
    (repo / "a.py").write_text((repo / "a.py").read_text() + "\nz = 3\n", encoding="utf-8")
    _git(repo, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qam", "more")

    calls.clear()
    outcome = scan.scan_repo(repo, "repo", None,
                             _args(_DEFAULT_PROFILE, diff_base=first_head), cfg)
    assert outcome.exit_code == 0
    assert calls


def test_resume_with_diff_flags_newly_added_resets_a_prior_full_scan(repo_with_two_commits,
                                                                      monkeypatch):
    """A plain full scan interrupted at s5, then resumed WITH --diff-base newly
    added, must reset and re-run s4 under the new diff scope -- not silently reuse the
    full-scope s4/s5 checkpoints while treating the new plan as a diff scan."""
    repo, base_sha = repo_with_two_commits
    calls: list[str] = []
    in_scope_unit = _unit("u-in", files=["a.py"])
    out_of_scope_unit = _unit("u-out", files=["unrelated.py"])
    _stub_units_and_findings(monkeypatch, calls, units=[in_scope_unit, out_of_scope_unit])
    cfg = _cfg(_DEFAULT_PROFILE, closure_depth=0, max_changed_ratio=0.9)

    # First run: a PLAIN full scan (no diff flags at all), interrupted after s5.
    scan.scan_repo(repo, "repo", None, _args(_DEFAULT_PROFILE, stop_after="s5"), cfg)
    scan_id = _latest_scan(repo)
    s4_ckpt_before = load_ckpt(None, scan_id, "s4")
    assert set(s4_ckpt_before["outcomes"].values()) == {"completed"}  # no diff scope at all

    calls.clear()
    # Resume the SAME run_id, now WITH --diff-base newly added.
    scan.scan_repo(repo, "repo", None,
                   _args(_DEFAULT_PROFILE, resume=True, diff_base=base_sha, stop_after="s4"),
                   cfg)

    # s4 must have actually RE-RUN under the new diff scope -- not been silently reused
    # from the full-scope checkpoint saved by the first run.
    assert "s4" in calls
    s4_ckpt_after = load_ckpt(None, _latest_scan(repo), "s4")
    assert s4_ckpt_after["outcomes"]["u-in"] == "completed"
    assert s4_ckpt_after["outcomes"]["u-out"] == "out_of_diff_scope"


def test_force_full_overrides_diff_base_in_the_actual_scan(repo_with_two_commits, monkeypatch):
    repo, base_sha = repo_with_two_commits
    calls: list[str] = []
    in_scope_unit = _unit("u-in", files=["a.py"])
    out_of_scope_unit = _unit("u-out", files=["unrelated.py"])
    _stub_units_and_findings(monkeypatch, calls, units=[in_scope_unit, out_of_scope_unit])
    cfg = _cfg(_DEFAULT_PROFILE, closure_depth=0, max_changed_ratio=0.9)

    scan.scan_repo(
        repo, "repo", None,
        _args(_DEFAULT_PROFILE, diff_base=base_sha, force_full=True, stop_after="s8"), cfg)
    scan_id = _latest_scan(repo)
    plan = load_ckpt(None, scan_id, DIFF_PLAN_STEP)
    assert plan.mode == "full"
    assert plan.force_full_reason == "operator_override"
    s4_ckpt = load_ckpt(None, scan_id, "s4")
    # Both units investigated -- force-full means no unit filter at all.
    assert set(s4_ckpt["outcomes"].values()) == {"completed"}


def test_change_ratio_above_cap_forces_full_scan(repo_with_two_commits, monkeypatch):
    repo, base_sha = repo_with_two_commits
    calls: list[str] = []
    unit = _unit("u1", files=["a.py"])
    _stub_units_and_findings(monkeypatch, calls, units=[unit])
    # 1 of 2 inventory files changed = 50%; cap it well below that.
    cfg = _cfg(_DEFAULT_PROFILE, closure_depth=0, max_changed_ratio=0.07)

    scan.scan_repo(repo, "repo", None,
                   _args(_DEFAULT_PROFILE, diff_base=base_sha, stop_after="s8"), cfg)
    scan_id = _latest_scan(repo)
    plan = load_ckpt(None, scan_id, DIFF_PLAN_STEP)
    assert plan.mode == "full"
    assert plan.force_full_reason == "change_ratio"


def test_no_diff_flags_runs_a_fully_normal_full_scan(repo_with_two_commits, monkeypatch):
    repo, _base_sha = repo_with_two_commits
    calls: list[str] = []
    unit = _unit("u1", files=["a.py"])
    _stub_units_and_findings(monkeypatch, calls, units=[unit])
    cfg = _cfg(_DEFAULT_PROFILE)

    scan.scan_repo(repo, "repo", None, _args(_DEFAULT_PROFILE, stop_after="s8"), cfg)
    scan_id = _latest_scan(repo)
    plan = load_ckpt(None, scan_id, DIFF_PLAN_STEP)
    # A plain full scan also saves its own diff_plan checkpoint (mode="full", a
    # real, deterministic identity) -- without this, a later --resume with
    # diff flags newly ADDED would find _cached_plan is None and silently reuse this
    # run's full-scope checkpoints instead of resetting.
    assert plan is not None
    assert plan.mode == "full"
    assert plan.force_full_reason is None
    assert plan.identity  # a real, non-empty digest -- not left at the default ""
    s5_ckpt = load_ckpt(None, scan_id, "s5")
    assert {f.file for f in s5_ckpt["findings"]} == {"a.py"}


def test_resume_with_a_different_diff_base_resets_the_run(repo_with_two_commits, monkeypatch):
    repo, base_sha = repo_with_two_commits
    calls: list[str] = []
    unit = _unit("u1", files=["a.py"])
    _stub_units_and_findings(monkeypatch, calls, units=[unit])
    cfg = _cfg(_DEFAULT_PROFILE, closure_depth=0, max_changed_ratio=0.9)

    scan.scan_repo(repo, "repo", None,
                   _args(_DEFAULT_PROFILE, diff_base=base_sha, stop_after="s8"), cfg)

    # A second, different commit becomes the new base.
    (repo / "a.py").write_text("x = 3\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "second"], check=True, capture_output=True)
    new_base = _git(repo, "rev-parse", "HEAD")

    calls.clear()
    scan.scan_repo(
        repo, "repo", None,
        _args(_DEFAULT_PROFILE, resume=True, diff_base=new_base, stop_after="s8"), cfg)
    # A changed --diff-base must invalidate the cached plan AND everything downstream
    # of it -- s0/s3/s4/s5 must all re-run, never silently reuse stale, wrong-scope work.
    assert "s0" in calls
    assert "s4" in calls


# ---------------------------------------------------------------------------
# End-to-end reconcile() wiring: two successive diff scans, the second one
# using the first's own findings.json as --diff-reference. Exercises the
# full mint -> reconcile -> mint -> coverage-invariant -> write_findings_json
# chain scan.py actually runs, not reconcile.py in isolation.
# ---------------------------------------------------------------------------

def test_two_successive_diff_scans_resolve_new_existing_and_resolved_states(
        repo_with_two_commits, monkeypatch):
    repo, base_sha = repo_with_two_commits
    calls: list[str] = []
    unit_a = _unit("u-a", files=["a.py"])
    _stub_units_and_findings(monkeypatch, calls, units=[unit_a])
    # 1.0, not 0.9: the second commit's own .gitignore addition (needed to keep run 1's
    # security-scan/ output out of git's changed-file count) is itself one more changed
    # file against a tiny walked inventory, pushing the ratio to 100% on a repo this small.
    cfg = _cfg(_DEFAULT_PROFILE, closure_depth=0, max_changed_ratio=1.0)

    # Run 1: diff scan at base_sha. a.py is changed -> unit u-a investigated -> one
    # S4-discovered finding in a.py.
    scan.scan_repo(repo, "repo", None,
                   _args(_DEFAULT_PROFILE, diff_base=base_sha, stop_after="s9"), cfg)

    from vvaharness.orchestrator.findings_json import findings_json_path, read_findings_json

    run1_report = read_findings_json(repo)
    assert run1_report.diff_scan is not None
    assert run1_report.diff_scan.new_count == 1
    assert len(run1_report.findings) == 1
    run1_finding = run1_report.findings[0]
    assert run1_finding.diff.state == "new"

    run1_findings_path = str(findings_json_path(repo))
    # Move run 1's findings.json out of the repo so run 2 doesn't pick it up as the
    # untracked-default --diff-reference candidate on its own -- --diff-reference is
    # passed explicitly below instead, which is the realistic usage this test means
    # to exercise.
    saved_path = repo.parent / "run1_findings.json"
    saved_path.write_text(Path(run1_findings_path).read_text(encoding="utf-8"),
                          encoding="utf-8")

    # A second commit: a.py changes again (the unit's "fix" -- the stub below no longer
    # emits a finding for it), and a brand-new file introduces a fresh issue.
    # security-scan/ (run 1's own output) is gitignored first, so git never sees it as
    # a changed file in this commit and inflates the diff-scan ratio gate.
    (repo / ".gitignore").write_text("security-scan/\n", encoding="utf-8")
    (repo / "a.py").write_text("x = 3  # fixed\n", encoding="utf-8")
    (repo / "new_file.py").write_text("z = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "second"], check=True, capture_output=True)
    new_base = _git(repo, "rev-parse", "HEAD")

    calls.clear()
    unit_a2 = _unit("u-a2", files=["a.py"])     # a.py's unit: investigated, finds nothing
    unit_new = _unit("u-new", files=["new_file.py"])  # the new file's unit: finds something
    monkeypatch.setattr(scan.s0_seed, "run",
                        lambda *a, **k: calls.append("s0") or
                        SeedPackage(all_files=["a.py", "unrelated.py", "new_file.py"]))
    monkeypatch.setattr(scan.s1_preprocess, "run",
                        lambda repo, cfg, cves, controls, seed=None, graph_handle=None:
                            calls.append("s1") or ContextPackage(
                                repo_root=str(repo), language="python",
                                all_files=["a.py", "unrelated.py", "new_file.py"]))
    monkeypatch.setattr(scan.s3_decompose, "run",
                        lambda *a, **k: calls.append("s3") or
                        TaskManifest(units=[unit_a2, unit_new]))

    def _s4_run_v2(sorted_units, ctx, cfg, **kwargs):
        calls.append("s4")
        outcomes = {u.id: "completed" for u in sorted_units}
        # Only the NEW file's unit produces a finding -- a.py's own unit is investigated
        # (outcome "completed") but finds nothing: this is what makes the ORIGINAL a.py
        # finding resolvable (examined_scope: in_scope, absent this scan).
        findings = [_finding(file="new_file.py", chunk_id="chunk-u-new", origin="investigation")
                   for u in sorted_units if u.id == "u-new"]
        return findings, outcomes

    monkeypatch.setattr(scan.s4_deepdive, "run", _s4_run_v2)

    scan.scan_repo(
        repo, "repo", None,
        _args(_DEFAULT_PROFILE, diff_base=new_base, diff_reference=str(saved_path),
             stop_after="s9"),
        cfg)

    run2_report = read_findings_json(repo)
    assert run2_report.diff_scan is not None
    ds = run2_report.diff_scan
    assert ds.new_count == 1       # the new_file.py finding
    assert ds.resolved_count == 1  # the original a.py finding, genuinely gone
    assert len(run2_report.findings) == 1  # resolved findings are dropped, not carried
    assert run2_report.findings[0].finding.file == "new_file.py"
    assert run2_report.findings[0].diff.state == "new"


def test_second_diff_scan_carries_forward_an_uncovered_prior_finding(tmp_path, monkeypatch):
    """The prior finding's file is OUTSIDE this run's diff scope entirely (not changed,
    not pulled in by closure since the reference scan) -- it must carry forward as
    existing, never resolve.

    Builds its own repo (rather than reusing repo_with_two_commits) because the base
    rule in plan.py's _resolve_change_set deliberately widens the effective diff base
    BACK to the reference scan's own git_sha whenever --diff-base is a descendant of it
    -- "a file changed since the reference but not since --diff-base must still be in
    scope." That means a.py must be committed, unchanged, AT the reference's own SHA for
    this test to exercise "truly out of scope" rather than "widened back into scope".
    """
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "unrelated.py").write_text("y = 1\n", encoding="utf-8")
    (repo / ".gitignore").write_text("security-scan/\n", encoding="utf-8")
    _git_init(repo)
    base_sha = _git(repo, "rev-parse", "HEAD")

    calls: list[str] = []
    unit_a = _unit("u-a", files=["a.py"])
    _stub_units_and_findings(monkeypatch, calls, units=[unit_a])
    cfg = _cfg(_DEFAULT_PROFILE, closure_depth=0, max_changed_ratio=1.0)

    # Run 1 scans the repo AT base_sha with no diff flags at all -- this is deliberately
    # a FULL scan (diff_base=None would make it one anyway) so its own git_sha pins
    # exactly to base_sha, with a.py already in its final, unchanging-from-here state.
    scan.scan_repo(repo, "repo", None, _args(_DEFAULT_PROFILE, stop_after="s9"), cfg)

    from vvaharness.orchestrator.findings_json import findings_json_path, read_findings_json

    run1_report = read_findings_json(repo)
    assert run1_report.git_sha == base_sha
    assert len(run1_report.findings) == 1
    saved_path = repo.parent / "run1_findings.json"
    saved_path.write_text(Path(findings_json_path(repo)).read_text(encoding="utf-8"),
                          encoding="utf-8")

    # A second commit touches ONLY unrelated.py -- a.py (where the prior finding lives)
    # is unchanged since base_sha, so it is outside this run's diff scope entirely.
    (repo / "unrelated.py").write_text("y = 2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "second"], check=True, capture_output=True)
    new_base = _git(repo, "rev-parse", "HEAD")

    calls.clear()
    unit_unrelated = _unit("u-unrelated", files=["unrelated.py"])
    _stub_units_and_findings(monkeypatch, calls, units=[unit_unrelated])

    scan.scan_repo(
        repo, "repo", None,
        _args(_DEFAULT_PROFILE, diff_base=new_base, diff_reference=str(saved_path),
             stop_after="s9"),
        cfg)

    run2_report = read_findings_json(repo)
    ds = run2_report.diff_scan
    assert ds.resolved_count == 0
    carried = [rf for rf in run2_report.findings if rf.finding.file == "a.py"]
    assert len(carried) == 1
    assert carried[0].diff.state == "existing"
    assert carried[0].diff.detected_this_scan is False
    assert carried[0].diff.examined_scope == "out_of_scope"


# ---------------------------------------------------------------------------
# Every fallback gets a diff_scan trace with no per-finding classification, and
# resume staleness includes the reference file's own content, not just its path.
# ---------------------------------------------------------------------------

def test_force_full_produces_a_diff_scan_summary_with_no_per_finding_classification(
        repo_with_two_commits, monkeypatch):
    repo, base_sha = repo_with_two_commits
    calls: list[str] = []
    unit = _unit("u1", files=["a.py"])
    _stub_units_and_findings(monkeypatch, calls, units=[unit])
    cfg = _cfg(_DEFAULT_PROFILE, closure_depth=0, max_changed_ratio=0.9)

    scan.scan_repo(
        repo, "repo", None,
        _args(_DEFAULT_PROFILE, diff_base=base_sha, force_full=True, stop_after="s9"), cfg)

    from vvaharness.orchestrator.findings_json import read_findings_json

    report = read_findings_json(repo)
    assert report.diff_scan is not None
    assert report.diff_scan.mode == "full"
    assert report.diff_scan.force_full_reason == "operator_override"
    assert report.diff_scan.base_ref == base_sha
    # No per-finding classification: summarize_fallback never touches report.findings.
    assert all(rf.diff is None for rf in report.findings)


def test_resume_resets_when_the_reference_file_contents_change_at_the_same_path(
        repo_with_two_commits, monkeypatch):
    """An in-place --diff-reference findings.json (same path,
    different bytes -- exactly what every scan's own security-scan/findings.json does to
    itself on the NEXT scan) must invalidate a cached plan on --resume, not just a
    changed path or SHA."""
    repo, base_sha = repo_with_two_commits
    calls: list[str] = []
    unit = _unit("u1", files=["a.py"])
    _stub_units_and_findings(monkeypatch, calls, units=[unit])
    cfg = _cfg(_DEFAULT_PROFILE, closure_depth=0, max_changed_ratio=0.9)

    ref_path = repo.parent / "ref.json"
    ref_path.write_text(
        '{"repo_root": "r", "repo_name": "r", "findings": [], "chains": [], "summary": "s"}',
        encoding="utf-8")

    scan.scan_repo(
        repo, "repo", None,
        _args(_DEFAULT_PROFILE, diff_base=base_sha, diff_reference=str(ref_path),
             stop_after="s4"),
        cfg)

    # Overwrite the SAME path with different (still valid) bytes.
    ref_path.write_text(
        '{"repo_root": "r", "repo_name": "r", "findings": [], "chains": [], "summary": "s2"}',
        encoding="utf-8")

    calls.clear()
    scan.scan_repo(
        repo, "repo", None,
        _args(_DEFAULT_PROFILE, resume=True, diff_base=base_sha, diff_reference=str(ref_path),
             stop_after="s4"),
        cfg)
    # A changed reference must invalidate the cached plan AND everything downstream of
    # it, exactly like a changed --diff-base does.
    assert "s0" in calls
    assert "s4" in calls


def test_unparseable_diff_file_exits_2_not_0(repo_with_two_commits, monkeypatch):
    """A DiffPlanError must surface as exit_code=2, not get buried in finding_count."""
    repo, _base_sha = repo_with_two_commits
    calls: list[str] = []
    unit = _unit("u1", files=["a.py"])
    _stub_units_and_findings(monkeypatch, calls, units=[unit])
    cfg = _cfg(_DEFAULT_PROFILE)

    bad_patch = repo.parent / "garbage.patch"
    bad_patch.write_text("this is not a unified diff\n", encoding="utf-8")

    outcome = scan.scan_repo(
        repo, "repo", None,
        _args(_DEFAULT_PROFILE, diff_file=str(bad_patch), stop_after="s9"), cfg)

    assert outcome.exit_code == 2
    assert outcome.report_path is None
    assert outcome.finding_count == 0
    # Never reached S0 -- diff-plan prepare() runs before any stage.
    assert "s0" not in calls


def test_threshold_action_fail_exits_2_not_0(repo_with_two_commits, monkeypatch):
    """threshold_action: fail is also a DiffPlanError -- same exit_code=2 contract."""
    repo, base_sha = repo_with_two_commits
    calls: list[str] = []
    unit = _unit("u1", files=["a.py"])
    _stub_units_and_findings(monkeypatch, calls, units=[unit])
    # 1 of 2 inventory files changed = 50%; cap it well below that, with threshold_action
    # set to refuse instead of silently falling back to a full scan.
    cfg = _cfg(_DEFAULT_PROFILE, closure_depth=0, max_changed_ratio=0.07,
              threshold_action="fail")

    outcome = scan.scan_repo(
        repo, "repo", None,
        _args(_DEFAULT_PROFILE, diff_base=base_sha, stop_after="s9"), cfg)

    assert outcome.exit_code == 2
    assert outcome.report_path is None
    # finalize() runs after S0 (it needs S0's walked inventory for the ratio gate),
    # but must still never reach S1/S4 -- the ratio-gate refusal happens before the
    # rest of the pipeline, same as any other force-full decision would.
    assert "s0" in calls
    assert "s4" not in calls


def test_a_resume_from_a_report_without_content_ids_writes_them(repo_with_two_commits, monkeypatch):
    repo, _base_sha = repo_with_two_commits
    _stub_units_and_findings(monkeypatch, [], units=[_unit("u1", files=["a.py"])])
    cfg = _cfg(_DEFAULT_PROFILE)
    scan.scan_repo(repo, "repo", None, _args(_DEFAULT_PROFILE), cfg)
    scan_id = _latest_scan(repo)
    # The S8 checkpoint as a release before content ids saved it
    old = load_ckpt(None, scan_id, "s8")
    for rf in old.findings:
        rf.finding.content_id = rf.finding.place_id = ""
    old.schema_version = "1.0"
    save_ckpt(None, scan_id, "s8", old)
    scan.scan_repo(repo, "repo", None, _args(_DEFAULT_PROFILE, resume=True), cfg)
    written = json.loads((repo / "security-scan" / "findings.json").read_text(encoding="utf-8"))
    assert written["schema_version"] == "2.0"
    report_ids = sorted(f["finding"]["content_id"] for f in written["findings"])
    assert report_ids and all(i.startswith("vvac1_") for i in report_ids)
    assert report_ids == sorted(r["content_id"] for r in _store.findings_for_scan(_latest_scan(repo)))
