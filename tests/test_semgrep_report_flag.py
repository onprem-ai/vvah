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

"""`scan --semgrep-report`: an existing Semgrep report stands in for S2-S4, contained or not."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_sandbox_config import _cfg
from test_scan_resume import _stub_scan_stages

from vvaharness import cli
from vvaharness import config as config_mod
from vvaharness.backends.sandbox.config import spec_from
from vvaharness.backends.sandbox.remap import path_flags, remap_argv
from vvaharness.models import FinalReport
from vvaharness.orchestrator import checkpoints as ck
from vvaharness.orchestrator import entry, scan, store
from vvaharness.orchestrator.checkpoints import load_ckpt, repo_id_for
from vvaharness.sdk.runner import ScanOptions, _reject_unknown_flags


def _report(path: Path, *results: dict) -> Path:
    """A `semgrep --json` document holding *results*."""
    path.write_text(json.dumps({"results": list(results)}), encoding="utf-8")
    return path


def _result(file: str, line: int = 3) -> dict:
    """One Semgrep result in the shape `semgrep --json` emits."""
    return {"check_id": "py.sqli", "path": file, "start": {"line": line},
            "extra": {"message": "py.sqli fired", "severity": "ERROR",
                      "metadata": {"cwe": ["CWE-89: SQL Injection"]}}}


def _gate_args(report: Path | str | None, **overrides: object) -> SimpleNamespace:
    """The parsed-args fields `_semgrep_report_gate` reads."""
    base = {"semgrep_report": None if report is None else str(report),
            "repo_file": None, "resume": False}
    return SimpleNamespace(**(base | overrides))


# ── the entry gate: everything is decided before any model spend ─────────────

def test_a_report_becomes_repo_relative_findings(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    report = _report(tmp_path / "semgrep.json", _result(str(repo / "app" / "db.py")),
                     _result("app/views.py", line=9))
    args = _gate_args(report)
    assert entry._semgrep_report_gate(args, repo) is None
    assert [(f.file, f.line_start) for f in args.external_findings] == [
        ("app/db.py", 3), ("app/views.py", 9)]
    assert all(f.origin == "semgrep:py.sqli" for f in args.external_findings)


def test_no_flag_leaves_the_scan_untouched(tmp_path: Path) -> None:
    args = _gate_args(None)
    assert entry._semgrep_report_gate(args, tmp_path) is None
    assert args.external_findings is None


@pytest.mark.parametrize(("overrides", "detail"), [
    ({"resume": True}, "cannot be combined with --resume"),
    ({"repo_file": "repos.txt"}, "single-repo only"),
    ({"diff_base": "HEAD~1"}, "cannot be combined with a diff-scan flag"),
    ({"diff_file": "change.patch"}, "cannot be combined with a diff-scan flag"),
    ({"diff_reference": "findings.json"}, "cannot be combined with a diff-scan flag"),
    ({"force_full": True}, "cannot be combined with a diff-scan flag"),
])
def test_a_conflicting_flag_is_refused(tmp_path: Path, overrides: dict, detail: str,
                                       caplog: pytest.LogCaptureFixture) -> None:
    report = _report(tmp_path / "semgrep.json", _result("app.py"))
    args = _gate_args(report, **overrides)
    assert entry._semgrep_report_gate(args, tmp_path) == 2
    assert args.external_findings is None
    assert detail in caplog.text


def test_a_diff_scan_refuses_the_report_before_any_stage_runs(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A diff scan reconciles its own S4 units; injected findings would fail that after S9."""
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    report = _report(tmp_path / "semgrep.json", _result("app.py"))

    def no_scan(*args, **kwargs):
        raise AssertionError("the scan must not start")

    monkeypatch.setattr(entry, "scan_repo", no_scan)
    argv = ["scan", "--repo", str(repo), "--semgrep-report", str(report), "--diff-base", "HEAD~1"]
    assert cli.main(argv) == 2


def test_a_report_that_cannot_be_used_is_refused(
        tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """Each fails the run (exit 2) rather than letting S2-S4 hunt from scratch."""
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    no_results = tmp_path / "no-results.json"
    no_results.write_text("{}", encoding="utf-8")
    unlocated = _report(tmp_path / "unlocated.json", {"check_id": "x", "extra": {}})
    for report in (tmp_path / "missing.json", tmp_path, broken, no_results, unlocated):
        assert entry._semgrep_report_gate(_gate_args(report), tmp_path) == 2, report
    assert "nothing to verify" in caplog.text


def test_contained_the_report_paths_resolve_against_the_host_checkout(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The report names the HOST checkout; inside the container the repo is the mount."""
    host_repo = tmp_path / "host" / "repo"
    host_repo.mkdir(parents=True)
    mounted = tmp_path / "workspace"
    mounted.mkdir()
    monkeypatch.setattr(ck, "contained", lambda: True)
    monkeypatch.setenv(ck.REPO_HOST_PATH_ENV, str(host_repo.resolve()))
    report = _report(tmp_path / "semgrep.json", _result(str(host_repo.resolve() / "app.py")))
    args = _gate_args(report)
    assert entry._semgrep_report_gate(args, mounted) is None
    assert [f.file for f in args.external_findings] == ["app.py"]


def test_the_flag_parses_and_the_sdk_passes_it_through(tmp_path: Path) -> None:
    args = entry.build_parser().parse_args(
        ["--repo", str(tmp_path), "--semgrep-report", "semgrep.json"])
    assert args.semgrep_report == "semgrep.json"
    argv = ScanOptions(repo=tmp_path, semgrep_report="semgrep.json").argv()
    assert argv[-2:] == ["--semgrep-report", "semgrep.json"]
    _reject_unknown_flags(argv)
    assert "--semgrep-report" not in ScanOptions(repo=tmp_path).argv()


# ── the scan: S2-S4 are skipped, every other stage runs fresh ────────────────

def test_the_report_findings_stand_in_for_s2_to_s4_on_a_fresh_scan(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)
    monkeypatch.setattr(scan, "build_graph", lambda *args, **kwargs: None)
    monkeypatch.setattr(scan, "_head_sha", lambda *args: None)
    captured = []

    def chain(findings, ctx, cfg, **kwargs):
        captured.append(kwargs["metrics"])
        return FinalReport(repo_root=str(repo), findings=[], chains=[],
                           summary="synthetic", metrics=kwargs["metrics"])

    monkeypatch.setattr(scan.s8_chain, "run", chain)
    gate = _gate_args(_report(tmp_path / "semgrep.json", _result("app.py", line=1)))
    assert entry._semgrep_report_gate(gate, repo) is None
    args = SimpleNamespace(resume=False, stop_after="s8", config=str(config_path),
                           auto_step1=False, external_findings=gate.external_findings)
    scan.scan_repo(repo, "repo", None, args, cfg)
    assert calls[:2] == ["s0", "s1"]
    assert "s2" not in calls and "s3" not in calls and "s4" not in calls
    assert "s5" in calls
    assert captured[0].deepdive_skipped
    s4 = load_ckpt(None, store.latest_scan(repo_id_for(repo)), "s4")
    assert s4["input_kind"] == "external"
    assert [f.origin for f in s4["findings"]] == ["semgrep:py.sqli"]


# ── containment: the report travels into the container read-only ─────────────

def test_a_contained_scan_mounts_the_report_read_only(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "reports").mkdir()
    report = _report(tmp_path / "reports" / "semgrep.json", _result("app.py"))
    argv = ["scan", "--repo", str(repo), "--semgrep-report", str(report)]
    flags = path_flags(argv)
    assert flags["--semgrep-report"] == report
    spec = spec_from(_cfg(), repo, {"--semgrep-report": report})
    mount = next(m for m in spec.mounts if str(m.target) == "/vvaharness-semgrep")
    assert mount.source == report.parent.resolve()
    assert not mount.writable
    assert remap_argv(argv, spec.mounts)[-1] == "/vvaharness-semgrep/semgrep.json"
