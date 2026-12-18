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

"""The manifest's guarded "diff" block, following the same optional-block pattern as
the "remediation" rollup (test_manifest.py's own
test_capture_records_the_remediation_rollup / test_capture_omits_remediation_when_
nothing_was_recorded). capture() never receives the FinalReport object directly --
it wraps the whole orchestrator.main(args) call -- so this re-reads the SAME
findings.json write_findings_json() already persisted during the scan, resolving
--repo out of argv the same way manifest._git_sha() already does.
"""
from __future__ import annotations

import json
import types

import pytest

from vvaharness import manifest
from vvaharness.models import DiffScanSummary, FinalReport, Finding, RankedFinding
from vvaharness.orchestrator.findings_json import write_findings_json


@pytest.fixture
def frozen_time(monkeypatch):
    """Same shape as test_manifest.py's own fixture of this name -- deterministic
    time.time()/datetime.now() so capture() produces stable timing fields."""
    times = iter([1000.0, 1002.5])

    def fake_time():
        try:
            return next(times)
        except StopIteration:
            return 1002.5

    monkeypatch.setattr(manifest.time, "time", fake_time)

    class FakeDateTime:
        _vals = iter(["2026-01-01T00:00:00+00:00", "2026-01-01T00:00:02+00:00"])

        @classmethod
        def now(cls, tz=None):
            try:
                val = next(cls._vals)
            except StopIteration:
                val = "2026-01-01T00:00:02+00:00"
            return types.SimpleNamespace(isoformat=lambda v=val: v)

    monkeypatch.setattr(manifest, "datetime", FakeDateTime)


@pytest.fixture
def no_models(monkeypatch):
    monkeypatch.setattr(manifest, "_models", lambda cfg_path: {})


def _write_report(repo, *, diff_scan: DiffScanSummary | None) -> None:
    f = Finding(chunk_id="c", file="a.py", line_start=1, vuln_class="other",
               title="t", description="d", code_snippet="x")
    report = FinalReport(
        repo_root=str(repo), summary="s", chains=[],
        findings=[RankedFinding(finding=f, severity="medium", exploitability_notes="")],
        diff_scan=diff_scan)
    write_findings_json(report, repo)


def test_diff_block_present_when_report_diff_scan_is_set(tmp_path, frozen_time, no_models):
    repo = tmp_path / "repo"
    repo.mkdir()
    _write_report(repo, diff_scan=DiffScanSummary(
        mode="diff", scan_id="scan-1", new_count=2, existing_count=1))

    cfg = tmp_path / "profile.yaml"
    cfg.write_text("k: v\n", encoding="utf-8")
    out = tmp_path / "manifest.json"
    with manifest.capture(cfg, ["scan", "--repo", str(repo)], out=out) as m:
        m["exit_code"] = 0

    assert m["diff"]["mode"] == "diff"
    assert m["diff"]["scan_id"] == "scan-1"
    assert m["diff"]["new_count"] == 2
    # Survives the JSON round trip that actually reaches disk.
    assert json.loads(out.read_text(encoding="utf-8"))["diff"] == m["diff"]


def test_diff_block_absent_not_null_when_report_has_no_diff_scan(tmp_path, frozen_time,
                                                                 no_models):
    repo = tmp_path / "repo"
    repo.mkdir()
    _write_report(repo, diff_scan=None)

    cfg = tmp_path / "profile.yaml"
    cfg.write_text("k: v\n", encoding="utf-8")
    out = tmp_path / "manifest.json"
    with manifest.capture(cfg, ["scan", "--repo", str(repo)], out=out) as m:
        m["exit_code"] = 0

    assert "diff" not in m
    assert "diff" not in json.loads(out.read_text(encoding="utf-8"))


def test_diff_block_absent_when_no_repo_arg_was_given(tmp_path, frozen_time, no_models):
    """No --repo at all (e.g. a non-scan invocation): nothing to read findings.json from."""
    cfg = tmp_path / "profile.yaml"
    cfg.write_text("k: v\n", encoding="utf-8")
    out = tmp_path / "manifest.json"
    with manifest.capture(cfg, ["scan"], out=out) as m:
        m["exit_code"] = 0

    assert "diff" not in m


def test_diff_block_surfaces_a_fallback_summary(tmp_path, frozen_time, no_models):
    """A force-full fallback's diff_scan (mode="full",
    force_full_reason set, no per-finding counts) shows up in the manifest exactly
    like a real diff scan's -- manifest.py dumps diff_scan verbatim, no code change
    needed there, just confirmed here."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _write_report(repo, diff_scan=DiffScanSummary(
        mode="full", scan_id="scan-1", force_full_reason="dependency_manifest",
        base_ref="HEAD~1", base_sha="abc123"))

    cfg = tmp_path / "profile.yaml"
    cfg.write_text("k: v\n", encoding="utf-8")
    out = tmp_path / "manifest.json"
    with manifest.capture(cfg, ["scan", "--repo", str(repo)], out=out) as m:
        m["exit_code"] = 0

    assert m["diff"]["mode"] == "full"
    assert m["diff"]["force_full_reason"] == "dependency_manifest"
    assert m["diff"]["new_count"] == 0


def test_diff_block_survives_a_read_failure(tmp_path, frozen_time, no_models, monkeypatch):
    """Like the remediation rollup: a failure costs the field, not the manifest write."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _write_report(repo, diff_scan=DiffScanSummary(mode="diff", scan_id="scan-1"))

    def boom(_repo):
        raise RuntimeError("findings.json read exploded")

    monkeypatch.setattr(
        "vvaharness.orchestrator.findings_json.read_findings_json", boom)

    cfg = tmp_path / "profile.yaml"
    cfg.write_text("k: v\n", encoding="utf-8")
    out = tmp_path / "manifest.json"
    with manifest.capture(cfg, ["scan", "--repo", str(repo)], out=out) as m:
        m["exit_code"] = 0

    assert out.exists()
    assert "diff" not in m


def test_diff_block_omitted_when_findings_json_predates_this_run(tmp_path, frozen_time,
                                                                   no_models):
    """If the CURRENT run exits (crash, or an early --stop-after) before
    writing its own fresh findings.json, the file on disk may be whatever a PREVIOUS
    run of this same repo left behind -- that stale run's diff-scan metadata must
    never be attached to THIS run's manifest."""
    import os

    from vvaharness.orchestrator.findings_json import findings_json_path

    repo = tmp_path / "repo"
    repo.mkdir()
    _write_report(repo, diff_scan=DiffScanSummary(mode="diff", scan_id="scan-1"))
    # Backdate the findings.json's mtime to before this run's own start (t0, frozen at
    # 1000.0 by the fixture) -- simulating a leftover file from a PREVIOUS run.
    os.utime(findings_json_path(repo), (1, 1))

    cfg = tmp_path / "profile.yaml"
    cfg.write_text("k: v\n", encoding="utf-8")
    out = tmp_path / "manifest.json"
    with manifest.capture(cfg, ["scan", "--repo", str(repo)], out=out) as m:
        m["exit_code"] = 0

    assert "diff" not in m
    assert "diff" not in json.loads(out.read_text(encoding="utf-8"))


def test_diff_block_present_when_findings_json_is_fresh(tmp_path, frozen_time, no_models):
    """The sibling positive case: a findings.json written AFTER this run's own start
    (the normal case) is trusted as usual."""
    import os

    from vvaharness.orchestrator.findings_json import findings_json_path

    repo = tmp_path / "repo"
    repo.mkdir()
    _write_report(repo, diff_scan=DiffScanSummary(mode="diff", scan_id="scan-1"))
    # Freshen the mtime to well after t0 (1000.0, frozen by the fixture).
    os.utime(findings_json_path(repo), (2000, 2000))

    cfg = tmp_path / "profile.yaml"
    cfg.write_text("k: v\n", encoding="utf-8")
    out = tmp_path / "manifest.json"
    with manifest.capture(cfg, ["scan", "--repo", str(repo)], out=out) as m:
        m["exit_code"] = 0

    assert m["diff"]["mode"] == "diff"
