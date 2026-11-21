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

"""Standalone-``remediate`` report discovery: repo-local first, the run's state artifacts dir second."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from vvaharness.orchestrator import store
from vvaharness.orchestrator.checkpoints import run_id_for
from vvaharness.remediation_agent import discovery
from vvaharness.remediation_agent.discovery import load_findings, locate_report
from vvaharness.remediation_agent.report_parser import locate


def _state_report(state_root, repo, instance: str, name: str, mtime: int | None = None):
    """Write a fake scan report into <state_root>/artifacts/<run_id>/<instance>/."""
    d = state_root / "artifacts" / run_id_for(repo) / instance
    d.mkdir(parents=True, exist_ok=True)
    report = d / name
    report.write_text("# report\n", encoding="utf-8")
    if mtime is not None:
        os.utime(d, (mtime, mtime))
    return report


def _repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    return repo


def test_state_dir_report_is_found_when_the_repo_has_none(tmp_path, monkeypatch, capsys):
    """Regression guard: discovery searched only <repo>/security-scan/, so after the scan
    relocation `remediate --repo X` found nothing at all."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    repo = _repo(tmp_path)
    expected = _state_report(tmp_path / "state", repo, "aa" * 16,
                             "repo_20260101T000000Z_report.md")

    report, rc = locate_report(repo)

    assert (report, rc) == (expected, 0)
    assert "state artifacts dir" in capsys.readouterr().err


def test_repo_local_report_still_wins_over_the_state_dir(tmp_path, monkeypatch):
    """Back-compat: a report inside the checkout (legacy layout or a manual copy) is used."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    repo = _repo(tmp_path)
    scan_dir = repo / "security-scan"
    scan_dir.mkdir()
    local = scan_dir / "repo_20250101T000000Z_report.md"
    local.write_text("# local\n", encoding="utf-8")
    _state_report(tmp_path / "state", repo, "aa" * 16,
                  "repo_20260101T000000Z_report.md")

    assert locate_report(repo) == (local, 0)


def test_newest_instance_without_a_report_falls_through_to_an_older_one(tmp_path,
                                                                       monkeypatch):
    """A `--stop-after s8` run (or a crash) leaves a reportless instance behind; it must
    not mask the last instance that did produce one."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    repo = _repo(tmp_path)
    older = _state_report(tmp_path / "state", repo, "aa" * 16,
                          "repo_20260101T000000Z_report.md", mtime=1_700_000_000)
    newer = (tmp_path / "state" / "artifacts" / run_id_for(repo) / ("bb" * 16))
    newer.mkdir(parents=True)
    (newer / "findings.json").write_text("{}", encoding="utf-8")
    os.utime(newer, (1_800_000_000, 1_800_000_000))

    assert locate_report(repo) == (older, 0)


def test_newest_instance_with_a_report_wins(tmp_path, monkeypatch):
    """Two completed instances: the newest one's report is the one remediation works on."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    repo = _repo(tmp_path)
    _state_report(tmp_path / "state", repo, "aa" * 16,
                  "repo_20260101T000000Z_report.md", mtime=1_700_000_000)
    newest = _state_report(tmp_path / "state", repo, "bb" * 16,
                           "repo_20260102T000000Z_report.md", mtime=1_800_000_000)

    assert locate_report(repo) == (newest, 0)


def test_a_planted_instance_directory_is_not_read(tmp_path, monkeypatch):
    """Regression guard: discovery took any directory under the run's artifacts tree, which
    is container-writable — so a planted dir's report drove a HOST-side remediate.

    The planted name is newer than the real instance, so unguarded it also WINS.
    """
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    repo = _repo(tmp_path)
    real = _state_report(tmp_path / "state", repo, "aa" * 16,
                         "repo_20260101T000000Z_report.md", mtime=1_700_000_000)
    planted = _state_report(tmp_path / "state", repo, "evil-instance",
                            "repo_20260102T000000Z_report.md", mtime=1_800_000_000)

    assert planted.exists()
    assert locate_report(repo) == (real, 0)


def test_a_symlinked_instance_directory_is_not_followed(tmp_path, monkeypatch):
    """Regression guard: ``is_dir()`` follows symlinks, so a link named like a minted
    instance pulled a report in from anywhere the host user can read."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    repo = _repo(tmp_path)
    real = _state_report(tmp_path / "state", repo, "aa" * 16,
                         "repo_20260101T000000Z_report.md", mtime=1_700_000_000)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "repo_20260103T000000Z_report.md").write_text("# planted\n",
                                                              encoding="utf-8")
    link = tmp_path / "state" / "artifacts" / run_id_for(repo) / ("cc" * 16)
    link.symlink_to(elsewhere, target_is_directory=True)
    os.utime(link, (1_900_000_000, 1_900_000_000), follow_symlinks=False)

    assert locate_report(repo) == (real, 0)


def test_a_symlinked_run_directory_is_not_followed(tmp_path, monkeypatch, capsys):
    """The ``<run_id>`` level is container-writable too, and it need not exist yet for a
    target the operator has not scanned: pointed at a tree outside the state root, its
    instance dirs are REAL and minted-shaped, so the leaf checks alone let a planted
    report through to a host-side remediate."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    repo = _repo(tmp_path)
    evil = tmp_path / "evil"
    (evil / ("bb" * 16)).mkdir(parents=True)
    (evil / ("bb" * 16) / "repo_20260109T000000Z_report.md").write_text(
        "# PLANTED outside the state tree\n", encoding="utf-8")
    artifacts = tmp_path / "state" / "artifacts"
    artifacts.mkdir(parents=True)
    (artifacts / run_id_for(repo)).symlink_to(evil, target_is_directory=True)

    assert locate_report(repo) == (None, 1)
    # Named, not silently skipped: something wrote into the state tree.
    assert "ignoring" in capsys.readouterr().err


def test_a_symlinked_artifacts_level_is_not_followed(tmp_path, monkeypatch):
    """Same bypass one level higher: ``<state>/artifacts`` itself replaced by a link."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    repo = _repo(tmp_path)
    evil = tmp_path / "evil-artifacts" / run_id_for(repo) / ("cc" * 16)
    evil.mkdir(parents=True)
    (evil / "repo_20260109T000000Z_report.md").write_text(
        "# PLANTED via artifacts symlink\n", encoding="utf-8")
    state = tmp_path / "state"
    state.mkdir()
    (state / "artifacts").symlink_to(tmp_path / "evil-artifacts",
                                     target_is_directory=True)

    assert locate_report(repo) == (None, 1)


def test_a_symlinked_report_inside_a_real_instance_is_not_read(tmp_path, monkeypatch,
                                                               capsys):
    """A minted-named, real instance dir can still hold a *link* where the report goes,
    which would hand the host user's own files to the remediation model."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    repo = _repo(tmp_path)
    real = _state_report(tmp_path / "state", repo, "aa" * 16,
                         "repo_20260101T000000Z_report.md", mtime=1_700_000_000)
    secret = tmp_path / "secret.md"
    secret.write_text("# host secret\n", encoding="utf-8")
    planted = tmp_path / "state" / "artifacts" / run_id_for(repo) / ("dd" * 16)
    planted.mkdir(parents=True)
    (planted / "repo_20260109T000000Z_report.md").symlink_to(secret)
    os.utime(planted, (1_900_000_000, 1_900_000_000))

    assert locate_report(repo) == (real, 0)
    assert "must be a real file" in capsys.readouterr().err


def test_a_report_resolving_outside_the_state_root_is_not_read(tmp_path, monkeypatch,
                                                               capsys):
    """The path finally chosen is re-checked, not just the directory it was listed from.

    The instance dir passes its checks and is then read, and it is container-writable
    throughout — replaced by a link in between, the glob walks straight out of the state
    tree. The race cannot be timed in a test, so what is asserted is the postcondition:
    whatever ``latest_report`` hands back must itself resolve under the state root.
    """
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    repo = _repo(tmp_path)
    _state_report(tmp_path / "state", repo, "aa" * 16,
                  "repo_20260101T000000Z_report.md")
    outside = tmp_path / "outside" / "repo_20260109T000000Z_report.md"
    outside.parent.mkdir()
    outside.write_text("# PLANTED outside the state tree\n", encoding="utf-8")
    monkeypatch.setattr(discovery, "latest_report", lambda _d: outside)

    assert locate_report(repo) == (None, 1)
    assert "must be a real file" in capsys.readouterr().err


def test_a_gc_deleting_an_instance_mid_sort_does_not_crash_remediate(tmp_path, monkeypatch):
    """Regression guard: the recency sort stat'ed each instance dir OUTSIDE the try that guards
    the listing, and a concurrent `vvaharness gc` rmtrees exactly those dirs — reproduced
    as a bare FileNotFoundError out of `remediate`.

    The delete is hung off the last check in the collection loop: that is the window
    between ``iterdir()`` and the sort that stats what it returned.
    """
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    repo = _repo(tmp_path)
    real = _state_report(tmp_path / "state", repo, "aa" * 16,
                         "repo_20260101T000000Z_report.md", mtime=1_700_000_000)
    doomed = tmp_path / "state" / "artifacts" / run_id_for(repo) / ("bb" * 16)
    doomed.mkdir(parents=True)
    (doomed / "repo_20260102T000000Z_report.md").write_text("# gone\n", encoding="utf-8")
    os.utime(doomed, (1_900_000_000, 1_900_000_000))
    real_within = store.within_state_root

    def gc_races(path: Path) -> bool:
        ok = real_within(path)
        if path == doomed:
            shutil.rmtree(doomed)
        return ok

    monkeypatch.setattr(store, "within_state_root", gc_races)

    assert locate_report(repo) == (real, 0)


def test_latest_report_tolerates_a_match_that_vanished(tmp_path, monkeypatch):
    """The same defect one level down (``locate.latest_report``): the mtime tie-break was
    outside any try, so a report deleted between the glob and the sort crashed discovery."""
    scan_dir = tmp_path / "security-scan"
    scan_dir.mkdir()
    real = scan_dir / "repo_20260101T000000Z_report.md"
    real.write_text("# report\n", encoding="utf-8")
    ghost = scan_dir / "aaa_20250101T000000Z_report.md"   # sorts before real by name
    monkeypatch.setattr(Path, "glob", lambda self, pattern: iter([real, ghost]))

    assert locate.latest_report(scan_dir) == real
    assert locate.mtime_or_missing(ghost) == -1.0


@pytest.mark.usefixtures("sandbox_image_marker")
def test_a_contained_remediate_reads_the_typed_result_beside_the_relocated_report(
        tmp_path, monkeypatch, capsys):
    """A contained scan writes findings.json beside its report in the state tree, but remediation
    looked only in <repo>/security-scan/, so it fell back to the lossy Markdown parse and lost the
    typed fields, case ids included."""
    from test_findings_json import _report as typed_report

    from vvaharness.orchestrator.findings_json import write_findings_json

    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_IN_SANDBOX", "a" * 32)
    repo = _repo(tmp_path)
    report = _state_report(tmp_path / "state", repo, "aa" * 16,
                           "repo_20260101T000000Z_report.md")
    write_findings_json(typed_report(), repo, out_dir=report.parent)

    found = load_findings(repo, report, None)
    assert "source: findings.json" in capsys.readouterr().err
    assert [t.case_id for t in found.discovered] == ["vvaf1_abc"]


def test_a_report_swapped_for_a_symlink_after_vetting_is_refused(tmp_path, monkeypatch):
    """Regression guard: discovery vetted the path and ``load_findings`` then re-opened it by
    name with ``read_text`` — a link swapped into the container-writable instance dir in
    between had remediate parse an arbitrary operator-readable host file."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    repo = _repo(tmp_path)
    report = _state_report(tmp_path / "state", repo, "aa" * 16,
                           "repo_20260101T000000Z_report.md")
    assert locate_report(repo) == (report, 0)
    assert load_findings(repo, report, None).discovered == []   # the real file still reads

    secret = tmp_path / "id_rsa"
    secret.write_text("# HOST SECRET\n", encoding="utf-8")
    report.unlink()
    report.symlink_to(secret)                            # the TOCTOU window

    with pytest.raises(store.StateIntegrityError) as excinfo:
        load_findings(repo, report, None)
    assert "refusing to read scan report" in str(excinfo.value)


def test_no_report_anywhere_names_both_locations(tmp_path, monkeypatch, capsys):
    """The failure has to point at both places discovery looked."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    repo = _repo(tmp_path)

    report, rc = locate_report(repo)

    assert report is None and rc == 1
    err = capsys.readouterr().err
    assert "security-scan" in err
    assert "state artifacts dir" in err
