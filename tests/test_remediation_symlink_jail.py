# Copyright 2026 Visa, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Regression coverage for the S10 symlink-escape refusal.

An edit through an escaping link never modifies the link object, so no
post-hoc control can observe it — ``git status`` sees nothing and
``revert_files`` has no baseline. The writer must be refused up front.
"""
from __future__ import annotations

import json
import os

import pytest

from vvaharness import config as config_mod
from vvaharness.models import RemediationKind
from vvaharness.orchestrator import _default_config
from vvaharness.remediation_agent import plugin_runner
from vvaharness.remediation_agent.plugin_runner import run as run_mod
from vvaharness.remediation_agent.policy import describe_escapes, scan_symlinks
from vvaharness.remediation_agent.policy import symlink_jail
from vvaharness.remediation_agent.report_parser import parse_findings


def _escapes(repo):
    """The links a scan that must have covered the whole tree found."""
    scan = scan_symlinks(repo)
    assert scan.incomplete == ""
    return scan.escapes


def _repo(tmp_path):
    """A repo dir plus a sibling 'outside' dir that must stay unreachable."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "main.py").write_text("print(1)\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_text("sensitive\n", encoding="utf-8")
    return repo, outside


def test_clean_repo_has_no_escapes(tmp_path):
    repo, _ = _repo(tmp_path)

    assert _escapes(repo) == {}


def test_directory_symlink_out_of_tree_is_detected(tmp_path):
    """The ticket's scenario: an attacker repo shipping config -> ~/.ssh."""
    repo, outside = _repo(tmp_path)
    os.symlink(outside, repo / "config")

    escapes = _escapes(repo)

    assert "config" in escapes
    assert str(outside.resolve()) == escapes["config"]


def test_relative_traversal_symlink_is_detected(tmp_path):
    repo, outside = _repo(tmp_path)
    os.symlink("../../outside/secret", repo / "app" / "id_rsa")

    assert "app/id_rsa" in _escapes(repo)


def test_in_repo_symlink_is_not_flagged(tmp_path):
    """A link that stays inside the tree is ordinary and must not trip the gate."""
    repo, _ = _repo(tmp_path)
    os.symlink(repo / "app" / "main.py", repo / "alias.py")

    assert _escapes(repo) == {}


def test_dangling_symlink_out_of_tree_is_detected(tmp_path):
    repo, _ = _repo(tmp_path)
    os.symlink(tmp_path / "does-not-exist", repo / "broken")

    assert "broken" in _escapes(repo)


def test_dangling_symlink_inside_tree_fails_closed(tmp_path):
    """resolve() is non-strict, so a dangling in-tree link looks confined.

    It is still attacker-controlled: the write would create the target, and the
    link can be swapped between this check and the write (TOCTOU).
    """
    repo, _ = _repo(tmp_path)
    os.symlink(repo / "app" / "not-created-yet.py", repo / "pending")

    escapes = _escapes(repo)

    assert "pending" in escapes
    assert "dangling" in escapes["pending"]


def test_vendored_directories_are_skipped(tmp_path):
    """node_modules legitimately holds thousands of links and is never patched.

    A write through one is refused at write time instead (tests/test_write_jail.py)."""
    repo, outside = _repo(tmp_path)
    (repo / "node_modules").mkdir()
    os.symlink(outside, repo / "node_modules" / "escape")

    assert _escapes(repo) == {}


def test_git_directory_is_skipped(tmp_path):
    repo, outside = _repo(tmp_path)
    (repo / ".git").mkdir()
    os.symlink(outside, repo / ".git" / "escape")

    assert _escapes(repo) == {}


def test_missing_repo_is_unchecked_not_clean(tmp_path):
    scan = scan_symlinks(tmp_path / "nope")

    assert scan.escapes == {}
    assert scan.incomplete


# ------------------------------------------------------- a short walk fails closed
def test_walk_past_the_file_cap_is_incomplete(tmp_path, monkeypatch):
    """A link the capped walk never reached must not read as "no escaping links"."""
    repo, outside = _repo(tmp_path)
    for i in range(5):
        (repo / f"f{i}.py").write_text("x\n", encoding="utf-8")
    os.symlink(outside, repo / "zz_escape")
    monkeypatch.setattr(symlink_jail, "_SCAN_FILE_MAX", 2)

    scan = scan_symlinks(repo)

    assert "more than 2 files" in scan.incomplete


def test_walk_past_the_dir_cap_is_incomplete(tmp_path, monkeypatch):
    repo, _ = _repo(tmp_path)
    for i in range(3):
        (repo / f"d{i}").mkdir()
    monkeypatch.setattr(symlink_jail, "_SCAN_DIR_MAX", 2)

    assert "more than 2 directories" in scan_symlinks(repo).incomplete


def test_walk_that_raises_is_incomplete(tmp_path, monkeypatch):
    repo, _ = _repo(tmp_path)

    def boom(*a, **kw):
        raise ValueError("forced")

    monkeypatch.setattr(symlink_jail.os, "walk", boom)

    assert scan_symlinks(repo).incomplete == "the scan failed (ValueError)"


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0,
                    reason="needs POSIX permissions that bind the caller")
def test_unreadable_directory_is_incomplete(tmp_path):
    """os.walk skips a directory it cannot list unless asked; a link in it stays unseen."""
    repo, outside = _repo(tmp_path)
    locked = repo / "locked"
    locked.mkdir()
    os.symlink(outside, locked / "escape")
    locked.chmod(0)
    try:
        scan = scan_symlinks(repo)
    finally:
        locked.chmod(0o755)

    assert "unreadable" in scan.incomplete


def test_describe_is_bounded(tmp_path):
    escapes = {f"link{i}": f"/outside/{i}" for i in range(9)}

    rendered = describe_escapes(escapes, limit=3)

    assert rendered.count("->") == 3
    assert "+6 more" in rendered


# --------------------------------------------------------------- mode downgrade
@pytest.mark.parametrize("mode", ["report-only", "fix"])
def test_symlink_safe_mode_downgrades_only_fix(tmp_path, mode):
    repo, outside = _repo(tmp_path)
    os.symlink(outside, repo / "config")
    # warn_once dedupes per process; clear so the parametrised runs both exercise it.
    run_mod._WARNED_SYMLINK_ESCAPE.clear()

    result = run_mod._symlink_safe_mode(repo, mode)

    # fix is refused; report-only was already read-only and passes through unchanged.
    assert result == "report-only"


def test_symlink_safe_mode_preserves_fix_on_clean_repo(tmp_path):
    repo, _ = _repo(tmp_path)

    assert run_mod._symlink_safe_mode(repo, "fix") == "fix"


def test_symlink_safe_mode_refuses_fix_when_the_scan_is_cut_short(tmp_path, monkeypatch):
    repo, outside = _repo(tmp_path)
    (repo / "a.py").write_text("x\n", encoding="utf-8")
    os.symlink(outside, repo / "zz_escape")
    monkeypatch.setattr(symlink_jail, "_SCAN_FILE_MAX", 1)
    run_mod._WARNED_SYMLINK_ESCAPE.clear()

    assert run_mod._symlink_safe_mode(repo, "fix") == "report-only"


_REPORT = """# Agentic SAST — app

## Findings (1)

### 1. [HIGH] Command injection in main
**Class:** CWE-78
**File:** `app/main.py:1-1`

#### Description
shell call
"""


def test_a_repo_with_an_escape_runs_and_is_recorded_report_only(tmp_path, monkeypatch):
    """End to end: the engine gets no writers, and its "Fixed" is recorded as a proposal.

    Recorded under the caller's fix mode, a claim with no edits behind it read as a finding
    already fixed on disk: closed, and never sent to validation."""
    repo, outside = _repo(tmp_path)
    os.symlink(outside, repo / "config")
    run_mod._WARNED_SYMLINK_ESCAPE.clear()
    seen: list[str] = []

    def engine(target, cfg, repo, mode, verbose=False, **kw):
        seen.append(mode)
        return json.dumps({"finding_index": 1, "verdict": "Fixed", "summary": "use argv",
                           "changes": [{"file": "app/main.py", "summary": "argv list"}]})

    monkeypatch.setattr(plugin_runner, "_invoke", engine)
    cfg = config_mod.load(str(_default_config()))

    remediation = plugin_runner.apply_plugin(parse_findings(_REPORT)[0], tmp_path / "out",
                                             cfg=cfg, repo=repo, mode="fix")

    assert seen == ["report-only"], "fix mode reached the engine despite an escape"
    assert remediation.kind is RemediationKind.DIFF_PROPOSED
