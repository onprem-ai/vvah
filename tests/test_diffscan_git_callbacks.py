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

"""A host diff scan never runs a program the target's own git config names.

A working tree whose ``.git`` came from elsewhere (an archive, a prepared checkout) can name
programs in ``.git/config`` and ``.gitattributes``: ``core.fsmonitor``, a clean/smudge/process
filter, a textconv, an external diff. Git runs them while the diff scan reads the changed-file
set and the hunks. Every program here is a fake that only appends a line to a marker file
outside the repository, so nothing is exploited and no model, network or credential is involved.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from vvaharness.diffscan import gitscope, plan
from vvaharness.diffscan.gitscope import (
    GitScopeError,
    changed_files,
    hunks_with_resolution,
    line_map,
    rename_hunks_with_resolution,
)
from vvaharness.util.git_hardening import GitHardeningError

pytestmark = pytest.mark.skipif(
    os.name == "nt" or shutil.which("git") is None,
    reason="the fake callbacks are POSIX shell scripts and the tests drive real git",
)

COMMITTED = "def run():\n    return 1\n"
EDITED = "def run():\n    return eval('2')\n"
_PROBE = """#!/bin/sh
printf '%s\\n' "$*" >> "{markers}/$1"
case "$1" in
  clean|smudge) cat ;;
  textconv) cat "$2" ;;
esac
"""


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.email=t@example.test", "-c", "user.name=t",
         "-c", "core.hooksPath=/dev/null", *args],
        capture_output=True, text=True, check=True,
    )
    return done.stdout


class Target:
    """A committed repo, a fake callback program, and the marker directory it writes to."""

    def __init__(self, root: Path) -> None:
        self.repo = root / "repo"
        self.markers = root / "markers"
        self.markers.mkdir()
        self.probe = root / "probe"
        self.probe.write_text(_PROBE.format(markers=self.markers), encoding="utf-8")
        self.probe.chmod(0o755)
        self.repo.mkdir()
        _git(self.repo, "init", "-q")
        (self.repo / "app.py").write_text(COMMITTED, encoding="utf-8")
        (self.repo / "helper.py").write_text(COMMITTED, encoding="utf-8")
        (self.repo / ".gitattributes").write_text("*.py filter=evil diff=evil\n", encoding="utf-8")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-qm", "init")

    def command(self, kind: str) -> str:
        return f"{self.probe} {kind}"

    def config(self, key: str, value: str) -> None:
        _git(self.repo, "config", "--local", key, value)

    def fired(self) -> list[str]:
        return sorted(p.name for p in self.markers.iterdir())

    def base(self) -> str:
        return _git(self.repo, "rev-parse", "HEAD").strip()

    def edit(self) -> None:
        """A modified file, an untracked file and an untracked rename: every shape the scan reads."""
        (self.repo / "app.py").write_text(EDITED, encoding="utf-8")
        (self.repo / "new.py").write_text("x = 1\n", encoding="utf-8")
        (self.repo / "helper.py").rename(self.repo / "renamed.py")


def _plant_fsmonitor(t: Target) -> None:
    t.config("core.fsmonitor", t.command("fsmonitor"))


def _plant_clean(t: Target) -> None:
    t.config("filter.evil.clean", t.command("clean"))
    t.config("filter.evil.required", "true")  # a no-op filter must not fail the command


def _plant_process(t: Target) -> None:
    t.config("filter.evil.process", t.command("process"))


def _plant_textconv(t: Target) -> None:
    t.config("diff.evil.textconv", t.command("textconv"))


def _plant_external_diff(t: Target) -> None:
    t.config("diff.external", t.command("extdiff"))


def _plant_odd_names(t: Target) -> None:
    # a driver name holding `=` and `.` would be misparsed by `-c key=value`
    _git(t.repo, "config", "--local", "filter.a=b.c.clean", t.command("clean"))
    (t.repo / ".gitattributes").write_text("*.py filter=a=b.c\n", encoding="utf-8")
    # --renormalize runs every clean filter, which proves the odd name is live; commit so the
    # attributes edit is not one of the run's changes, then start the code under test clean
    _git(t.repo, "add", "--renormalize", ".")
    _git(t.repo, "commit", "-qam", "attributes")
    assert t.fired() == ["clean"]
    (t.markers / "clean").unlink()


VECTORS: dict[str, Callable[[Target], None]] = {
    "fsmonitor": _plant_fsmonitor,
    "clean-filter": _plant_clean,
    "process-filter": _plant_process,
    "textconv": _plant_textconv,
    "external-diff": _plant_external_diff,
    "driver-name-with-equals": _plant_odd_names,
}


@pytest.fixture
def target(tmp_path: Path) -> Target:
    return Target(tmp_path)


@pytest.mark.parametrize("vector", VECTORS)
def test_changed_files_runs_no_target_callback(target: Target, vector: str) -> None:
    VECTORS[vector](target)
    base = target.base()
    target.edit()

    result = changed_files(target.repo, base)

    assert target.fired() == []
    # normal behaviour: the edit, the untracked file and the untracked rename are all found
    assert sorted(result.changed) == ["app.py", "new.py", "renamed.py"]
    assert result.renames == {"helper.py": "renamed.py"}
    assert result.deleted == []


@pytest.mark.parametrize("vector", VECTORS)
def test_hunks_run_no_target_callback(target: Target, vector: str) -> None:
    VECTORS[vector](target)
    base = target.base()
    target.edit()

    hunks, resolution = hunks_with_resolution(target.repo, base, "app.py")
    mapping = line_map(target.repo, base, "app.py")

    assert target.fired() == []
    assert hunks == resolution == [(2, 1, 2, 1)]
    assert mapping == {1: 1, 2: None}


@pytest.mark.parametrize("vector", VECTORS)
def test_rename_hunks_run_no_target_callback(target: Target, vector: str) -> None:
    VECTORS[vector](target)
    base = target.base()
    target.edit()

    assert rename_hunks_with_resolution(target.repo, base, "helper.py", "renamed.py") == ([], [])
    (target.repo / "renamed.py").write_text(EDITED, encoding="utf-8")
    assert rename_hunks_with_resolution(
        target.repo, base, "helper.py", "renamed.py") == ([(2, 1, 2, 1)], [(2, 1, 2, 1)])

    assert target.fired() == []


@pytest.mark.parametrize("vector", VECTORS)
def test_plan_git_lookups_run_no_target_callback(target: Target, vector: str) -> None:
    VECTORS[vector](target)
    base = target.base()
    target.edit()

    assert plan._is_git_tracked(target.repo, Path("app.py"))
    assert not plan._is_git_tracked(target.repo, Path("new.py"))
    assert plan._reference_age_days(target.repo, base) is not None

    assert target.fired() == []


def _count_config_reads(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    reads: list[Path] = []
    real = gitscope.host_git

    def counting(repo: Path) -> object:
        reads.append(Path(repo))
        return real(repo)

    monkeypatch.setattr(gitscope, "host_git", counting)
    return reads


def test_a_session_reads_the_git_config_once_and_still_runs_no_callback(
    target: Target, monkeypatch: pytest.MonkeyPatch
) -> None:
    _plant_clean(target)
    _plant_fsmonitor(target)
    base = target.base()
    target.edit()
    reads = _count_config_reads(monkeypatch)

    with gitscope.hardened_session():
        for _ in range(3):
            hunks_with_resolution(target.repo, base, "app.py")

    assert len(reads) == 1
    assert target.fired() == []


def test_without_a_session_every_call_reads_the_git_config(
    target: Target, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = target.base()
    reads = _count_config_reads(monkeypatch)

    for _ in range(3):
        hunks_with_resolution(target.repo, base, "app.py")

    assert len(reads) == 3


def test_a_session_does_not_outlive_its_block(
    target: Target, monkeypatch: pytest.MonkeyPatch
) -> None:
    reads = _count_config_reads(monkeypatch)

    with gitscope.hardened_session():
        gitscope.resolve_commit(target.repo, "HEAD")
    gitscope.resolve_commit(target.repo, "HEAD")
    gitscope.resolve_commit(target.repo, "HEAD")

    assert len(reads) == 3  # one inside the session, one for each call after it


def test_git_is_refused_when_the_target_config_cannot_be_read(
    target: Target, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreadable(_repo: object) -> object:
        raise GitHardeningError("could not read the git configuration")

    monkeypatch.setattr(gitscope, "host_git", unreadable)

    with pytest.raises(GitScopeError):
        gitscope.resolve_commit(target.repo, "HEAD")
    with pytest.raises(GitScopeError):
        rename_hunks_with_resolution(target.repo, "HEAD", "app.py", "app.py")
    # the age check fails open, as it does when the commit is missing
    assert plan._reference_age_days(target.repo, target.base()) is None
