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

import os
import shutil
import stat
import sys
from pathlib import Path

import pytest

from vvaharness.skills import inject_skills, with_injected_skills


@pytest.mark.parametrize("fail", [False, True])
@pytest.mark.parametrize("existing", [False, True])
def test_skill_copy_is_scoped_to_scan(tmp_path, fail, existing):
    from vvaharness.backends.harness.deepagents.options.filesystem import _skill_sources

    user_file = tmp_path / ".vvaharness" / "user.txt"
    if existing:
        user_file.parent.mkdir(parents=True)
        user_file.write_text("keep me")
    copies = []

    @with_injected_skills
    def scan(repo):
        skills = inject_skills(repo)
        assert skills is not None
        assert list(skills.glob("*/SKILL.md"))
        assert _skill_sources(skills, repo) == ["/.vvaharness/skills"]
        assert skills == inject_skills(repo)
        copies.append(skills)
        if fail:
            raise RuntimeError("scan failed")
        return 42

    for _attempt in range(2):
        if fail:
            with pytest.raises(RuntimeError, match="scan failed"):
                scan(tmp_path)
        else:
            assert scan(tmp_path) == 42
        assert not copies[-1].exists()
        if existing:
            assert user_file.read_text() == "keep me"
        else:
            assert not (tmp_path / ".vvaharness").exists()
    assert copies[0] == tmp_path / ".vvaharness" / "skills"


def test_skill_copy_refuses_symlink_parent(tmp_path):
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    (repo / ".vvaharness").symlink_to(outside, target_is_directory=True)

    @with_injected_skills
    def scan(root: Path):
        assert inject_skills(root) is None

    scan(repo)
    assert list(outside.iterdir()) == []


def test_skill_copy_preserves_existing_skills(tmp_path):
    user_file = tmp_path / ".vvaharness" / "skills" / "user.txt"
    user_file.parent.mkdir(parents=True)
    user_file.write_text("keep me")

    @with_injected_skills
    def scan(repo):
        assert inject_skills(repo) is None

    scan(tmp_path)
    assert user_file.read_text() == "keep me"


def test_scan_repo_cleans_skills_on_interrupt(tmp_path, monkeypatch):
    from vvaharness.orchestrator import scan as scan_module

    def interrupted_start():
        assert inject_skills(tmp_path) is not None
        raise KeyboardInterrupt

    monkeypatch.setattr(scan_module._store, "state_root", interrupted_start)
    with pytest.raises(KeyboardInterrupt):
        scan_module.scan_repo(tmp_path, "repo", None, None, None)
    assert not (tmp_path / ".vvaharness").exists()


def test_failed_skill_copy_is_cleaned(tmp_path, monkeypatch):
    from vvaharness import skills

    def failed_copy(*args, **kwargs):
        raise OSError("copy failed")

    monkeypatch.setattr(skills.shutil, "copytree", failed_copy)

    @with_injected_skills
    def scan(repo):
        assert inject_skills(repo) is None

    scan(tmp_path)
    assert not (tmp_path / ".vvaharness").exists()


def _make_read_only(root: Path) -> None:
    """Mark *root*'s files read-only, and on POSIX its directories too: a file in a writable
    directory can still be unlinked there, so it is the directory that blocks the delete."""
    for path in sorted(root.rglob("*")):
        if path.is_file():
            os.chmod(path, stat.S_IREAD)
    if sys.platform != "win32":
        for directory in [root, *(p for p in root.rglob("*") if p.is_dir())]:
            os.chmod(directory, 0o555)


def _make_writable(root: Path) -> None:
    for path in [root, *root.rglob("*")]:
        os.chmod(path, 0o777 if path.is_dir() else 0o666)


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0, reason="root ignores read-only permissions"
)
def test_a_read_only_skill_copy_is_still_cleaned_up(tmp_path, monkeypatch):
    """Skills installed from a read-only location are copied with their read-only attributes.
    Removing the copy must not turn a finished scan into a failure."""
    import vvaharness.skills as skills

    packaged = tmp_path / "packaged"
    (packaged / "demo").mkdir(parents=True)
    (packaged / "demo" / "SKILL.md").write_text("---\nname: demo\n---\n")
    _make_read_only(packaged)
    monkeypatch.setattr(skills, "PACKAGED_SKILLS", packaged)
    repo = tmp_path / "repo"
    repo.mkdir()

    @with_injected_skills
    def scan(path):
        assert inject_skills(path) is not None
        return 42

    try:
        assert scan(repo) == 42
    finally:
        # lets pytest remove the temporary tree even when the cleanup under test failed
        _make_writable(repo)
        _make_writable(packaged)
    assert not (repo / ".vvaharness" / "skills").exists()


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs POSIX directory permissions and a non-root user",
)
def test_cleanup_never_changes_permissions_outside_the_copy(tmp_path, capsys):
    """The repository's own `.vvaharness` folder is not ours to chmod: if it turns read-only the
    copy cannot be removed, and the cleanup says so instead of widening that folder's mode."""
    owned = tmp_path / ".vvaharness"
    owned.mkdir()

    @with_injected_skills
    def scan(repo):
        assert inject_skills(repo) is not None
        os.chmod(owned, 0o555)
        return 42

    try:
        assert scan(tmp_path) == 42
        assert owned.stat().st_mode & 0o777 == 0o555
        assert "could not remove the temporary skills copy" in capsys.readouterr().err
    finally:
        os.chmod(owned, 0o755)


def test_a_cleanup_that_still_fails_warns_and_keeps_the_scan_result(tmp_path, monkeypatch, capsys):
    from vvaharness import skills
    from vvaharness.util.counters import COUNTERS

    COUNTERS.reset_all()

    def refuses(path, ignore_errors=False, **kwargs):
        if ignore_errors:  # the module's own best-effort removal of __pycache__ leftovers
            return
        raise PermissionError("held open by another process")

    monkeypatch.setattr(skills.shutil, "rmtree", refuses)

    @with_injected_skills
    def scan(repo):
        assert inject_skills(repo) is not None
        return 42

    assert scan(tmp_path) == 42
    assert COUNTERS.get("skills_cleanup_failed") == 1
    assert "could not remove the temporary skills copy" in capsys.readouterr().err


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs POSIX directory permissions and a non-root user",
)
def test_a_directory_in_the_copy_that_cannot_be_opened_is_still_removed(tmp_path):
    """rmtree reports a failed open or listing, not a failed delete; retrying that call as
    `function(path)` raised TypeError, which escaped the cleanup and replaced the scan's result."""
    @with_injected_skills
    def scan(repo):
        root = inject_skills(repo)
        assert root is not None
        os.chmod(next(p for p in root.iterdir() if p.is_dir()), 0)
        return 42

    assert scan(tmp_path) == 42
    assert not (tmp_path / ".vvaharness").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="creating a symlink needs a privilege")
def test_a_copy_replaced_by_a_link_is_unlinked_without_following_it(tmp_path, capsys):
    from vvaharness.util.counters import COUNTERS

    COUNTERS.reset_all()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "keep.txt").write_text("not ours")
    repo = tmp_path / "repo"
    repo.mkdir()

    @with_injected_skills
    def scan(path):
        root = inject_skills(path)
        assert root is not None
        shutil.rmtree(root)
        root.symlink_to(elsewhere, target_is_directory=True)
        return 42

    assert scan(repo) == 42
    assert (elsewhere / "keep.txt").read_text() == "not ours"
    assert not (repo / ".vvaharness").exists()
    assert not COUNTERS.get("skills_cleanup_failed")
    assert "could not remove" not in capsys.readouterr().err
