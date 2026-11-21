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

"""The batch clone purge never follows a link out of the clone.

``_purge_clone`` empties a clone after a batch scan. Treating a symlink as the thing it points to
let a link planted at the workspace's application directory empty some other directory,
and a committed top-level link to an outside file or directory have its mode set to ``0200``. Every target here is a fake file in a temp directory, and nothing is cloned, scanned or
sent anywhere.
"""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from vvaharness.orchestrator import batch, cleanup
from vvaharness.orchestrator.artifacts import SCAN_DIR_NAME
from vvaharness.orchestrator.cleanup import _purge_clone, _rmtree_rw
from vvaharness.orchestrator.scan import ScanOutcome

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the fixtures are POSIX symlinks")

KEEP = {SCAN_DIR_NAME, "security-remediation"}


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


class Outside:
    """Fake host data a purge must not touch: a file, and a directory with children."""

    def __init__(self, root: Path) -> None:
        self.file = root / "operators_file.txt"
        self.file.write_text("fake", encoding="utf-8")
        self.file.chmod(0o600)
        self.dir = root / "operators_dir"
        (self.dir / "sub").mkdir(parents=True)
        (self.dir / "notes.txt").write_text("fake", encoding="utf-8")
        (self.dir / "sub" / "data.bin").write_text("fake", encoding="utf-8")
        (self.dir / SCAN_DIR_NAME).mkdir()
        self.dir.chmod(0o700)

    def untouched(self) -> bool:
        return (
            self.file.read_text(encoding="utf-8") == "fake" and _mode(self.file) == 0o600
            and _mode(self.dir) == 0o700
            and sorted(p.name for p in self.dir.iterdir()) == ["notes.txt", SCAN_DIR_NAME, "sub"]
            and (self.dir / "sub" / "data.bin").is_file()
        )


@pytest.fixture
def outside(tmp_path: Path) -> Outside:
    root = tmp_path / "host"
    root.mkdir()
    return Outside(root)


@pytest.fixture
def warnings(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict]]:
    seen: list[tuple[str, dict]] = []
    monkeypatch.setattr(cleanup.log, "warning", lambda event, **kw: seen.append((event, kw)))
    return seen


# --- the purge root is a link -------------------------------------------------------------

def test_purge_refuses_a_root_that_is_a_symlink(
    tmp_path: Path, outside: Outside, warnings: list
) -> None:
    root = tmp_path / "workspace" / "APP123"
    root.parent.mkdir()
    root.symlink_to(outside.dir, target_is_directory=True)

    _purge_clone(root, KEEP)

    assert outside.untouched()
    assert root.is_symlink()  # left for the operator, with a warning
    assert [e for e, _ in warnings] == [cleanup.Event.PURGE_REFUSED]


@pytest.mark.skipif(not cleanup._FD_SAFE, reason="needs directory-descriptor operations")
def test_purge_root_swapped_for_a_link_after_the_check_is_still_refused(
    tmp_path: Path, outside: Outside, monkeypatch: pytest.MonkeyPatch, warnings: list
) -> None:
    root = tmp_path / "APP123"
    root.symlink_to(outside.dir, target_is_directory=True)
    # as if the root were a real directory when checked, then replaced before the purge opened it
    monkeypatch.setattr(cleanup, "_is_link", lambda _p: False)

    _purge_clone(root, KEEP)

    assert outside.untouched()
    assert [e for e, _ in warnings] == [cleanup.Event.PURGE_REFUSED]


def test_purge_refuses_a_root_that_is_a_file(tmp_path: Path, warnings: list) -> None:
    root = tmp_path / "APP123"
    root.write_text("not a directory", encoding="utf-8")

    _purge_clone(root, KEEP)

    assert root.read_text(encoding="utf-8") == "not a directory"
    assert [e for e, _ in warnings] == [cleanup.Event.PURGE_REFUSED]


def test_purge_of_a_missing_root_is_a_no_op(tmp_path: Path, warnings: list) -> None:
    _purge_clone(tmp_path / "gone", KEEP)

    assert warnings == []


# --- a link inside the clone --------------------------------------------------------------

def test_a_top_level_file_link_is_removed_without_touching_its_target(
    tmp_path: Path, outside: Outside, warnings: list
) -> None:
    clone = tmp_path / "clone"
    clone.mkdir()
    (clone / "main.py").write_text("x = 1\n", encoding="utf-8")
    (clone / "flink").symlink_to(outside.file)

    _purge_clone(clone, KEEP)

    assert outside.untouched()  # the mode is still 0600, not 0200
    assert list(clone.iterdir()) == []
    assert warnings == []


def test_a_top_level_directory_link_is_removed_without_touching_its_target(
    tmp_path: Path, outside: Outside, warnings: list
) -> None:
    clone = tmp_path / "clone"
    clone.mkdir()
    (clone / "dlink").symlink_to(outside.dir, target_is_directory=True)

    _purge_clone(clone, KEEP)

    assert outside.untouched()
    assert list(clone.iterdir()) == []  # no PURGE_LEFTOVER survivor either
    assert warnings == []


def test_a_link_nested_in_the_clone_is_removed_without_touching_its_target(
    tmp_path: Path, outside: Outside
) -> None:
    clone = tmp_path / "clone"
    (clone / "src" / "deep").mkdir(parents=True)
    (clone / "src" / "deep" / "f").symlink_to(outside.file)
    (clone / "src" / "d").symlink_to(outside.dir, target_is_directory=True)

    _purge_clone(clone, KEEP)

    assert outside.untouched()
    assert list(clone.iterdir()) == []


def test_a_dangling_link_is_removed(tmp_path: Path) -> None:
    clone = tmp_path / "clone"
    clone.mkdir()
    (clone / "dangling").symlink_to(tmp_path / "nowhere")

    _purge_clone(clone, KEEP)

    assert list(clone.iterdir()) == []


def test_rmtree_rw_unlinks_a_link_and_never_follows_it(tmp_path: Path, outside: Outside) -> None:
    link = tmp_path / "link"
    link.symlink_to(outside.dir, target_is_directory=True)

    _rmtree_rw(link)

    assert not link.is_symlink()
    assert outside.untouched()


def test_rmtree_rw_tolerates_a_missing_path(tmp_path: Path) -> None:
    _rmtree_rw(tmp_path / "gone")  # best effort: no exception


# --- normal behaviour is kept -------------------------------------------------------------------

def test_purge_still_clears_read_only_entries_and_keeps_the_artifact_dirs(tmp_path: Path) -> None:
    clone = tmp_path / "clone"
    objects = clone / ".git" / "objects" / "ab"
    objects.mkdir(parents=True)
    packed = objects / "cdef"
    packed.write_text("fake", encoding="utf-8")
    packed.chmod(0o444)
    objects.chmod(0o555)  # a read-only directory, as git leaves its object store
    (clone / "src").mkdir()
    (clone / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (clone / SCAN_DIR_NAME).mkdir()
    (clone / SCAN_DIR_NAME / "report.md").write_text("# r", encoding="utf-8")

    _purge_clone(clone, KEEP)

    assert [p.name for p in clone.iterdir()] == [SCAN_DIR_NAME]
    assert (clone / SCAN_DIR_NAME / "report.md").is_file()


def test_purge_does_not_widen_the_mode_of_what_it_keeps(tmp_path: Path) -> None:
    clone = tmp_path / "clone"
    (clone / SCAN_DIR_NAME).mkdir(parents=True)
    (clone / SCAN_DIR_NAME).chmod(0o750)

    _purge_clone(clone, KEEP)

    assert _mode(clone / SCAN_DIR_NAME) == 0o750


# --- the supported entrypoint: run_batch --------------------------------------------------------

def _args(tmp_path: Path, **over: object) -> SimpleNamespace:
    base = {"workspace": str(tmp_path / "ws"), "group_by_app": False, "stop_after": None,
            "keep_clones": False, "resume": False, **over}
    return SimpleNamespace(**base)


def _cfg() -> SimpleNamespace:
    return SimpleNamespace(output=SimpleNamespace(preserve_on_cleanup=None))


def _stub_scan(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    scanned: list[Path] = []

    def scan(repo: Path, module: str, app_id: str, args: object, cfg: object,
             path_prefix: str | None = None) -> ScanOutcome:
        scanned.append(Path(repo))
        report = Path(repo) / SCAN_DIR_NAME
        report.mkdir(exist_ok=True)
        (report / "r.md").write_text("# report", encoding="utf-8")
        return ScanOutcome(report_path=None, finding_count=0, exit_code=0)

    monkeypatch.setattr(batch, "scan_repo", scan)
    return scanned


def test_grouped_batch_fails_the_group_for_a_planted_application_link(
    tmp_path: Path, outside: Outside, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    source = tmp_path / "repo0"
    source.mkdir()
    (source / "app.py").write_text("print('x')\n", encoding="utf-8")
    manifest = tmp_path / "repos.txt"
    manifest.write_text(f"APP123,repo0,{source}\n", encoding="utf-8")
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "APP123").symlink_to(outside.dir, target_is_directory=True)
    scanned = _stub_scan(monkeypatch)

    rc = batch.run_batch(manifest, _args(tmp_path, group_by_app=True), _cfg())

    assert rc == 1
    assert scanned == []
    assert outside.untouched()  # nothing deleted, and nothing staged into it either
    assert (workspace / "APP123").is_symlink()


def test_grouped_batch_still_purges_the_source_and_keeps_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    source = tmp_path / "repo0"
    source.mkdir()
    (source / "app.py").write_text("print('x')\n", encoding="utf-8")
    manifest = tmp_path / "repos.txt"
    manifest.write_text(f"APP123,repo0,{source}\n", encoding="utf-8")
    scanned = _stub_scan(monkeypatch)

    rc = batch.run_batch(manifest, _args(tmp_path, group_by_app=True), _cfg())

    assert rc == 0
    app_dir = tmp_path / "ws" / "APP123"
    assert scanned == [app_dir]
    assert [p.name for p in app_dir.iterdir()] == [SCAN_DIR_NAME]
    assert source.joinpath("app.py").is_file()  # the operator's original is never touched


def _fake_clone(monkeypatch: pytest.MonkeyPatch, outside: Outside) -> None:
    """Stand in for `git clone`: the checkout holds the top-level links a hostile repo commits."""
    real_run = subprocess.run

    def run(cmd, *args, **kwargs):
        if "clone" in cmd:
            dest = Path(cmd[-1])
            dest.mkdir(parents=True)
            (dest / "main.py").write_text("x = 1\n", encoding="utf-8")
            (dest / "flink").symlink_to(outside.file)
            (dest / "dlink").symlink_to(outside.dir, target_is_directory=True)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(batch.subprocess, "run", run)


def test_batch_clone_route_does_not_chmod_outside_files_through_committed_links(
    tmp_path: Path, outside: Outside, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    manifest = tmp_path / "repos.txt"
    manifest.write_text("APP1,hostile,https://example.invalid/org/hostile.git\n", encoding="utf-8")
    _fake_clone(monkeypatch, outside)
    scanned = _stub_scan(monkeypatch)

    rc = batch.run_batch(manifest, _args(tmp_path), _cfg())

    assert rc == 0
    assert len(scanned) == 1
    assert outside.untouched()  # before the fix: both targets were set to 0200
    assert [p.name for p in scanned[0].iterdir()] == [SCAN_DIR_NAME]


def test_a_link_planted_at_a_clone_destination_is_replaced_not_reused(
    tmp_path: Path, outside: Outside, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "hostile").symlink_to(outside.dir, target_is_directory=True)
    manifest = tmp_path / "repos.txt"
    manifest.write_text("APP1,hostile,https://example.invalid/org/hostile.git\n", encoding="utf-8")
    _fake_clone(monkeypatch, outside)
    scanned = _stub_scan(monkeypatch)

    rc = batch.run_batch(manifest, _args(tmp_path), _cfg())

    assert rc == 0
    assert scanned == [workspace / "hostile"]
    assert outside.untouched()
    assert not (workspace / "hostile").is_symlink()


def test_require_plain_dir_accepts_a_directory_or_nothing(tmp_path: Path) -> None:
    (tmp_path / "d").mkdir()

    batch._require_plain_dir(tmp_path / "d", "application directory")
    batch._require_plain_dir(tmp_path / "absent", "application directory")


def test_require_plain_dir_refuses_a_link_and_a_file(tmp_path: Path) -> None:
    (tmp_path / "target").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "target", target_is_directory=True)
    (tmp_path / "file").write_text("x", encoding="utf-8")

    for name in ("link", "file"):
        with pytest.raises(RuntimeError, match="refusing application directory"):
            batch._require_plain_dir(tmp_path / name, "application directory")
