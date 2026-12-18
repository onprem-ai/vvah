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

"""Host S10 git bookkeeping never runs a program the target's own git config names.

A working tree whose ``.git`` came from elsewhere (an archive, a prepared checkout) can name
programs in ``.git/config``, ``.git/hooks`` and ``.gitattributes``: ``core.fsmonitor``, a
clean/smudge/process filter, a textconv, a post-checkout hook. Git runs them while the harness
reads status, captures the diff, or rolls a rejected edit back. Every program
here is a fake that only appends a line to a marker file outside the repository, so nothing is
exploited and no model, network or credential is involved.
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from vvaharness.remediation_agent.artifacts.diff.gitcapture import (
    capture_git_diff,
    changed_files_whole_tree,
)
from vvaharness.remediation_agent.policy.revert import revert_files
from vvaharness.util.git_hardening import GitHardeningError, host_git

pytestmark = pytest.mark.skipif(
    os.name == "nt" or shutil.which("git") is None,
    reason="the fake callbacks are POSIX shell scripts and the tests drive real git",
)

COMMITTED = "def run():\n    return 1\n"
EDITED = "def run():\n    return eval('2')\n"
# Same size as COMMITTED: git cannot call the file changed from its size alone, so `status` has
# to hash the content, which is where a clean filter runs. The later mtime rules out a racy skip.
SAME_SIZE = COMMITTED.replace("1", "2")
_PROBE = """#!/bin/sh
printf '%s\\n' "$*" >> "{markers}/$1"
case "$1" in
  clean|smudge) cat ;;
  textconv) cat "$2" ;;
esac
"""


def _edit_same_size(path: Path) -> None:
    path.write_text(SAME_SIZE, encoding="utf-8")
    later = path.stat().st_mtime + 10
    os.utime(path, (later, later))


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
        (self.repo / "run.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.repo / "run.sh").chmod(0o755)
        (self.repo / ".gitattributes").write_text("*.py filter=evil diff=evil\n", encoding="utf-8")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-qm", "init")

    def command(self, kind: str) -> str:
        return f"{self.probe} {kind}"

    def config(self, key: str, value: str) -> None:
        _git(self.repo, "config", "--local", key, value)

    def fired(self) -> list[str]:
        return sorted(p.name for p in self.markers.iterdir())


def _plant_fsmonitor(t: Target) -> None:
    t.config("core.fsmonitor", t.command("fsmonitor"))


def _plant_clean(t: Target) -> None:
    t.config("filter.evil.clean", t.command("clean"))
    t.config("filter.evil.required", "true")  # a no-op filter must not fail the command


def _plant_smudge(t: Target) -> None:
    t.config("filter.evil.smudge", t.command("smudge"))
    t.config("filter.evil.required", "true")


def _plant_process(t: Target) -> None:
    t.config("filter.evil.process", t.command("process"))


def _plant_textconv(t: Target) -> None:
    t.config("diff.evil.textconv", t.command("textconv"))


def _plant_external_diff(t: Target) -> None:
    t.config("diff.external", t.command("extdiff"))


def _plant_hook(t: Target) -> None:
    # the target's own core.hooksPath outranks any global one, as a planted .git/config would
    hooks = t.markers.parent / "evil-hooks"
    hooks.mkdir()
    hook = hooks / "post-checkout"
    hook.write_text(f"#!/bin/sh\n{t.command('post-checkout')}\n", encoding="utf-8")
    hook.chmod(0o755)
    t.config("core.hooksPath", str(hooks))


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
    "smudge-filter": _plant_smudge,
    "process-filter": _plant_process,
    "textconv": _plant_textconv,
    "external-diff": _plant_external_diff,
    "post-checkout-hook": _plant_hook,
    "driver-name-with-equals": _plant_odd_names,
}


@pytest.fixture
def target(tmp_path: Path) -> Target:
    return Target(tmp_path)


@pytest.mark.parametrize("vector", VECTORS)
def test_status_before_remediation_runs_no_target_callback(target: Target, vector: str) -> None:
    VECTORS[vector](target)
    _edit_same_size(target.repo / "app.py")
    (target.repo / "new.py").write_text("x = 1\n", encoding="utf-8")

    changed = changed_files_whole_tree(target.repo)

    assert target.fired() == []
    assert set(changed) == {"app.py", "new.py"}  # normal behaviour: the edits are still found


@pytest.mark.parametrize("vector", VECTORS)
def test_diff_capture_runs_no_target_callback(target: Target, vector: str) -> None:
    VECTORS[vector](target)
    (target.repo / "app.py").write_text(EDITED, encoding="utf-8")
    (target.repo / "new.py").write_text("x = 1\n", encoding="utf-8")

    diff = capture_git_diff(target.repo, ["app.py", "new.py"])

    assert target.fired() == []
    assert diff is not None
    assert "+    return eval('2')" in diff
    assert "+++ b/new.py" in diff


@pytest.mark.parametrize("vector", VECTORS)
def test_rollback_of_an_unsnapshotted_tracked_edit_runs_no_target_callback(
    target: Target, vector: str
) -> None:
    VECTORS[vector](target)
    # the post-gate rejects an edit to a tracked file that the before-snapshot never covered
    (target.repo / "helper.py").write_text(EDITED, encoding="utf-8")

    reverted = revert_files(target.repo, ["helper.py"], before_snapshot={})

    assert target.fired() == []
    assert reverted == ["helper.py"]
    assert (target.repo / "helper.py").read_text(encoding="utf-8") == COMMITTED


def test_rollback_restores_the_staged_content_not_head(target: Target) -> None:
    staged = "def run():\n    return 'staged'\n"
    (target.repo / "helper.py").write_text(staged, encoding="utf-8")
    _git(target.repo, "add", "helper.py")
    (target.repo / "helper.py").write_text(EDITED, encoding="utf-8")

    assert revert_files(target.repo, ["helper.py"]) == ["helper.py"]

    assert (target.repo / "helper.py").read_text(encoding="utf-8") == staged


@pytest.mark.parametrize("eol", ["gitattributes", "autocrlf"])
def test_rollback_restores_the_bytes_a_checkout_writes(tmp_path: Path, eol: str) -> None:
    """The index holds LF, the checkout CRLF: rollback writes the checkout's bytes back."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    if eol == "autocrlf":
        _git(repo, "config", "core.autocrlf", "true")
    else:
        (repo / ".gitattributes").write_text("*.py text eol=crlf\n", encoding="utf-8")
    (repo / "helper.py").write_bytes(b"def run():\n    return 1\n")
    _git(repo, "add", ".")
    _git(repo, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "init")
    (repo / "helper.py").unlink()
    _git(repo, "checkout", "--", "helper.py")
    checkout = (repo / "helper.py").read_bytes()
    assert checkout == b"def run():\r\n    return 1\r\n"
    (repo / "helper.py").write_bytes(checkout + b"x = eval('2')\r\n")

    assert revert_files(repo, ["helper.py"], before_snapshot={}) == ["helper.py"]
    assert (repo / "helper.py").read_bytes() == checkout


def test_rollback_restores_a_deleted_file_and_its_executable_bit(target: Target) -> None:
    (target.repo / "run.sh").unlink()
    (target.repo / "app.py").chmod(0o755)  # an edit that made a regular file executable
    (target.repo / "helper.py").unlink()

    assert revert_files(target.repo, ["run.sh", "app.py", "helper.py"]) == [
        "run.sh", "app.py", "helper.py"]

    assert (target.repo / "helper.py").read_text(encoding="utf-8") == COMMITTED
    assert (target.repo / "run.sh").stat().st_mode & stat.S_IXUSR
    assert not (target.repo / "app.py").stat().st_mode & stat.S_IXUSR


def test_rollback_removes_an_untracked_file_and_prefers_the_snapshot(target: Target) -> None:
    (target.repo / "created.py").write_text("x = 1\n", encoding="utf-8")
    (target.repo / "app.py").write_text(EDITED, encoding="utf-8")

    reverted = revert_files(target.repo, ["created.py", "app.py"],
                            before_snapshot={"app.py": "snapshotted\n"})

    assert reverted == ["created.py", "app.py"]
    assert not (target.repo / "created.py").exists()
    assert (target.repo / "app.py").read_text(encoding="utf-8") == "snapshotted\n"


def test_rollback_replaces_a_planted_symlink_without_writing_through_it(target: Target) -> None:
    (target.repo / "helper.py").unlink()
    (target.repo / "helper.py").symlink_to("app.py")  # in-repo link, so the jail allows it

    assert revert_files(target.repo, ["helper.py"]) == ["helper.py"]

    assert not (target.repo / "helper.py").is_symlink()
    assert (target.repo / "helper.py").read_text(encoding="utf-8") == COMMITTED
    assert (target.repo / "app.py").read_text(encoding="utf-8") == COMMITTED


def test_rollback_works_on_a_read_only_git_dir(target: Target) -> None:
    git_dir = target.repo / ".git"
    (target.repo / "helper.py").write_text(EDITED, encoding="utf-8")
    git_dir.chmod(0o555)  # the sandbox mounts .git read-only
    try:
        assert revert_files(target.repo, ["helper.py"]) == ["helper.py"]
    finally:
        git_dir.chmod(0o755)

    assert (target.repo / "helper.py").read_text(encoding="utf-8") == COMMITTED


def test_rollback_leaves_a_symlink_entry_alone(target: Target) -> None:
    (target.repo / "link.py").symlink_to("app.py")
    _git(target.repo, "add", "link.py")
    (target.repo / "link.py").unlink()
    (target.repo / "link.py").write_text("replaced\n", encoding="utf-8")

    assert revert_files(target.repo, ["link.py"]) == []

    assert (target.repo / "link.py").read_text(encoding="utf-8") == "replaced\n"


def test_host_git_drops_ambient_git_variables_but_keeps_the_image_pins(
    target: Target, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_DIR", "/elsewhere")
    monkeypatch.setenv("GIT_EXTERNAL_DIFF", "/tmp/evil")
    monkeypatch.setenv("GIT_INDEX_FILE", "/tmp/index")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.bareRepository")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "explicit")
    monkeypatch.setenv("GIT_CONFIG_KEY_1", "stale.key")  # beyond the count: not a pin
    monkeypatch.setenv("GIT_CONFIG_VALUE_1", "stale")

    git = host_git(target.repo)

    assert {"GIT_DIR", "GIT_EXTERNAL_DIFF", "GIT_INDEX_FILE"}.isdisjoint(git.env)
    pins = {git.env[f"GIT_CONFIG_KEY_{i}"]: git.env[f"GIT_CONFIG_VALUE_{i}"]
            for i in range(int(git.env["GIT_CONFIG_COUNT"]))}
    assert pins["safe.bareRepository"] == "explicit"
    assert pins["core.fsmonitor"] == ""
    assert pins["core.hooksPath"] == "/dev/null"
    assert "stale.key" not in pins


def test_host_git_neutralises_every_configured_driver(target: Target) -> None:
    _plant_clean(target)
    _plant_process(target)
    _plant_textconv(target)
    _plant_odd_names(target)

    git = host_git(target.repo)

    pins = {git.env[f"GIT_CONFIG_KEY_{i}"]: git.env[f"GIT_CONFIG_VALUE_{i}"]
            for i in range(int(git.env["GIT_CONFIG_COUNT"]))}
    assert pins["filter.evil.clean"] == ""
    assert pins["filter.evil.process"] == ""
    assert pins["filter.evil.required"] == "false"
    assert pins["diff.evil.textconv"] == ""
    assert pins["filter.a=b.c.clean"] == ""
    assert pins["diff.external"] == ""


def test_host_git_refuses_a_repo_whose_config_cannot_be_read(tmp_path: Path) -> None:
    with pytest.raises(GitHardeningError):
        host_git(tmp_path / "does-not-exist")


def test_a_submodule_with_a_filter_runs_no_callback_during_status(
    target: Target, tmp_path: Path
) -> None:
    inner = tmp_path / "inner"
    inner.mkdir()
    _git(inner, "init", "-q")
    (inner / "lib.py").write_text(COMMITTED, encoding="utf-8")
    (inner / ".gitattributes").write_text("*.py filter=evil\n", encoding="utf-8")
    _git(inner, "add", "-A")
    _git(inner, "commit", "-qm", "inner")
    _git(target.repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q",
         str(inner), "vendor")
    _git(target.repo, "commit", "-qm", "add submodule")
    sub = target.repo / "vendor"
    _git(sub, "config", "--local", "filter.evil.clean", target.command("clean"))
    _git(sub, "config", "--local", "core.fsmonitor", target.command("fsmonitor"))
    _edit_same_size(sub / "lib.py")
    _edit_same_size(target.repo / "app.py")

    changed = changed_files_whole_tree(target.repo)

    assert target.fired() == []
    assert "app.py" in changed
