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

"""The `via: cli` fix-mode write jail, run through a shell as the CLI runs it; no `claude` process, no model call."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from vvaharness.util import write_jail

pytestmark = pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")


def _repo(tmp_path):
    """A repo, a sibling 'outside' dir, and a link inside a directory the pre-dispatch scan skips."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "main.py").write_text("print(1)\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "authorized_keys").write_text("original\n", encoding="utf-8")
    (repo / "node_modules").mkdir()
    os.symlink(outside, repo / "node_modules" / "escape")
    return repo.resolve(), outside


def _payload(tool, path, key="file_path"):
    return {"tool_name": tool, "tool_input": {key: str(path)}}


def _run_hook(repo, payload):
    """Run the hook exactly as the CLI would: the shell command, the repo as cwd, JSON on stdin."""
    return subprocess.run(write_jail.hook_command(repo), shell=True, cwd=repo,  # noqa: S602
                          input=json.dumps(payload), text=True, capture_output=True,
                          timeout=60, check=False)


# ------------------------------------------------------------------ the decision
def test_write_inside_the_repo_is_left_to_the_cli(tmp_path):
    repo, _ = _repo(tmp_path)

    assert write_jail.refusal(repo, _payload("Edit", repo / "app" / "main.py")) is None
    assert write_jail.refusal(repo, _payload("Write", "app/new.py")) is None


def test_write_through_a_link_in_a_skipped_directory_is_refused(tmp_path):
    repo, _ = _repo(tmp_path)
    target = repo / "node_modules" / "escape" / "authorized_keys"

    reason = write_jail.refusal(repo, _payload("Write", target))

    assert reason is not None and "outside the repository root" in reason


@pytest.mark.parametrize("raw", ["../outside/authorized_keys", "~/.bashrc", "", None])
def test_escaping_home_and_missing_paths_are_refused(tmp_path, raw):
    repo, _ = _repo(tmp_path)

    assert write_jail.refusal(repo, {"tool_name": "Write", "tool_input": {"file_path": raw}})


def test_a_symlink_as_the_final_component_is_refused(tmp_path):
    """Even an in-tree link: it can be swapped between this check and the write."""
    repo, _ = _repo(tmp_path)
    os.symlink(repo / "app" / "main.py", repo / "alias.py")

    assert write_jail.refusal(repo, _payload("Edit", repo / "alias.py"))


def test_notebook_path_is_checked(tmp_path):
    repo, _ = _repo(tmp_path)
    target = repo / "node_modules" / "escape" / "x.ipynb"

    assert write_jail.refusal(repo, _payload("NotebookEdit", target, key="notebook_path"))


def test_git_metadata_is_refused(tmp_path):
    repo, _ = _repo(tmp_path)
    (repo / ".git").mkdir()

    assert "version-control metadata" in write_jail.refusal(
        repo, _payload("Write", repo / ".git" / "config"))


# ------------------------------------------------------------------- the hook process
def test_hook_blocks_a_write_through_an_escaping_link(tmp_path):
    repo, outside = _repo(tmp_path)

    result = _run_hook(repo, _payload("Write", repo / "node_modules" / "escape" / "authorized_keys"))

    assert result.returncode == 2, result.stderr
    assert "outside the repository root" in result.stderr
    assert (outside / "authorized_keys").read_text(encoding="utf-8") == "original\n"


def test_hook_passes_a_write_inside_the_repo(tmp_path):
    repo, _ = _repo(tmp_path)

    result = _run_hook(repo, _payload("Edit", repo / "app" / "main.py"))

    assert (result.returncode, result.stderr) == (0, "")


def test_hook_fails_closed_on_unparsable_input(tmp_path):
    repo, _ = _repo(tmp_path)

    result = subprocess.run(write_jail.hook_command(repo), shell=True, cwd=repo,  # noqa: S602
                            input="not json", text=True, capture_output=True, timeout=60,
                            check=False)

    assert result.returncode == 2
    assert "denies it as a precaution" in result.stderr


def test_hook_ignores_a_vvaharness_package_shipped_by_the_repo(tmp_path):
    """The CLI runs hooks with the scanned repo as cwd; a plain `-m` would import its package."""
    repo, _ = _repo(tmp_path)
    fake = repo / "vvaharness" / "util"
    fake.mkdir(parents=True)
    (repo / "vvaharness" / "__init__.py").write_text("", encoding="utf-8")
    (fake / "__init__.py").write_text("", encoding="utf-8")
    (fake / "write_jail.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")

    result = _run_hook(repo, _payload("Write", repo / "node_modules" / "escape" / "authorized_keys"))

    assert result.returncode == 2, "the repo's own module answered for the jail"


# ------------------------------------------------------------------ the settings JSON
def test_settings_register_the_hook_for_every_writer(tmp_path):
    repo, _ = _repo(tmp_path)

    settings = json.loads(write_jail.hook_settings(repo))

    (entry,) = settings["hooks"]["PreToolUse"]
    assert set(entry["matcher"].split("|")) == {"Edit", "Write", "MultiEdit", "NotebookEdit"}
    (hook,) = entry["hooks"]
    assert hook["type"] == "command"
    assert hook["command"] == write_jail.hook_command(Path(repo).resolve())


def test_settings_refuse_a_hook_that_cannot_block(tmp_path, monkeypatch):
    """A hook that fails to start exits non-2, and the CLI then lets the write run."""
    repo, _ = _repo(tmp_path)
    monkeypatch.setattr(write_jail.sys, "executable", str(tmp_path / "no-such-python"))

    with pytest.raises(RuntimeError, match="did not block"):
        write_jail.hook_settings(repo)


def test_the_hook_module_imports_without_the_heavy_backends(tmp_path):
    """It spawns once per write: importing a model backend there would slow every edit."""
    code = ("import sys, vvaharness.util.write_jail; "
            "print(sorted(m for m in sys.modules if m.startswith('vvaharness.backends')))")
    out = subprocess.run([sys.executable, "-I", "-c", code], cwd=tmp_path, text=True,
                         capture_output=True, timeout=60, check=True).stdout

    assert out.strip() == "[]"
