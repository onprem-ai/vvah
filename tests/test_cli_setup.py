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
"""_install_agents()/put() must not follow a symlink planted at the
write target or at an intermediate directory it would otherwise create."""
from __future__ import annotations

import os

import pytest

from vvaharness.cli._setup import _install_agents, _symlinked_ancestor

posix_only = pytest.mark.skipif(os.name != "posix",
                                reason="POSIX symlinks only")


@pytest.fixture(autouse=True)
def _sandbox(tmp_path, monkeypatch):
    """Every test gets its own cwd and $HOME, with no agent CLI detected by default."""
    cwd = tmp_path / "repo"
    cwd.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.chdir(cwd)
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    monkeypatch.setattr("shutil.which", lambda _name: None)
    return cwd, home


@posix_only
def test_dangling_symlink_at_leaf_is_refused(_sandbox, capsys):
    """AGENTS.md is a dangling symlink: exists() is False, so the old code
    would write_text() straight through it. The target must stay absent."""
    cwd, _home = _sandbox
    target = cwd.parent / "attacker-owned.md"
    (cwd / "AGENTS.md").symlink_to(target)

    assert _install_agents() == 0

    assert not target.exists()
    assert "refusing to write" in capsys.readouterr().out


@posix_only
def test_symlink_to_existing_file_at_leaf_is_refused(_sandbox):
    """A symlink to an existing file is also refused, not just a dangling one —
    exists() is True there, so the earlier `if path.exists(): return` guard
    already protects it, but the explicit lstat check must not regress that."""
    cwd, _home = _sandbox
    target = cwd.parent / "attacker-owned.md"
    target.write_text("not vvaharness content")
    (cwd / "AGENTS.md").symlink_to(target)

    assert _install_agents() == 0

    assert target.read_text() == "not vvaharness content"   # untouched


@posix_only
def test_symlinked_intermediate_dir_is_refused(_sandbox, monkeypatch, capsys):
    """~/.claude is a pre-existing symlink to an attacker-controlled directory
    (e.g. left behind by a prior process, or planted by another local user on
    a shared box). mkdir(parents=True) must not silently create and write
    under wherever it points."""
    cwd, home = _sandbox
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/claude" if name == "claude" else None)
    attacker_dir = home.parent / "attacker-controlled"
    attacker_dir.mkdir()
    (home / ".claude").symlink_to(attacker_dir)

    assert _install_agents() == 0

    assert list(attacker_dir.iterdir()) == []
    assert "refusing to write" in capsys.readouterr().out
    # The cwd-rooted files (no symlink on their path) still install normally.
    assert (cwd / "AGENTS.md").is_file()
    assert (cwd / "CLAUDE.md").is_file()


@posix_only
def test_symlinked_bob_dir_is_refused(_sandbox, monkeypatch, capsys):
    """Same guard as ~/.claude: a symlinked ~/.bob must not be written through."""
    cwd, home = _sandbox
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/bob" if name == "bob" else None)
    attacker_dir = home.parent / "attacker-controlled"
    attacker_dir.mkdir()
    (home / ".bob").symlink_to(attacker_dir)

    assert _install_agents() == 0

    assert list(attacker_dir.iterdir()) == []
    assert "refusing to write" in capsys.readouterr().out
    assert (cwd / "AGENTS.md").is_file()


def test_bob_skill_written_only_when_bob_detected(_sandbox, monkeypatch):
    _cwd, home = _sandbox
    skill = home / ".bob" / "skills" / "vvaharness" / "SKILL.md"

    assert _install_agents() == 0
    assert not skill.exists()

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/bob" if name == "bob" else None)
    assert _install_agents() == 0
    assert skill.read_text().startswith("---\nname: vvaharness\n")


@posix_only
def test_anchor_itself_is_not_checked(_sandbox):
    """cwd/home are the accepted trust boundary (already user-controlled);
    _symlinked_ancestor must not refuse merely because the anchor itself is
    a symlink one level further up — only components UNDER it matter."""
    cwd, home = _sandbox
    target = cwd / "AGENTS.md"
    assert _symlinked_ancestor(target, anchor=cwd) is None


@posix_only
def test_symlinked_ancestor_reports_the_offending_component(_sandbox):
    cwd, _home = _sandbox
    (cwd / ".github").symlink_to(cwd.parent / "elsewhere", target_is_directory=True)
    target = cwd / ".github" / "copilot-instructions.md"
    assert _symlinked_ancestor(target, anchor=cwd) == cwd / ".github"


def test_regular_install_with_no_symlinks_still_works(_sandbox):
    """Regression guard: the common case (nothing planted) is unaffected."""
    cwd, _home = _sandbox

    assert _install_agents() == 0

    assert (cwd / "AGENTS.md").is_file()
    assert (cwd / ".github" / "copilot-instructions.md").is_file()


def test_existing_files_are_left_as_is(_sandbox, capsys):
    cwd, _home = _sandbox
    (cwd / "AGENTS.md").write_text("custom content")

    assert _install_agents() == 0

    assert (cwd / "AGENTS.md").read_text() == "custom content"
    assert "exists, left as-is" in capsys.readouterr().out


@pytest.mark.parametrize("flag", ["--help", "-h", "help", "--HELP", "-H"])
def test_help_prints_usage_and_runs_nothing(flag, _sandbox, monkeypatch, capsys):
    """Regression guard: asking setup for help ran the wizard -- the MITRE download, every
    readiness check, and with --write-env on the line a .env write."""
    import importlib

    from vvaharness.util import environment

    # `vvaharness.cli` re-exports the `_setup` function, which shadows the module of that name.
    setup_mod = importlib.import_module("vvaharness.cli._setup")

    def ran(*_args, **_kwargs):
        raise AssertionError("setup --help must not run the wizard")

    monkeypatch.setattr(setup_mod, "_ensure_mitre", ran)
    monkeypatch.setattr(setup_mod, "_prompt_for_remediation_inputs", ran)
    monkeypatch.setattr(environment, "run_checks", ran)
    cwd, _home = _sandbox

    assert setup_mod._setup([flag, "--write-env"]) == 0

    out = capsys.readouterr().out
    assert out.startswith("usage: vvaharness setup")
    for name in ("--config", "--refresh-mitre", "--write-env", "--install-agents"):
        assert name in out
    assert not (cwd / ".env").exists()


def test_a_config_path_named_help_is_not_a_help_request():
    """The token after `--config` is its path, so `--config help` still runs setup."""
    import importlib

    setup_mod = importlib.import_module("vvaharness.cli._setup")
    assert not setup_mod._asks_help(["--config", "help"])
    assert setup_mod._asks_help(["--config", "help", "help"])
    # A flag after `--config` still asks for help, as it did before `help` was taken
    assert setup_mod._asks_help(["--config", "--help"])
    assert setup_mod._asks_help(["--config", "-h"])
