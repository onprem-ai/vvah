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

from __future__ import annotations

import os
import stat
import types
from pathlib import Path
from typing import cast

import pytest

from vvaharness.context_graph_sdk.discovery import (
    RepositoryWalk,
    read_documentation_text,
    walk_listed_files,
    walk_repository,
)
from vvaharness.context_graph_sdk.discovery import walker as walker_module
from vvaharness.context_graph_sdk.errors import DiscoveryError


def file_paths(walk: RepositoryWalk) -> list[str]:
    return [item.relative_path for item in walk.files]


def make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src" / "nested").mkdir(parents=True)
    (repo / "src" / "main.go").write_text("package main\n")
    (repo / "src" / "nested" / "util.py").write_text("x = 1\n")
    (repo / "README.md").write_text("# hello\n")
    return repo


def test_walk_is_deterministic_and_normalized(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    first = walk_repository(repo)
    second = walk_repository(repo)
    assert first == second
    assert file_paths(first) == ["README.md", "src/main.go", "src/nested/util.py"]
    assert first.directories == ("src", "src/nested")
    readme = first.files[0]
    assert readme.language == ""
    assert readme.is_documentation
    assert first.files[1].language == "go"


def test_hidden_entries_and_git_are_skipped(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / ".git").mkdir()
    (repo / ".git" / "config").write_text("x")
    (repo / ".hidden.py").write_text("x = 1\n")
    (repo / ".secret").mkdir()
    (repo / ".secret" / "inner.py").write_text("x = 1\n")
    walk = walk_repository(repo)
    assert file_paths(walk) == ["README.md", "src/main.go", "src/nested/util.py"]


def test_gitignore_project_ignore_and_negation(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / "build").mkdir()
    (repo / "build" / "out.py").write_text("x = 1\n")
    (repo / "src" / "debug.log.py").write_text("x = 1\n")
    (repo / "src" / "keep.log.py").write_text("x = 1\n")
    (repo / ".gitignore").write_text("build/\n*.log.py\n!keep.log.py\n")
    (repo / "extra").mkdir()
    (repo / "extra" / "tool.py").write_text("x = 1\n")
    (repo / ".contextgraphignore").write_text("extra/\n")
    walk = walk_repository(repo)
    assert file_paths(walk) == ["README.md", "src/keep.log.py", "src/main.go", "src/nested/util.py"]


def test_default_ignores_cover_dependency_and_binary_noise(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / "node_modules" / "pkg").mkdir(parents=True)
    (repo / "node_modules" / "pkg" / "index.js").write_text("x\n")
    (repo / "logo.png").write_bytes(b"\x89PNG")
    (repo / "poetry.lock").write_text("lock\n")
    walk = walk_repository(repo)
    assert file_paths(walk) == ["README.md", "src/main.go", "src/nested/util.py"]


def test_oversized_and_unreadable_files_are_isolated(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / "big.py").write_bytes(b"x" * 64)
    (repo / "locked.py").write_text("x = 1\n")
    os.chmod(repo / "locked.py", 0)
    try:
        walk = walk_repository(repo, max_file_bytes=32)
        assert "big.py" in walk.skipped
        # Permission problems surface at read time, not stat time; the file
        # is still listed with its size.
        assert "locked.py" in file_paths(walk)
    finally:
        os.chmod(repo / "locked.py", 0o644)


def test_unreadable_directory_is_isolated(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    blocked = repo / "blocked"
    blocked.mkdir()
    (blocked / "inner.py").write_text("x = 1\n")
    os.chmod(blocked, 0)
    try:
        walk = walk_repository(repo)
        assert "blocked" in walk.skipped
        assert "blocked/inner.py" not in file_paths(walk)
    finally:
        os.chmod(blocked, 0o755)


def test_symlinks_are_never_traversed(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "escape.py").write_text("x = 1\n")
    (repo / "link-dir").symlink_to(outside)
    (repo / "link.py").symlink_to(outside / "escape.py")
    walk = walk_repository(repo)
    assert file_paths(walk) == ["README.md", "src/main.go", "src/nested/util.py"]
    assert set(walk.skipped) == {"link-dir", "link.py"}


def test_symlink_repository_root_is_rejected(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    link = tmp_path / "root-link"
    link.symlink_to(repo)
    with pytest.raises(DiscoveryError, match="symlink"):
        walk_repository(link)
    # The real directory still walks normally.
    assert file_paths(walk_repository(repo))


def test_walker_bounds_are_enforced(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    with pytest.raises(DiscoveryError, match="entries"):
        walk_repository(repo, max_entries=2)
    with pytest.raises(DiscoveryError, match="bounds"):
        walk_repository(repo, max_file_bytes=0)
    with pytest.raises(DiscoveryError, match="not a directory"):
        walk_repository(tmp_path / "missing")


def test_documentation_truncation_is_utf8_safe(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    content = ("é" * 30).encode()  # 60 bytes of 2-byte characters
    (repo / "README.md").write_bytes(content)
    text = read_documentation_text(repo, "README.md", max_bytes=31)
    # The 31st byte splits a character; the partial character is dropped.
    assert text == "é" * 15
    full = read_documentation_text(repo, "README.md", max_bytes=1_000)
    assert full == "é" * 30
    (repo / "broken.md").write_bytes(b"ok\xff\xfeok")
    assert "ok" in read_documentation_text(repo, "broken.md")


def test_documentation_reader_rejects_escape_paths(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "secret.md").write_text("secret")
    with pytest.raises(DiscoveryError, match="escapes"):
        read_documentation_text(repo, "../secret.md")
    with pytest.raises(DiscoveryError, match="escapes"):
        read_documentation_text(repo, "/etc/hosts")


def test_listed_files_replace_the_walk_and_keep_its_safety_rules(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / "build" / "tool").mkdir(parents=True)
    (repo / "build" / "tool" / "deploy.py").write_text("x = 1\n")
    (repo / "big.py").write_text("x" * 64)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("x = 1\n")
    try:
        (repo / "linked").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this platform")

    walk = walk_listed_files(
        repo,
        [
            "src/main.go",
            "build/tool/deploy.py",
            "big.py",
            "missing.py",
            "../outside/secret.py",
            "linked/secret.py",
        ],
        max_file_bytes=32,
    )

    assert file_paths(walk) == ["build/tool/deploy.py", "src/main.go"]
    assert walk.directories == ("build", "build/tool", "src")
    assert set(walk.skipped) == {"big.py", "missing.py", "../outside/secret.py", "linked/secret.py"}


@pytest.mark.parametrize(
    ("mode", "reparse_tag", "is_link"),
    [
        (stat.S_IFDIR, 0xA0000003, True),  # Windows directory junction
        (stat.S_IFDIR, 0xA000000C, True),  # Windows directory symlink
        (stat.S_IFLNK, 0, True),  # POSIX symlink
        (stat.S_IFDIR, 0x9000101A, False),  # cloud-file placeholder folder (OneDrive)
        (stat.S_IFDIR, 0, False),
    ],
)
def test_links_include_windows_junctions_but_not_cloud_placeholders(
    mode: int, reparse_tag: int, is_link: bool
) -> None:
    status = types.SimpleNamespace(st_mode=mode, st_reparse_tag=reparse_tag)

    assert walker_module._is_link(cast(os.stat_result, status)) is is_link


def test_an_absolute_listed_path_is_skipped(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)

    walk = walk_listed_files(repo, [str((repo / "src" / "main.go").resolve()), "src/main.go"])

    assert file_paths(walk) == ["src/main.go"]
    assert len(walk.skipped) == 1
