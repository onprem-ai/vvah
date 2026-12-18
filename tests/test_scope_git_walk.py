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

"""The scope walk takes each repository's files from git, so every ignore rule applies."""
from __future__ import annotations

import shutil
import subprocess
import types
from pathlib import Path

import pytest

from vvaharness.scope import walk as walk_module
from vvaharness.scope.walk import _disk_spelling, _walk_repo

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

_CFG = types.SimpleNamespace(step1=types.SimpleNamespace(max_file_kb=1024))


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=t",
         "-c", "init.defaultBranch=main", "-c", "protocol.file.allow=always", *args],
        cwd=repo, check=True, capture_output=True,
    )


def _write(path: Path, text: str = "x = 1\n") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _repo(path: Path, files: dict[str, str], gitignore: str = "") -> Path:
    for rel, text in files.items():
        _write(path / rel, text)
    if gitignore:
        _write(path / ".gitignore", gitignore)
    _git(path, "init")
    _git(path, "add", "-A")
    _git(path, "commit", "-m", "init")
    return path


def _scope(root: Path) -> list[str]:
    return _walk_repo(str(root), _CFG)[0]


def test_each_repository_in_a_plain_folder_applies_its_own_ignores(tmp_path: Path) -> None:
    _write(tmp_path / "README.md", "# apps\n")
    _write(tmp_path / "notes" / "plain.py")
    for name in ("frontend", "backend"):
        _repo(tmp_path / name, {"src/main.py": "x = 1\n"}, gitignore=".env\n")
        _write(tmp_path / name / ".env", "API_KEY=supersecretvalue123\n")
    _write(tmp_path / "frontend" / "dist2" / "bundle.js")
    _write(tmp_path / "frontend" / ".gitignore", ".env\ndist2/\n")

    scope = _scope(tmp_path)

    assert {"README.md", "notes/plain.py", "frontend/src/main.py",
            "backend/src/main.py"} <= set(scope)
    assert not any(rel.endswith(".env") for rel in scope)
    assert not any(rel.startswith("frontend/dist2/") for rel in scope)


def test_untracked_files_stay_and_nested_ignores_apply(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo", {"app.py": "x = 1\n", "sub/.gitignore": "*.log\n"})
    _write(repo / "new_module.py")
    _write(repo / "sub" / "debug.log", "noise\n")
    _write(repo / "sub" / "kept.py")

    scope = _scope(repo)

    assert {"app.py", "new_module.py", "sub/kept.py"} <= set(scope)
    assert "sub/debug.log" not in scope


def test_a_subfolder_of_a_repository_uses_the_repositorys_ignores(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo", {"svc/app.py": "x = 1\n"}, gitignore="*.secret\n")
    _write(repo / "svc" / "token.secret", "abc\n")

    assert _scope(repo / "svc") == ["app.py"]


def test_build_folder_is_scanned_unless_a_build_file_sits_beside_it(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo", {
        "tooling/build/deploy.ps1": "$pwd = 'x'\n",
        "web/package.json": "{}\n",
        "web/build/bundle.js": "x\n",
    })

    scope = _scope(repo)

    assert "tooling/build/deploy.ps1" in scope
    assert "web/build/bundle.js" not in scope


def test_a_repository_inside_a_repository_applies_its_own_ignores(tmp_path: Path) -> None:
    outer = _repo(tmp_path / "outer", {"app.py": "x = 1\n"})
    _repo(outer / "embedded", {"lib.py": "x = 1\n"}, gitignore="secret.key\n")
    _write(outer / "embedded" / "secret.key", "k\n")

    scope = _scope(outer)

    assert "embedded/lib.py" in scope
    assert "embedded/secret.key" not in scope


def test_submodule_files_are_in_scope(tmp_path: Path) -> None:
    library = _repo(tmp_path / "library", {"lib.py": "x = 1\n"})
    app = _repo(tmp_path / "app", {"app.py": "x = 1\n"})
    _git(app, "submodule", "add", str(library), "vendored_lib")
    _git(app, "commit", "-m", "submodule")

    assert {"app.py", "vendored_lib/lib.py"} <= set(_scope(app))


def test_a_repository_git_cannot_read_falls_back_alone(tmp_path: Path) -> None:
    _repo(tmp_path / "good", {"app.py": "x = 1\n"}, gitignore=".env\n")
    _write(tmp_path / "good" / ".env", "A=1\n")
    _write(tmp_path / "broken" / "app.py")
    _write(tmp_path / "broken" / ".env", "B=1\n")
    _write(tmp_path / "broken" / ".git" / "HEAD", "garbage\n")

    scope = _scope(tmp_path)

    assert "good/.env" not in scope
    assert {"good/app.py", "broken/app.py", "broken/.env"} <= set(scope)


def test_without_git_the_walk_reads_the_disk(tmp_path: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _repo(tmp_path / "repo", {"app.py": "x = 1\n"}, gitignore=".env\n")
    _write(repo / ".env", "A=1\n")
    monkeypatch.setenv("PATH", str(tmp_path / "no-git-here"))

    assert {"app.py", ".env"} <= set(_scope(repo))


def test_the_repositorys_own_git_config_cannot_run_a_command(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo", {"app.py": "x = 1\n"})
    marker = tmp_path / "fsmonitor-ran"
    _git(repo, "config", "core.fsmonitor", f"touch '{marker.as_posix()}'")

    assert _scope(repo) == ["app.py"]
    assert not marker.exists()


def test_a_git_path_is_mapped_to_its_spelling_on_disk(tmp_path: Path) -> None:
    _write(tmp_path / "AppDir" / "config.yml", "a: 1\n")

    path = _disk_spelling(tmp_path, "appdir/config.yml", {})

    assert path == tmp_path / "AppDir" / "config.yml"


def test_a_crafted_index_entry_through_a_symlinked_folder_is_dropped(tmp_path: Path) -> None:
    _write(tmp_path / "outside" / "secret.txt", "host-only data\n")
    repo = _repo(tmp_path / "repo", {"app.py": "x = 1\n"})
    try:
        (repo / "link").symlink_to(tmp_path / "outside")
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this platform")
    blob = subprocess.run(["git", "hash-object", "-w", str(tmp_path / "outside" / "secret.txt")],
                          cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
    _git(repo, "update-index", "--add", "--cacheinfo", f"100644,{blob},link/secret.txt")

    scope, excluded = _walk_repo(str(repo), _CFG)

    assert scope == ["app.py"]
    assert "link/secret.txt" in excluded["symlinks"]


def test_a_windows_junction_out_of_the_root_is_dropped(tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _repo(tmp_path / "repo", {"app.py": "x = 1\n", "linked/secret.py": "x = 1\n"})
    junction = repo / "linked"
    real_lstat, real_resolve = Path.lstat, Path.resolve

    def lstat(path: Path):  # Windows reports a junction as a directory with a reparse tag
        status = real_lstat(path)
        if path == junction:
            return types.SimpleNamespace(st_mode=status.st_mode, st_reparse_tag=0xA0000003)
        return status

    def resolve(path: Path, strict: bool = False) -> Path:
        return tmp_path / "elsewhere" if path == junction else real_resolve(path, strict)

    monkeypatch.setattr(Path, "lstat", lstat)
    monkeypatch.setattr(Path, "resolve", resolve)

    assert walk_module._is_link(junction)
    assert _scope(repo) == ["app.py"]


def test_excluded_total_counts_files_not_buckets():
    excluded = {
        "dirs": {"node_modules": 10, "build": 4},
        "exts": {".png": 3},
        "globs": {},
        "oversize": 2,
        "oversize_files": [("big.bin", 900), ("huge.bin", 800)],
        "symlinks": {"link": 1},
        "symlink_targets": {"outside": 2},
        "config_dedup": {"dropped": 5},
    }
    assert walk_module.excluded_total(excluded) == 10 + 4 + 3 + 2 + 1 + 2 + 5
    assert walk_module.excluded_total({}) == 0
