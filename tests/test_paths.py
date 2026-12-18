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

"""util.paths.within_repo: the one containment rule every root-confined read and write uses."""
from __future__ import annotations

from pathlib import Path

import pytest

from vvaharness.util.paths import within_repo


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "sub").mkdir(parents=True)
    (root / "a.txt").write_text("alpha\n", encoding="utf-8")
    (root / "sub" / "b.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("hunter2\n", encoding="utf-8")
    return root.resolve()


def _case_insensitive(path: Path) -> bool:
    return path.with_name(path.name.upper()).exists()


def test_in_repo_relative_absolute_and_root_itself_are_inside(repo):
    assert within_repo(repo, "a.txt") == repo / "a.txt"
    assert within_repo(repo, "sub/b.py") == repo / "sub" / "b.py"
    assert within_repo(repo, str(repo / "a.txt")) == repo / "a.txt"
    assert within_repo(repo, "") == repo
    assert within_repo(repo, repo) == repo


def test_a_not_yet_existing_file_inside_is_allowed(repo):
    assert within_repo(repo, "sub/new.py") == repo / "sub" / "new.py"


@pytest.mark.parametrize("raw", ["../secret.txt", "sub/../../secret.txt", "./sub/../.."])
def test_dotdot_traversal_out_of_the_root_is_refused(repo, raw):
    assert within_repo(repo, raw) is None


def test_dotdot_that_stays_inside_is_allowed(repo):
    assert within_repo(repo, "sub/../a.txt") == repo / "a.txt"


def test_an_absolute_path_outside_and_a_string_prefix_sibling_are_refused(repo):
    sibling = repo.parent / "repo-evil"
    sibling.mkdir()
    assert within_repo(repo, str(repo.parent / "secret.txt")) is None
    assert within_repo(repo, sibling) is None


def test_an_in_repo_symlink_pointing_outside_is_refused(repo):
    (repo / "leak.txt").symlink_to(repo.parent / "secret.txt")
    (repo / "outdir").symlink_to(repo.parent, target_is_directory=True)
    (repo / "dangling").symlink_to(repo.parent / "missing.txt")
    assert within_repo(repo, "leak.txt") is None
    assert within_repo(repo, "outdir/secret.txt") is None
    assert within_repo(repo, "dangling") is None


def test_an_in_repo_symlink_pointing_inside_resolves_to_its_target(repo):
    (repo / "alias.py").symlink_to(repo / "sub" / "b.py")
    (repo / "subdir").symlink_to(repo / "sub", target_is_directory=True)
    assert within_repo(repo, "alias.py") == repo / "sub" / "b.py"
    assert within_repo(repo, "subdir/b.py") == repo / "sub" / "b.py"


def test_a_symlinked_root_answers_under_its_real_path(repo, tmp_path):
    link = tmp_path / "link-to-repo"
    link.symlink_to(repo, target_is_directory=True)
    assert within_repo(link, "a.txt") == repo / "a.txt"
    assert within_repo(link, "../secret.txt") is None


def test_case_variants_follow_the_filesystem(repo):
    variant = repo.with_name(repo.name.upper())
    if _case_insensitive(repo):
        assert within_repo(variant, repo / "a.txt") == variant.resolve() / "a.txt"
        assert within_repo(repo, variant / "A.TXT") is not None
        assert within_repo(repo, "A.TXT") is not None
    else:
        assert within_repo(variant, repo / "a.txt") is None
        assert within_repo(repo, variant / "a.txt") is None
        assert within_repo(repo, "A.TXT") == repo / "A.TXT"


def test_a_case_variant_root_still_refuses_an_outside_path(repo):
    variant = repo.with_name(repo.name.upper())
    assert within_repo(variant, repo.parent / "secret.txt") is None
    assert within_repo(variant, "../secret.txt") is None


def test_an_unresolvable_path_is_refused(repo):
    assert within_repo(repo, "a\x00b") is None
