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

"""The shared "is version-control metadata" helper every write gate relies on."""
from __future__ import annotations

from pathlib import Path

import pytest

from vvaharness.util.git_paths import git_dir_spellings, is_git_metadata


@pytest.mark.parametrize("path", [
    ".git", ".git/config", ".GIT/config", ".Git/HEAD", "sub/.git/hooks/x",
    "wt/.git", "/.git/config", "/repo/.gIt/index", "a\\.git\\config",
    Path(".git") / "config", ".g\u200cit/config",
])
def test_metadata_paths(path):
    assert is_git_metadata(path)


@pytest.mark.parametrize("path", [
    "", ".gitignore", ".github/workflows/ci.yml", ".gitlab-ci.yml",
    "src/git/x.py", "my.git/x", ".git.bak/config",
])
def test_ordinary_paths(path):
    assert not is_git_metadata(path)


def test_spellings_cover_every_case():
    spellings = git_dir_spellings()
    assert len(spellings) == 8
    assert {s.casefold() for s in spellings} == {".git"}
    assert ".git" in spellings
    assert ".GIT" in spellings
