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

"""Every runtime asset the package reads at scan time must be declared package-data.

A missing declaration is invisible from a source checkout -- the files are
simply there -- and only appears in an installed build. An undeclared `skills/`
asset leaves an installed `skills/` directory empty, so `skills.skill_names()`
returns `()` and skill injection does nothing. These tests assert the
declaration covers the tree, so no asset added under a packaged directory can
be left out.
"""
from __future__ import annotations

import fnmatch
import sys
from pathlib import Path

import pytest

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - the project requires >=3.11
    pytest.skip("needs tomllib", allow_module_level=True)

_REPO = Path(__file__).resolve().parent.parent
_PKG = _REPO / "vvaharness"

#: Extensions that are developer tooling, never read at scan time.
_DEV_ONLY_NAMES = {"ruff.toml"}
_DEV_ONLY_DIRS = {"__pycache__", ".ruff_cache", ".pytest_cache", ".mypy_cache"}
#: The code-graph engine's maintainer docs: read in a source checkout, never at scan time.
_DEV_ONLY_PATHS = ("context_graph_sdk/README.md", "context_graph_sdk/docs/")


def _patterns() -> list[str]:
    data = tomllib.loads((_REPO / "pyproject.toml").read_text())
    pats = data["tool"]["setuptools"]["package-data"]["vvaharness"]
    assert pats, "package-data allowlist is empty"
    return pats


def _covered(rel: str, patterns: list[str]) -> bool:
    """True when *rel* (package-relative, posix) matches any declared pattern.

    `**` spans ZERO or more directories for setuptools, so
    `validation/claude_config/**/*` covers `claude_config/settings.json` sitting
    directly in that directory. fnmatch has no `**`, and its `*` already crosses
    `/`, so each pattern is tried both as written and with `/**` elided -- the
    zero-directory case. Over-approximating is the safe direction here: this
    test must not fail on a path setuptools would actually install.
    """
    for p in patterns:
        if fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p.replace("/**", "")):
            return True
    return False


def _runtime_assets() -> list[str]:
    out = []
    for p in _PKG.rglob("*"):
        if not p.is_file() or p.suffix == ".py":
            continue
        if any(part in _DEV_ONLY_DIRS for part in p.parts):
            continue
        if p.name in _DEV_ONLY_NAMES or p.suffix == ".pyc":
            continue
        rel = p.relative_to(_PKG).as_posix()
        if rel.startswith(_DEV_ONLY_PATHS):
            continue
        out.append(rel)
    return sorted(out)


def test_every_skill_asset_is_declared_package_data():
    """The regression this file exists for: all 17 lenses + their probes ship."""
    patterns = _patterns()
    skill_assets = [r for r in _runtime_assets() if r.startswith("skills/")]
    assert skill_assets, "no skill assets found — did the tree move?"
    undeclared = [r for r in skill_assets if not _covered(r, patterns)]
    assert not undeclared, (
        f"{len(undeclared)} skill asset(s) would be missing from an installed "
        f"build: {undeclared}")


def test_every_skill_directory_ships_its_skill_md():
    """`skill_names()` only counts a directory that has SKILL.md — so each must."""
    patterns = _patterns()
    missing = [
        d.name for d in sorted(_PKG.joinpath("skills").iterdir())
        if d.is_dir() and d.name not in _DEV_ONLY_DIRS
        and not _covered(f"skills/{d.name}/SKILL.md", patterns)
    ]
    assert not missing, f"skills with an undeclared SKILL.md: {missing}"


def test_no_runtime_asset_is_left_undeclared():
    """Whole-tree sweep: any non-.py file the package ships must be declared.

    Failing here means either a new asset needs a `package-data` pattern, or it
    is developer-only and belongs in the exclusion sets above. Decide which —
    do not delete the assertion.
    """
    patterns = _patterns()
    undeclared = [r for r in _runtime_assets() if not _covered(r, patterns)]
    assert not undeclared, (
        "undeclared runtime assets (add a package-data pattern, or list them as "
        f"dev-only in this test): {undeclared}")
