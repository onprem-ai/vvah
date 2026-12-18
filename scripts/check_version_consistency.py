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

"""CI gate: the package version is not allowed to drift across its 3 copies.

The version is duplicated by hand in:
  - pyproject.toml            [project] version
  - vvaharness/__init__.py    the PackageNotFoundError fallback literal
  - tests/test_validate_case_writeback.py   Provenance(engine_version=...)

and, on a tag build, must also match the git tag itself and have a matching
CHANGELOG.md heading.

Usage:
    python scripts/check_version_consistency.py            # compares the 3 files only
    python scripts/check_version_consistency.py --tag v1.4.0  # also checks the tag + CHANGELOG
"""

from __future__ import annotations

import argparse
import ast
import pathlib
import re
import sys
import tomllib


def _pyproject_version(repo_root: pathlib.Path) -> str:
    data = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    return data["project"]["version"]


def _init_fallback_version(repo_root: pathlib.Path) -> str:
    """Extract the literal in `except PackageNotFoundError: __version__ = "..."`.

    Parsed via ast rather than regex so a comment or reordered assignment
    cannot fool the check.
    """
    source = (repo_root / "vvaharness" / "__init__.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == "__version__"
            and isinstance(node.value, ast.Constant)
        ):
            return str(node.value.value)
    msg = "could not find `__version__ = \"...\"` literal in vvaharness/__init__.py"
    raise ValueError(msg)


def _test_literal_version(repo_root: pathlib.Path) -> str:
    path = repo_root / "tests" / "test_validate_case_writeback.py"
    text = path.read_text(encoding="utf-8")
    match = re.search(r'engine_version\s*=\s*"([^"]+)"', text)
    if not match:
        msg = f"could not find engine_version=\"...\" literal in {path}"
        raise ValueError(msg)
    return match.group(1)


def _changelog_has_heading(repo_root: pathlib.Path, version: str) -> bool:
    text = (repo_root / "CHANGELOG.md").read_text(encoding="utf-8")
    return re.search(rf"^## \[{re.escape(version)}\]", text, re.MULTILINE) is not None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tag",
        default=None,
        help="git ref (e.g. v1.4.0) to additionally check against. Compared with the 'v' "
        "prefix stripped.",
    )
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent

    sources = {
        "pyproject.toml [project].version": _pyproject_version(repo_root),
        "vvaharness/__init__.py fallback literal": _init_fallback_version(repo_root),
        "tests/test_validate_case_writeback.py engine_version": _test_literal_version(
            repo_root
        ),
    }

    if args.tag:
        sources["git tag (stripped of leading v)"] = args.tag.removeprefix("v")

    distinct = set(sources.values())
    if len(distinct) > 1:
        print("Version mismatch across sources:", file=sys.stderr)
        for name, value in sources.items():
            print(f"  {value!r:12} <- {name}", file=sys.stderr)
        return 1

    version = next(iter(distinct))
    print(f"Version consistent: {version}")

    if args.tag and not _changelog_has_heading(repo_root, version):
        print(
            f"::error::CHANGELOG.md has no '## [{version}]' heading matching this release.",
            file=sys.stderr,
        )
        return 1

    if args.tag:
        print(f"CHANGELOG.md heading for {version} found.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
