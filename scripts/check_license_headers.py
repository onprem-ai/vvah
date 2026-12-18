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

"""CI gate: every tracked .py/.yml/.yaml/.md file carries the Apache-2.0 header.

Run from the repo root: `python scripts/check_license_headers.py`.
"""

from __future__ import annotations

import pathlib
import sys

HEADER_MARKER = "Licensed under the Apache License, Version 2.0"

ROOTS = ["vvaharness", "tests", "scripts", ".github", "vendor/context_graph_sdk", "inputs"]
EXTENSIONS = (".py", ".yml", ".yaml", ".md")

# .venv is gitignored and never committed, but a stray local one must not be scanned.
EXCLUDE_DIR_NAMES = {".venv", "__pycache__", "fixtures"}


def _iter_files(repo_root: pathlib.Path):
    for root_name in ROOTS:
        root = repo_root / root_name
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix not in EXTENSIONS:
                continue
            if any(part in EXCLUDE_DIR_NAMES for part in path.parts):
                continue
            yield path
    for path in repo_root.glob("*.md"):
        if path.is_file():
            yield path


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    missing = []
    for path in sorted(_iter_files(repo_root)):
        text = path.read_text(encoding="utf-8", errors="ignore")
        if HEADER_MARKER not in text:
            missing.append(path.relative_to(repo_root))

    if missing:
        print("Missing Apache-2.0 license header:", file=sys.stderr)
        for path in missing:
            print(f"  {path}", file=sys.stderr)
        print(f"\n{len(missing)} file(s) missing the header.", file=sys.stderr)
        return 1

    print("License headers OK.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
