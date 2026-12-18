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

"""Every module, class and function docstring in the package is exactly one line."""

from __future__ import annotations

import ast
from pathlib import Path

_PACKAGE = Path(__file__).resolve().parent.parent / "vvaharness"
_EXCLUDED_PARTS = frozenset({"vendor", "_vendor", "context_graph_sdk", "__pycache__"})
_DOC_NODES = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


def _modules() -> list[Path]:
    """Every package module outside vendored (including the code-graph engine) or cache directories."""
    return sorted(p for p in _PACKAGE.rglob("*.py") if not _EXCLUDED_PARTS & set(p.parts))


def multi_line_docstrings() -> list[str]:
    """`path:line name` for each docstring that spans more than one line once stripped."""
    hits = []
    for path in _modules():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, _DOC_NODES):
                continue
            doc = ast.get_docstring(node, clean=False)
            if doc is not None and "\n" in doc.strip():
                line = getattr(node, "lineno", 1)
                name = getattr(node, "name", "<module>")
                hits.append(f"{path.relative_to(_PACKAGE.parent)}:{line} {name}")
    return hits


def test_every_docstring_is_one_line():
    hits = multi_line_docstrings()
    assert not hits, f"{len(hits)} multi-line docstring(s):\n" + "\n".join(hits)
