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

"""Every text read and write of a file in the package names its encoding, so Windows reads what Linux reads.

The scan sees ``read_text``, ``write_text``, ``Path.open`` and the builtin ``open``. It does not see
``gzip.open`` in text mode, ``codecs.open``, ``os.fdopen``, ``tempfile`` files or subprocess text.
"""

from __future__ import annotations

import ast
from pathlib import Path

_PACKAGE = Path(__file__).resolve().parent.parent / "vvaharness"


def _text_mode(node: ast.Call, positional_mode: int) -> bool:
    """Whether an open() call opens in text mode, as far as its literal mode shows."""
    given = [keyword.value for keyword in node.keywords if keyword.arg == "mode"]
    if len(node.args) > positional_mode:
        given.append(node.args[positional_mode])
    mode: object = "r"
    if given:
        mode = given[0].value if isinstance(given[0], ast.Constant) else None
    # A mode that is not a literal cannot be judged here, so it is not flagged
    return isinstance(mode, str) and "b" not in mode


def _names_no_encoding(node: ast.Call) -> str | None:
    """The method name of a file text read or write that names no encoding, else None."""
    func = node.func
    keywords = {keyword.arg for keyword in node.keywords}
    if "encoding" in keywords or None in keywords:
        return None
    if isinstance(func, ast.Attribute) and func.attr == "read_text" and not node.args:
        return "read_text"
    if isinstance(func, ast.Attribute) and func.attr == "write_text" and len(node.args) < 2:
        return "write_text"
    # Path.open(mode, buffering, encoding) and the builtin open(file, mode, buffering, encoding)
    if isinstance(func, ast.Attribute) and func.attr == "open" and isinstance(func.value, ast.Name) \
            and func.value.id in {"os", "gzip", "tarfile", "zipfile", "webbrowser"}:
        return None
    if isinstance(func, ast.Attribute) and func.attr == "open" and len(node.args) < 3 and _text_mode(node, 0):
        return "open"
    if isinstance(func, ast.Name) and func.id == "open" and len(node.args) < 4 and _text_mode(node, 1):
        return "open"
    return None


def _unnamed_calls(path: Path) -> list[tuple[str, str, int]]:
    """(function, call, line) for each file text read or write in a module that names no encoding."""
    found: list[tuple[str, str, int]] = []

    def visit(node: ast.AST, function: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        if isinstance(node, ast.Call) and (call := _names_no_encoding(node)):
            found.append((function, call, node.lineno))
        for child in ast.iter_child_nodes(node):
            visit(child, function)

    visit(ast.parse(path.read_text(encoding="utf-8")), "<module>")
    return found


def _relative(path: Path) -> str:
    """The module path below the package, with forward slashes on every platform."""
    return path.relative_to(_PACKAGE).as_posix()


def test_every_file_text_read_and_write_names_an_encoding():
    """With no encoding, a read decodes by the locale: cp1252 on most Windows hosts, UTF-8 on Linux."""
    assert _names_no_encoding(ast.parse("path.read_text()").body[0].value) == "read_text"
    offenders = sorted(
        f"{_relative(path)}:{line} {call}() in {function}"
        for path in _PACKAGE.rglob("*.py")
        for function, call, line in _unnamed_calls(path)
    )
    assert not offenders, f"name encoding='utf-8' (with errors= as the neighbouring reads do): {offenders}"
