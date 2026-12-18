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

"""Whether one changed source line is a blank or a comment, judged from the line alone."""
# A diff hunk that only adds, removes or edits such lines cannot change what the code does,
# so reconcile does not read it as evidence that a prior finding was fixed. The test is
# deliberately conservative about WHICH lines count: only an unambiguous leader for the
# file's language does, and an unknown extension gets blank lines only. Calling a real
# code line a comment merely keeps a finding open; the reverse would resolve one on a
# cosmetic edit.
from __future__ import annotations

import re
from pathlib import PurePosixPath

from vvaharness.context_graph_sdk.discovery.languages import detect_language

_HASH = ("#",)
_SLASH = ("//", "/*")
_MARKUP = ("<!--", "-->")

# Language -> comment leaders. ``--`` is a leader for SQL only: in C-family code it opens a
# real statement (``--x``).
_LEADERS_BY_LANGUAGE: dict[str, tuple[str, ...]] = {
    **dict.fromkeys(("python", "ruby", "bash", "yaml", "toml", "dockerfile", "make"), _HASH),
    **dict.fromkeys(("go", "typescript", "tsx", "javascript", "java", "rust", "cpp", "c",
                     "kotlin", "csharp", "scala", "swift", "dart", "solidity", "groovy",
                     "protobuf"), _SLASH),
    **dict.fromkeys(("hcl", "php"), (*_HASH, *_SLASH)),
    "sql": ("--",),
}
# File types that ``detect_language`` does not name.
_LEADERS_BY_SUFFIX: dict[str, tuple[str, ...]] = {
    **dict.fromkeys((".r", ".pl", ".pm", ".ps1", ".psm1", ".psd1"), _HASH),
    **dict.fromkeys((".mts", ".cts", ".groovy"), _SLASH),
    **dict.fromkeys((".html", ".htm", ".xml", ".xhtml", ".vue"), _MARKUP),
}
# A block-comment line: ``*``, ``* text``, ``*/``, ``*****``. ``*p = 0;`` and ``**p = 0;`` are
# C dereferences.
_BLOCK_COMMENT_STARS = re.compile(r"\*+(?:[ \t/]|$)")


def is_noncode_line(path: str, text: str) -> bool:
    """Whether *text*, a line of *path*, is blank or a whole-line comment."""
    stripped = text.strip()
    if not stripped:
        return True
    language = detect_language(path)
    if language == "php" and stripped.startswith("#["):
        return False  # a PHP 8 attribute, not a ``#`` comment
    leaders = (_LEADERS_BY_LANGUAGE.get(language)
               or _LEADERS_BY_SUFFIX.get(PurePosixPath(path).suffix.lower(), ()))
    return stripped.startswith(leaders) or (
        "/*" in leaders and _BLOCK_COMMENT_STARS.match(stripped) is not None)
