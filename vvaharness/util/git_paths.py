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

"""The single answer to "is this path version-control metadata?" for every write gate."""
from __future__ import annotations

import itertools
import os
import unicodedata
from collections.abc import Collection, Iterable
from functools import cache
from pathlib import PurePosixPath

GIT_DIR = ".git"

# HFS+ ignores these code points in a name, so a name that holds them opens the plain name there
_HFS_IGNORED = dict.fromkeys([*range(0x200C, 0x2010), *range(0x202A, 0x202F),
                              *range(0x206A, 0x2070), 0xFEFF])


def fold_name(text: str) -> str:
    """*text* as a case-insensitive volume compares it: HFS+-ignored code points dropped, NFC, casefolded."""
    return unicodedata.normalize("NFC", text.translate(_HFS_IGNORED)).casefold()


def is_git_metadata(path: str | os.PathLike[str]) -> bool:
    """True when any component of *path* folds to ``.git`` the way a case-insensitive volume folds it."""
    parts = PurePosixPath(os.fspath(path).replace("\\", "/")).parts
    return any(fold_name(part) == GIT_DIR for part in parts)


def first_folded_part(parts: Iterable[str], names: Collection[str]) -> str | None:
    """The first of *parts* whose ``fold_name()`` is one of *names* (already folded), or None."""
    return next((part for part in parts if fold_name(part) in names), None)


@cache
def dir_spellings(name: str) -> tuple[str, ...]:
    """Every letter-case spelling of *name*, for matchers that cannot fold case."""
    choices = [(c,) if c.lower() == c.upper() else (c.lower(), c.upper()) for c in name]
    return tuple("".join(combo) for combo in itertools.product(*choices))


@cache
def git_dir_spellings() -> tuple[str, ...]:
    """Every letter-case spelling of ``.git``, for matchers that cannot fold case."""
    return dir_spellings(GIT_DIR)


@cache
def _non_ascii_letter_folds() -> dict[str, tuple[str, ...]]:
    """Every non-ASCII character whose ``fold_name()`` is one ASCII letter, keyed by that letter.

    A one-time scan of ``U+0080``-``U+10FFFF``, not a hand-typed table.
    """
    folds: dict[str, list[str]] = {}
    for codepoint in range(0x80, 0x110000):
        char = chr(codepoint)
        folded = fold_name(char)
        if len(folded) == 1 and folded.isascii() and folded.isalpha():
            folds.setdefault(folded, []).append(char)
    return {letter: tuple(chars) for letter, chars in folds.items()}


@cache
def non_ascii_fold_spellings(name: str) -> tuple[str, ...]:
    """Every spelling of *name* with at least one ASCII letter swapped for a non-ASCII code point whose ``fold_name()`` is that letter.

    Empty when *name* has no such letter. For matchers that cannot fold a non-ASCII
    code point to the ASCII letter a case-insensitive volume folds it to.
    """
    folds = _non_ascii_letter_folds()
    choices = [(char, *folds.get(char.lower(), ())) for char in name]
    if all(len(choice) == 1 for choice in choices):
        return ()
    return tuple(spelling for spelling in
                 ("".join(combo) for combo in itertools.product(*choices))
                 if spelling != name)
