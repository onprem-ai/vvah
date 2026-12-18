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

"""Shared title-vocabulary tokenizing and Jaccard overlap."""
# Kept free of any pipeline import so ``diffscan/reconcile.py``'s tier-3 matching can
# use the tokenizer and overlap formula without pulling the LLM backends in through a
# stage package: it never calls a model, and a heavier dependency is one step away from
# an import cycle back into ``orchestrator``. This module depends on nothing but the
# standard library.
#
# It only owns the token extraction and the Jaccard formula itself; the caller's own thin
# wrapper adds what it needs on top (``diffscan/reconcile.py`` strips path tokens).
from __future__ import annotations

import re

#: Stopwords common enough in a vulnerability title that they carry no
#: discriminating signal.
STOPWORDS = frozenset({
    "via", "the", "and", "with", "to", "of", "on", "no", "or", "for", "is", "by",
    "without", "all", "in", "a", "an", "from", "into", "that", "this", "its",
})

_WORD_RE = re.compile(r"[a-z0-9]+")


def tokenize(text: str, *, extra_stopwords: frozenset[str] = frozenset()) -> frozenset[str]:
    """*text*'s lowercased content words, punctuation and stopwords removed."""
    # Words of length <= 2 are dropped same as the original s7 tokenizer --
    # they're almost always noise ("id", "to", "ok") in a title's vocabulary.
    words = _WORD_RE.findall(text.lower())
    stop = STOPWORDS | extra_stopwords
    return frozenset(w for w in words if len(w) > 2 and w not in stop)


def jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    """Jaccard overlap of two token sets; 1.0 when either is empty."""
    # An empty title carries no evidence either way, so an empty set must
    # never be the reason a caller treats two findings as distinct -- the
    # same "undefined overlap is not a veto" rule both callers rely on.
    if not a or not b:
        return 1.0
    return len(a & b) / len(a | b)
