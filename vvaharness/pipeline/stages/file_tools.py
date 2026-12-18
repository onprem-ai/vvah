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

"""Prompt text shared by the stages: file-tool facts true on every route."""
from __future__ import annotations

from collections.abc import Sequence

from vvaharness.backends.harness.models import LOGICAL_TO_NATIVE

_GREP = (
    '- Grep matches literal text in some sessions and a regular expression in others. Write each '
    'search as plain text that means the same either way: names, keywords and code fragments with '
    'no `(`, `)`, `[`, `]`, `{`, `}`, `|`, `*`, `+`, `?`, `^`, `$` or `\\`. A `.` is fine: as a '
    'regular expression it matches any character, so it can only add hits. For several '
    'phrasings, issue one Grep per phrasing, all in the same turn. A Grep that takes an '
    '`output_mode` may return only file names: pass "content" when you need the matching lines. '
    'If a result says the search stopped early, narrow its `path` or `glob` and search again.'
)

_READ = (
    '- Read returns one page of a file. Pass `offset` and `limit` (for example limit=1000), '
    'because the default page can be short. A page that returns as many lines as your `limit`, '
    'shows a `next offset`, or carries a note that output was cut may not be the end of the '
    'file: call Read again with `offset` set to the last line number you saw. Take line numbers '
    'from the result; when its lines carry no numbers, the header `lines A-B` above them gives '
    'the first one, A.'
)

_GLOB = (
    '- If a Glob result ends with a note that it was cut short, narrow the pattern to one '
    'subtree until each result comes back whole.'
)

_FACTS = {"Read": _READ, "Grep": _GREP, "Glob": _GLOB}


def _joined(names: Sequence[str]) -> str:
    """*names* as an English list: "A", "A and B", "A, B and C"."""
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def file_tool_facts(tools: Sequence[str]) -> str:
    """The `## File tools` section for the logical *tools* a stage grants, true on every route."""
    # deepagents lists read_file/grep/glob and the other routes Read/Grep/Glob: name both, assume neither
    native = _joined([LOGICAL_TO_NATIVE[t] for t in tools])
    return "\n".join((
        "## File tools",
        (f"{_joined(tools)} in this prompt name the file tools by what they do. Your tool list can "
         f"give them other names ({native}); call each by the name your tool list shows."),
        *(_FACTS[t] for t in tools),
    ))


__all__ = ["file_tool_facts"]
