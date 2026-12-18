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

"""Pure, git-free helpers over an already-parsed hunk list (``gitscope.Hunk``)."""
# Three questions, all answered from the SAME four numbers a unified-diff
# hunk header carries (``old_start, old_count, new_start, new_count``), with
# no further git calls -- the caller (``diffscan/plan.py``'s ``finalize``,
# ``diffscan/reconcile.py``) already has the hunk list in hand by the time it
# needs these:
#
# - ``map_line_forward``: where does an OLD line live now?
# - ``old_region_modified``: did the diff touch a prior finding's own OLD lines?
# - ``new_region_modified``: did the diff touch a CURRENT finding's own NEW lines?
from __future__ import annotations

from vvaharness.diffscan.gitscope import Hunk


def map_line_forward(hunks: list[Hunk], old_line: int) -> int | None:
    """Map one 1-based OLD line number to its current line number."""
    # ``None`` when *old_line* falls inside a hunk's modified/deleted old-side
    # range -- the same "never guess a touched line's new position" rule
    # ``gitscope.line_map`` applies, just answered for a single query instead
    # of the whole file.
    old_ptr = new_ptr = 1
    for old_start, old_count, _new_start, new_count in sorted(hunks):
        if old_line < old_start:
            break
        if old_count == 0 and old_line == old_start:
            # old_start is a pure insertion's anchor (git's "line before the change"
            # convention) -- it maps straight through, BEFORE this hunk's own
            # insertion shift is applied below.
            return new_ptr + (old_start - old_ptr)
        # The 1:1 gap before this hunk collapses to one addition, since both
        # pointers advance together through it.
        new_ptr += old_start - old_ptr
        old_ptr = old_start
        if old_count > 0 and old_line < old_start + old_count:
            return None
        old_ptr += old_count
        new_ptr += new_count
    return new_ptr + (old_line - old_ptr)


def old_region_modified(hunks: list[Hunk], start: int, end: int, *, pad: int = 0) -> bool:
    """Whether *hunks* rewrite or delete near OLD lines ``[start, end]``, or insert in them."""
    # A hunk with an old-side range (``old_count > 0``) counts when that range comes within
    # *pad* lines of ``[start, end]``, so a fix on the line above the sink is credited. A
    # pure insertion (``old_count == 0``) counts only when its anchor falls in
    # ``[start, end)``: git's anchor is the line before the new text, so an anchor at *start*
    # lands inside the region and an anchor at *end* lands after it. A line added next to
    # the sink is no evidence that the sink itself was fixed.
    for old_start, old_count, _new_start, _new_count in hunks:
        if old_count > 0:
            if old_start <= end + pad and start - pad <= old_start + old_count - 1:
                return True
        elif start <= old_start < end:
            return True
    return False


def new_region_modified(hunks: list[Hunk], start: int, end: int) -> bool:
    """``old_region_modified``'s mirror image, over the NEW-side numbers."""
    # Used for a CURRENT finding's own ``region_changed`` -- was the code at
    # these NEW lines actually touched by this diff, or did the finding just
    # move there untouched.
    for _old_start, _old_count, new_start, new_count in hunks:
        if new_count > 0:
            new_end = new_start + new_count - 1
            if new_start <= end and start <= new_end:
                return True
        elif start <= new_start < end:
            return True
    return False
