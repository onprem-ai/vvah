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

"""Shared batch splitting for the stages that retry a refused batch in smaller sessions."""
from __future__ import annotations

from collections.abc import Sequence
from typing import TypeVar

__all__ = ["halve"]

T = TypeVar("T")


def halve(items: Sequence[T]) -> list[list[T]]:
    """Groups of ``len(items) // 2`` (at least 1): 4 gives 2+2, 5 gives 2+2+1, 2 and 3 give singles."""
    # S4 and S6 keep separate plan_batches over different item types; neither has a generic splitter
    size = max(1, len(items) // 2)
    return [list(items[i:i + size]) for i in range(0, len(items), size)]
