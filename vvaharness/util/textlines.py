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

"""Shared line-splitting that agrees with how git and every editor count lines."""
from __future__ import annotations

__all__ = ["split_lines"]


def split_lines(text: str) -> list[str]:
    """*text* as lines the way ``ast``, git and every editor count them."""
    # NOT str.splitlines(): it breaks on \f and U+2028, which no line numbering agrees with
    out = text.split("\n")
    if out and out[-1] == "":
        out.pop()
    return [ln.removesuffix("\r") for ln in out]
