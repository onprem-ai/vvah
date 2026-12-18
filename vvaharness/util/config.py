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

"""The one reader for a dotted config knob, shared by every stage."""
from __future__ import annotations

from vvaharness.config import _STEP_DEFAULTS

_UNSET = object()


def registered_default(path: str):
    """The registered default for dotted *path*; KeyError when *path* is not a registered knob."""
    node = _STEP_DEFAULTS
    for part in path.split("."):
        node = node[part]
    return node


def _lookup(cfg, path: str):
    """The value at dotted *path*: None for an explicit null, _UNSET when any segment is absent."""
    node = cfg
    for part in path.split("."):
        if node is None:
            return _UNSET
        node = getattr(node, part, _UNSET)
        if node is _UNSET:
            return _UNSET
    return node


def knob(cfg, path: str, default=_UNSET):
    """``cfg.step4.parallel``-style lookup by dotted *path*; unset or null reads the registered default, else *default*."""
    value = _lookup(cfg, path)
    if value is not _UNSET and value is not None:
        return value
    return registered_default(path) if default is _UNSET else default


def effort_tier(cfg, path: str) -> str | None:
    """The reasoning tier at *path*: the registered default when unset, None for an explicit null or a non-tier value."""
    value = _lookup(cfg, path)
    if value is _UNSET:
        value = registered_default(path)
    return (value.strip() or None) if isinstance(value, str) else None


__all__ = ["effort_tier", "knob", "registered_default"]
