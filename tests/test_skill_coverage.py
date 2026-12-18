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

"""Coverage-presence guards for the S2/S4 skill lenses.

These lock the weakness classes that were previously under-covered so a future edit
cannot silently drop one. They assert the guidance is PRESENT in the lens and say
nothing about detection quality.
"""
from __future__ import annotations

import pathlib

import pytest

SKILLS = pathlib.Path(__file__).parent.parent / "vvaharness" / "skills"


def lens(name: str) -> str:
    """One lens's SKILL.md text."""
    return (SKILLS / name / "SKILL.md").read_text(encoding="utf-8")


@pytest.mark.parametrize(("name", "needle"), [
    ("logic-bug", "indexOf"),
    ("logic-bug", "== -1"),
    ("access-control", "HARDCODED"),
    ("access-control", "bounded blast radius"),
    ("access-control", "Destructive bulk operations"),
    ("injection", "HARD GATE"),
    ("injection", "XPath"),
    ("injection", "SSRF"),
    ("injection", "traversal"),
])
def test_lens_still_covers(name: str, needle: str) -> None:
    assert needle in lens(name)


@pytest.mark.parametrize(("name", "needle"), [
    # Harvested from the retired lang/hints specialist bodies, which the 8 verbatim
    # lenses superseded but these three had reworked away.
    ("iac", "$ANSIBLE_VAULT;"),
    ("iac", "rules"),
    ("iac", "per-job isolation"),
    ("iac", "highest-volume label"),
])
def test_harvested_guidance_is_present(name: str, needle: str) -> None:
    assert needle in lens(name)
