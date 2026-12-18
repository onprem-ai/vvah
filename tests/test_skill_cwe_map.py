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

"""The CWE-to-skill map lives only in SKILL.md frontmatter and must cover every rule's CWE."""

from __future__ import annotations

import pytest
from test_rule_families import PILLARS

from vvaharness.codegraph.security.ruleset import load_rules
from vvaharness.orchestrator.store.cwe_weaknesses import weakness_for
from vvaharness.skills import skill_body, skill_cards, skills_for

_KINDS = {"detection", "procedure"}


def test_every_skill_declares_a_known_kind():
    assert {c.kind for c in skill_cards().values()} <= _KINDS


def test_detection_skills_declare_cwes_and_procedures_declare_none():
    for card in skill_cards().values():
        assert bool(card.cwes) == (card.kind == "detection"), card.name


@pytest.mark.parametrize("name", sorted(skill_cards()))
def test_declared_cwes_are_real_mitre_weaknesses(name):
    unknown = [c for c in skill_cards()[name].cwes if weakness_for(c) is None]
    assert not unknown, f"{name} declares non-MITRE ids {unknown}"


def test_every_rule_cwe_resolves_to_a_skill():
    missing = sorted({r.cwe for r in load_rules()
                      if r.cwe and r.cwe not in PILLARS and not skills_for([r.cwe])})
    assert not missing, f"no skill covers rule CWEs {missing}"


def test_a_child_cwe_resolves_through_its_mitre_ancestor():
    assert "injection" in skills_for(["CWE-564"])


def test_skills_for_keeps_cwe_order_and_dedups():
    assert skills_for(["CWE-307", "CWE-89", "CWE-1004"]) == ("missing-controls", "injection")


def test_unparseable_and_generic_cwes_resolve_to_nothing():
    assert skills_for(["", "not-a-cwe", "CWE-20"]) == ()


def test_skill_body_drops_frontmatter_and_license():
    body = skill_body("threat-modeling")
    assert body.startswith("# Threat-Modeling Procedure")
    assert "Licensed under" not in body and "metadata:" not in body
