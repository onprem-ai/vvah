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

"""Each sink family's facts live in its own family.yaml, and each CWE has one owning skill."""

from __future__ import annotations

from collections import Counter
from importlib import resources

import pytest

from vvaharness.codegraph.security import ruleset
from vvaharness.codegraph.security.categories import (
    CATEGORY_OF_FAMILY,
    GRAPH_LABELS,
    category_for_cwe,
)
from vvaharness.codegraph.security.ruleset import (
    DATAFLOW_FAMILIES,
    FAMILIES,
    KIND_SINK,
    SITE_FAMILIES,
    RulesetError,
    _family,
    cwe_family_index,
    load_families,
    load_rules,
)
from vvaharness.orchestrator.store.cwe_weaknesses import weakness_for
from vvaharness.skills import skill_cards, skills_for

_SINK_CATEGORIES = set(GRAPH_LABELS)
PILLARS = frozenset({"CWE-284", "CWE-435", "CWE-664", "CWE-682", "CWE-691", "CWE-693",
                      "CWE-697", "CWE-703", "CWE-707", "CWE-710"})
_RULES = resources.files("vvaharness.codegraph.security.rules")


def test_every_family_directory_has_a_family_yaml():
    dirs = {d.name for d in _RULES.iterdir()
            if d.is_dir() and d.name not in {"entry", "source", "__pycache__"}}
    assert dirs == set(load_families())


@pytest.mark.parametrize("name", sorted(load_families()))
def test_family_yaml_is_complete(name):
    family = load_families()[name]
    assert family.description and family.category in _SINK_CATEGORIES
    assert family.cwes and all(weakness_for(c) is not None for c in family.cwes)


def test_a_family_yaml_with_a_missing_key_is_a_load_error():
    with pytest.raises(RulesetError, match="keys must be exactly"):
        _family("sql", "description: x\ncategory: injection-sink\ncwes: [CWE-89]\n")


def test_a_rule_whose_cwe_its_family_does_not_declare_is_a_load_error(monkeypatch):
    rule = ("rules:\n  - {id: x, kind: sink, family: sql, cwe: CWE-78, query: '(call) @call', "
            "cite: 'https://a'}\n")
    monkeypatch.setattr(ruleset, "_rule_files", lambda: [("python", "sql", rule)])
    load_rules.cache_clear()
    try:
        with pytest.raises(RulesetError, match="CWE-78 is not in sql/family.yaml"):
            load_rules()
    finally:
        load_rules.cache_clear()


def test_every_sink_rule_cwe_is_declared_by_its_family():
    stray = [r.id for r in load_rules()
             if r.kind == KIND_SINK and r.cwe not in load_families()[r.family].cwes]
    assert stray == []


def test_family_sets_and_category_map_are_derived_from_family_yaml():
    families = load_families()
    assert FAMILIES == set(families) == set(CATEGORY_OF_FAMILY)
    assert DATAFLOW_FAMILIES == {n for n, f in families.items() if f.flow}
    assert SITE_FAMILIES == FAMILIES - DATAFLOW_FAMILIES
    assert all(CATEGORY_OF_FAMILY[n] == f.category for n, f in families.items())


def test_no_cwe_belongs_to_two_families():
    owners = Counter(c for f in load_families().values() for c in f.cwes)
    assert [c for c, n in owners.items() if n > 1] == []
    assert set(cwe_family_index()) == set(owners)


def test_no_cwe_is_owned_by_two_detection_skills():
    owners = Counter(c for card in skill_cards().values() if card.kind == "detection"
                     for c in card.cwes)
    assert sorted(c for c, n in owners.items() if n > 1) == []


def test_no_skill_declares_a_pillar_cwe():
    assert {n: sorted(c.cwes & PILLARS) for n, c in skill_cards().items() if c.cwes & PILLARS} == {}


@pytest.mark.parametrize("name", sorted(load_families()))
def test_a_family_resolves_to_exactly_one_skill(name):
    cwes = sorted(load_families()[name].cwes - PILLARS)
    assert cwes, f"{name} declares only Pillar CWEs"
    assert all(len(skills_for([c])) == 1 for c in cwes), {c: skills_for([c]) for c in cwes}
    assert len(skills_for(cwes)) == 1, skills_for(cwes)


@pytest.mark.parametrize(("cwe", "category"), [
    ("CWE-204", "data-exposure"), ("CWE-200", "data-exposure"), ("CWE-306", "missing-control"),
    ("CWE-862", "missing-control"), ("CWE-620", "missing-control"), ("CWE-287", "missing-control"),
    ("CWE-598", "data-exposure"), ("CWE-338", "weak-crypto"), ("CWE-259", "secret"),
    ("CWE-117", "injection-sink"), ("CWE-20", "injection-sink"), ("CWE-1327", "insecure-setting"),
    ("CWE-362", "other-weakness"), ("CWE-400", "other-weakness"), ("CWE-1333", "other-weakness"),
    ("CWE-434", "other-weakness"), ("not-a-cwe", "other-weakness"),
])
def test_a_rule_less_cwe_resolves_to_its_category(cwe, category):
    assert category_for_cwe(cwe) == category
