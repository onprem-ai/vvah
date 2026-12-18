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

"""The vendored MITRE CSVs, seeded into the shared state DB: migrations, idempotent seeding,
multi-line field parsing, and the readers CweGuidance and S6's attack-pattern block use.
"""
from __future__ import annotations

import pytest

from vvaharness.orchestrator import store
from vvaharness.orchestrator.store._db import connect
from vvaharness.orchestrator.store.capec import (
    RECONNAISSANCE,
    SOFTWARE_DOMAIN,
    attack_patterns_for,
)
from vvaharness.orchestrator.store.cwe_relationships import related
from vvaharness.orchestrator.store.cwe_weaknesses import weakness_for
from vvaharness.orchestrator.store.reference import connect_reference


def test_the_state_db_holds_no_mitre_table():
    con = connect()
    try:
        assert con.execute("PRAGMA user_version").fetchone()[0] == store._SCHEMA_VERSION
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        con.close()
    assert not {"cwe_relationships", "cwe_weaknesses", "capec_attack_patterns", "cwe_capec"} & tables


def test_weakness_for_returns_mitre_text_for_a_known_cwe():
    w = weakness_for("CWE-89")
    assert "SQL Injection" in w["name"]
    assert w["description"]
    assert len(w["mitigations"]) > 1


def test_weakness_for_unknown_cwe_is_none_not_raising():
    assert weakness_for("CWE-999999") is None


def test_attack_patterns_for_pairs_the_right_cwe_to_capec():
    patterns = attack_patterns_for("CWE-89")
    ids = {p["id"] for p in patterns}
    assert "CAPEC-66" in ids  # SQL Injection, cited directly on MITRE's own CWE-89 page
    one = next(p for p in patterns if p["id"] == "CAPEC-66")
    assert one["prerequisites"]
    assert one["execution_flow"]


def test_attack_patterns_for_returns_only_standard_and_meta_patterns():
    assert {p["abstraction"] for p in attack_patterns_for("CWE-20")} == {"Standard", "Meta"}
    assert attack_patterns_for("CWE-862") == []


def test_attack_patterns_for_respects_limit():
    unbounded = attack_patterns_for("CWE-20")
    capped = attack_patterns_for("CWE-20", limit=2)
    assert len(unbounded) > 2
    assert len(capped) == 2


@pytest.mark.parametrize(("cwe", "first"), [("CWE-89", "CAPEC-66"), ("CWE-352", "CAPEC-62"),
                                             ("CWE-79", "CAPEC-63"), ("CWE-22", "CAPEC-126")])
def test_attack_patterns_for_leads_with_the_standard_pattern(cwe, first):
    assert attack_patterns_for(cwe)[0]["id"] == first


def test_attack_patterns_for_ranks_by_abstraction_then_numeric_id():
    rank = {"Standard": 0, "Meta": 1, "Detailed": 2}
    for cwe in ("CWE-89", "CWE-79", "CWE-200", "CWE-352", "CWE-22"):
        keys = [(rank[p["abstraction"]], int(p["id"].removeprefix("CAPEC-")))
                for p in attack_patterns_for(cwe)]
        assert keys == sorted(keys), cwe


def test_attack_patterns_for_never_returns_a_retired_pattern():
    con = connect_reference()
    retired = {r[0] for r in con.execute(
        "SELECT capec_id FROM capec_attack_patterns WHERE status IN ('Deprecated', 'Obsolete')")}
    cwes = [r[0] for r in con.execute("SELECT DISTINCT cwe_id FROM cwe_capec")]
    con.close()
    assert not retired & {p["id"] for c in cwes for p in attack_patterns_for(c)}


def _domains_and_mechanisms(capec_id: str) -> tuple[str, str]:
    """MITRE's Domains and Mechanisms of Attack for *capec_id*, read straight from mitre.db."""
    con = connect_reference()
    row = con.execute("SELECT domains, mechanisms FROM capec_attack_patterns WHERE capec_id = ?",
                      (capec_id,)).fetchone()
    con.close()
    return row


def test_mitre_db_keeps_each_patterns_domains_and_mechanisms_of_attack():
    assert _domains_and_mechanisms("CAPEC-66") == ("Software", "Inject Unexpected Items")
    assert _domains_and_mechanisms("CAPEC-300") == ("Communications;Software", RECONNAISSANCE)
    assert "Hardware" in _domains_and_mechanisms("CAPEC-97")[0].split(";")


def test_every_returned_pattern_is_software_domain_and_never_reconnaissance():
    con = connect_reference()
    cwes = [r[0] for r in con.execute("SELECT DISTINCT cwe_id FROM cwe_capec")]
    con.close()
    for p in (p for c in cwes for p in attack_patterns_for(c)):
        domains, mechanisms = _domains_and_mechanisms(p["id"])
        assert SOFTWARE_DOMAIN in domains.split(";") and p["domains"] == domains.split(";"), p["id"]
        assert RECONNAISSANCE not in mechanisms.split(";"), p["id"]


def test_cwe_200_surfaces_no_reconnaissance_or_hardware_pattern():
    ids = {p["id"] for p in attack_patterns_for("CWE-200")}
    assert ids and not {"CAPEC-116", "CAPEC-169", "CAPEC-292", "CAPEC-300"} & ids
    assert all(RECONNAISSANCE not in _domains_and_mechanisms(i)[1] for i in ids)


def test_cwe_862_surfaces_no_hardware_domain_pattern():
    for p in attack_patterns_for("CWE-862"):
        assert "Hardware" not in p["domains"], p["id"]


def test_a_cwe_with_only_hardware_or_reconnaissance_patterns_gets_none():
    assert attack_patterns_for("CWE-1240") == []


def test_attack_patterns_for_unknown_cwe_is_empty_not_raising():
    assert attack_patterns_for("CWE-999999") == []


def test_related_cwes_still_works_alongside_the_new_tables():
    assert "CWE-943" in related("CWE-89")


def test_ancestors_walk_the_research_view_and_never_enter_a_pillar():
    from vvaharness.orchestrator.store.cwe_relationships import (
        PILLAR,
        abstraction,
        ancestors,
    )
    assert ancestors("CWE-89")[0] == "CWE-943"
    assert "CWE-707" not in ancestors("CWE-89")
    assert all(abstraction(c) != PILLAR for c in ancestors("CWE-1004"))


def test_pillars_of_names_the_pillar_above_a_weakness():
    from vvaharness.orchestrator.store.cwe_relationships import pillars_of
    assert pillars_of("CWE-89") == ["CWE-707"]


def test_abstraction_and_mapping_usage_come_from_mitre():
    from vvaharness.orchestrator.store.cwe_relationships import abstraction, is_mappable
    assert abstraction("CWE-89") == "Base" and abstraction("CWE-693") == "Pillar"
    assert is_mappable("CWE-89") and not is_mappable("CWE-20") and not is_mappable("CWE-693")


def test_weakness_key_folds_only_the_static_clusters():
    from vvaharness.rules.cwe import weakness_key
    assert weakness_key("CWE-89") == weakness_key("CWE-943") == "CWE-89"
    assert weakness_key("CWE-90") == "CWE-90"
    assert weakness_key("CWE-319") == "CWE-319"
    assert weakness_key("CWE-798") != weakness_key("CWE-256")


def test_weakness_key_is_the_same_without_the_reference_db(tmp_path, monkeypatch):
    from vvaharness.orchestrator.store import cwe_relationships
    from vvaharness.rules.cwe import weakness_key
    monkeypatch.setenv("VVAHARNESS_MITRE_DB", str(tmp_path / "absent.db"))
    for cached in (cwe_relationships._edges, cwe_relationships._entries):
        cached.cache_clear()
    try:
        assert weakness_key("CWE-564") == "CWE-89"
        assert weakness_key("CWE-94") != weakness_key("CWE-502")
    finally:
        for cached in (cwe_relationships._edges, cwe_relationships._entries):
            cached.cache_clear()
