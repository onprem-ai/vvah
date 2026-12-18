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

"""The MITRE reference data is a read-only SQLite file built from MITRE's pinned XML, never shipped in the package."""

from __future__ import annotations

import http.client
import io
import sqlite3
import zipfile
from contextlib import closing
from pathlib import Path

import pytest

from vvaharness.cli._setup import _ensure_mitre
from vvaharness.orchestrator.store import mitre_catalog
from vvaharness.orchestrator.store.reference import (
    TABLES,
    connect_reference,
    cwe_staleness,
    ensure_reference_db,
    fetch_reference,
    reference_path,
    reference_versions,
)

_CWE_XML = b"""<?xml version="1.0"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Name="CWE" Version="4.20" Date="2026-04-30">
 <Weaknesses>
  <Weakness ID="89" Name="SQL Injection" Abstraction="Base" Status="Stable">
   <Description>Builds SQL from input.</Description>
   <Related_Weaknesses>
    <Related_Weakness Nature="ChildOf" CWE_ID="943" View_ID="1000"/>
    <Related_Weakness Nature="ChildOf" CWE_ID="74" View_ID="699"/>
   </Related_Weaknesses>
   <Potential_Mitigations><Mitigation><Description><p>Use parameters.</p></Description></Mitigation></Potential_Mitigations>
   <Related_Attack_Patterns><Related_Attack_Pattern CAPEC_ID="66"/></Related_Attack_Patterns>
   <Mapping_Notes><Usage>Allowed</Usage></Mapping_Notes>
  </Weakness>
  <Weakness ID="943" Name="Data Query Injection" Abstraction="Class" Status="Incomplete">
   <Description>Query logic.</Description>
   <Mapping_Notes><Usage>Allowed-with-Review</Usage></Mapping_Notes>
  </Weakness>
 </Weaknesses>
</Weakness_Catalog>"""

_CAPEC_XML = b"""<?xml version="1.0"?>
<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3" Name="CAPEC" Version="3.9" Date="2023-01-24">
 <Attack_Patterns>
  <Attack_Pattern ID="66" Name="SQL Injection" Abstraction="Standard" Status="Draft">
   <Description>Inject SQL.</Description>
   <Prerequisites><Prerequisite>Input reaches SQL.</Prerequisite></Prerequisites>
   <Execution_Flow><Attack_Step><Phase>Explore</Phase><Description>Probe.</Description></Attack_Step></Execution_Flow>
  </Attack_Pattern>
  <Attack_Pattern ID="999" Name="Uncited" Abstraction="Meta" Status="Draft"><Description>x</Description></Attack_Pattern>
 </Attack_Patterns>
 <Categories>
  <Category ID="513" Name="Software"><Relationships><Has_Member CAPEC_ID="66"/></Relationships></Category>
 </Categories>
 <Views>
  <View ID="3000" Name="Domains"><Members><Has_Member CAPEC_ID="513"/></Members></View>
 </Views>
</Attack_Pattern_Catalog>"""


def _zip(path: Path, name: str, body: bytes) -> Path:
    """Write *body* as the one member *name* of a zip at *path*."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(name, body)
    path.write_bytes(buf.getvalue())
    return path


def _blob(*members: tuple[str, bytes], compression: int = zipfile.ZIP_STORED) -> bytes:
    """A zip holding *members*, in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, body in members:
            zf.writestr(name, body)
    return buf.getvalue()


def test_an_archive_with_two_xml_documents_is_a_bad_archive():
    with pytest.raises(zipfile.BadZipFile):
        mitre_catalog._xml(_blob(("a.xml", b"<a/>"), ("b.xml", b"<b/>")))


def test_an_archive_with_damaged_compressed_data_is_a_bad_archive():
    body = b"<Weakness_Catalog>" + b"<x>hello world</x>" * 400 + b"</Weakness_Catalog>"
    good = _blob(("cwec.xml", body), compression=zipfile.ZIP_DEFLATED)
    entry = zipfile.ZipFile(io.BytesIO(good)).infolist()[0]
    assert entry.compress_size > 40
    start = entry.header_offset + 30 + len(entry.filename)
    damaged = good[:start + 10] + b"\xff" * 30 + good[start + 40:]
    with pytest.raises(zipfile.BadZipFile):
        mitre_catalog._xml(damaged)


def test_an_aborted_download_warns_and_setup_continues(monkeypatch, capsys):
    def aborted(*, refresh):
        raise http.client.IncompleteRead(b"partial")

    monkeypatch.setattr("vvaharness.orchestrator.store.reference.ensure_reference_db", aborted)
    _ensure_mitre(refresh=True)
    assert "MITRE reference DB not built" in capsys.readouterr().out


@pytest.fixture
def tiny_db(tmp_path, monkeypatch):
    """A reference DB built offline from a two-weakness catalog."""
    monkeypatch.setenv(mitre_catalog.CWE_ZIP_ENV, str(_zip(tmp_path / "cwe.zip", "cwec.xml", _CWE_XML)))
    monkeypatch.setenv(mitre_catalog.CAPEC_ZIP_ENV, str(_zip(tmp_path / "capec.zip", "capec.xml", _CAPEC_XML)))
    monkeypatch.setenv("VVAHARNESS_MITRE_DB", str(tmp_path / "ref" / "mitre.db"))
    reference_versions.cache_clear()
    yield ensure_reference_db()
    reference_versions.cache_clear()


def _rows(con: sqlite3.Connection) -> dict[str, list[tuple]]:
    """Every table's rows, in a stable order."""
    return {table: con.execute(f"SELECT * FROM {table} ORDER BY 1, 2").fetchall() for table, _ in TABLES}


def test_the_db_is_built_from_the_catalog_xml(tiny_db):
    with closing(connect_reference()) as con:
        rows = _rows(con)
    assert rows["cwe_relationships"] == [("CWE-89", "CWE-943", "ChildOf")]
    assert rows["cwe_weaknesses"][0] == ("CWE-89", "SQL Injection", "Builds SQL from input.",
                                         "Use parameters.", "Base", "Stable", "Allowed")
    assert rows["cwe_capec"] == [("CWE-89", "CAPEC-66")]
    assert rows["capec_attack_patterns"] == [("CAPEC-66", "SQL Injection", "Inject SQL.",
                                              "Input reaches SQL.", "Explore: Probe.", "Standard",
                                              "Draft", "Software", "")]
    assert reference_versions() == {"capec_date": "2023-01-24", "capec_version": "3.9",
                                    "cwe_date": "2026-04-30", "cwe_version": "4.20"}


def test_an_existing_db_is_not_rebuilt_unless_refreshed(tiny_db, monkeypatch):
    monkeypatch.setattr(mitre_catalog, "download", lambda: pytest.fail("downloaded again"))
    assert ensure_reference_db() == tiny_db


def test_a_missing_db_reads_as_no_rows_not_a_crash(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_MITRE_DB", str(tmp_path / "absent.db"))
    assert fetch_reference("SELECT 1", (), "probe") is None
    assert not (tmp_path / "absent.db").exists()


def test_doctor_warns_when_the_db_is_missing(tmp_path, monkeypatch):
    from vvaharness.util.environment import WARN, mitre_data_check
    monkeypatch.setenv("VVAHARNESS_MITRE_DB", str(tmp_path / "absent.db"))
    check = mitre_data_check()
    assert check.status == WARN and "vvaharness setup" in check.detail


def test_the_db_path_follows_the_env_override(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_MITRE_DB", str(tmp_path / "x.db"))
    assert reference_path() == tmp_path / "x.db"


def test_no_mitre_db_or_csv_ships_in_the_package():
    rules = Path(__file__).resolve().parents[1] / "vvaharness" / "rules"
    assert not [p.name for p in rules.iterdir() if p.suffix in {".db", ".csv"}]


def test_the_pinned_releases_are_the_ones_the_db_is_stamped_with():
    assert reference_versions()["cwe_version"] == mitre_catalog.CWE_VERSION
    assert reference_versions()["capec_version"] == mitre_catalog.CAPEC_VERSION


def test_every_table_has_rows():
    with closing(connect_reference()) as con:
        assert all(rows for rows in _rows(con).values())


def test_the_reference_db_is_opened_read_only():
    with closing(connect_reference()) as con, pytest.raises(sqlite3.OperationalError):
        con.execute("DELETE FROM cwe_capec")


def test_the_reference_db_is_stamped_with_both_catalog_versions():
    stamp = reference_versions()
    for key in ("cwe_version", "cwe_date", "capec_version", "capec_date"):
        assert stamp.get(key), f"{key} missing: run `vvaharness setup --refresh-mitre`"


def test_every_weakness_carries_abstraction_status_and_mapping_usage():
    with closing(connect_reference()) as con:
        rows = con.execute("SELECT abstraction, status, mapping_usage FROM cwe_weaknesses").fetchall()
    assert rows and all(all(field for field in row) for row in rows)
    assert {r[0] for r in rows} == {"Pillar", "Class", "Base", "Variant", "Compound"}


def test_child_of_comes_from_one_view_so_cwe_89_has_one_parent():
    with closing(connect_reference()) as con:
        parents = con.execute("SELECT related_cwe_id FROM cwe_relationships "
                              "WHERE cwe_id = 'CWE-89' AND nature = 'ChildOf'").fetchall()
    assert parents == [("CWE-943",)]


def test_the_shipped_cwe_data_is_fresh_against_the_known_release():
    assert cwe_staleness(reference_versions()["cwe_version"]) == ""


@pytest.mark.parametrize(("vendored", "stale"), [("4.20", False), ("4.19", False),
                                                 ("4.18", True), ("3.9", True), ("", True)])
def test_staleness_warns_beyond_one_release(vendored, stale):
    assert bool(cwe_staleness(vendored, latest="4.20")) is stale


def test_the_committed_cwe_names_module_matches_the_reference_db():
    from vvaharness.orchestrator.store.reference import NAMES_MODULE, names_module_text
    assert NAMES_MODULE.read_text(encoding="utf-8") == names_module_text(reference_path()), (
        "run scripts/build_mitre_db.py and commit report/cwe_names.py")
