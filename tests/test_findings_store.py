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

"""The findings store is append-only: one row per finding per scan, history is a query."""
from __future__ import annotations

import pathlib
import re

import pytest

from vvaharness.models import DroppedFinding, Finding, RankedFinding, Severity, VulnClass
from vvaharness.orchestrator import store
from vvaharness.orchestrator.scan.phase4 import _record_candidates
from vvaharness.orchestrator.store import FindingRow
from vvaharness.pipeline.reconcile import merge_row

RID = "testrepo"
_PKG = pathlib.Path(store.__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _state_dir(tmp_path, monkeypatch):
    """Every test gets a fresh, isolated state DB under tmp_path."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    yield tmp_path


def _row(key="a.py:10:execute", verdict="TRUE_POSITIVE", cwe="CWE-89", **kw) -> FindingRow:
    return FindingRow(finding_key=key, file=kw.pop("file", "a.py"), line=kw.pop("line", 10),
                      title=kw.pop("title", "SQLi"), cwe=cwe, verdict=verdict,
                      verdict_confidence=kw.pop("conf", 9), verdict_reason=kw.pop("reason", "r"),
                      **kw)


def _scan(rows: list[FindingRow]) -> str:
    scan_id = store.start_scan(RID)
    store.record_findings(RID, scan_id, rows)
    store.finish_scan(scan_id)
    return scan_id


def test_each_scan_gets_its_own_rows_for_the_same_finding():
    first = _scan([_row(verdict="TRUE_POSITIVE")])
    second = _scan([_row(verdict="FALSE_POSITIVE")])
    assert [r["verdict"] for r in store.findings_for_scan(first)] == ["TRUE_POSITIVE"]
    assert [r["verdict"] for r in store.findings_for_scan(second)] == ["FALSE_POSITIVE"]


def test_a_rewrite_of_the_same_scan_never_changes_its_rows():
    scan_id = store.start_scan(RID)
    assert store.record_findings(RID, scan_id, [_row(verdict="TRUE_POSITIVE")]) == 1
    assert store.record_findings(RID, scan_id, [_row(verdict="FALSE_POSITIVE")]) == 0
    assert [r["verdict"] for r in store.findings_for_scan(scan_id)] == ["TRUE_POSITIVE"]


def test_distinct_weaknesses_at_one_key_are_distinct_rows():
    scan_id = _scan([_row(cwe="CWE-78"), _row(cwe="CWE-306")])
    assert {r["cwe"] for r in store.findings_for_scan(scan_id)} == {"CWE-78", "CWE-306"}


def test_finding_key_falls_back_to_file_line_weakness_for_an_unkeyed_finding():
    assert store.finding_key("", "a.py", 7, "CWE-89", "sqli").startswith("a.py:7:")
    assert store.finding_key("a.py:7:execute", "a.py", 7, "CWE-89", "sqli") == "a.py:7:execute"


def test_an_unlisted_category_is_stored_as_null_not_dropped():
    scan_id = _scan([_row(category="made-up")])
    rows = store.findings_for_scan(scan_id)
    assert len(rows) == 1
    assert rows[0]["category"] is None


def test_no_code_updates_or_deletes_findings_rows():
    sql_writers = [p for p in _PKG.rglob("*.py") if p.name != "_schema.py"]
    assert sql_writers
    pattern = re.compile(r"UPDATE\s+findings\b|DELETE\s+FROM\s+findings\b", re.IGNORECASE)
    offenders = [str(p) for p in sql_writers if pattern.search(p.read_text(encoding="utf-8"))]
    assert offenders == []


def test_the_v4_migration_does_not_update_findings_either():
    from vvaharness.orchestrator.store._schema import _DDL_V4
    assert not re.search(r"UPDATE\s+findings\b", _DDL_V4, re.IGNORECASE)


def test_the_content_ids_round_trip():
    scan_id = _scan([_row(content_id="vvac1_" + "a" * 32, place_id="vvac1_" + "b" * 32),
                     _row(key="a.py:20:execute", line=20)])
    rows = store.findings_for_scan(scan_id)
    assert [(r["content_id"], r["place_id"]) for r in rows] == [
        ("vvac1_" + "a" * 32, "vvac1_" + "b" * 32), (None, None)]


def test_each_candidate_gets_one_row_that_names_where_it_ended():
    def cand(n: int) -> Finding:
        return Finding(chunk_id="threat-t1", file="a.py", line_start=10 * (n + 1), title=f"t{n}",
                       vuln_class=VulnClass.INJECTION, cwe="CWE-89",
                       candidate_id=f"threat-t1#{n}.0")
    cut, merged, rejected, shown = (cand(n) for n in range(4))
    shown.description = "the key AKIAIOSFODNN7EXAMPLE is hard-coded"
    source = [""] * 39 + ['cursor.execute("SELECT * FROM t WHERE id=" + uid)']
    cap_row = DroppedFinding.of(cut, "EXCLUDED", "investigation cap: unit threat-t1 keeps 50",
                                keep=True)
    scan_id = store.start_scan(RID)
    _record_candidates(
        RID, scan_id, s4_findings=[merged, rejected, shown], s4_dropped=[cap_row],
        pre_dropped=[cap_row.model_copy(update={"candidate": None}),
                     merge_row(merged, shown, "same_line")],
        verified=[shown], dropped=[DroppedFinding.of(rejected, "FALSE_POSITIVE", "guarded")],
        dup_dropped=[], reported=[RankedFinding(finding=shown, severity=Severity.HIGH,
                                                exploitability_notes="")],
        threat_of={"threat-t1": "T1"}, lines_of=lambda _: source)
    con = store.connect()
    rows = {r[0]: r[1:] for r in con.execute(
        "SELECT candidate_id, outcome, merged_into FROM candidates WHERE scan_id = ?", (scan_id,))}
    description, statement_key = con.execute(
        "SELECT description, statement_key FROM candidates WHERE candidate_id = ?",
        ("threat-t1#3.0",)).fetchone()
    con.close()
    assert rows == {"threat-t1#0.0": ("cut_by_cap", None),
                    "threat-t1#1.0": ("merged_s5", "threat-t1#3.0"),
                    "threat-t1#2.0": ("false_positive", None),
                    "threat-t1#3.0": ("reported", None)}
    assert "AKIAIOSFODNN7EXAMPLE" not in description and statement_key
