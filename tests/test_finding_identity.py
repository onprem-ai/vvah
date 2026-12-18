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

"""One finding identity: every subsystem's key for "the same finding" derives from identity_of."""

from __future__ import annotations

import hashlib

from vvaharness.exploit_verification.verify.router import replay_key
from vvaharness.models import (
    DroppedFinding,
    FinalReport,
    Finding,
    RankedFinding,
    Severity,
)
from vvaharness.models.scan.threat import Threat
from vvaharness.orchestrator.case_ids import CASE_ID_PREFIX, case_id_for, mint_case_ids
from vvaharness.orchestrator.identity import (
    anchor_of,
    identity_of,
    split_site_key,
    threat_identity,
    weakness_group,
)
from vvaharness.orchestrator.scan.phase4 import _dropped_row, _reported_row
from vvaharness.pipeline.stages.s9.typed_sarif import FINGERPRINT_KEY, build_sarif
from vvaharness.remediation_agent.target import RemediationTarget, legacy_case_id


def _finding(**over) -> Finding:
    base = {"title": "SQLi in login", "file": "app/db.py", "line_start": 42,
            "vuln_class": "injection", "cwe": "CWE-89", "site_key": "app/db.py:42:execute",
            "chunk_id": "c1", "description": "desc",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cvss_score": 9.8,
            "cvss_rating": "Critical"}
    return Finding(**{**base, **over})


def _report(*findings: Finding) -> FinalReport:
    return FinalReport(repo_root="/w/repo", summary="s", chains=[], raw_findings_count=len(findings),
                       findings=[RankedFinding(finding=f, severity=Severity.HIGH,
                                               exploitability_notes="n") for f in findings])


def test_a_finding_and_its_drop_row_share_one_identity():
    f = _finding()
    d = DroppedFinding.of(f, "FALSE_POSITIVE", identity=True)
    assert identity_of(f) == identity_of(d)
    assert identity_of(f) == ("app/db.py:42:execute", weakness_group("CWE-89"))


def test_the_store_records_both_rows_under_that_identity():
    f = _finding().model_copy(update={"content_id": "vvac1_a", "place_id": "vvac1_b"})
    d = DroppedFinding.of(f, "FALSE_POSITIVE", identity=True)
    assert _reported_row(f).finding_key == identity_of(f).key == _dropped_row(d).finding_key
    assert ((_reported_row(f).content_id, _reported_row(f).place_id)
            == (_dropped_row(d).content_id, _dropped_row(d).place_id) == ("vvac1_a", "vvac1_b"))


def test_an_unkeyed_finding_falls_back_to_file_line_weakness_everywhere():
    f = _finding(site_key="")
    d = DroppedFinding.of(f, "FALSE_POSITIVE", identity=True)
    assert identity_of(f).key.startswith("app/db.py:42:")
    assert identity_of(f) == identity_of(d)


def test_sarif_fingerprint_case_id_and_remediation_target_agree():
    report = _report(_finding())
    mint_case_ids(report)
    minted = report.findings[0].finding.case_id
    result = build_sarif(report, None, None)["runs"][0]["results"][0]
    assert result["partialFingerprints"][FINGERPRINT_KEY] == minted
    assert minted == case_id_for(report.repo_root, report.findings[0].finding)
    unminted = report.findings[0].finding.model_copy(update={"case_id": ""})
    assert RemediationTarget(finding=unminted, index=1).case_id == minted


def test_the_case_id_derivation_is_unchanged_for_persisted_case_dirs():
    material = "app/db.py\n4\nCWE-89"
    expected = CASE_ID_PREFIX + hashlib.sha256(material.encode()).hexdigest()[:32]
    assert case_id_for("/w/repo", _finding(file="/w/repo/app/db.py")) == expected


def test_a_case_file_written_under_the_legacy_id_still_counts_as_done():
    f = _finding()
    target = RemediationTarget(finding=f, index=1)
    assert target.is_done({legacy_case_id(f)})
    assert target.is_done({target.case_id})
    assert not target.is_done({"other"})


def test_the_replay_key_follows_identity_and_splits_by_chunk_and_title():
    f = _finding()
    assert replay_key(f) == replay_key(f.model_copy())
    assert replay_key(f) != replay_key(f.model_copy(update={"site_key": "app/db.py:43:execute"}))
    assert replay_key(f) != replay_key(f.model_copy(update={"chunk_id": "c2"}))
    assert replay_key(f) != replay_key(f.model_copy(update={"title": "other"}))


def test_a_site_key_splits_into_file_line_and_function():
    assert split_site_key("a.py:12:run") == ("a.py", 12, "run")
    assert split_site_key("a.cpp:12:std::string::append") == ("a.cpp", 12, "std::string::append")
    assert split_site_key("C:/w/a.py:7:run") == ("C:/w/a.py", 7, "run")
    for other in ("", "no-line-here", "route:GET /users", "a.py:x:run"):
        assert split_site_key(other) is None


def test_the_anchor_of_a_site_key_survives_a_scope_separator_in_the_function():
    assert anchor_of("a.cpp:12:std::string::append") == "a.cpp:std::string::append"
    assert anchor_of("a.py:12:run") == "a.py:run"
    assert anchor_of("no-line-here") == ""
    one, two = (Threat(threat="t", cwe="CWE-79", actor="remote_unauth", surface="s", surface_files=[], asset="a",
                       impact="high", likelihood="likely", site_key=f"{f}:12:std::string::append")
                for f in ("a.cpp", "b.cpp"))
    assert threat_identity(one) != threat_identity(two)
