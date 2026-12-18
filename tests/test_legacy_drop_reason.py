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

"""Output a 1.6.0 scan wrote, with an INCONCLUSIVE drop, still loads."""
from __future__ import annotations

import json

import pytest

from vvaharness.diffscan.plan import load_reference
from vvaharness.models import DroppedFinding
from vvaharness.orchestrator import checkpoints as ck
from vvaharness.orchestrator import store

RID = "legacyrun"
_DROP = {"file": "a.py", "line": 3, "vuln_class": "other", "title": "t", "chunk_id": "c1",
         "reason": "INCONCLUSIVE", "detail": "no evidence either way"}


@pytest.fixture(autouse=True)
def _state_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    ck._PRUNED.clear()
    yield tmp_path
    ck._PRUNED.clear()


def test_a_1_6_0_inconclusive_drop_reads_as_unconfirmed():
    assert DroppedFinding(**_DROP).reason == "UNCONFIRMED"


def test_a_current_drop_reason_is_unchanged():
    assert DroppedFinding(**{**_DROP, "reason": "FALSE_POSITIVE"}).reason == "FALSE_POSITIVE"


def test_a_1_6_0_findings_json_loads_as_a_diff_reference(tmp_path):
    path = tmp_path / "findings.json"
    path.write_text(json.dumps({
        "repo_root": str(tmp_path), "repo_name": "r", "git_sha": "abc", "findings": [], "chains": [],
        "summary": "baseline", "dropped": [_DROP]}), encoding="utf-8")
    assert [d.reason for d in load_reference(path).dropped] == ["UNCONFIRMED"]


def test_a_1_6_0_s6_checkpoint_loads_so_resume_skips_s6():
    payload = json.dumps({"verified": [], "dropped": [_DROP]}).encode()
    con = store.connect()
    with con:
        store.ensure_scan(con, RID)
        con.execute("INSERT OR REPLACE INTO checkpoints(scan_id, stage, payload, size) VALUES (?, ?, ?, ?)",
                    (RID, "s6", payload, len(payload)))
    con.close()
    got = ck.load_ckpt(None, RID, "s6")
    assert got is not None and [d.reason for d in got["dropped"]] == ["UNCONFIRMED"]
