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

"""scripts/inspect_units.py reads a scan's S1-S3 checkpoints from the current state DB."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from vvaharness.models.scan.context import ContextPackage
from vvaharness.models.scan.threat import Threat, ThreatModel
from vvaharness.models.scan.work import InvestigationUnit, TaskManifest
from vvaharness.orchestrator import store
from vvaharness.orchestrator.checkpoints import repo_id_for, save_ckpt

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "inspect_units.py"


def _threat(text: str) -> Threat:
    return Threat(threat=text, actor="remote_unauth", surface="index", surface_files=["app.py"],
                  asset="db", impact="high", likelihood="likely")


def test_inspect_units_reads_the_latest_scan_and_its_threat_coverage(tmp_path, monkeypatch,
                                                                     capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    repo_id = repo_id_for(repo)
    store.register_repo(repo_id, repo_root=str(repo))
    scan_id = store.start_scan(repo_id, stop_after="s3")
    save_ckpt(None, scan_id, "s1", ContextPackage(repo_root=str(repo), language="python",
                                                  all_files=["app.py"]))
    save_ckpt(None, scan_id, "s2", ThreatModel(threats=[_threat("sqli"), _threat("xss")]))
    unit = InvestigationUnit(id="threat-t1", threat="sqli", surface="index",
                             actor="remote_unauth", asset="db", impact="high",
                             likelihood="likely", file_ids=["app.py"])
    save_ckpt(None, scan_id, "s3", TaskManifest(units=[unit]))
    spec = importlib.util.spec_from_file_location("inspect_units", _SCRIPT)
    assert spec is not None and spec.loader is not None
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    monkeypatch.setattr(sys, "argv", ["inspect_units.py", "--repo", str(repo)])
    assert script.main() == 0
    out = capsys.readouterr().out
    assert f"scan_id: {scan_id}" in out
    assert "threat-t1" in out
    assert "1/2 threats have a unit" in out and "UNCOVERED T2: xss" in out
