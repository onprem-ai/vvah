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

"""The report and console token totals once S10 and S11 have spent tokens."""
from __future__ import annotations

import json
import os
from types import SimpleNamespace

import pytest

from vvaharness.models import FinalReport, ScanMetrics
from vvaharness.orchestrator.findings_json import findings_json_path
from vvaharness.orchestrator.scan import reporting
from vvaharness.orchestrator.scan.reporting import (
    _write_reports,
    refresh_report_tokens,
    token_total_line,
)
from vvaharness.util import metrics
from vvaharness.util.tokens import TOKENS

_CFG = SimpleNamespace()
_OLD_MTIME = 10**9


def _written(tmp_path, m: ScanMetrics):
    report = FinalReport(repo_root="/w/r", repo_name="r", summary="s", chains=[],
                         raw_findings_count=0, findings=[], metrics=m)
    repo, out_path = tmp_path / "repo", tmp_path / "out" / "r_report.md"
    repo.mkdir()
    _write_reports(report, repo, _CFG, out_path)
    # An old mtime that a rewrite would visibly move
    findings = findings_json_path(repo, out_dir=out_path.parent)
    os.utime(findings, ns=(_OLD_MTIME, _OLD_MTIME))
    return report, repo, out_path, findings


def _spend(phase: str, prompt: int, completion: int) -> None:
    with TOKENS.phase(phase):
        TOKENS.add({"input_tokens": prompt, "output_tokens": completion})


def _refresh(report, repo, out_path):
    return refresh_report_tokens(report, repo, _CFG, out_path, role_models=None, pricing=None)


@pytest.mark.parametrize("resume", [False, True], ids=["fresh", "resume"])
def test_the_report_and_console_token_totals_include_s10_and_s11(tmp_path, capsys, resume):
    m = ScanMetrics()
    if resume:
        # A cached S8: its totals come from the earlier run, so this process's TOKENS holds none of them
        m.prompt_tokens, m.completion_tokens, m.total_tokens = 90, 10, 100
    else:
        _spend("s8-chain", 90, 10)
        metrics.refresh_tokens(m)
    report, repo, out_path, findings = _written(tmp_path, m)
    _spend("s10-remediate", 40, 10)

    md = _refresh(report, repo, out_path)

    assert m.total_tokens == 150
    assert "s10-remediate" in m.tokens_by_phase
    assert json.loads(findings.read_text())["metrics"]["total_tokens"] == 150
    assert "- Tokens (total): 150" in md
    assert out_path.read_text() == md
    assert findings.stat().st_mtime_ns == _OLD_MTIME
    capsys.readouterr()
    token_total_line(report)
    err = capsys.readouterr().err
    assert "total 150" in err
    assert "s10 50" in err
    assert "[REDACTED" not in err


def test_no_s10_or_s11_spend_leaves_the_report_files_alone(tmp_path):
    m = ScanMetrics()
    _spend("s8-chain", 90, 10)
    metrics.refresh_tokens(m)
    report, repo, out_path, findings = _written(tmp_path, m)
    before = out_path.read_text()

    assert _refresh(report, repo, out_path) is None
    assert m.total_tokens == 100
    assert out_path.read_text() == before
    assert findings.stat().st_mtime_ns == _OLD_MTIME


def test_a_failed_report_rewrite_keeps_the_scan_going(tmp_path, monkeypatch, capsys):
    m = ScanMetrics(prompt_tokens=90, completion_tokens=10, total_tokens=100)
    report, repo, out_path, _ = _written(tmp_path, m)
    _spend("s10-remediate", 40, 10)

    def _boom(*_args):
        raise OSError("disk full")

    monkeypatch.setattr(reporting, "_render_reports", _boom)

    assert _refresh(report, repo, out_path) is None
    assert report.metrics.total_tokens == 100
    assert "s10-remediate" not in (report.metrics.tokens_by_phase or {})
    assert "disk full" in capsys.readouterr().err
    token_total_line(report)
    assert "s10" not in capsys.readouterr().err
