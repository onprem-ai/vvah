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

"""Tests for the typed scan result on disk (and the case ids the emitter stamps from it).

The point of ``findings.json`` is that a second process no longer has to re-parse the rendered
Markdown to learn what the scan found. So the assertions are about the fields that regex path
could not recover — ``source_ref``, ``sink_ref``, ``duplicates`` and ``case_id`` — and about
the redaction the artefact shares with every other one.
"""
from __future__ import annotations

import json

import pytest

from vvaharness.models import (
    DroppedFinding,
    DupLocation,
    FinalReport,
    Finding,
    FindingDiff,
    RankedFinding,
    Severity,
)
from vvaharness.orchestrator.artifacts import UnsafeArtifactDir
from vvaharness.orchestrator.findings_json import (
    InvalidFindingsJSON,
    findings_json_path,
    read_findings_json,
    write_findings_json,
)


def _report(**over) -> FinalReport:
    fields = {
        "title": "SQLi in login", "file": "app/db.py", "line_start": 42,
        "line_end": 44, "vuln_class": "injection", "severity": Severity.CRITICAL,
        "cwe": "CWE-89", "source_ref": "app/web.py:11", "sink_ref": "app/db.py:42",
        "code_snippet": "cur.execute(q)", "confidence": 0.8, "case_id": "vvaf1_abc",
        "duplicates": [DupLocation(file="app/admin.py", line_start=77, line_end=79,
                                   vuln_class="injection",
                                   reasoning="same root cause")],
    }
    finding = Finding(**{**fields, **over})
    return FinalReport(
        repo_root="/w/repo", summary="s", chains=[], raw_findings_count=3,
        findings=[RankedFinding(finding=finding, severity=Severity.CRITICAL,
                                exploitability_notes="reachable")],
    )


def test_write_lands_under_security_scan(tmp_path):
    path = write_findings_json(_report(), tmp_path)
    assert path == findings_json_path(tmp_path)
    assert path.parent.name == "security-scan"


def test_roundtrip_keeps_what_the_markdown_parse_lost(tmp_path):
    """The typed document carries the evidence the regex path returned as None or dropped."""
    write_findings_json(_report(), tmp_path)
    loaded = read_findings_json(tmp_path)
    assert loaded is not None
    finding = loaded.findings[0].finding
    assert finding.source_ref == "app/web.py:11"
    assert finding.sink_ref == "app/db.py:42"
    assert finding.case_id == "vvaf1_abc"
    assert [(d.file, d.line_start, d.line_end) for d in finding.duplicates] == [
        ("app/admin.py", 77, 79)]
    assert finding.severity is Severity.CRITICAL


def test_a_v151_findings_json_round_trips(tmp_path):
    path = write_findings_json(_report(), tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    data.update(chains_dropped=2, chains_deduped=1, chains_invalid=3, unpromoted_links=[[0, 1]])
    data["findings"][0]["finding"].update(severity_prose_mismatch="model said low",
                                          is_repeat_clone=True)
    data["chains"] = [{"title": "t", "steps": [0, 0], "severity": "high", "narrative": "n",
                       "blocked_by_controls": ["waf"]}]
    path.write_text(json.dumps(data), encoding="utf-8")
    dumped = read_findings_json(tmp_path).model_dump(mode="json")
    assert {k: dumped[k] for k in ("chains_dropped", "chains_deduped", "chains_invalid",
                                   "unpromoted_links")} == {
        "chains_dropped": 2, "chains_deduped": 1, "chains_invalid": 3,
        "unpromoted_links": [[0, 1]]}
    finding = dumped["findings"][0]["finding"]
    assert (finding["severity_prose_mismatch"], finding["is_repeat_clone"]) == (
        "model said low", True)
    assert dumped["chains"][0]["blocked_by_controls"] == ["waf"]
def test_a_symlinked_findings_json_is_refused_not_followed(tmp_path):
    """The state artifacts dir is writable by a contained scan and the name is fixed, so a plain
    read would follow a link swapped in at it and hand an arbitrary host file to remediation."""
    import os

    from vvaharness.orchestrator.store import StateIntegrityError

    out_dir = tmp_path / "artifacts"
    out_dir.mkdir()
    secret = tmp_path / "secret.json"
    secret.write_text("{}\n", encoding="utf-8")
    (out_dir / "findings.json").symlink_to(secret)
    with pytest.raises(StateIntegrityError, match="symlink|not a regular file"):
        read_findings_json(tmp_path, out_dir=out_dir)
    assert os.path.islink(out_dir / "findings.json")  # left for the operator to inspect


def test_an_absent_findings_json_reads_as_none(tmp_path):
    """No findings.json is an older build, not an error."""
    (tmp_path / "artifacts").mkdir()
    assert read_findings_json(tmp_path, out_dir=tmp_path / "artifacts") is None


@pytest.mark.skipif(not hasattr(__import__("os"), "mkfifo"), reason="needs POSIX mkfifo")
def test_a_fifo_findings_json_does_not_hang_and_is_refused(tmp_path):
    """A FIFO at the name blocked the reader forever (no O_NONBLOCK). It must not hang, and the
    regular-file check then refuses it."""
    import os

    from vvaharness.orchestrator.store import StateIntegrityError
    out_dir = tmp_path / "artifacts"
    out_dir.mkdir()
    os.mkfifo(out_dir / "findings.json")
    with pytest.raises(StateIntegrityError, match="not a regular file"):
        read_findings_json(tmp_path, out_dir=out_dir)


def test_findings_json_open_flag_is_portable_to_windows():
    """`os.O_NONBLOCK` is absent on Windows (a supported platform); the read must use a getattr
    fallback so `remediate` does not crash on open there. Off-Windows we can only assert the
    fallback matches the real flag."""
    import os

    from vvaharness.orchestrator.findings_json import _O_NONBLOCK
    assert _O_NONBLOCK == getattr(os, "O_NONBLOCK", 0)


def test_invalid_utf8_findings_json_is_an_invalid_result_not_a_decode_crash(tmp_path):
    """Bad bytes reached the caller as a bare UnicodeDecodeError its handler does not catch;
    now they validate to InvalidFindingsJSON like any other unreadable result."""
    out_dir = tmp_path / "artifacts"
    out_dir.mkdir()
    (out_dir / "findings.json").write_bytes(b"\xff\xfe not valid utf-8")
    with pytest.raises(InvalidFindingsJSON):
        read_findings_json(tmp_path, out_dir=out_dir)


def test_secrets_in_a_snippet_are_masked(tmp_path):
    """Same redaction gate as the Markdown and the SARIF — this artefact carries the same code."""
    path = write_findings_json(
        _report(code_snippet='conn = connect(password="hunter2seekrit")'), tmp_path)
    raw = path.read_text(encoding="utf-8")
    assert "hunter2seekrit" not in raw
    assert "REDACTED" in raw.upper()


def test_missing_file_reads_as_none(tmp_path):
    """A checkout with no scan on disk is a routine answer, not an error."""
    assert read_findings_json(tmp_path) is None


def test_unreadable_file_raises_instead_of_degrading(tmp_path):
    """A PRESENT-but-corrupt contract file is an error, never a silent None —
    a consumer must not paper over it by re-parsing the Markdown instead
    (absence stays the routine None answer, tested above)."""
    path = findings_json_path(tmp_path)
    path.parent.mkdir(parents=True)
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(InvalidFindingsJSON, match="not a readable scan result"):
        read_findings_json(tmp_path)


def test_planted_security_scan_symlink_is_refused_not_followed(tmp_path):
    """A committed ``security-scan`` symlink in the scanned repo must not
    redirect the artefact write outside the checkout.

    git materialises committed symlinks by default and
    ``mkdir(parents=True, exist_ok=True)`` follows a symlink-to-directory
    without complaint, so the write side needs the containment the read side
    (``scope.walk``) already has."""
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (repo / "security-scan").symlink_to(outside, target_is_directory=True)

    with pytest.raises(UnsafeArtifactDir, match="symbolic link"):
        write_findings_json(_report(), repo)
    assert list(outside.iterdir()) == []       # nothing landed at the far end
    assert (repo / "security-scan").is_symlink()   # and we did not clobber it


def test_security_scan_as_a_regular_file_is_refused(tmp_path):
    """The other shape of the same trap: an entry that exists but is not a
    directory. Refused loudly rather than raising an opaque OSError deep in a
    stage."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "security-scan").write_text("not a dir", encoding="utf-8")
    with pytest.raises(UnsafeArtifactDir, match="not a directory"):
        write_findings_json(_report(), repo)


# security-remediation/ gets the same symlink refusal security-scan/ already has,
# on every path that writes or discovers through it.


def _symlinked_remediation_repo(tmp_path):
    """A repo whose ``security-remediation`` is a committed symlink pointing outside it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (repo / "security-remediation").symlink_to(outside, target_is_directory=True)
    return repo, outside


def test_symlinked_security_remediation_raises_on_prepare_layout(tmp_path):
    """The standalone/SDK remediate entry point refuses a symlinked artefact dir."""
    from vvaharness.remediation_agent.discovery import prepare_layout

    repo, outside = _symlinked_remediation_repo(tmp_path)
    with pytest.raises(UnsafeArtifactDir, match="symbolic link"):
        prepare_layout(repo)
    assert list(outside.iterdir()) == []


def test_symlinked_security_remediation_raises_on_in_scan_run_remediation(tmp_path):
    """The in-scan S10 writer refuses the same way; scan.py's preflight turns this into a
    disabled-stage message rather than letting it reach the operator as a traceback."""
    from types import SimpleNamespace

    from vvaharness.orchestrator import scan

    repo, outside = _symlinked_remediation_repo(tmp_path)
    with pytest.raises(UnsafeArtifactDir, match="symbolic link"):
        scan._run_remediation(
            SimpleNamespace(findings=[]), repo, object(), tmp_path / "ck", "run-1"
        )
    assert list(outside.iterdir()) == []


def test_symlinked_security_remediation_disables_s10_preflight(tmp_path):
    """_remediate_preflight turns the same refusal into a disable string, scan.py's
    established pattern for a non-fatal S10 gate."""
    from types import SimpleNamespace

    from vvaharness.orchestrator import scan

    repo, _outside = _symlinked_remediation_repo(tmp_path)
    cfg = SimpleNamespace(models=SimpleNamespace(remediate="x"))
    args = SimpleNamespace(force=False)
    err = scan._remediate_preflight(cfg, args, repo, SimpleNamespace(findings=[], git_sha=None))
    assert err and "symbolic link" in err


def test_symlinked_security_remediation_raises_on_s11_discovery(tmp_path):
    """S11's discover_cases refuses the same shape of symlink, rather than following it."""
    from vvaharness.validation.ingest.case_loader import discover_cases

    repo, outside = _symlinked_remediation_repo(tmp_path)
    with pytest.raises(UnsafeArtifactDir, match="symbolic link"):
        discover_cases(repo)
    assert list(outside.iterdir()) == []


def test_symlinked_slug_raises_on_remediate_one(tmp_path):
    """A real security-remediation/ whose per-finding <slug> is itself a planted symlink is
    refused by remediate_one, uncaught — tampering evidence, not an ordinary per-finding
    failure the one-bad-finding guard should swallow."""
    from vvaharness.models import Finding
    from vvaharness.remediation_agent.discovery import Layout
    from vvaharness.remediation_agent.options import RemediateOptions
    from vvaharness.remediation_agent.runner import remediate_one
    from vvaharness.remediation_agent.target import RemediationTarget

    repo = tmp_path / "repo"
    repo.mkdir()
    rem_dir = repo / "security-remediation"
    rem_dir.mkdir()
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    finding = Finding(title="SQLi", file="app/db.py", line_start=10, vuln_class="injection")
    target = RemediationTarget(finding=finding, index=1)
    (rem_dir / target.slug).symlink_to(outside, target_is_directory=True)
    layout = Layout(rem_dir=rem_dir, ckpt_dir=repo / "checkpoints", scan_id="run-1")

    with pytest.raises(UnsafeArtifactDir, match="symbolic link"):
        remediate_one(
            target, idx=1, total=1, layout=layout, cfg=object(), repo_path=repo,
            opts=RemediateOptions(resume=False, mode="fix"),
        )
    assert list(outside.iterdir()) == []


def test_case_ids_are_stamped_inline_by_the_typed_emitter(tmp_path):
    """The stamping guarantee is structural: build_sarif reads
    case_id off the same Finding object each result is built from, so an id
    can never land on the wrong result. Exercised end to end with a
    same-bucket mint collision (two CWE-89 findings in app/db.py)."""
    from vvaharness.orchestrator.case_ids import mint_case_ids
    from vvaharness.pipeline.stages.s9.typed_sarif import (
        FINGERPRINT_KEY,
        build_sarif,
    )

    def _finding(title: str, file: str, line: int, cwe: str) -> Finding:
        return Finding(title=title, file=file, line_start=line, vuln_class="injection",
                       cwe=cwe, description="desc", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                       cvss_score=9.8, cvss_rating="Critical")

    report = FinalReport(
        repo_root="/w/repo", summary="s", chains=[], raw_findings_count=3,
        findings=[RankedFinding(finding=f, severity=Severity.HIGH,
                                exploitability_notes="n")
                  for f in (_finding("SQLi in login", "app/db.py", 42, "CWE-89"),
                            _finding("XSS in profile", "app/web.py", 10, "CWE-79"),
                            _finding("SQLi in search", "app/db.py", 45, "CWE-89"))],
    )
    assert mint_case_ids(report)["collisions"] == 1

    results = build_sarif(report, None, None)["runs"][0]["results"]
    stamped = [r["partialFingerprints"][FINGERPRINT_KEY] for r in results]
    assert stamped == [rf.finding.case_id for rf in report.findings]
    assert len(set(stamped)) == 3          # the collision was disambiguated


def test_schema_2_0_carries_the_new_fields_and_a_1_0_file_still_loads(tmp_path):
    report = _report()
    report.dropped = [DroppedFinding(file="a.py", line=3, vuln_class="injection", title="t",
                                     chunk_id="u1", reason="DUPLICATE")]
    report.findings[0].diff = FindingDiff(state="existing", detected_this_scan=True,
                                          examined_scope="in_scope", match_tier=0)
    path = write_findings_json(report, tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["schema_version"] == "2.0"
    finding = data["findings"][0]["finding"]
    assert {k: finding[k] for k in ("repeat_site_lines", "alias_of", "same_control_as", "tags",
                                    "alias_finding_ids")} == {
        "repeat_site_lines": [], "alias_of": "", "same_control_as": "", "tags": [],
        "alias_finding_ids": []}
    assert data["dropped"][0]["survivor_verdict"] == ""
    assert data["findings"][0]["diff"]["link_tier"] == ""

    data["schema_version"] = "1.0"
    for key in ("repeat_site_lines", "alias_of", "same_control_as", "tags", "alias_finding_ids",
                "content_id", "place_id"):
        del data["findings"][0]["finding"][key]
    del data["dropped"][0]["survivor_verdict"]
    del data["findings"][0]["diff"]["link_tier"]
    path.write_text(json.dumps(data), encoding="utf-8")
    loaded = read_findings_json(tmp_path)
    old = loaded.findings[0].finding
    assert (old.tags, old.alias_finding_ids, old.content_id, loaded.dropped[0].survivor_verdict,
            loaded.findings[0].diff.link_tier) == ([], [], "", "", "")
