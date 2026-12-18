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

"""The playbook's ``max_diff_lines`` / ``max_files_touched`` caps are enforced by the S10 post-gate.

The playbook declared both caps and nothing read them, so a runaway or prompt-injected fixer could
rewrite any number of files and still be accepted. None of these tests calls a model.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from vvaharness import config as config_mod
from vvaharness.models import RemediationKind
from vvaharness.orchestrator import _default_config
from vvaharness.remediation_agent import plugin_runner
from vvaharness.remediation_agent import policy as _policy
from vvaharness.remediation_agent.models import Change, Gates, RemediationVerdict
from vvaharness.remediation_agent.playbook import Playbook
from vvaharness.remediation_agent.policy import PolicyContext
from vvaharness.remediation_agent.policy_gate import RemediationGate, diff_stats
from vvaharness.remediation_agent.report_parser import parse_findings

_REPORT = """# Agentic SAST — app

## Findings (1)

### 1. [HIGH] SQL injection in the db helper
**Class:** CWE-89
**File:** `app/db.py:1-1`

#### Description
interpolated SQL
"""


# ----------------------------------------------------------------------------- helpers
def _lines(prefix: str, n: int) -> str:
    return "".join(f"{prefix}{i}\n" for i in range(n))


def _git_repo(path: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        (path / rel).parent.mkdir(parents=True, exist_ok=True)
        (path / rel).write_text(text, encoding="utf-8")
    for cmd in (["init", "-q"], ["add", "-A"],
                ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "init"]):
        subprocess.run(["git", "-C", str(path), *cmd], check=True, capture_output=True)
    return path


def _playbook(tmp_path: Path, policy: str) -> Playbook:
    path = tmp_path / "playbook.yaml"
    path.write_text(f'schema_version: "1.0"\n{policy}\ncwe: {{}}\n', encoding="utf-8")
    return Playbook(path)


def _ctx(playbook: Playbook | None = None) -> PolicyContext:
    return PolicyContext(gate=RemediationGate(), playbook=playbook or Playbook(),
                         frameworks=set(), enabled=True)


def _verdict(files: list[str]) -> RemediationVerdict:
    return RemediationVerdict(
        finding_index=1, verdict="Fixed",
        gates=Gates(source="pass", sink="pass", missing_control="pass"),
        changes=[Change(file=f, summary="x") for f in files], summary="ok")


def _enforce(repo: Path, before: dict[str, str], files: list[str], playbook: Playbook | None = None):
    ctx = _ctx(playbook)
    finding = parse_findings(_REPORT)[0]
    pre = _policy.pre_decision(ctx, finding)
    verdict = _verdict(files)
    post = _policy.enforce_post(ctx, finding, verdict, pre, repo=repo, before_snapshot=before)
    return post, verdict


# ------------------------------------------------------------------------ diff_stats
def test_diff_stats_counts_each_file_and_each_added_or_removed_line():
    diff = ("diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,3 +1,4 @@\n"
            " keep\n-old\n+new1\n+new2\n keep\n"
            "diff --git a/b.py b/b.py\n--- a/b.py\n+++ b/b.py\n@@ -5 +5 @@\n-x\n+y\n")

    stats = diff_stats(diff)

    assert stats.files == ["a.py", "b.py"]
    assert stats.changed == 5


def test_diff_stats_counts_a_line_whose_own_text_looks_like_a_header():
    """A removed ``-- sql comment`` reads ``--- sql comment`` in the diff; it is a line, not a file."""
    diff = ("diff --git a/q.sql b/q.sql\n--- a/q.sql\n+++ b/q.sql\n@@ -1,3 +1,3 @@\n"
            " keep\n--- sql comment\n+++ new comment\n keep\n")

    stats = diff_stats(diff)

    assert stats.files == ["q.sql"]
    assert stats.changed == 2


def test_diff_stats_counts_a_new_file_and_a_deleted_file():
    diff = ("diff --git a/new.py b/new.py\nnew file mode 100644\n--- /dev/null\n+++ b/new.py\n"
            "@@ -0,0 +1,3 @@\n+a\n+b\n+c\n"
            "diff --git a/gone.py b/gone.py\ndeleted file mode 100644\n--- a/gone.py\n+++ /dev/null\n"
            "@@ -1,2 +0,0 @@\n-x\n-y\n\\ No newline at end of file\n")

    stats = diff_stats(diff)

    assert stats.files == ["new.py", "gone.py"]
    assert stats.changed == 5


def test_diff_stats_leaves_out_the_harness_output_directories():
    diff = ("diff --git a/app/db.py b/app/db.py\n--- a/app/db.py\n+++ b/app/db.py\n@@ -1 +1 @@\n-a\n+b\n"
            "diff --git a/security-remediation/c.json b/security-remediation/c.json\n"
            "--- /dev/null\n+++ b/security-remediation/c.json\n@@ -0,0 +1,3 @@\n+1\n+2\n+3\n"
            "diff --git a/security-scan/f.json b/security-scan/f.json\n"
            "--- /dev/null\n+++ b/security-scan/f.json\n@@ -0,0 +1,2 @@\n+1\n+2\n")

    stats = diff_stats(diff)

    assert stats.files == ["app/db.py"]
    assert stats.changed == 2


def test_diff_stats_reads_a_synthesized_diff_without_git_headers():
    diff = "--- a/app/db.py\n+++ b/app/db.py\n@@ -1,2 +1,2 @@\n a\n-b\n+c\n"

    stats = diff_stats(diff)

    assert stats.files == ["app/db.py"]
    assert stats.changed == 2


@pytest.mark.parametrize("empty", [None, "", "no diff here\n"])
def test_diff_stats_of_nothing_is_empty(empty):
    assert diff_stats(empty) == ([], 0)


# -------------------------------------------------------------------- the playbook caps
def test_the_shipped_playbook_declares_the_caps_it_documents():
    playbook = Playbook()

    assert (playbook.max_diff_lines, playbook.max_files_touched) == (40, 2)


def test_a_playbook_can_raise_both_caps(tmp_path):
    playbook = _playbook(tmp_path, "policy:\n  max_diff_lines: 120\n  max_files_touched: 6")

    assert (playbook.max_diff_lines, playbook.max_files_touched) == (120, 6)


def test_a_playbook_without_a_policy_block_keeps_the_defaults(tmp_path):
    assert (_playbook(tmp_path, "").max_diff_lines, _playbook(tmp_path, "").max_files_touched) == (40, 2)
    assert _playbook(tmp_path, "policy: []").max_diff_lines == 40


@pytest.mark.parametrize("bad", ["0", "-5", '"12"', "2.5", "true", "null", "[3]"])
def test_a_cap_that_is_not_a_positive_whole_number_keeps_its_default(tmp_path, bad):
    """A typo must never loosen or switch off the gate."""
    playbook = _playbook(tmp_path, f"policy:\n  max_diff_lines: {bad}\n  max_files_touched: {bad}")

    assert (playbook.max_diff_lines, playbook.max_files_touched) == (40, 2)


# ------------------------------------------------------------------ the post-gate
def test_a_patch_over_the_line_cap_is_reverted_whole_and_routed_to_review(tmp_path):
    original = _lines("old", 30)
    repo = _git_repo(tmp_path / "repo", {"app/db.py": original})
    (repo / "app" / "db.py").write_text(_lines("new", 30), encoding="utf-8")   # 60 changed lines

    post, verdict = _enforce(repo, {"app/db.py": original}, ["app/db.py"])

    assert (repo / "app" / "db.py").read_text(encoding="utf-8") == original
    assert post.downgraded and post.final_verdict == "REJECT"
    assert post.reason == "oversized_patch"
    assert post.reverted == ["app/db.py"]
    assert verdict.verdict == "Needs Review"
    assert verdict.changes == []
    assert "60 changed lines, cap 40" in verdict.summary


def test_a_patch_exactly_at_the_line_cap_is_accepted(tmp_path):
    original = _lines("old", 20)
    repo = _git_repo(tmp_path / "repo", {"app/db.py": original})
    (repo / "app" / "db.py").write_text(_lines("new", 20), encoding="utf-8")   # 40 changed lines

    post, _ = _enforce(repo, {"app/db.py": original}, ["app/db.py"])

    assert post.reverted == [] and not post.downgraded
    assert post.final_verdict == "ACCEPT"
    assert (repo / "app" / "db.py").read_text(encoding="utf-8") == _lines("new", 20)


def test_a_patch_one_line_over_the_cap_is_rejected(tmp_path):
    original = _lines("old", 20)
    repo = _git_repo(tmp_path / "repo", {"app/db.py": original})
    (repo / "app" / "db.py").write_text(_lines("new", 20) + "extra\n", encoding="utf-8")   # 41

    post, _ = _enforce(repo, {"app/db.py": original}, ["app/db.py"])

    assert post.reason == "oversized_patch"
    assert (repo / "app" / "db.py").read_text(encoding="utf-8") == original


def test_a_patch_over_the_file_cap_reverts_every_file_it_touched(tmp_path):
    names = ["app/a.py", "app/b.py", "app/c.py"]
    before = {n: "x = 1\n" for n in names}
    repo = _git_repo(tmp_path / "repo", before)
    for n in names:
        (repo / n).write_text("x = 2\n", encoding="utf-8")   # 2 changed lines each, 6 in all

    post, verdict = _enforce(repo, before, names)

    assert post.reason == "oversized_patch"
    assert sorted(post.reverted) == sorted(names)
    assert all((repo / n).read_text(encoding="utf-8") == "x = 1\n" for n in names)
    assert "3 files, cap 2" in verdict.summary


def test_two_files_are_within_the_file_cap(tmp_path):
    names = ["app/db.py", "app/b.py"]
    before = {n: "x = 1\n" for n in names}
    repo = _git_repo(tmp_path / "repo", before)
    for n in names:
        (repo / n).write_text("x = 2\n", encoding="utf-8")

    post, _ = _enforce(repo, before, names)

    # Within the cap nothing is reverted; the file that is not the finding's still goes to a human
    assert post.reverted == []
    assert post.reason == "out_of_scope_edit"
    assert (repo / "app" / "b.py").read_text(encoding="utf-8") == "x = 2\n"


def test_a_file_the_fixer_created_counts_and_is_removed_when_the_patch_is_too_big(tmp_path):
    before = {"app/db.py": "x = 1\n"}
    repo = _git_repo(tmp_path / "repo", before)
    (repo / "app" / "db.py").write_text("x = 2\n", encoding="utf-8")
    (repo / "app" / "extra.py").write_text(_lines("y", 80), encoding="utf-8")

    post, _ = _enforce(repo, before, ["app/db.py", "app/extra.py"])

    assert post.reason == "oversized_patch"
    assert not (repo / "app" / "extra.py").exists()
    assert (repo / "app" / "db.py").read_text(encoding="utf-8") == "x = 1\n"


def test_a_playbook_that_raises_the_cap_lets_the_wider_patch_through(tmp_path):
    original = _lines("old", 30)
    repo = _git_repo(tmp_path / "repo", {"app/db.py": original})
    (repo / "app" / "db.py").write_text(_lines("new", 30), encoding="utf-8")
    wide = _playbook(tmp_path, "policy:\n  max_diff_lines: 100\n  max_files_touched: 2")

    post, _ = _enforce(repo, {"app/db.py": original}, ["app/db.py"], playbook=wide)

    assert post.reverted == [] and post.final_verdict == "ACCEPT"


def test_the_harness_output_directory_does_not_count_toward_the_cap(tmp_path):
    before = {"app/db.py": "x = 1\n"}
    repo = _git_repo(tmp_path / "repo", before)
    (repo / "app" / "db.py").write_text("x = 2\n", encoding="utf-8")
    (repo / "security-remediation").mkdir()
    (repo / "security-remediation" / "case.json").write_text(_lines("{}", 200), encoding="utf-8")

    post, _ = _enforce(repo, before, ["app/db.py"])

    # Not counted toward the cap and never reverted; but the harness writes its own dirs only
    # after the post-gate, so a file that appeared there during the case goes to a human
    assert post.reverted == [] and post.reason == "out_of_scope_edit"
    assert (repo / "security-remediation" / "case.json").exists()


def test_a_non_git_target_is_held_to_the_cap_too(tmp_path):
    original = _lines("old", 30)
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text(original, encoding="utf-8")
    (repo / "app" / "db.py").write_text(_lines("new", 30), encoding="utf-8")

    post, _ = _enforce(repo, {"app/db.py": original}, ["app/db.py"])

    assert post.reason == "oversized_patch"
    assert (repo / "app" / "db.py").read_text(encoding="utf-8") == original


# ----------------------------------------------------------- end to end through apply_plugin
def test_apply_plugin_records_an_oversized_patch_as_a_reverted_review_case(tmp_path, monkeypatch):
    original = _lines("old", 30)
    repo = _git_repo(tmp_path / "repo", {"app/db.py": original})
    finding = parse_findings(_REPORT)[0]

    def fake_invoke(*args, **kwargs):
        (repo / "app" / "db.py").write_text(_lines("new", 30), encoding="utf-8")
        return _verdict(["app/db.py"])

    monkeypatch.setattr(plugin_runner, "_invoke", fake_invoke)
    cfg = config_mod.load(str(_default_config()))
    out = tmp_path / "out"

    remediation = plugin_runner.apply_plugin(finding, out, cfg=cfg, repo=repo, mode="fix",
                                             policy_ctx=_ctx())
    triage = json.loads((out / "evidence" / "triage.json").read_text())

    assert (repo / "app" / "db.py").read_text(encoding="utf-8") == original
    assert remediation.kind is RemediationKind.NO_ACTION
    assert remediation.diff == ""
    assert triage["verdict"] == "Needs Review"
    assert triage["final_verdict"] == "REJECT"
    assert triage["policy_reason"] == "oversized_patch"
    assert triage["policy_reverted"] == ["app/db.py"]
