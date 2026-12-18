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

"""A batch scan prefixes every finding path with the module name; S10 must work on the repo's own paths.

``--repo-file`` runs report ``webapp/app/main.py`` for a file that is ``app/main.py`` in the repo.
S10 compared its checks against the prefixed spelling: the dispatch guard refused a spec that named the
real path, the pre-edit snapshot was keyed on a file that does not exist, so ``git diff`` fell back to
HEAD and a later case was credited with an earlier case's edit. None of these tests calls a model.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from vvaharness import config as config_mod
from vvaharness.models import CaseState, FindingCase, RemediationKind
from vvaharness.orchestrator import _default_config
from vvaharness.remediation_agent import plugin_runner, prompts
from vvaharness.remediation_agent.artifacts.diff import SYNTH_HEADER
from vvaharness.remediation_agent.discovery import Layout
from vvaharness.remediation_agent.models import Change, Gates, RemediationVerdict
from vvaharness.remediation_agent.options import RemediateOptions
from vvaharness.remediation_agent.plugin_runner.handoff import _REQUIRED_SECTIONS, _invalid_spec
from vvaharness.remediation_agent.policy import PolicyContext, enforce_post, pre_decision
from vvaharness.remediation_agent.playbook import Playbook
from vvaharness.remediation_agent.policy_gate import RemediationGate
from vvaharness.remediation_agent.report_parser import parse_findings
from vvaharness.remediation_agent.runner import process_targets

_MAIN = "import os\n\n\ndef run(cmd):\n    os.system(cmd)\n"
_CASE_ONE_EDIT = "# case one edit\n"


def _report(prefix: str) -> str:
    """Two findings for one sink in one file, as a batch scan reports them."""
    def block(n: int, title: str) -> str:
        return (f"### {n}. [CRITICAL] {title}\n**Class:** CWE-78\n"
                f"**File:** `{prefix}app/main.py:5-5`\n\n#### Description\nUser input reaches os.system.\n\n")
    return ("# Agentic SAST — webapp\n\n## Findings (2)\n\n"
            + block(1, "Command injection") + block(2, "Command injection (duplicate)"))


def _git_repo(path: Path) -> Path:
    (path / "app").mkdir(parents=True)
    (path / "app" / "main.py").write_text(_MAIN, encoding="utf-8")
    (path / "app" / "other.py").write_text("x = 1\n", encoding="utf-8")
    for cmd in (["init", "-q"], ["add", "-A"],
                ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "init"]):
        subprocess.run(["git", "-C", str(path), *cmd], check=True, capture_output=True)
    return path


@pytest.fixture
def cfg():
    cfg = config_mod.load(str(_default_config()))
    cfg._data.setdefault("step_remediate", {})["enforce_policy"] = False
    cfg._data["models"]["remediate"]["via"] = "cli"
    return cfg


def _description(*target_files: str) -> str:
    """A fixer dispatch that fills every section the guard requires."""
    bodies = {
        "VULNERABILITY CONTEXT:": "User input reaches os.system in the run helper.",
        "TARGET FILES:": ", ".join(target_files),
        "EDIT INSTRUCTIONS:": "Pass the command as an argv list with shell=False.",
        "SUCCESS CRITERIA:": "No shell is spawned from user input.",
    }
    return "\n".join(f"{section}\n{bodies[section]}" for section in _REQUIRED_SECTIONS)


# ------------------------------------------------------------- the target's paths
def test_the_target_names_the_repo_path_and_keeps_the_reported_one_for_labels(tmp_path):
    repo = _git_repo(tmp_path / "repo")
    target = parse_findings(_report("webapp/"))[0]

    target.bind_repo(repo)

    assert target.file == "app/main.py"
    assert target.finding.file == "webapp/app/main.py"
    assert "webapp/app/main.py" in target.label


def test_a_known_module_prefix_is_taken_off_even_for_a_nested_module_name(tmp_path):
    repo = _git_repo(tmp_path / "repo")
    target = parse_findings(_report("org/webapp/"))[0]
    target.module_prefix = "org/webapp/"

    target.bind_repo(repo)

    assert target.file == "app/main.py"


def test_a_path_that_is_already_the_repo_path_is_left_alone(tmp_path):
    repo = _git_repo(tmp_path / "repo")
    target = parse_findings(_report(""))[0]

    target.bind_repo(repo)

    assert (target.file, target.module_prefix) == ("app/main.py", "")


def test_a_repo_that_really_has_the_prefixed_directory_keeps_the_path_as_reported(tmp_path):
    repo = _git_repo(tmp_path / "repo")
    (repo / "webapp" / "app").mkdir(parents=True)
    (repo / "webapp" / "app" / "main.py").write_text("y = 2\n", encoding="utf-8")
    target = parse_findings(_report("webapp/"))[0]

    target.bind_repo(repo)

    assert target.file == "webapp/app/main.py"


def test_a_rooted_finding_path_is_read_as_repo_relative_with_or_without_a_prefix(tmp_path):
    """``/app/main.py`` and ``/webapp/app/main.py`` must bind to ``app/main.py``, never a host path."""
    repo = _git_repo(tmp_path / "repo")

    for reported in ("/app/main.py", "/webapp/app/main.py"):
        target = parse_findings(_report(""))[0]
        target.finding.file = reported

        target.bind_repo(repo)

        assert target.file == "app/main.py", reported
        assert not target.file.startswith("/")


def test_a_path_that_matches_no_file_is_left_as_reported(tmp_path):
    repo = _git_repo(tmp_path / "repo")
    target = parse_findings(_report("webapp/"))[0]
    target.finding.file = "webapp/app/gone.py"

    target.bind_repo(repo)

    assert target.file == "webapp/app/gone.py"


# ----------------------------------------------------------- what the checks see
def test_the_dispatch_guard_accepts_a_spec_that_names_the_repo_path(tmp_path):
    repo = _git_repo(tmp_path / "repo")
    target = parse_findings(_report("webapp/"))[0]
    target.bind_repo(repo)
    spec = _description("app/main.py")

    assert _invalid_spec(spec, target.file) == ""
    # The behaviour this replaces: the same spec against the prefixed path was refused.
    assert "TARGET FILES does not name" in _invalid_spec(spec, target.finding.file)


def test_the_model_reads_the_repo_path_everywhere_in_its_prompt(tmp_path):
    repo = _git_repo(tmp_path / "repo")
    target = parse_findings(_report("webapp/"))[0]
    target.finding.source_ref = "webapp/app/main.py:3"
    target.finding.sink_ref = "webapp/app/main.py:5"
    target.bind_repo(repo)

    prompt = prompts.build_user(target, str(repo))

    assert "PRIMARY FILE: app/main.py" in prompt
    assert "webapp" not in prompt
    assert target.finding.source_ref == "webapp/app/main.py:3", "the reported finding is not rewritten"


def test_a_path_deny_rule_matches_the_repo_path_not_the_prefixed_one(tmp_path):
    """An anchored deny glob such as ``secrets/**`` never matched ``module/secrets/...``."""
    repo = _git_repo(tmp_path / "repo")
    (repo / "secrets").mkdir()
    (repo / "secrets" / "key.py").write_text("k = 1\n", encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text("default_action: allow\ndeny: []\ndeny_paths:\n  - \"secrets/**\"\n", encoding="utf-8")
    ctx = PolicyContext(gate=RemediationGate(str(policy)), playbook=Playbook(), frameworks=set(),
                        enabled=True)
    target = parse_findings(_report("webapp/"))[0]
    target.finding.file = "webapp/secrets/key.py"
    target.bind_repo(repo)

    assert not pre_decision(ctx, target).decision.may_generate_patch


# -------------------------------------------- two cases in one file, batch vs single
def _run_two_cases(tmp_path: Path, monkeypatch, cfg, *, shown_prefix: str, module_prefix: str):
    """Case 1 edits ``app/main.py``; case 2, for the same sink, makes no edit but claims the file."""
    repo = _git_repo(tmp_path / "repo")
    targets = parse_findings(_report(shown_prefix))
    for target in targets:
        target.module_prefix = module_prefix
    calls = iter([True, False])

    def fake_invoke(target, cfg_, repo_path, mode, verbose=False, *, pre=None, ctx=None):
        if next(calls):
            main = Path(repo_path) / "app" / "main.py"
            main.write_text(main.read_text(encoding="utf-8") + _CASE_ONE_EDIT, encoding="utf-8")
        return RemediationVerdict(
            finding_index=target.index, verdict="Fixed",
            gates=Gates(source="pass", sink="pass", missing_control="pass"),
            changes=[Change(file="app/main.py", summary="Run the command without a shell.")],
            summary="Replaced os.system with an argv list.")

    monkeypatch.setattr(plugin_runner, "_invoke", fake_invoke)
    rem_dir = repo / "security-remediation"
    rem_dir.mkdir()
    layout = Layout(rem_dir=rem_dir, ckpt_dir=tmp_path / "ckpt", scan_id="batch")
    progress: dict[str, int] = {}
    process_targets(targets, layout=layout, cfg=cfg, repo_path=repo,
                    opts=RemediateOptions(resume=False, mode="fix"), progress=progress)
    cases = [FindingCase.read(rem_dir / t.slug / "finding_case.json") for t in targets]
    git_diff = subprocess.run(["git", "-C", str(repo), "diff"], capture_output=True, text=True).stdout
    return progress, cases, git_diff


def _facts(progress, cases, git_diff):
    one, two = (c.attempts[-1].remediation for c in cases)
    return {
        "progress": {k: progress[k] for k in ("attempted", "fixed", "not_fixed")},
        "kinds": (one.kind, two.kind),
        "states": tuple(c.state for c in cases),
        "diffs": (one.diff, two.diff),
        "files": (one.files_touched, two.files_touched),
        "git_edits": git_diff.count("+" + _CASE_ONE_EDIT.strip()),
    }


def test_each_case_is_credited_only_with_its_own_edit_in_a_batch_run(tmp_path, monkeypatch, cfg):
    facts = _facts(*_run_two_cases(tmp_path, monkeypatch, cfg,
                                   shown_prefix="webapp/", module_prefix="webapp/"))

    assert facts["progress"] == {"attempted": 2, "fixed": 1, "not_fixed": 1}
    assert facts["git_edits"] == 1, "one edit in the target"
    assert "+# case one edit" in facts["diffs"][0] and "app/main.py" in facts["diffs"][0]
    assert "webapp" not in facts["diffs"][0], "the module prefix is a label, not a diff path"
    assert facts["kinds"][0] is RemediationKind.EDITS_APPLIED
    assert facts["states"][0] is CaseState.REMEDIATED
    # The second case made no edit: nothing of case 1's edit may be credited to it. It touched no
    # file, so it is stored as the "already resolved" no-change claim, never as an applied edit.
    assert facts["diffs"][1] == ""
    assert facts["files"][1] == ()
    assert facts["kinds"][1] is RemediationKind.ALREADY_RESOLVED


def test_a_fix_is_credited_exactly_when_its_own_diff_is_not_empty(tmp_path, monkeypatch, cfg):
    progress, cases, _ = _run_two_cases(tmp_path, monkeypatch, cfg,
                                        shown_prefix="webapp/", module_prefix="webapp/")

    remediations = [c.attempts[-1].remediation for c in cases]
    with_a_diff = sum(bool(r.diff) for r in remediations)
    applied = sum(r.kind is RemediationKind.EDITS_APPLIED for r in remediations)
    assert progress["fixed"] == with_a_diff == applied == 1


def test_files_claimed_with_no_diff_are_not_stored_as_an_applied_fix(tmp_path, monkeypatch, cfg):
    """The runner counts a case with no diff as not fixed; its stored state must agree."""
    repo = _git_repo(tmp_path / "repo")
    target = parse_findings(_report(""))[0]
    target.finding.file = "app/other.py"

    def claims_an_edit_it_never_made(t, cfg_, repo_path, mode, verbose=False, *, pre=None, ctx=None):
        return RemediationVerdict(
            finding_index=t.index, verdict="Fixed",
            gates=Gates(source="pass", sink="pass", missing_control="pass"),
            changes=[Change(file="app/other.py", summary="Claimed, not made.")],
            summary="Claimed a fix.")

    monkeypatch.setattr(plugin_runner, "_invoke", claims_an_edit_it_never_made)
    out = tmp_path / "out"

    remediation = plugin_runner.apply_plugin(target, out, cfg=cfg, repo=repo, mode="fix")

    assert remediation.diff == ""
    assert remediation.kind is RemediationKind.NO_ACTION
    assert FindingCase.read(out / "finding_case.json").state is CaseState.DECLINED


def test_a_path_the_model_wrote_with_the_module_prefix_still_finds_its_edit(tmp_path, monkeypatch, cfg):
    repo = _git_repo(tmp_path / "repo")
    target = parse_findings(_report("webapp/"))[0]

    def edits_and_claims_the_reported_path(t, cfg_, repo_path, mode, verbose=False, *, pre=None, ctx=None):
        main = Path(repo_path) / "app" / "main.py"
        main.write_text(main.read_text(encoding="utf-8") + _CASE_ONE_EDIT, encoding="utf-8")
        return RemediationVerdict(
            finding_index=t.index, verdict="Fixed",
            gates=Gates(source="pass", sink="pass", missing_control="pass"),
            changes=[Change(file="webapp/app/main.py", summary="Run without a shell.")],
            summary="Replaced os.system.")

    monkeypatch.setattr(plugin_runner, "_invoke", edits_and_claims_the_reported_path)

    remediation = plugin_runner.apply_plugin(target, tmp_path / "out", cfg=cfg, repo=repo, mode="fix")

    assert remediation.kind is RemediationKind.EDITS_APPLIED
    assert "+# case one edit" in remediation.diff
    # A claim that kept the prefix would name no file for git, which then falls back to a synthesized diff.
    assert SYNTH_HEADER not in remediation.diff, "a real git diff, not the synthesized fallback"


def test_a_batch_run_and_a_single_repo_run_give_the_same_results(tmp_path, monkeypatch, cfg):
    batch = _facts(*_run_two_cases(tmp_path / "batch", monkeypatch, cfg,
                                   shown_prefix="webapp/", module_prefix="webapp/"))
    single = _facts(*_run_two_cases(tmp_path / "single", monkeypatch, cfg,
                                    shown_prefix="", module_prefix=""))

    assert batch == single


def test_the_prefix_is_found_from_the_repo_when_the_scan_did_not_pass_it(tmp_path, monkeypatch, cfg):
    """A standalone ``remediate`` over a batch report has no module name to hand over."""
    found = _facts(*_run_two_cases(tmp_path / "found", monkeypatch, cfg,
                                   shown_prefix="webapp/", module_prefix=""))
    single = _facts(*_run_two_cases(tmp_path / "single", monkeypatch, cfg,
                                    shown_prefix="", module_prefix=""))

    assert found == single


def test_the_case_file_still_carries_the_reported_path(tmp_path, monkeypatch, cfg):
    _, cases, _ = _run_two_cases(tmp_path, monkeypatch, cfg,
                                 shown_prefix="webapp/", module_prefix="webapp/")

    assert [c.finding.file for c in cases] == ["webapp/app/main.py"] * 2
    assert json.loads(cases[0].model_dump_json())["finding"]["file"] == "webapp/app/main.py"


# ---------------------------------------------- the post-gate's content scan on the repo path
_SETTINGS = "import os\n\nSECRET_KEY = 'hardcoded-value-1234567890'\n"
_SETTINGS_FIXED = "import os\n\nSECRET_KEY = os.environ['APP_SECRET_KEY']\n"


def _settings_report(prefix: str) -> str:
    return ("# Agentic SAST — webapp\n\n## Findings (1)\n\n"
            "### 1. [CRITICAL] Hardcoded secret key\n**Class:** CWE-798\n"
            f"**File:** `{prefix}app/settings.py:3-3`\n\n#### Description\nThe key is committed.\n")


@pytest.mark.parametrize("prefix", ["", "webapp/"])
def test_a_hardcoded_secret_moved_to_the_environment_is_kept_with_or_without_a_module_prefix(
        tmp_path, prefix):
    """The content scan nets the read against the secret the same hunk removed, keyed on the repo path."""
    repo = _git_repo(tmp_path / "repo")
    (repo / "app" / "settings.py").write_text(_SETTINGS, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "settings"], check=True, capture_output=True)
    target = parse_findings(_settings_report(prefix))[0]
    target.bind_repo(repo)
    ctx = PolicyContext(gate=RemediationGate(), playbook=Playbook(), frameworks=set(), enabled=True)
    pre = pre_decision(ctx, target)
    (repo / "app" / "settings.py").write_text(_SETTINGS_FIXED, encoding="utf-8")
    verdict = RemediationVerdict(
        finding_index=1, verdict="Fixed", gates=Gates(source="pass", sink="pass", missing_control="pass"),
        changes=[Change(file="app/settings.py", summary="Read the key from the environment.")],
        summary="Moved the key to the environment.")

    post = enforce_post(ctx, target, verdict, pre, repo=repo, before_snapshot={"app/settings.py": _SETTINGS})

    assert post.reverted == [], post.reason
    assert post.final_verdict == "ACCEPT"
    assert (repo / "app" / "settings.py").read_text(encoding="utf-8") == _SETTINGS_FIXED


def test_a_batch_run_keeps_a_secret_fix_end_to_end(tmp_path, monkeypatch, cfg):
    repo = _git_repo(tmp_path / "repo")
    (repo / "app" / "settings.py").write_text(_SETTINGS, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "settings"], check=True, capture_output=True)
    target = parse_findings(_settings_report("webapp/"))[0]

    def moves_the_key_to_the_environment(t, cfg_, repo_path, mode, verbose=False, *, pre=None, ctx=None):
        (Path(repo_path) / "app" / "settings.py").write_text(_SETTINGS_FIXED, encoding="utf-8")
        return RemediationVerdict(
            finding_index=t.index, verdict="Fixed",
            gates=Gates(source="pass", sink="pass", missing_control="pass"),
            changes=[Change(file="app/settings.py", summary="Read the key from the environment.")],
            summary="Moved the key to the environment.")

    monkeypatch.setattr(plugin_runner, "_invoke", moves_the_key_to_the_environment)
    ctx = PolicyContext(gate=RemediationGate(), playbook=Playbook(), frameworks=set(), enabled=True)

    remediation = plugin_runner.apply_plugin(target, tmp_path / "out", cfg=cfg, repo=repo, mode="fix",
                                             policy_ctx=ctx)

    assert remediation.kind is RemediationKind.EDITS_APPLIED
    assert "os.environ['APP_SECRET_KEY']" in remediation.diff
    assert (repo / "app" / "settings.py").read_text(encoding="utf-8") == _SETTINGS_FIXED
