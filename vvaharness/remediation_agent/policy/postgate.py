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

"""Enforce path policy and workflow-reference integrity on generated edits."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from vvaharness.remediation_agent.artifacts.diff import (
    TreeSnapshot,
    _norm_path,
    capture_git_diff,
    changed_files_whole_tree,
    changed_since_snapshot,
    synth_unified_diff,
)
from vvaharness.remediation_agent.models import RemediationVerdict
from vvaharness.remediation_agent.policy.context import PolicyContext
from vvaharness.remediation_agent.policy.decide import PreResult
from vvaharness.remediation_agent.policy.patch_content import (
    edited_files,
    introduced_redaction_markers,
    is_executable_source,
    is_harness_owned,
    removed_security_controls,
    scan_added_lines,
    split_review,
    undeclared_edited_files,
)
from vvaharness.remediation_agent.policy.revert import revert_files
from vvaharness.remediation_agent.policy.workflow_refs import (
    introduced_unsafe_workflow_refs,
)
from vvaharness.remediation_agent.policy_gate import (
    cap_verdict,
    diff_stats,
    inspect_diff,
)
from vvaharness.remediation_agent.policy_gate.matching import _glob_match
from vvaharness.remediation_agent.target import RemediationTarget
from vvaharness.util import console
from vvaharness.util.git_paths import is_git_metadata

# Cap the worktree glob (non-git fallback) so a huge target can't pin the post-gate.
_WORKTREE_SCAN_MAX = 20000
# os.walk(followlinks=False) already closes off symlink loops; this only bounds a huge acyclic tree.
_WORKTREE_DIR_MAX = 20000


def worktree_forbidden_matches(repo: Path, patterns: list[str]) -> list[str]:
    """Return repo-relative files in *repo*'s working tree that hit any of *patterns*; non-git fallback for the post-gate, best-effort and never raises."""
    if not patterns:
        return []
    repo = Path(repo)
    out: list[str] = []
    seen = 0
    dirs_seen = 0
    try:
        for dirpath, _dirnames, filenames in os.walk(repo, followlinks=False):
            dirs_seen += 1
            if dirs_seen > _WORKTREE_DIR_MAX:
                break
            for name in filenames:
                p = Path(dirpath) / name
                if not p.is_file():
                    continue
                # Count only FILES toward the budget — counting dirs too let vendored dirs (node_modules/.venv) consume the cap.
                seen += 1
                if seen > _WORKTREE_SCAN_MAX:
                    return out
                try:
                    rel = p.relative_to(repo).as_posix()
                except ValueError:
                    continue
                for pat in patterns:
                    if _glob_match(rel, pat):
                        out.append(rel)
                        break
    except Exception:  # noqa: BLE001 — a best-effort scan must never break a run
        return out
    return out



@dataclass
class PostResult:
    """Outcome of the post-gate after the agent edited files."""
    reverted: list[str]          # repo-relative files reverted on disk
    matched_globs: list[str]     # the policy globs that triggered the revert
    downgraded: bool             # True if the verdict was forced to REJECT
    final_verdict: str           # ACCEPT | REJECT
    reason: str | None = None    # deterministic post-gate rejection reason
    rejected_diff: str = ""      # the patch as the fixer left it, when any of it was reverted


def _gates_ok(verdict: RemediationVerdict) -> bool:
    """True iff ALL three evidence gates in the agent's own verdict read 'pass'."""
    g = getattr(verdict, "gates", None)
    if g is None:
        return False
    return (g.source == "pass" and g.sink == "pass"
            and g.missing_control == "pass")


def _oversized(ctx: PolicyContext, diff: str | None) -> tuple[str, list[str]]:
    """``(why, files)`` for a *diff* over the playbook's caps; ``("", [])`` when it is within them."""
    stats = diff_stats(diff)
    over: list[str] = []
    if len(stats.files) > ctx.playbook.max_files_touched:
        over.append(f"{len(stats.files)} files, cap {ctx.playbook.max_files_touched}")
    if stats.changed > ctx.playbook.max_diff_lines:
        over.append(f"{stats.changed} changed lines, cap {ctx.playbook.max_diff_lines}")
    return ("; ".join(over), stats.files) if over else ("", [])


def enforce_post(ctx: PolicyContext, target: RemediationTarget,
                 verdict: RemediationVerdict, pre: PreResult, *,
                 repo: Path,
                 before_snapshot: dict[str, str | None] | None = None,
                 all_gates_passed: bool = True) -> PostResult:
    """Validate actual on-disk changes and mutate *verdict* on rejection; fails closed, so an error reverts the case's edits."""
    try:
        return _enforce_post(ctx, target, verdict, pre, repo=repo,
                             before_snapshot=before_snapshot, all_gates_passed=all_gates_passed)
    except Exception as exc:  # noqa: BLE001 — fail closed: a patch the gate could not judge is never kept
        return _fail_closed(verdict, repo, before_snapshot, exc)


def _changed_this_case(repo: Path, before_snapshot: dict[str, str | None] | None) -> list[str]:
    """Every file this case changed, as the whole-tree view and the snapshot prove it; raises if neither can be read."""
    whole_tree = changed_files_whole_tree(repo)
    since = changed_since_snapshot(repo, before_snapshot) if before_snapshot else []
    if before_snapshot:
        unchanged = {_norm_path(f) for f in set(before_snapshot) - set(since)}
        whole_tree = [f for f in whole_tree if _norm_path(f) not in unchanged]
    return [f for f in dict.fromkeys([*whole_tree, *since]) if not is_git_metadata(f)]


def _fail_closed(verdict: RemediationVerdict, repo: Path,
                 before_snapshot: dict[str, str | None] | None, exc: Exception) -> PostResult:
    """Revert everything this case changed after the post-gate itself failed, and record why."""
    # If even the changed set cannot be read, this raises, and apply_plugin's own rollback runs
    files = _changed_this_case(repo, before_snapshot)
    reverted = revert_files(repo, files, before_snapshot)
    verdict.changes = []
    note = (f"Policy post-gate could not judge the patch ({type(exc).__name__}), so it reverted "
            f"{len(reverted)} file(s): {', '.join(reverted) or 'none'}. Route to a human.")
    verdict.remaining_risks = list(verdict.remaining_risks) + [note]
    verdict.verdict = "Not Fixed"
    verdict.summary = (verdict.summary + " " if verdict.summary else "") + note
    console.write(f"    [policy] post-gate failed ({type(exc).__name__}: {exc}); "
                  f"reverted {len(reverted)} edit(s): {', '.join(reverted)}")
    return PostResult(reverted=reverted, matched_globs=[], downgraded=True,
                      final_verdict="REJECT", reason="post_gate_error")


def _same(a: str, b: str) -> bool:
    return _norm_path(a).casefold() == _norm_path(b).casefold()


def _enforce_post(ctx: PolicyContext, target: RemediationTarget,
                  verdict: RemediationVerdict, pre: PreResult, *,
                  repo: Path,
                  before_snapshot: dict[str, str | None] | None,
                  all_gates_passed: bool) -> PostResult:
    changed = [c.file for c in verdict.changes if c.file]

    # Observe the WHOLE working tree, not just what the agent reported, so an omitted forbidden-file edit is still caught.
    whole_tree = changed_files_whole_tree(repo)
    if not whole_tree and isinstance(before_snapshot, TreeSnapshot):
        # Off git, the whole-tree snapshot is the proof: every edit and every new file since it
        whole_tree = changed_since_snapshot(repo, before_snapshot)

    # Non-git fallback: walk the working tree for forbidden-glob matches, since changed_files_whole_tree returns [] off git.
    worktree_forbidden: list[str] = []
    if not whole_tree:
        worktree_forbidden = worktree_forbidden_matches(
            repo, [*ctx.gate.forbid_patch_paths, *ctx.gate.deny_paths])

    # A path present and unchanged in before_snapshot pre-dates this attempt; drop it so a
    # pre-existing file never reads as an agent edit (a path absent stays a candidate).
    if before_snapshot:
        unchanged_baseline = (
            set(before_snapshot) - set(changed_since_snapshot(repo, before_snapshot)))
        unchanged_norm = {_norm_path(f) for f in unchanged_baseline}
        whole_tree = [f for f in whole_tree if _norm_path(f) not in unchanged_norm]
        worktree_forbidden = [f for f in worktree_forbidden
                              if _norm_path(f) not in unchanged_norm]
        # A path the verdict merely names is a claim, not an edit; .git names stay a policy hit
        changed = [f for f in changed
                   if is_git_metadata(f) or _norm_path(f) not in unchanged_norm]

    # Scope the diff to reported + whole-tree paths so omitted files still render into the synthesized (non-git) baseline.
    diff_scope = list(dict.fromkeys([*changed, *whole_tree]))
    # before_snapshot as baseline keeps diff (and patch_applied below) scoped to this case.
    diff = capture_git_diff(repo, diff_scope, baseline=before_snapshot)
    if not diff and before_snapshot is not None:
        diff = synth_unified_diff(repo, before_snapshot, extra_files=diff_scope)
    diff_files = inspect_diff(diff)
    candidates = list(dict.fromkeys(
        [*diff_files, *changed, *whole_tree, *worktree_forbidden]))

    forbidden = ctx.gate.forbidden_files(candidates)
    matched: list[str] = []
    for f in forbidden:
        g = (ctx.gate.patch_touches_forbidden([f])
             or ctx.gate.changed_paths_hit_deny([f]))
        if g:
            matched.append(g)

    unsafe_refs = introduced_unsafe_workflow_refs(repo, before_snapshot)

    # The path gates above bound only WHERE the fixer wrote; _gates_ok below is
    # the agent's own self-report. Neither looks at the patch content.
    finding = target.finding
    unsafe_content, review_content = split_review(scan_added_lines(
        # target.file, not finding.file: the diff names repo paths, and a batch scan reports the module-prefixed one
        diff, sink=(target.file, finding.line_start, finding.line_end), repo=repo))
    # The playbook's blast-radius caps: a patch bigger than them is reverted whole and routed to a
    # human, whatever it contains. The harness's own output directories do not count.
    oversized, oversized_files = _oversized(ctx, diff)
    # An editor that read masked source must not write a mask back over the real value
    placeholders = introduced_redaction_markers(diff)
    # No added-line rule sees a deletion, so a control the patch removes is judged on its own
    controls = removed_security_controls(diff)
    # The harness, not the model, says which file a case may change: the finding's own. Another
    # source file is kept but goes to a human; a file the content scan cannot read as code is
    # reverted, unless it is the finding's own file. Forbidden paths are handled above.
    forbidden_norm = {_norm_path(f) for f in forbidden}
    edited = [f for f in edited_files(diff)
              if not is_git_metadata(f) and _norm_path(f) not in forbidden_norm]
    # The harness writes its own dirs only after the post-gate, so an edit there is the fixer's
    harness_edits = [f for f in edited if is_harness_owned(f)]
    edited = [f for f in edited if not is_harness_owned(f)]
    # Declared by the harness from the finding, never by the model's own TARGET FILES
    undeclared = set(undeclared_edited_files(diff, [target.file]))
    others = [f for f in edited if f in undeclared]
    non_code = [f for f in others if not is_executable_source(f)]
    out_of_scope = [f for f in others if is_executable_source(f)]
    own_non_code = [f for f in edited if _same(f, target.file) and not is_executable_source(f)]
    # A change that no diff shows (a file that is not UTF-8, a path git still quotes) reaches
    # none of the content gates, so only a human can judge it
    shown = {_norm_path(f) for f in diff_files}
    unshown = [f for f in whole_tree if _norm_path(f) not in shown
               and not is_git_metadata(f) and _norm_path(f) not in forbidden_norm]
    unshown_kept: list[str] = []
    if before_snapshot is None:
        # Without a baseline a file already dirty cannot be told from this case's edit, so a
        # wrong-type file is kept for review rather than reverted over the user's own work
        out_of_scope, non_code = [*out_of_scope, *non_code], []
        unshown_kept, unshown = unshown, []
    # A patch rejected for what it contains is untrustworthy whole, so every file it touched is
    # reverted, not only the ones with a hit; a forbidden path alone reverts just that path
    untrusted = [*unsafe_refs, *unsafe_content, *placeholders]
    # These may be honest fixes, but only a human can tell; revert them whole too, so no
    # half-applied patch stays on disk, and keep the patch for the reviewer
    for_review = [*controls, *review_content, *non_code, *unshown]
    bad = list(dict.fromkeys([*forbidden, *untrusted, *oversized_files,
                              *(candidates if untrusted or for_review else [])]))
    keep_for_review = [*out_of_scope, *own_non_code, *harness_edits, *unshown_kept]

    ceiling = pre.decision.action
    if not bad and not keep_for_review:
        # Gates come from verdict.gates, not the default-True flag: a no-op must never read ACCEPT
        patch_applied = bool(diff and diff.strip())
        gates_passed = (all_gates_passed and _gates_ok(verdict)
                        and patch_applied
                        and verdict.verdict in ("Fixed", "Partially Fixed"))
        return PostResult(reverted=[], matched_globs=[], downgraded=False,
                          final_verdict=cap_verdict(ceiling, gates_passed))

    reverted = revert_files(repo, bad, before_snapshot) if bad else []
    bad_norm = {_norm_path(f) for f in bad}
    verdict.changes = [c for c in verdict.changes
                       if _norm_path(c.file) not in bad_norm]

    notes: list[str] = []
    if forbidden:
        notes.append(
            f"Policy post-gate reverted edits to forbidden/sensitive paths "
            f"({', '.join(sorted(set(matched)))}).")
    if unsafe_refs:
        detail = "; ".join(
            f"{path}: {', '.join(refs)}" for path, refs in unsafe_refs.items())
        notes.append(
            "Policy post-gate rejected unverified reusable-workflow refs "
            f"({detail}). S10 must use a commit already established by the "
            "repository or decline the fix; it must never invent a SHA.")
    if unsafe_content:
        notes.append(
            "Policy post-gate rejected patch content that added forbidden "
            f"constructs ({_hits(unsafe_content)}). A remediation patch must not introduce "
            "auth bypasses, dynamic code execution, network egress, "
            "credential reads, or shells; this may indicate prompt injection "
            "from the scanned source.")
    if placeholders:
        detail = "; ".join(
            f"{path}: {', '.join(hits)}" for path, hits in sorted(placeholders.items()))
        notes.append(
            "Policy post-gate rejected a patch that writes redaction markers into the source "
            f"({detail}). The editor saw those values masked; a marker is not file content, and "
            "writing one replaces the real value. A hardcoded secret the editor can see only as "
            "a marker needs a human to move it to configuration and rotate it.")
    if controls:
        notes.append("Policy post-gate reverted a patch that removes security controls "
                     f"({_hits(controls)}).")
    if review_content:
        notes.append("Policy post-gate reverted a patch a human must confirm "
                     f"({_hits(review_content)}).")
    if non_code:
        notes.append("Policy post-gate reverted a patch that edits files other than the "
                     f"finding's own that S10 cannot judge as source code ({', '.join(non_code)}).")
    if unshown:
        notes.append("Policy post-gate reverted a patch that changes files no diff can show, so "
                     f"no content gate judged them ({', '.join(unshown)}).")
    if unshown_kept:
        notes.append("Policy post-gate kept, for review, changed files that no diff can show, so "
                     f"no content gate judged them ({', '.join(unshown_kept)}).")
    if oversized:
        notes.append(f"Policy post-gate reverted a patch over the playbook's size caps ({oversized}).")
    if out_of_scope:
        notes.append("Policy post-gate kept, for review, edits outside the finding's own file "
                     f"({', '.join(out_of_scope)}).")
    if harness_edits:
        notes.append("Policy post-gate kept, for review, edits inside the harness's own output "
                     f"directories ({', '.join(harness_edits)}).")
    if own_non_code:
        notes.append("Policy post-gate kept, for review, an edit to the finding's own file, which "
                     f"S10 cannot judge as source code ({', '.join(own_non_code)}).")
    refused = [f for f in bad if is_git_metadata(f)]
    if refused:
        notes.append("Refused to revert version-control metadata, inspect "
                     f"manually: {', '.join(refused)}.")
    rejected_diff = (diff or "") if bad else ""
    if bad:
        notes.append(f"Reverted {len(reverted)} file(s): {', '.join(reverted)}.")
    if rejected_diff:
        notes.append("The reverted patch is in evidence/rejected.patch.")
    note = f"{' '.join(notes)} Route to a human."
    verdict.remaining_risks = list(verdict.remaining_risks) + [note]
    # Post-gate revert is a PARTIAL outcome, so route to a human rather than marking Denied (the pre-gate owns that terminal state).
    # A content hit is treated as terminally as an invented SHA: the patch is
    # not merely out of scope, its contents are untrustworthy.
    if unsafe_refs or unsafe_content or placeholders:
        verdict.verdict = "Not Fixed"
    elif verdict.verdict in ("Fixed", "Partially Fixed"):
        verdict.verdict = "Needs Review"
    verdict.summary = (verdict.summary + " " if verdict.summary else "") + note
    if bad:
        console.write(f"    [policy] post-gate rejected and reverted {len(reverted)} "
                      f"unsafe edit(s): {', '.join(reverted)}")
    else:
        console.write("    [policy] post-gate kept the patch for review: "
                      f"{', '.join(keep_for_review)}")
    return PostResult(reverted=reverted, matched_globs=sorted(set(matched)),
                      downgraded=True, final_verdict="REJECT",
                      reason=_reason(unsafe_refs=bool(unsafe_refs),
                                     unsafe_content=bool(unsafe_content),
                                     placeholders=bool(placeholders), controls=bool(controls),
                                     review_content=review_content,
                                     unshown=bool(unshown or unshown_kept), non_code=bool(non_code),
                                     forbidden=bool(forbidden), oversized=bool(oversized),
                                     out_of_scope=bool(out_of_scope or harness_edits),
                                     own_non_code=bool(own_non_code)),
                      rejected_diff=rejected_diff)


def _hits(issues: dict[str, list[str]]) -> str:
    return "; ".join(f"{path}: {', '.join(hits)}" for path, hits in sorted(issues.items()))


def _reason(*, unsafe_refs: bool, unsafe_content: bool, placeholders: bool, controls: bool,
            review_content: dict[str, list[str]], unshown: bool, non_code: bool, forbidden: bool,
            oversized: bool, out_of_scope: bool, own_non_code: bool) -> str | None:
    """The one ``policy_reason`` a rejection records, most severe first."""
    if unsafe_refs:
        return "unsafe_workflow_reference"
    if unsafe_content:
        return "unsafe_patch_content"
    if placeholders:
        return "redaction_marker_written"
    if controls:
        return "control_removed"
    if review_content:
        return next(iter(review_content.values()))[0].split(":", 1)[0]
    if unshown:
        return "unshown_edit"
    if non_code:
        return "non_code_edit"
    if forbidden:
        return None
    if oversized:
        return "oversized_patch"
    if out_of_scope:
        return "out_of_scope_edit"
    if own_non_code:
        return "non_code_edit"
    return None
