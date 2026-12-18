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

"""remediation_agent.plugin_runner.run — the harness guards, and the engine they wrap."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vvaharness.models import (
    LLM_REGISTRY,
    Disposition,
    Provenance,
    Remediation,
    RemediationEvidence,
    RemediationKind,
    finalize,
)
from vvaharness.remediation_agent import artifacts
from vvaharness.remediation_agent import policy as _policy
from vvaharness.remediation_agent.artifacts.diff import _norm_path
from vvaharness.remediation_agent.models import Gates, RemediationVerdict, to_evidence
from vvaharness.remediation_agent.target import RemediationTarget
from vvaharness.util import console
from vvaharness.util.tokens import TOKENS, Spend, reported_between
from vvaharness.util.warn_once import warn_once

__all__ = [
    "Amended",
    "EngineRequest",
    "GuardedCall",
    "apply_plugin",
    "call_with_guards",
    "checkpoint_record",
    "engine_model",
    "harness_amend",
]

#: Engine identity stamped on every attempt this module produces.
ENGINE_ID = "vvaharness.remediation_agent"

#: One-time notice per process for a repo whose symlinks force report-only.
_WARNED_SYMLINK_ESCAPE: set[str] = set()
#: One-time notice per repo that a non-git tree over the snapshot budget forces report-only.
_WARNED_TREE_BUDGET: set[str] = set()


@dataclass(frozen=True)
class EngineRequest:
    """One finding handed to a remediation engine, with the run context it needs."""

    target: RemediationTarget
    repo: Path
    mode: str
    cfg: Any
    verbose: bool = False
    policy_ctx: Any = None

    @property
    def enforce(self) -> bool:
        """True when a policy context is present AND switched on."""
        return self.policy_ctx is not None and getattr(self.policy_ctx, "enabled", False)


@dataclass(frozen=True)
class GuardedCall:
    """What the guards observed around one engine call; ``pre`` is ``None`` on the denied path."""

    verdict: RemediationVerdict
    #: The request the engine actually ran under: fix mode the guards refused reads report-only
    request: EngineRequest
    snapshot: dict[str, str | None] = field(default_factory=dict)
    pre: Any = None
    meta: dict = field(default_factory=dict)
    denied: bool = False
    started: datetime | None = None
    spend_before: Spend = Spend()
    pre_call_dirty: tuple[str, ...] = ()


@dataclass(frozen=True)
class Amended:
    """The harness's own account of an attempt, overriding the engine's self-report."""

    remediation: Remediation
    reverted_paths: tuple[str, ...] = ()
    meta: dict = field(default_factory=dict)
    #: The patch the post-gate reverted, kept for the human it routes the case to
    rejected_diff: str = ""


def call_with_guards(fn: Callable[..., Any], request: EngineRequest) -> GuardedCall:
    """Run *fn* behind the harness's pre-call guards (policy gate, then snapshot) and return what they saw."""
    from vvaharness.remediation_agent import plugin_runner as _pr

    started = datetime.now(UTC)
    spend_before = TOKENS.spend()
    meta = _base_meta(request, started)
    pre = _policy.pre_decision(request.policy_ctx, request.target) if request.enforce else None
    if request.verbose:
        _trace_policy(request, pre)
    if pre is not None and not pre.allowed:
        return _denied(request, pre, meta, started, spend_before)
    # Every refusal to edit is decided here, before the engine runs, so its prompt, its tools and
    # the recorded attempt all see the same mode
    request = replace(request, mode=_symlink_safe_mode(request.repo, request.mode))
    # Content baseline BEFORE the engine runs: lets _engine_failed tell this call's own
    # in-flight edit apart from an earlier case's accepted fix on the same path.
    pre_call_dirty = artifacts.changed_files_whole_tree(request.repo)
    pre_call_snapshot = artifacts.snapshot_files(request.repo, pre_call_dirty)
    targets = artifacts.snapshot_files(request.repo, _snapshot_targets(request))
    snapshot = _case_snapshot(request.repo, targets, pre_call_snapshot)
    if snapshot is None:
        request = _refuse_fix_mode(request)
        snapshot = targets
    elif isinstance(snapshot, artifacts.TreeSnapshot):
        # off git there is no dirty set: an engine crash rolls back against the whole tree too
        pre_call_snapshot = snapshot
    meta["mode"] = request.mode
    try:
        raw = _call_engine(fn, request, pre)
    except Exception as exc:  # noqa: BLE001 — a timeout/crash is a case outcome, not a bug
        return _engine_failed(request, exc, pre_call_dirty, pre_call_snapshot,
                              snapshot, pre, meta, started, spend_before)
    return GuardedCall(verdict=_pr._coerce_verdict(raw, request.target), request=request,
                       snapshot=snapshot, pre=pre, meta=meta, started=started,
                       spend_before=spend_before,
                       pre_call_dirty=tuple(pre_call_dirty))


def _engine_failed(request: EngineRequest, exc: Exception, pre_call_dirty: list[str],
                   pre_call_snapshot: dict[str, str | None],
                   snapshot: dict[str, str | None], pre: Any, meta: dict,
                   started: datetime, spend_before: Spend) -> GuardedCall:
    """The engine call itself raised: revert whatever changed since *pre_call_snapshot* (by content, restoring to that snapshot rather than HEAD, so an earlier case's still-uncommitted fix on the same path survives) so the half-applied edit isn't mistaken for a real fix."""
    now_dirty = artifacts.changed_files_whole_tree(request.repo)
    new_untracked = [f for f in now_dirty if f not in set(pre_call_dirty)]
    changed_during_call = artifacts.changed_since_snapshot(request.repo, pre_call_snapshot)
    to_revert = list(dict.fromkeys([*changed_during_call, *new_untracked]))
    reverted = (_policy.revert_files(request.repo, to_revert, pre_call_snapshot)
               if to_revert else [])
    detail = getattr(exc, "stderr", None) or str(exc)
    console.write(
        f"    [guard] engine call failed for finding {request.target.index} "
        f"({type(exc).__name__}: {detail}); reverted {len(reverted)} in-flight edit(s)")
    verdict = RemediationVerdict(
        finding_index=request.target.index, verdict="Not Fixed", gates=Gates(),
        changes=[], summary=f"remediation session failed: {type(exc).__name__}: {exc}")
    # An empty baseline reads every pre-existing forbidden file (all of .git) as this call's edit
    return GuardedCall(verdict=verdict, request=request, snapshot=snapshot, pre=pre,
                       meta=meta, started=started, spend_before=spend_before)


def harness_amend(remediation: RemediationVerdict, snapshot: dict[str, str | None], *,
                  request: EngineRequest, pre: Any = None, denied: bool = False,
                  started: datetime | None = None,
                  spend_before: Spend = Spend(),
                  pre_call_dirty: tuple[str, ...] = ()) -> Amended:
    """Replace the engine's self-report with what the harness can prove, reading the whole working tree rather than the reported ``changes``."""
    reverted: tuple[str, ...] = ()
    meta: dict = {}
    rejected_diff = ""
    if pre is not None:
        post = _policy.enforce_post(request.policy_ctx, request.target, remediation, pre,
                                    repo=request.repo, before_snapshot=snapshot)
        reverted = tuple(post.reverted)
        rejected_diff = post.rejected_diff
        meta = _post_meta(pre, post)
    diff = artifacts.derive_diff(request.repo, snapshot,
                                 [request.target.repo_ref(c.file)
                                  for c in remediation.changes if c.file])
    evidence = to_evidence(remediation, provenance=_provenance(
        request, denied=denied, started=started, spend_before=spend_before))
    # The harness supplies mode, diff and file list; the engine couldn't know the first two and is unreliable on the third.
    contract = finalize(evidence, mode=request.mode, diff=diff,
                        files_touched=_files_touched(request.repo, evidence, snapshot,
                                                     pre_call_dirty))
    # S10 always derives a diff, so edits it cannot show are not a fix: the runner already counts the
    # case as not fixed, and the stored state must agree rather than read remediated (``finalize``
    # keeps its contract for embedders that bring their own file list).
    if contract.kind is RemediationKind.EDITS_APPLIED and not contract.diff:
        contract = contract.model_copy(update={
            "kind": RemediationKind.NO_ACTION, "disposition": Disposition.NOT_APPLICABLE})
    meta = _reconcile_post_meta(meta, contract)
    return Amended(remediation=contract, reverted_paths=reverted, meta=meta,
                   rejected_diff=rejected_diff)


def _reconcile_post_meta(meta: dict, remediation: Remediation) -> dict:
    """Prevent the policy audit label from contradicting persisted evidence."""
    # Pre-gate denials and post-gate reverts already carry a stronger reason; permitted patches only
    if meta.get("policy_action") != "patch" or meta.get("policy_reverted"):
        return meta
    no_action = remediation.kind in (
        RemediationKind.NO_ACTION, RemediationKind.ALREADY_RESOLVED)
    if remediation.diff and not no_action:
        return meta
    reason = "no_diff_captured" if not remediation.diff else "remediation_not_applied"
    reconciled = {
        **meta,
        "policy_reason": reason,
        "final_verdict": "REJECT",
    }
    if meta.get("policy_reason") != reason:
        reconciled["policy_pre_reason"] = meta.get("policy_reason", "")
    return reconciled


def apply_plugin(target: RemediationTarget, out_dir: Path, *, cfg, repo: Path,
                 mode: str = "fix", verbose: bool = False,
                 policy_ctx=None) -> Remediation:
    """Remediate one *target* through the guards and persist its artefacts."""
    from vvaharness.remediation_agent import plugin_runner as _pr

    # Every check below compares paths against THIS repo, so the target's file must be spelled as the repo has it
    target.bind_repo(Path(repo))
    request = EngineRequest(target=target, repo=Path(repo), mode=mode, cfg=cfg,
                            verbose=verbose, policy_ctx=policy_ctx)
    guarded = call_with_guards(_pr._invoke, request)
    try:
        amended = harness_amend(guarded.verdict, guarded.snapshot,
                                request=guarded.request, pre=guarded.pre, denied=guarded.denied,
                                started=guarded.started, spend_before=guarded.spend_before,
                                pre_call_dirty=guarded.pre_call_dirty)
    except Exception:
        # Fail closed: an edit the harness could not finish judging must not outlive the case
        _rollback_unjudged(guarded)
        raise
    artifacts.write_case(out_dir, guarded.verdict, amended.remediation,
                         meta={**guarded.meta, **amended.meta}, target=target,
                         reverted_paths=amended.reverted_paths,
                         rejected_diff=amended.rejected_diff)
    return amended.remediation


def _rollback_unjudged(guarded: GuardedCall) -> None:
    """Revert everything the engine call changed, as ``_engine_failed`` does for a crashed engine."""
    repo = guarded.request.repo
    now_dirty = artifacts.changed_files_whole_tree(repo)
    new_untracked = [f for f in now_dirty if f not in set(guarded.pre_call_dirty)]
    changed = (artifacts.changed_since_snapshot(repo, guarded.snapshot)
               if guarded.snapshot else [])
    to_revert = list(dict.fromkeys([*changed, *new_untracked]))
    reverted = _policy.revert_files(repo, to_revert, guarded.snapshot) if to_revert else []
    console.write(f"    [guard] post-call checks failed for finding {guarded.request.target.index}; "
                  f"reverted {len(reverted)} edit(s)")


def checkpoint_record(target: RemediationTarget, out_dir: Path,
                      remediation: Remediation) -> dict:
    """The small JSON record ``--resume`` stores for one processed finding; deliberately not the whole ``Remediation``."""
    disposition = remediation.disposition
    return {
        "finding_index": target.index,
        "artifact_dir": str(out_dir),
        "kind": remediation.kind.value,
        "disposition": disposition.value if disposition is not None else None,
        "diff_captured": bool(remediation.diff),
    }


def _files_touched(repo: Path, evidence: RemediationEvidence,
                   snapshot: dict[str, str | None],
                   pre_call_dirty: tuple[str, ...] = ()) -> tuple[str, ...]:
    """What actually changed under *repo* during THIS case — proven where possible (git status against the pre-case baseline, then snapshot), never merely claimed by the engine."""
    proven = artifacts.changed_files_whole_tree(repo)
    if proven:
        # Drop any path already dirty before this call UNLESS this case's own snapshot
        # proves it changed further by content -- a real edit still gets credited.
        pre_norm = {_norm_path(f) for f in pre_call_dirty}
        changed_this_case = ({_norm_path(f) for f in artifacts.changed_since_snapshot(repo, snapshot)}
                             if snapshot else set())
        proven = [f for f in proven
                 if _norm_path(f) not in pre_norm or _norm_path(f) in changed_this_case]
        return tuple(proven)
    from_snapshot = artifacts.changed_since_snapshot(repo, snapshot)
    claimed = [c.file for c in evidence.changes if _resolves(repo, c.file)]
    return tuple(dict.fromkeys([*from_snapshot, *claimed]))


def _resolves(repo: Path, ref: str) -> bool:
    """True when *ref* names a real file confined to *repo*."""
    if not ref:
        return False
    resolved = artifacts._safe_repo_path(repo, ref)
    return resolved is not None and resolved.is_file()


def _base_meta(request: EngineRequest, started: datetime) -> dict:
    """Display-only context the summary renderer and the audit sidecar carry."""
    return {
        "severity": request.target.severity,
        "title": request.target.title,
        "file": request.target.finding.file,
        "mode": request.mode,
        "generated": started.isoformat(),
    }


def _post_meta(pre: Any, post: Any) -> dict:
    """The audit trail of one post-gate pass, for the evidence sidecar."""
    reason = post.reason or pre.decision.reason
    meta = {
        "policy_action": pre.decision.action.value,
        "policy_reason": reason,
        "final_verdict": post.final_verdict,
    }
    if post.reason:
        meta["policy_pre_reason"] = pre.decision.reason
    if post.reverted:
        meta["policy_reverted"] = post.reverted
        meta["policy_matched_globs"] = post.matched_globs
    return meta


def _trace_policy(request: EngineRequest, pre: Any) -> None:
    """Surface the policy decision + resolved playbook strategy under --verbose."""
    from vvaharness.remediation_agent import plugin_runner as _pr

    if pre is not None:
        _pr._dump_policy(request.target, pre)
        return
    console.write(f"    [policy] enforcement disabled "
                  f"(step_remediate.enforce_policy=false) — no policy gate or "
                  f"playbook strategy injected for finding {request.target.index}")


def _denied(request: EngineRequest, pre: Any, meta: dict, started: datetime,
            spend_before: Spend) -> GuardedCall:
    """Short-circuit a policy-denied finding to guidance: no model call, no tokens."""
    verdict = _policy.guidance_verdict(request.policy_ctx, request.target, pre)
    console.write(f"    [policy] pre-gate guidance-only for finding "
                  f"{request.target.index} ({pre.decision.reason}) — agent skipped")
    return GuardedCall(
        verdict=verdict,
        request=request,
        meta={**meta, "policy_action": pre.decision.action.value,
              "policy_reason": pre.decision.reason, "final_verdict": "REJECT"},
        denied=True,
        started=started,
        spend_before=spend_before,
    )


def _case_snapshot(repo: Path, targets: dict[str, str | None],
                   pre_call_snapshot: dict[str, str | None]) -> dict[str, str | None] | None:
    """The case's rollback baseline over every file the engine could edit; ``None`` off git when the tree is over budget."""
    if _policy.is_git_worktree(repo):
        # Clean tracked files come back from the index; every path already modified or untracked
        # needs its own copy, or rollback resets it to the index or deletes it
        return {**pre_call_snapshot, **targets}
    tree = artifacts.snapshot_tree(repo)
    if tree is None:
        return None
    # a target that does not exist yet keeps its None entry: the fix may create it
    return artifacts.TreeSnapshot({**targets, **tree}, tree.present)


def _refuse_fix_mode(request: EngineRequest) -> EngineRequest:
    """*request* in report-only mode: an edit the harness cannot snapshot it cannot roll back."""
    if request.mode != "fix":
        return request
    warn_once(
        _WARNED_TREE_BUDGET, f"tree-budget:{request.repo}",
        "  [remediate] REFUSING fix mode: the target is not a git repository and holds more than "
        f"{artifacts.TREE_SNAPSHOT_MAX_FILES} files or "
        f"{artifacts.TREE_SNAPSHOT_MAX_BYTES // (1024 * 1024)} MiB, so its files cannot be "
        "snapshotted before the edit, and an edit to one of them could be neither detected nor "
        "reverted. Running report-only instead — scan a git checkout or a smaller --repo "
        "subdirectory to enable fix mode.")
    return replace(request, mode="report-only")


def _symlink_safe_mode(repo: Path, mode: str) -> str:
    """*mode*, downgraded to report-only when *repo* has escaping symlinks or could not be fully checked."""
    if mode != "fix":
        return mode
    scan = _policy.scan_symlinks(repo)
    if scan.escapes:
        warn_once(
            _WARNED_SYMLINK_ESCAPE, "fix-symlink-escape",
            "  [remediate] REFUSING fix mode: the repository contains "
            f"{len(scan.escapes)} symlink(s) resolving outside the checkout "
            f"({_policy.describe_escapes(scan.escapes)}). A write through such a link lands on "
            "the host and is invisible to the post-gate's git-status proof, so it could be "
            "neither detected nor reverted. Running report-only instead — remove "
            "the link(s) or scan a clean copy to enable fix mode.")
        return "report-only"
    if scan.incomplete:
        warn_once(
            _WARNED_SYMLINK_ESCAPE, "fix-symlink-unchecked",
            "  [remediate] REFUSING fix mode: the check for symlinks resolving outside the "
            f"checkout did not finish ({scan.incomplete}), so a link it did not reach could "
            "carry a write onto the host. Running report-only instead — pass a smaller "
            "--repo subdirectory, or fix the unreadable path, to enable fix mode.")
        return "report-only"
    return mode


def _snapshot_targets(request: EngineRequest) -> list[str]:
    """Return files needed to prove and, when necessary, revert S10 edits."""
    targets = [request.target.file] if request.target.file else []
    # Workflow refs are judged PRE-EDIT; every workflow needs a rollback baseline even if omitted
    targets.extend(_policy.workflow_snapshot_paths(request.repo))
    if not request.enforce:
        return targets
    gate = getattr(request.policy_ctx, "gate", None)
    patterns = ([*getattr(gate, "forbid_patch_paths", []),
                 *getattr(gate, "deny_paths", [])] if gate else [])
    return list(dict.fromkeys(
        [*targets, *_policy.worktree_forbidden_matches(request.repo, patterns)]))


def _call_engine(fn: Callable[..., Any], request: EngineRequest, pre: Any) -> Any:
    """Invoke the engine seam, passing the policy context only on the enforced path."""
    if pre is not None:
        return fn(request.target, request.cfg, request.repo, request.mode,
                  request.verbose, pre=pre, ctx=request.policy_ctx)
    return fn(request.target, request.cfg, request.repo, request.mode, request.verbose)


def _provenance(request: EngineRequest, *, denied: bool = False,
                started: datetime | None = None,
                spend_before: Spend = Spend()) -> Provenance:
    """Stamp who produced this attempt; ``engine_version`` is load-bearing since it's hashed into the resume checkpoint key."""
    from vvaharness import __version__

    # Denied = refused before any token was spent, so naming a model would assert a call that never happened.
    model, backend = ("", "") if denied else engine_model(request.cfg)
    if denied:
        usd, turns, prompt_tokens, completion_tokens, total_tokens = 0.0, 0, 0, 0, 0
    else:
        usd, turns, prompt_tokens, completion_tokens, total_tokens = reported_between(
            spend_before, TOKENS.spend())
    return Provenance(engine=ENGINE_ID, engine_version=__version__,
                      model=model, backend=backend, started=started,
                      ended=datetime.now(UTC) if started else None,
                      usd=usd, turns=turns,
                      prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
                      total_tokens=total_tokens)


def engine_model(cfg) -> tuple[str, str]:
    """Resolve (model id, backend) for the remediate role; public because ``runner.step_key_of`` hashes the same pair into the resume key."""
    from vvaharness.backends.llm.registry import resolve as resolve_model

    try:
        mid, via, _ = resolve_model(cfg.models.remediate)
    except Exception:  # noqa: BLE001 — provenance is attribution, never a hard failure
        return "", ""
    # Registry-qualified: bare "cli" is a subprocess here and an in-process SDK in validation.
    return str(mid), f"{LLM_REGISTRY}:{via}"
