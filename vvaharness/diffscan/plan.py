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

"""The DiffPlan: what a diff scan decided to scope, and why."""
# Built in two phases, mirroring where the information actually becomes
# available in ``scan.py``'s own call order (S0's walk runs before the live
# code-graph handle exists, so closure cannot widen scope until after S1):
#
# - ``prepare()`` runs pre-S0: git (changed/deleted/renamed files, change-class policy)
#   and the --diff-reference load. Nothing here needs the graph.
# - ``finalize()`` runs after ``build_graph``: the change-ratio gate against
#   the walked inventory, and code-graph closure.
#
# A ``DiffPlan`` with ``mode == "full"`` is not a failure state -- it is the
# correct, recorded outcome of a fallback trigger (change-class policy match, ratio
# gate, degenerate graph, missing reference, operator override, stale
# reference, truncated closure). Every trigger sets ``force_full_reason``;
# ``mode == "full"`` and ``force_full_reason is None`` happens only when no
# diff flag was given at all.
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, ValidationError, model_validator

from vvaharness.codegraph.handle import GraphHandle
from vvaharness.diffscan import gitscope
from vvaharness.diffscan.closure import closure_files
from vvaharness.diffscan.gitscope import ChangeSet, GitScopeError, Hunk
from vvaharness.diffscan.policy import DEFAULT_POLICY_PATH, any_force_full, load_policy
from vvaharness.diffscan.policy import policy_sha256 as _policy_sha256
from vvaharness.models import FinalReport
from vvaharness.scope import _DEFAULT_EXCLUDE_DIRS
from vvaharness.util import logs

log = logs.get_logger(__name__)

ForceFullReason = Literal[
    "dependency_manifest", "security_posture", "change_ratio", "graph_degenerate",
    "no_reference", "operator_override", "reference_stale", "closure_truncated",
    "policy_unavailable",
]


class DiffPlanError(ValueError):
    """A diff-scan input could not be resolved; the caller should exit 2."""


class ReferenceScan(BaseModel):
    """The prior scan a diff scan carries forward from."""
    path: str
    scan_id: str | None = None
    git_sha: str | None = None
    vvah_version: str | None = None


class DiffPlan(BaseModel):
    """One scan's diff-mode decision."""
    # Checkpointed as ``diff_plan`` so a ``--resume`` re-registers the same
    # scope rather than silently widening it.
    mode: Literal["diff", "full"] = "full"
    base_ref: str | None = None
    base_sha: str | None = None
    head_sha: str | None = None
    changed: list[str] = Field(default_factory=list)
    deleted: list[str] = Field(default_factory=list)
    renames: dict[str, str] = Field(default_factory=dict)
    closure: list[str] = Field(default_factory=list)
    closure_depth: int = 0
    scanned_ratio: float | None = None
    force_full_reason: ForceFullReason | None = None
    reference: ReferenceScan | None = None
    graph_degenerate: bool = False
    #: Per-file unified-diff hunks, computed against ``hunks_base_sha`` for every file
    #: in ``changed``. A file absent here (and absent
    #: from ``added``) means "unknown": binary, or the diff couldn't be
    #: computed -- reconcile.py must never guess a region for it.
    hunks: dict[str, list[Hunk]] = Field(default_factory=dict)
    #: ``hunks`` without the ones that only add, remove or edit blank or comment lines.
    #: Those cannot fix a weakness, so resolving a prior finding reads this; ``None``
    #: (a plan written before this field existed) falls back to ``hunks``.
    resolution_hunks: dict[str, list[Hunk]] | None = None
    #: Files in ``changed`` that didn't exist at ``hunks_base_sha`` at all -- the whole
    #: file is new, so every line in it is, by definition, a changed region.
    added: list[str] = Field(default_factory=list)
    #: The commit ``hunks`` was actually computed against -- the reference's own commit
    #: when one is present and reachable, else ``base_sha``. See ``finalize``'s docstring.
    hunks_base_sha: str | None = None
    #: The --diff-base the OPERATOR actually passed, before any widening.
    requested_base_sha: str | None = None
    #: Whether ``base_sha`` was widened back to the reference's own
    #: commit because --diff-base was newer than it.
    base_widened: bool = False
    #: sha256 of the --diff-reference file's bytes at prepare() time -- folded into
    #: ``identity`` so an in-place-overwritten reference is
    #: never mistaken for an unchanged one on --resume.
    reference_digest: str | None = None
    #: sha256 of the --diff-file patch's bytes at prepare() time. --diff-file mode has no
    #: base_sha to fingerprint it (``_resolve_change_set`` always returns ``base_sha=None``
    #: for it) -- without this, two --resume runs passing DIFFERENT patch files against the
    #: same HEAD/reference would hash identically in ``identity`` below, so a materially
    #: different --diff-file would never trip DIFF_SCAN_PLAN_STALE and a stale, wrong-scope
    #: plan would be silently reused. Always None in --diff-base mode.
    diff_file_digest: str | None = None
    #: The --diff-reference's age, in days (now - commit timestamp), when it has a
    #: ``git_sha`` -- fills ``DiffScanSummary.reference_scan_age_days`` for both the
    #: --diff-base AND --diff-file paths (``diff_scan.max_reference_age_days``).
    reference_scan_age_days: float | None = None
    #: A digest of every input that decides WHETHER this plan is still valid on --resume
    #: (base/head SHA, reference path+sha+digest, diff-file digest, force_full). Changing
    #: any of them must stop a --resume inheriting the earlier scan, exactly as a moved
    #: git HEAD does, never silently reuse a stale plan.
    identity: str = ""

    @property
    def scope(self) -> set[str]:
        """``changed UNION closure`` -- the set a diff scan actually examines."""
        return set(self.changed) | set(self.closure)


def _is_harness_output_path(rel: str) -> bool:
    """Whether *rel* sits under one of the repo walk's own excluded output dirs."""
    # Reuses ``scope/walk.py``'s own exclusion set (``checkpoints``,
    # ``security-scan``, ``security-remediation``, ``.vvaharness``, among others)
    # rather than duplicating it, so a scan-produced artifact changing between runs
    # never makes a cached ``--resume`` plan's ``identity`` look stale.
    parts = {p.lower() for p in Path(rel).parts}
    return bool(parts & _DEFAULT_EXCLUDE_DIRS)


def _change_set_material(change_set: ChangeSet) -> list[str]:
    """A sorted, deterministic rendering of *change_set* for :func:`_identity`."""
    # A ``--diff-base`` run against a dirty/untracked working tree has no commit
    # boundary of its own to fingerprint it the way ``base_sha`` does for a clean
    # one -- without this, editing an in-scope file (or deleting/renaming one) between
    # two ``--resume`` attempts would never be noticed. Harness output paths are
    # excluded (see :func:`_is_harness_output_path`) so the scan's OWN writes never
    # make this look different run to run.
    paths = {p for p in (*change_set.changed, *change_set.deleted)
             if not _is_harness_output_path(p)}
    renames = (f"{old}->{new}" for old, new in change_set.renames.items()
              if not _is_harness_output_path(old) and not _is_harness_output_path(new))
    return sorted(paths) + sorted(renames)


def _identity(base_sha: str | None, head_sha: str | None, reference_path: str | None,  # noqa: PLR0913, PLR0917
             reference_sha: str | None, reference_digest: str | None,
             force_full: bool, diff_file_digest: str | None = None,
             change_set: ChangeSet | None = None, limits: DiffScanLimits | None = None,
             policy_digest: str | None = None) -> str:
    material = [
        base_sha or "", head_sha or "", reference_path or "", reference_sha or "",
        reference_digest or "", "force_full" if force_full else "", diff_file_digest or "",
    ]
    if change_set is not None:
        material.extend(_change_set_material(change_set))
    if limits is not None:
        material.extend([str(limits.closure_depth), repr(limits.max_changed_ratio),
                         limits.threshold_action])
    material.append(policy_digest or "")
    return hashlib.sha256("\n".join(material).encode()).hexdigest()[:32]


def _diff_file_digest(path: str | Path) -> str | None:
    """sha256 of a ``--diff-file`` patch's bytes, or ``None`` when it can't be read."""
    # Mirrors ``_reference_digest`` -- same reasoning, same fail-soft shape (an unreadable
    # patch is caught properly, and loudly, by ``_resolve_change_set``'s own
    # ``Path(...).read_text`` a moment earlier; this helper only ever runs after that
    # already succeeded, so the ``OSError`` branch here is defensive, not a real path).
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


def _reference_digest(path: str | Path) -> str | None:
    """sha256 of *path*'s bytes, or ``None`` when it can't be read."""
    # Re-reads the file rather than threading a digest through
    # ``load_reference`` -- this isn't a hot path, and keeping the digest
    # computation independent of validation means a load failure there
    # doesn't need to also decide what the digest should be.
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


def load_reference(path: str | Path) -> FinalReport:
    """Load a ``--diff-reference`` findings.json from an explicit path."""
    # Not the standard ``<repo>/security-scan/`` location
    # ``read_findings_json`` reads -- a diff reference is any prior scan's
    # artifact, possibly from a different checkout.
    p = Path(path)
    try:
        return FinalReport.model_validate_json(p.read_text(encoding="utf-8"))
    except OSError as exc:
        raise DiffPlanError(f"--diff-reference {p} could not be read: {exc}") from exc
    except (ValidationError, ValueError) as exc:
        raise DiffPlanError(f"--diff-reference {p} is not a valid findings.json: {exc}") from exc


def _default_reference_candidate(repo: Path) -> Path:
    return repo / "security-scan" / "findings.json"


def _is_git_tracked(repo: Path, rel: Path) -> bool:
    """Whether *rel* (relative to *repo*) is tracked by git in *repo*."""
    try:
        out = gitscope._git(repo, "ls-files", "--error-unmatch", "--", str(rel), timeout=15)
    except Exception:
        return False
    return out.returncode == 0


def _resolve_diff_reference(repo: Path, diff_reference: str | None,  # noqa: PLR0911
                            diff_base: str | None, diff_file: str | None) -> Path | None:
    """The effective --diff-reference path, applying the untracked-default rule."""
    # A hostile repo could commit a crafted baseline at the default location,
    # so the default is only used when it is NOT git-tracked.
    if diff_reference:
        # Absolute, so the plan's identity, and a resume from another directory, name one file
        return Path(diff_reference).absolute()
    if not (diff_base or diff_file):
        return None
    candidate = _default_reference_candidate(repo)
    if not candidate.is_file():
        return None
    if _is_git_tracked(repo, Path("security-scan") / "findings.json"):
        log.warning("diff-scan: default --diff-reference candidate %s is git-tracked; "
                   "ignoring it -- pass --diff-reference explicitly to use it anyway",
                   candidate)
        return None
    return candidate


class _PreparedDiff(BaseModel):
    """``prepare()``'s output: everything resolvable before S0/build_graph."""
    # Carries only the reference's metadata (path, git_sha), not its full
    # findings -- the reconciler loads those itself, from ``reference.path``,
    # only once it actually needs them.
    requested: bool
    base_ref: str | None = None
    base_sha: str | None = None
    head_sha: str | None = None
    change_set: ChangeSet = Field(default_factory=ChangeSet)
    reference: ReferenceScan | None = None
    force_full_reason: ForceFullReason | None = None
    #: The --diff-base the operator actually passed, before any widening.
    requested_base_sha: str | None = None
    #: Whether base_sha was widened back to the reference's own commit.
    base_widened: bool = False
    #: Auto-filled below from ``reference.path`` -- never pass this explicitly.
    reference_digest: str | None = None
    #: The --diff-file path itself, carried through ONLY so ``_fill_computed_fields``
    #: below can hash its current bytes -- never read for scoping (``change_set`` already
    #: holds the parsed result from ``prepare()``'s own earlier read).
    diff_file: str | None = None
    #: Auto-filled below from ``diff_file`` -- never pass this explicitly. ``None`` in
    #: --diff-base mode, where ``base_sha`` itself already fingerprints the change set.
    diff_file_digest: str | None = None
    #: Mirrors ``DiffScanRequest.limits`` -- carried through ONLY so
    #: ``_fill_computed_fields`` can fold diff_scan.closure_depth/max_changed_ratio/
    #: threshold_action into ``identity`` below (changing any of them must
    #: invalidate a cached --resume plan the same way changing base_sha does). Never
    #: read for any scoping decision here -- ``finalize()`` takes its OWN ``limits``
    #: parameter for that.
    limits: DiffScanLimits | None = None
    #: Mirrors ``DiffScanRequest.policy_path`` -- carried through ONLY so
    #: ``_fill_computed_fields`` can fold the change-class policy file's own content into
    #: ``identity`` below, the same way ``reference_digest``/
    #: ``diff_file_digest`` already do for their own inputs.
    policy_path: Path | None = None
    #: The --diff-reference's age in days, computed by ``_resolve_change_set`` for
    #: BOTH --diff-base and --diff-file -- threaded straight into ``DiffPlan`` so
    #: ``reconcile.py`` can fill ``DiffScanSummary.reference_scan_age_days``.
    reference_scan_age_days: float | None = None
    #: Auto-filled below, from the SAME ``_identity()`` helper ``finalize()`` uses for
    #: ``DiffPlan.identity`` -- this is what ``scan.py``'s --resume staleness check
    #: compares a cached ``DiffPlan.identity`` against, so the two must hash identically
    #: shaped material.
    identity: str = ""

    model_config = {"arbitrary_types_allowed": True}

    @model_validator(mode="after")
    def _fill_computed_fields(self) -> _PreparedDiff:
        if self.reference is not None and self.reference_digest is None:
            self.reference_digest = _reference_digest(self.reference.path)
        if self.diff_file is not None and self.diff_file_digest is None:
            self.diff_file_digest = _diff_file_digest(self.diff_file)
        if not self.identity:
            policy_digest = _policy_sha256(self.policy_path or DEFAULT_POLICY_PATH)
            self.identity = _identity(
                self.base_sha, self.head_sha,
                self.reference.path if self.reference else None,
                self.reference.git_sha if self.reference else None,
                self.reference_digest,
                self.force_full_reason == "operator_override",
                self.diff_file_digest,
                self.change_set,
                self.limits,
                policy_digest)
        return self


@dataclass(frozen=True)
class DiffScanRequest:
    """The CLI-level diff-scan inputs ``prepare()`` resolves."""
    # Bundled so the function signature grows by field, not by parameter count.
    diff_base: str | None = None
    diff_file: str | None = None
    diff_reference: str | None = None
    force_full: bool = False
    require_reference: bool = False
    policy_path: Path | None = None
    #: diff_scan.* config limits, carried through ONLY so ``prepare()`` can fold them
    #: into ``_PreparedDiff.identity`` -- ``finalize()`` is passed its own
    #: ``limits`` for the actual ratio-gate/closure decisions; this copy never drives
    #: a scoping decision on its own.
    limits: DiffScanLimits | None = None
    #: diff_scan.max_reference_age_days -- a reference older than this (by commit
    #: timestamp) forces a full scan with ``force_full_reason="reference_stale"``,
    #: the same reason an unreachable/newer-than-HEAD reference already uses.
    #: ``None`` disables the check entirely.
    max_reference_age_days: int | None = None


@dataclass(frozen=True)
class _ResolvedChangeSet:
    base_sha: str | None
    head_sha: str
    change_set: ChangeSet | None = None
    force_full_reason: ForceFullReason | None = None
    #: The --diff-base the operator actually passed, before any widening below.
    requested_base_sha: str | None = None
    #: Whether base_sha below was widened to the reference's own commit.
    base_widened: bool = False
    #: The reference's age in days -- see ``_reference_age_days``.
    reference_age_days: float | None = None


def _reference_age_days(repo: Path, git_sha: str) -> float | None:
    """The age, in days, of *git_sha*'s own commit timestamp."""
    # ``None`` when it can't be read (e.g. a shallow clone missing the commit
    # object) -- the age check fails OPEN in that case, same as a missing
    # ``max_reference_age_days`` config value, never fail-closed to a surprise
    # full scan over a question that simply couldn't be answered.
    try:
        out = gitscope._git(repo, "show", "-s", "--format=%ct", git_sha, timeout=15)
        commit_ts = int(out.stdout.strip().splitlines()[0]) if out.returncode == 0 else None
    except (GitScopeError, ValueError, IndexError):
        return None
    return None if commit_ts is None else (time.time() - commit_ts) / 86400


def _reference_staleness_reason(request: DiffScanRequest, reference: ReferenceScan | None,
                                age_days: float | None) -> ForceFullReason | None:
    """``"reference_stale"`` when *age_days* exceeds ``request.max_reference_age_days``."""
    # ``None`` otherwise (no reference, no configured limit, or the age couldn't be
    # computed). Applied identically to --diff-base and --diff-file -- the age check
    # only needs ``reference.git_sha``, never a base commit of its own.
    if not (reference and reference.git_sha) or request.max_reference_age_days is None:
        return None
    if age_days is None or age_days <= request.max_reference_age_days:
        return None
    return "reference_stale"


def _resolve_change_set_from_file(repo: Path, request: DiffScanRequest, head_sha: str,
                                  stale_reason: ForceFullReason | None,
                                  age_days: float | None) -> _ResolvedChangeSet:
    """``--diff-file`` mode: parse the patch, unless *stale_reason* already decided it."""
    if stale_reason is not None:
        return _ResolvedChangeSet(base_sha=None, head_sha=head_sha,
                                  force_full_reason=stale_reason, reference_age_days=age_days)
    assert request.diff_file is not None  # noqa: S101 — only ever called when request.diff_file is set
    text = Path(request.diff_file).read_text(encoding="utf-8")
    change_set = gitscope.parse_patch(text, repo)
    # An empty scope here means EVERY file silently drops out of the diff scan --
    # unlike --diff-base (where a genuinely empty diff against a commit is a
    # legitimate "nothing changed"), a --diff-file patch that parsed to nothing is
    # almost always the patch itself being malformed, empty, or path-confined away
    # entirely, so it's treated as an error instead of a silent no-op scan.
    if not (change_set.changed or change_set.deleted or change_set.renames):
        raise GitScopeError(f"--diff-file {request.diff_file} produced no parseable changes")
    return _ResolvedChangeSet(base_sha=None, head_sha=head_sha, change_set=change_set,
                              reference_age_days=age_days)


def _resolve_change_set_from_base(repo: Path, request: DiffScanRequest, head_sha: str,  # noqa: PLR0911, PLR0913, PLR0917
                                  reference: ReferenceScan | None,
                                  stale_reason: ForceFullReason | None,
                                  age_days: float | None) -> _ResolvedChangeSet:
    """``--diff-base`` mode: the git-diffed change set, widened against *reference*."""
    base_sha = gitscope.resolve_commit(repo, request.diff_base)
    requested_base_sha = base_sha
    if stale_reason is not None:
        return _ResolvedChangeSet(base_sha=base_sha, head_sha=head_sha,
                                  force_full_reason=stale_reason,
                                  requested_base_sha=requested_base_sha,
                                  reference_age_days=age_days)
    # The effective base is the OLDER of --diff-base and the reference's own commit: a
    # file changed since the reference but not since --diff-base must still be in scope,
    # or carry-forward would wrongly treat it as unchanged. base_widened and
    # requested_base_sha below let scan.py and the report disclose the widening.
    if reference and reference.git_sha:
        if not gitscope.is_ancestor(repo, reference.git_sha, head_sha):
            return _ResolvedChangeSet(base_sha=base_sha, head_sha=head_sha,
                                      force_full_reason="reference_stale",
                                      requested_base_sha=requested_base_sha,
                                      reference_age_days=age_days)
        if not gitscope.is_ancestor(repo, base_sha, reference.git_sha):
            base_sha = reference.git_sha
            change_set = gitscope.changed_files(repo, base_sha)
            return _ResolvedChangeSet(base_sha=base_sha, head_sha=head_sha,
                                      change_set=change_set,
                                      requested_base_sha=requested_base_sha,
                                      base_widened=True, reference_age_days=age_days)
    change_set = gitscope.changed_files(repo, base_sha)
    return _ResolvedChangeSet(base_sha=base_sha, head_sha=head_sha, change_set=change_set,
                              requested_base_sha=requested_base_sha, reference_age_days=age_days)


def _resolve_change_set(repo: Path, request: DiffScanRequest,
                        reference: ReferenceScan | None) -> _ResolvedChangeSet:
    """The changed-file set and resolved SHAs."""
    # Or a ``force_full_reason`` when the reference turns out to be newer than
    # HEAD, or older than ``max_reference_age_days`` (both ``"reference_stale"``) --
    # computed once, here, before the --diff-file/--diff-base split so NEITHER path
    # skips it.
    head_sha = gitscope.resolve_commit(repo, "HEAD")
    age_days = (_reference_age_days(repo, reference.git_sha)
               if reference and reference.git_sha else None)
    stale_reason = _reference_staleness_reason(request, reference, age_days)
    if request.diff_file:
        return _resolve_change_set_from_file(repo, request, head_sha, stale_reason, age_days)
    return _resolve_change_set_from_base(repo, request, head_sha, reference, stale_reason,
                                         age_days)


def _load_reference(repo: Path, request: DiffScanRequest) -> ReferenceScan | None:
    reference_path = _resolve_diff_reference(
        repo, request.diff_reference, request.diff_base, request.diff_file)
    if reference_path is None:
        return None
    report = load_reference(reference_path)
    return ReferenceScan(path=str(reference_path), git_sha=report.git_sha)


def _change_class_force_full_reason(change_set: ChangeSet,
                          policy_path: Path | None) -> ForceFullReason | None:
    policy = load_policy(policy_path) if policy_path else load_policy()
    if policy is None:
        return "policy_unavailable"
    # Deletions and rename sources matter just as much as modifications here --
    # deleting a Dockerfile/security.yaml/lockfile, or renaming one away, must trip
    # the same dependency_manifest/security_posture glob rules a modification would.
    return any_force_full(
        [*change_set.changed, *change_set.deleted, *change_set.renames], policy)


def _missing_required_reference(  # noqa: PLR0913, PLR0917
        reference: ReferenceScan | None, request: DiffScanRequest,
        base_sha: str | None, head_sha: str | None,
        change_set: ChangeSet | None = None,
        resolved: _ResolvedChangeSet | None = None) -> _PreparedDiff | None:
    """``_PreparedDiff`` forcing a full scan when a reference was required but never resolved."""
    # ``None`` otherwise (the caller should keep going).
    if reference is not None or not request.require_reference:
        return None
    return _PreparedDiff(requested=True, base_ref=request.diff_base, base_sha=base_sha,
                         head_sha=head_sha, change_set=change_set or ChangeSet(),
                         reference=reference, force_full_reason="no_reference",
                         requested_base_sha=resolved.requested_base_sha if resolved else None,
                         base_widened=resolved.base_widened if resolved else False,
                         diff_file=request.diff_file, limits=request.limits,
                         policy_path=request.policy_path,
                         reference_scan_age_days=resolved.reference_age_days if resolved else None)


def _prepare_from_change_set(repo: Path, request: DiffScanRequest,
                             reference: ReferenceScan | None) -> _PreparedDiff:
    """``prepare()``'s path when a base ref or patch file gives it a changed-file set to derive."""
    # As opposed to a bare ``--diff-reference``, which has no base to derive one from.
    try:
        resolved = _resolve_change_set(repo, request, reference)
    except (GitScopeError, OSError, UnicodeDecodeError) as exc:
        raise DiffPlanError(f"diff-scan base could not be resolved: {exc}") from exc
    base_sha, head_sha = resolved.base_sha, resolved.head_sha
    if resolved.force_full_reason:
        return _PreparedDiff(requested=True, base_ref=request.diff_base, base_sha=base_sha,
                             head_sha=head_sha, reference=reference,
                             force_full_reason=resolved.force_full_reason,
                             requested_base_sha=resolved.requested_base_sha,
                             base_widened=resolved.base_widened, diff_file=request.diff_file,
                             limits=request.limits, policy_path=request.policy_path,
                             reference_scan_age_days=resolved.reference_age_days)
    change_set = resolved.change_set or ChangeSet()

    missing_ref = _missing_required_reference(reference, request, base_sha, head_sha, change_set,
                                               resolved)
    if missing_ref is not None:
        return missing_ref

    return _PreparedDiff(
        requested=True, base_ref=request.diff_base, base_sha=base_sha, head_sha=head_sha,
        change_set=change_set, reference=reference,
        force_full_reason=_change_class_force_full_reason(change_set, request.policy_path),
        requested_base_sha=resolved.requested_base_sha, base_widened=resolved.base_widened,
        diff_file=request.diff_file, limits=request.limits, policy_path=request.policy_path,
        reference_scan_age_days=resolved.reference_age_days)


def _prepare_force_full(repo: Path, request: DiffScanRequest) -> _PreparedDiff:
    """``prepare()``'s ``--force-full`` path."""
    # A --force-full scan keeps base_ref and the --diff-reference path, so the report
    # traces what the operator actually asked for. base_ref is always kept; the
    # reference is loaded too, but ONLY when --diff-reference was passed explicitly --
    # an implicit, auto-detected default candidate would be an odd thing to resolve
    # (and read) for a scan that is about to ignore it for scoping purposes anyway.
    reference: ReferenceScan | None = None
    if request.diff_reference:
        try:
            reference = _load_reference(repo, request)
        except DiffPlanError as exc:
            # --force-full is documented to win over every other diff flag -- an
            # unreadable --diff-reference must never abort the scan it's
            # supposed to be forcing through; the path is still recorded (with no
            # git_sha) so it stays visible in the report instead of vanishing.
            log.warning("diff-scan: --force-full could not load --diff-reference "
                       "%s (%s); continuing with the full scan anyway",
                       request.diff_reference, exc)
            reference = ReferenceScan(path=str(Path(request.diff_reference).absolute()))
    return _PreparedDiff(requested=True, base_ref=request.diff_base, reference=reference,
                         force_full_reason="operator_override",
                         limits=request.limits, policy_path=request.policy_path)


def prepare(repo: Path, request: DiffScanRequest) -> _PreparedDiff:  # noqa: PLR0911
    """Resolve everything a diff scan needs before S0 runs."""
    # Git refs, the changed-file set, change-class policy, and the --diff-reference
    # load. Raises :class:`DiffPlanError` on anything the operator must fix
    # (a bad ref, an unreadable reference) -- the caller maps that to exit 2.
    requested = bool(request.diff_base or request.diff_file or request.force_full
                    or request.diff_reference)
    if not requested:
        return _PreparedDiff(requested=False)
    if request.force_full:
        return _prepare_force_full(repo, request)

    reference = _load_reference(repo, request)
    if not (request.diff_base or request.diff_file):
        # --diff-reference alone, with no --diff-base/--diff-file to derive a changed-file
        # set from: fall back to the reference's OWN commit as the base (equivalent to
        # --diff-base=<reference.git_sha>) so this never degenerates into an empty scope
        # that silently drops every file. A reference with no recorded git_sha has no
        # commit to anchor that fallback to, so it's a hard error instead. The
        # require_reference fallback cannot apply here: --diff-reference was named, so
        # _load_reference returned it or raised.
        if reference is None or reference.git_sha is None:
            raise DiffPlanError(
                "--diff-reference without --diff-base/--diff-file requires a reference "
                "with a recorded git_sha")
        return _prepare_from_change_set(repo, replace(request, diff_base=reference.git_sha),
                                        reference)
    return _prepare_from_change_set(repo, request, reference)


@dataclass(frozen=True)
class DiffScanLimits:
    """The config-derived knobs ``finalize()`` applies (``diff_scan.*``)."""
    closure_depth: int = 2
    max_changed_ratio: float = 0.07
    threshold_action: Literal["full", "fail"] = "full"


def _ratio_gate(changed: list[str], walked_inventory: list[str],
               limits: DiffScanLimits) -> tuple[float | None, ForceFullReason | None]:
    """The scanned ratio and, when it exceeds the configured cap, the force-full reason."""
    # The numerator is ``changed ∩ walked_inventory`` -- a changed path outside the repo
    # walk's own inventory (non-source clutter) isn't real code churn and shouldn't count
    # toward it. ``changed`` itself is untouched by this; scope and the change-class policy check
    # still see every changed path.
    #
    # Raises :class:`DiffPlanError` immediately when ``threshold_action: fail``.
    in_inventory = len(set(changed) & set(walked_inventory)) if walked_inventory else 0
    scanned_ratio = (in_inventory / len(walked_inventory)) if walked_inventory else None
    if scanned_ratio is None or scanned_ratio <= limits.max_changed_ratio:
        return scanned_ratio, None
    if limits.threshold_action == "fail":
        raise DiffPlanError(
            f"diff scan: changed-file ratio {scanned_ratio:.1%} exceeds "
            f"diff_scan.max_changed_ratio ({limits.max_changed_ratio:.1%}); "
            f"threshold_action=fail refuses to silently run a full scan instead")
    return scanned_ratio, "change_ratio"


def _widen_closure(changed: list[str], limits: DiffScanLimits,
                   graph_handle: GraphHandle | None) -> tuple[list[str], ForceFullReason | None]:
    """The sorted closure files, and ``"closure_truncated"`` when the graph query hit a limit."""
    if graph_handle is None or limits.closure_depth <= 0:
        return [], None
    files, truncated = closure_files(graph_handle, changed, limits.closure_depth)
    return sorted(files), ("closure_truncated" if truncated else None)


def _hunks_basis(prepared: _PreparedDiff, repo: Path) -> str | None:
    """The commit a prior finding's lines actually refer to."""
    # The reference's own commit when one is present and reachable from HEAD,
    # else ``base_sha`` -- a widened ``base_sha`` already equals the
    # reference's commit in the common case (see ``_resolve_change_set``), but
    # this covers the case where it doesn't (--diff-base already older than
    # the reference, so no widening fired, yet prior lines still refer to the
    # reference's own, LATER commit).
    ref = prepared.reference
    if ref and ref.git_sha and prepared.head_sha:
        try:
            if gitscope.is_ancestor(repo, ref.git_sha, prepared.head_sha):
                return ref.git_sha
        except GitScopeError:
            pass
    return prepared.base_sha


#: ``(hunks, resolution_hunks, added, hunks_base_sha)``, see ``_compute_hunks``.
_HunkData = tuple[dict[str, list[Hunk]], dict[str, list[Hunk]], list[str], str | None]


def _compute_file_hunks(repo: Path, basis: str,  # noqa: PLR0911
                        rel: str) -> tuple[list[Hunk] | None, list[Hunk], bool]:
    """``(hunks, resolution_hunks, is_added)`` for one file. ``hunks=None`` means "unknown"."""
    try:
        hs, resolution = gitscope.hunks_with_resolution(repo, basis, rel)
    except GitScopeError:
        return None, [], False
    if hs:
        return hs, resolution, False
    # Empty: either the file has no blob at basis (a brand-new file, "added"), or a
    # binary/no-op diff -- git prints no hunk headers for a binary diff either, and
    # ``_HUNK_RE`` never matches its "Binary files ... differ" line.
    if gitscope._file_line_count(repo, basis, rel) is None:
        return [], [], True
    return None, [], False


def _compute_hunks_from_patch(prepared: _PreparedDiff,
                              changed: list[str]) -> _HunkData:
    """``--diff-file`` mode: ``parse_patch`` already collected these, no git call needed."""
    patch_hunks = prepared.change_set.hunks or {}
    patch_resolution = prepared.change_set.resolution_hunks or {}
    return ({f: patch_hunks[f] for f in changed if f in patch_hunks},
            {f: patch_resolution.get(f, []) for f in changed if f in patch_hunks}, [], None)


def _hunks_of(repo: Path, basis: str, rel: str,
              old: str | None) -> tuple[list[Hunk] | None, list[Hunk], bool]:
    """``_compute_file_hunks`` for *rel*, diffed from *old* when the file was renamed."""
    # A renamed file's new path has no history at the basis, so a plain diff reads it as added
    if old is None:
        return _compute_file_hunks(repo, basis, rel)
    try:
        return (*gitscope.rename_hunks_with_resolution(repo, basis, old, rel), False)
    except GitScopeError:
        return None, [], False


def _compute_hunks_from_git(prepared: _PreparedDiff, changed: list[str],
                            repo: Path) -> _HunkData:
    """The git-based path: a fresh ``gitscope.hunks`` call per file in *changed*."""
    basis = _hunks_basis(prepared, repo)
    if basis is None:
        return {}, {}, [], None
    old_of = {new: old for old, new in prepared.change_set.renames.items()}
    hunks_by_file: dict[str, list[Hunk]] = {}
    resolution_by_file: dict[str, list[Hunk]] = {}
    added: list[str] = []
    with gitscope.hardened_session():
        for rel in changed:
            hs, resolution, is_added = _hunks_of(repo, basis, rel, old_of.get(rel))
            if is_added:
                added.append(rel)
            elif hs is not None:
                hunks_by_file[rel] = hs
                resolution_by_file[rel] = resolution
    return hunks_by_file, resolution_by_file, sorted(added), basis


def _compute_hunks(prepared: _PreparedDiff, changed: list[str],
                   repo: Path | None) -> _HunkData:
    """``(hunks, resolution_hunks, added, hunks_base_sha)`` for every file in *changed*."""
    # ``--diff-file`` mode (``prepared.base_sha is None``) takes these from
    # ``ChangeSet.hunks``; otherwise computed fresh from *repo*, once the
    # final scope is settled.
    if prepared.base_sha is None:
        return _compute_hunks_from_patch(prepared, changed)
    if repo is None:
        return {}, {}, [], None
    return _compute_hunks_from_git(prepared, changed, repo)


def finalize(prepared: _PreparedDiff, *, walked_inventory: list[str],  # noqa: PLR0912, PLR0913
            limits: DiffScanLimits, graph_handle: GraphHandle | None, graph_degenerate: bool,
            repo: Path | None = None) -> DiffPlan:
    """Apply the ratio gate and code-graph closure, producing the final :class:`DiffPlan`."""
    # Closure is skipped, not attempted, when *graph_degenerate*. *repo* is
    # optional for backward compatibility with callers that only need the
    # scope decision (e.g. existing unit tests) -- when it's omitted, or the
    # final mode isn't "diff", ``hunks``/``added``/``hunks_base_sha`` stay
    # empty rather than raising, since the region data is an enhancement
    # on top of the scope decision, not a precondition for it.
    if not prepared.requested:
        return DiffPlan(mode="full")

    force_full_reason = prepared.force_full_reason
    if force_full_reason is None and graph_degenerate:
        force_full_reason = "graph_degenerate"

    changed = list(prepared.change_set.changed)
    scanned_ratio = None
    if force_full_reason is None:
        scanned_ratio, force_full_reason = _ratio_gate(changed, walked_inventory, limits)

    closure: list[str] = []
    if force_full_reason is None:
        closure, force_full_reason = _widen_closure(changed, limits, graph_handle)

    mode: Literal["diff", "full"] = "full" if force_full_reason else "diff"

    hunks_by_file: dict[str, list[Hunk]] = {}
    resolution_by_file: dict[str, list[Hunk]] = {}
    added: list[str] = []
    hunks_base_sha: str | None = None
    if mode == "diff":
        hunks_by_file, resolution_by_file, added, hunks_base_sha = _compute_hunks(
            prepared, changed, repo)

    # Reused verbatim, not recomputed: prepared.identity was already hashed from the
    # exact same material (base_sha, head_sha, reference path/sha/digest, and whether
    # force_full_reason == "operator_override" -- the only force_full_reason finalize()
    # itself can ever ADD, never remove, so that boolean can't have changed since
    # prepare() computed it). Recomputing here would be the same value by construction;
    # reusing it instead means the two can never silently drift apart.
    identity = prepared.identity

    return DiffPlan(
        mode=mode, base_ref=prepared.base_ref, base_sha=prepared.base_sha,
        head_sha=prepared.head_sha,
        changed=changed if mode == "diff" else [],
        deleted=prepared.change_set.deleted if mode == "diff" else [],
        renames=prepared.change_set.renames if mode == "diff" else {},
        closure=closure if mode == "diff" else [],
        closure_depth=limits.closure_depth,
        scanned_ratio=scanned_ratio,
        force_full_reason=force_full_reason,
        reference=prepared.reference,
        graph_degenerate=graph_degenerate,
        hunks=hunks_by_file,
        resolution_hunks=resolution_by_file or None,
        added=added,
        hunks_base_sha=hunks_base_sha,
        requested_base_sha=prepared.requested_base_sha,
        base_widened=prepared.base_widened,
        reference_digest=prepared.reference_digest,
        diff_file_digest=prepared.diff_file_digest,
        reference_scan_age_days=prepared.reference_scan_age_days,
        identity=identity,
    )
