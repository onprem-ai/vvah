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

"""Core validation execution: run_validation() and _validate_one()."""

from __future__ import annotations

import asyncio
import json
import shutil
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple

from pydantic import ValidationError

from vvaharness.models import (
    HARNESS_REGISTRY,
    Attempt,
    Decision,
    Provenance,
    ScoringPolicy,
    Verdict,
    is_already_closed_claim,
    is_no_change_claim,
)
from vvaharness.orchestrator.artifacts import UnsafeArtifactDir
from vvaharness.orchestrator.checkpoints import (
    VALIDATE_PREFIX,
    prune_stale_steps,
    step_key_for,
    warn_other_engine_results,
)
from vvaharness.report.redact import redact
from vvaharness.util import console
from vvaharness.util.tokens import TOKENS, Spend, reported_between
from vvaharness.validation.cli._patterns import _UNSAFE
from vvaharness.validation.config import Config
from vvaharness.validation.constants.artifacts import (
    CMD_PREVIEW_LEN,
    SESSION_LOG_FILENAME,
    VALIDATABLE_STATES,
    VALIDATE_ALIAS_S11,
    VALIDATION_SESSION_LOG_PREFIX,
)
from vvaharness.validation.constants.paths import FIX_VALIDATION
from vvaharness.validation.constants.scoring import FIX_POLICY
from vvaharness.validation.execution.pipeline import execute_plan
from vvaharness.validation.ingest.case_loader import (
    LoadedCase,
    all_case_ids,
    discover_cases,
    load_case,
    select_cases,
)
from vvaharness.validation.ingest.errors import IngestError
from vvaharness.validation.ingest.manifest_builder import build_manifest
from vvaharness.validation.ingest.workspace import assert_remediation_applied, stage_workspace
from vvaharness.validation.io.case_writeback import build_verdict, write_back_verdict
from vvaharness.validation.io.result_collector import CollectedFinding
from vvaharness.validation.models import RunMetadata, ValidationResult, unverifiable_row
from vvaharness.validation.models.plans import FixValidationPlan
from vvaharness.validation.report import augment_reports
from vvaharness.validation.report.models import ValidatedFinding
from vvaharness.validation.session.setup import validation_log_dir

__all__ = ["VALIDATION_ENGINE_ID", "Selection", "ValidationRunResult", "run_validation"]

#: Engine identity stamped on every verdict; mirrors plugin_runner.ENGINE_ID.
VALIDATION_ENGINE_ID = "vvaharness.validation"


class SessionLogPaths(NamedTuple):
    """The persona session logs to read, in panel order, and where their redacted copy goes."""

    sources: tuple[tuple[str, Path], ...]
    destination: Path


class ValidatedCase(NamedTuple):
    """One case that was run to completion, with its verdict and render row."""

    loaded: LoadedCase
    verdict: Verdict
    row: ValidationResult
    session_failed: bool


class ValidationRunResult(NamedTuple):
    """What one validation run produced: verdicts, exit code, and run metadata."""

    exit_code: int
    verdicts: tuple[Verdict, ...]
    metadata: RunMetadata


def _safe(case_id: str) -> str:
    """Return a filesystem-safe version of a case id (max 80 chars)."""
    return _UNSAFE.sub("_", case_id)[:CMD_PREVIEW_LEN]


def _engine_identity(config: Config) -> tuple[str, str]:
    """Resolve (model id, registry-qualified backend) for the validate role."""
    return str(config.agent.model), f"{HARNESS_REGISTRY}:{config.agent.via}"


def _step_key(case_id: str, *, model: str, backend: str) -> str:
    """Resume-checkpoint step for a case, keyed on the full case id to avoid collisions."""
    from vvaharness import __version__
    return step_key_for(VALIDATE_PREFIX, engine_id=VALIDATION_ENGINE_ID,
                        engine_version=__version__, case_id=case_id,
                        model=model, backend=backend)


def _session_log_dest(workspace: Path, loaded: LoadedCase) -> SessionLogPaths | None:
    """Resolve each persona's session log and the destination, or None when none was written."""
    log_dir = validation_log_dir(workspace)
    sources = tuple(
        (name, path) for name in FIX_VALIDATION.agent_names
        if (path := log_dir / name / SESSION_LOG_FILENAME).exists())
    if not sources:
        return None
    fname = f"{VALIDATION_SESSION_LOG_PREFIX}{_safe(loaded.case_id)}.jsonl"
    return SessionLogPaths(sources, loaded.path.parent / fname)


def _with_newline(text: str) -> str:
    """*text* ending in a newline, so the next appended JSON line starts on its own line."""
    return text if not text or text.endswith("\n") else text + "\n"


def _persist_session_log(workspace: Path, loaded: LoadedCase) -> Path | None:
    """Persist the redacted session transcript next to the case file; best-effort."""
    resolved = _session_log_dest(workspace, loaded)
    if resolved is None:
        return None
    sources, dest = resolved
    try:
        # One JSONL transcript per case: a marker line, then that persona's session log.
        parts = [
            json.dumps({"kind": "persona_session", "persona": name}) + "\n"
            + _with_newline(src.read_text(encoding="utf-8", errors="replace"))
            for name, src in sources
        ]
        dest.write_text(redact("".join(parts)), encoding="utf-8")
    except (OSError, ValueError):
        dest.unlink(missing_ok=True)
        return None
    return dest


def _print_result(row: ValidationResult) -> None:
    """Print a one-line verdict summary for a completed validation."""
    # console.write redacts and strips controls: the justification is model text from scanned code
    console.write(f"[{row.tracking_id}] verdict={row.reason_for_decision} "
                  f"score={row.fix_confidence}", err=False)
    if row.justification:
        console.write(f"    justification: {row.justification}", err=False)


def _run_plan(loaded: LoadedCase, run: ValidationRun, workspace: Path) -> ValidatedCase:
    """Stage, validate and write back one case, returning its verdict and timed row."""
    started = datetime.now(UTC)
    spend_before = TOKENS.spend()
    session_id = uuid.uuid4().hex
    latest = loaded.case.attempts[-1]
    stage_workspace(run.repo, workspace, latest.remediation.diff)
    plan = FixValidationPlan(
        case_id=loaded.case_id,
        session_id=session_id,
        manifest=build_manifest(loaded.case, session_id=session_id),
        workspace_dir=workspace,
        output_dir=workspace,
        provenance=run.provenance,
        policy=run.policy,
    )
    outcome = asyncio.run(
        execute_plan(
            plan, run.config, post_results=False, meta=RunMetadata(total_findings=1)
        )
    )
    collected: CollectedFinding = outcome.findings[0]
    verdict = build_verdict(
        loaded.case,
        workspace,
        provenance=_measured(run.provenance, started, spend_before),
        policy=run.policy,
        session_failed=outcome.session_failed,
    )
    _record(loaded, verdict, workspace)
    return ValidatedCase(loaded, verdict, collected.row, outcome.session_failed)


def _measured(base: Provenance, started: datetime, spend_before: Spend) -> Provenance:
    """*base* with this case's session window and spend closed on (safe: cases run sequentially)."""
    usd, turns, prompt_tokens, completion_tokens, total_tokens = reported_between(
        spend_before, TOKENS.spend())
    return base.model_copy(update={"started": started, "ended": datetime.now(UTC),
                                   "usd": usd, "turns": turns,
                                   "prompt_tokens": prompt_tokens,
                                   "completion_tokens": completion_tokens,
                                   "total_tokens": total_tokens})


def _record(loaded: LoadedCase, verdict: Verdict, workspace: Path) -> None:
    """Persist the session log and the verdict, reporting both on stderr."""
    record = _persist_session_log(workspace, loaded)
    if record is not None:
        console.write(f"  [{VALIDATE_ALIAS_S11}] session log → {record}")
    judged = write_back_verdict(loaded.case, verdict, loaded.path)
    if judged is not None:
        console.write(
            f"  [{VALIDATE_ALIAS_S11}] case updated → {loaded.case_id}: "
            f"state={judged.state.value}"
        )


#: Carried on the verdict _and_ the row, so a no-change case is tellable from a genuine
#: session failure (same text) and from a real review (never this text). Scoped to the
#: declined/NOT_APPLICABLE claim only -- ALREADY_RESOLVED never reaches this path, see
#: the ``is_already_closed_claim`` branch in ``_validate_one`` below.
_NO_CHANGE_REASON = (
    "S11 does not independently re-review a declined (no_action/not_applicable) "
    "disposition -- there is no patch to validate; the engine's own claim is carried "
    "forward, unverified, as an open finding"
)


def _unsupported_no_change(loaded: LoadedCase, run: ValidationRun) -> ValidatedCase:
    """Persist an explicit INCONCLUSIVE verdict for a declined claim S11 cannot review."""
    # Selection (``_is_validatable``) promises a review route for NOT_APPLICABLE; this is
    # that route. It never earns fix credit (INCONCLUSIVE, no disposition set — not a
    # FIXED/DECLINED close) and never calls the model, but it DOES write a verdict back, so
    # the case is never silently dropped from the attempted-work count.
    console.write(f"  [{VALIDATE_ALIAS_S11}] {loaded.case_id}: no-change disposition — "
                  "not independently reviewable by S11; recording INCONCLUSIVE")
    now = datetime.now(UTC)
    verdict = Verdict(
        decision=Decision.INCONCLUSIVE,
        rationale=_NO_CHANGE_REASON,
        score=None,
        recommendations=(f"Manual review required: {_NO_CHANGE_REASON}",),
        produced_by=run.provenance.model_copy(update={"started": now, "ended": now}),
    )
    _record(loaded, verdict, run.workspace_root / _safe(loaded.case_id))
    row = unverifiable_row(
        tracking_id=loaded.case_id, title=loaded.case.finding.title, reason=_NO_CHANGE_REASON
    )
    return ValidatedCase(loaded, verdict, row, session_failed=True)


def _validate_one(loaded: LoadedCase, run: ValidationRun) -> ValidatedCase | None:
    """Validate one case, or None when the pre-flight gate refuses it."""
    if not loaded.case.attempts:
        console.write(f"refusing {loaded.case_id}: no remediation attempt to validate")
        return None
    return _validate_attempted_case(loaded, loaded.case.attempts[-1], run)


def _validate_attempted_case(
    loaded: LoadedCase, latest: Attempt, run: ValidationRun
) -> ValidatedCase | None:
    """Route a case with at least one attempt: skip, declined-review, or real patch."""
    # Defense in depth: selection already excludes this, but a verdict here would
    # silently un-complete a case S10 closed (see is_already_closed_claim).
    if is_already_closed_claim(latest.remediation):
        console.write(f"  [{VALIDATE_ALIAS_S11}] {loaded.case_id}: already_resolved — "
                      "S10 already closed this case; skipping S11 so it is not downgraded "
                      "out of the completed set")
        return None
    if is_no_change_claim(latest.remediation):
        return _unsupported_no_change(loaded, run)
    return _validate_applied_patch(loaded, latest, run)


def _validate_applied_patch(
    loaded: LoadedCase, latest: Attempt, run: ValidationRun
) -> ValidatedCase | None:
    """Stage and review a genuine applied-patch attempt; None when the evidence gate refuses it."""
    workspace = run.workspace_root / _safe(loaded.case_id)
    try:
        assert_remediation_applied(run.repo, latest.remediation.files_touched)
    except IngestError as exc:
        console.write(f"refusing {loaded.case_id}: {exc}")
        return None
    try:
        return _run_plan(loaded, run, workspace)
    finally:
        shutil.rmtree(workspace, ignore_errors=True)
        # The live log sits outside workspace (validation_log_dir), so workspace's own
        # removal above does not reach it; _record() has already persisted the redacted copy.
        shutil.rmtree(validation_log_dir(workspace), ignore_errors=True)


def _resume_hit(run: ValidationRun, step: str) -> ValidationResult | None:
    """Return the cached render row for a prior run of *step*, or None to re-run."""
    from vvaharness.orchestrator.checkpoints import load_ckpt
    return load_ckpt(run.workspace_root, run.scan_id, step)


def _process_case(loaded: LoadedCase, run: ValidationRun) -> ValidatedCase | None:
    """Validate (or resume) one case; checkpoint a fresh row. None on gate failure."""
    model, backend = _engine_identity(run.config)
    step = _step_key(loaded.case_id, model=model, backend=backend)
    if run.resume:
        cached = _resume_hit(run, step)
        # Reuse only when the cached row matches THIS case; else re-validate.
        if cached is not None and cached.tracking_id == loaded.case_id:
            console.write(
                f"  [{VALIDATE_ALIAS_S11}] resume: {loaded.case_id} already validated"
            )
            return _resumed(loaded, cached)
    validated = _validate_one(loaded, run)
    if validated is not None:
        from vvaharness.orchestrator.checkpoints import save_ckpt
        save_ckpt(run.workspace_root, run.scan_id, step, validated.row)
    return validated


def _resumed(loaded: LoadedCase, cached: ValidationResult) -> ValidatedCase:
    """Rebuild a ValidatedCase from a checkpointed row and the case's persisted verdict."""
    latest = loaded.case.attempts[-1] if loaded.case.attempts else None
    verdict = latest.verdict if latest is not None else None
    if verdict is None:
        return ValidatedCase(loaded, _no_verdict(), cached, session_failed=True)
    return ValidatedCase(loaded, verdict, cached, session_failed=False)


def _no_verdict() -> Verdict:
    """Verdict for a resume whose case file records none: unscored, engine-stamped but no model."""
    from vvaharness import __version__
    from vvaharness.models import Decision
    return Verdict(
        decision=Decision.INCONCLUSIVE,
        rationale="resumed from a checkpoint, but the case file records no verdict",
        score=None,
        produced_by=Provenance(engine=VALIDATION_ENGINE_ID, engine_version=__version__),
    )


def _run_cases(cases: list[LoadedCase], run: ValidationRun) -> tuple[int, list[ValidatedCase]]:
    """Run (or resume) validation per case; return the failure count and validated cases."""
    failures = 0
    validated: list[ValidatedCase] = []
    for loaded in cases:
        result = _process_case(loaded, run)
        if result is None:
            failures += 1  # refused before validation; _validate_one already explained why
            continue
        if result.session_failed:
            # A session/agent error — surface as FAILED, not a normal verdict.
            console.write(f"FAILED: {loaded.case_id} — {result.row.reason_for_decision}")
            failures += 1
        else:
            _print_result(result.row)
        validated.append(result)
    return failures, validated


@dataclass(frozen=True)
class Selection:
    """What to validate: explicit case ids, or the validatable set capped top-N by CVSS."""

    case_ids: list[str] | None = None
    max_findings: int | None = None
    resume: bool = False


@dataclass(frozen=True)
class ValidationRun:
    """Shared state of one validation run, threaded through the per-case loop."""

    repo: Path
    workspace_root: Path
    config: Config
    scan_id: str
    provenance: Provenance
    policy: ScoringPolicy
    resume: bool = False


def _cleanup_workspace(workspace_root: Path) -> None:
    """Remove the ephemeral staging tree; surface a genuine failure (e.g. permissions) as a WARN."""
    try:
        shutil.rmtree(workspace_root)
    except FileNotFoundError:
        pass
    except OSError as exc:
        console.write(
            f"  [{VALIDATE_ALIAS_S11}] WARN: could not remove workspace {workspace_root}: {exc}"
        )


def _any_owned(paths: list[Path], owned: set[tuple[str, Path]]) -> bool:
    """True if at least one of *paths* (``finding_case.json`` locations) matches *owned*."""
    for path in paths:
        try:
            case_id = load_case(path).case_id
        except (OSError, ValueError, ValidationError):
            continue
        if (case_id, path.parent.resolve()) in owned:
            return True
    return False


def _empty_selection_rc(repo: Path, *, owned: set[tuple[str, Path]] | None = None) -> int:
    """Exit code for an empty selection: 0 if all closed, 1 if none exist or none is this run's."""
    discovered = discover_cases(repo)
    if not discovered:
        valid = " / ".join(sorted(state.value for state in VALIDATABLE_STATES))
        console.write(
            f"validation cannot run: no findings in a validatable state ({valid}) under {repo}"
        )
        return 1
    if owned is not None and not _any_owned(discovered, owned):
        console.write(
            f"validation cannot run: no case under {repo} has an S10 record in this "
            "machine's state store (not written by this machine's remediation)"
        )
        return 1
    console.write(
        f"validation: nothing to validate — all findings under {repo} are already "
        "in a terminal state"
    )
    return 0


def _prune_orphans(repo: Path, scan_id: str) -> None:
    """Drop this repo's rows no case on disk claims (live set is every case, not ``--finding``)."""
    case_ids = all_case_ids(repo)
    if case_ids is None:
        return
    prune_stale_steps(scan_id, VALIDATE_PREFIX, case_ids)


def _provenance_for(config: Config) -> Provenance:
    """Stamp every verdict with what produced it; engine_version scopes the resume key."""
    from vvaharness import __version__
    model, backend = _engine_identity(config)
    return Provenance(
        engine=VALIDATION_ENGINE_ID,
        engine_version=__version__,
        model=model,
        backend=backend,
    )


def run_validation(
    *,
    repo: Path,
    selection: Selection,
    workspace_root: Path,
    config: Config,
    report_md: Path | None = None,
) -> ValidationRunResult:
    """Validate each validatable case in sequence; exit code is 0 when all succeeded."""
    meta = RunMetadata()
    # SQLite resume layer (lazy import keeps the validation package standalone-runnable).
    # Computed BEFORE select_cases so the owned-case provenance filter below can run: a
    # case the repo carries is only trusted when THIS scan_id's S10 wrote it (state store,
    # outside the repo) — see vvaharness.remediation_agent.provenance.owned_cases.
    from vvaharness.orchestrator.checkpoints import contained_repo_path, repo_id_for, scan_for
    from vvaharness.orchestrator.store import register_repo
    from vvaharness.remediation_agent.provenance import owned_cases
    # The host target, as scan records it, never the /workspace mount path
    register_repo(repo_id_for(repo), repo_root=contained_repo_path(str(repo.resolve())))
    scan_id = scan_for(repo)
    owned = owned_cases(scan_id, repo)
    try:
        cases = select_cases(repo, selection.case_ids, selection.max_findings, owned=owned)
    except (IngestError, UnsafeArtifactDir) as exc:
        console.write(f"ingest error: {exc}")
        meta.errors.append(str(exc))
        return ValidationRunResult(1, (), meta)
    if not cases:
        return ValidationRunResult(_empty_selection_rc(repo, owned=owned), (), meta)
    _prune_orphans(repo, scan_id)
    if selection.resume:
        model, backend = _engine_identity(config)
        warn_other_engine_results(
            scan_id, VALIDATE_PREFIX,
            {c.case_id: _step_key(c.case_id, model=model, backend=backend) for c in cases},
            what="case(s) have a validation verdict")
    run = ValidationRun(
        repo=repo,
        workspace_root=workspace_root,
        config=config,
        scan_id=scan_id,
        provenance=_provenance_for(config),
        policy=FIX_POLICY,
        resume=selection.resume,
    )
    failures, validated = _run_cases(cases, run)
    meta.total_findings = len(cases)
    meta.findings_processed = len(validated)
    meta.findings_failed = failures
    # best-effort: write results into the combined report
    augment_reports(
        repo,
        [ValidatedFinding(item.loaded.case.finding, item.row, item.session_failed)
         for item in validated],
        report_md,
    )
    # Remove the staging tree entirely; checkpoints live in SQLite, so this is safe for --resume.
    _cleanup_workspace(workspace_root)
    # A session failure outranks a verdict, so a broken run is never reported as clean
    from vvaharness.orchestrator.case_rollup import rc_for_verdicts
    verdicts = tuple(item.verdict for item in validated)
    return ValidationRunResult(
        exit_code=1 if failures else rc_for_verdicts(verdicts),
        verdicts=verdicts,
        metadata=meta,
    )
