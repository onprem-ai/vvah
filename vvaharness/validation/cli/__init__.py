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

"""The validation CLI entry point for ``vvaharness validate``."""

from __future__ import annotations

import shutil
import sys
import tempfile
from collections.abc import MutableMapping
from pathlib import Path
from typing import NamedTuple

import yaml
from pydantic import ValidationError

from vvaharness.config import ConfigPolicyError, is_network_path
from vvaharness.orchestrator import _containing_boundary, _default_config, trusted_config
from vvaharness.orchestrator.checkpoints import adopt_run_instance, run_id_for
from vvaharness.orchestrator.store import StateIntegrityError
from vvaharness.util import console
from vvaharness.validation.cli._model import (
    ModelEnvResult,
    _apply_model_env,
    _check_persona_vendors,
)
from vvaharness.validation.cli._parser import _build_parser
from vvaharness.validation.cli._run import Selection, ValidationRunResult, run_validation
from vvaharness.validation.cli.args import ValidateArgs
from vvaharness.validation.config import Config, load_config
from vvaharness.validation.config.overrides import ValidateOverrides
from vvaharness.validation.hints import use_hints_dir
from vvaharness.validation.ingest.errors import IngestError
from vvaharness.validation.session.errors import ValidationSessionError

#: Prefix for the default ephemeral workspace, matching case_api.validate_case's own tempdir.
_WORKSPACE_PREFIX = "vvah-validate-"

# Failures we can describe cleanly to the operator (no raw traceback).
_KNOWN_ERRORS = (
    IngestError,
    ValidationSessionError,
    ValidationError,
    # A planted run/instance id in the container-writable state store: a refusal, not a bug.
    StateIntegrityError,
    FileNotFoundError,
    OSError,
    yaml.YAMLError,
)


def _resolve_selection(args: ValidateArgs, config: Config) -> Selection:
    """Resolve what to validate: --finding ids win, then --all uncapped, else top-N by CVSS."""
    if args.findings:
        return Selection(case_ids=list(args.findings), resume=args.resume)
    if args.every_validatable:
        return Selection(resume=args.resume)
    cap = args.max_findings if args.max_findings is not None else config.max_findings
    return Selection(max_findings=cap, resume=args.resume)


def _resolve_config_path(args: ValidateArgs) -> str:
    """Return the config path: given --config, else the packaged default (printed, not silent)."""
    if args.config:
        return str(args.config)
    default = str(_default_config())
    console.write(f"validate: no --config given; using default profile {default}")
    return default


def _is_nonempty_dir(path: Path) -> bool:
    """True when *path* is an existing directory that already contains entries."""
    return path.is_dir() and any(path.iterdir())


def _network_path_error(args: ValidateArgs) -> str | None:
    """Operator error when --workspace or --repo is a network/UNC path, else None."""
    for flag, path in (("--workspace", args.workspace), ("--repo", args.repo)):
        if path is not None and is_network_path(path):
            return (
                f"validate: {flag} {path!r} is a network/UNC path; "
                f"refusing (reading it could leak credentials over SMB)"
            )
    return None


def _workspace_inside_repo_error(args: ValidateArgs) -> str | None:
    """Operator error when --workspace resolves inside --repo, else None.

    Claude Code's ancestor-directory settings walk would otherwise load the target's own
    CLAUDE.md as privileged instructions for the S11 judge.
    """
    if args.workspace is None:
        return None
    if _containing_boundary(args.workspace, args.repo) is None:
        return None
    return (
        f"validate: --workspace {args.workspace} is inside --repo {args.repo}; "
        "Claude Code's ancestor-directory settings walk would then load the target's "
        "own CLAUDE.md as privileged instructions. Pass a path outside the repository."
    )


def _nonempty_workspace_error(args: ValidateArgs) -> str | None:
    """Operator error when --workspace is a pre-existing non-empty directory, else None."""
    if args.workspace is None or not _is_nonempty_dir(args.workspace):
        return None
    return (
        f"validate: --workspace {args.workspace} is not empty; it is treated as "
        f"ephemeral and removed on completion. Pass a new or empty path."
    )


def _check_path_guards(args: ValidateArgs) -> str | None:
    """Return an operator error if a path arg is invalid: network, inside --repo, or non-empty."""
    return (
        _network_path_error(args)
        or _workspace_inside_repo_error(args)
        or _nonempty_workspace_error(args)
    )


def _trusted_model_env(args: ValidateArgs) -> ModelEnvResult:
    """Apply the --config trust gate, then resolve the validate model from that profile."""
    try:
        cfg_path = trusted_config(_resolve_config_path(args), args.repo,
                                  explicit=args.config is not None)
    except ConfigPolicyError as e:
        console.write(f"validate: {e}")
        return ModelEnvResult(2, ValidateOverrides())
    # Per-CWE hints steer the whole panel, so they come from the trusted profile's directory
    # (which the gate mounts), never cwd — inside a sandbox that is the scanned target.
    use_hints_dir(Path(cfg_path).resolve().parent)
    return _apply_model_env(cfg_path)


class _WorkspacePlan(NamedTuple):
    """Resolved staging root for one validation run, or a refusal to report instead."""

    workspace_root: Path
    owns_workspace: bool
    error: str | None


def _resolve_workspace_plan(args: ValidateArgs, repo: Path) -> _WorkspacePlan:
    """Resolve the staging root: the operator's --workspace, or a fresh temp dir.

    Outside *repo* — never <repo>/security-remediation/validation. Inside the
    repo, Claude Code's ancestor-directory settings walk would load the target's own
    CLAUDE.md as privileged instructions for the S11 judge.
    """
    if args.workspace is not None:
        return _WorkspacePlan(args.workspace.resolve(), owns_workspace=False, error=None)
    workspace_root = Path(tempfile.mkdtemp(prefix=_WORKSPACE_PREFIX)).resolve()
    if _containing_boundary(workspace_root, repo) is None:
        return _WorkspacePlan(workspace_root, owns_workspace=True, error=None)
    # Defensive: only reachable via a TMPDIR pointed inside --repo; _check_path_guards
    # already refused an explicit --workspace inside the repo.
    shutil.rmtree(workspace_root, ignore_errors=True)
    error = (
        f"validate: the default workspace {workspace_root} resolved inside --repo "
        f"{repo} (check $TMPDIR); Claude Code's ancestor-directory settings walk "
        "would then load the target's own CLAUDE.md. Pass --workspace pointing "
        "outside the repository."
    )
    return _WorkspacePlan(workspace_root, owns_workspace=True, error=error)


def _preflight(args: ValidateArgs) -> tuple[int, ValidateOverrides]:
    """Resolve the model env, then the persona/path refusals; rc=0 only when all pass.

    Both refusals run before load_config, so nothing is staged and nothing spent.
    """
    rc, overrides = _trusted_model_env(args)
    if rc != 0:
        return rc, overrides
    for code, err in ((2, _check_persona_vendors(overrides)), (1, _check_path_guards(args))):
        if err:
            console.write(err)
            return code, overrides
    return 0, overrides


def _run_validation_cleaning_up(
    *, repo: Path, args: ValidateArgs, config: Config, plan: _WorkspacePlan,
) -> ValidationRunResult:
    """Run validation, then remove the staging root iff we created it ourselves.

    run_validation's own cleanup is skipped on its early-return paths (ingest error,
    nothing to validate); when we own the default tempdir, remove it here so it never
    leaks under the OS temp root, on every path including an exception.
    """
    try:
        return run_validation(
            repo=repo,
            selection=_resolve_selection(args, config),
            workspace_root=plan.workspace_root,
            config=config,
            report_md=args.scan_report,
        )
    finally:
        if plan.owns_workspace:
            shutil.rmtree(plan.workspace_root, ignore_errors=True)


def _dispatch(
    argv: list[str] | None,
    *,
    progress: MutableMapping[str, int] | None = None,
) -> int:
    """Parse args, resolve model, build config, and run validation; return exit code."""
    args = ValidateArgs.of(_build_parser().parse_args(argv))
    rc, overrides = _preflight(args)
    if rc != 0:
        return rc
    config = load_config(overrides=overrides)
    # Resolve to absolute so the Write gate and report reader agree on one path.
    repo: Path = args.repo.resolve()
    # Standalone: adopt the instance this repo's checkpoints belong to before
    # run_validation reads or prunes them. A no-op under an in-scan S11.
    adopt_run_instance(run_id_for(repo))
    plan = _resolve_workspace_plan(args, repo)
    if plan.error:
        console.write(plan.error)
        return 1
    result = _run_validation_cleaning_up(repo=repo, args=args, config=config, plan=plan)
    if progress is not None:
        _record_progress(result, progress)
    # Progress sink lets the in-process scan wrapper avoid rereading stale case artifacts
    return result.exit_code


def _record_progress(
    result: ValidationRunResult,
    progress: MutableMapping[str, int],
) -> None:
    """Copy exact validation-result counts into the scan's progress sink."""
    from vvaharness.models import CaseState
    from vvaharness.models.derive import verdict_state

    passed = sum(
        verdict_state(verdict) is CaseState.VALIDATED
        for verdict in result.verdicts
    )
    # Anything short of a VALIDATED state counts as failed, so validated == passed + failed.
    validated = result.metadata.total_findings
    progress.update(
        validated=validated,
        passed=passed,
        failed=validated - passed,
    )


def main(
    argv: list[str] | None = None,
    *,
    progress: MutableMapping[str, int] | None = None,
) -> int:
    """CLI boundary: dispatch, turning any failure into a clean message and non-zero exit."""
    try:
        return (_dispatch(argv, progress=progress)
                if progress is not None else _dispatch(argv))
    except _KNOWN_ERRORS as e:
        console.write(f"validate: {e}")
        return 1
    except Exception as e:  # CLI boundary must not surface a bare traceback
        console.write(f"validate: unexpected error ({type(e).__name__}): {e}")
        return 1


if __name__ == "__main__":
    # Routed through the top-level CLI rather than calling `main` here, because containment is
    # decided there: `vvaharness.cli.main` is the one place `sandbox.maybe_contain` runs, and
    # entering validation directly would run it on the host even under a containing profile.
    from vvaharness.cli import main as _harness_main

    raise SystemExit(_harness_main(["validate", *sys.argv[1:]]))
