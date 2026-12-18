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
from __future__ import annotations

from collections.abc import MutableMapping
from pathlib import Path

from vvaharness.backends.llm.registry import resolve as resolve_model
from vvaharness.models import FinalReport
from vvaharness.orchestrator.artifacts import UnsafeArtifactDir, artifact_dir
from vvaharness.util import console, logs
from vvaharness.util.events import Event

log = logs.get_logger(__name__)


def _run_remediation(report: FinalReport, repo: Path, cfg, ckpt_dir, scan_id,
                     *, resume: bool = False, top: int | None = None,
                     report_md: Path | None = None,
                     progress: MutableMapping[str, int] | None = None,
                     path_prefix: str | None = None,
                     actionable_findings: list | None = None) -> int:
    """Walk the verified findings one-by-one with the Remediation Agent, delegating to the same ``runner.process_targets`` the standalone ``vvaharness remediate`` command uses; *actionable_findings*, when given, is what gets selected from instead of ``report.findings``, so a diff scan's carried-forward findings are never handed to live remediation."""
    from vvaharness.remediation_agent import policy as _policy
    from vvaharness.remediation_agent.discovery import Layout
    from vvaharness.remediation_agent.options import RemediateOptions
    from vvaharness.remediation_agent.report_parser import REMEDIATION_DIR_NAME
    from vvaharness.remediation_agent.runner import process_targets
    from vvaharness.remediation_agent.select import (
        drop_non_main_channel,
        drop_policy_denied,
        resolve_top,
        select_top_logged,
    )
    from vvaharness.remediation_agent.target import RemediationTarget

    # Already validated by _remediate_preflight's artifact_dir check above this call.
    rem_dir = artifact_dir(repo, REMEDIATION_DIR_NAME)
    rem_dir.mkdir(exist_ok=True)

    # A batch scan prefixed every finding path with the module name; the target keeps the repo's own spelling
    module_prefix = f"{path_prefix}/" if path_prefix else ""

    def repo_file(rf) -> str:
        # The path the run-time pre-gate judges, so selection and the pre-gate cannot disagree
        target = RemediationTarget(finding=rf.finding, index=0, module_prefix=module_prefix)
        target.bind_repo(repo)
        return target.file

    # Top-N cap: the hardcoded default unless --top N overrides it ad-hoc.
    eff_top = resolve_top(top)
    candidates = actionable_findings if actionable_findings is not None else report.findings
    policy_ctx = _policy.build_context(cfg, repo)
    # Posture findings and findings the policy never lets S10 patch are filtered BEFORE the top-N
    # cap, so they cannot take an app defect's slot
    main_channel = drop_non_main_channel(candidates, log_prefix="[s10]")
    eligible = drop_policy_denied(main_channel, policy_ctx, log_prefix="[s10]",
                                  path_of=repo_file)
    if main_channel and not eligible:
        return 0
    selected = select_top_logged(
        eligible,
        eff_top,
        score_of=lambda rf: rf.finding.cvss_score,
        log_prefix="[s10]")
    findings = [rf.finding for rf in selected]

    # The cli, sdk and deepagents routes expose confined Edit/Write tools; via:openai remains
    # read-only on the legacy dispatcher.
    _, _remediate_via, _ = resolve_model(cfg.models.remediate)
    if _remediate_via in ("cli", "sdk", "deepagents"):
        console.mark("warn", f"[s10] FIX MODE — about to EDIT source files in {repo}; "
                     f"rerun with --stop-after s9 to scan without modifying the target")
    else:
        console.mark("warn",
                     f"[s10] {_remediate_via} backend cannot edit files (no Edit/Write "
                     f"tool); fix mode errors per finding — use report-only or "
                     f"via:cli/sdk/deepagents")
    console.write(f"  [s10] remediating {len(findings)} finding(s) via Remediation Agent; "
                  f"artefacts → {rem_dir}")

    # Thread the scan's ckpt_dir/scan_id through Layout so resume state is shared with the standalone command, and bind *report_md* so the combined report can't be redirected by a newest-wins glob.
    layout = Layout(rem_dir=rem_dir, ckpt_dir=ckpt_dir, scan_id=scan_id)
    opts = RemediateOptions(resume=resume, mode="fix")
    # This list is freshly built and ranked, so 1..N IS its display order (the standalone path keeps the report's own ordinals instead).
    targets = [RemediationTarget(finding=f, index=i, module_prefix=module_prefix)
               for i, f in enumerate(findings, start=1)]
    kwargs = {"progress": progress} if progress is not None else {}
    return process_targets(targets, layout=layout, cfg=cfg, repo_path=repo,
                           opts=opts, report=report_md, policy_ctx=policy_ctx, **kwargs)


def _run_validation(repo: Path, cfg, *, config_path: str, resume: bool = False,
                    report_md: Path | None = None,
                    progress: MutableMapping[str, int] | None = None) -> int:
    """Invoke the s11 validation package against the case records s10 left under security-remediation/, returning its exit code rather than discarding it."""
    from vvaharness.pipeline.stages.s11_validate import run as s11_run
    kwargs = {"progress": progress} if progress is not None else {}
    rc = s11_run(repo, cfg=cfg, config_path=config_path, resume=resume,
                 report_md=report_md, **kwargs)
    if rc != 0:
        log.warning(Event.VALIDATION_NONZERO_EXIT, exit_code=rc)
    return rc


def _progress_detail(progress: MutableMapping[str, int], *fields: str) -> str:
    """Format stable key/value counters for a stage-done progress record."""
    return " ".join(f"{field}={progress.get(field, 0)}" for field in fields)


def _no_egress_cause(detail: str, via: str) -> str:
    """*detail*, naming `sandbox.egress: none` when that is why no credential is set."""
    # A missing `claude` binary (via:cli) is not something `none` drops, as in preflight
    from vvaharness.backends.sandbox.models import (  # lazy
        NO_EGRESS_MODEL_CAUSE,
        contained_without_egress,
    )

    if via == "cli" or not contained_without_egress():
        return detail
    return f"{detail} — {NO_EGRESS_MODEL_CAUSE}"


def _remediate_preflight(cfg, args, repo: Path, report) -> str | None:
    """Hard checks before remediation may run; returns an error string (which DISABLES remediation, scan continues) or None to proceed."""
    rem = getattr(cfg.models, "remediate", None)
    if rem is None:
        return "models.remediate must be set"

    from vvaharness.remediation_agent.report_parser import REMEDIATION_DIR_NAME
    try:
        artifact_dir(repo, REMEDIATION_DIR_NAME)
    except UnsafeArtifactDir as exc:
        return str(exc)

    # Imported locally: vvaharness.util.environment reaches back into the validation CLI, which imports this package.
    from vvaharness.util.environment import _backend_credential_ok
    model_id, via, _ = resolve_model(rem)
    ready, detail = _backend_credential_ok(via, model_id, getattr(rem, "provider", None))
    if not ready:
        return _no_egress_cause(f"models.remediate via:{via} — {detail}", via)

    # Refuse if the working tree has moved since the report was built: line numbers would be
    # stale, and the patch would land on the wrong code.
    from vvaharness.orchestrator import scan as _scan
    cur = _scan._head_sha(repo)
    if (report.git_sha and cur and report.git_sha != cur
            and not getattr(args, "force", False)):
        return (f"HEAD moved since scan ({report.git_sha[:8]} → "
                f"{cur[:8]}); pass --force to override")
    return None


def _validate_preflight(cfg: object) -> str | None:
    """Hard checks before in-scan s11 validation may run; returns an error string (which DISABLES validation, scan continues) or None to proceed. Symmetrical with ``_remediate_preflight``."""
    # Local import: see the note in _remediate_preflight.
    from vvaharness.util.environment import _backend_credential_ok
    from vvaharness.validation.config.validate_role import (
        normalize_validate_backend,
        validate_model_spec,
    )

    val = validate_model_spec(cfg)
    if val is None:
        return "models.validate.orchestrator must be set"

    model_id, via, _ = resolve_model(val)
    # Same routing the validate CLI applies, so this gate checks the credential for the backend s11 will actually use.
    via, provider = normalize_validate_backend(via, getattr(val, "provider", None))

    ready, detail = _backend_credential_ok(via, model_id, provider)
    return None if ready else _no_egress_cause(
        f"models.validate.orchestrator via:{via} — {detail}", via)
