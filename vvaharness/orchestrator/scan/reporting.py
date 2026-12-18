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

import os
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import httpx

from vvaharness.backends.llm.tls import coerce_verify
from vvaharness.models import FinalReport
from vvaharness.orchestrator.case_ids import mint_case_ids, mint_diff_case_ids
from vvaharness.orchestrator.config_paths import _resolve_against
from vvaharness.orchestrator.findings_json import (
    findings_json_path,
    write_findings_json,
)
from vvaharness.orchestrator.preflight import _scheme_host
from vvaharness.report.redact import redact
from vvaharness.util import console, logs
from vvaharness.util import errlog as _errlog
from vvaharness.util.config import knob
from vvaharness.util.events import Event
from vvaharness.util.metrics import add_stage_tokens
from vvaharness.util.stage_telemetry import STAGES, stage_token_bucket
from vvaharness.util.tokens import TOKENS

if TYPE_CHECKING:
    from vvaharness.diffscan.plan import DiffPlan

log = logs.get_logger(__name__)


def _artifact_module_name(repo_name: str) -> str:
    """Return a non-empty, filesystem-safe module name for scan artifacts."""
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in repo_name)
    return safe if safe and safe.strip(".") else "repo"


def _apply_degradation_flags(report: FinalReport, unit_outcomes: dict[str, str]) -> None:
    """Fold an earlier stage's hard failure, or units halted mid-s4, into *report* in place."""
    # An earlier stage's error starves downstream too; append-once keeps --resume idempotent
    starved: list[str] = []
    for stage_id in ("s2", "s4", "s6"):
        rec = STAGES.snapshot().get(stage_id)
        if not rec or rec.get("outcome") != "error":
            continue
        starved.append(stage_id)
        msg = _errlog.last_message_for_stage(stage_id)
        clause = f"{stage_id} failed: {redact(msg)}" if msg else f"{stage_id} failed"
        if clause not in report.degraded_reason:
            report.degraded_reason = (f"{report.degraded_reason}; {clause}"
                                      if report.degraded_reason else clause)
            report.degraded = True
    if starved:
        log.warning(Event.INVESTIGATION_STAGE_FAILED, stages=starved,
                    findings=len(report.findings))
        console.mark("fail", f"investigation incomplete: {', '.join(starved)} failed. "
                             f"The {len(report.findings)} finding(s) below are NOT a "
                             f"trustworthy result for this repo -- a stage that should have "
                             f"found work never ran to completion. See degraded_reason.",
                     lead="\n")

    # s4 can halt early and still return normally, so the check above never fires for it;
    # catch it off the per-unit outcomes instead.
    n_halted = sum(1 for v in unit_outcomes.values() if v == "halted")
    if n_halted:
        clause = (f"s4 halted early: {n_halted} unit(s) not analyzed "
                  "(expired/invalid credentials or a broken proxy/TLS path)")
        if clause not in report.degraded_reason:
            report.degraded_reason = (f"{report.degraded_reason}; {clause}"
                                      if report.degraded_reason else clause)
            report.degraded = True


@dataclass(frozen=True)
class DiffReportInputs:
    """What reconciling a diff scan's report needs beyond the report: the plan it ran under, and the S3/S4 facts its coverage accounting is checked against."""
    plan: DiffPlan
    unit_outcomes: dict[str, str]
    units: list
    walked_inventory: list[str]
    graph_handle: object = None


def _apply_diff_scan(report: FinalReport, repo: Path, diff: DiffReportInputs, cfg) -> dict[str, int]:
    """Reconcile *report* against the diff scan's reference, or record why a requested diff ran as a full scan; mint its case ids either way."""
    plan = diff.plan
    # Deferred: diffscan imports remediation_agent, which imports orchestrator (this package)
    if plan.mode == "diff":
        from vvaharness.diffscan.plan import load_reference
        from vvaharness.diffscan.reconcile import ReconcileInputs, reconcile
        reference = load_reference(plan.reference.path) if plan.reference else None
        reconcile(report, plan, ReconcileInputs(
            repo_root=str(repo), unit_outcomes=diff.unit_outcomes, units=diff.units,
            walked_inventory=diff.walked_inventory, graph_handle=diff.graph_handle,
            relabel_link=bool(knob(cfg, "diff_scan.relabel_link")), reference_report=reference))
        ds = report.diff_scan
        if ds is not None:
            console.write(f"  [diff] reconciled: new={ds.new_count} existing={ds.existing_count} "
                          f"(carried={ds.carried_forward_findings_count}) "
                          f"resolved={ds.resolved_count} regressed={ds.regressed_count}")
        # After matching, not before: the ids a finding keeps follow its links
        return mint_diff_case_ids(report, reference)
    if plan.force_full_reason:
        # EVERY fallback to a full scan, not just --force-full, leaves a report.diff_scan trace
        # (mode, reason, base/head refs, zero counts) and no per-finding classification: a full
        # scan examined everything itself, so there is nothing to reconcile against
        from vvaharness.diffscan.reconcile import summarize_fallback
        summarize_fallback(report, plan)
    return mint_case_ids(report)


def _write_reports(report: FinalReport, repo: Path, cfg, out_path: Path, *,
                   diff: DiffReportInputs | None = None) -> str:
    """Reconcile a diff scan, mint case ids, then write findings.json and the markdown report, returning the markdown."""
    # Identity before persistence, deliberately: mint_case_ids asserts uniqueness across the
    # report, and the id names a case directory, so a clash must stop the run before anything
    # is written.
    ids = _apply_diff_scan(report, repo, diff, cfg) if diff is not None else mint_case_ids(report)
    console.write(f"  [case] {ids['minted']} case id(s) minted, "
                  f"{ids['preassigned']} already assigned"
                  + (f" ({ids['kept']} kept from linked prior findings)" if ids.get("kept") else "")
                  + (f", {ids['collisions']} bucket collision(s) disambiguated"
                     if ids["collisions"] else ""))
    return _render_reports(report, repo, cfg, out_path)


def _render_reports(report: FinalReport, repo: Path, cfg, out_path: Path) -> str:
    """Write findings.json and the markdown report from *report*, returning the markdown."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    # The typed result beside the rendering: the old MD round-trip lost refs and path fidelity
    # out_dir, so a contained run writes it to the state tree with report.md, not the ro mount
    findings_path = write_findings_json(report, repo, out_dir=out_path.parent)
    console.write(f"  [out] wrote {findings_path}")
    # emit_unreachable_appendix at BOTH ends: this gates RENDERING, the gate above populating
    md_text = redact(report.to_markdown(
        posture_channel=bool(knob(cfg, "output.posture_channel")),
        unreachable_appendix=bool(knob(cfg, "output.emit_unreachable_appendix"))))
    out_path.write_text(md_text, encoding="utf-8")
    n_redacted = sum(getattr(redact, "last_counts", {}).values())
    console.write(f"  [out] wrote {out_path}"
                  + (f"  ({n_redacted} sensitive values masked)" if n_redacted else ""))
    return md_text


def _upload_to_ingest(md_path: Path, sarif_path: Path, *,
                      repository_name: str, application_id: str | None,
                      cfg, cfg_dir: Path) -> bool:
    """Upload the Step 9 markdown+SARIF artifacts to the ingest hub."""
    # Non-fatal; dest UNRESTRICTED; plain httpx.Client not safety.hardened_client; bad CA skips
    output_cfg = getattr(cfg, "output", None)
    url = getattr(output_cfg, "ingest_url", None)
    token = getattr(output_cfg, "ingest_token", None)
    if not url:
        console.write("  [ingest] no output.ingest_url configured - skipping")
        return False
    if not token:
        console.write("  [ingest] no output.ingest_token configured - skipping")
        return False
    if not md_path.exists() or not sarif_path.exists():
        console.write(f"  [ingest] report files missing ({md_path}, {sarif_path}) - skipping")
        return False

    verify = getattr(output_cfg, "ingest_verify", None)
    if verify is None:
        verify = getattr(getattr(cfg, "sdk", None), "verify_ssl", True)
    verify = coerce_verify(verify)
    if isinstance(verify, str):
        verify = _resolve_against(cfg_dir, verify)
        if not Path(verify).exists():
            # SECURITY: fail CLOSED — a configured CA path asks for STRICTER TLS, not for none
            log.error(Event.INGEST_CA_MISSING, path=verify,
                      remedy="set output.ingest_verify to a readable bundle, or to false to accept an unverified upload")
            return False

    headers = {
        "Authorization": f"Bearer {token}",
        "accept": "application/json",
    }
    data = {"repositoryName": repository_name}
    if application_id:
        data["applicationId"] = application_id

    origin = _scheme_host(url)
    console.write(f"  [ingest] POST {origin}  verify={verify!r}")
    try:
        with open(md_path, "rb") as md_f, open(sarif_path, "rb") as sarif_f:
            files = {
                "file": (md_path.name, md_f, "text/markdown"),
                "sarifFile": (sarif_path.name, sarif_f, "application/json"),
            }
            with httpx.Client(timeout=60, verify=verify) as client:
                resp = client.post(url, headers=headers, data=data, files=files)
        if resp.status_code >= 400:
            body = (resp.text or "")[:500]
            console.write(f"  [ingest] upload failed (non-fatal): HTTP {resp.status_code} "
                          f"for {origin}\n"
                          f"  [ingest] server response: {body}")
            return False
        console.write(f"  [ingest] uploaded {md_path.name} + {sarif_path.name} - "
                      f"{resp.status_code}")
        return True
    except Exception as e:  # noqa: BLE001 — the upload is non-fatal: any failure is reported
        console.write(f"  [ingest] upload failed (non-fatal): {str(e).replace(str(url), origin)}")
        return False


def refresh_report_tokens(report: FinalReport, repo: Path, cfg, out_path: Path, *,
                          role_models, pricing) -> str | None:
    """Add S10 and S11 spend to *report*'s metrics and rewrite both report files; None if none was spent or the rewrite failed."""
    # Single-shot: each call adds the spend again. add_stage_tokens rebinds fields, so a shallow copy restores them
    saved = report.metrics.model_copy() if report.metrics else None
    if not add_stage_tokens(report.metrics, TOKENS.snapshot(), ("s10", "s11"),
                            role_models=role_models, pricing=pricing):
        return None
    try:
        findings_path = findings_json_path(repo, out_dir=out_path.parent)
        stamp = findings_path.stat()
        try:
            md_text = _render_reports(report, repo, cfg, out_path)
        finally:
            # Remediation discovery reads a case file older than findings.json as a prior scan's: keep the old mtime
            os.utime(findings_path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    except Exception as exc:  # noqa: BLE001 — a cosmetic rewrite must not cost a finished scan its exit code
        # The scan is done and S10 may have edited source: keep its summary and exit code
        report.metrics = saved
        _errlog.log("report", repo.name, exc)
        console.mark("warn", f"report not updated with S10/S11 tokens ({exc}); "
                             "the report files may still show the S0-S8 totals")
        return None
    return md_text


def token_total_line(report: FinalReport) -> None:
    """Print the report's token totals and the S10 and S11 spend they include."""
    metrics = report.metrics
    fields: dict[str, object] = {}
    for name in ("prompt", "completion", "total"):
        value = getattr(metrics, f"{name}_tokens", None)
        fields[name] = "unavailable" if value is None else value
    snap = {"by_phase": getattr(metrics, "tokens_by_phase", None) or {}}
    for stage_id in ("s10", "s11"):
        bucket = stage_token_bucket(stage_id, snap)
        spent = bucket.get("prompt", 0) + bucket.get("completion", 0)
        if spent > 0:
            fields[stage_id] = spent
    console.counts("scan", "tokens (report)", **fields)
