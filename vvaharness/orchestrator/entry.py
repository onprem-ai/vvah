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
"""orchestrator.entry — see package docstring."""
from __future__ import annotations

import argparse
import os
import sys
import traceback
from pathlib import Path

from vvaharness import config as config_mod
from vvaharness.backends.harness.models import AuthenticationError, ProxyError
from vvaharness.backends.llm.registry import resolve as resolve_model
from vvaharness.orchestrator.checkpoints import contained_repo_path
from vvaharness.exploit_verification.errors import EVInputError, EVUnreachableError
from vvaharness.exploit_verification.options import (
    collection_path as ev_collection_path,
)
from vvaharness.exploit_verification.options import load_options as ev_load_options
from vvaharness.exploit_verification.options import may_run as ev_may_run
from vvaharness.exploit_verification.options import profile_disabled as ev_profile_disabled
from vvaharness.exploit_verification.options import (
    resolution_error as ev_resolution_error,
)
from vvaharness.orchestrator.batch import (
    BATCH_WORKSPACE_DEFAULT,
    run_batch,
    scan_boundaries,
)
from vvaharness.orchestrator.cmdb import _cmdb_path, _set_cmdb_path
from vvaharness.orchestrator.config_paths import (
    EV_MODEL_ROLES,
    _default_config,
    _iter_model_roles,
    trusted_config,
)
from vvaharness.orchestrator.preflight import check_backends, configure_backends
from vvaharness.orchestrator.scan import scan_repo
from vvaharness.orchestrator.store import StoreError
from vvaharness.report.redact import redact
from vvaharness.scope import EmptyScopeError
from vvaharness.util import console, logs
from vvaharness.util import errlog as _errlog
from vvaharness.util.config import knob
from vvaharness.util.events import Event
from vvaharness.util.pricing import load_pricing_cached

log = logs.get_logger(__name__)

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass


def _top_arg(raw: str):
    """argparse ``type`` for ``--top``: a positive integer cap or the ``all``/``*`` wildcard, reusing the same coercion the standalone ``remediate`` command uses."""
    from vvaharness.remediation_agent.select import _coerce_top_value
    try:
        return _coerce_top_value(raw, source="--top")
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e))


_EV_BATCH_OFF = ("exploit verification is single-repo only; it is off for this batch "
                 "(--repo-file) run — EV_API_COLLECTION and any checkpointed collection "
                 "are ignored.")


def _ev_gate(args, cfg) -> tuple[int | None, object]:
    """Run the OFFLINE exploit-verification collection gate."""
    # (exit_code_or_None, collection); no network/model; --resume -> (None, None), scan.py re-checks
    path = ev_collection_path(os.environ)
    batch = bool(getattr(args, "repo_file", None))
    if not path:
        if (getattr(args, "stop_after", None) == "ev"
                and not getattr(args, "resume", False)):
            log.error(("--stop-after ev needs a single --repo: exploit verification is "
                       "single-repo only") if batch else
                      ("--stop-after ev requires EV_API_COLLECTION to be set "
                       "(or --resume, to re-probe this run's checkpointed collection)"))
            return 2, None
        if batch and getattr(args, "resume", False) and not ev_profile_disabled(cfg):
            # A resumed batch could re-arm EV from a stored collection; scan._ev_prep refuses it
            log.warning(_EV_BATCH_OFF)
        return None, None
    if config_mod.is_network_path(path):
        log.error(Event.EV_COLLECTION_NOT_LOCAL, path=path)
        return 2, None
    if batch:
        # One EV_TARGET_URL cannot cover a whole batch, so a batch run verifies nothing instead
        log.warning(_EV_BATCH_OFF)
        return None, None
    from vvaharness.exploit_verification import gate as ev_gate
    try:
        result = ev_gate.run_gate(ev_load_options(cfg, os.environ))
    except EVInputError as e:
        console.mark("fail", f"exploit verification: {redact(str(e))}", indent=2)
        return 2, None
    if result.enabled:
        console.write("  [exploit-verification] collection gate:")
        console.write(ev_gate.format_checks(result.checks))
    return None, result.collection


def _diff_flag_given(args) -> bool:
    return any(getattr(args, name, None) for name in
               ("diff_base", "diff_file", "diff_reference", "force_full"))


def _semgrep_report_gate(args, repo: Path | None) -> int | None:
    """Turn ``--semgrep-report`` into ``args.external_findings``; an exit code when refused."""
    # Runs before any model spend, so a report that cannot be used fails the run rather than
    # letting S2-S4 hunt from scratch. The report's absolute paths name the HOST checkout, so
    # they are made repo-relative against the host path even inside the container.
    args.external_findings = None
    report = getattr(args, "semgrep_report", None)
    if not report:
        return None
    reason = None
    if args.repo_file or repo is None:
        reason = "it is single-repo only; pass --repo instead of --repo-file"
    elif args.resume:
        reason = "it starts a fresh scan from the report, so it cannot be combined with --resume"
    elif _diff_flag_given(args):
        reason = "it stands in for a full scan's discovery, so it cannot be combined with a diff-scan flag"
    elif config_mod.is_network_path(report):
        reason = "it is not a local path"
    elif not os.path.isfile(report):
        reason = "it is not a file"
    if reason:
        log.error(Event.SEMGREP_REPORT_REFUSED, path=report, detail=reason)
        return 2
    from vvaharness.plugins.semgrep.findings import SemgrepFindingsError, findings_from_semgrep
    try:
        findings = findings_from_semgrep(Path(report), repo=contained_repo_path(repo))
    except SemgrepFindingsError as e:
        log.error(Event.SEMGREP_REPORT_REFUSED, path=report, detail=str(e))
        return 2
    if not findings:
        log.error(Event.SEMGREP_REPORT_REFUSED, path=report,
                  detail="it holds no result with a file and line, so there is nothing to verify")
        return 2
    args.external_findings = findings
    console.write(f"  semgrep report: {report} ({len(findings)} finding(s) stand in for "
                  f"S2-S4 discovery)")
    return None


def _resolve_auto_step1(flag: bool, cfg,
                        disable: bool = False) -> tuple[bool, str | None]:
    """Resolve whether AI auto-exclude runs for this scan: ``--no-auto-step1`` wins over ``--auto-step1``, which wins over ``step1.auto_exclude`` in config; returns ``(enabled, source-label)``."""
    if disable:
        return False, "--no-auto-step1"
    if flag:
        return True, "--auto-step1"
    if bool(knob(cfg, "step1.auto_exclude")):
        return True, "step1.auto_exclude"
    return False, None


def _auto_step1_unless_no_egress(enabled: bool, source: str | None) -> bool:
    """*enabled*, but off with a note in a contained run under `sandbox.egress: none`."""
    # The survey is a model call, and `egress: none` passes no credential in to make it
    from vvaharness.backends.sandbox.models import contained_without_egress  # noqa: PLC0415 — lazy

    if not (enabled and contained_without_egress()):
        return enabled
    console.write(f"  step1 overlay: {source} skipped (sandbox.egress: none reaches no model; "
                  f"S1 runs with global step1 only)")
    return False


def _repo_name(repo: Path, explicit: str | None) -> str:
    """Return a non-empty display name for a single-repository scan."""
    if explicit and explicit.strip():
        return explicit.strip()
    return Path(contained_repo_path(repo)).resolve().name or "repo"


def _pricing_note(cfg) -> str | None:
    """One `[pricing] WARNING` line naming role models with no rate — only when pricing.file is set."""
    file = knob(cfg, "pricing.file")
    if file is None:
        return None
    table = load_pricing_cached(file)
    if table is None:
        # A failed load already wrote the loader's own [pricing] WARNING
        return None
    role_model_ids = {resolve_model(m)[0] for _, m in _iter_model_roles(cfg)}
    missing = set(role_model_ids) - table.models.keys()
    if not missing:
        return None
    return (f"  [pricing] WARNING: no rates for {', '.join(sorted(missing))} "
            f"in {table.path}; their cost reports as null")


def preflight_skip_roles(cfg, *, skip_preflight: bool, stop_after: str | None,
                         remediate: bool, repo_file: bool, env) -> set[str] | None:
    """The model roles a scan with these options never calls; None when it runs no preflight."""
    # The one answer to "which roles does this scan reach": the preflight below and the sandbox
    # containment gate, which must refuse exactly what this run would fail on, both read it.
    # 'ev' needs no model backend: skip verification to stay spend-free (probe runs in scan_repo)
    if skip_preflight or stop_after in ("clone", "ev"):
        return None
    # A stage this command cannot reach must not demand a credential; EV off with no collection
    skip: set[str] = set(
        () if (not repo_file and ev_may_run(cfg, env)) else EV_MODEL_ROLES)
    # Mirror the S10/S11 gates in orchestrator/scan/core.py: an unreachable stage's model
    # must not fail preflight for a run that will never call it.
    rem_on = bool(remediate or knob(cfg, "step_remediate.enabled"))
    if not (stop_after in (None, "s10", "s11") and rem_on):
        skip.add("remediate")
    val_on = bool(knob(cfg, "step_validate.enabled"))
    if not (stop_after in (None, "s11") and val_on):
        skip.add("validate")
    # S8's chain review: off, or a run that stops before S8, never calls models.chain
    if not knob(cfg, "step8.agent_chains") or stop_after in (
            "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7"):
        skip.add("chain")
    return skip


def build_parser() -> argparse.ArgumentParser:
    """The `vvaharness scan` parser, extracted so the SDK inherits every CLI default."""
    ap = argparse.ArgumentParser(prog="vvaharness scan", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 allow_abbrev=False)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--repo", help="path to a single local target codebase")
    src.add_argument("--repo-file",
                     help="batch input: either a .txt with one "
                          "'application_id,repository_name,path' per line, "
                          "or a .csv with header columns AppID,RepoName[,Path] "
                          "(Path derived from batch.git_base_url when absent); "
                          "each entry is cloned/scanned in sequence with a "
                          "fresh context")
    # default=None so the trust gate in main() can tell an operator-named profile from a
    # cwd-discovered one; resolved to the same default immediately after parsing.
    ap.add_argument("--config", default=None,
                    help="config profile path (else the auto-detected "
                         "./config.yaml, or the packaged default)")
    ap.add_argument("--repo-name",
                    help="module / repositoryName tag for report filenames and "
                         "SARIF run.properties (single-repo mode only; "
                         "default: dir name)")
    ap.add_argument("--application-id",
                    help="application/asset ID — drives CMDB AppProfile lookup, "
                         "VulContextSeverity scoring, and SARIF run.properties.applicationId")
    ap.add_argument("--workspace", default=BATCH_WORKSPACE_DEFAULT,
                    help="directory to clone remote repos into (batch mode)")
    ap.add_argument("--keep-clones", action="store_true",
                    help="do not delete cloned repos after scanning (batch mode)")
    ap.add_argument("--group-by-app", action="store_true",
                    help="batch mode: clone every repo sharing an AppID under "
                         "{workspace}/{app_id}/ and run ONE scan over that "
                         "directory (one report per application instead of "
                         "one per repo)")
    ap.add_argument("--resume", action="store_true",
                    help="reuse existing checkpoints for completed steps")
    ap.add_argument("--stop-after",
                    choices=["clone", "ev", "s0", "s1", "s2", "s3", "s4", "s5",
                             "s6", "s7", "s8", "s9", "s10", "s11"],
                    help="stop after the named step (for debugging); "
                         "'clone' stops right after acquiring repos in batch "
                         "mode and implies --keep-clones; 'ev' verifies the "
                         "collection named by EV_API_COLLECTION (parse + "
                         "reachability probe) and stops before S1)")
    ap.add_argument("--s6-progress-file", action="store_true",
                    help="write state/s6_progress/<repo_id>/s6_progress.json "
                         "after each S6 verification")
    ap.add_argument("--remediate", action="store_true",
                    help="run step 10 in fix mode: the Remediation Agent can "
                         "apply a fix to selected verified findings and writes "
                         "per-finding artefacts under "
                         "<repo>/security-remediation/ (also enabled via "
                         "step_remediate.enabled in config)")
    ap.add_argument("--top", type=_top_arg, default=None, metavar="N|all",
                    help="when step 10 is enabled: override the default "
                         "cap of 5 for this run — remediate only the N highest-CVSS "
                         "findings (limit & reorder, highest score first), or "
                         "pass 'all' / '*' to remediate every finding.")
    ap.add_argument("--force", action="store_true",
                    help="override safety refusals (currently: the s10 "
                         "git-SHA staleness check)")
    ap.add_argument("--skip-preflight", action="store_true",
                    help="skip the startup credential/backend readiness probe "
                         "(does NOT bypass model/API authentication)")
    ap.add_argument("--step1-config",
                    help="explicit step1 overlay YAML (exclude_dirs/exts/"
                         "globs, max_file_kb, config_dedup). Lists APPEND to "
                         "config.yaml's step1. Mutually exclusive with "
                         "--auto-step1 (this wins). No implicit default.")
    auto_grp = ap.add_mutually_exclusive_group()
    auto_grp.add_argument("--auto-step1", action="store_true",
                    help="after clone, AI-survey each target to derive its "
                         "step1 overlay; writes <state>/checkpoints/<repo_id>/"
                         "step1.yaml and applies it before s1. Ignored when "
                         "--step1-config is given. Also enabled via "
                        "step1.auto_exclude in config (off by default in "
                        "every shipped profile); this flag forces it on.")
    auto_grp.add_argument("--no-auto-step1", action="store_true",
                    help="hard-disable AI auto-exclude for this run, "
                         "irrespective of step1.auto_exclude in the "
                        "active profile. Wins over --auto-step1 and "
                         "any config default. (It is off unless a profile or "
                         "config sets step1.auto_exclude: true.)")
    diff_grp = ap.add_mutually_exclusive_group()
    diff_grp.add_argument("--diff-base",
                    help="diff scan: base ref/commit for the changed-file "
                         "computation (resolved against --repo). Mutually "
                         "exclusive with --diff-file. Single-repo mode only.")
    diff_grp.add_argument("--diff-file",
                    help="diff scan: explicit unified-diff/patch file, as an "
                         "alternative to deriving the changed-file set from "
                         "--diff-base. Single-repo mode only.")
    ap.add_argument("--diff-reference",
                    help="diff scan: prior scan's findings.json path, used as "
                         "the carry-forward baseline. Optional with "
                         "--diff-base/--diff-file — omitting it means no "
                         "carry-forward classification; the default below does "
                         "NOT auto-load in that case. Given alone, with neither "
                         "--diff-base nor --diff-file, it's used as both: "
                         "equivalent to --diff-base=<the reference's own commit>. "
                         "Default (when --diff-base OR --diff-file IS given, and "
                         "--diff-reference itself is not): "
                         "<repo>/security-scan/findings.json, but only when "
                         "that file is NOT tracked by git (a hostile repo could "
                         "otherwise commit a crafted baseline).")
    ap.add_argument("--force-full", action="store_true",
                    help="diff scan: run a full scan regardless of any diff "
                         "input or persisted reference. Wins over every other "
                         "diff flag. Recorded in the manifest as "
                         "force_full_reason: operator_override.")
    ap.add_argument("--semgrep-report", metavar="PATH",
                    help="an existing `semgrep --json` report: its findings stand in for "
                         "S2-S4 discovery, and S5 onward verifies, dedupes and reports them. "
                         "Single-repo only; starts a fresh full scan, so not with --resume "
                         "or a diff-scan flag.")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.repo_file and _diff_flag_given(args):
        log.error(Event.DIFF_SCAN_BATCH_UNSUPPORTED)
        return 2

    if args.repo_file:
        list_file = Path(args.repo_file)
        if not os.path.isfile(list_file):
            log.error(Event.REPO_FILE_NOT_A_FILE, path=list_file)
            return 2
    else:
        from stat import S_ISDIR

        repo = Path(args.repo)
        try:
            if not S_ISDIR(repo.stat().st_mode):
                log.error(Event.REPO_NOT_A_DIRECTORY, path=repo)
                return 2
            repo_name = _repo_name(repo, args.repo_name)
        except (OSError, ValueError):
            log.error(Event.REPO_NOT_A_DIRECTORY, path=repo)
            return 2

    # Trust gate: a config from INSIDE any scan target is attacker-influenced
    config_explicit = args.config is not None
    if not config_explicit:
        args.config = str(_default_config())
    boundary = scan_boundaries(args.repo, args.repo_file, args.workspace)
    try:
        args.config = trusted_config(args.config, boundary, explicit=config_explicit)
        cfg = config_mod.load(args.config)
    except config_mod.ConfigPolicyError as e:
        log.error(Event.CONFIG_POLICY_REFUSED, detail=str(e))
        return 2
    if args.s6_progress_file:
        cfg.step6_verify.progress_file = True
    cfg_path = Path(args.config)
    cfg_dir = cfg_path.resolve().parent
    cfg_display = "config.yaml" if cfg_path.resolve() == (Path.cwd() / "config.yaml").resolve() else str(cfg_path)
    console.write(f"  config: {cfg_display}")
    _set_cmdb_path(cfg, cfg_dir)

    rc = _semgrep_report_gate(args, None if args.repo_file else repo)
    if rc is not None:
        return rc

    # --step1-config still wins over an enabled auto-derivation, handled below.
    args.auto_step1, auto_step1_src = _resolve_auto_step1(
        args.auto_step1, cfg, disable=args.no_auto_step1)
    args.auto_step1 = _auto_step1_unless_no_egress(args.auto_step1, auto_step1_src)
    if args.no_auto_step1:
        console.write("  step1 overlay: --no-auto-step1 (AI auto-exclude disabled, "
                      "overriding any config default)")

    if args.step1_config:
        if config_mod.is_network_path(args.step1_config):
            log.error(Event.CONFIG_PATH_NOT_LOCAL, flag="--step1-config", path=args.step1_config)
            return 2
        s1_path = Path(args.step1_config)
        try:
            cfg, s1_applied = config_mod.apply_step1_overlay(cfg, s1_path)
        except (config_mod.ConfigPolicyError, ValueError) as e:
            log.error(Event.STEP1_OVERLAY_REFUSED, path=s1_path, detail=str(e))
            return 2
        if not s1_applied:
            log.error(Event.STEP1_OVERLAY_NOT_FOUND, path=s1_path)
            return 2
        s1 = cfg._data.get("step1", {})
        console.write(f"  step1 overlay: {s1_path}  "
                      f"(exclude_dirs={len(s1.get('exclude_dirs') or [])} "
                      f"exts={len(s1.get('exclude_exts') or [])} "
                      f"globs={len(s1.get('exclude_globs') or [])})")
        if args.auto_step1:
            console.write(f"  step1 overlay: --step1-config given; ignoring "
                          f"{auto_step1_src}")
            args.auto_step1 = False
    elif args.auto_step1:
        console.write(f"  step1 overlay: {auto_step1_src} (per-target "
                      f"checkpoints/step1.yaml will be derived)")

    # CMDB is OPTIONAL: no VulContextSeverity scoring without it; CVSS+OffensivePriority still run
    _cmdb = _cmdb_path()
    if not _cmdb or not os.path.isfile(_cmdb):
        _where = _cmdb or "inject.cmdb_file unset"
        log.warning(Event.CMDB_MISSING, path=_where)

    _pricing_warning = _pricing_note(cfg)
    if _pricing_warning:
        console.write(_pricing_warning)

    configure_backends(cfg, cfg_dir)

    # EV `enabled: true/false` are HARD: a conflicting command line stops the run; `auto` never does
    _ev_err = ev_resolution_error(cfg, args)
    if _ev_err:
        log.error(Event.EV_RESOLUTION_CONFLICT, detail=_ev_err)
        return 2

    # EV OFFLINE collection gate, before any model spend: return 2 if requested but it can't run
    rc, ev_collection_in = _ev_gate(args, cfg)
    if rc is not None:
        return rc

    _skip = preflight_skip_roles(
        cfg, skip_preflight=args.skip_preflight, stop_after=args.stop_after,
        remediate=bool(getattr(args, "remediate", False)), repo_file=bool(args.repo_file),
        env=os.environ)
    if _skip is not None:
        try:
            if not check_backends(cfg, skip_roles=_skip):
                return 1
        except KeyboardInterrupt:
            console.mark("fail", "scan aborted by user (Ctrl-C).", indent=2, lead="\n")
            return 130

    if args.repo_file:
        try:
            return run_batch(list_file, args, cfg)
        except StoreError as e:
            # Same one-line exit 2 as the single-repo path below; run_batch re-raises it.
            console.mark("fail", f"{e}", indent=2, lead="\n")
            return 2

    try:
        outcome = scan_repo(repo, repo_name, args.application_id, args, cfg,
                            ev_collection_in=ev_collection_in)
    except KeyboardInterrupt:
        console.mark("fail", "scan aborted by user (Ctrl-C).", indent=2, lead="\n")
        return 130
    except AuthenticationError as e:
        # VVAH-E001 is not retryable in-process: halt so the operator can re-auth and --resume.
        console.mark("fail", f"{e}", indent=2, lead="\n")
        _errlog.log("auth", repo_name, e,
                    error_code=AuthenticationError.error_code,
                    application_id=getattr(args, "application_id", None))
        console.write("  (use `vvaharness doctor` to verify credentials; "
                      "add --resume to continue from the last checkpoint)")
        return 1
    except ProxyError as e:
        # VVAH-E002 is a configuration fault, not a transient one — no retry can clear it.
        console.mark("fail", f"{e}", indent=2, lead="\n")
        _errlog.log("proxy", repo_name, e,
                    error_code=ProxyError.error_code,
                    application_id=getattr(args, "application_id", None))
        console.write("  (use `vvaharness doctor` to verify network/TLS settings)")
        return 1
    except EVUnreachableError as e:
        # Aborts the run before S2+ model spend — fix connectivity/auth or unset EV_API_COLLECTION.
        console.mark("fail", f"exploit verification: {redact(str(e))}", indent=2)
        return 2
    except EVInputError as e:
        # A resumed run's checkpointed collection failed the offline gate's environment checks.
        console.mark("fail", f"exploit verification: {redact(str(e))}", indent=2)
        return 2
    except StoreError as e:
        # A symlinked state dir/DB is an operator fix, not a scan failure — must precede `except Exception`.
        console.mark("fail", f"{e}", indent=2, lead="\n")
        return 2
    except EmptyScopeError as e:
        # Exit 2 = refused pre-spend, not 1 — must precede `except Exception`.
        console.mark("fail", f"{e}", indent=2, lead="\n")
        _errlog.log("s1", repo_name, e,
                    reason="empty_scope",
                    application_id=getattr(args, "application_id", None))
        return 2
    except Exception as e:
        # A raw traceback tempts an agent to "fix" the source: error log and VVAHARNESS_DEBUG only
        console.mark("fail", f"scan failed: {type(e).__name__}: {redact(str(e))}", indent=2)
        _errlog.log("scan", repo_name, e, application_id=args.application_id)
        if os.environ.get("VVAHARNESS_DEBUG"):
            traceback.print_exc(file=sys.stderr)
        else:
            # Point at the error log only once scan_repo configured one (a refusal before
            # that, e.g. a --resume state-store check, wrote nowhere). The path is the run's
            # artifacts dir when contained, else <repo>/security-scan/ — _errlog knows which.
            _err_log = _errlog.current_path()
            console.write("  (set VVAHARNESS_DEBUG=1 for the full traceback"
                          + (f"; details in {_err_log})" if _err_log.is_file() else ")"))
        return 1
    # Must return outcome.exit_code: discarding remediation's code once masked an s10 failure clean
    return outcome.exit_code
