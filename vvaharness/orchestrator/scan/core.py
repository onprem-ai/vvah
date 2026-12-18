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

import copy
import shlex
import shutil
import time
from dataclasses import dataclass, replace
from pathlib import Path
from uuid import uuid4

import yaml

from vvaharness.backends.llm import tools as _localtools
from vvaharness.models import DroppedFinding, FinalReport, Finding
from vvaharness.models.scan.report import REPORT_SCHEMA_VERSION
from vvaharness.orchestrator import scan as _scan
from vvaharness.orchestrator.case_rollup import EXIT_NOT_REMEDIATED
from vvaharness.orchestrator.checkpoints import DIFF_PLAN_STEP, s4_input_kind
from vvaharness.orchestrator.content_id import stamp_content_ids
from vvaharness.orchestrator.identity import identity_of
from vvaharness.pipeline.stages.s5.enrich import FileCache
from vvaharness.util import coverage_log as _coverage_log
from vvaharness.util import logs
from vvaharness.util.config import knob

log = logs.get_logger(__name__)


@dataclass(frozen=True)
class ScanOutcome:
    """What one repo's scan produced, and whether every stage of it succeeded — ``exit_code`` reflects an in-pipeline remediation or validation failure, or a degraded report (empty scope, a stage error, or s4 halting early on expired credentials/a broken proxy), instead of swallowing any of them."""
    report_path: Path | None
    finding_count: int
    exit_code: int = 0
    # Every cause of a non-zero exit, redacted: the batch summary shows it to the operator
    reason: str = ""


_VALIDATION_CAUSES = {
    1: "validation (S11) failed (exit 1)",
    2: "validation (S11) refused to run (exit 2)",
    EXIT_NOT_REMEDIATED: "validation (S11) validated no remediated finding as fixed (exit 3)",
}


def _scan_outcome(report_path: Path, report: FinalReport, *, rem_rc: int, degraded_rc: int,
                  val_rc: int = 0) -> ScanOutcome:
    """The outcome of a scan that wrote a report; *val_rc* stays 0 when S11 did not run."""
    # s10 first: a broken pipeline outranks a broken validation, so the first non-zero code
    # wins, not max()/sum(); the reason lists the same causes in the same order
    failed = [(code, cause) for code, cause in (
        (rem_rc, "remediation (S10) did not process every finding"),
        (val_rc, _VALIDATION_CAUSES.get(val_rc, f"validation (S11) exited {val_rc}")),
        (degraded_rc, f"report degraded: {report.degraded_reason or 'no reason recorded'}"),
    ) if code]
    return ScanOutcome(report_path, len(report.findings), failed[0][0] if failed else 0,
                       _scan.redact("; ".join(cause for _, cause in failed))[:500])


def _fail_diff_plan(e: Exception) -> ScanOutcome:
    """The ``DiffPlanError`` -> exit-2 contract shared by both diff-plan phases: ``prepare()`` (before the scan opens) and ``finalize()`` (after S0, once the graph exists) raise the same exception for an operator-facing diff-scan input error, so both call sites report and exit identically."""
    _scan.console.mark("fail", f"diff-scan: {e}", indent=2, lead="\n")
    return ScanOutcome(None, 0, exit_code=2)


def _prepare_diff_scan(repo: Path, args, cfg) -> tuple:
    """Diff scan, phase 1: git refs, the change-class policy and the --diff-reference load, as ``(prepared, limits)``; needs no graph, so it runs before the scan opens. Raises ``DiffPlanError`` on an input the operator must fix."""
    # Deferred: diffscan.gitscope imports remediation_agent, whose package __init__ imports
    # orchestrator (this module's package), which imports batch, which imports scan -- a
    # module-level import here would cycle back into it mid-init. Same hazard, same fix, as
    # checkpoints.py's _diff_plan_schema()/_ev_collection_schema().
    from vvaharness.diffscan import plan as diff_plan
    # Built once so prepare()'s identity hash and finalize()'s ratio-gate/closure decision read the
    # SAME diff_scan.* snapshot: changing closure_depth/max_changed_ratio/threshold_action between
    # two --resume attempts must invalidate the cached plan exactly like changing base_sha does.
    limits = diff_plan.DiffScanLimits(
        closure_depth=int(knob(cfg, "diff_scan.closure_depth")),
        max_changed_ratio=float(knob(cfg, "diff_scan.max_changed_ratio")),
        threshold_action=knob(cfg, "diff_scan.threshold_action"))
    request = diff_plan.DiffScanRequest(
        diff_base=getattr(args, "diff_base", None),
        diff_file=getattr(args, "diff_file", None),
        diff_reference=getattr(args, "diff_reference", None),
        force_full=bool(getattr(args, "force_full", False)),
        require_reference=bool(knob(cfg, "diff_scan.require_reference")),
        limits=limits,
        max_reference_age_days=knob(cfg, "diff_scan.max_reference_age_days"),
    )
    return diff_plan.prepare(repo, request), limits


def _diff_resume_is_stale(prepared, cached, resumed_from: str) -> bool:
    """Whether the scan a --resume would inherit ran under a different diff-scan scope than this run would compute now."""
    # A --resume must re-register the SAME scope it recorded, never silently re-derive one: a
    # changed base/head/reference means the scope computed now differs from what S3/S4 already ran
    # against. Compared by `identity` (one digest of base/head SHA + reference path/sha/CONTENT +
    # limits + policy, see diffscan/plan.py's `_identity()`) rather than field by field: an
    # in-place-overwritten --diff-reference (same path, different bytes -- what every scan's own
    # security-scan/findings.json does to itself) is caught too, and so is any field added to the
    # material later. *cached* is the resumed scan's diff_plan checkpoint, or None.
    if cached is not None and cached.identity != prepared.identity:
        log.warning(_scan.Event.DIFF_SCAN_PLAN_STALE, scan_id=resumed_from[:12])
        return True
    if cached is None and prepared.requested and _scan._store.steps_with_prefix(resumed_from, ""):
        # Defense-in-depth: a plain full scan always saves its OWN diff_plan checkpoint, so a
        # missing one beside other stage checkpoints means that scan did real work under some
        # unknown scope assumption, and diff-scope filters it never saw are about to apply.
        log.warning(_scan.Event.DIFF_SCAN_PLAN_STALE, scan_id=resumed_from[:12])
        return True
    return False


def _resumes_injected_findings(ckpt_dir: Path, resumed_from: str) -> bool:
    """Whether the scan a --resume reads holds injected findings instead of its own S4 deep dive."""
    ck = _scan.load_ckpt(ckpt_dir, resumed_from, "s4")
    return ck is not None and s4_input_kind(ck) == "external"


@dataclass(frozen=True)
class ScanState:
    """Everything every stage function needs that isn't the pipeline's own flowing DTOs -- the explicit replacement for what used to be closure-captured scope."""
    repo: Path
    repo_name: str
    application_id: str | None
    args: object
    cfg: object
    path_prefix: str | None
    repo_id: str
    ckpt_dir: Path
    out_dir: Path
    out_path: Path
    sarif_path: Path
    cfg_dir: Path
    repo_head: str | None
    t0: float
    start_ts: str
    scan_id: str
    graph_handle: object
    graph_dir: Path
    tracker: object
    cves: list
    controls: list
    app_profile: object
    app_info: object
    ev_collection: object
    role_models: dict
    pricing: object
    role_vias: dict
    config_sha256: str | None
    seeded: bool
    #: The diff-scan scope decision, set once S0 has produced the walked inventory (it needs
    #: that and the graph); ``None`` before then. A full scan carries a ``mode="full"`` plan.
    diff_plan: object = None


def _sp_start(state: ScanState, step_id: str, label: str) -> None:
    if state.tracker.enabled:
        state.tracker.stage_started(step_id, label=label)


def _sp_done(state: ScanState, step_id: str, *, outcome: str = "completed",
             detail: str = "") -> None:
    # completed/error already carry a measured duration; other outcomes ran no timed body
    if outcome not in ("completed", "error"):
        _scan.STAGES.mark(step_id, outcome)
    if outcome == "cached":
        # Every "cached" call site funnels here; a row saved before provenance tracking has no
        # envelope and falls back
        prov = _scan.load_stage_provenance(state.ckpt_dir, state.scan_id, step_id)
        if prov is not None:
            _scan.CACHED_PROVENANCE.record(step_id, prov)
    if state.tracker.enabled:
        # Echo what status.stage() recorded (maybe completed_with_errors), else the passed value
        state.tracker.stage_done(step_id,
                                 outcome=_scan._recorded_stage_outcome(step_id, outcome),
                                 detail=detail)


def _m(state: ScanState, role: str) -> str:
    mid, via, _ = _scan.resolve_model(getattr(state.cfg.models, role))
    return f"{mid} [{via}]"


def _save_stage_provenance(state: ScanState, step_id: str) -> None:
    role = _scan.STAGE_ROLES.get(step_id)
    # Every phase PHASE_MAP maps to step_id — s1 spans s1-autoexclude AND s1-preprocess
    bucket = _scan.stage_token_bucket(step_id, _scan.TOKENS.snapshot())
    _scan.save_stage_provenance(
        state.ckpt_dir, state.scan_id, step_id,
        model=_scan._resolve_stage_role(role, state.role_models),
        via=_scan._resolve_stage_role(role, state.role_vias),
        config_sha256=state.config_sha256,
        tokens=bucket,
    )


def _resume_source(repo_id: str, repo_head: str | None) -> str | None:
    """The scan a --resume inherits from: the repo's latest, unless the checkout's git HEAD has moved since."""
    prior = _scan._store.latest_scan(repo_id, with_checkpoints=True)
    if prior is None or not repo_head:
        return prior
    prior_head = _scan._store.scan_head(prior)
    if prior_head and prior_head != repo_head:
        log.warning(_scan.Event.CKPT_TARGET_CHANGED, repo_id=repo_id[:12],
                    prior_head=prior_head[:12], repo_head=repo_head[:12])
        return None
    return prior


def _resume_command(repo: Path, args, application_id: str | None, diff_plan) -> str:
    """The command that continues this scan, with the diff flags it ran under."""
    # Without them a resume computes no diff plan and restarts as a full scan. The base is the
    # commit it resolved to, so a moved branch still resumes; paths are absolute, so the command
    # runs from any directory. One --flag=value token each, so a value that starts with "-" is
    # not read as a flag
    parts = ["vvaharness", "scan", f"--repo={repo}", f"--config={Path(args.config).absolute()}",
             "--resume"]
    base = getattr(args, "diff_base", None)
    if base:
        parts.append(f"--diff-base={diff_plan.requested_base_sha or base}")
    for flag, attr in (("--diff-file", "diff_file"), ("--diff-reference", "diff_reference")):
        value = getattr(args, attr, None)
        if value:
            parts.append(f"{flag}={Path(value).absolute()}")
    if getattr(args, "force_full", False):
        parts.append("--force-full")
    if application_id:
        parts.append(f"--application-id={application_id}")
    return shlex.join(parts)


def _overwritten_own_report(prepared, cached, repo: Path, repo_id: str,
                            resumed_from: str) -> Path | None:
    """The reference path when a --resume finds the resumed diff scan's own report there, else None."""
    # An uncontained diff scan writes findings.json where the default reference lives. A new diff
    # scan against its own report would read the changes it found as existing, not new
    reference = prepared.reference
    if (_scan.contained() or reference is None or cached is None or cached.mode != "diff"
            or cached.reference_digest == prepared.reference_digest):
        return None
    path = Path(reference.path).resolve()
    if path != (_scan.scan_output_dir(repo, repo_id, resumed_from) / "findings.json").resolve():
        return None
    # Deferred, as in _prepare_diff_scan
    from vvaharness.diffscan.plan import load_reference
    summary = load_reference(path).diff_scan
    # The report of this plan names its base, its head and the reference it was compared with
    prior_git_sha = cached.reference.git_sha if cached.reference else None
    own = summary is not None and (summary.base_sha, summary.head_sha,
                                   summary.predecessor_git_sha) == (
        cached.base_sha, cached.head_sha, prior_git_sha)
    return path if own else None


def _rerun_own_report(prepared, diff_reference: str | None) -> Path | None:
    """The default reference path when it holds the report of a diff scan of this plan's base and head, else None."""
    # The check a --resume makes, for a new scan: a rerun of one diff takes, as its default
    # reference, the report the first run wrote there, and would read what it found as existing.
    # A full scan's report has no diff summary, and a chain of diff scans moves the head
    reference = prepared.reference
    if diff_reference or reference is None:
        return None
    # Deferred, as in _prepare_diff_scan
    from vvaharness.diffscan.plan import load_reference
    summary = load_reference(Path(reference.path)).diff_scan
    own = summary is not None and (summary.base_sha, summary.head_sha) == (
        prepared.base_sha, prepared.head_sha)
    return Path(reference.path) if own else None


def run_graph_build(cfg, repo_id: str, repo: Path) -> tuple:
    """Build this scan's security graph -- not checkpointed, a --resume always rebuilds it."""
    plugins = _scan.load_plugin_set(cfg)
    plugins.install_graph_tools()
    # One directory per invocation: a prior run's workspace is never reopened, so it is never stale
    gdir = _scan._store.ensure_state_dir("graphs", repo_id, uuid4().hex)
    # Its own timed stage: the scope walk, the build and the view load are slow on a large repo,
    # and a failure here is then named as the graph's
    try:
        with _scan.stage("Code graph", stage_id="graph", animate=False):
            # The graph indexes the configured scope, so graph tools and the scan agree; an
            # auto-step1 overlay, which reads this graph, narrows only S0 and S1 after it
            handle = _scan.build_graph(str(repo), repo_id, gdir,
                                       enrichers=(_scan.SecurityEnricher(),
                                                  *plugins.contribution.enrichers),
                                       files=_scan.scope_after(str(repo), cfg) or None)
            # Cached on the handle: every stage reads this view, and S2 asks whether it is
            # readable before any graph tool runs (a resume skips S0, which built it first)
            view = _scan.view_for(handle) if handle is not None else None
    except BaseException:
        # A failed build propagates, and the caller never receives the directory to remove
        shutil.rmtree(gdir, ignore_errors=True)
        raise
    if view is not None:
        sizes = {"nodes": handle.node_count, "edges": handle.edge_count,
                 "files": len(view.files), "sinks": len(view.sinks),
                 "sources": len(view.sources),
                 "entry_points": len(view.entry_points) + len(view.spans)}
        sizes = {key: val for key, val in sizes.items() if val is not None}
        _scan.console.counts("graph", "built", **sizes,
                             **({"view": "unreadable"} if view.unreadable else {}))
        log.info(_scan.Event.GRAPH_BUILT, repo_id=repo_id[:12],
                 enrichers=getattr(handle, "enrichers", ()),
                 duration_sec=_scan.STAGES.snapshot()["graph"]["duration_sec"], **sizes)
    return handle, gdir


def run_auto_step1(args, cfg, *, repo_id: str, ckpt_dir: Path, graph_handle, repo: Path,
                   repo_name: str):
    """Layer a model-authored exclusion overlay on top of config.yaml's step1, before S1."""
    if not getattr(args, "auto_step1", False):
        return cfg
    # Through store so this dir gets the DB's owner-only mode: a later stage reads the overlay
    _scan._store.ensure_state_dir("checkpoints", repo_id)
    auto_path = ckpt_dir / "step1.yaml"
    removal_note = ""  # the fresh run's "wrote" line already counts the removed files
    if not (args.resume and auto_path.is_file()):
        try:
            with _scan.TOKENS.phase("s1-autoexclude"):
                _scan.s1_autoexclude.run(repo, cfg, out_path=auto_path,
                                         graph_handle=graph_handle)
        except Exception as e:
            if _scan.is_halt_error(e):
                raise
            log.warning(_scan.Event.S1_AUTOEXCLUDE_FAILED, detail=str(e))
            _scan._errlog.log("s1.autoexclude", repo_name, e)
            auto_path = None
    else:
        _scan.console.write(f"  [auto-step1] reusing {auto_path}")
        # A cached overlay can predate this build's vetoes, so re-vet; --step1-config never is
        stored = yaml.safe_load(auto_path.read_text(encoding="utf-8")) or {}
        if isinstance(stored, dict):
            dirs0 = list(stored.get("exclude_dirs") or [])
            exts0 = list(stored.get("exclude_exts") or [])
            globs0 = list(stored.get("exclude_globs") or [])
            inv = _scan.scope_after(str(repo), cfg)
            dirs1, exts1, globs1 = _scan.s1_autoexclude.vet_overlay(
                repo, cfg, dirs=dirs0, exts=exts0, globs=globs0,
                inventory=inv, graph_handle=graph_handle)
            # Re-gated too: a stored overlay can predate the scope floor or meet a changed tree
            mfk0 = stored.get("max_file_kb")
            dirs1, exts1, globs1, mfk1, removed = _scan.s1_autoexclude.gate_scope(
                repo, cfg, dirs=dirs1, exts=exts1, globs=globs1, max_file_kb=mfk0,
                inventory=inv)
            removal_note = f"; removes {len(removed)} of {len(inv)} files"
            dedup0 = stored.get("config_dedup") or {}
            dedup1 = _scan.s1_autoexclude.vet_config_dedup(dedup0)
            vetoed_dirs = sorted(set(dirs0) - set(dirs1))
            vetoed_exts = sorted(set(exts0) - set(exts1))
            vetoed_globs = sorted(set(globs0) - set(globs1))
            changed_dedup = dedup1 != dedup0
            changed_mfk = mfk1 != mfk0
            if (vetoed_dirs or vetoed_exts or vetoed_globs or changed_dedup
                    or changed_mfk):
                log.warning(f"re-vetted stored overlay on "
                      f"--resume; dropped dirs={vetoed_dirs} "
                      f"exts={vetoed_exts} globs={vetoed_globs}"
                      + (f"; config_dedup {dedup0} -> {dedup1}"
                         if changed_dedup else "")
                      + (f"; max_file_kb {mfk0} dropped" if changed_mfk else ""))
                stored["exclude_dirs"] = dirs1
                stored["exclude_exts"] = exts1
                stored["exclude_globs"] = globs1
                if mfk1 is None:
                    stored.pop("max_file_kb", None)
                if dedup1:
                    stored["config_dedup"] = dedup1
                elif "config_dedup" in stored:
                    del stored["config_dedup"]
                _scan.s1_autoexclude.write_overlay(auto_path, stored)
    if auto_path and auto_path.is_file():
        new_cfg = _scan.config_mod.Config(copy.deepcopy(cfg._data))
        # expand=False: the overlay is LLM-authored; ${...} must stay literal.
        new_cfg, _ = _scan.config_mod.apply_step1_overlay(new_cfg, auto_path, expand=False)
        # The overlay's own entries, not the merged step1 lists it was appended to
        overlay = yaml.safe_load(auto_path.read_text(encoding="utf-8")) or {}
        _scan.console.write(f"  [auto-step1] applied overlay  "
                      f"(+{len(overlay.get('exclude_dirs') or [])} dirs "
                      f"+{len(overlay.get('exclude_exts') or [])} exts "
                      f"+{len(overlay.get('exclude_globs') or [])} globs{removal_note})")
        return new_cfg
    return cfg


def run_s0(state: ScanState) -> object:
    """Step 0 — static seed (graph-sourced entry points/sinks)."""
    s = _scan.load_ckpt(state.ckpt_dir, state.scan_id, "s0") if state.args.resume else None
    if s is None:
        _sp_start(state, "s0", "graph")
        with _scan.stage("Step 0 — Static seed (graph)", n=0, total=11,
                   stage_id="s0"), _scan.TOKENS.phase("s0-seed"):
            s = _scan.s0_seed.run(str(state.repo), state.cfg, graph_handle=state.graph_handle)
        _scan.save_ckpt(state.ckpt_dir, state.scan_id, "s0", s)
        _save_stage_provenance(state, "s0")
        _sp_done(state, "s0", detail=(f"entry_points={len(getattr(s, 'entry_points', []) or [])} "
                               f"sinks={len(getattr(s, 'unsafe_sinks', []) or [])}"))
    else:
        _sp_done(state, "s0", outcome="cached")
    return s


def run_diff_plan(state: ScanState, prepared, limits, seed) -> tuple:
    """Diff scan, phase 2: the plan this scan runs under, as ``(plan, early_exit)``, where *early_exit* is the ScanOutcome to return when ``threshold_action: fail`` refuses a too-large diff."""
    from types import SimpleNamespace

    from vvaharness.codegraph.build import graph_is_degenerate
    from vvaharness.diffscan import plan as diff_plan_mod
    args = state.args
    cached = (_scan.load_ckpt(state.ckpt_dir, state.scan_id, DIFF_PLAN_STEP)
              if args.resume else None)
    if cached is not None:
        plan = cached
    elif not prepared.requested:
        # No diff flags: a normal full scan. It still saves ITS OWN diff_plan (mode="full" with a
        # real identity), so a later --resume with diff flags newly ADDED has something concrete to
        # compare against, instead of silently reusing this scan's full-scope S0-S5 checkpoints.
        plan = diff_plan_mod.DiffPlan(mode="full", identity=prepared.identity)
        _scan.save_ckpt(state.ckpt_dir, state.scan_id, DIFF_PLAN_STEP, plan)
    else:
        # The graph exists now, so the change-ratio gate and the closure can run; the ratio's
        # denominator is the WALKED inventory (S0's), not the repo filesystem or the graph.
        try:
            plan = diff_plan_mod.finalize(
                prepared, walked_inventory=list(getattr(seed, "all_files", None) or []),
                limits=limits, graph_handle=state.graph_handle,
                graph_degenerate=graph_is_degenerate(
                    SimpleNamespace(graph_handle=state.graph_handle)),
                repo=state.repo)
        except diff_plan_mod.DiffPlanError as e:
            # threshold_action=fail raises here, the same exit-2 contract as prepare()'s own
            return None, _fail_diff_plan(e)
        _scan.save_ckpt(state.ckpt_dir, state.scan_id, DIFF_PLAN_STEP, plan)
    if plan.mode == "diff":
        _scan.console.write(
            f"  [diff] scope={len(plan.scope)} files (changed={len(plan.changed)} "
            f"closure={len(plan.closure)}) ratio={plan.scanned_ratio:.1%}"
            if plan.scanned_ratio is not None else f"  [diff] scope={len(plan.scope)} files")
        if plan.base_widened:
            # The widening is correct (a file changed since the reference but not since
            # --diff-base must stay in scope); this is what makes it visible, not silent.
            _scan.console.write(
                f"  [diff] base widened: --diff-base {plan.base_ref} "
                f"({(plan.requested_base_sha or '')[:12]}) → {(plan.base_sha or '')[:12]} "
                f"(reference scan's commit), so changes since the reference stay in scope")
    elif plan.force_full_reason:
        _scan.console.write(f"  [diff] full scan — force_full_reason={plan.force_full_reason}")
    return plan, None


def run_s1_preprocess(state: ScanState, seed) -> object:
    """Step 1 — pre-process (file inventory, CVE/control injection)."""
    c = _scan.load_ckpt(state.ckpt_dir, state.scan_id, "s1") if state.args.resume else None
    if c is None:
        _sp_start(state, "s1", "inventory")
        with _scan.stage("Step 1 — Pre-process (inventory, deterministic)", n=1, total=11,
                   stage_id="s1"), _scan.TOKENS.phase("s1-preprocess"):
            c = _scan.s1_preprocess.run(str(state.repo), state.cfg, state.cves, state.controls,
                                        seed=seed, graph_handle=state.graph_handle)
        _scan.save_ckpt(state.ckpt_dir, state.scan_id, "s1", c)
        _save_stage_provenance(state, "s1")
        _sp_done(state, "s1", detail=f"files={len(getattr(c, 'all_files', []) or [])}")
    else:
        # s1_preprocess.run() registers the tool scope itself on a fresh run, but it is
        # process-global, in-memory state: a cached s1 restores ctx without re-registering it.
        # Left alone, every agentic stage after such a --resume reads the whole repo (minus the
        # always-excluded dirs) while the report still names the narrow set it believes it saw.
        # Re-register from the pre-dedup inventory s1 used, else the post-dedup ctx.all_files.
        _localtools.set_scope(str(state.repo), (getattr(seed, "all_files", None)
                                                or getattr(c, "all_files", None) or []))
        _sp_done(state, "s1", outcome="cached")
    return c


def run_s2_threat_model(state: ScanState, ctx) -> tuple:
    """Step 2, the threat model: ``(tm, s2_reran, early_exit)``, where *early_exit* is the ScanOutcome to return on a hard failure."""
    tm_local = (_scan.load_ckpt(state.ckpt_dir, state.scan_id, "s2")
               if state.seeded else None)
    # Only a fresh s2 invalidates s3+: treating a restored checkpoint as "re-ran" would
    # re-run s3..s8 on every resume. Set as soon as a re-run is ATTEMPTED, not only on a
    # clean return -- an s2 that throws also leaves s3+ built from a stale threat model,
    # and must cascade exactly like an empty or successful rerun does.
    reran = False
    if tm_local is None:
        reran = True
        try:
            _sp_start(state, "s2", f"{_m(state, 'threatmodel')}")
            with _scan.stage(f"Step 2 — Threat model ({_m(state, 'threatmodel')})",
                       n=2, total=11, stage_id="s2"), \
                    _scan.TOKENS.phase("s2-threatmodel"):
                tm_local = _scan.s2.run(str(state.repo), state.repo_name, state.cfg, state.cves,
                                        state.controls, ctx=ctx,
                                        app_profile=state.app_profile, scan_id=state.scan_id)
            # model_validate({}) succeeds, so an empty checkpoint would pin --resume forever
            if tm_local.threats or tm_local.assets or tm_local.trust_boundaries:
                _scan.save_ckpt(state.ckpt_dir, state.scan_id, "s2", tm_local)
                _save_stage_provenance(state, "s2")
            else:
                _scan.COUNTERS.bump("s2_degraded")
            _sp_done(state, "s2", detail=(f"assets={len(tm_local.assets)} "
                                   f"boundaries={len(tm_local.trust_boundaries)} "
                                   f"threats={len(tm_local.threats)}"))
        except _scan.S2HollowAfterRetry as e:
            _scan.COUNTERS.bump("s2_degraded")
            _scan._errlog.log("s2", state.repo_name, str(e), reason=e.reason)
            _sp_done(state, "s2", outcome="error", detail=f"hollow after retry ({e.reason})")
            state.tracker.stop_live()
            _scan.console.mark("fail", f"{e}", lead="\n")
            return None, reran, ScanOutcome(
                None, 0, exit_code=1, reason=f"threat model (S2) hollow after retry ({e.reason})")
        except Exception as e:
            if _scan.is_halt_error(e):
                raise
            log.warning(_scan.Event.S2_STEP_FAILED, detail=str(e))
            # s2 already logs its own failures; logging again double-counts
            if not _scan._errlog.already_logged(e):
                _scan._errlog.log("s2", state.repo_name, e)
            _sp_done(state, "s2", outcome="error",
                     detail=_scan.redact(f"{type(e).__name__}: {e}"))
            # Worse than an empty model: attribution and the AC lens both go
            _scan.COUNTERS.bump("s2_degraded")
            tm_local = None
    else:
        _sp_done(state, "s2", outcome="cached")
    return tm_local, reran, None


def run_s3_decompose(state: ScanState, ctx, s2_reran: bool) -> tuple:
    """Step 3 — decompose into investigation units. Returns ``(manifest, resumed)``."""
    # Reuse s3 only if s2 was restored too: a rerun s2 makes the cached manifest stale
    m = (_scan.load_ckpt(state.ckpt_dir, state.scan_id, "s3")
         if state.seeded and not s2_reran else None)
    resumed = m is not None
    if m is None:
        _sp_start(state, "s3", "deterministic")
        with _scan.stage("Step 3 — Decompose (deterministic)", n=3, total=11,
                   stage_id="s3"), _scan.TOKENS.phase("s3-decompose"):
            m = _scan.s3_decompose.run(ctx, state.cfg)
        _scan.save_ckpt(state.ckpt_dir, state.scan_id, "s3", m)
        _save_stage_provenance(state, "s3")
        _sp_done(state, "s3", detail=f"units={len(getattr(m, 'units', []) or [])}")
    else:
        _sp_done(state, "s3", outcome="cached")
    return m, resumed


def run_s4_deepdive(state: ScanState, ctx, manifest, s3_resumed: bool) -> tuple:
    """Step 4 — deep-dive investigation. Returns ``(findings, outcomes, external, resumed, dropped)``."""
    # Reuse s4 only if s3 was restored too: a rerun s3 mints units a cached s4 never saw
    ck = (_scan.load_ckpt(state.ckpt_dir, state.scan_id, "s4")
          if state.seeded and s3_resumed else None)
    # A non-dict ck is a legacy bare-list checkpoint with no outcomes to trust either.
    if ck is not None and not (isinstance(ck, dict) and _scan.s4_stage_complete(ck)):
        log.warning(_scan.Event.CKPT_STAGE_DEGRADED, step="s4")
        _scan.console.write(
            "  [ckpt] s4 checkpoint has unresolved unit failure(s) from a prior run "
            "(auth/transport halt, parse failure, or no outcome record) — re-running "
            "s4 instead of resuming a degraded result")
        ck = None
    resumed = ck is not None
    outcomes: dict[str, str] = {}
    external = False
    s4_dropped: list[DroppedFinding] = []
    if ck is None:
        units = manifest.sorted_units()
        plan = state.diff_plan
        if plan is not None and plan.mode == "diff":
            # S2/S3 saw the whole repo; only the units that reach S4 are narrowed, and
            # each unit left out is recorded (never a silent drop) so the coverage tally balances
            from vvaharness.diffscan import filter as diff_filter
            units, out_of_scope = diff_filter.split_units(units, plan.scope)
            outcomes.update(dict.fromkeys(out_of_scope, "out_of_diff_scope"))
            if out_of_scope:
                _scan.console.write(f"  [diff] s4: {len(out_of_scope)} unit(s) out of "
                                    f"diff-scan scope, not investigated")
        _sp_start(state, "s4", f"{_m(state, 'deepdive')}")
        with _scan.stage(f"Step 4 — Deep-dive ({_m(state, 'deepdive')}; "
                   f"parallel={knob(state.cfg, 'step4.parallel')})",
                   n=4, total=11, stage_id="s4"), _scan.TOKENS.phase("s4-deepdive"):
            f, s4_outcomes = _scan.s4_deepdive.run(units, ctx, state.cfg, dropped=s4_dropped)
        outcomes.update(s4_outcomes)
        # Bundle the per-unit outcomes with the findings so a --resume that rebuilds metrics still sees the coverage tally.
        _scan.save_ckpt(state.ckpt_dir, state.scan_id, "s4",
                        {"findings": f, "outcomes": outcomes, "dropped": s4_dropped})
        _save_stage_provenance(state, "s4")
        _sp_done(state, "s4", detail=f"findings={len(f)}")
    else:  # dict and s4_stage_complete() both held, or we would have reset to None above
        f = ck.get("findings", [])
        outcomes = ck.get("outcomes", {})
        s4_dropped = ck.get("dropped", [])
        external = s4_input_kind(ck) == "external"
        _sp_done(state, "s4", outcome="cached")
    return f, outcomes, external, resumed, s4_dropped


def run_s5_fresh(state: ScanState, ctx, findings, s4_dropped: list[DroppedFinding]) -> tuple:
    """The s5 stage body when no cached s5 checkpoint applies; S4's drop rows join S5's before the checkpoint, so a resume carries them once."""
    _sp_start(state, "s5", "enrich")
    with _scan.stage("Step 5 — Enrich (snippet + evidence refs, deterministic)",
               n=5, total=11, stage_id="s5"), _scan.TOKENS.phase("s5-prefilter"):
        f, dr = _scan.s5.run(findings, ctx, state.cfg)
    # The S4 checkpoint alone keeps the text of a finding that S4 removed
    pre_dropped = [*(r.model_copy(update={"candidate": None}) if r.candidate else r
                     for r in s4_dropped), *dr]
    _scan.save_ckpt(state.ckpt_dir, state.scan_id, "s5", {"findings": f, "pre_dropped": pre_dropped})
    _save_stage_provenance(state, "s5")
    _sp_done(state, "s5", detail=f"kept={len(f)} dropped={len(dr)}")
    return f, pre_dropped


def run_s6_fresh(state: ScanState, ctx, findings) -> tuple:
    """The s6 stage body when no cached s6 checkpoint applies."""
    _sp_start(state, "s6", f"{_m(state, 'verify')}")
    with _scan.stage(f"Step 6 — Verify ({_m(state, 'verify')})", n=6, total=11,
               stage_id="s6"), _scan.TOKENS.phase("s6-verify"):
        if getattr(ctx, "ev_collection", None):
            # EV armed: live-verifiable findings to the confirm-agent, rest stay static
            from vvaharness.exploit_verification.verify import router as ev_router
            v, dr = ev_router.run(findings, ctx, state.cfg, repo_id=state.repo_id,
                                  scan_id=state.scan_id)
        else:
            v, dr = _scan.s6_verify.run(findings, ctx, state.cfg, repo_id=state.repo_id)
    v = _scan._verified_order(v)
    _scan.save_ckpt(state.ckpt_dir, state.scan_id, "s6", {"verified": v, "dropped": dr})
    _save_stage_provenance(state, "s6")
    _sp_done(state, "s6", detail=f"verified={len(v)} dropped={len(dr)}")
    return v, dr


def run_s7_fresh(state: ScanState, ctx, verified) -> tuple:
    """The s7 dedup stage body, always fresh when reached; the caller owns the s7 cache check."""
    _sp_start(state, "s7", "deterministic")
    with _scan.stage("Step 7 — Dedup (deterministic)", n=7, total=11,
               stage_id="s7"), _scan.TOKENS.phase("s7-dedup"):
        c, dd = _scan.s7_dedup.run(verified, state.cfg, ctx=ctx,
                                   path_prefix=state.path_prefix or "")
    _sp_done(state, "s7", detail=f"canonical={len(c)} dup_dropped={len(dd)}")
    return c, dd


def _carry_content_ids(report: FinalReport, canonical: list[Finding]) -> None:
    """Give a cached *report* the content ids of the stamped *canonical* findings and this release's schema version."""
    ids: dict = {}
    for f in canonical:
        if f.content_id:
            # The store keeps the first row of an identity, so the report does too
            ids.setdefault(identity_of(f), (f.content_id, f.place_id))
    missing = 0
    for rf in report.findings:
        if not rf.finding.content_id:
            hit = ids.get(identity_of(rf.finding))
            if hit:
                rf.finding.content_id, rf.finding.place_id = hit
            else:
                missing += 1
    if missing:
        log.warning(_scan.Event.S8_CONTENT_ID_NOT_CARRIED, scan_findings=len(report.findings), missing=missing)
    report.schema_version = REPORT_SCHEMA_VERSION


def run_s8_chain(state: ScanState, ctx, *, manifest, canonical, all_dropped, verified, dropped,
                 dup_dropped, raw_count, unit_outcomes, external_input, tm, s7_resumed) -> FinalReport:
    """Step 8, chain assembly and the FinalReport; degradation bookkeeping is applied at the call site."""
    r = (_scan.load_ckpt(state.ckpt_dir, state.scan_id, "s8")
         if state.args.resume and s7_resumed else None)
    if r is None:
        end_ts = _scan._metrics.now_iso()
        fp = sum(1 for d in dropped if d.reason == "FALSE_POSITIVE")
        # TRUE_POSITIVE verdicts, not len(verified): EV keeps some the static verifier rejected
        true_pos, ev_rescued = _scan._verified_counts(verified)
        merged_pre, s4_removed = _scan._metrics.drop_counts(all_dropped)
        metrics = _scan._metrics.build(
            ctx, manifest,
            repo_name=state.repo_name, start_ts=state.start_ts, end_ts=end_ts,
            scan_id=state.scan_id, raw_findings=raw_count, true_pos=true_pos,
            false_pos=fp, duplicates=len(dup_dropped),
            merged_before_verification=merged_pre, investigation_dropped=s4_removed,
            ev_rescued=ev_rescued,
            unit_outcomes=unit_outcomes,
            external_input=external_input,
            role_models=state.role_models, pricing=state.pricing,
        )
        mode = "agentic" if knob(state.cfg, "step8.agent_chains") else "deterministic"
        _sp_start(state, "s8", mode)
        with _scan.stage(f"Step 8 — Chain ({mode})", n=8, total=11,
                         stage_id="s8"), _scan.TOKENS.phase("s8-chain"):
            r = _scan.s8_chain.run(canonical, ctx, state.cfg,
                              dropped=all_dropped,
                              raw_findings_count=raw_count,
                              metrics=metrics,
                              unit_threats=manifest.threats_by_unit(tm))
        # build() ran before s8, so its metrics miss s8's spend; re-snapshot before persisting
        _scan._metrics.refresh_tokens(r.metrics, end_ts=_scan._metrics.now_iso(),
                                role_models=state.role_models, pricing=state.pricing)
        r.repo_name = state.repo_name
        r.threat_model = tm
        r.app_profile = state.app_profile
        r.threats_without_unit = manifest.threats_without_unit_for(tm)
        if knob(state.cfg, "output.emit_unreachable_appendix"):
            r.unreachable_files = manifest.unreachable_files
        # Pin HEAD so S10 (now or later via remediate --from-report) can refuse on mismatch.
        r.git_sha = _scan._head_sha(state.repo)
        _scan.save_ckpt(state.ckpt_dir, state.scan_id, "s8", r)
        _save_stage_provenance(state, "s8")
        _sp_done(state, "s8", detail=f"findings={len(r.findings)} chains={len(r.chains)}")
    else:
        _carry_content_ids(r, canonical)
        _sp_done(state, "s8", outcome="cached")
    return r


def run_s9_sarif(state: ScanState, ctx, report) -> None:
    """Step 9 — write the SARIF artifact."""
    done = _scan.load_ckpt(state.ckpt_dir, state.scan_id, "s9") if state.args.resume else None
    if done is None or not state.sarif_path.exists():
        _sp_start(state, "s9", "sarif")
        with _scan.stage(f"Step 9 — SARIF (app_id={state.application_id or '-'})",
                   n=9, total=11, stage_id="s9"):
            _scan.s9_sarif.run(report, state.sarif_path,
                         application_id=state.application_id, app_info=state.app_info,
                         cfg=state.cfg)
        _scan.console.write(f"  [out] wrote {state.sarif_path}")
        _scan.save_ckpt(state.ckpt_dir, state.scan_id, "s9", str(state.sarif_path))
        _sp_done(state, "s9", detail=f"sarif={state.sarif_path.name}")
    else:
        _sp_done(state, "s9", outcome="cached")


@_scan.with_injected_skills
def scan_repo(repo: Path, repo_name: str, application_id: str | None,
              args, cfg,
              path_prefix: str | None = None,
              ev_collection_in=None) -> ScanOutcome:
    """Run the profile-selected S0-S11 workflow against one local checkout, returning a :class:`ScanOutcome`."""
    # One absolute, real root for every stage: a relative one gets re-rooted twice by within_repo
    repo = Path(repo).resolve()
    # Raises on failure; the batch driver catches it
    repo_id = _scan.repo_id_for(repo)

    # SECURITY: checkpoint state MUST NOT live in the scanned repo; state_root() never creates it
    _state_dir = _scan._store.state_root()
    ckpt_dir = _state_dir / "checkpoints" / repo_id
    # Checkpoints live in the SQLite state store; ckpt_dir is kept for save_ckpt/load_ckpt call-site compatibility and used on disk only for the --auto-step1 overlay.
    # repo_root is the audit column: under containment it must record the HOST target,
    # matching what repo_id_for hashed — never the constant /workspace mount path.
    _scan._store.register_repo(repo_id, repo_root=_scan.contained_repo_path(str(repo.resolve())),
                               repo_name=repo_name)

    # Step 10's exit code, carried to every return so an early --stop-after and a full run report the same way.
    rem_rc = 0

    # Belt-and-braces: refuse --resume if ckpt_dir somehow resolves inside the target tree.
    if args.resume:
        try:
            ckpt_dir.resolve().relative_to(repo.resolve())
        except ValueError:
            pass  # good — ckpt_dir is OUTSIDE the repo
        else:
            _scan.console.mark("fail", "refusing --resume: checkpoint dir resolves inside the "
                  "scanned repository", indent=0)
            return ScanOutcome(None, 0)

    # Diff scan, phase 1, before the scan opens: a bad ref or reference exits 2 without leaving a
    # scan row behind, and its identity decides below whether a --resume may inherit anything
    from vvaharness.diffscan.plan import DiffPlanError
    try:
        prepared_diff, diff_limits = _prepare_diff_scan(repo, args, cfg)
    except DiffPlanError as e:
        return _fail_diff_plan(e)

    # Every invocation is its own scan; a --resume reads the stages it lacks from the scan it resumes
    repo_head = _scan._head_sha(repo)
    # --stop-after ev checks the scan it would resume, so a later --resume still reads its stages
    resumed_from = (_resume_source(repo_id, repo_head)
                    if args.resume or args.stop_after == "ev" else None)
    if (args.resume and resumed_from and prepared_diff.requested
            and _resumes_injected_findings(ckpt_dir, resumed_from)):
        log.error(_scan.Event.DIFF_SCAN_EXTERNAL_FINDINGS_UNSUPPORTED, scan_id=resumed_from[:12])
        return ScanOutcome(None, 0, exit_code=2)
    if args.resume and resumed_from:
        cached_plan = _scan.load_ckpt(ckpt_dir, resumed_from, DIFF_PLAN_STEP)
        own_report = _overwritten_own_report(prepared_diff, cached_plan, repo, repo_id, resumed_from)
        if own_report is not None:
            log.warning(_scan.Event.DIFF_SCAN_RESUME_OWN_REPORT, scan_id=resumed_from[:12],
                        reference=str(own_report))
            return _fail_diff_plan(DiffPlanError(
                f"--resume: the reference {own_report} holds the report of the scan to resume, "
                f"so the scan cannot resume against the reference it started with. Run the scan "
                f"again without --resume, and name the reference with --diff-reference"))
        # A stale diff scope means nothing it checkpointed may be reused: start from nothing
        if _diff_resume_is_stale(prepared_diff, cached_plan, resumed_from):
            resumed_from = None
    elif prepared_diff.requested:
        own_report = _rerun_own_report(prepared_diff, getattr(args, "diff_reference", None))
        if own_report is not None:
            log.warning(_scan.Event.DIFF_SCAN_RERUN_OWN_REPORT, reference=str(own_report))
            return _fail_diff_plan(DiffPlanError(
                f"the reference {own_report} holds the report of a diff scan of this same base and "
                f"head, so this scan would read the changes it found as existing, not new. Name the "
                f"reference to compare against with --diff-reference"))
    config_path = getattr(args, "config", None)
    config_sha256 = _scan._config_file_sha256(config_path) if config_path else None
    scan_id = _scan._store.start_scan(repo_id, repo_head=repo_head, config_sha256=config_sha256,
                                      stop_after=args.stop_after, resumed_from=resumed_from)

    # Uncontained: <repo>/security-scan (a committed symlink there is refused — it would redirect
    # every artifact AND the error log). Contained: the state artifacts dir, because the repo mount
    # is read-only and a write into the clone would fail only after the full model spend.
    out_dir = _scan.scan_output_dir(repo, repo_id, scan_id)
    # The run manifest follows the report ONLY under containment (cwd is the read-only image dir
    # there). Uncontained, it keeps its historical cwd destination.
    if _scan.contained():
        _scan.set_run_artifacts_dir(out_dir)

    t0 = time.time()
    start_ts = _scan._metrics.now_iso()
    # Filesystem-safe timestamp (':' is illegal on Windows).
    ts_safe = start_ts.replace(":", "").replace("-", "")
    module_safe = _scan._artifact_module_name(repo_name)
    out_path = out_dir / f"{module_safe}_{ts_safe}_report.md"
    sarif_path = out_dir / f"{module_safe}_{ts_safe}_report.sarif"
    # Configure the per-scan error log BEFORE any stage can call _errlog.log(), so failures land in the scan's artifacts dir rather than the module-global default.
    _scan._errlog.configure(out_dir / f"{module_safe}_{ts_safe}_errors.jsonl")
    _scan.console.write(f"  [out] artifacts dir {out_dir}")

    # Before auto-step1/S1 so --stop-after ev is spend-free
    ev_collection = _scan._ev_prep(repo, args, cfg, ckpt_dir=ckpt_dir, scan_id=scan_id,
                                   collection_in=ev_collection_in)
    if args.stop_after == "ev":
        _scan._store.finish_scan(scan_id)
        return ScanOutcome(None, 0)

    tracker = None
    graph_handle = graph_dir = None
    # Every exit from here (each --stop-after, the return, any exception, a failed graph build)
    # must close the scan and release the workspace
    try:
        # The trace file opens at a coverage gate's first event: a gates-off scan writes none.
        _coverage_log.init(out_dir / f"{module_safe}_{ts_safe}_coverage.jsonl")
        graph_handle, graph_dir = run_graph_build(cfg, repo_id, repo)
        cfg = run_auto_step1(args, cfg, repo_id=repo_id, ckpt_dir=ckpt_dir,
                             graph_handle=graph_handle, repo=repo, repo_name=repo_name)

        # Optional file/unit progress tracker (stages consume cfg._scan_progress).
        tracker = _scan.ScanProgress.from_cfg(cfg, repo_name=repo_name)
        _scan.set_active_tracker(tracker)
        cfg._data["_scan_progress"] = tracker

        _scan.console.banner()
        _scan.console.write(f"Agentic SAST  repo={repo}  module={repo_name}  "
                            f"app_id={application_id or '-'}  repo_id={repo_id}")
        _scan.console.write("  models:")
        for role, m in _scan._iter_model_roles(cfg):
            mid, via, extras = _scan.resolve_model(m)
            ex = f" {extras}" if extras else ""
            _scan.console.write(f"    {role:<11} -> {mid:<28} [{via}]{ex}")

        cfg_dir = Path(args.config).resolve().parent
        cves = _scan.load_cves(_scan._resolve_against(cfg_dir, cfg.inject.cve_file))
        controls = _scan.load_controls(_scan._resolve_against(cfg_dir, cfg.inject.controls_file))
        app_profile, app_info = _scan._load_app_profile(application_id)
        _scan.console.write(f"  injected: {len(cves)} CVEs, {len(controls)} controls, "
                            f"app_profile={'yes' if app_profile else 'no'}")

        # Role -> model id plus the price table: the two ingredients of per-stage cost_usd
        role_models = {role: _scan.resolve_model(m)[0] for role, m in _scan._iter_model_roles(cfg)}
        pricing = _scan.load_pricing_cached(knob(cfg, "pricing.file"))
        # Role -> via + this run's config hash, so a --resume under another --config keeps origin
        role_vias = {role: _scan.resolve_model(m)[1] for role, m in _scan._iter_model_roles(cfg)}

        state = ScanState(
            repo=repo, repo_name=repo_name, application_id=application_id, args=args, cfg=cfg,
            path_prefix=path_prefix, repo_id=repo_id, ckpt_dir=ckpt_dir, out_dir=out_dir,
            out_path=out_path, sarif_path=sarif_path, cfg_dir=cfg_dir, repo_head=repo_head,
            t0=t0, start_ts=start_ts, scan_id=scan_id, graph_handle=graph_handle,
            graph_dir=graph_dir, tracker=tracker, cves=cves, controls=controls,
            app_profile=app_profile, app_info=app_info, ev_collection=ev_collection,
            role_models=role_models, pricing=pricing, role_vias=role_vias,
            config_sha256=config_sha256,
            seeded=bool(args.resume or getattr(args, "external_findings", None)),
        )

        # Pure static, zero extra tokens: reads the graph's SecuritySink/SecurityEntryPoint nodes into
        # EntryPoint/Sink lists that s1 merges into the ContextPackage.
        seed = run_s0(state)
        # Diff scan, phase 2: the graph and the walked inventory both exist now
        diff_plan, early_exit = run_diff_plan(state, prepared_diff, diff_limits, seed)
        if early_exit is not None:
            return early_exit
        state = replace(state, diff_plan=diff_plan)
        if args.stop_after == "s0":
            return ScanOutcome(None, 0)

        ctx = run_s1_preprocess(state, seed)
        ctx.app_profile = app_profile
        ctx.ev_collection = ev_collection      # from the pre-S1 EV probe (None when EV off)
        ctx.graph_handle = graph_handle
        if args.stop_after == "s1":
            return ScanOutcome(None, 0)

        # --semgrep-report: its findings are seeded as S2-S4 here, so those three load them below
        external = getattr(args, "external_findings", None)
        if external:
            _scan.seed_external_findings(ckpt_dir, scan_id, external)

        tm, s2_reran, early_exit = run_s2_threat_model(state, ctx)
        if early_exit is not None:
            return early_exit
        # Always re-attach (s2/CMDB may differ across resumed runs).
        ctx.threat_model = tm
        if tm is not None and tm.threats:
            # scan_id is minted fresh every invocation, cached s2 or not -- always save here.
            _scan._store.save_threats(scan_id, tm.threats, getattr(ctx, "entry_points", []) or [],
                                      getattr(ctx, "unsafe_sinks", []) or [])
        if args.stop_after == "s2":
            return ScanOutcome(None, 0)

        manifest, s3_resumed = run_s3_decompose(state, ctx, s2_reran)
        if args.stop_after == "s3":
            return ScanOutcome(None, 0)

        findings, unit_outcomes, external_input, s4_resumed, s4_dropped = run_s4_deepdive(
            state, ctx, manifest, s3_resumed)
        if args.stop_after == "s4":
            return ScanOutcome(None, 0)
        s4_findings = findings

        # s4-only snapshot: the fallback denominator for a legacy (pre-6-tuple) s7 checkpoint
        s4_count = len(findings)

        # ── Steps 5+6+7 — independent progress + legacy-compatible S7 bundle ──
        # Reuse s7 only if s4 was restored too: a rerun s4 makes the cached s5/s6/s7 bundle stale.
        # s5/s6 below already refuse to reuse on top of a rerun s4; this closes the same gap for
        # s7's own checkpoint, which otherwise short-circuits s5+s6+s7 unconditionally.
        s7_ckpt = _scan.load_ckpt(ckpt_dir, scan_id, "s7") if args.resume and s4_resumed else None
        legacy_s7_note = ""
        if s7_ckpt is None:
            # Reuse S5 only if S4 was restored too: a rerun S4 makes every downstream row stale
            s5_ckpt = (_scan.load_ckpt(ckpt_dir, scan_id, "s5")
                       if args.resume and s4_resumed else None)
            s5_resumed = s5_ckpt is not None
            if s5_ckpt is None:
                findings, pre_dropped = run_s5_fresh(state, ctx, findings, s4_dropped)
            else:
                findings = s5_ckpt["findings"]
                pre_dropped = s5_ckpt["pre_dropped"]
                _sp_done(state, "s5", outcome="cached")
            if args.stop_after == "s5":
                return ScanOutcome(None, 0)

            # Reuse S6 only if S5 was restored: a fresh S5 may have produced a different input set
            s6_ckpt = (_scan.load_ckpt(ckpt_dir, scan_id, "s6")
                       if args.resume and s5_resumed else None)
            if s6_ckpt is None:
                verified, dropped = run_s6_fresh(state, ctx, findings)
            else:
                # Sorted here too, so a pre-sort checkpoint resumes in a fresh run's order
                verified = _scan._verified_order(s6_ckpt["verified"])
                dropped = s6_ckpt["dropped"]
                _sp_done(state, "s6", outcome="cached")
            if args.stop_after == "s6":
                return ScanOutcome(None, 0)
            canonical, dup_dropped = run_s7_fresh(state, ctx, verified)
            _scan._prune_ev_replays(scan_id, canonical, ctx)
            # 6th member: the post-s5 count, so a --resume runs the ledger check without s5
            s5_out_count = len(findings)
            _scan.save_ckpt(ckpt_dir, scan_id, "s7",
                      (pre_dropped, verified, dropped, canonical, dup_dropped, s5_out_count))
            _save_stage_provenance(state, "s7")
            _resume_cmd = _resume_command(repo, args, application_id, diff_plan)
            _scan.console.write(f"  [ckpt] s7 saved (repo_id {repo_id}); resume with: {_resume_cmd}")
        elif len(s7_ckpt) == 6:
            pre_dropped, verified, dropped, canonical, dup_dropped, s5_out_count = s7_ckpt
            _sp_done(state, "s5", outcome="cached")
            _sp_done(state, "s6", outcome="cached")
            _sp_done(state, "s7", outcome="cached")
        elif len(s7_ckpt) == 5:
            pre_dropped, verified, dropped, canonical, dup_dropped = s7_ckpt
            # Predates the 6th member: ledger check suppressed, but the s5 drop audit IS present
            s5_out_count = None
            legacy_s7_note = ("s5 post-enrich count unavailable for the finding "
                              "ledger balance check (legacy checkpoint)")
            _sp_done(state, "s5", outcome="cached")
            _sp_done(state, "s6", outcome="cached")
            _sp_done(state, "s7", outcome="cached")
        else:  # legacy 4-tuple checkpoint (pre_dropped not stored)
            verified, dropped, canonical, dup_dropped = s7_ckpt
            pre_dropped = []
            s5_out_count = None
            # No S5 drop audit in this row and no post-enrich count; the report must say so
            legacy_s7_note = "s5 drop audit unavailable (legacy checkpoint)"
            _sp_done(state, "s5", outcome="cached")
            _sp_done(state, "s6", outcome="cached")
            _sp_done(state, "s7", outcome="cached")
        # Honour --stop-after s5/s6 even on a --resume: the in-branch early-returns above are skipped when a combined s5+6+7 checkpoint is loaded.
        if args.stop_after in ("s5", "s6"):
            return ScanOutcome(None, 0)
        # A checkpoint from before content ids holds findings without one
        file_lines = FileCache.for_scan(ctx.repo_root, state.cfg).lines
        stamp_content_ids(canonical, file_lines, ctx.graph_handle, ctx.repo_root)
        # A finding a partial scan did not report may never have been looked at
        # A diff scan is partial by design; as the next scan's baseline it would hide the wider set of
        # findings a full scan left open
        _scan._record_findings(repo_id, state.scan_id, canonical, dropped,
                               complete=(diff_plan.mode != "diff" and _scan._is_complete_scan(
                                   tm, ctx.all_files, unit_outcomes)))
        _scan._enrich_findings(canonical, app_info, path_prefix=path_prefix)
        all_dropped = _scan._with_survivor_verdicts(pre_dropped, verified, dropped) + dropped + dup_dropped
        # raw_findings_count redefined: the s4-only snapshot undercounts (s5 mints rows after it)
        raw_count = s5_out_count if s5_out_count is not None else s4_count
        if s5_out_count is not None:
            ledger_msg = _scan._ledger_imbalance(s5_out_count, verified, dropped)
            if ledger_msg:
                log.warning(_scan.Event.LEDGER_IMBALANCE, detail=ledger_msg)
                # recovered=True: an accounting invariant, not transport; no VVAH-E0xx code for it
                _scan._errlog.log("s6-verify", repo_name, ledger_msg, recovered=True)
        if args.stop_after == "s7":
            return ScanOutcome(None, 0)

        # Reuse s8 only if s7 was restored too: a rerun s7 (new canonical findings, or a re-run
        # s2 re-deriving threats_without_unit) makes the cached FinalReport stale
        s7_resumed = s7_ckpt is not None
        report = run_s8_chain(state, ctx, manifest=manifest, canonical=canonical,
                              all_dropped=all_dropped, verified=verified, dropped=dropped,
                              dup_dropped=dup_dropped, raw_count=raw_count,
                              unit_outcomes=unit_outcomes, external_input=external_input,
                              tm=tm, s7_resumed=s7_resumed)
        if legacy_s7_note and legacy_s7_note not in report.degraded_reason:
            # APPEND, never assign: S8 may own one. Flips `degraded` too, or renderers hide the note
            report.degraded_reason = (f"{report.degraded_reason}; {legacy_s7_note}"
                                      if report.degraded_reason else legacy_s7_note)
            report.degraded = True
        _scan._apply_degradation_flags(report, unit_outcomes)

        # A degraded report used to still exit 0; ORed into every ScanOutcome below at rem_rc/val_rc's precedence.
        degraded_rc = 1 if report.degraded else 0

        # Reconciles a diff scan against its reference before minting its case ids, and may
        # append carried-forward findings: so what S10/S11 select from is taken only after it
        md_text = _scan._write_reports(report, repo, cfg, out_path, diff=_scan.DiffReportInputs(
            plan=diff_plan, unit_outcomes=unit_outcomes, units=manifest.units,
            walked_inventory=list(getattr(seed, "all_files", None) or []),
            graph_handle=graph_handle))
        _scan._record_candidates(
            repo_id, state.scan_id, s4_findings=s4_findings, s4_dropped=s4_dropped,
            pre_dropped=pre_dropped, verified=verified, dropped=dropped, dup_dropped=dup_dropped,
            reported=report.findings, threat_of={u.id: u.threat_id for u in manifest.units},
            lines_of=file_lines)
        # A carried-forward finding is a reproduced PRIOR verdict, not this scan's own detection:
        # it must never drive S10/S11 (live tooling against a finding this scan never re-examined),
        # nor gate them on by itself. findings.json, the report and SARIF still carry it.
        actionable_findings = [rf for rf in report.findings if not rf.carried_forward]
        if args.stop_after == "s8":
            return _scan_outcome(out_path, report, rem_rc=rem_rc, degraded_rc=degraded_rc)

        run_s9_sarif(state, ctx, report)

        # Once per run: a successful upload is checkpointed so --resume does not re-send the pair
        ingest_done = _scan.load_ckpt(ckpt_dir, scan_id, "ingest") if args.resume else None
        if ingest_done:
            _scan.console.write("  [ingest] already uploaded (checkpoint) - skipping")
        else:
            ok = _scan._upload_to_ingest(
                out_path,
                sarif_path,
                repository_name=repo_name,
                application_id=application_id,
                cfg=cfg,
                cfg_dir=cfg_dir,
            )
            if ok:
                _scan.save_ckpt(ckpt_dir, scan_id, "ingest", True)

        if args.stop_after == "s9":
            return _scan_outcome(out_path, report, rem_rc=rem_rc, degraded_rc=degraded_rc)

        # Runs INSIDE scan_repo() so the clone still exists; writes per-finding artefacts under
        # <repo>/security-remediation/<slug>/, same layout as the standalone `vvaharness remediate`
        # command.
        rem_on = bool(getattr(args, "remediate", False)
                      or knob(cfg, "step_remediate.enabled"))

        if not (rem_on and actionable_findings):
            _sp_done(state, "s10", outcome="disabled")
        else:
            rem_err = _scan._remediate_preflight(cfg, args, repo, report)
            if rem_err:
                _scan.console.write(f"  [s10] DISABLED — {rem_err}")
                _scan._errlog.log("s10.preflight", repo_name, RuntimeError(rem_err))
                _sp_done(state, "s10", outcome="disabled")
            else:
                rem_progress: dict[str, int] = {}
                _sp_start(state, "s10", f"{_m(state, 'remediate')}")
                with _scan.stage(f"Step 10 — Remediate ({_m(state, 'remediate')})",
                           n=10, total=11, stage_id="s10"), \
                        _scan.TOKENS.phase("s10-remediate"):
                    rem_rc = _scan._run_remediation(report, repo, cfg, ckpt_dir, scan_id,
                                              resume=args.resume,
                                              top=getattr(args, "top", None),
                                              report_md=out_path,
                                              progress=rem_progress,
                                              path_prefix=path_prefix,
                                              actionable_findings=actionable_findings)
                _sp_done(state, "s10", detail=_scan._progress_detail(
                    rem_progress, "attempted", "fixed", "not_fixed"))
                if rem_rc:
                    log.warning(_scan.Event.REMEDIATION_INCOMPLETE, exit_code=rem_rc)

        if args.stop_after == "s10":
            _scan.refresh_report_tokens(report, repo, cfg, out_path,
                                        role_models=state.role_models, pricing=state.pricing)
            return _scan_outcome(out_path, report, rem_rc=rem_rc, degraded_rc=degraded_rc)

        # Initialised HERE, on the straight-line path: the disabled branches skip the call below
        val_rc = 0
        val_on = bool(knob(cfg, "step_validate.enabled"))
        # `and actionable_findings`, like s10: else s11 finds no case on a clean repo and returns 1,
        # and a carried-forward finding is no more work to validate than it is to remediate
        if not (val_on and actionable_findings):
            _sp_done(state, "s11", outcome="disabled")
        else:
            val_err = _scan._validate_preflight(cfg)
            if val_err:
                _scan.console.write(f"  [s11] DISABLED — {val_err}")
                _scan._errlog.log("s11.preflight", repo_name, RuntimeError(val_err))
                _sp_done(state, "s11", outcome="disabled")
            else:
                val_progress: dict[str, int] = {}
                _sp_start(state, "s11", "validation")
                with _scan.stage("Step 11 — Validate (s11)", n=11, total=11,
                           stage_id="s11"), _scan.TOKENS.phase("s11-validate"):
                    val_rc = _scan._run_validation(repo, cfg, config_path=args.config,
                                             resume=args.resume, report_md=out_path,
                                             progress=val_progress)
                _sp_done(state, "s11", detail=_scan._progress_detail(
                    val_progress, "validated", "passed", "failed"))
        md_text = _scan.refresh_report_tokens(report, repo, cfg, out_path,
                                              role_models=state.role_models,
                                              pricing=state.pricing) or md_text
        if args.stop_after == "s11":
            return _scan_outcome(out_path, report, rem_rc=rem_rc, val_rc=val_rc,
                                 degraded_rc=degraded_rc)

        elapsed = time.time() - t0
        _scan.console.write(f"\nDone in {elapsed:.0f}s. {len(report.findings)} verified "
                      f"findings ({len(report.dropped)} dropped), "
                      f"{len(report.chains)} chains.")
        _scan.token_total_line(report)
        _scan.console.write(f"Report: {out_path}")

        print(_scan.console.clean(md_text))
        return _scan_outcome(out_path, report, rem_rc=rem_rc, val_rc=val_rc,
                             degraded_rc=degraded_rc)
    finally:
        _coverage_log.close()
        if tracker is not None:
            tracker.stop_live()
        _scan._store.finish_scan(scan_id)
        if graph_handle:
            graph_handle.close()
        # Best effort: Windows can still hold the mapping briefly after close; gc sweeps the rest
        if graph_dir is not None:
            shutil.rmtree(graph_dir, ignore_errors=True)
