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


"""Checkpoint/resume key derivation and JSON-backed storage in the SQLite state store."""
from __future__ import annotations

import hashlib
import json
import os
import warnings
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Final, Literal

from pydantic import TypeAdapter, ValidationError
from typing_extensions import NotRequired, TypedDict

from vvaharness.models import (
    ContextPackage,
    DroppedFinding,
    FinalReport,
    Finding,
    TaskManifest,
    ThreatModel,
)
from vvaharness.models.scan import SeedPackage
from vvaharness.models.scan.findings import CHECKPOINT_CONTEXT, ORIGIN_EXTERNAL
from vvaharness.orchestrator import store
from vvaharness.orchestrator.artifacts import contained
from vvaharness.util import console, logs
from vvaharness.util.events import Event

log = logs.get_logger(__name__)


# TypeAdapter both serialises (dump_json) and validates on load (validate_json), rejecting a tampered value instead of smuggling it into the pipeline.
class _S4Ckpt(TypedDict):
    findings: list[Finding]
    outcomes: dict[str, str]
    # Absent from a checkpoint written before S4 recorded its drops: it resumes with none
    dropped: NotRequired[list[DroppedFinding]]
    input_kind: NotRequired[Literal["deepdive", "external"]]


def s4_input_kind(checkpoint: dict) -> str:
    if "input_kind" in checkpoint:
        return checkpoint["input_kind"]
    findings = checkpoint.get("findings", [])
    outcomes = checkpoint.get("outcomes", {})
    origins = {str(getattr(finding, "origin", None) or "external") for finding in findings}
    if findings and outcomes == dict.fromkeys(origins, "confirmed"):
        return "external"
    return "deepdive"


#: Per-unit outcomes meaning no trustworthy result — "guardrail"/"skipped" are excluded since they're deterministic for a given config, so retrying them on --resume alone wouldn't heal them.
_S4_UNTRUSTED_OUTCOMES = frozenset({"error", "halted", "uninvestigated", "failed"})


def s4_stage_complete(checkpoint: dict) -> bool:
    """Whether an S4 checkpoint has no unit left in an unresolved failure state; False means --resume must not reuse it."""
    outcomes = checkpoint.get("outcomes", {})
    return not any(outcome in _S4_UNTRUSTED_OUTCOMES for outcome in outcomes.values())


class _S5Ckpt(TypedDict):
    findings: list[Finding]
    pre_dropped: list[DroppedFinding]


class _S6Ckpt(TypedDict):
    verified: list[Finding]
    dropped: list[DroppedFinding]


# 6-tuple current (trailing int = post-s5 count for --resume); 5-tuple stays for scan.py legacy arm
_S7Ckpt = (
    tuple[list[DroppedFinding],   # pre_dropped
         list[Finding],          # verified
         list[DroppedFinding],   # dropped
         list[Finding],          # canonical
         list[DroppedFinding],   # dup_dropped
         int]                    # s5_out_count
    | tuple[list[DroppedFinding], list[Finding], list[DroppedFinding],
           list[Finding], list[DroppedFinding]]
)


class StageProvenance(TypedDict):
    """The model, via and config a stage's checkpoint was actually produced under, plus its token bucket, saved as a ``<step>_prov`` row."""

    model: str | None
    via: str | None
    config_sha256: str | None
    tokens: dict[str, int | float | None]


#: Provenance-envelope row suffix (``"s2_prov"``); NOT a ``_DYNAMIC_PREFIXES`` family, an extra row
_PROVENANCE_SUFFIX = "_prov"

_PROVENANCE_SCHEMA: TypeAdapter = TypeAdapter(StageProvenance)


def _provenance_step(step: str) -> str:
    return f"{step}{_PROVENANCE_SUFFIX}"


_STEP_SCHEMA: dict[str, TypeAdapter] = {
    # s0 is a plain @dataclass; TypeAdapter serialises/rebuilds it too, Path field included.
    "s0": TypeAdapter(SeedPackage),
    "s1": TypeAdapter(ContextPackage),
    "s2": TypeAdapter(ThreatModel),
    "s3": TypeAdapter(TaskManifest),
    "s4": TypeAdapter(_S4Ckpt),
    "s5": TypeAdapter(_S5Ckpt),
    "s6": TypeAdapter(_S6Ckpt),
    "s7": TypeAdapter(_S7Ckpt),
    "s8": TypeAdapter(FinalReport),
    "s9": TypeAdapter(str),
    # Not a pipeline stage: records that the S9 artifacts were uploaded, so --resume never re-uploads.
    "ingest": TypeAdapter(bool),
}

# Step 10 checkpoints one dict per finding under a dynamic remediate_<digest> key, so it can't live in the fixed table above.
_REMEDIATE_STEP_SCHEMA: TypeAdapter = TypeAdapter(dict)

#: The two dynamic step families; the prefix stays in plaintext so ``_schema_for`` can sniff it after the rest is hashed.
REMEDIATE_PREFIX = "remediate_"
VALIDATE_PREFIX = "validate_"

_DYNAMIC_PREFIXES: tuple[str, ...] = (REMEDIATE_PREFIX, VALIDATE_PREFIX)

#: 96 bits of digest; names a checkpoint row, not a directory, so it only needs collision-freedom within one run's finding set.
_STEP_DIGEST_CHARS = 24

# Built lazily: ValidationResult lives in vvaharness.validation, which already imports this package, so a module-level import here would cycle.
_VALIDATE_STEP_SCHEMA: TypeAdapter | None = None


def _validate_schema() -> TypeAdapter:
    """Lazily build and cache the TypeAdapter for ``validate_<id>`` checkpoint steps."""
    global _VALIDATE_STEP_SCHEMA
    if _VALIDATE_STEP_SCHEMA is None:
        from vvaharness.validation.models import ValidationResult
        _VALIDATE_STEP_SCHEMA = TypeAdapter(ValidationResult)
    return _VALIDATE_STEP_SCHEMA


#: Normalized EV collection; --resume needs no ``EV_API_COLLECTION`` (set, it wins); named: S6 input
EV_COLLECTION_STEP = "ev_collection"

_EV_COLLECTION_SCHEMA: TypeAdapter | None = None


def _ev_collection_schema() -> TypeAdapter:
    """Lazily build and cache the TypeAdapter for the ``ev_collection`` step."""
    global _EV_COLLECTION_SCHEMA
    if _EV_COLLECTION_SCHEMA is None:
        from vvaharness.exploit_verification.collection.model import (
            NormalizedCollection,
        )
        _EV_COLLECTION_SCHEMA = TypeAdapter(NormalizedCollection)
    return _EV_COLLECTION_SCHEMA


#: Not a pipeline stage: the diff-scan scope decision. Checkpointed so a --resume
#: re-registers the SAME scope rather than silently re-deriving (and potentially
#: widening) it; see DiffPlan.identity and scan.py's resume-identity check.
DIFF_PLAN_STEP = "diff_plan"

_DIFF_PLAN_SCHEMA: TypeAdapter | None = None


def _diff_plan_schema() -> TypeAdapter:
    """Lazily build and cache the TypeAdapter for the ``diff_plan`` step."""
    # Lazy for the same reason as ``_validate_schema``/``_ev_collection_schema``:
    # ``diffscan.gitscope`` imports ``remediation_agent.artifacts.diff.paths``,
    # and ``remediation_agent`` imports ``orchestrator.checkpoints`` at module
    # load -- a module-level import here would cycle.
    global _DIFF_PLAN_SCHEMA
    if _DIFF_PLAN_SCHEMA is None:
        from vvaharness.diffscan.plan import DiffPlan
        _DIFF_PLAN_SCHEMA = TypeAdapter(DiffPlan)
    return _DIFF_PLAN_SCHEMA


def _schema_for(step: str) -> TypeAdapter:
    """Resolve the TypeAdapter for a checkpoint step, fixed or dynamic."""
    if step in _STEP_SCHEMA:
        return _STEP_SCHEMA[step]
    if (step.endswith(_PROVENANCE_SUFFIX)
            and step[: -len(_PROVENANCE_SUFFIX)] in _STEP_SCHEMA):
        return _PROVENANCE_SCHEMA
    if step == EV_COLLECTION_STEP:
        return _ev_collection_schema()
    if step == DIFF_PLAN_STEP:
        return _diff_plan_schema()
    if step.startswith(REMEDIATE_PREFIX):
        return _REMEDIATE_STEP_SCHEMA
    if step.startswith(VALIDATE_PREFIX):
        return _validate_schema()
    return _STEP_SCHEMA[step]   # unknown step → KeyError (caller bug, fail loud)


def step_key_for(prefix: str, *, engine_id: str, engine_version: str,
                 case_id: str, model: str = "", backend: str = "") -> str:
    """Build the dynamic checkpoint step key for one case under one engine, so ``--resume`` cannot republish another producer's result as this run's."""
    if prefix not in _DYNAMIC_PREFIXES:
        msg = (f"unknown dynamic checkpoint prefix {prefix!r}; expected one of "
               f"{_DYNAMIC_PREFIXES} so _schema_for can still route the key")
        raise ValueError(msg)
    material = "\n".join((engine_id, engine_version, case_id, model, backend)).encode()
    return prefix + hashlib.sha256(material).hexdigest()[:_STEP_DIGEST_CHARS]


# One prune per (scan_id, prefix) per process: the standalone remediate/validate commands attach to the repo's latest scan, so without this their rows accumulate forever.
_PRUNED: set[tuple[str, str]] = set()


def checkpoint_case_id(record: object) -> str | None:
    """The case id a ``remediate_``/``validate_`` row records itself as covering, or ``None``."""
    if isinstance(record, dict):
        case_id = record.get("finding_id")
    else:
        case_id = getattr(record, "tracking_id", None)
    return case_id if isinstance(case_id, str) and case_id else None


def cases_with_steps(scan_id: str, prefix: str) -> dict[str, list[str]]:
    """``{case id: [step key, ...]}`` for *scan_id*'s *prefix* rows, whichever engine wrote them."""
    by_case: dict[str, list[str]] = {}
    for step in store.steps_with_prefix(scan_id, prefix):
        case_id = checkpoint_case_id(load_ckpt(Path(), scan_id, step))
        if case_id is not None:
            by_case.setdefault(case_id, []).append(step)
    return by_case


def warn_other_engine_results(scan_id: str, prefix: str, current: dict[str, str],
                              *, what: str) -> int:
    """Say how many cases in *current* (``case id -> this engine's step key``) hold only another engine's result, so ``--resume`` re-runs them; returns that count."""
    stale = [case_id for case_id, steps in cases_with_steps(scan_id, prefix).items()
             if case_id in current and current[case_id] not in steps]
    if stale:
        console.write(f"  [resume] {len(stale)} {what} only from another vvaharness version "
                      f"or model, so they run again: --resume reuses only results from this "
                      f"release and model")
    return len(stale)


def prune_stale_steps(scan_id: str, prefix: str, live_cases: Iterable[str]) -> list[str]:
    """Delete this scan's *prefix* rows whose case is not in *live_cases*, at most once per ``(scan_id, prefix)`` per process. Returns the keys removed."""
    # By the case a row records, not by its key: the key hashes the engine version and model, so
    # a row from an earlier release or another model is still this case's record. Resume never
    # reuses it, but `validate` trusts a case only while its S10 row exists.
    once = (scan_id, prefix)
    if once in _PRUNED:
        return []
    _PRUNED.add(once)
    live = set(live_cases)
    keep = {step for case_id, steps in cases_with_steps(scan_id, prefix).items()
            if case_id in live for step in steps}
    removed = store.prune_steps(scan_id, prefix, keep)
    if removed:
        console.write(f"  [ckpt] pruned {len(removed)} stale {prefix}* checkpoint row(s) "
                      f"for scan {scan_id[:12]}… — no current finding claims them")
    return removed


# Oversized payload is corruption or a resource-exhaustion attempt; enforced here AND by a CHECK constraint on checkpoints.size so a direct INSERT can't bypass it.
_CKPT_MAX_BYTES = 100 * 1024 * 1024


def save_ckpt(ckpt_dir: Path, scan_id: str, step: str, obj) -> None:
    """Persist ``obj`` as *scan_id*'s *step* checkpoint; ``ckpt_dir`` is kept only for call-site compatibility."""
    del ckpt_dir
    # JSON, never pickle — avoids CWE-502 RCE on a hostile checkpoint
    blob = _schema_for(step).dump_json(obj, context=CHECKPOINT_CONTEXT)
    if len(blob) > _CKPT_MAX_BYTES:
        log.warning(Event.CKPT_TOO_LARGE, step=step, size=len(blob), cap=_CKPT_MAX_BYTES)
        return
    con = store.connect()
    try:
        with con:
            store.ensure_scan(con, scan_id)
            con.execute(
                "INSERT OR REPLACE INTO checkpoints(scan_id, stage, payload, size) "
                "VALUES (?, ?, ?, ?)",
                (scan_id, step, blob, len(blob)),
            )
    finally:
        con.close()
    console.write(f"  [ckpt] saved {step}")


_CHAIN_LOOKUP = store.CHAIN_CTE + (
    "SELECT k.payload, k.size FROM checkpoints k JOIN chain c ON k.scan_id = c.scan_id "
    "WHERE k.stage = ? ORDER BY c.depth LIMIT 1"
)


def load_ckpt(ckpt_dir: Path, scan_id: str, step: str):
    """Return *scan_id*'s *step* checkpoint, else the one from the scan it resumed from, or ``None`` if absent, oversized, or schema-invalid."""
    del ckpt_dir
    con = store.connect()
    try:
        row = con.execute(_CHAIN_LOOKUP, (scan_id, step)).fetchone()
    finally:
        con.close()
    if row is None:
        if step == "s1":
            console.write(f"  [ckpt] no checkpoints for scan {scan_id[:12]}… in "
                          f"{store.db_path()} — if you expected resume, check "
                          f"$VVAHARNESS_STATE_DIR")
        return None
    payload, _size = row
    # The payload's own length, not the stored `size`, which a direct INSERT sets independently
    if len(payload or b"") > _CKPT_MAX_BYTES:
        log.warning(Event.CKPT_STORED_TOO_LARGE, step=step, cap=_CKPT_MAX_BYTES)
        return None
    try:
        obj = _schema_for(step).validate_json(payload)
    except (ValidationError, ValueError) as e:
        # Both branches re-run the step; the only distinction the bytes support is "valid JSON?".
        try:
            json.loads(payload)
        except (ValueError, TypeError):
            # Not even well-formed JSON: truncated, corrupt, or a substituted non-checkpoint blob.
            log.warning(Event.CKPT_UNREADABLE, step=step, detail=str(e))
        else:
            # Well-formed JSON failing the schema is usually a different tool version, not tampering.
            log.warning(Event.CKPT_SCHEMA_MISMATCH, step=step, detail=str(e))
        return None
    console.write(f"  [ckpt] resumed {step} from db")
    return obj


def save_stage_provenance(ckpt_dir: Path, scan_id: str, step: str, *,
                          model: str | None, via: str | None,
                          config_sha256: str | None,
                          tokens: Mapping[str, object]) -> None:
    """Save *step*'s provenance as an extra ``<step>_prov`` row, for a later --resume to report."""
    save_ckpt(ckpt_dir, scan_id, _provenance_step(step), StageProvenance(
        model=model, via=via, config_sha256=config_sha256,
        tokens=dict(tokens)))


def load_stage_provenance(ckpt_dir: Path, scan_id: str, step: str) -> StageProvenance | None:
    """*step*'s provenance, or None (absent or unreadable row); callers fall back, never fail."""
    return load_ckpt(ckpt_dir, scan_id, _provenance_step(step))


#: Forced into a contained re-exec's environment by the containment gate; the resolved HOST
#: repo path, so identity derived in-container matches a host-side run of the same target.
REPO_HOST_PATH_ENV: Final = "VVAHARNESS_REPO_HOST_PATH"


def contained_repo_path(repo: str | Path) -> str:
    """Resolve the path repo-derived identity (repo_id, display name) should use."""
    # Prefers VVAHARNESS_REPO_HOST_PATH only in a genuinely contained re-exec (artifacts.contained):
    # the gate sets both together, so an ambient host-side value is ignored, not trusted. Advisory
    # identity only: it feeds hashing and display, never a path this process opens
    host_path = os.environ.get(REPO_HOST_PATH_ENV)
    if host_path and contained():
        return host_path
    return str(repo)


#: Stages whose checkpoint must also be seeded for a resumed run to skip discovery. `scan_repo`
#: gates every stage on its OWN checkpoint, so seeding s4 alone still RUNS s2 -- which is agentic
#: and costs a model call the caller explicitly did not ask for. s0/s1 are deliberately NOT seeded:
#: they are deterministic and free, and s1 builds the graph S6 verification reads.
DISCOVERY_STAGES: tuple[str, ...] = ("s2", "s3")


def seed_external_findings(ckpt_dir: Path, scan_id: str, findings: Iterable[Finding], *,
                           skip_discovery: bool = True) -> tuple[str, ...]:
    """Checkpoint *findings* as *scan_id*'s S4 output, so S5 onward treats them as external input; returns the stages seeded empty."""
    # With skip_discovery, S2 and S3 are seeded empty as well
    # A finding with no origin of its own is stamped, so a later diff scan can tell it from
    # an S4 finding (also ``""``) and never resolves it
    findings = [f if f.origin else f.model_copy(update={"origin": ORIGIN_EXTERNAL})
                for f in findings]
    # No S4 reply minted these, so each gets the candidate id `<unit or external>#x<i>`
    findings = [f if f.candidate_id else
                f.model_copy(update={"candidate_id": f"{f.chunk_id or 'external'}#x{i}"})
                for i, f in enumerate(findings)]
    # An id brought in names the line it was minted for, and S5 may anchor the finding on
    # another: S5 stamps every finding itself
    findings = [f.model_copy(update={"content_id": "", "place_id": ""}) for f in findings]
    # One outcome per distinct origin, so S4's coverage tally names who supplied the findings
    origins = {f.origin for f in findings}
    save_ckpt(ckpt_dir, scan_id, "s4",
              {"findings": findings, "outcomes": dict.fromkeys(sorted(origins), "injected"),
               "input_kind": "external"})
    if not skip_discovery:
        return ()
    save_ckpt(ckpt_dir, scan_id, "s2", ThreatModel())
    save_ckpt(ckpt_dir, scan_id, "s3", TaskManifest(units=[]))
    return DISCOVERY_STAGES


def repo_id_for(repo: str | Path) -> str:
    """Stable, non-reversible SHA-256 repo id per repo path, so the checkpoint filename leaks nothing about the host's directory layout."""
    return hashlib.sha256(str(Path(contained_repo_path(repo)).resolve()).encode()).hexdigest()[:32]


def run_id_for(repo: str | Path) -> str:
    """Deprecated alias of :func:`repo_id_for`, kept for one release."""
    warnings.warn("run_id_for is deprecated; use repo_id_for", DeprecationWarning, stacklevel=2)
    return repo_id_for(repo)


def scan_for(repo: str | Path) -> str:
    """The repo's latest scan for a standalone command to attach its checkpoints to, opened first when the repo has none."""
    repo_id = repo_id_for(repo)
    return store.latest_scan(repo_id) or store.start_scan(repo_id, stop_after="standalone")


#: Scans past the age or count cutoff, each with the rule that keeps it: "baseline" for its repo's newest
#: recorded scan, "resumed" when a
#: kept scan resumed from it
_PRUNE_CANDIDATES = (
    "WITH RECURSIVE aged(scan_id) AS ("
    " SELECT scan_id FROM scans WHERE started_at < datetime('now', ?)"
    " OR scan_id NOT IN (SELECT scan_id FROM scans ORDER BY started_at DESC, rowid DESC LIMIT ?)),"
    " baseline(scan_id) AS (SELECT scan_id FROM ("
    " SELECT (SELECT b.scan_id FROM scans b WHERE b.repo_id = r.repo_id"
    " AND b.findings_recorded_at IS NOT NULL"
    " ORDER BY b.started_at DESC, b.rowid DESC LIMIT 1) AS scan_id FROM repos r)"
    " WHERE scan_id IS NOT NULL),"
    " held(scan_id) AS ("
    " SELECT scan_id FROM scans WHERE scan_id NOT IN (SELECT scan_id FROM aged)"
    " OR scan_id IN (SELECT scan_id FROM baseline)"
    " UNION SELECT s.resumed_from FROM scans s JOIN held h ON s.scan_id = h.scan_id"
    " WHERE s.resumed_from IS NOT NULL) "
    "SELECT scan_id, repo_id, CASE WHEN scan_id IN (SELECT scan_id FROM baseline) THEN 'baseline'"
    " WHEN scan_id IN (SELECT scan_id FROM held) THEN 'resumed' END FROM scans"
    " WHERE scan_id IN (SELECT scan_id FROM aged) ORDER BY started_at, rowid"
)

_EMPTY_REPOS = ("SELECT repo_id FROM repos r "
                "WHERE NOT EXISTS (SELECT 1 FROM scans s WHERE s.repo_id = r.repo_id)")


def _delete_empty_repos(con) -> tuple[list[str], list[str]]:
    """Delete repos left with no scan, with their graphs, auto-step1 overlay and artifacts; returns (deleted, refused)."""
    # An id without the minted shape loses only its row: no path is built from it. A directory
    # that cannot be removed is named in a warning; its row still goes
    repos = [repo_id for (repo_id,) in con.execute(_EMPTY_REPOS).fetchall()]
    refused = [repo_id for repo_id in repos if not store.is_repo_id(repo_id)]
    for repo_id in repos:
        if repo_id not in refused:
            store.purge_repo_artifacts(repo_id)
            store.delete_repo_files(repo_id)
    with con:
        con.executemany("DELETE FROM repos WHERE repo_id IS ?", [(r,) for r in repos])
    return repos, refused


def prune_checkpoints(*, keep_runs: int = 100, max_age_days: int = 5,
                      dry_run: bool = False) -> dict:
    """Delete scans older than ``max_age_days`` or beyond the ``keep_runs`` most recent, with everything they hold, except each repo's newest recorded scan and every scan a kept scan resumed from; then repos left with no scan, with their graphs, auto-step1 overlay and relocated artifacts. ``dry_run`` reports without touching anything."""
    # A repo id without the minted shape loses only its rows, with one STORE_RUN_ID_REFUSED
    # warning: nothing on disk is derived from it
    # No DB = nothing to prune, BOTH modes: `store.connect()` would CREATE it, `db_location()` won't
    db = store.db_location()
    if not db.exists():
        return {"root": str(db), "kept": 0, "deleted": [], "deleted_repos": [],
                "kept_baseline": [], "kept_resumed": []}
    con = store.connect()
    try:
        total = con.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        rows = con.execute(_PRUNE_CANDIDATES, (f"-{max_age_days} days", keep_runs)).fetchall()
        victims: dict[str, list[str]] = {}
        for scan_id, repo_id, rule in rows:
            if rule is None:
                victims.setdefault(repo_id, []).append(scan_id)
        baseline = [scan_id for scan_id, _, rule in rows if rule == "baseline"]
        resumed = [scan_id for scan_id, _, rule in rows if rule == "resumed"]
        deleted = [scan_id for scan_ids in victims.values() for scan_id in scan_ids]
        repos: list[str] = []
        refused: list[str] = []
        if not dry_run and victims:
            # A relocated-artifacts dir that cannot be removed is named in a warning; its rows still go
            for repo_id, scan_ids in victims.items():
                if not store.is_repo_id(repo_id):
                    refused.append(repo_id)
                    continue
                for scan_id in scan_ids:
                    store.purge_scan_artifacts(repo_id, scan_id)
            with con:
                con.executemany("DELETE FROM scans WHERE scan_id IS ?", [(s,) for s in deleted])
            repos, refused_repos = _delete_empty_repos(con)
            refused = list(dict.fromkeys(refused + refused_repos))
            # Truncate the -wal file too, or it can sit at the high-water-mark of the largest deleted blob.
            # executescript steps the pragma to completion; a bare execute() frees one page on 3.11
            con.executescript("PRAGMA incremental_vacuum;")
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            if refused:
                log.warning(Event.STORE_RUN_ID_REFUSED, count=len(refused),
                            samples=[repr(r)[:80] for r in refused[:3]])
    finally:
        con.close()
    # `db`, not `db_path()`: re-resolving would run the state-dir mode check and creation again.
    return {"root": str(db), "kept": total - len(deleted), "deleted": deleted,
            "deleted_repos": repos, "kept_baseline": baseline, "kept_resumed": resumed}
