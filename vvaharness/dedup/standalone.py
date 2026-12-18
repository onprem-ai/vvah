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

"""The `vvaharness dedup` command: one read-only agentic session judging a scan's prior window against the current code."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, field_validator

from vvaharness.backends.llm import deepagents as _deepagents
from vvaharness.dedup import deterministic as _det
from vvaharness.dedup.deterministic import CodeState
from vvaharness.models.scan._coerce import flag as _coerce_bool
from vvaharness.orchestrator import store as _store
from vvaharness.orchestrator.checkpoints import repo_id_for
from vvaharness.util import errlog as _errlog
from vvaharness.util.batching import halve
from vvaharness.util.counters import COUNTERS
from vvaharness.util.json_extract import extract_json
from vvaharness.util.paths import within_repo
from vvaharness.util.repo_text import REPO_TEXT_IS_DATA
from vvaharness.util.textlines import split_lines

#: Lines either side of a cited line that its quote may sit in.
_PROOF_WINDOW = 3

_SYSTEM = (
    "You reconcile two security scans of one repo. Every PRIOR item is a threat or finding an "
    "earlier scan reported; every TARGET item is one the scan under review reported. Judge "
    "EVERY prior item against the repo AS IT STANDS NOW — use Read/Grep on its location "
    "before deciding, never decide from the text alone.\n\n"
    + REPO_TEXT_IS_DATA + "\n\n"
    "For each prior item return:\n"
    "- same_as: the id of the TARGET item of the same kind that is the same underlying issue, "
    "else \"\". A TARGET DROPPED id is allowed: the target scan reached the same site and "
    "did not confirm it, so the issue is still there but unreported.\n"
    "- present: true when the current code still has the issue, false when it was fixed or "
    "its code is gone.\n"
    "- file, line, quote: the proof. A repo-relative file, a line in it, and code copied "
    "VERBATIM from within a few lines of that line, showing the issue still there (present) or "
    "the fix that replaced it (not present). A fix is quoted from a file of the prior item, "
    "and a deleted file proves a fix only when all of the item's files are gone. The quote is "
    "checked against the file mechanically; a paraphrased or misplaced quote makes the verdict "
    "unproven.\n"
    "- reasoning: one or two sentences naming the mechanism you checked.\n\n"
    "Each item shows the verdict and confidence its own scan gave it; use them as evidence, "
    "never as the answer. Items whose scan identity is unchanged are already matched and are "
    "not listed, and a prior item in a file git shows unchanged since its scan cannot be "
    "resolved: the harness files it as missed.\n\n"
) + Path(__file__).with_name("reconcile.md").read_text(encoding="utf-8")


class DedupTargetError(_store.StoreError):
    """No complete scan matches the requested target or --against window."""


class _Verdict(BaseModel):
    id: str
    same_as: str = ""
    present: bool = False
    file: str = ""
    line: int = 0
    quote: str = ""
    reasoning: str = ""

    @field_validator("same_as", "file", "quote", "reasoning", mode="before")
    @classmethod
    def _text(cls, v: object) -> object:
        """A null text field reads as empty, so one `null` cannot void the verdict."""
        return "" if v is None else v

    @field_validator("line", mode="before")
    @classmethod
    def _number(cls, v: object) -> object:
        """A null or non-numeric line reads as 0, which no proof accepts."""
        try:
            return int(v)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return 0

    @field_validator("present", mode="before")
    @classmethod
    def _flag(cls, v: object) -> bool:
        return _coerce_bool(v)


class _Reply(BaseModel):
    verdicts: list[_Verdict] = []


@dataclass(frozen=True)
class Judged:
    """One prior item, the session's verdict on it, and the target item it matched."""

    prior: dict
    verdict: _Verdict | None = None
    match: dict | None = None
    basis: str = ""


@dataclass(frozen=True)
class DedupResult:
    """One kind's prior items sorted by verdict, plus the target items nothing matched."""

    kind: str  # "threat" | "finding"
    target_count: int
    prior_count: int
    matched: tuple[Judged, ...] = ()   # same issue as a target item
    new: tuple[dict, ...] = ()         # target items no prior item matched
    resolved: tuple[Judged, ...] = ()  # gone from the current code, proven
    missed: tuple[Judged, ...] = ()    # still in the current code, absent from the target scan
    unproven: tuple[Judged, ...] = ()  # no verdict, or its quote is not at the cited lines


@dataclass(frozen=True)
class DedupReport:
    repo_id: str
    target_scan_id: str
    prior_scan_ids: tuple[str, ...]
    threats: DedupResult
    findings: DedupResult


@dataclass(frozen=True)
class Pool:
    """One kind's rows: the target scan's, the prior window's, and the target's dropped findings."""

    target: list[dict]
    prior: list[dict]
    dropped: list[dict]


@dataclass(frozen=True)
class _View:
    """What the agent sees of one kind: open target items, dropped target items, unsettled prior items, each as (id, row)."""

    target: list[tuple[str, dict]]
    dropped: list[tuple[str, dict]]
    unsettled: list[tuple[str, dict]]


def _resolve_window(target_scan_id: str, against: str) -> list[str]:
    """The complete scans that started before the target, as *against* ("prev", "all" or one scan_id) picks them."""
    older = _store.baseline_scans(target_scan_id)
    return {"prev": older[:1], "all": older}.get(against) or [s for s in older if s == against]


def _split(scan_id: str) -> tuple[list[dict], list[dict]]:
    """*scan_id*'s findings as (reported, dropped): by report membership, so an exploit-verified rescue stays reported."""
    rows = _store.findings_for_scan(scan_id)
    return [r for r in rows if r["reported"]], [r for r in rows if not r["reported"]]


def _ids(kind: str, side: str, rows: list[dict]) -> list[tuple[str, dict]]:
    return [(f"{side}{kind[0].upper()}{i}", r) for i, r in enumerate(rows)]


def _scan_note(row: dict) -> str:
    """The verdict, confidence and reason the item's own scan gave it; empty for a threat."""
    if not row.get("verdict"):
        return ""
    reason = " ".join((row.get("verdict_reason") or "").split())[:160]
    return (f"\n  scan verdict: {row['verdict']} {row.get('verdict_confidence')}/10"
            + (f" — {reason}" if reason else ""))


def _block(item_id: str, kind: str, row: dict) -> str:
    where = (f"{row.get('file')}:{row.get('line')}" if row.get("file") else
             f"asset {row.get('asset') or '-'}; files "
             f"{', '.join(row.get('surface_files') or []) or '-'}")
    return (f"[{item_id}] {kind}: {row.get('title', '')}\n  CWE: {row.get('cwe') or '-'}  at: {where}"
            + _scan_note(row))


@dataclass(frozen=True)
class _Plan:
    """What the mechanical pass settled for one kind: matches, drops held by the target, and untouched files."""

    matched: dict[int, tuple[int, str]]  # prior idx -> (target idx, basis)
    held: dict[int, tuple[int, str]]     # prior idx -> (dropped idx, basis)
    unchanged: frozenset[int]            # prior idx whose files git shows unchanged since its scan

    @property
    def claimed(self) -> frozenset[int]:
        """The target indexes a mechanical match already took."""
        return frozenset(j for j, _ in self.matched.values())


def _files(row: dict) -> list[str]:
    return [row["file"]] if row.get("file") else list(row.get("surface_files") or [])


def _held_basis(d: dict) -> str:
    return f"target scan reached this site and dropped it as {d['verdict']} ({d.get('verdict_confidence')}/10)"


def _extend(into: dict[int, tuple[int, str]], pairs: dict[int, int], why: str) -> None:
    into.update({i: (j, why) for i, j in pairs.items()})


def _taken(matched: dict[int, tuple[int, str]]) -> tuple[set[int], set[int]]:
    """The prior and target indexes *matched* already used."""
    return set(matched), {j for j, _ in matched.values()}


def _plan(pool: Pool, changed: Mapping[str, CodeState | None], repo_root: str) -> _Plan:
    target, prior, dropped = pool.target, pool.prior, pool.dropped
    matched: dict[int, tuple[int, str]] = {}
    _extend(matched, _det.pair_exact(prior, target), "same scan identity")
    _extend(matched, _det.pair_site(prior, target, *_taken(matched)),
            "same threat site_key, the only one on each side")
    _extend(matched, _det.pair_content(prior, target, *_taken(matched)),
            "same statement and weakness, by content id")
    _extend(matched, _det.pair_near(prior, target, *_taken(matched)), "same file, related CWE, nearby line")
    held_pairs = _det.pair_exact(prior, dropped, skip_prior=matched)
    held_pairs.update(_det.pair_content(prior, dropped, {*matched, *held_pairs}, set(held_pairs.values())))
    held_pairs.update(_det.pair_near(prior, dropped, {*matched, *held_pairs}, set(held_pairs.values())))
    held = {i: (k, _held_basis(dropped[k])) for i, k in held_pairs.items()}
    unchanged = frozenset(i for i, row in enumerate(prior)
                          if _det.is_unchanged(repo_root, _files(row), changed.get(row.get("scan_id"))))
    return _Plan(matched, held, unchanged)


def _settled(plan: _Plan, i: int) -> bool:
    """Whether the mechanical pass already filed prior item *i*."""
    return i in plan.matched or (i in plan.held and i in plan.unchanged)


def _view(kind: str, pool: Pool, plan: _Plan) -> _View:
    """The agent's view of *kind*: target items no match took, the dropped ones, and the prior items still open."""
    claimed = plan.claimed
    return _View(
        target=[(tid, r) for j, (tid, r) in enumerate(_ids(kind, "N", pool.target)) if j not in claimed],
        dropped=_ids(kind, "D", pool.dropped),
        unsettled=[(pid, r) for i, (pid, r) in enumerate(_ids(kind, "P", pool.prior))
                   if not _settled(plan, i)])


def _prompt(views: dict[str, _View]) -> str:
    """The agent's brief: each kind's open target items, dropped target candidates and unsettled prior items."""
    def blocks(rows_of: Mapping[str, list[tuple[str, dict]]], label: str) -> str:
        return "\n\n".join(_block(i, f"{label}{kind}", r) for kind, rows in rows_of.items() for i, r in rows)
    return ("TARGET items:\n\n" + (blocks({k: v.target for k, v in views.items()}, "") or "(none)")
            + "\n\nTARGET DROPPED items (the target scan saw these and did not confirm them):\n\n"
            + (blocks({k: v.dropped for k, v in views.items()}, "dropped ") or "(none)")
            + "\n\nPRIOR items — return one verdict for every one, keyed by its id:\n\n"
            + blocks({k: v.unsettled for k, v in views.items()}, ""))


def _verdict_of(item: object) -> _Verdict | None:
    """One verdict from the reply, or None (counted and logged) when it is not one."""
    try:
        return _Verdict.model_validate(item)
    except ValueError as exc:
        COUNTERS.bump("dedup_verdict_malformed")
        _errlog.log("dedup", "verdict", exc, recovered=True)
        return None


def _entries(raw: str) -> list:
    """The reply's verdict entries; empty (counted and logged) when the reply holds no JSON verdict list."""
    try:
        data = extract_json(raw)
    except ValueError as exc:
        COUNTERS.bump("dedup_reply_unparsable")
        _errlog.log("dedup", "reply", exc, recovered=True, chars=len(raw or ""))
        return []
    entries = data.get("verdicts") if isinstance(data, dict) else data
    if not isinstance(entries, list):
        COUNTERS.bump("dedup_reply_unparsable")
        _errlog.log("dedup", "reply", "no verdicts list in the reply", recovered=True, chars=len(raw or ""))
        return []
    return entries


def _parse(raw: str) -> dict[str, _Verdict]:
    """The session's verdicts by prior id; a malformed entry is skipped, an unusable reply gives none."""
    verdicts = (_verdict_of(e) for e in _entries(raw))
    return {v.id: v for v in verdicts if v is not None}


_MIN_QUOTE = 8


def _squash(text: str) -> str:
    return " ".join(text.split())


def _cited_lines(path: Path, line: int) -> str:
    """The cited line ±_PROOF_WINDOW of *path*, squashed; empty when the file cannot be read."""
    try:
        lines = split_lines(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return ""
    return _squash("\n".join(lines[max(line - 1 - _PROOF_WINDOW, 0):line + _PROOF_WINDOW]))


def _proven(repo_root: str, prior: dict, v: _Verdict) -> bool:
    """Whether *v*'s quote sits at its cited lines now, or every file of the prior item is gone."""
    path = within_repo(repo_root, v.file) if v.file else None
    own = {within_repo(repo_root, f) for f in _files(prior)}
    # A fix counts only in the item's own files: any other file holds some quotable code
    if path is None or (not v.present and path not in own):
        return False
    if not path.exists():
        return not v.present and not any(p is not None and p.exists() for p in own)
    if v.line < 1 or not path.is_file():
        return False
    quote = _squash(v.quote)
    return len(quote) >= _MIN_QUOTE and quote in _cited_lines(path, v.line)


def _by_verdict(row: dict, v: _Verdict | None, repo_root: str, open_target: dict[str, dict],
                by_dropped: dict[str, dict], unchanged: bool) -> tuple[str, Judged]:
    """The bucket and judgement for one prior item the agent saw."""
    if v is None:
        return "unproven", Judged(row)
    if v.same_as in open_target or v.same_as in by_dropped:
        if not _proven(repo_root, row, v):
            return "unproven", Judged(row, v)
        if v.same_as in open_target:
            return "matched", Judged(row, v, open_target[v.same_as], "agent: same underlying issue")
        held = by_dropped[v.same_as]
        return "missed", Judged(row, v, held, "agent: " + _held_basis(held))
    if unchanged:
        return "missed", Judged(row, v, None, "no counterpart in the target scan; code unchanged since the prior scan")
    if not _proven(repo_root, row, v):
        return "unproven", Judged(row, v)
    return ("missed" if v.present else "resolved"), Judged(row, v)


def _settle(plan: _Plan, i: int, row: dict, pool: Pool) -> tuple[str, Judged] | None:
    """The bucket and judgement the mechanical pass gave prior item *i*, or None when it left it open."""
    if i in plan.matched:
        j, why = plan.matched[i]
        return "matched", Judged(row, None, pool.target[j], why)
    if _settled(plan, i):
        k, why = plan.held[i]
        return "missed", Judged(row, None, pool.dropped[k], why + "; code unchanged")
    return None


def _sort(kind: str, pool: Pool, verdicts: dict[str, _Verdict], repo_root: str, plan: _Plan) -> DedupResult:
    open_target = {tid: r for tid, r in _view(kind, pool, plan).target}
    by_dropped = dict(_ids(kind, "D", pool.dropped))
    buckets: dict[str, list[Judged]] = {"matched": [], "resolved": [], "missed": [], "unproven": []}
    for i, (pid, row) in enumerate(_ids(kind, "P", pool.prior)):
        bucket, judged = (_settle(plan, i, row, pool)
                          or _by_verdict(row, verdicts.get(pid), repo_root, open_target, by_dropped,
                                         i in plan.unchanged))
        buckets[bucket].append(judged)
    taken = {id(j.match) for j in buckets["matched"]}
    new = tuple(r for r in pool.target if id(r) not in taken)
    return DedupResult(kind=kind, target_count=len(pool.target), prior_count=len(pool.prior), new=new,
                       **{k: tuple(b) for k, b in buckets.items()})


def _tagged(rows: list[dict], scan_id: str) -> list[dict]:
    return [{**r, "scan_id": r.get("scan_id") or scan_id} for r in rows]


def _pools(target_scan_id: str, window: list[str]) -> dict[str, Pool]:
    """Per kind, its rows in a store-independent order; the prior window is folded to one row per identity, newest scan first."""
    def ordered(rows: list[dict]) -> list[dict]:
        return sorted(rows, key=_det.sort_key)
    target_reported, target_dropped = _split(target_scan_id)
    prior_threats = [r for sid in window for r in _tagged(_store.threats_for_scan(sid), sid)]
    prior_findings = [r for sid in window for r in _split(sid)[0]]
    return {
        "threat": Pool(ordered(_store.threats_for_scan(target_scan_id)),
                       ordered(_det.fold_newest(prior_threats)), []),
        "finding": Pool(ordered(target_reported), ordered(_det.fold_newest(prior_findings)),
                        ordered(target_dropped)),
    }


def _session(views: dict[str, _View], repo_root: str, cfg: object) -> dict[str, _Verdict]:
    """One agent session over *views*' open prior items."""
    n_open = sum(len(v.unsettled) for v in views.values())
    return _parse(_deepagents.dispatch_agentic(
        _prompt(views), model=cfg.models.verify, cfg=cfg, cwd=repo_root,  # type: ignore[attr-defined]
        system_prompt=_SYSTEM, allowed_tools=("Read", "Grep"), response_model=_Reply,
        tag="dedup", max_turns=40 + 2 * n_open))


def _only(views: dict[str, _View], ids: set[str]) -> dict[str, _View]:
    """*views* with only the prior items named in *ids* left open."""
    return {k: _View(v.target, v.dropped, [(i, r) for i, r in v.unsettled if i in ids])
            for k, v in views.items()}


def _ask(pools: dict[str, Pool], plans: dict[str, _Plan], repo_root: str, cfg: object) -> dict[str, _Verdict]:
    """Run the agent over the items the mechanical pass left open; a reply with no usable verdict is retried once in halves."""
    views = {kind: _view(kind, pool, plans[kind]) for kind, pool in pools.items()}
    open_ids = [i for v in views.values() for i, _ in v.unsettled]
    if not open_ids:
        return {}
    verdicts = _session(views, repo_root, cfg)
    if verdicts or len(open_ids) < 2:
        return verdicts
    COUNTERS.bump("dedup_session_halved")
    for half in halve(open_ids):
        verdicts.update(_session(_only(views, set(half)), repo_root, cfg))
    return verdicts


def run_dedup(repo_root: str, cfg: object, *, scan_id: str | None = None,
              against: str = "prev") -> DedupReport:
    """Judge one scan's prior window against the current code; writes nothing to the store."""
    repo_id = repo_id_for(repo_root)
    recorded = _store.recorded_scans(repo_id)
    if scan_id and scan_id not in recorded:
        raise DedupTargetError(
            f"scan_id={scan_id} is not a complete scan of this repo under the current state dir")
    target_scan_id = scan_id or (recorded[0] if recorded else "")
    if not target_scan_id:
        raise DedupTargetError("no complete scan recorded for this repo under the current state dir")

    window = _resolve_window(target_scan_id, against)
    if not window:
        raise DedupTargetError(
            f"no complete scan older than the target matches --against {against} "
            f"(target scan_id={target_scan_id})")

    pools = _pools(target_scan_id, window)
    heads = {sid: _store.scan_head(sid) for sid in window}
    states = _det.code_states(repo_root, heads.values())
    changed = {sid: states[head] for sid, head in heads.items()}
    plans = {kind: _plan(pool, changed, repo_root) for kind, pool in pools.items()}
    verdicts = _ask(pools, plans, repo_root, cfg)

    threats, findings = (_sort(kind, pool, verdicts, repo_root, plans[kind]) for kind, pool in pools.items())
    return DedupReport(
        repo_id=repo_id, target_scan_id=target_scan_id,
        prior_scan_ids=tuple(window),
        threats=threats, findings=findings)


__all__ = ["DedupReport", "DedupResult", "DedupTargetError", "Judged", "Pool", "run_dedup"]
