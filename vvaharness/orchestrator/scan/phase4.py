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

import json
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass

from vvaharness.models import DroppedFinding, Finding, RankedFinding, ThreatModel
from vvaharness.orchestrator import store as _store
from vvaharness.orchestrator.checkpoints import s4_stage_complete
from vvaharness.orchestrator.content_id import statement_keys
from vvaharness.orchestrator.identity import finding_key, identity_of, weakness_group
from vvaharness.orchestrator.store import CandidateRow, record_candidates
from vvaharness.report.redact import redact
from vvaharness.util import console, logs
from vvaharness.util.counters import COUNTERS
from vvaharness.util.events import Event

log = logs.get_logger(__name__)


def _prune_ev_replays(scan_id: str, canonical, ctx) -> None:
    """Drop replay bundles for findings that S7 dedup collapsed."""
    # EV stores bundles at end of S6, BEFORE dedup, so the set can outlive the report; best-effort
    if not getattr(ctx, "ev_collection", None):
        return
    try:
        from vvaharness.exploit_verification.verify.router import replay_key
        # The key EV stamped when it stored the bundle; recomputing it misses a re-anchored line
        keep = {getattr(f, "ev_replay_key", "") or replay_key(f) for f in canonical}
        removed = _store.prune_replays(scan_id, keep)
        if removed:
            console.write(f"  [s6-ev] pruned {removed} replay bundle(s) for finding(s) "
                          f"collapsed by dedup")
    except Exception as exc:  # noqa: BLE001 — pruning is housekeeping, never fatal
        log.warning(Event.REPLAY_PRUNE_FAILED, error=type(exc).__name__)


def _evidence_json(f: Finding) -> str:
    return json.dumps({"description": f.description, "exploit_scenario": f.exploit_scenario,
                       "recommendation": f.recommendation})


def _reported_row(f: Finding) -> _store.FindingRow:
    """A reported finding as the store records it."""
    return _store.FindingRow(
        finding_key=identity_of(f).key,
        file=f.file, line=f.line_start, title=f.title, cwe=f.cwe,
        vuln_class=f.vuln_class.value, severity=f.severity.value, category=f.category,
        verdict=f.verdict, verdict_confidence=f.verdict_confidence,
        verdict_reason=f.verdict_reason or "", evidence_json=_evidence_json(f),
        origin=f.origin, content_id=f.content_id, place_id=f.place_id)


def _dropped_row(d: DroppedFinding) -> _store.FindingRow:
    """A finding S6 did not confirm, recorded with its drop reason as the verdict."""
    return _store.FindingRow(
        finding_key=identity_of(d).key,
        file=d.file, line=d.line, title=d.title, cwe=d.cwe, vuln_class=d.vuln_class.value,
        severity=d.severity, category=d.category, verdict=d.reason,
        verdict_confidence=d.verdict_confidence, verdict_reason=d.detail,
        content_id=d.content_id, place_id=d.place_id)


def _is_complete_scan(tm: ThreatModel | None, all_files: list[str],
                      unit_outcomes: dict[str, str]) -> bool:
    """Whether the scan covered its scope: S2 produced a threat model, files were in scope, and no S4 unit failed, halted or went uninvestigated."""
    return (tm is not None and bool(all_files)
            and s4_stage_complete({"outcomes": unit_outcomes}))


def _record_findings(repo_id: str, scan_id: str | None, reported: list[Finding],
                     dropped: list[DroppedFinding], *, complete: bool = True) -> None:
    """Write this scan's findings to the store once: everything reported, plus S6's refusals; only a complete scan becomes the next scan's baseline."""
    if scan_id is None:
        return
    rows = [_reported_row(f) for f in reported]
    rows += [_dropped_row(d) for d in dropped if d.reason in _store.RECORDED_DROP_REASONS]
    try:
        written = _store.record_findings(repo_id, scan_id, rows, complete=complete)
    except sqlite3.IntegrityError as exc:
        COUNTERS.bump("store_findings_rejected", len(rows))
        log.warning(Event.STORE_FINDINGS_REJECTED, scan_id=scan_id, rows=len(rows), error=str(exc))
    else:
        skipped = len(rows) - written
        if skipped:
            COUNTERS.bump("store_findings_duplicate_skipped", skipped)
        if not complete:
            COUNTERS.bump("store_scan_not_baseline")
        console.write(f"  [store] recorded {written} finding(s) for this scan"
                      + (f"; {skipped} row(s) repeated an identity already recorded" if skipped else "")
                      + ("" if complete else "; the scan is incomplete, so "
                                             "`vvaharness dedup` will not compare it"))


def _description_key(candidate_id: str) -> str:
    """The claim a candidate came from: its id without the row number after the last `#`."""
    head, _, tail = candidate_id.rpartition("#")
    return f"{head}#{tail.split('.')[0]}" if head and "." in tail else candidate_id


#: The S6 refusals the store records, named as candidate outcomes
_S6_OUTCOMES = {reason: reason.lower() for reason in _store.RECORDED_DROP_REASONS}


def _row_outcome(stage: str, d: DroppedFinding) -> str | None:
    """The outcome of a candidate whose last audit row is *d*, written by *stage*; None for a reason the table does not name."""
    if stage == "s4":
        return "cut_by_cap" if d.capped_in_investigation else "merged_s4"
    if stage == "s5":
        return "merged_s5" if d.reason == "DUPLICATE" else "excluded_s5"
    return "merged_s7" if stage == "s7" else _S6_OUTCOMES.get(d.reason)


def _clean(text: str | None) -> str | None:
    return redact(text) if text else None


def _role(f: Finding) -> str:
    return "alias" if f.alias_of else "extra_line" if f.is_repeat_clone else "first"


@dataclass(frozen=True)
class _End:
    """Where one candidate ended: its outcome, the audit row that recorded it, and its place."""

    outcome: str
    stage: str
    row: DroppedFinding | None
    shown: RankedFinding | None
    place: Finding | DroppedFinding
    line: int


def _end_of(cid: str, last: Finding, shown: RankedFinding | None,
            row: tuple[str, DroppedFinding] | None) -> _End | None:
    """How candidate *cid* ended, or None when neither the report nor an audit row names it."""
    if shown is not None:
        return _End("reported", "", None, shown, last, last.line_start)
    if row is None:
        return None
    stage, d = row
    outcome = _row_outcome(stage, d)
    if outcome is None:
        return None
    # An S5 gate row carries no identity, so the candidate's own place stands for it
    return (_End(outcome, stage, d, None, d, d.line) if d.site_key
            else _End(outcome, stage, d, None, last, last.line_start))


def _candidate_row(cand: Finding, last: Finding, end: _End, first_line: int, threat_id: str,
                   keys: tuple[str | None, str | None]) -> CandidateRow:
    """One candidate: text and lineage from S4, place and keys from where it ended, its outcome."""
    d, place = end.row, end.place
    refusal = d if end.stage == "s6" else None
    cwe = place.cwe or last.cwe
    return CandidateRow(
        candidate_id=cand.candidate_id, description_key=_description_key(cand.candidate_id),
        unit_id=cand.chunk_id or None, threat_id=threat_id or None, role=_role(cand),
        first_line=first_line, alias_of=cand.alias_of or None,
        file=_clean(cand.file) or cand.file, line=end.line,
        line_end=max(last.line_end, end.line) if last.line_end else None,
        model_line=cand.pre_anchor_line or cand.line_start,
        site_key=_clean(place.site_key), anchor_tier=place.anchor_tier or None,
        sink_ref=_clean(cand.sink_ref), source_ref=_clean(cand.source_ref),
        content_id=place.content_id or None, place_id=place.place_id or None,
        statement_key=keys[0], shape_key=keys[1],
        cwe=cwe, weakness_group=weakness_group(cwe), vuln_class=last.vuln_class.value,
        category=place.category or last.category or None, outcome=end.outcome,
        merge_rule=(d.merge_rule or None) if d else None,
        merged_into=(d.survivor_candidate_id or None) if d else None,
        verdict=last.verdict or (refusal.reason if refusal else None),
        verdict_confidence=(last.verdict_confidence if last.verdict_confidence is not None
                            else d.verdict_confidence if d else None),
        verdict_reason=_clean(last.verdict_reason or (refusal.detail if refusal else "")),
        same_control_as=last.same_control_as or None, tags=json.dumps(last.tags),
        finding_key=finding_key(place.site_key, cand.file, end.line, cwe, last.vuln_class.value),
        case_id=last.case_id or None,
        severity=(end.shown.severity.value if end.shown
                  else (d.severity if d and d.severity else last.severity.value)),
        cvss_vector=_clean(last.cvss_vector), cvss_score=last.cvss_score, channel=last.channel,
        title=_clean(cand.title) or "", description=_clean(cand.description),
        impact=_clean(cand.impact), exploit_scenario=_clean(cand.exploit_scenario),
        recommendation=_clean(cand.recommendation),
        preconditions=json.dumps([_clean(p) or "" for p in cand.preconditions]))


def _candidate_rows(s4_findings: list[Finding], s4_dropped: list[DroppedFinding],
                    pre_dropped: list[DroppedFinding], verified: list[Finding],
                    dropped: list[DroppedFinding], dup_dropped: list[DroppedFinding],
                    reported: list[RankedFinding], threat_of: dict[str, str],
                    lines_of: Callable[[str], list[str] | None]) -> tuple[list[CandidateRow], int]:
    """The rows of the candidates whose end is known, and the count of the others."""
    cands = {f.candidate_id: f for f in s4_findings}
    cands.update((d.candidate_id, d.candidate) for d in s4_dropped if d.candidate is not None)
    s5_rows = [d for d in pre_dropped if not (d.merged_in_investigation or d.capped_in_investigation)]
    last_row = {d.candidate_id: (stage, d) for stage, rows in
                (("s4", s4_dropped), ("s5", s5_rows), ("s6", dropped), ("s7", dup_dropped))
                for d in rows}
    shown = {rf.finding.candidate_id: rf for rf in reported
             if rf.finding.candidate_id and not rf.carried_forward}
    last = {**cands, **{f.candidate_id: f for f in verified},
            **{cid: rf.finding for cid, rf in shown.items()}}
    ends = {cid: end for cid in cands
            if (end := _end_of(cid, last[cid], shown.get(cid), last_row.get(cid)))}
    # The file of a candidate never moves; report enrichment may prefix the reported copy's path
    keys = statement_keys({(cands[cid].file, end.line) for cid, end in ends.items()}, lines_of)
    rows = [_candidate_row(cands[cid], last[cid], end,
                           (cands.get(f"{_description_key(cid)}.0") or cands[cid]).line_start,
                           threat_of.get(cands[cid].chunk_id, ""), keys[(cands[cid].file, end.line)])
            for cid, end in ends.items()]
    return rows, len(cands) - len(ends)


def _record_candidates(repo_id: str, scan_id: str | None, *, s4_findings: list[Finding],
                       s4_dropped: list[DroppedFinding], pre_dropped: list[DroppedFinding],
                       verified: list[Finding], dropped: list[DroppedFinding],
                       dup_dropped: list[DroppedFinding], reported: list[RankedFinding],
                       threat_of: dict[str, str], lines_of: Callable[[str], list[str] | None]
                       ) -> None:
    """Write one store row for each S4 candidate of this scan; no failure here fails the scan."""
    if scan_id is None or not (s4_findings or s4_dropped):
        return
    # A resume from a checkpoint written before candidate ids: joining rows by place would guess
    if (any(not f.candidate_id for f in s4_findings)
            or any(d.candidate is None or not d.candidate_id for d in s4_dropped)):
        COUNTERS.bump("store_candidates_skipped_no_id")
        log.info("store: candidate rows skipped", scan_id=scan_id, reason="no_id")
        console.write("  [store] recorded no candidate rows: a checkpoint from before candidate "
                      "ids holds this scan's S4 output")
        return
    try:
        rows, unplaced = _candidate_rows(s4_findings, s4_dropped, pre_dropped, verified, dropped,
                                         dup_dropped, reported, threat_of, lines_of)
        written = record_candidates(repo_id, scan_id, rows)
    except Exception as exc:  # the table serves audits; the report is already written
        COUNTERS.bump("store_candidates_rejected", len(s4_findings) + len(s4_dropped))
        log.warning(Event.STORE_CANDIDATES_REJECTED, scan_id=scan_id,
                    error=f"{type(exc).__name__}: {exc}", exc_info=True)
        return
    if unplaced:
        COUNTERS.bump("store_candidates_unplaced", unplaced)
        log.info("store: candidates with no known end", scan_id=scan_id, candidates=unplaced)
    console.write(f"  [store] recorded {written} candidate row(s) for this scan"
                  + (f"; {unplaced} candidate(s) with no known end got none" if unplaced else ""))
