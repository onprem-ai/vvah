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

"""Classify a diff scan's findings against a prior scan: new, existing, resolved or regressed."""
# Deterministic tiers link a current finding to a prior one, with no model call. A borderline
# match or a tie stays new: an extra finding costs less than a hidden one. A prior finding is
# resolved only when this diff examined its file and changed its own lines, or deleted the
# file; every other unmatched prior finding carries forward with a reason. The user guide's
# "Diff scans" section states the tiers and the rules.
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from uuid import uuid4

from vvaharness.codegraph.handle import GraphHandle
from vvaharness.dedup.deterministic import pair_content, pair_exact, pair_relabel
from vvaharness.diffscan.closure import EnclosingSymbol, enclosing_symbol
from vvaharness.diffscan.gitscope import Hunk
from vvaharness.diffscan.plan import DiffPlan, ReferenceScan, load_reference
from vvaharness.diffscan.regions import (
    map_line_forward,
    new_region_modified,
    old_region_modified,
)
from vvaharness.models import FinalReport, Finding, RankedFinding
from vvaharness.models.scan._coerce import _coerce_decimal
from vvaharness.models.scan.findings import (
    LINK_TIER_CONTENT,
    LINK_TIER_EXACT,
    LINK_TIER_RELABEL,
    ORIGIN_INVESTIGATION,
    ORIGIN_LEGACY_DISCOVERY,
    CarryReason,
    FindingDiff,
    MatchTier,
)
from vvaharness.models.scan.report import DiffScanSummary, ResolvedSummary
from vvaharness.models.scan.work import DupLocation, InvestigationUnit
from vvaharness.models.vocab import SEV_RANK, Severity
from vvaharness.orchestrator.case_ids import LINE_BUCKET, is_minted_case_id, place_of
from vvaharness.orchestrator.identity import (
    identity_of,
    repo_relative,
    split_site_key,
    weakness_key,
    weakness_label,
)
from vvaharness.rules import text_overlap
from vvaharness.rules.cwe import distinct_named_weaknesses, norm_cwe
from vvaharness.util import logs
from vvaharness.util.counters import COUNTERS

log = logs.get_logger(__name__)

#: Tier 3's line-distance gate: a same-site relabel can drift a few lines (re-anchoring,
#: a nearby refactor) without being a different finding.
TIER3_LINE_DELTA = 3
#: Tier 3's title-overlap gate: high enough that an unrelated finding at a nearby
#: line (e.g. CSRF vs. a brute-force guard on the same endpoint) never qualifies.
TIER3_MIN_TITLE_OVERLAP = 0.35

#: Unit outcomes meaning "this unit's region was actually investigated this scan" --
#: narrower than util/metrics.py's own non_failures list, which also treats "skipped"
#: and "out_of_diff_scope" as non-failures for HEALTH reporting. Resolution needs the
#: stricter question "was this file's code looked at", so skip/out-of-scope don't count.
_INVESTIGATED_UNIT_OUTCOMES = frozenset({"completed", "injected", "confirmed"})


class CoverageInvariantError(RuntimeError):
    """A diff-scan coverage invariant failed: a hard scan failure."""
    # Raised before ``write_findings_json`` is ever called: a coverage
    # accounting bug must stop the run, not silently ship a findings.json
    # whose bucket counts don't add up.


def _effective_line_end(f: Finding) -> int:
    """*f*'s own line range, tolerating ``line_end`` left at its 0 default."""
    return f.line_end if f.line_end and f.line_end >= f.line_start else f.line_start


#: A reported span no wider than this (inclusive, in lines) is trusted as-is -- this
#: only narrows the wide spans S4 occasionally reports (e.g. a whole function body),
#: never tightens an already-precise one.
RESOLUTION_MAX_SPAN = 3
#: Lines of slack around the sink of a wide span narrowed to it, within which a rewrite or
#: deletion still reads as touching it (a fix on the line above the sink, a re-wrapped call).
#: A span checked as reported gets none, and so does a pure insertion: it must land inside
#: the span itself.
RESOLUTION_ANCHOR_PAD = 1


def _sink_line(f: Finding) -> int | None:
    """The line number from *f*'s own ``sink_ref``, when it points at *f*'s own file."""
    # ``sink_ref`` is ``"file:line"`` in the same path convention as ``f.file`` (both
    # repo-relative) -- a sink in a DIFFERENT file (a cross-file taint path) is not a
    # better anchor for THIS file's resolution check than ``line_start`` already is.
    ref = f.sink_ref
    if not ref or ":" not in ref:
        return None
    file_part, _, line_part = ref.rpartition(":")
    return _coerce_decimal(line_part) if file_part == f.file else None


def _resolution_core(f: Finding) -> tuple[int, int]:
    """*f*'s span for the resolution check: its sink line alone when the reported span is wide."""
    # A finding's ``[line_start, line_end]`` is not guaranteed to be tight around the
    # vulnerable statement -- S4 sometimes reports the whole enclosing function body,
    # which would otherwise let an unrelated edit elsewhere in that span manufacture a
    # false ``resolved``. A span already ``<= RESOLUTION_MAX_SPAN`` lines wide is used
    # unchanged; a wider one is narrowed to its sink line (``_sink_line``, falling back
    # to ``line_start`` when there's no usable ``sink_ref``). Only the resolution check is
    # narrowed this way -- ``region_changed``/``new_region_modified`` (a CURRENT finding's
    # own check) stays on the full reported span, since narrowing that direction would
    # risk the opposite mistake: suppressing a real new finding by calling its region
    # "unchanged".
    start, end = f.line_start, _effective_line_end(f)
    if end - start <= RESOLUTION_MAX_SPAN:
        return start, end
    anchor = _sink_line(f) or f.line_start
    return anchor, anchor


def _resolution_region(f: Finding) -> tuple[int, int]:
    """*f*'s span for the ``prior_region_modified`` disclosure: the core, padded when narrowed."""
    start, end = _resolution_core(f)
    if (start, end) == (f.line_start, _effective_line_end(f)):
        return start, end
    return start - RESOLUTION_ANCHOR_PAD, end + RESOLUTION_ANCHOR_PAD


@dataclass(frozen=True)
class _Keyed:
    """A finding plus the fields matching needs, precomputed once per side."""
    index: int                  # position in its own list (current findings, or prior findings)
    finding: Finding
    rel_path: str                # normalized; renames already applied for the PRIOR side
    class_key: str                # weakness family, else the CWE label or vuln_class.value
    line: int                    # PRIOR side: forward-mapped via map_line_forward when known
    # PRIOR side: the diff kept its path and line, so its case_id and identity key still name it
    in_place: bool = True
    # PRIOR side: no hunk moved or rewrote its line, whatever happened to its path
    unmoved: bool = True
    # PRIOR side: the diff moved the line that its identity key names
    key_moved: bool = False


def _class_key(finding: Finding) -> str:
    """The weakness family of the finding's CWE, else its CWE label or ``vuln_class``."""
    return weakness_key(finding.cwe) or weakness_label(finding)


def _keyed_current(repo_root: str, findings: list[Finding]) -> list[_Keyed]:
    return [
        _Keyed(index=i, finding=f, rel_path=repo_relative(repo_root, f.file),
              class_key=_class_key(f), line=f.line_start)
        for i, f in enumerate(findings)
    ]


def _keyed_prior(findings: list[Finding], lines: _LineMap, changed: set[str]) -> list[_Keyed]:
    """Prior findings, with a rename mapped FORWARD to its current path before comparing."""
    # ``line`` is ALSO mapped forward across the file's hunks when known, so an
    # insertion earlier in the file doesn't make an otherwise-identical finding look like
    # it moved far enough to miss tier 1/2/3's line-distance gates. The original,
    # un-mapped line stays on ``finding.line_start`` -- region-modified checks
    # (``_in_scope_for_resolution``) need the OLD numbering, not this one.
    out = []
    for i, f in enumerate(findings):
        stored, rel = lines.paths(f.file)
        known = rel in lines.hunks_by_file
        mapped = lines.mapped(rel, f.line_start)
        line = f.line_start if mapped is None else mapped
        # A changed file whose hunks are unknown may have moved any line
        unmoved = (known or rel not in changed) and (not known or mapped == f.line_start)
        out.append(_Keyed(index=i, finding=f, rel_path=rel, class_key=_class_key(f), line=line,
                          in_place=rel == stored and unmoved, unmoved=unmoved,
                          key_moved=lines.site_key(f.site_key) != f.site_key))
    return out


_Place = tuple[str, int, str]   # file, 10-line bucket, weakness label: what a case_id names


def _by_place(rows: list[_Keyed]) -> dict[_Place, list[_Keyed]]:
    """*rows* by the place a ``case_id`` names, each place in line order."""
    groups: dict[_Place, list[_Keyed]] = {}
    for k in sorted(rows, key=lambda k: (k.line, k.finding.title)):
        groups.setdefault(place_of(k.rel_path, k.line, k.finding), []).append(k)
    return groups


def _match_places(current: list[_Keyed], prior: list[_Keyed],
                  matched: dict[int, tuple[int, MatchTier]],
                  on_changed_lines: set[int]) -> dict[int, tuple[int, MatchTier]]:
    """Tier 0 by place: equal unlinked counts, no prior moved, no current one on changed lines."""
    # Places, not id values: a salt follows the bucket's other findings, and a carried
    # finding's id keeps the bucket of its old line. A count that changed is no proof of
    # which finding left, so tiers 1 to 3 decide there. Nor is a current finding on lines
    # the diff changed: it can be a new issue in a place whose old one S4 missed this run
    taken = {pi for pi, _tier in matched.values()}
    by_current = _by_place([c for c in current if c.index not in matched])
    pairs: dict[int, tuple[int, MatchTier]] = {}
    for place, ps in _by_place(prior).items():
        free = [p for p in ps if p.index not in taken]
        here = by_current.get(place, [])
        if (all(p.unmoved for p in ps) and len(here) == len(free)
                and not any(c.index in on_changed_lines for c in here)):
            pairs.update({c.index: (p.index, 0) for c, p in zip(here, free, strict=True)})
    return pairs


def _enclosing_key(graph_handle: GraphHandle | None, rel_path: str, line1: int) -> str | None:
    """``enclosing_symbol``'s local id, else its name; ``None`` without a graph or on a failure."""
    # A degenerate graph, or any query exception, means tier 1 is unavailable
    # for this pair -- the caller falls back to tier 2, it never raises out
    # of the reconciler.
    if graph_handle is None:
        return None
    try:
        sym: EnclosingSymbol | None = enclosing_symbol(graph_handle, rel_path, line1)
    except Exception:
        log.warning("reconcile: enclosing_symbol lookup failed for %s:%s",
                    rel_path, line1, exc_info=True)
        return None
    # The local id tells two methods of one name apart; an older graph has only the name
    return (sym.local_id or sym.name) if sym else None


def _nearest_unmatched(current: _Keyed, pool: list[_Keyed], taken: set[int]) -> _Keyed | None:
    """The nearest-line unmatched candidate in *pool*. ``None`` on no candidate or a tie."""
    candidates = [p for p in pool if p.index not in taken]
    if not candidates:
        return None
    best = min(abs(p.line - current.line) for p in candidates)
    nearest = [p for p in candidates if abs(p.line - current.line) == best]
    return nearest[0] if len(nearest) == 1 else None


def _titled(c: _Keyed, pool: list[_Keyed]) -> list[_Keyed]:
    """*pool*'s members whose title overlaps *c*'s enough for tier 3."""
    # One file, class and function, or ten lines, is no proof of one issue: titles that overlap
    # less than tier 3 asks name two issues
    return [p for p in pool if _tier3_title_overlap(c.finding.title, p.finding.title, c.rel_path)
            >= TIER3_MIN_TITLE_OVERLAP]


def _match_one_tier_1_or_2(c: _Keyed, prior: list[_Keyed], taken_prior: set[int],
                          *, graph_handle: GraphHandle | None,
                          refused: set[int]) -> tuple[_Keyed, MatchTier] | None:
    """Tier 1, falling back to tier 2, for one current finding. ``None`` on no match."""
    base_pool = [p for p in prior if p.rel_path == c.rel_path and p.class_key == c.class_key]
    current_sym = _enclosing_key(graph_handle, c.rel_path, c.line)
    pools: list[tuple[MatchTier, list[_Keyed]]] = []
    if current_sym is not None:
        pools.append((1, [p for p in base_pool
                          if _enclosing_key(graph_handle, p.rel_path, p.line) == current_sym]))
    pools.append((2, [p for p in base_pool if abs(p.line - c.line) <= LINE_BUCKET]))
    for tier, pool in pools:
        cand = _nearest_unmatched(c, _titled(c, pool), taken_prior)
        if cand is not None:
            return cand, tier
    # No link: the prior finding the tiers would link without the title check is refused
    unchecked = (_nearest_unmatched(c, pool, taken_prior) for _tier, pool in pools)
    would_link = next((p for p in unchecked if p is not None), None)
    if would_link is not None:
        refused.add(would_link.index)
    return None


def _match_tiers_1_and_2(
        current: list[_Keyed], prior: list[_Keyed], matched_current: set[int],
        matched_prior: set[int], *, graph_handle: GraphHandle | None,
) -> tuple[dict[int, tuple[int, MatchTier]], set[int]]:
    """Greedy, one-to-one, nearest-line-first tiers 1 and 2, and the title-refused priors."""
    # Processed in current-finding order (deterministic). For each
    # unmatched current finding, tier 1 (same path, same class key, same
    # enclosing symbol) is tried first; it falls back to tier 2 (same path,
    # same class key, |line delta| <= LINE_BUCKET, no symbol requirement)
    # only when tier 1 found nothing -- tier 1 is the tighter identity and
    # wins whenever a symbol is resolvable at all. Both pools keep only prior
    # findings whose title overlaps the current one's as tier 3 requires.
    out: dict[int, tuple[int, MatchTier]] = {}
    taken_prior = set(matched_prior)
    refused: set[int] = set()
    for c in current:
        if c.index in matched_current:
            continue
        found = _match_one_tier_1_or_2(c, prior, taken_prior, graph_handle=graph_handle,
                                       refused=refused)
        if found is not None:
            cand, tier = found
            out[c.index] = (cand.index, tier)
            taken_prior.add(cand.index)
    return out, refused


def _tier3_title_overlap(a_title: str, b_title: str, rel_path: str) -> float:
    """Tier 3's title overlap."""
    # ``rules.text_overlap``'s Jaccard, with every word that appears in
    # *rel_path* stripped from both titles first -- "views.py" or "bad"
    # showing up in both titles must never read as evidence of a match on
    # its own.
    #
    # Unlike ``jaccard`` itself (which returns 1.0 when either token set is
    # empty), tier 3 specifically must NOT do that: a title that's nothing
    # but path-derived words, stopwords, and short words strips down to an
    # empty set, and treating that as "1.0 overlap" would let tier 3 match two
    # completely unrelated findings on a generic/path-only title alone.
    path_tokens = text_overlap.tokenize(rel_path)
    ta = text_overlap.tokenize(a_title, extra_stopwords=path_tokens)
    tb = text_overlap.tokenize(b_title, extra_stopwords=path_tokens)
    if not ta or not tb:
        return 0.0
    return text_overlap.jaccard(ta, tb)


def _tier3_candidates(c: _Keyed, pool: list[_Keyed],
                      excluded: set[int]) -> list[tuple[_Keyed, float]]:
    """Every ``pool`` member passing tier 3's gate against *c*, with its overlap score."""
    # *excluded* removes candidates from consideration entirely -- the normal
    # tier-3 pass excludes already-matched prior findings; the sibling-
    # absorption pass instead excludes everything that is NOT already
    # matched, so its own best-overlap search only ever sees matched
    # candidates. Same ``vuln_class`` is required too -- tier 3 tolerates an LLM
    # RELABELING the same site's CWE between scans (its whole reason to exist, e.g.
    # CWE-94 -> CWE-209 on one debug flag), but ``vuln_class`` is the
    # coarser bucket that relabel stays WITHIN -- never matching two findings that
    # were never even the same category of vulnerability to begin with. Deliberately
    # ``vuln_class``, not ``class_key`` (the CWE's weakness family when ``cwe`` is set):
    # the latter differs across a change of family, which would reject the CWE
    # relabel tier 3 exists to tolerate.
    out: list[tuple[_Keyed, float]] = []
    for p in pool:
        if (p.index in excluded or p.rel_path != c.rel_path
                or p.finding.vuln_class != c.finding.vuln_class):
            continue
        if abs(p.line - c.line) > TIER3_LINE_DELTA:
            continue
        overlap = _tier3_title_overlap(c.finding.title, p.finding.title, c.rel_path)
        if overlap >= TIER3_MIN_TITLE_OVERLAP:
            out.append((p, overlap))
    return out


def _best_overlap_unmatched(candidates: list[tuple[_Keyed, float]]) -> _Keyed | None:
    """The highest-overlap candidate; a tie for the top score is left unmatched."""
    # Same "never guess a tie" discipline as ``_nearest_unmatched``, just
    # scored by title overlap instead of line distance.
    if not candidates:
        return None
    best = max(overlap for _p, overlap in candidates)
    top = [p for p, overlap in candidates if overlap == best]
    return top[0] if len(top) == 1 else None


def _match_tier_3(current: list[_Keyed], prior: list[_Keyed], matched_current: set[int],
                  matched_prior: set[int]) -> dict[int, tuple[int, MatchTier]]:
    """Tier 3's normal, one-to-one pass: same file and ``vuln_class``, near line, title overlap."""
    out: dict[int, tuple[int, MatchTier]] = {}
    taken_prior = set(matched_prior)
    for c in current:
        if c.index in matched_current:
            continue
        cand = _best_overlap_unmatched(_tier3_candidates(c, prior, taken_prior))
        if cand is not None:
            out[c.index] = (cand.index, 3)
            taken_prior.add(cand.index)
    return out


def _match_tier_3_sibling_absorption(current: list[_Keyed], prior: list[_Keyed],
                                     matched_current: set[int],
                                     matched_prior: set[int]) -> dict[int, tuple[int, MatchTier]]:
    """Same-site sibling absorption."""
    # The one departure from greedy one-to-one matching: a prior finding can match many.
    # Only prior findings ALREADY in *matched_prior* are eligible here; an
    # unmatched candidate passing the gate would already have been claimed
    # by :func:`_match_tier_3`, so if one is still the best-overlap
    # candidate for some current finding, that is a tie-or-no-match case the
    # normal pass already decided to leave alone -- this pass must not
    # second-guess it.
    out: dict[int, tuple[int, MatchTier]] = {}
    not_yet_matched = {p.index for p in prior if p.index not in matched_prior}
    for c in current:
        if c.index in matched_current:
            continue
        cand = _best_overlap_unmatched(_tier3_candidates(c, prior, not_yet_matched))
        if cand is not None:
            out[c.index] = (cand.index, 3)
    return out


def _region_changed(rel_path: str, line_start: int, line_end: int, *,  # noqa: PLR0911, PLR0913
                    changed: set[str], added: set[str],
                    hunks_by_file: dict[str, list[Hunk]]) -> bool | None:
    """Whether this diff actually touched ``[line_start, line_end]`` of *rel_path*."""
    # ``True`` unconditionally for a brand-new file (every line in it is new).
    # ``False`` for a file outside ``changed`` entirely (closure-only, or not
    # in scope at all) -- trivially, nothing there was touched by the diff.
    # ``None`` when *rel_path* IS in ``changed`` but its hunks are unknown
    # (binary) -- never guessed.
    if rel_path not in changed:
        return False
    if rel_path in added:
        return True
    file_hunks = hunks_by_file.get(rel_path)
    if file_hunks is None:
        return None
    return new_region_modified(file_hunks, line_start, line_end)


def _covered_files(unit_outcomes: dict[str, str],
                   units_by_id: dict[str, InvestigationUnit]) -> set[str]:
    """Files touched by a unit whose S4 outcome means it was actually investigated."""
    covered: set[str] = set()
    for uid, outcome in unit_outcomes.items():
        if outcome not in _INVESTIGATED_UNIT_OUTCOMES:
            continue
        unit = units_by_id.get(uid)
        if unit is None:
            continue
        covered.update(unit.files)
        covered.update(s.file for s in unit.sinks)
        covered.update(e.file for e in unit.entry_points)
    return covered


# Origins an S4 unit can re-detect. A finding another engine produced (semgrep, an imported
# report, an injected finding) is not re-checked by a diff scan, so its absence there proves
# nothing. "" is an S4 finding from v1.6.0, which stamped no origin.
_RESOLVABLE_ORIGINS = frozenset({"", ORIGIN_INVESTIGATION, ORIGIN_LEGACY_DISCOVERY})


def _resolution_hunks(diff_plan: DiffPlan) -> dict[str, list[Hunk]]:
    """The hunks a prior finding may be resolved by; a plan saved without them uses every hunk."""
    hunks = diff_plan.resolution_hunks
    return diff_plan.hunks if hunks is None else hunks


def _in_scope_for_resolution(rel_path: str, finding: Finding, *, deleted: set[str],  # noqa: C901, PLR0911, PLR0912, PLR0913
                             examined_region: set[str], covered_files: set[str],
                             hunks_by_file: dict[str, list[Hunk]],
                             resolution_hunks_by_file: dict[str, list[Hunk]],
                             added: set[str], changed: set[str]) -> tuple[bool, CarryReason | None]:
    """Whether an unmatched PRIOR finding may be resolved, else the reason it is carried."""
    # ``(True, None)`` when the file was deleted in this diff (unconditionally -- there is
    # no code left to investigate, so unit coverage/region data can't gate it), OR when
    # the finding came from an engine this scan reruns, its file is in the examined
    # region and covered by an investigated unit, AND the diff touched the finding's own
    # lines. Those lines are ``_resolution_core(finding)``, not the raw
    # ``[line_start, line_end]`` -- a wide reported span narrows to the sink line first --
    # and only hunks that change more than blank or comment lines count, so an edit
    # elsewhere in the span, or a comment beside the sink, can't manufacture a false
    # resolution. Otherwise ``(False, reason)``: a file never in this scan's examined
    # region at all (``"out_of_scope"``), a changed-but-uncovered file (``"uncovered"``),
    # an in-scope file that is in scope ONLY via the code-graph closure -- never itself in
    # ``changed``, so the diff by construction never touched a single line in it
    # (``"region_unchanged"``, checked BEFORE ``hunks_by_file`` -- a closure-only file
    # never gets a hunks entry at all, since ``_compute_hunks_from_git``/
    # ``_compute_hunks_from_patch`` only ever compute hunks for files in ``changed``;
    # consulting ``hunks_by_file`` for one would always misread "never asked" as
    # "unknown"), a changed-and-covered file whose hunks could not be computed
    # (``"region_unknown"`` -- binary, or otherwise uncomputed), a
    # changed-and-covered file whose hunks are known but don't touch this finding's
    # lines (``"region_unchanged"``), or a finding that would otherwise resolve but came
    # from an engine this scan does not rerun (``"other_engine"``).
    if rel_path in deleted:
        return True, None
    if rel_path not in examined_region:
        return False, "out_of_scope"
    if rel_path not in covered_files:
        return False, "uncovered"
    if rel_path not in changed:
        return False, "region_unchanged"
    resolvable: tuple[bool, CarryReason | None] = (
        (True, None) if finding.origin in _RESOLVABLE_ORIGINS else (False, "other_engine"))
    if rel_path in added:
        return resolvable
    file_hunks = hunks_by_file.get(rel_path)
    if file_hunks is None:
        return False, "region_unknown"
    # Only a hunk that changes more than blank or comment lines can be a fix. A narrow span
    # gets no pad: an edit next to it is no proof the finding was fixed, and resolving it
    # would drop a true positive that S4 merely did not report again
    core_start, core_end = _resolution_core(finding)
    narrowed = (core_start, core_end) != (finding.line_start, _effective_line_end(finding))
    code_hunks = resolution_hunks_by_file.get(rel_path, file_hunks)
    if not old_region_modified(code_hunks, core_start, core_end,
                               pad=RESOLUTION_ANCHOR_PAD if narrowed else 0):
        return False, "region_unchanged"
    return resolvable


def _severity_rank(rf: RankedFinding | None, fallback: Finding) -> int:
    """Rank *rf*'s severity, falling back to *fallback*'s own ``severity`` field."""
    # ``RankedFinding.severity`` is the ranking authority; the fallback only
    # matters when there is no wrapping ``RankedFinding`` (an old, hand-built,
    # or legacy prior report).
    sev = rf.severity if rf is not None else fallback.severity
    return SEV_RANK.get(sev, SEV_RANK[Severity.MEDIUM])


def _predecessor_id(reference_report: FinalReport, reference_path: str) -> str:
    """The reference's own ``scan_id`` if it ran as a diff scan itself, else a content hash."""
    if reference_report.diff_scan and reference_report.diff_scan.scan_id:
        return reference_report.diff_scan.scan_id
    try:
        digest = hashlib.sha256(Path(reference_path).read_bytes()).hexdigest()
    except OSError:
        digest = hashlib.sha256(reference_path.encode()).hexdigest()
    return f"sha256:{digest}"


def _check_coverage_invariant(*, walked_inventory: list[str], scope: set[str],
                              carried_files: set[str], units: list[InvestigationUnit],
                              unit_outcomes: dict[str, str]) -> None:
    """Check the two diff-scan coverage invariants, raising on either violation."""
    # Every walked file lands in exactly one of ``scanned`` (in *scope*) or
    # ``not scanned`` (out of *scope*) -- a straight partition, since scope
    # membership is a two-way split by construction -- and every S3 unit
    # lands in exactly one outcome bucket (no unit missing an outcome, no
    # stray outcome for an id that was never minted). A carried-forward
    # finding's file must itself be a real file from the walked inventory --
    # a carried file that was never walked at all would mean the carry logic
    # invented a file the scan never saw, which is a real accounting bug;
    # a carried file CAN still be in *scope* (e.g. a changed file whose unit
    # halted before completing), so carried files are not required to be
    # the complement of *scope*.
    #
    # A mismatch raises :class:`CoverageInvariantError` -- a hard failure, by
    # design: this invariant can only verify the buckets sum correctly, not
    # that the scope itself is right, so letting it pass silently on a real
    # accounting bug would hide the one thing it CAN catch.
    scanned = {f for f in walked_inventory if f in scope}
    out_of_scope_files = {f for f in walked_inventory if f not in scope}
    if scanned | out_of_scope_files != set(walked_inventory):
        raise CoverageInvariantError(
            "diff-scan coverage invariant violated: scanned/out-of-scope buckets do "
            "not partition the walked inventory")
    stray_carried = carried_files - set(walked_inventory)
    if stray_carried:
        raise CoverageInvariantError(
            "diff-scan coverage invariant violated: a carried-forward finding's file "
            f"is not in the walked inventory at all: {sorted(stray_carried)}")

    unit_ids = {u.id for u in units}
    outcome_ids = set(unit_outcomes.keys())
    if unit_ids != outcome_ids:
        missing, extra = unit_ids - outcome_ids, outcome_ids - unit_ids
        raise CoverageInvariantError(
            "diff-scan coverage invariant violated: every S3 unit must land in exactly "
            f"one outcome bucket; missing={sorted(missing)} extra={sorted(extra)}")


@dataclass
class _Tally:
    """Running counts and the resolved-finding summaries, threaded through both passes."""
    tier_counts: dict[str, int] = None  # type: ignore[assignment]
    new_count: int = 0
    new_in_changed_region_count: int = 0
    new_in_unchanged_region_count: int = 0
    existing_count: int = 0
    resolved_count: int = 0
    regressed_count: int = 0
    resolved_summaries: list[ResolvedSummary] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.tier_counts is None:
            self.tier_counts = {"0": 0, "1": 0, "2": 0, "3": 0}
        if self.resolved_summaries is None:
            self.resolved_summaries = []


@dataclass(frozen=True)
class _MatchContext:
    """The matching pass's output, bundled for the two classification passes below."""
    current: list[_Keyed]
    prior: list[_Keyed]
    matched: dict[int, tuple[int, MatchTier]]
    prior_report: FinalReport | None
    changed: set[str] = field(default_factory=set)
    added: set[str] = field(default_factory=set)
    hunks_by_file: dict[str, list[Hunk]] = field(default_factory=dict)
    link_tiers: dict[int, str] = field(default_factory=dict)   # current index -> LINK_TIER_*


#: ``MatchTier``'s tier-3 value, named so the regressed/prior_cwe rule below reads as
#: "tier 3" rather than a bare magic ``3``.
_TIER3: MatchTier = 3


def _on_changed_lines(current: list[_Keyed], changed: set[str], added: set[str],
                      hunks_by_file: dict[str, list[Hunk]]) -> set[int]:
    """The indexes of the current findings on lines this diff changed, unknown hunks included."""
    # Unknown hunks count as changed, as the prior side's ``unmoved`` does
    return {c.index for c in current
            if _region_changed_for(c, changed, added, hunks_by_file) is not False}


def _region_changed_for(c: _Keyed, changed: set[str], added: set[str],
                        hunks_by_file: dict[str, list[Hunk]]) -> bool | None:
    return _region_changed(c.rel_path, c.finding.line_start, _effective_line_end(c.finding),
                           changed=changed, added=added, hunks_by_file=hunks_by_file)


def _prior_region_modified(p_finding: Finding, prior_idx: int, ctx: _MatchContext) -> bool | None:
    """Whether this diff touched the matched PRIOR finding's own (narrowed) old lines."""
    # Mirrors ``_in_scope_for_resolution``'s own hunk lookup, but for disclosure on a
    # finding that stayed "existing" rather than for the resolution decision itself.
    # ``False`` when the prior file is known untouched by this diff (not in ``changed`` at
    # all -- never asked for a hunks entry, so it never reads as "unknown"); ``None`` when
    # the file WAS changed but its hunks couldn't be computed (binary).
    prior_rel = ctx.prior[prior_idx].rel_path
    if prior_rel not in ctx.changed:
        return False
    file_hunks = ctx.hunks_by_file.get(prior_rel)
    if file_hunks is None:
        return None
    region_start, region_end = _resolution_region(p_finding)
    return old_region_modified(file_hunks, region_start, region_end)


def _classify_new(rf: RankedFinding, c: _Keyed, ctx: _MatchContext, tally: _Tally) -> None:
    """A current finding with no match at all -- ``new``."""
    region_changed = _region_changed_for(c, ctx.changed, ctx.added, ctx.hunks_by_file)
    rf.diff = FindingDiff(state="new", detected_this_scan=True, examined_scope="in_scope",
                          match_tier=None, region_changed=region_changed)
    tally.new_count += 1
    if region_changed is True:
        tally.new_in_changed_region_count += 1
    elif region_changed is False:
        tally.new_in_unchanged_region_count += 1


def _classify_matched(rf: RankedFinding, c: _Keyed, ctx: _MatchContext,  # noqa: PLR0913, PLR0917
                      tally: _Tally, prior_idx: int, tier: MatchTier) -> None:
    """A current finding matched to a prior one -- ``existing`` or ``regressed``."""
    # A severity increase is only promoted to ``regressed`` when the finding's own region
    # was actually touched by this diff (``region_changed``) -- an LLM re-rating the SAME
    # untouched finding between scans (e.g. ``high`` one run, ``critical`` the next, same
    # unmodified line) is tolerated the same way tier 3 already tolerates a CWE relabel on
    # untouched code; the prior severity is disclosed via ``prior_severity`` instead of
    # being silently dropped. The ``regressed`` CWE rule compares weakness families: a
    # relabel inside one family is tolerated on every tier (``existing`` + ``prior_cwe``).
    # A family change on tier 3 is tolerated too, UNLESS the finding's own region was
    # actually touched; on tiers 0-2 a family change is ``regressed``, since those tiers
    # only ever match an identity that was never ambiguous about which weakness it names.
    region_changed = _region_changed_for(c, ctx.changed, ctx.added, ctx.hunks_by_file)
    touched = bool(region_changed)
    tally.tier_counts[str(tier)] += 1
    p_finding = ctx.prior[prior_idx].finding
    prior_rf = ctx.prior_report.findings[prior_idx] if ctx.prior_report else None
    cur_rank = _severity_rank(rf, rf.finding)
    prior_rank = _severity_rank(prior_rf, p_finding)
    # Lower rank number = more severe (CRITICAL=0); "increased" means got worse = lower number.
    severity_increased = cur_rank < prior_rank
    cwe, p_cwe = rf.finding.cwe, p_finding.cwe
    both_cwes = bool(cwe and p_cwe)
    # A label that names no CWE has no family: it compares as written
    label_changed = both_cwes and (norm_cwe(cwe) or cwe) != (norm_cwe(p_cwe) or p_cwe)
    family_changed = both_cwes and (weakness_key(cwe) or cwe) != (weakness_key(p_cwe) or p_cwe)
    cwe_regressed = family_changed and (touched or tier != _TIER3)
    regressed = (severity_increased and touched) or cwe_regressed
    state: Literal["existing", "regressed"] = "regressed" if regressed else "existing"
    link_tier = ctx.link_tiers.get(c.index, "")
    # A relabel link exists to show the label change, so it names the prior CWE in both states
    named = not regressed or link_tier == LINK_TIER_RELABEL
    prior_cwe = p_finding.cwe if label_changed and named else None
    # Both states: an untouched re-rating stays existing, a touched one is regressed, and
    # either way a reader sees what the severity was
    prior_severity = (prior_rf.severity if prior_rf is not None else p_finding.severity
                      ) if severity_increased else None
    # Disclosure only, not a state change -- see FindingDiff.prior_region_modified. Only
    # meaningful on "existing": a "regressed" verdict already signals something changed.
    prior_region_modified = (_prior_region_modified(p_finding, prior_idx, ctx)
                             if not regressed else None)
    rf.diff = FindingDiff(state=state, detected_this_scan=True, examined_scope="in_scope",
                          match_tier=tier, prior_cwe=prior_cwe, prior_severity=prior_severity,
                          region_changed=region_changed,
                          prior_region_modified=prior_region_modified,
                          prior_finding_id=p_finding.case_id, link_tier=link_tier)
    if regressed:
        tally.regressed_count += 1
    else:
        tally.existing_count += 1


def _classify_current(report: FinalReport, ctx: _MatchContext, tally: _Tally) -> None:
    """Pass 1: stamp ``RankedFinding.diff`` on every CURRENT finding -- new/existing/regressed."""
    # ``region_changed`` is computed and recorded for EVERY current finding, matched or
    # not (the disclosure field). See :func:`_classify_matched` for the tier-3
    # regressed/prior_cwe rule.
    for c in ctx.current:
        rf = report.findings[c.index]
        pair = ctx.matched.get(c.index)
        if pair is None:
            _classify_new(rf, c, ctx, tally)
        else:
            prior_idx, tier = pair
            _classify_matched(rf, c, ctx, tally, prior_idx, tier)


@dataclass(frozen=True)
class _ScopeInputs:
    """What :func:`_build_carried_forward` needs per prior file."""
    # Decides ``examined_scope``/``carry_reason``.
    scope: set[str]
    deleted: set[str]
    covered_files: set[str]
    degraded: bool
    #: The file's hunks without the ones that only touch blank or comment lines.
    resolution_hunks_by_file: dict[str, list[Hunk]]
    added: set[str]
    #: ``scope`` minus the code-graph closure -- i.e. the files the diff itself actually
    #: lists, as opposed to ones only pulled in by closure widening. Without this,
    #: a closure-only file (in ``scope`` but never in ``changed``) fell through to
    #: ``hunks_by_file.get(rel_path)`` -- which is never populated for a closure-only
    #: file in the first place -- and read as the ambiguous "region_unknown" instead of
    #: the deterministic "region_unchanged" its own construction guarantees.
    changed: set[str]
    #: Moves the line fields of a carried finding to their place in this run's files.
    lines: _LineMap
    #: This run's own S0-walked inventory -- a prior finding's file absent from it
    #: entirely (excluded by max_file_kb/exclude-glob config changes, or a file type
    #: the walker never covers) is `"not_in_inventory"`, never `"out_of_scope"`: the
    #: coverage invariant below treats `carried_files` as a SUBSET of the walked
    #: inventory by construction, so a file genuinely outside it must never be added
    #: there (see `_build_carried_forward`'s own `not_in_inventory` branch).
    walked_inventory: set[str] = field(default_factory=set)


def _carry_reason_for(p: _Keyed,  # noqa: PLR0911
                      scope_inputs: _ScopeInputs,
                      title_refused: set[int]) -> tuple[bool, CarryReason | None]:
    """``(in_scope, carry_reason)`` for one unmatched prior finding."""
    # Checked in this exact order:
    #
    # 1. Deleted -- resolved unconditionally, even on a degraded scan: git already told
    #    us the file is gone, deterministically, independent of whether some S4 unit
    #    halted elsewhere.
    # 2. Not in this run's walked inventory at all -- ``"not_in_inventory"``, never
    #    ``"out_of_scope"``/``"degraded"``: a file the walker itself never saw (excluded
    #    by config, or a type it never covers) was never a candidate for scope/coverage
    #    accounting in the first place.
    # 3. Degraded -- every remaining prior finding carries forward unexamined; a
    #    degraded scan did not reliably examine what it claims to have examined.
    # 4. Otherwise, the normal in-scope/region-modified resolution check.
    # 5. A finding that check would resolve, but that the title check of tiers 1-2 kept
    #    from a link, carries as ``"title_mismatch"``: a refused link is no evidence of a fix.
    if p.rel_path in scope_inputs.deleted:
        return True, None
    if p.rel_path not in scope_inputs.walked_inventory:
        return False, "not_in_inventory"
    if scope_inputs.degraded:
        return False, "degraded"
    in_scope, carry_reason = _in_scope_for_resolution(
        p.rel_path, p.finding, deleted=scope_inputs.deleted,
        examined_region=scope_inputs.scope, covered_files=scope_inputs.covered_files,
        hunks_by_file=scope_inputs.lines.hunks_by_file,
        resolution_hunks_by_file=scope_inputs.resolution_hunks_by_file,
        added=scope_inputs.added, changed=scope_inputs.changed)
    if in_scope and p.index in title_refused:
        return False, "title_mismatch"
    return in_scope, carry_reason


@dataclass(frozen=True)
class _LineMap:
    """Moves a prior ``(file, line)`` across this diff, by its renames and hunks."""
    # A line that the diff rewrote keeps its old number, as a line with no known hunks does
    repo_root: str
    renames: dict[str, str]
    hunks_by_file: dict[str, list[Hunk]]

    def paths(self, file: str) -> tuple[str, str]:
        """*file* repo-relative as the prior scan stored it, and as this run names it."""
        stored = repo_relative(self.repo_root, file)
        return stored, self.renames.get(stored, stored)

    def mapped(self, path: str, old_line: int) -> int | None:
        """*old_line* moved by the hunks of *path*; None when rewritten, or with no known hunks."""
        hunks = self.hunks_by_file.get(path)
        return None if hunks is None else map_line_forward(hunks, old_line)

    def line(self, path: str, old_line: int) -> int:
        new_line = self.mapped(path, old_line) if old_line else None
        return old_line if new_line is None else new_line

    def span_end(self, path: str, old_start: int, old_end: int, new_start: int) -> int:
        """The end line of a span whose start moved to *new_start*: never above its start."""
        # The mapped end line, else the new start plus the old length; 0 means no end line
        if not old_end:
            return old_end
        if old_end <= old_start:
            return new_start
        mapped = self.mapped(path, old_end)
        return max(new_start + old_end - old_start if mapped is None else mapped, new_start)

    def ref(self, ref: str | None) -> str | None:
        """A ``"file:line"`` ref moved with its file; a ref that does not move keeps its text."""
        file_part, sep, line_part = (ref or "").rpartition(":")
        old_line = _coerce_decimal(line_part)
        if not (sep and file_part) or old_line is None:
            return ref
        stored, path = self.paths(file_part)
        new_line = self.line(path, old_line)
        return ref if (path, new_line) == (stored, old_line) else f"{path}:{new_line}"

    def site_key(self, site_key: str) -> str:
        """A ``"file:line:function"`` site key moved with its file and line; any other as it is."""
        # The key names the sink line, which the finding's own lines need not share
        parts = split_site_key(site_key)
        if parts is None:
            return site_key
        file_part, old_line, function = parts
        stored, path = self.paths(file_part)
        new_line = self.line(path, old_line)
        if (path, new_line) == (stored, old_line):
            return site_key
        return f"{path}:{new_line}:{function}"

    def location(self, d: DupLocation) -> DupLocation:
        """An "also at" location moved with its own file; a file not renamed keeps its text."""
        stored, path = self.paths(d.file)
        start = self.line(path, d.line_start)
        return d.model_copy(update={
            "file": d.file if path == stored else path, "line_start": start,
            "line_end": self.span_end(path, d.line_start, d.line_end, start),
            "source_ref": self.ref(d.source_ref), "sink_ref": self.ref(d.sink_ref)})


def _carried_finding_update(p: _Keyed, lines: _LineMap) -> dict:
    """The ``model_copy(update=...)`` payload that moves a carried ``Finding`` to its new place."""
    # p.rel_path and p.line are the place that _keyed_prior mapped for matching; every other
    # line field of the finding moves by the same map. The site key moves too: it is the
    # finding's identity key, and a stale one would link a different issue at the old line to it
    f = p.finding
    return {
        "file": p.rel_path, "line_start": p.line,
        "line_end": lines.span_end(p.rel_path, f.line_start, f.line_end, p.line),
        "site_key": lines.site_key(f.site_key),
        "source_ref": lines.ref(f.source_ref), "sink_ref": lines.ref(f.sink_ref),
        "repeat_site_lines": sorted({lines.line(p.rel_path, n) for n in f.repeat_site_lines}),
        "duplicates": [lines.location(d) for d in f.duplicates],
    }


def _build_carried_forward(ctx: _MatchContext, matches: _Matches,
                           scope_inputs: _ScopeInputs,
                           tally: _Tally) -> tuple[list[RankedFinding], set[str]]:
    """Pass 2: every unmatched PRIOR finding is either resolved (dropped) or carried forward."""
    carried_forward: list[RankedFinding] = []
    carried_files: set[str] = set()
    for p in ctx.prior:
        if p.index in matches.matched_prior:
            continue
        in_scope, carry_reason = _carry_reason_for(p, scope_inputs, matches.title_refused)
        if in_scope:
            tally.resolved_count += 1
            tally.resolved_summaries.append(ResolvedSummary(
                file=p.finding.file, line=p.finding.line_start,
                title=p.finding.title, cwe=p.finding.cwe))
            continue
        # Not in_scope: carried forward as existing, unexamined. A file this run never
        # walked at all ("not_in_inventory") is NOT added to carried_files -- the
        # coverage invariant treats that set as a subset of the walked inventory by
        # construction, and this file was never a candidate for that accounting.
        if carry_reason != "not_in_inventory":
            carried_files.add(p.rel_path)
        prior_rf = ctx.prior_report.findings[p.index] if ctx.prior_report else None
        update = _carried_finding_update(p, scope_inputs.lines)
        carried_finding = p.finding.model_copy(update=update)
        examined_scope: Literal["in_scope", "out_of_scope"] = (
            "in_scope" if carry_reason in ("region_unchanged", "title_mismatch", "other_engine")
            else "out_of_scope")
        carried_forward.append(RankedFinding(
            finding=carried_finding,
            severity=prior_rf.severity if prior_rf else carried_finding.severity,
            exploitability_notes=prior_rf.exploitability_notes if prior_rf else "",
            diff=FindingDiff(state="existing", detected_this_scan=False,
                             examined_scope=examined_scope, match_tier=None,
                             carry_reason=carry_reason),
        ))
        tally.existing_count += 1
    return carried_forward, carried_files


def _lineage(prior_report: FinalReport | None,
            reference: ReferenceScan | None) -> tuple[str | None, str | None, str | None, int]:
    """``(predecessor_scan_id, predecessor_git_sha, predecessor_vvah_version, chain_length)``."""
    if prior_report is None or reference is None:
        return None, None, None, 1
    chain_length = 1
    if prior_report.diff_scan:
        chain_length = prior_report.diff_scan.chain_length + 1
    return (_predecessor_id(prior_report, reference.path), reference.git_sha,
           reference.vvah_version, chain_length)


@dataclass(frozen=True)
class _CoverageCounts:
    """The coverage bucket sizes :func:`_build_summary` reports."""
    # Bundled with unit accounting so the summary builder stays under the
    # file's own argument-count limit.
    carried_files: set[str]
    carried_findings: int
    unscanned_no_reference: set[str]
    unit_outcomes: dict[str, str]


def _build_summary(diff_plan: DiffPlan, tally: _Tally, coverage: _CoverageCounts,
                   lineage: tuple[str | None, str | None, str | None, int]) -> DiffScanSummary:
    predecessor_scan_id, predecessor_git_sha, predecessor_vvah_version, chain_length = lineage
    return DiffScanSummary(
        mode=diff_plan.mode,
        base_ref=diff_plan.base_ref,
        base_sha=diff_plan.base_sha,
        head_sha=diff_plan.head_sha,
        scan_id=str(uuid4()),
        predecessor_scan_id=predecessor_scan_id,
        chain_length=chain_length,
        predecessor_git_sha=predecessor_git_sha,
        predecessor_vvah_version=predecessor_vvah_version,
        new_count=tally.new_count,
        existing_count=tally.existing_count,
        resolved_count=tally.resolved_count,
        regressed_count=tally.regressed_count,
        resolved=tally.resolved_summaries,
        force_full_reason=diff_plan.force_full_reason,
        requested_base_sha=diff_plan.requested_base_sha,
        base_widened=diff_plan.base_widened,
        new_in_changed_region_count=tally.new_in_changed_region_count,
        new_in_unchanged_region_count=tally.new_in_unchanged_region_count,
        scanned_changed_count=len(set(diff_plan.changed)),
        scanned_closure_count=len(set(diff_plan.closure)),
        carried_forward_count=len(coverage.carried_files),
        carried_forward_findings_count=coverage.carried_findings,
        unscanned_no_reference_count=len(coverage.unscanned_no_reference),
        unscanned_declared_count=0,
        investigated_count=sum(1 for v in coverage.unit_outcomes.values()
                               if v in _INVESTIGATED_UNIT_OUTCOMES),
        out_of_diff_scope_count=sum(1 for v in coverage.unit_outcomes.values()
                                    if v == "out_of_diff_scope"),
        match_tier_counts=tally.tier_counts,
        graph_degenerate=diff_plan.graph_degenerate,
        reference_scan_age_days=diff_plan.reference_scan_age_days,
    )


def summarize_fallback(report: FinalReport, diff_plan: DiffPlan) -> None:
    """Give every force-full fallback a disclosure trace."""
    # ``report.diff_scan`` gets mode, reason, base/head refs, and zero
    # per-state counts -- with NO per-finding classification.
    #
    # A full scan examined every file itself; there is nothing to reconcile against, and
    # no reference findings are even loaded here. This is the ``mode == "full"`` sibling of
    # :func:`reconcile`, which only ever runs in ``mode == "diff"`` -- call ONE of the two,
    # never both, for a given scan.
    #
    # No-op when *diff_plan* isn't actually a fallback (``mode != "full"``, or ``mode ==
    # "full"`` with no ``force_full_reason`` at all -- a scan that never requested a diff
    # in the first place has nothing to disclose).
    if diff_plan.mode != "full" or diff_plan.force_full_reason is None:
        return
    report.diff_scan = DiffScanSummary(
        mode="full",
        base_ref=diff_plan.base_ref,
        base_sha=diff_plan.base_sha,
        head_sha=diff_plan.head_sha,
        scan_id=str(uuid4()),
        force_full_reason=diff_plan.force_full_reason,
        requested_base_sha=diff_plan.requested_base_sha,
        base_widened=diff_plan.base_widened,
        graph_degenerate=diff_plan.graph_degenerate,
        reference_scan_age_days=diff_plan.reference_scan_age_days,
    )


@dataclass(frozen=True)
class ReconcileInputs:
    """The non-report inputs :func:`reconcile` needs."""
    # Bundled so the call site reads as one unit instead of a five-wide
    # keyword blast -- see ``vvaharness.orchestrator.scan``'s own call site,
    # built from locals that already exist there (``diff_plan``,
    # ``unit_outcomes``, the current ``TaskManifest.units``, the S0-walked
    # inventory, and ``graph_handle``).
    repo_root: str
    unit_outcomes: dict[str, str]
    units: list[InvestigationUnit]
    walked_inventory: list[str]
    graph_handle: GraphHandle | None = None
    relabel_link: bool = True      # diff_scan.relabel_link
    reference_report: FinalReport | None = None    # read once by the caller; None reads the plan's


@dataclass(frozen=True)
class _Matches:
    """What the matching passes decided, for classification and carry-forward."""
    matched: dict[int, tuple[int, MatchTier]]    # current index -> (prior index, tier)
    matched_prior: set[int]
    title_refused: set[int]     # unmatched priors that tiers 1-2 would link but for the title check
    link_tiers: dict[int, str] = field(default_factory=dict)   # current index -> LINK_TIER_*
    # prior index -> the current findings that hold it as a tag on its statement
    tag_links: dict[int, list[int]] = field(default_factory=dict)


def _matcher_row(k: _Keyed) -> dict:
    """*k* as a row of the matcher tiers (``dedup/deterministic.py``)."""
    f = k.finding
    identity = identity_of(f)
    return {"finding_key": identity.key, "weakness_group": identity.group, "file": k.rel_path,
            "line": k.line, "cwe": f.cwe, "title": f.title, "content_id": f.content_id,
            "place_id": f.place_id}


def _identity_links(current: list[_Keyed], prior: list[_Keyed],
                    matched: dict[int, tuple[int, MatchTier]]) -> dict[int, str]:
    """The exact-key tier, then the content tier, into *matched* as tier 0; their tier names."""
    # The identity key holds the stored path and line: a prior row skips the exact tier when the
    # diff moved its own place or the sink line its key names, which need not be the same line
    rows_current, rows_prior = [_matcher_row(c) for c in current], [_matcher_row(p) for p in prior]
    moved = {p.index for p in prior if not p.in_place or p.key_moved}
    names: dict[int, str] = {}
    for name, pair, skip in ((LINK_TIER_EXACT, pair_exact, moved),
                             (LINK_TIER_CONTENT, pair_content, set())):
        taken = {pi for pi, _tier in matched.values()}
        for pi, ci in pair(rows_prior, rows_current, taken | skip, set(matched)).items():
            matched[ci] = (pi, 0)
            names[ci] = name
    return names


def _relabel_links(current: list[_Keyed], prior: list[_Keyed],
                   matched: dict[int, tuple[int, MatchTier]],
                   matched_prior: set[int]) -> dict[int, str]:
    """The relabel tier into *matched* as tier 3, before sibling absorption; its tier names."""
    pairs = pair_relabel([_matcher_row(p) for p in prior], [_matcher_row(c) for c in current],
                         matched_prior, set(matched))
    for pi, ci in pairs.items():
        matched[ci] = (pi, _TIER3)
    # A relabelled prior finding is linked, so it is neither resolved nor carried forward
    matched_prior.update(pairs)
    return dict.fromkeys(pairs.values(), LINK_TIER_RELABEL)


def _on_one_statement(a: _Keyed, b: _Keyed, a_line: int, b_line: int) -> bool:
    """*a* and *b* hold one non-empty ``place_id``, else sit in one file at most 3 lines apart."""
    if a.finding.place_id and b.finding.place_id:
        return a.finding.place_id == b.finding.place_id
    return a.rel_path == b.rel_path and abs(a_line - b_line) <= TIER3_LINE_DELTA


def _holds_as_tag(c: _Keyed, p: _Keyed, prior: list[_Keyed],
                  matched: dict[int, tuple[int, MatchTier]]) -> bool:
    """*c* holds the family of *p* as a tag, on the statement of *p* or of the prior it links."""
    if not distinct_named_weaknesses(c.finding.cwe, p.finding.cwe):
        return False
    link = matched.get(c.index)
    if _on_one_statement(c, p, c.line, p.line):
        return True
    # An edit of the statement changes its place id; the prior finding that *c* links keeps it.
    # Two prior findings compare their stored lines: a line in an edited hunk maps to no line
    m = prior[link[0]] if link is not None else None
    return m is not None and _on_one_statement(m, p, m.finding.line_start, p.finding.line_start)


def _tag_links(current: list[_Keyed], prior: list[_Keyed],
               matched: dict[int, tuple[int, MatchTier]]) -> dict[int, list[int]]:
    """Each prior finding that no pass linked, with the current findings that hold it as a tag."""
    # A scan without the same-control judgement keeps an alias copy as its own finding, so a
    # reference report can hold a copy that this scan merged into the tag of another finding
    holders: dict[str, list[_Keyed]] = {}
    for c in current:
        for family in {k for t in c.finding.tags if (k := weakness_key(t))}:
            holders.setdefault(family, []).append(c)
    linked = {pi for pi, _tier in matched.values()}
    links = {p.index: [c.index for c in holders.get(weakness_key(p.finding.cwe) or "", [])
                       if _holds_as_tag(c, p, prior, matched)]
             for p in prior if p.index not in linked}
    return {pi: cis for pi, cis in links.items() if cis}


def _record_tag_links(report: FinalReport, prior: list[Finding],
                      tag_links: dict[int, list[int]]) -> None:
    """Add each tag-linked prior id of the minted form to the alias ids of its holders."""
    # The id of the reference report has its salt; the id that S7 gives a removed copy has none
    if tag_links:
        COUNTERS.bump("diff_alias_copies_linked", len(tag_links))
    for pi, holders in tag_links.items():
        prior_id = prior[pi].case_id
        for f in (report.findings[ci].finding for ci in holders):
            if is_minted_case_id(prior_id) and prior_id not in f.alias_finding_ids:
                f.alias_finding_ids = [*f.alias_finding_ids, prior_id]


def _run_matching_passes(
        current: list[_Keyed], prior: list[_Keyed],
        graph_handle: GraphHandle | None, relabel_link: bool,
        on_changed_lines: set[int]) -> _Matches:
    """Tiers 0-3, the relabel tier when on, sibling absorption, then the tag pass, in order."""
    # Sibling absorption only reuses an ALREADY-matched prior finding, so it does not change
    # ``matched_prior``. The tag pass adds to the set after it: a second current finding
    # never absorbs an alias copy, so no current finding takes the id of that copy.
    matched: dict[int, tuple[int, MatchTier]] = {}
    # The exact key and the content id name one finding; a place can hold several. Both run
    # before tiers 1 and 2, so a prior finding they link never meets the title check
    link_tiers = _identity_links(current, prior, matched)
    matched.update(_match_places(current, prior, matched, on_changed_lines))
    matched_prior = {pi for pi, _tier in matched.values()}
    tiers_1_and_2, refused = _match_tiers_1_and_2(
        current, prior, set(matched.keys()), matched_prior, graph_handle=graph_handle)
    matched.update(tiers_1_and_2)
    matched_prior = {pi for pi, _tier in matched.values()}
    matched.update(_match_tier_3(current, prior, set(matched.keys()), matched_prior))
    matched_prior = {pi for pi, _tier in matched.values()}
    # A lone pair on one statement is stronger evidence than the sibling gate's overlap
    if relabel_link:
        link_tiers.update(_relabel_links(current, prior, matched, matched_prior))
    matched.update(_match_tier_3_sibling_absorption(current, prior, set(matched.keys()),
                                                    matched_prior))
    tag_links = _tag_links(current, prior, matched)
    matched_prior.update(tag_links)
    return _Matches(matched, matched_prior, refused - matched_prior, link_tiers, tag_links)


def _prior_findings(prior_report: FinalReport | None) -> list[Finding]:
    """The reference's findings; warns when none has a content id to link a moved finding by."""
    findings = [rf.finding for rf in prior_report.findings] if prior_report else []
    if prior_report and findings and not any(f.content_id for f in findings):
        COUNTERS.bump("diff_reference_without_content_ids")
        log.warning("diff-scan: the --diff-reference has no content ids (schema_version %s); "
                    "moved findings may read as new. Run a full scan for a new reference.",
                    prior_report.schema_version)
    return findings


def reconcile(report: FinalReport, diff_plan: DiffPlan, inputs: ReconcileInputs) -> None:
    """Classify *report*'s findings against *diff_plan*'s reference scan, in place."""
    # No-op (``report.diff_scan`` stays ``None``) when ``diff_plan.mode !=
    # "diff"`` -- a full scan has nothing to reconcile against; see
    # :func:`summarize_fallback` for that case instead. Otherwise:
    # every current finding gets a ``RankedFinding.diff`` entry, every
    # unmatched prior finding that is ``in_scope`` is dropped (genuinely
    # resolved, nothing to carry), and every unmatched prior finding that is
    # NOT in_scope is appended to ``report.findings`` as a carried-forward
    # ``existing`` entry -- always at the END of the list, never inserted
    # earlier, because ``FinalReport.chains`` step indices and
    # ``unpromoted_links`` tuples index into this list positionally.
    #
    # Pure aside from one read when ``inputs.reference_report`` is unset: loading the
    # reference findings.json named by ``diff_plan.reference.path``. Safe to call once
    # per scan (the only time it is ever called); holds no mutable module
    # state, so nothing here depends on being called exactly once.
    #
    # Raises :class:`CoverageInvariantError` when the diff-scan coverage invariants
    # do not hold -- a hard failure, intentionally raised before
    # ``write_findings_json`` so a broken accounting never reaches disk.
    if diff_plan.mode != "diff":
        return

    repo_root = inputs.repo_root
    scope = diff_plan.scope  # changed UNION closure
    units_by_id = {u.id: u for u in inputs.units}
    covered_files = _covered_files(inputs.unit_outcomes, units_by_id)
    deleted = {repo_relative(repo_root, p) for p in diff_plan.deleted}
    lines = _LineMap(repo_root, diff_plan.renames, diff_plan.hunks)
    added = set(diff_plan.added)
    changed = set(diff_plan.changed)

    reference = diff_plan.reference
    prior_report = inputs.reference_report
    if prior_report is None and reference:
        prior_report = load_reference(reference.path)
    prior_findings = _prior_findings(prior_report)

    current = _keyed_current(repo_root, [rf.finding for rf in report.findings])
    prior = _keyed_prior(prior_findings, lines, changed)

    matches = _run_matching_passes(current, prior, inputs.graph_handle, inputs.relabel_link,
                                   _on_changed_lines(current, changed, added, lines.hunks_by_file))
    _record_tag_links(report, prior_findings, matches.tag_links)

    match_ctx = _MatchContext(current=current, prior=prior, matched=matches.matched,
                              prior_report=prior_report, changed=changed, added=added,
                              hunks_by_file=lines.hunks_by_file, link_tiers=matches.link_tiers)
    tally = _Tally()
    _classify_current(report, match_ctx, tally)
    scope_inputs = _ScopeInputs(scope=scope, deleted=deleted, covered_files=covered_files,
                                degraded=bool(report.degraded), added=added, changed=changed,
                                resolution_hunks_by_file=_resolution_hunks(diff_plan),
                                lines=lines,
                                walked_inventory=set(inputs.walked_inventory))
    carried_forward, carried_files = _build_carried_forward(
        match_ctx, matches, scope_inputs, tally)

    # Appended at the END, never inserted: chain step indices and unpromoted_links tuples
    # index into report.findings positionally, so inserting earlier would silently corrupt them.
    report.findings.extend(carried_forward)

    _check_coverage_invariant(
        walked_inventory=inputs.walked_inventory, scope=scope, carried_files=carried_files,
        units=inputs.units, unit_outcomes=inputs.unit_outcomes)

    out_of_scope_inventory = {f for f in inputs.walked_inventory if f not in scope}
    unscanned_no_reference = (out_of_scope_inventory - carried_files
                              if reference is None else set())
    coverage = _CoverageCounts(carried_files=carried_files,
                               carried_findings=len(carried_forward),
                               unscanned_no_reference=unscanned_no_reference,
                               unit_outcomes=inputs.unit_outcomes)

    report.diff_scan = _build_summary(diff_plan, tally, coverage, _lineage(prior_report, reference))
