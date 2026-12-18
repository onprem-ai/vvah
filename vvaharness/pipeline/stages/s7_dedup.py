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


"""Step 7 — deduplication: merge the verified findings that S6 judged one control."""
from __future__ import annotations

from vvaharness.models import ContextPackage, DroppedFinding, Finding
from vvaharness.models.scan.findings import MERGE_RULES
from vvaharness.models.vocab import SEV_RANK, sev_from_band, strongest
from vvaharness.pipeline.reconcile import entry_keys, merge_row, statement_or_route
from vvaharness.pipeline.stages.s5.collapse import dedup_locations, dup_location, root
from vvaharness.rules.cwe import (
    distinct_named_weaknesses,
    norm_cwe,
    ruled_separate,
    tag_cwes,
    weakness_key,
)
from vvaharness.util.config import knob
from vvaharness.util.counters import COUNTERS


def _names_as_main(f: Finding, main: Finding) -> bool:
    """*f* is an alias of *main*'s weakness family; S5 can rename a main CWE within its family."""
    return bool(f.alias_of) and weakness_key(f.alias_of) == weakness_key(main.cwe)


def _cvss_rank(f: Finding) -> float:
    """*f*'s CVSS score as a sort key: a missing score ranks below any score, 0.0 included."""
    return -1.0 if f.cvss_score is None else f.cvss_score


def _shown_rank(f: Finding) -> tuple[int, float]:
    """*f*'s order by the severity a reader sees, its CVSS band else its label, then by score; strongest first."""
    return SEV_RANK[sev_from_band(f.cvss_rating) or f.severity], -_cvss_rank(f)


def _severity_fields(group: list[Finding]) -> dict[str, object]:
    """The severity fields of the survivor `group[0]`: the CVSS vector, score and rating of the finding `_shown_rank` puts first, the survivor on a tie, and the most severe label."""
    # The scan recomputes the score and the rating from the vector after S7, so the three move together
    source = min(group, key=_shown_rank)
    label = strongest([f.severity for f in group])
    if source is not group[0] or label != group[0].severity:
        COUNTERS.bump("s7_same_control_severity_raised")
    return {"cvss_vector": source.cvss_vector, "cvss_score": source.cvss_score,
            "cvss_rating": source.cvss_rating, "severity": label}


def _untested(f: Finding) -> bool:
    """*f* sent no exploit traffic, so it holds no replay; the scan prunes the replay of a finding S7 does not keep."""
    return f.ev_status in (None, "NOT_TESTED")


def _survivor(group: list[int], findings: list[Finding]) -> int:
    """The survivor of the findings of one control: not one that names another as its main, then the higher CVSS score, then the lower `Finding.survivor_key`."""
    # Ranking an alias copy last, not its main first, keeps the survivor a group had as pairs
    def rank(i: int) -> tuple:
        alias = any(_names_as_main(findings[i], findings[j]) for j in group if j != i)
        return alias, -_cvss_rank(findings[i]), findings[i].survivor_key(), i
    return min(group, key=rank)


def _same_control_merges(findings: list[Finding], keys: frozenset[str]) -> dict[int, int]:
    """{removed index: survivor index} for the verified findings of one place that S6 judged one control."""
    places: dict[str, list[int]] = {}
    for i, f in enumerate(findings):
        if f.verdict == "TRUE_POSITIVE":
            places.setdefault(statement_or_route(f, keys), []).append(i)
    pairs: set[tuple[int, int]] = set()
    for members in places.values():
        by_family: dict[str | None, list[int]] = {}
        for i in members:
            by_family.setdefault(weakness_key(findings[i].cwe), []).append(i)
        for a in members:
            # The judgement names the other finding by its CWE: one family at the place, or none;
            # a stored value is checked again, as S6 checks the model's
            named = [b for b in by_family.get(weakness_key(findings[a].same_control_as), [])
                     if distinct_named_weaknesses(findings[a].cwe, findings[b].cwe)]
            # A judgement stored before the pair was ruled separate (resume, fork) merges nothing
            if len(named) == 1 and ruled_separate(findings[a].cwe, findings[named[0]].cwe):
                COUNTERS.bump("s7_same_control_ruled_separate")
                continue
            if len(named) == 1:
                survivor = _survivor([a, named[0]], findings)
                removed = named[0] if survivor == a else a
                # Dropped before the groups form: a tested finding must not join two others
                if _untested(findings[removed]):
                    pairs.add((survivor, removed))
                else:
                    COUNTERS.bump("s7_same_control_kept_exploit_tested")
    # A finding stores one partner, so three findings of one control arrive as a star or a chain:
    # the judgements of one place form groups, and each group keeps one finding
    parent: dict[int, int] = {}
    for a, b in pairs:
        ra, rb = root(parent, a), root(parent, b)
        if ra != rb:
            parent[rb] = ra
    groups: dict[int, list[int]] = {}
    for i in sorted({i for pair in pairs for i in pair}):
        groups.setdefault(root(parent, i), []).append(i)
    removals: dict[int, int] = {}
    for group in groups.values():
        survivor = _survivor(group, findings)
        family = weakness_key(findings[survivor].cwe)
        joined = [survivor]
        for i in group:
            # S5 owns the merge into a finding of one weakness family
            if (i == survivor or weakness_key(findings[i].cwe) == family
                    or not _untested(findings[i])):
                continue
            # A chain can join a ruled pair that no judgement named (256 names 522, 522 names
            # 798): the later member stays its own finding
            if any(ruled_separate(findings[i].cwe, findings[j].cwe) for j in joined):
                COUNTERS.bump("s7_same_control_ruled_separate")
                continue
            removals[i] = survivor
            joined.append(i)
    return removals


def _published_id(f: Finding, repo_root: str, path_prefix: str) -> str:
    """The unsalted finding id that the report step would mint for *f*: prefixed file, normalised CWE."""
    # Read at call time: the orchestrator package imports the stages that import this module
    from vvaharness.orchestrator.case_ids import case_id_for
    from vvaharness.orchestrator.enrich_findings import _prefix_path
    file = _prefix_path(f.file, path_prefix) if path_prefix else f.file
    return case_id_for(repo_root, f.model_copy(update={"file": file, "cwe": norm_cwe(f.cwe)}))


def run(verified: list[Finding], cfg, *, label: str = "s7-dedup", ctx: ContextPackage,
        path_prefix: str = "") -> tuple[list[Finding], list[DroppedFinding]]:
    """Merge the verified findings of one place that S6 judged one control, each removed CWE a tag on the survivor; with no judgement, or the knob off, every finding passes through."""
    removals = (_same_control_merges(verified, entry_keys(getattr(ctx, "entry_points", None) or ()))
                if knob(cfg, "step7_dedup.merge_same_control") else {})
    if not removals:
        return list(verified), []
    order = sorted(removals.items())
    COUNTERS.bump("s7_same_control_merged", len(order))
    rule = {r: "alias_tag" if verified[r].alias_of else "same_control" for r, _ in order}
    merged: dict[int, list[int]] = {}
    for removed, survivor in order:
        merged.setdefault(survivor, []).append(removed)
    findings = list(verified)
    for survivor, removed in merged.items():
        keep = findings[survivor]
        tags, ids, sites = list(keep.tags), list(keep.alias_finding_ids), list(keep.duplicates)
        for r in removed:
            gone = verified[r]
            tags.extend([norm_cwe(gone.cwe) or "", *gone.tags])
            ids.extend([_published_id(gone, ctx.repo_root, path_prefix), *gone.alias_finding_ids])
            # A fix must still cover the removed finding's sites, and its line when it differs
            if (gone.file, gone.line_start) != (keep.file, keep.line_start):
                sites.append(dup_location(gone, MERGE_RULES[rule[r]]))
            sites.extend(gone.duplicates)
        findings[survivor] = keep.model_copy(update={
            "tags": tag_cwes(tags, keep.cwe),
            "alias_finding_ids": list(dict.fromkeys(ids)),
            "duplicates": dedup_locations(sites),
            **_severity_fields([keep, *(verified[r] for r in removed)])})
    kept = [i for i in range(len(findings)) if i not in removals]
    kept_at = {i: k for k, i in enumerate(kept)}
    dropped = []
    for removed, survivor in order:
        row = merge_row(verified[removed], findings[survivor], rule[removed])
        # Set once against the final kept list: S8 and the report read it as a position there
        row.canonical_idx = kept_at[survivor]
        dropped.append(row)
    return [findings[i] for i in kept], dropped
