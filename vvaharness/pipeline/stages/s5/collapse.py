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


"""Step 5 dedup helpers: collapse same-site duplicates, no model call; S7 reuses the location helpers."""
from __future__ import annotations

from vvaharness.models import DupLocation, Finding, VulnClass
from vvaharness.models.scan.findings import verified_on_its_own
from vvaharness.models.vocab import SEV_RANK
from vvaharness.pipeline.reconcile import TIER_KEYED, TIER_LINE, TIER_SINK
from vvaharness.rules.cwe import VAGUE_LABEL_CWES, norm_cwe, weakness_key
from vvaharness.util.counters import COUNTERS

TRIVIAL_REASON = "trivial: same site, shared weakness"

STRICT_CWE_CLASS = {VulnClass.LOGIC}

#: Catch-all labels a specific sibling should overwrite, never the reverse.
CATCH_ALL_VULN_CLASS = frozenset({VulnClass.OTHER, VulnClass.LOGIC})


def dup_location(f: Finding, reasoning: str) -> DupLocation:
    """A DupLocation snapshot of *f*'s coordinates carrying *reasoning*."""
    return DupLocation(
        file=f.file,
        line_start=f.line_start,
        line_end=f.line_end,
        vuln_class=f.vuln_class,
        title=f.title,
        chunk_id=f.chunk_id,
        source_ref=f.source_ref,
        sink_ref=f.sink_ref,
        reasoning=reasoning,
    )


def dedup_locations(locs: list) -> list:
    """Drop repeat (file, line_start, line_end) entries, keeping first order; a repeat S6 verified on its own replaces an unverified first entry in place."""
    out: dict = {}
    for d in locs:
        key = (d.file, d.line_start, d.line_end)
        # A fix must cover a verified site, so its stronger claim wins the shared slot
        if key not in out or (verified_on_its_own(d) and not verified_on_its_own(out[key])):
            out[key] = d
    return list(out.values())


def _inherit_main_channel(dup: Finding, canonical: Finding) -> None:
    """Promote *canonical* to the main channel when a collapsed member is main."""
    # The survivor is picked by line, not channel, so a posture survivor would route a real defect out
    if dup.channel == "main" and canonical.channel != "main":
        canonical.channel = "main"
        COUNTERS.bump("s7_dedup_channel_inherited_main")


def _inherit_cluster_cwe(dup: Finding, canonical: Finding) -> None:
    """Name the survivor by its cluster's first-listed id when a collapsed sibling carried it."""
    # The survivor is picked by line and unit before CWE, so a sibling can survive over its cluster head
    key = weakness_key(canonical.cwe)
    if key and key == norm_cwe(dup.cwe) and key != norm_cwe(canonical.cwe):
        canonical.cwe = key
        COUNTERS.bump("s7_dedup_cwe_inherited")


def _inherit_vuln_class(dup: Finding, canonical: Finding) -> None:
    """Give the survivor a dup's specific class when canonical's is a catch-all."""
    # The survivor is picked by line, so a catch-all member can survive over a specific sibling
    if (canonical.vuln_class in CATCH_ALL_VULN_CLASS
            and dup.vuln_class not in CATCH_ALL_VULN_CLASS):
        canonical.vuln_class = dup.vuln_class


def _inherit_site_key(dup: Finding, canonical: Finding) -> None:
    """Give the survivor a dup's site_key when canonical's own is empty."""
    # An empty site_key sorts first on one line, so the survivor can lack the key a same-site
    # duplicate carries; this keeps that identity from being lost.
    if not canonical.site_key and dup.site_key:
        canonical.site_key = dup.site_key


def _inherit_severity(dup: Finding, canonical: Finding) -> None:
    """Raise the survivor to a collapsed member's severity when that label is more severe."""
    # The survivor is picked by line, not severity; a reader sees the label when S6 scores no vector
    if SEV_RANK[dup.severity] < SEV_RANK[canonical.severity]:
        canonical.severity = dup.severity
        COUNTERS.bump("s7_dedup_severity_inherited")


def root(canonical_of: dict[int, int], i: int) -> int:
    """The finding that *i*'s merge chain ends at: a merge can target a finding that merged later."""
    seen = set()
    while i in canonical_of and i not in seen:
        seen.add(i)
        i = canonical_of[i]
    return i


def attach_duplicates(findings: list[Finding], canonical_of: dict[int, int],
                      reasoning: dict[int, str],
                      keep_same_site: set[int] | None = None) -> None:
    """Append each collapsed finding onto its canonical root as an extra call site."""
    roots: set[int] = set()
    for j, parent in canonical_of.items():
        r = root(canonical_of, parent)
        roots.add(r)
        dj, rf = findings[j], findings[r]
        _inherit_main_channel(dj, rf)
        _inherit_cluster_cwe(dj, rf)
        _inherit_vuln_class(dj, rf)
        _inherit_site_key(dj, rf)
        _inherit_severity(dj, rf)
        same_site = (dj.file == rf.file
                     and dj.line_start <= rf.line_end
                     and rf.line_start <= dj.line_end)
        if not same_site:
            rf.duplicates.append(
                dup_location(dj, reasoning.get(j, "duplicate"))
            )
        elif keep_same_site is not None:
            # keep_same_site was ruled "independent sites": each sink line is its own operation
            if j in keep_same_site and dj.line_start != rf.line_start:
                rf.duplicates.append(
                    dup_location(dj, reasoning.get(j, "duplicate"))
                )
                COUNTERS.bump("s7_dedup_same_site_kept")
            else:
                COUNTERS.bump("s7_dedup_same_site_discarded")
        if dj.duplicates:
            rf.duplicates.extend(dj.duplicates)
            dj.duplicates = []
    for r in roots:
        findings[r].duplicates = dedup_locations(findings[r].duplicates)


def collapse_trivial(findings: list[Finding], tiers: list[int] | None = None,
                     rules: dict[int, str] | None = None) -> dict[int, int]:
    """{dup_idx -> canonical_idx}: findings of one weakness at one anchor merge into the one `Finding.survivor_key` ranks first, and two weakness families never merge; the anchor is the shared `site_key`, or the same anchored line whichever tier placed each finding, except that a route-keyed finding and two graph sinks merge only on one key. *rules*, when given, receives {dup_idx -> `MERGE_RULES` name}."""
    n = len(findings)
    tiers = tiers if tiers is not None else [TIER_LINE] * n
    rules = rules if rules is not None else {}
    # The survivor follows the code, not the order the model listed findings in
    rank = sorted(range(n), key=lambda k: (findings[k].survivor_key(), k))

    def colocated(i: int, j: int) -> str:
        """The `MERGE_RULES` name that puts *i* and *j* at one anchor, else ""."""
        a, b = findings[i], findings[j]
        if a.site_key and a.site_key == b.site_key:
            return "same_key"
        if a.line_start != b.line_start or TIER_KEYED in (tiers[i], tiers[j]):
            return ""
        # One anchored line is one statement, whichever tier placed each finding there
        return "" if tiers[i] == tiers[j] == TIER_SINK else "same_line"

    canonical_of: dict[int, int] = {}
    # A CWE-less root answers to the CWE of the first finding merged into it, so it cannot bridge two weakness families
    cwe_of = {i: findings[i].cwe for i in range(n)}

    # No title test: one weakness at one anchored statement is one finding. A title gate kept true
    # duplicates apart when their wording differed; the cost is that a mislabelled CWE at the same
    # statement merges, and S6 judges only the survivor.
    def same_weakness_group(i: int, j: int) -> bool:
        a, b = cwe_of[i], findings[j].cwe
        if a and b:
            key = weakness_key(a)
            # A generic label shared across two classes is no evidence of one weakness
            return key is not None and key == weakness_key(b) and (
                key not in VAGUE_LABEL_CWES or findings[i].vuln_class == findings[j].vuln_class)
        # A missing CWE says nothing about the weakness, so it merges only on an identical key;
        # LOGIC is the catch-all, so it never absorbs on class alone
        return (bool(findings[i].site_key) and findings[i].site_key == findings[j].site_key
                and findings[i].vuln_class == findings[j].vuln_class
                and findings[i].vuln_class not in STRICT_CWE_CLASS)

    earlier: dict[str, list[int]] = {}
    for j in rank:
        peers = earlier.setdefault(findings[j].file, [])
        for i in peers:
            if i in canonical_of or not same_weakness_group(i, j) or not (rule := colocated(i, j)):
                continue
            canonical_of[j] = i
            rules[j] = rule
            if not cwe_of[i] and findings[j].cwe:
                cwe_of[i] = findings[j].cwe
            break
        peers.append(j)

    return canonical_of
