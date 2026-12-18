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


"""Step 8's ranking and chain gates: severity order, the citation checks, near-duplicate disclosure."""
from __future__ import annotations

from collections import Counter

from vvaharness.models import Chain, FinalReport, LinkEvidence, RankedFinding, Severity
from vvaharness.models.scan.findings import (
    CHAIN_PROVEN,
    NOT_RANKED_NOTE,
    chain_partition,
)
from vvaharness.models.vocab import SEV_RANK, sev_from_band
from vvaharness.pipeline.stages.s8 import validate as _validate
from vvaharness.util.config import knob
from vvaharness.util.counters import COUNTERS


def final_severity(finding, carried: Severity) -> Severity:
    """VulContextSeverity (environmental) first, else base CVSS, else the *carried* label; OffensivePriority is never folded in."""
    return (sev_from_band(getattr(finding, "vsvs_rating", None))
            or sev_from_band(getattr(finding, "cvss_rating", None))
            or carried)


def ranked_finding(finding, severity: Severity, notes: str) -> RankedFinding:
    """Wrap *finding* for the report, also stamping severity and notes in place so bare-``Finding`` holders see them."""
    finding.severity = severity
    finding.exploitability_notes = notes
    return RankedFinding(finding=finding, severity=severity,
                         exploitability_notes=notes)


def offensive_rank(finding) -> int:
    """OffensivePriority as a secondary sort key (P1 first, unset last), orthogonal to severity."""
    op = (getattr(finding, "offensive_priority", None) or "").strip().upper()
    return int(op[1]) if len(op) == 2 and op[0] == "P" and op[1].isdigit() else 9


def severity_sort_order(ranked: list[RankedFinding]) -> list[int]:
    """Index permutation by severity band then OffensivePriority (P1 first), shared by the ranked report and the degraded fallback."""
    return sorted(range(len(ranked)),
                  key=lambda k: (SEV_RANK[ranked[k].severity],
                                 offensive_rank(ranked[k].finding)))


def _sort_and_remap(ranked: list[RankedFinding], ranked_orig_idx: list[int],
                    dropped) -> tuple[list[RankedFinding], dict[int, int], list]:
    """Severity-order *ranked*, remapping dropped ``canonical_idx`` onto fresh copies."""
    order = severity_sort_order(ranked)
    ranked = [ranked[k] for k in order]
    orig_sorted = [ranked_orig_idx[k] for k in order]
    orig_to_sorted = {orig: new_i for new_i, orig in enumerate(orig_sorted)}
    dropped_out = [
        d.model_copy(update={"canonical_idx": orig_to_sorted[d.canonical_idx]})
        if (d.reason == "DUPLICATE" and d.canonical_idx in orig_to_sorted)
        else d
        for d in dropped
    ]
    return ranked, orig_to_sorted, dropped_out


def rank(findings, on_chain: set[int],
         dropped) -> tuple[list[RankedFinding], dict[int, int], list]:
    """``(ranked, orig_to_sorted, dropped)``: chain members first, then the rest, severity-sorted."""
    order = sorted(on_chain) + [i for i in range(len(findings)) if i not in on_chain]
    ranked = [ranked_finding(findings[i], final_severity(findings[i], findings[i].severity),
                             "" if i in on_chain else NOT_RANKED_NOTE)
              for i in order]
    return _sort_and_remap(ranked, order, dropped)


def templated_summary(ranked: list[RankedFinding]) -> str:
    """Deterministic executive summary over severity-band counts."""
    if not ranked:
        return "No verified findings."
    counts: dict[Severity, int] = {}
    for r in ranked:
        counts[r.severity] = counts.get(r.severity, 0) + 1
    bands = ", ".join(f"{counts[s]} {s.value}" for s in SEV_RANK
                      if counts.get(s))
    return f"{len(ranked)} verified finding(s): {bands}."


def deterministic_report(ctx, findings, dropped, raw_findings_count, metrics,
                         *, failure: str) -> FinalReport:
    """The always-computable floor: a complete, ordered report with deterministic severities, no chains, and a templated summary."""
    # Third leg is s4's carried label, read before ranked_finding stamps; INFO would discard it
    ranked = [ranked_finding(f, final_severity(f, f.severity),
                      "(chain building unavailable — severity from CVSS or the "
                      "detection label)")
              for f in findings]
    ranked, _, dropped_out = _sort_and_remap(
        ranked, list(range(len(findings))), dropped)
    return FinalReport(
        repo_root=ctx.repo_root,
        findings=ranked,
        chains=[],
        dropped=dropped_out,
        raw_findings_count=raw_findings_count,
        metrics=metrics,
        summary=templated_summary(ranked),
        degraded=True,
        enrichment_unavailable=True,
        # The stable contract string; later writers append after a semicolon.
        degraded_reason=f"chain building unavailable: {failure}",
    )


def _placed(link: LinkEvidence, repo_root) -> LinkEvidence:
    """*link* with its line zeroed when the citation does not resolve, so no renderer reads it as checked."""
    file = link.file.strip()
    ok = _validate.resolve_citation(repo_root, file, link.line)
    return link.model_copy(update={"file": file, "line": link.line if ok else 0})


def _gated(chain: Chain, ranked: list[RankedFinding], repo_root, *, checks_on: bool) -> Chain:
    """*chain* through the citation and hardening checks."""
    links = [_placed(ln, repo_root) for ln in chain.link_evidence]
    links_ok, resolved, hops = _validate.link_ok(links, chain.steps, repo_root)
    hardening = _validate.hardening_steps(chain.steps, ranked)
    notes = (_validate.quality_annotations(links, repo_root, links_ok=links_ok, resolved=resolved,
                                           hops=hops, hardening=hardening)
             if checks_on else [])
    return chain.model_copy(update={
        "link_evidence": links,
        "quality_notes": notes,
        "disclosures": list(chain.disclosures),
        "link_coverage": f"{resolved}/{hops}" if checks_on else "",
    })


def _disclose_near_duplicates(chains: list[Chain]) -> None:
    """Note on each chain how many others end at its final step from a different start."""
    pairs = _validate.near_duplicates(chains)
    if pairs:
        COUNTERS.bump("s8_chain_near_duplicate", len(pairs))
    for i, n in Counter(i for pair in pairs for i in pair).items():
        chains[i].disclosures.append(_validate.NEAR_DUPLICATE_NOTE.format(
            n=chains[i].steps[-1] + 1, others=n))


def finish_chains(chains: list[Chain], ranked: list[RankedFinding], repo_root,
                  cfg) -> list[Chain]:
    """Every chain gated and sorted by partition, strongest first; near-duplicates among proven ones."""
    checks_on = knob(cfg, "step8.chain_quality_checks")
    done = [_gated(c, ranked, repo_root, checks_on=checks_on) for c in chains]
    if knob(cfg, "step8.chain_dedup"):
        # An unproven or rejected chain must not put a note on a proven one
        _disclose_near_duplicates([c for c in done if chain_partition(c) == CHAIN_PROVEN])
    done.sort(key=lambda c: (chain_partition(c), SEV_RANK[c.severity]))
    return done
