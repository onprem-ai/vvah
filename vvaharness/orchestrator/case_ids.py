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

"""The ``case_id`` each finding is tracked under: built from identity's parts, bucketed by line so a re-scan's jitter keeps the same case directory and SARIF fingerprint."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from typing import Final

from vvaharness.models import FinalReport, Finding, RankedFinding
from vvaharness.orchestrator.identity import repo_relative, weakness_label
from vvaharness.util.counters import COUNTERS

__all__ = ["CASE_ID_PREFIX", "LINE_BUCKET", "case_id_for", "is_minted_case_id", "mint_case_ids",
           "mint_diff_case_ids", "place_of"]

#: Versioned prefix, so a future identity scheme is distinguishable rather than ambiguous.
CASE_ID_PREFIX: Final = "vvaf1_"

#: Line tolerance; bucketing is what lets the id survive T>0 sampling reporting the same bug at a slightly different line across runs.
LINE_BUCKET: Final = 10

#: 128 bits of the digest -- enough that an accidental clash is not a real failure mode, short enough to be a comfortable directory name.
_DIGEST_CHARS: Final = 32

#: A minted id: a reference file is input, so only an id of this shape passes to a new finding.
_MINTED = re.compile(rf"{CASE_ID_PREFIX}[0-9a-f]{{{_DIGEST_CHARS}}}")


def is_minted_case_id(value: str) -> bool:
    """True when *value* has the form of a case id that this scanner mints."""
    return bool(_MINTED.fullmatch(value))


def place_of(rel_path: str, line: int, finding: Finding) -> tuple[str, int, str]:
    """The place a case id names: the file, the 10-line bucket and the weakness label of *finding*."""
    return rel_path, line // LINE_BUCKET, weakness_label(finding)


def _material(repo_root: str, finding: Finding) -> str:
    """Return the content the id addresses for *finding*; CWE wins over ``vuln_class`` when present, falling back keeps the id mintable when s4 never assigned one."""
    path, bucket, label = place_of(repo_relative(repo_root, finding.file), finding.line_start, finding)
    return f"{path}\n{bucket}\n{label}"


def _digest(material: str, salt: int) -> str:
    """Hash *material* into a case id; ``salt`` > 0 disambiguates a bucket collision."""
    raw = material if salt == 0 else f"{material}\n#{salt}"
    return CASE_ID_PREFIX + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:_DIGEST_CHARS]


def case_id_for(repo_root: str, finding: Finding) -> str:
    """The unsalted ``case_id`` *finding* is minted under when nothing else shares its bucket."""
    return _digest(_material(repo_root, finding), 0)


def _tiebreak_key(finding: Finding) -> tuple[int, int, str, str, str, str]:
    """Order findings that share one bucket, by content alone (not list index), so a reordered report doesn't re-mint every id and orphan its case directory."""
    return (
        finding.line_start,
        finding.line_end,
        finding.title,
        finding.chunk_id,
        finding.source_ref or "",
        finding.sink_ref or "",
    )


def _claim(material: str, taken: set[str]) -> tuple[str, int]:
    """Return the first unclaimed id for *material* and the salt that produced it."""
    salt = 0
    while _digest(material, salt) in taken:
        salt += 1
    return _digest(material, salt), salt


def _assert_unique(findings: list[Finding]) -> None:
    """Refuse to proceed unless every finding holds a distinct, non-empty id — the id names a directory, so a duplicate silently overwrites one case file with another."""
    seen: dict[str, Finding] = {}
    for finding in findings:
        if not finding.case_id:
            msg = f"finding {finding.file}:{finding.line_start} has no case_id after minting"
            raise ValueError(msg)
        clash = seen.get(finding.case_id)
        if clash is not None:
            msg = (
                f"case_id {finding.case_id!r} minted twice: "
                f"{clash.file}:{clash.line_start} and {finding.file}:{finding.line_start}. "
                "The id names the case directory, so writing both would lose one finding."
            )
            raise ValueError(msg)
        seen[finding.case_id] = finding


def _drop_shared_alias_ids(findings: list[Finding]) -> None:
    """Remove, in place, each alias id that is a live ``case_id``, that two lists hold, or that has no minted form."""
    # An alias id has no salt, so alias copies of one bucket share it; a reader joins a case by it
    held = Counter(f.case_id for f in findings)
    held.update(i for f in findings for i in set(f.alias_finding_ids))
    shared = {i for i, n in held.items() if n > 1}
    for f in findings:
        removed = [i for i in f.alias_finding_ids if i in shared or not is_minted_case_id(i)]
        if removed:
            COUNTERS.bump("report_alias_ids_removed", len(removed))
            f.alias_finding_ids = [i for i in f.alias_finding_ids if i not in removed]


def mint_case_ids(report: FinalReport) -> dict[str, int]:
    """Give every finding in *report* a unique ``case_id``, in place; idempotent, so a ``--resume`` doesn't renumber cases that already exist on disk."""
    findings = [ranked.finding for ranked in report.findings]
    taken = {f.case_id for f in findings if f.case_id}
    pending: dict[str, list[Finding]] = {}
    for finding in findings:
        if not finding.case_id:
            pending.setdefault(_material(report.repo_root, finding), []).append(finding)
    minted = 0
    collisions = 0
    for material, group in pending.items():
        for finding in sorted(group, key=_tiebreak_key):
            case_id, salt = _claim(material, taken)
            finding.case_id = case_id
            taken.add(case_id)
            minted += 1
            collisions += 1 if salt else 0
    _assert_unique(findings)
    _drop_shared_alias_ids(findings)
    return {
        "minted": minted,
        "collisions": collisions,
        "preassigned": len(findings) - minted,
    }


def _link_order(ranked: RankedFinding) -> tuple:
    """The strongest link first: sibling absorption can give a second finding the same prior."""
    tier = ranked.diff.match_tier if ranked.diff and ranked.diff.match_tier is not None else 0
    return (tier, *_tiebreak_key(ranked.finding))


def mint_diff_case_ids(report: FinalReport, reference: FinalReport | None) -> dict[str, int]:
    """Give a reconciled diff scan its case ids: carried findings keep theirs, a detected finding keeps its linked prior's id in the same bucket, the rest are minted around them."""
    # Only a prior its own scan detected names its bucket: a carried finding's id keeps the bucket
    # of its old line. A reference is input, so only a minted id passes to a new finding
    honest = {} if reference is None else {
        r.finding.case_id: _material(reference.repo_root, r.finding) for r in reference.findings
        if not r.carried_forward and is_minted_case_id(r.finding.case_id)}
    held = {r.finding.case_id for r in report.findings if r.carried_forward}
    kept = 0
    for ranked in sorted((r for r in report.findings if not r.carried_forward), key=_link_order):
        prior_id = ranked.diff.prior_finding_id if ranked.diff else ""
        keep = (honest.get(prior_id) == _material(report.repo_root, ranked.finding)
                and prior_id not in held)
        ranked.finding.case_id = prior_id if keep else ""
        if keep:
            held.add(prior_id)
            kept += 1
    return {**mint_case_ids(report), "kept": kept}
