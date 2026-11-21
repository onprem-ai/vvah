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

"""Augment the combined SARIF + MD report with validation results; best-effort, never fails."""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, cast

# One definition of the invisible-char defence; no cycle (vvaharness.models imports no validation).
from vvaharness.models import _MD_INVISIBLE_RX, _MD_LINEBREAK_RX

# The documented cross-artifact join key; no cycle — s9 imports nothing from validation.
from vvaharness.pipeline.stages.s9.typed_sarif import (
    FINGERPRINT_KEY,
    record_result_block,
    result_fingerprint,
    result_identifies,
)
from vvaharness.util import console, logs
from vvaharness.validation.constants.artifacts import (
    REMEDIATION_DIRNAME,
    SCAN_REPORT_GLOB,
)
from vvaharness.validation.models.results import SarifLocation
from vvaharness.validation.report.models import (
    CombinedReportPaths,
    SarifResult,
    SarifValidationBlock,
    ValidatedFinding,
)

if TYPE_CHECKING:
    from vvaharness.models import Finding
    from vvaharness.validation.models import ValidationResult

log = logs.get_logger(__name__)

# Finding heading in the markdown report, e.g. ``### 1. [HIGH] Some title``.
_FINDING_RE = re.compile(r"(?m)^### \d+\. \[[^\]]*\]\s*(.+?)\s*$")
# A previously-appended ``### Validation`` block, anchored to the end of a finding segment.
_EXISTING_VALIDATION_RE = re.compile(r"(?s)\n+### Validation\n.*\Z")
# ``## `` ends a finding segment: ``### Validation`` must stay above report-level sections
_LEVEL2_HEADING_RE = re.compile(r"(?m)^## ")

# Under properties: SARIF 2.1.0 forbids extra result keys; aliases key S9-folded twins by case id
BLOCK_KEY = "validation"
ALIAS_BLOCK_KEY = "validationAliases"


def augment_reports(
    repo: Path, pairs: list[ValidatedFinding], report_md: Path | None = None
) -> None:
    """Add validation results to the report under ``security-remediation/``, logging failures."""
    try:
        _augment(repo, pairs, report_md)
    except Exception as exc:  # report augmentation must never fail the validation run
        log.warning(
            "report augmentation skipped (results not written to combined report): %s: %s",
            type(exc).__name__, exc,
        )


def _augment(repo: Path, pairs: list[ValidatedFinding], report_md: Path | None) -> None:
    """Resolve the combined report in ``security-remediation/`` and augment SARIF + MD in place."""
    located = _locate_combined_report(repo, report_md)
    if located is None:
        log.warning("no combined report under %s/%s — skipping report augmentation",
                    repo, REMEDIATION_DIRNAME)
        return
    sarif_dst, md_dst = located
    _augment_sarif(sarif_dst, pairs)
    _augment_md(md_dst, pairs)
    # Lazy: keeps the validation package importable without the remediation agent.
    from vvaharness.remediation_agent.report_augment.markdown import refresh_md_summary
    refresh_md_summary(md_dst)
    log.info("validation results written to combined report under %s", sarif_dst.parent)


def _locate_combined_report(
    repo: Path, report_md: Path | None = None,
) -> CombinedReportPaths | None:
    """Pick the ``(*_report.sarif, *_report.md)`` pair to enrich; explicit wins, else newest."""
    if report_md is not None:
        md = repo / REMEDIATION_DIRNAME / Path(report_md).with_suffix(".md").name
        sarif = md.with_suffix(".sarif")
        return CombinedReportPaths(sarif, md) if (md.exists() and sarif.exists()) else None
    sarifs = sorted((repo / REMEDIATION_DIRNAME).glob(SCAN_REPORT_GLOB))
    if not sarifs:
        return None
    sarif = sarifs[-1]
    md = sarif.with_suffix(".md")
    return CombinedReportPaths(sarif, md) if md.exists() else None


# value helpers


def _status_label(result: ValidationResult, *, session_failed: bool = False) -> str:
    """Map the tri-state result to the report's ``validationStatus`` enum; a crashed session or an honest no-clear-decision result both read "inconclusive", never the false "not_fixed" either used to collapse into."""
    if session_failed:
        return "inconclusive"
    if result.fixed == "Yes":
        return "fixed"
    if result.partially_fixed == "Yes":
        return "partially_fixed"
    if result.not_fixed == "Yes":
        return "not_fixed"
    return "inconclusive"


def _status_word(result: ValidationResult, *, session_failed: bool = False) -> str:
    """Human-readable status for the markdown section."""
    return {"fixed": "Fixed", "partially_fixed": "Partially Fixed",
            "not_fixed": "Not Fixed", "inconclusive": "Inconclusive"
            }[_status_label(result, session_failed=session_failed)]


def _parse_gates(raw_json: str) -> dict[str, object]:
    """Parse the gate-scores JSON blob, returning {} on absence/error."""
    if not raw_json:
        return {}
    try:
        parsed = json.loads(raw_json)
    except (ValueError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _validation_block(result: ValidationResult,
                      *, session_failed: bool = False) -> SarifValidationBlock:
    """Build the SARIF per-result ``validation`` object."""
    reason = (result.reason_for_decision or result.justification or "").strip()
    if session_failed and not reason:
        reason = "validation session failed; no verdict was reached"
    return {
        "validationStatus": _status_label(result, session_failed=session_failed),
        "validationReason": reason[:2000],
        "weightedScore": result.fix_confidence,
        "mergeReadiness": result.pr_merge_readiness,
        "gateScores": _parse_gates(result.gate_results_json),
    }


# SARIF augmentation


def _norm_path(path_text: str) -> str:
    """Fold Windows separators to POSIX so a separator mismatch can't defeat location matching."""
    return path_text.replace("\\", "/")


def _result_loc(sarif_result: SarifResult) -> SarifLocation | None:
    """Return the SARIF result's physical location, or None when unavailable."""
    try:
        locations = cast(list[object], sarif_result["locations"])
        first_location = cast(SarifResult, locations[0])
        physical = cast(SarifResult, first_location["physicalLocation"])
        artifact = cast(SarifResult, physical["artifactLocation"])
        region = cast(SarifResult, physical["region"])
        uri = _norm_path(str(artifact["uri"]))
        start_line = int(cast(int, region["startLine"]))
        return SarifLocation(uri, start_line)
    except (KeyError, IndexError, TypeError, ValueError):
        return None


def _match_by_loc(results: list[SarifResult], file: str, line: int) -> SarifResult | None:
    """Return the result whose physical location is exactly (file, line)."""
    target = SarifLocation(_norm_path(file), line)
    for result in results:
        if _result_loc(result) == target:
            return result
    return None


def _message_text(result: SarifResult) -> str:
    """Return a SARIF result's ``message.text``, or empty string when absent."""
    message = cast(SarifResult, result.get("message") or {})
    return str(message.get("text", ""))


def _match_by_title(results: list[SarifResult], title: str) -> SarifResult | None:
    """Return the result whose message text starts with *title* — only when exactly one does."""
    hits = [result for result in results if _message_text(result).startswith(title)]
    return hits[0] if len(hits) == 1 else None


def _match_by_fingerprint(results: list[SarifResult],
                          case_id: str) -> SarifResult | None:
    if not case_id:
        return None
    for result in results:
        if result_identifies(result, case_id):
            return result
    return None


def _match_sarif(results: list[SarifResult], finding: Finding,
                 case_id: str = "") -> SarifResult | None:
    """Match a SARIF result to a finding."""
    # Fingerprint wins (survives multi-CWE pileups); loc/title exclude foreign fingerprints
    hit = _match_by_fingerprint(results, case_id)
    if hit is not None:
        return hit
    candidates = [r for r in results
                  if not case_id or not result_fingerprint(r)
                  or result_identifies(r, case_id)]
    by_loc = (_match_by_loc(candidates, finding.file, finding.line_start)
              if finding.file else None)
    if by_loc is not None:
        return by_loc
    title = (finding.title or "").strip()
    return _match_by_title(candidates, title) if title else None


def _augment_sarif(path: Path, pairs: list[ValidatedFinding]) -> None:
    """Add a ``properties.validation`` block to each matching SARIF result."""
    document = json.loads(path.read_text(encoding="utf-8"))
    runs = document.get("runs") or [{}]
    results = runs[0].get("results", []) if runs else []
    by_print = matched = aliased = 0
    for finding, row, session_failed in pairs:
        # Harness id first: tracking_id is model output, a hallucination poisons the exclusion
        case_id = str(finding.case_id or row.tracking_id or "")
        match = _match_sarif(results, finding, case_id)
        if match is None:
            continue
        matched += 1
        if case_id and result_identifies(match, case_id):
            by_print += 1
        block = _validation_block(row, session_failed=session_failed)
        if not record_result_block(match, case_id, block,
                                   key=BLOCK_KEY, alias_key=ALIAS_BLOCK_KEY):
            aliased += 1
    # Print coverage so a stale SARIF copy degrading to loc/title matching is visible, not inferred
    console.write(f"  [s11] SARIF augment: matched {matched}/{len(pairs)} finding(s), "
                  f"{by_print} by {FINGERPRINT_KEY}"
                  + (f", {aliased} recorded under {ALIAS_BLOCK_KEY}" if aliased else ""))
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


# Markdown augmentation


# Escapes Markdown/HTML metacharacters per-character; mirrors remediation_agent mdsafe.py.
_MD_ESCAPE: dict[str, str] = {
    "\\": "\\\\", "`": "\\`", "*": "\\*", "_": "\\_",
    "[": "\\[", "]": "\\]", "|": "\\|", "#": "\\#",
    "<": "&lt;", ">": "&gt;", "&": "&amp;",
}


def _trim_dangling_escape(text: str) -> str:
    """Drop a trailing lone backslash left by truncation; an odd run cut an escaped pair."""
    if (len(text) - len(text.rstrip("\\"))) % 2:
        return text[:-1]
    return text


def _md_escape(text: object, limit: int = 2000) -> str:
    """Neutralize agent text for inline Markdown, bounding length to a real caller-usable bound."""
    if text is None:
        return ""
    cleaned = _MD_LINEBREAK_RX.sub(" ", str(text))
    cleaned = _MD_INVISIBLE_RX.sub("", cleaned)
    cleaned = "".join(_MD_ESCAPE.get(char, char) for char in cleaned)
    return _trim_dangling_escape(cleaned[:limit])


#: The only weighted-score key any producer emits; a `weighted` fallback here was dead.
_WEIGHTED_SCORE_KEY = "weighted_score"


def _md_cell(text: object) -> str:
    """Escape a value for a Markdown table cell (``|`` is part of the escape map)."""
    return _md_escape(text, limit=200)


def _gate_rows(gates: Mapping[str, object]) -> list[str]:
    """Render gate-score rows as markdown table lines, handling any persisted blob shape."""
    rows: list[str] = []
    for name, entry in gates.items():
        if isinstance(entry, dict):
            status = entry.get("status", "")
            weight = entry.get("weight", "")
            weighted = entry.get(_WEIGHTED_SCORE_KEY, "")
            cells = " | ".join(_md_cell(field) for field in (name, status, weight, weighted))
            rows.append(f"  | {cells} |")
        else:
            rows.append(f"  | {_md_cell(name)} | {_md_cell(entry)} | | |")
    return rows


def _md_validation_section(result: ValidationResult, *, session_failed: bool = False) -> str:
    """Render the ``### Validation`` markdown section for one finding."""
    lines = [
        "### Validation",
        f"- **Status:** {_status_word(result, session_failed=session_failed)}",
        f"- **Weighted score:** {result.fix_confidence}"
        f"  (merge readiness: {result.pr_merge_readiness or 'n/a'})",
    ]
    summary = (result.justification or result.reason_for_decision or "").strip()
    if not summary and session_failed:
        summary = "validation session failed; no verdict was reached"
    if summary:
        lines.append(f"- **Summary:** {_md_escape(summary)}")
    gates = _parse_gates(result.gate_results_json)
    rows = _gate_rows(gates)
    if rows:
        lines += ["- **Gate scores:**", "", "  | gate | status | weight | weighted |",
                  "  |---|---|---|---|", *rows]
    return "\n".join(lines) + "\n"


def _ftitle(pair: ValidatedFinding) -> str:
    """Return the pair's finding title, folded for matching."""
    return (pair.finding.title or pair.row.finding_title or "").strip().lower()


def _only(pairs: list[ValidatedFinding]) -> ValidatedFinding | None:
    """The single pair when *pairs* is unambiguous, else None (fail closed on 0 or >1)."""
    return pairs[0] if len(pairs) == 1 else None


def _best_md_match(title: str, pairs: list[ValidatedFinding]) -> ValidatedFinding | None:
    """Match an MD heading title to a pair, failing closed to None on ambiguity (CWE-345)."""
    norm = title.strip().lower()
    if not norm:
        return None
    exact = [pair for pair in pairs if _ftitle(pair) == norm]
    if exact:
        return _only(exact)
    return _only([
        pair for pair in pairs
        if (pair_title := _ftitle(pair)) and (pair_title in norm or norm in pair_title)
    ])


def _augment_md(path: Path, pairs: list[ValidatedFinding]) -> None:
    """Insert/replace a ``### Validation`` section at each finding's end."""
    text = path.read_text(encoding="utf-8")
    matches = list(_FINDING_RE.finditer(text))
    if not matches:
        return
    bounds = [heading_match.start() for heading_match in matches] + [len(text)]
    rebuilt = [text[: bounds[0]]]
    for index, heading_match in enumerate(matches):
        start, end = bounds[index], bounds[index + 1]
        cut = _LEVEL2_HEADING_RE.search(text, heading_match.end(), end)
        seg_end = cut.start() if cut else end
        pair = _best_md_match(heading_match.group(1), pairs)
        rebuilt.append(_augment_segment(text[start:seg_end], pair))
        rebuilt.append(text[seg_end:end])  # ``## `` material stays below the block
    path.write_text("".join(rebuilt), encoding="utf-8")


def _augment_segment(segment: str, pair: ValidatedFinding | None) -> str:
    """Replace any prior ``### Validation`` block in *segment* and append the current one."""
    if pair is None:
        return segment
    stripped = _EXISTING_VALIDATION_RE.sub("", segment)
    section = _md_validation_section(pair.row, session_failed=pair.session_failed)
    return stripped.rstrip() + "\n\n" + section + "\n"
