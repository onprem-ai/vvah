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

"""Renders one typed :class:`vvaharness.models.Finding` as the prose markdown block the remediation prompt embeds."""
from __future__ import annotations

from vvaharness.models import (
    Finding,
    _demote_md_headings,
    _md_cell,
    _snippet_fence,
    _vector_span,
)
from vvaharness.models.scan._render import _confidence_label
from vvaharness.models.scan.findings import verified_on_its_own
from vvaharness.report.cwe import also_cwe_line, cwe_for, cwe_help_uri, cwe_label

__all__ = ["render_finding_md"]


def render_finding_md(finding: Finding, index: int) -> str:
    """Render *finding* as the ``### N. [SEV] title`` markdown block the prompt embeds."""
    lines = [
        f"### {index}. [{finding.severity.value.upper()}] {_md_cell(finding.title)}",
        *_metadata_lines(finding),
        "",
    ]
    lines.extend(_narrative_lines(finding))
    return "\n".join(lines).rstrip() + "\n"


def _cwe_label(finding: Finding) -> tuple[str, str]:
    """Return (resolved CWE id, human label) for *finding*, both "" when unclassified."""
    cwe = cwe_for(finding.cwe, finding.vuln_class)
    return (cwe, cwe_label(cwe)) if cwe else ("", "")


def _cvss_text(finding: Finding) -> str:
    """The CVSS cell, matching the report's three renderings (scored / vector-only / none)."""
    if finding.cvss_score is not None:
        return (f"**{finding.cvss_score:.1f}** ({finding.cvss_rating}) — "
                f"{_vector_span(finding.cvss_vector)}")
    if finding.cvss_vector:
        return _vector_span(finding.cvss_vector)
    return "_not computed_"


def _metadata_lines(finding: Finding) -> list[str]:
    """The inline ``**Field:**`` lines under the heading."""
    cwe, label = _cwe_label(finding)
    lines = [f"**Class:** {label or finding.vuln_class.value}"]
    if cwe:
        lines.append(f"**CWE:** {label} - {cwe_help_uri(cwe)}")
    if (also := also_cwe_line(finding.tags, finding.cwe)):
        # The fix must close every confirmed CWE of the finding, not the main one alone
        lines.append(also)
    lines.append(f"**File:** `{finding.file}:{finding.line_start}-{finding.line_end}`")
    lines.append(f"**CVSS 3.1:** {_cvss_text(finding)}")
    # Taint refs are the s4 evidence gate; kept with metadata so the gate assessment can cite them.
    if finding.source_ref:
        lines.append(f"**Source:** `{finding.source_ref}`")
    if finding.sink_ref:
        lines.append(f"**Sink:** `{finding.sink_ref}`")
    lines.extend(_duplicate_lines(finding))
    return lines


def _duplicate_lines(finding: Finding) -> list[str]:
    """The other locations merged into this finding: those S6 verified on their own each need the fix, the rest each need a check."""
    confirmed = [d for d in finding.duplicates if verified_on_its_own(d)]
    unverified = [d for d in finding.duplicates if not verified_on_its_own(d)]
    lines = []
    for label, sites in (("Also confirmed at", confirmed), ("Also at", unverified)):
        if sites:
            refs = ", ".join(
                f"`{d.file}:{d.line_start}"
                + (f"-{d.line_end}`" if d.line_end and d.line_end != d.line_start else "`")
                for d in sites
            )
            lines.append(f"**{label}:** {refs}")
    return lines


def _narrative_lines(finding: Finding) -> list[str]:
    """The ``#### Heading`` prose sections, each omitted when the field is empty and demoted so model prose cannot forge a heading."""
    lines = ["#### Description", _demote_md_headings(finding.description), ""]
    for heading, text in (("Impact", finding.impact),
                          ("Exploit scenario", finding.exploit_scenario)):
        if text:
            lines.extend([f"#### {heading}", _demote_md_headings(text), ""])
    if finding.preconditions:
        lines.append("#### Preconditions")
        lines.extend(f"- {_md_cell(p)}" for p in finding.preconditions)
        lines.append("")
    if finding.code_snippet:
        # Repo bytes: a backtick line would close a bare fence and forge prompt structure
        fence = _snippet_fence(finding.code_snippet)
        lines.extend([fence, finding.code_snippet, fence, ""])
    if finding.recommendation:
        lines.extend(["#### How to fix",
                      _demote_md_headings(finding.recommendation), ""])
    lines.extend(_verification_lines(finding))
    lines.extend(_exploitability_lines(finding))
    return lines


def _exploitability_lines(finding: Finding) -> list[str]:
    """The s8 chain-pass commentary, incl. mitigations that may make the fix unnecessary."""
    if not finding.exploitability_notes:
        return []
    return [
        f"**Exploitability:** {_demote_md_headings(finding.exploitability_notes)}",
        "",
    ]


def _verification_lines(finding: Finding) -> list[str]:
    """The adversarial-verification block, so the agent sees why this survived triage."""
    if not finding.verdict:
        return []
    return [
        "#### Adversarial verification",
        f"**Verdict:** {finding.verdict} (confidence: "
        f"{_confidence_label(finding.verdict_confidence)}) — "
        f"{_demote_md_headings(finding.verdict_reason)}",
        "",
    ]
