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

"""Agentic S4's output contract, and the reducer from outcomes to findings and verdicts."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Collection
from typing import Literal, NamedTuple

from pydantic import AliasChoices, BaseModel, Field, field_validator

from vvaharness.codegraph.security.categories import category_for_cwe
from vvaharness.models.scan._coerce import _coerce_int
from vvaharness.models.scan.findings import ORIGIN_INVESTIGATION, Finding
from vvaharness.models.scan.surface import EntryPoint, Sink
from vvaharness.models.scan.work import InvestigationUnit
from vvaharness.models.vocab import Severity, VulnClass
from vvaharness.pipeline import reconcile
from vvaharness.rules.cwe import norm_cwe, same_weakness
from vvaharness.scope import resolve_inventory_path
from vvaharness.util.counters import COUNTERS
from vvaharness.util.json_extract import extract_json

# CWEs for findings that are inherently tied to a route/entry point rather than a specific
# dangerous call -- CSRF, missing authentication or authorization, object-level access, missing
# rate limiting or lockout, unverified password change. For these, `cwe` alone can't anchor
# identity (there's no sink), so the model names which known ENTRY POINT the finding is about,
# and that entry point's own site_key() becomes this finding's identity. One key serves a route, so
# a CWE whose finding sits on a statement (mass assignment, session handling) stays out.
_ENTRY_POINT_TIED_CWES = frozenset({"CWE-352", "CWE-862", "CWE-285", "CWE-284", "CWE-306",
                                    "CWE-639", "CWE-307", "CWE-620", "CWE-770", "CWE-799"})

# s5/s7 merge only weakness_key siblings; generic-parent extras never merge downstream: die here
_MAX_EXTRA_CWES = 2

# A finding whose span starts or ends this close to a listed site answers it
_SITE_SLACK = 2


class InvestigatedFinding(BaseModel):
    cwe: str = Field(description="Exactly one most-specific CWE id, e.g. CWE-89.")
    file: str = Field(description="Repo-relative path of the file that holds the weakness; it "
                      "need not be in this threat's FILES list.")
    line_start: int = Field(description="1-indexed FIRST line of the weakness's span. For a "
                            "handler or block the span may start at its decorator or signature — "
                            "`sink_line`, not this field, names the dangerous statement itself.")
    sink_line: int = Field(default=0, description="Exact 1-indexed line of the single statement "
                           "that embodies the defect — the dangerous call, query, render, write "
                           "or cookie-set. 0 when no single statement does (e.g. a missing "
                           "control).")

    line_end: int = Field(default=0, description="1-indexed LAST line of the weakness, inclusive — "
                          "the end of the vulnerable statement, block or handler, NOT a repeat of "
                          "line_start. Span the whole construct: an unguarded route runs from its "
                          "decorator to the end of its function body. Use 0 only when you "
                          "genuinely cannot bound it.")
    # The old name still loads; the first choice names the property in the JSON schema
    alias_cwes: list[str] = Field(
        default=[], validation_alias=AliasChoices("alias_cwes", "also_cwes"), description=
        "Other CWE ids that name the SAME control at this statement: one missing or broken "
        "control, so that one fix closes every id. A cookie set without HttpOnly (CWE-1004) and "
        "without Secure (CWE-614) is one control: `cwe` CWE-1004, `alias_cwes` [\"CWE-614\"]. "
        "Each id is still verified at this statement. A DIFFERENT "
        "control at the same location is not an alias: a route with no CSRF token (CWE-352) and "
        "no authorization check (CWE-862) is two defects, so report the second as its own finding "
        "entry with its own title, description and lines. Do not list a parent or sibling of "
        "`cwe` that means the same thing.")
    repeat_lines: list[int] = Field(default=[], description=
        "When this IDENTICAL defect repeats at other call sites in the SAME file, the first line "
        "of every additional site — one integer each, no prose. List a line only when it is a "
        "separate place with its own fix: another secret, setting, handler or call, even when one "
        "shared change would also close it. Never list a second line of the same statement, or a "
        "line that only uses or reports the result of the statement you report, such as the check "
        "of a lookup on the next line: report such a defect once, at the line that a fix would "
        "change. The description you already wrote is reused verbatim for each, so listing a "
        "site costs you almost nothing while omitting it loses the finding entirely. Report the "
        "sites, never a summary of them: one finding whose line span swallows several call sites "
        "is wrong, and so is picking one site and dropping the rest. Leave empty only when the "
        "defect genuinely occurs once.")
    preconditions: list[str] = Field(default=[], description=
        "What must independently be true, beyond reaching this code, for the weakness to be "
        "exploitable — one concrete condition per entry, not a restatement of `description`. Name "
        "the actual gate: the endpoint is reachable by an unauthenticated caller; a feature flag "
        "or config value is set a particular way; the attacker needs a specific input shape (a "
        "negative amount, an oversized payload, a crafted redirect target); the caller needs a "
        "particular role or an active session. A reviewer judging exploitability off your report "
        "alone needs these named, so listing one costs a few words while omitting it loses real "
        "context. Leave empty only when the weakness fires unconditionally on any input that "
        "reaches this code — never as a default for not having checked.")

    @field_validator("sink_line", "line_end", mode="before")
    @classmethod
    def _coerce_line(cls, v: object) -> int:
        """Fold anything not int-like to 0 so one malformed integer cannot fail the whole outcome and discard the unit's findings."""
        return _coerce_int(v, 0)

    @field_validator("repeat_lines", mode="before")
    @classmethod
    def _coerce_repeat_lines(cls, v: object) -> object:
        """Fold each malformed repeat site to 0, which `fan_out` skips, costing that site and not the finding."""
        if v is None:
            return []
        if isinstance(v, (list, tuple)):
            return [_coerce_int(x, 0) for x in v]
        return v
    vuln_class: VulnClass = Field(description="Weakness class; unrecognized labels fold to OTHER.")
    title: str = Field(description=
        "One line, at most 12 words, naming the weakness and its location. No prose.")
    severity: Severity = Field(description=
        "One enum value. s6 re-scores every finding from a CVSS vector, so do not argue it here.")
    description: str = Field(description=
        "AT MOST TWO SENTENCES: the defect and why it is one. The code is quoted for the reader "
        "already — do not restate it, do not repeat the title, and do not re-derive the exploit "
        "(exploit_scenario covers that) or the fix (recommendation covers that).")
    exploit_scenario: str = Field(description=
        "Concrete input -> impact, in at most five sentences. Every application feature, flow "
        "or component the scenario relies on or leads to (a password-reset flow, an admin "
        "panel, mail sending, a file store) must be one you saw in this repository's code; "
        "where the follow-on depends on one you did not see, write it conditionally ('if the "
        "application offers a password reset') or stop at the impact the code shows. A "
        "consequence the code does not support is a false claim, not a stronger finding.")
    recommendation: str = Field(description=
        "AT MOST TWO SENTENCES: the concrete change, naming the API or control to use. No "
        "restatement of the defect, no alternatives list, no code block.")
    entry_point_ref: str = Field(default="", description=
        "When this finding has no single dangerous call to anchor to (CSRF, missing "
        "authorization, missing rate limiting) and it lies inside the handler of a listed entry "
        "point: copy that entry point EXACTLY as shown in the ENTRY POINTS list, in its "
        "\"file::function\" form. This is how the finding keeps a stable identity across scans "
        "when there is no sink line to anchor it. Leave empty when the finding lies in no listed "
        "handler, and for any finding that does have a sink line.")

    @field_validator("entry_point_ref", mode="before")
    @classmethod
    def _coerce_entry_point_ref(cls, v: object) -> object:
        """Fold anything not string-like to '' so one malformed field cannot fail the finding."""
        return "" if v is None else v


class ClearedSite(BaseModel):
    site: str = Field(description='One SITES TO ANSWER entry, copied exactly as "file:line".')
    reason: str = Field(default="", description="A few words: why this site is not a weakness.")


class InvestigationOutcome(BaseModel):
    unit_id: str = Field(description="Echo the UNIT id you were given, verbatim.")
    verdict: Literal["confirmed", "refuted", "inconclusive"] = Field(description=
        "refuted = you read the whole surface and the claim does not hold; say why in rationale. "
        "inconclusive = you could not reach the evidence. Do NOT use confirmed as a default.")
    rationale: str = Field(description="Why, in 1-3 sentences. Required for refuted.")
    findings: list[InvestigatedFinding] = Field(default=[], description=
        "EVERY distinct weakness class you have evidence for — a list, not one. "
        "Empty is correct and expected when verdict is refuted.")
    cleared_sites: list[ClearedSite] = Field(default=[], description=
        "Every SITES TO ANSWER entry you checked and found NOT to be a weakness, with the reason "
        "in a few words. Each listed site needs a finding at it or an entry here.")


class InvestigationOutcomes(BaseModel):
    outcomes: list[InvestigationOutcome] = Field(description=
        "ONE entry per UNIT you were given, each echoing that unit's own id. Report every unit, "
        "including the ones you refuted — a unit you omit is recorded as uninvestigated, not clean.")


def _validate_direct(raw: str) -> InvestigationOutcome | None:
    try:
        return InvestigationOutcome.model_validate_json(raw)
    except ValueError:
        return None


def _validate_batch_direct(raw: str) -> InvestigationOutcomes | None:
    try:
        return InvestigationOutcomes.model_validate_json(raw)
    except ValueError:
        return None


def _validate_batch_salvaged(raw: str) -> InvestigationOutcomes | None:
    try:
        return InvestigationOutcomes.model_validate(extract_json(raw))
    except ValueError:
        return None


def _as_batch(raw: str) -> InvestigationOutcomes | None:
    """Parse a batched reply, tolerating a bare single outcome from a one-unit batch."""
    batch = _validate_batch_direct(raw) or _validate_batch_salvaged(raw)
    if batch is not None:
        return batch
    lone = parse_outcome(raw)
    return InvestigationOutcomes(outcomes=[lone]) if lone is not None else None


def split_batch_reply(raw: str, unit_ids: list[str]) -> dict[str, str | None]:
    """Fan one batched reply out to per-unit replies that `reduce_outcomes` reads unchanged."""
    batch = _as_batch(raw)
    if batch is None:
        return {}
    wanted = set(unit_ids)
    by_unit: dict[str, str | None] = {}
    for outcome in batch.outcomes:
        if outcome.unit_id not in wanted:
            COUNTERS.bump("s4_batch_unit_id_invented")
            continue
        by_unit[outcome.unit_id] = outcome.model_dump_json()
    return by_unit


def _validate_salvaged(raw: str) -> InvestigationOutcome | None:
    try:
        return InvestigationOutcome.model_validate(extract_json(raw))
    except ValueError:
        return None


def _bump_parse_failure(raw: str) -> None:
    stripped = raw.strip()
    if stripped and not stripped.endswith("}"):
        COUNTERS.bump("s4_outcome_truncated")
    else:
        COUNTERS.bump("s4_outcome_malformed")


def parse_outcome(raw: str) -> InvestigationOutcome | None:
    """Parse one session's raw reply into an `InvestigationOutcome`, or `None`, never raising."""
    outcome = _validate_direct(raw)
    if outcome is not None:
        return outcome
    outcome = _validate_salvaged(raw)
    if outcome is not None:
        return outcome
    _bump_parse_failure(raw)
    return None


def _resolved_cwe(f: InvestigatedFinding, fallback_cwes: list[str]) -> str | None:
    """*f*'s normalised CWE, falling back to the unit's when the model omitted a usable one."""
    cwe = norm_cwe(f.cwe)
    if cwe:
        return cwe
    cwe = fallback_cwes[0] if fallback_cwes else None
    if cwe:
        COUNTERS.bump("s4_finding_cwe_backfilled")
    return cwe


def _at_line(f: InvestigatedFinding, chunk_id: str, cwe: str | None,
             line_start: int, width: int, sink_ref: str | None, site_key: str,
             category: str, *, repeat_site_lines: list[int], is_repeat_clone: bool,
             alias_of: str) -> Finding:
    """One reported finding anchored at *line_start*, carrying *f*'s prose verbatim."""
    return Finding(
        title=f.title, file=f.file, line_start=line_start,
        line_end=line_start + width, vuln_class=f.vuln_class,
        severity=f.severity, cwe=cwe, category=category, description=f.description,
        exploit_scenario=f.exploit_scenario, recommendation=f.recommendation,
        preconditions=f.preconditions,
        chunk_id=chunk_id, sink_ref=sink_ref, site_key=site_key,
        origin=ORIGIN_INVESTIGATION,
        repeat_site_lines=repeat_site_lines, is_repeat_clone=is_repeat_clone, alias_of=alias_of,
    )


def _finding_category(file: str, lines: tuple[int, ...], cwe: str | None, primary: bool,
                      sites: dict[tuple[str, int], list[Sink]]) -> str:
    """The category of the listed site this finding is anchored at, else its CWE's category."""
    here = [s for n in lines for s in sites.get((file, n), [])]
    same = next((s for s in here if cwe in s.cwe), None)
    if same is not None:
        return same.category
    site = next((s for s in here if primary or not s.cwe), None)
    return site.category if site is not None else category_for_cwe(cwe)


def _site_keys_by_line(sinks: Collection[Sink]) -> dict[tuple[str, int], str]:
    """`(file, line) -> Sink.site_key()` for every known sink."""
    return {(s.file, s.line): s.site_key() for s in sinks}


class SiteIndex(NamedTuple):
    """The scan's sites by ``(file, line)``: each line's key, and the sites themselves."""

    keys: dict[tuple[str, int], str]
    sites: dict[tuple[str, int], list[Sink]]


def site_index(sinks: Collection[Sink]) -> SiteIndex:
    """Index *sinks* once, so a reduction over many findings does not rebuild it per finding."""
    sites: dict[tuple[str, int], list[Sink]] = {}
    for s in sinks:
        sites.setdefault((s.file, s.line), []).append(s)
    return SiteIndex(_site_keys_by_line(sinks), sites)


def _named_entry_points(ref: str, entry_points: Collection[EntryPoint]) -> list[EntryPoint]:
    """The known entry points *ref* names, by exact `"file::function"` match -- never free text."""
    ref = ref.strip()
    return [ep for ep in entry_points if ref and ref == f"{ep.file}::{ep.function}"]


def _route_key(f: InvestigatedFinding, line: int, entry_points: Collection[EntryPoint]) -> str:
    """The route key of the one entry point whose handler holds *line*, else "" (counted)."""
    # A copied name is the model's claim; the handler's span is the evidence that binds the finding
    first = line == f.line_start
    named = _named_entry_points(f.entry_point_ref, entry_points) if first else []
    held = ([e for e in named if e.holds(f.file, line)] if first
            else [e for e in entry_points if e.file == f.file and e.line == line])
    keys = {e.site_key() for e in held}
    if first and f.entry_point_ref and len(keys) != 1:
        COUNTERS.bump("s4_finding_entry_point_ref_elsewhere" if named
                      else "s4_finding_entry_point_ref_invented")
    return keys.pop() if len(keys) == 1 else ""


def _finding_site_key(f: InvestigatedFinding, cwe: str | None, line: int,
                      site_keys: dict[tuple[str, int], str],
                      entry_points: Collection[EntryPoint]) -> str:
    """A known sink at the named statement or this line, else the route whose handler holds the line, else file, line and category; a repeat-site copy takes the route whose entry point is on its line."""
    first = line == f.line_start
    sink_key = ((site_keys.get((f.file, f.sink_line), "") if first and f.sink_line > 0 else "")
                or site_keys.get((f.file, line), ""))
    if sink_key:
        return sink_key
    if cwe in _ENTRY_POINT_TIED_CWES and (route := _route_key(f, line, entry_points)):
        return route
    return reconcile.category_site_key(f.file, line, cwe, f.vuln_class.value)


def _extra_cwes(f: InvestigatedFinding, primary: str | None, *, max_extra: int) -> list[str]:
    """*f*'s `alias_cwes`, normalised and deduped, minus any `same_weakness` match for *primary*, capped at *max_extra*."""
    seen: list[str] = []
    collapsed = 0
    for raw in f.alias_cwes:
        c = norm_cwe(raw)
        if not c or c == primary or c in seen:
            continue
        if primary and same_weakness(primary, c):
            collapsed += 1
            continue
        seen.append(c)
    if collapsed:
        COUNTERS.bump("s4_finding_extra_cwe_collapsed", collapsed)
    cap = max(max_extra, 0)
    if len(seen) > cap:
        COUNTERS.bump("s4_finding_extra_cwes_capped", len(seen) - cap)
    return seen[:cap]


def fan_out(f: InvestigatedFinding, chunk_id: str,
            fallback_cwes: list[str] | None = None, *,
            repo_root: str, inventory: Collection[str],
            sinks: Collection[Sink] | SiteIndex = (),
            entry_points: Collection[EntryPoint] = ()) -> list[Finding]:
    """Fan *f* out over its repeat sites and its surviving co-located weakness classes, with `file` resolved to inventory form."""
    f = f.model_copy(update={"file": resolve_inventory_path(repo_root, f.file, inventory)})
    index = sinks if isinstance(sinks, SiteIndex) else site_index(sinks)
    cwe = _resolved_cwe(f, fallback_cwes or [])
    width = max(f.line_end, f.line_start) - f.line_start
    anchors = [f.line_start]
    anchors += [n for n in sorted(set(f.repeat_lines)) if n > 0 and n != f.line_start]
    cwes = [cwe, *_extra_cwes(f, cwe, max_extra=_MAX_EXTRA_CWES)]
    if len(cwes) > 1:
        COUNTERS.bump("s4_finding_extra_cwes", len(cwes) - 1)
    repeats = anchors[1:]
    if repeats:
        COUNTERS.bump("s4_finding_repeat_sites", len(repeats))
    # sink_line names ONE statement, so a repeat-line clone would point at another site's statement
    sink = f"{f.file}:{f.sink_line}" if f.sink_line >= 1 else None
    out = []
    for n in anchors:
        first = n == f.line_start
        lines = (n, f.sink_line) if first else (n,)
        for c in cwes:
            key = _finding_site_key(f, c, n, index.keys, entry_points)
            out.append(_at_line(f, chunk_id, c, n, width if first else 0, sink if first else None,
                                key, _finding_category(f.file, lines, c, c == cwe, index.sites),
                                repeat_site_lines=repeats if first else [],
                                is_repeat_clone=not first, alias_of="" if c == cwe else cwe or ""))
    return out


def _same_file(a: str, b: str) -> bool:
    """Whether two repo paths name one file, tolerating a leading ``./`` or a shorter suffix."""
    a, b = a.strip().removeprefix("./"), b.strip().removeprefix("./")
    return bool(a and b) and (a == b or a.endswith("/" + b) or b.endswith("/" + a))


def _answers(finding: dict, site: Sink) -> bool:
    """Whether a reported finding sits at *site*: its span, its sink line or a repeat line."""
    if not _same_file(str(finding.get("file") or ""), site.file):
        return False
    start = _coerce_int(finding.get("line_start"), 0)
    end = max(_coerce_int(finding.get("line_end"), 0), start)
    lines = [_coerce_int(finding.get("sink_line"), 0),
             *(_coerce_int(n, 0) for n in finding.get("repeat_lines") or [])]
    return (start - _SITE_SLACK <= site.line <= end + _SITE_SLACK
            or any(abs(n - site.line) <= _SITE_SLACK for n in lines if n > 0))


def _cleared(entry: dict, site: Sink) -> bool:
    """Whether a `cleared_sites` entry names *site* as ``file:line``."""
    file, _, line = str(entry.get("site") or "").strip().rpartition(":")
    return _same_file(file, site.file) and _coerce_int(line, 0) == site.line


def _site_states(unit: InvestigationUnit, outcome: dict) -> list[tuple[Sink, str]]:
    """Each of *unit*'s listed sites with its answer in *outcome*: "finding", "cleared" or "open"."""
    findings = [f for f in outcome.get("findings") or [] if isinstance(f, dict)]
    cleared = [c for c in outcome.get("cleared_sites") or [] if isinstance(c, dict)]
    return [(s, "finding" if any(_answers(f, s) for f in findings)
             else "cleared" if any(_cleared(c, s) for c in cleared) else "open")
            for s in unit.sinks]


def _open_sites(unit: InvestigationUnit, outcome: dict) -> list[Sink]:
    """*unit*'s listed sites that *outcome* neither reports a finding at nor clears."""
    return [s for s, state in _site_states(unit, outcome) if state == "open"]


def unanswered_sites(units: list[InvestigationUnit], reply: dict) -> list[str]:
    """Every listed site the reply leaves unanswered, as ``file:line``, unit-prefixed in a batch."""
    outcomes = reply.get("outcomes") if "outcomes" in reply else [reply]
    by_id = {o.get("unit_id"): o for o in outcomes or [] if isinstance(o, dict)}
    if len(units) == 1 and len(by_id) == 1:
        by_id = {units[0].id: next(iter(by_id.values()))}
    prefix = len(units) > 1
    return [f"{u.id}: {s.file}:{s.line}" if prefix else f"{s.file}:{s.line}"
            for u in units if u.id in by_id for s in _open_sites(u, by_id[u.id])]


def site_hold(units: list[InvestigationUnit]) -> Callable[[dict], str | None]:
    """The S4 outcome check: the re-ask naming every listed site the reply left unanswered."""
    def check(reply: dict) -> str | None:
        open_sites = unanswered_sites(units, reply)
        if not open_sites:
            return None
        return ("HOLD. These listed sites have no answer yet: " + ", ".join(open_sites) + ". For "
                "each, report a finding at it, or add a `cleared_sites` entry naming it exactly "
                "(\"file:line\") with the reason it is not a weakness in a few words. Then report "
                "the whole outcome again, with every finding you already had.")
    return check


def reduce_outcomes(
    units: list[InvestigationUnit], raw_outcomes: dict[str, str | None], *,
    repo_root: str, inventory: Collection[str], sinks: Collection[Sink],
) -> tuple[list[Finding], dict[str, str]]:
    """Reduce every session's raw reply into findings plus a per-unit verdict map, where a lost session reads as failed or uninvestigated rather than clean; *sinks* are the scan's enriched sites, so a finding's key does not depend on which unit reported it."""
    by_unit = {u.id: "uninvestigated" for u in units}
    units_by_id = {u.id: u for u in units}
    index = site_index(sinks)
    findings: list[Finding] = []
    for unit_id, raw in raw_outcomes.items():
        if unit_id not in by_unit:
            COUNTERS.bump("s4_unit_id_invented")
            continue
        if raw is None:
            continue
        outcome = parse_outcome(raw)
        if outcome is None:
            by_unit[unit_id] = "failed"
            continue
        by_unit[unit_id] = outcome.verdict
        unit = units_by_id[unit_id]
        states = Counter(state for _, state in _site_states(unit, outcome.model_dump()))
        for state, counter in (("finding", "s4_site_answered"), ("cleared", "s4_site_cleared"),
                               ("open", "s4_site_unanswered")):
            if states[state]:
                COUNTERS.bump(counter, states[state])
        for n, f in enumerate(outcome.findings):
            rows = fan_out(f, unit.id, unit.cwes, repo_root=repo_root, inventory=inventory,
                           sinks=index, entry_points=unit.entry_points)
            for k, row in enumerate(rows):
                row.candidate_id = f"{unit.id}#{n}.{k}"
            findings.extend(rows)
    missing = sum(1 for v in by_unit.values() if v == "uninvestigated")
    if missing:
        COUNTERS.bump("s4_unit_no_outcome", missing)
    return findings, by_unit
