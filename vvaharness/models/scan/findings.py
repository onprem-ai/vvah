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

"""Findings and their post-processing forms: chains, rankings, drops."""
from __future__ import annotations

import logging
import math
import re
from typing import Any, ClassVar, Literal

from pydantic import (
    BaseModel,
    Field,
    SerializationInfo,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
    model_validator,
)

from vvaharness.models.scan.work import DupLocation
from vvaharness.models.vocab import Severity, VulnClass
from vvaharness.rules.cwe import norm_cwe, weakness_key

log = logging.getLogger(__name__)

#: Where the pipeline itself minted a finding; an external tool's own origin string is kept as given
PipelineOrigin = Literal["investigation", "detector"]
ORIGIN_INVESTIGATION: PipelineOrigin = "investigation"
ORIGIN_DETECTOR: PipelineOrigin = "detector"
#: Stamped on a handed-in finding that names no origin of its own.
ORIGIN_EXTERNAL = "external"
#: What a 1.6.0 S6 stamped on the findings it discovered itself.
ORIGIN_LEGACY_DISCOVERY = "s6_discovered"

_CHECKPOINT_KEY = "checkpoint"
#: The dump context that keeps the `CHECKPOINT_ONLY` fields; only a checkpoint passes it
CHECKPOINT_CONTEXT = {_CHECKPOINT_KEY: True}


class _CheckpointFields(BaseModel):
    """A model whose `CHECKPOINT_ONLY` fields reach a dump only under `CHECKPOINT_CONTEXT`."""

    # The S4 candidate (`<unit>#<claim>.<row>`) and the S5 anchor tier; for the store, not outputs
    candidate_id: str = ""
    anchor_tier: str = ""

    CHECKPOINT_ONLY: ClassVar[tuple[str, ...]] = ("candidate_id", "anchor_tier")

    @model_serializer(mode="wrap")
    def _without_checkpoint_fields(self, handler: SerializerFunctionWrapHandler,
                                   info: SerializationInfo) -> Any:
        data = handler(self)
        if not (info.context or {}).get(_CHECKPOINT_KEY):
            for name in self.CHECKPOINT_ONLY:
                data.pop(name, None)
        return data


class Finding(_CheckpointFields):
    """One vulnerability, as every stage and both subsystems understand it."""

    title: str
    file: str
    line_start: int
    vuln_class: VulnClass
    # The ranking stage fills this from the RankedFinding wrapper at ingest.
    severity: Severity = Severity.MEDIUM
    line_end: int = 0
    cwe: str | None = None           # canonical "CWE-79"; set by s4, carried to MD + SARIF taxa
    category: str = ""               # site category: the sink's, else resolved from cwe by s4
    vuln_class_label: str = ""       # the caller's own wording, when vuln_class folded to OTHER
    chunk_id: str = ""               # the s3 analysis unit this came from; empty for a
                                     # finding that did not originate in this pipeline
    impact: str = ""                 # 2-3 sentences, plain language, business-facing
    description: str = ""
    exploit_scenario: str = ""       # ≤5 sentences: concrete input → impact
    preconditions: list[str] = []    # what must be true for exploitation
    recommendation: str = ""         # security property + specific code change
    # ── evidence: carried through remediation and validation, not re-derived ──
    code_snippet: str = ""
    source_ref: str | None = None    # "file:line" where untrusted input enters (s4 evidence gate)
    sink_ref: str | None = None      # "file:line" where it is used unsafely
    duplicates: list[DupLocation] = []  # call sites merged into this canonical by S5 or S7 dedup;
                                        # these are the OTHER SITES a fix must also cover
    backfilled_refs: list[str] = []  # which refs s5's AST backfill synthesized, not s4-derived
    # The model's own line, set once when s5 or s6 anchors the finding; 0 = not yet anchored
    pre_anchor_line: int = 0
    case_id: str = ""                # stable identity across attempts; minted at ingest when empty
    # Digest of the anchored statement: path, weakness family, function, code line, ordinal
    content_id: str = ""
    place_id: str = ""               # content_id without the weakness family
    repeat_site_lines: list[int] = []  # on a first site: the lines of its declared repeat sites
    alias_of: str = ""               # on an alias finding: the main finding's CWE
    same_control_as: str = ""        # the CWE of the confirmed finding here with the same control
    tags: list[str] = []             # CWEs of the verified findings merged into this one
    alias_finding_ids: list[str] = []  # unsalted finding ids of the findings merged into this one
    # s8 chain commentary; duplicated from RankedFinding or a Finding-only engine would lose it
    exploitability_notes: str = ""
    # Set by no stage since 1.7.0; kept so SDK code written for 1.5.1 still reads it
    severity_prose_mismatch: str = ""
    # Trait stamps from s6, no static CWE lists; posture = build/deploy, skipped by remediation
    channel: str = "main"
    # A missing control, not a value an attacker carries forward; s8 lets it chain nothing onward
    control_absence: bool = False
    # investigation=S4; "" is an S4 finding from before S4 stamped it;
    # detector: no stage sets it any more; it stays a valid value for findings handed in;
    # ORIGIN_EXTERNAL or a tool's own string for findings handed in from outside the pipeline
    origin: str = ""
    # True on a copy that S4 made at a line listed in its first site's repeat_site_lines
    is_repeat_clone: bool = False
    site_key: str = ""

    @field_validator("channel", mode="before")
    @classmethod
    def _v_channel(cls, v):
        """Canonicalize to "main"/"posture" so no consumer needs its own casefold."""
        return "posture" if isinstance(v, str) and v.strip().casefold() == "posture" else "main"

    verdict: Literal["TRUE_POSITIVE", "FALSE_POSITIVE"] | None = None
    verdict_confidence: int | None = None     # 0..10
    verdict_reason: str = ""
    cvss_vector: str | None = None            # CVSS:3.1/AV:_/AC:_/...
    cvss_score: float | None = None           # 0.0-10.0, computed from vector
    cvss_rating: str | None = None            # None/Low/Medium/High/Critical (cvss.rating(), 3.1)

    # EV wire values (CONFIRMED/NOT_CONFIRMED/INCONCLUSIVE/NOT_TESTED); None = EV never ran
    ev_status: str | None = None
    ev_evidence: str = ""                     # concrete tell + offending request (guard-verified)
    # ev_evidence source: rule | triage | judge — so a routing fact reads apart from a model's
    ev_reason_source: str = ""
    ev_repro: str = ""                        # redacted, replayable request line
    ev_method: str = ""                       # "deterministic-backed" (judge + oracle tell) |
                                              # "agent-judged" (judge on reasoning)
    ev_confidence: str = ""                   # "high" | "medium" | "low" (proof tier)
    # EV's 0-10 certainty in the LIVE outcome — a different axis from verdict_confidence
    ev_confidence_score: int | None = None
    # Judge-scored from OBSERVED impact; static cvss_score stays the ranking authority
    ev_cvss_vector: str = ""                  # CVSS 3.1 vector the judge emitted for the exploit
    ev_cvss_score: float | None = None        # 0.0-10.0, computed from ev_cvss_vector
    ev_cvss_rating: str | None = None         # None/Low/Medium/High/Critical
    # Confirming request/response for a replayable repro; a plain dict so this module stays a leaf
    ev_repro_detail: dict = Field(default_factory=dict)
    # Key of this finding's ev_replays row, fixed when EV stores the bundle. Later stages move
    # line_start/title, so recomputing the key from them would no longer find the bundle.
    ev_replay_key: str = ""

    # ── Post-s7 environmental enrichment (set by pipeline._enrich_findings) ──
    vsvs_vector: str | None = None            # CVSS env vector w/ CR/IR/AR/MAV
    vsvs_score: float | None = None           # 0.0-10.0
    vsvs_rating: str | None = None            # None/Low/Medium/High/Critical
    offensive_priority: str | None = None       # P1..P4
    offensive_reason: str = ""

    def canonical_key(self, line_bucket: int = 10) -> tuple:
        """In-scan dedup key, bucketed by line; cross-scan key comes from `identity.identity_of`."""
        return (self.file, self.line_start // line_bucket, self.vuln_class, self.cwe)

    def location(self) -> tuple[str, int]:
        """The one-code-fact key: two findings at one (file, line_start) are one fact."""
        return (self.file, self.line_start)

    def survivor_key(self) -> tuple[bool, int, str, str, str, bool, str, int]:
        """Which merged finding survives: a unit's own claim, then the lowest line, never prose."""
        group = weakness_key(self.cwe) or self.vuln_class.value
        cwe = norm_cwe(self.cwe) or ""
        # The survivor keeps its own text, so a unit's own claim outranks an alias copy of its CWE
        return (bool(self.alias_of), self.line_start, self.site_key, group, self.chunk_id,
                cwe != group, cwe, self.line_end)


# ── s8 chain structures ──


# Lazy: "a.py:231:5" splits at the first :LINE, but a :LINE followed by path text ("h:8080/x.py:12",
# "C:\\x\\a.py:40") stays in the path. Never crosses "->" (two citations); ASCII keeps \d to 0-9
_FILE_LINE_RX = re.compile(r"^\s*((?:(?!->)\S)+?):(\d+)(?::\d+)?(?![\w/\\]|\.\w)", re.ASCII)


class LinkEvidence(BaseModel):
    """Why hop N feeds hop N+1: the mechanism, plus the file/line that shows it holds."""
    from_id: str = ""
    to_id: str = ""
    mechanism: str = ""
    file: str = ""
    line: int = 0

    # A `file_line` citation ("a.py:231 -> b.py:297") fills only what `file`/`line` left empty
    @model_validator(mode="before")
    @classmethod
    def _unpack_file_line(cls, data: object) -> object:
        if not isinstance(data, dict) or not isinstance(data.get("file_line"), str):
            return data
        data = dict(data)
        m = _FILE_LINE_RX.match(data.pop("file_line"))
        if m:
            if not data.get("file"):
                data["file"] = m.group(1)
            if not cls._coerce_line(data.get("line")):
                # A string, so _coerce_line guards int()'s 4300-digit limit
                data["line"] = m.group(2)
        return data

    # Coerce, never reject: one unreadable line must not fail a whole stored report
    @field_validator("line", mode="before")
    @classmethod
    def _coerce_line(cls, v: object) -> object:
        # float() of an int too large for a float raises OverflowError, not ValueError
        try:
            f = float(v)  # type: ignore[arg-type]
        except (TypeError, ValueError, OverflowError):
            return 0
        return max(int(f), 0) if math.isfinite(f) else 0

    @field_validator("from_id", "to_id", "mechanism", "file", mode="before")
    @classmethod
    def _coerce_str(cls, v: object) -> object:
        return "" if v is None else str(v)


class Chain(BaseModel):
    """Multi-step exploit path that combines several findings."""
    title: str                       # "UAF → arb write → code exec"
    steps: list[int]                 # indices into FinalReport.findings
    severity: Severity
    # Controls that would stop this chain if present, each marked declared or not declared
    blocked_by_controls: list[str] = []
    # Kept apart from blocked_by_controls: a precondition under "Blocked if present" reads as
    # mitigated
    preconditions: list[str] = []
    # Carried, not validated then dropped: the per-hop mechanism separates a path from a bundle
    link_evidence: list[LinkEvidence] = []
    entry_reachability: str = ""      # how the attacker reaches the FIRST step
    # Two SEPARATE lists: len(quality_notes) prices the split; counting near-dups segregated most
    quality_notes: list[str] = []
    # Informational, not defects: the severity decision's wording, the near-duplicate relation
    disclosures: list[str] = []
    # "", or UNPROVEN_DECISION / INFEASIBLE_DECISION from the chain review; only S8 reports
    # stored by older versions carry lift_withheld
    severity_decision: str = ""
    link_coverage: str = ""           # "N/M": resolved link citations / hops needing one
    narrative: str


#: Chain.severity_decision values the chain review sets; "" marks a proven chain
UNPROVEN_DECISION, INFEASIBLE_DECISION = "unproven", "infeasible"
#: chain_partition values, in report order
CHAIN_PROVEN, CHAIN_UNPROVEN, CHAIN_REJECTED = 0, 1, 2


def chain_partition(chain: Chain) -> int:
    """CHAIN_PROVEN, CHAIN_UNPROVEN for a chain on an unchecked link, or CHAIN_REJECTED."""
    return {UNPROVEN_DECISION: CHAIN_UNPROVEN,
            INFEASIBLE_DECISION: CHAIN_REJECTED}.get(chain.severity_decision, CHAIN_PROVEN)


# FinalReport.unranked_split matches on this exact string to find findings on no chain
NOT_RANKED_NOTE = "(no chain role found by the chaining pass; severity from the CVSS band)"


#: Why a CARRIED-forward finding wasn't resolved -- see ``FindingDiff.carry_reason``
#: and the user guide's "Diff scans" section.
#: ``"not_in_inventory"``: the file isn't in THIS run's walked
#: inventory at all (excluded by max_file_kb/exclude-glob config changes, or a file
#: type the walker never covers) -- distinct from ``"out_of_scope"``, which means the
#: walker saw the file but this diff's scope didn't cover it. ``"title_mismatch"``: the scan
#: re-examined changed code, and the title check of tiers 1-2 refused the only link, so no
#: fix is claimed. ``"other_engine"``: the finding came from an engine this scan does not
#: rerun (a Semgrep import, an injected finding), so S4 not re-reporting it proves nothing.
CarryReason = Literal["out_of_scope", "region_unchanged", "region_unknown", "uncovered",
                      "degraded", "not_in_inventory", "title_mismatch", "other_engine"]

#: Canonical for both ``FindingDiff.match_tier`` and ``diffscan/reconcile.py``'s own
#: matching-tier bookkeeping; the user guide's "Diff scans" section says what each tier means.
MatchTier = Literal[0, 1, 2, 3]

#: ``FindingDiff.link_tier`` values: the matcher tier that linked the finding. A plain string,
#: so a file that a later release writes with another tier name still loads.
LINK_TIER_EXACT = "exact"
LINK_TIER_CONTENT = "content"
LINK_TIER_RELABEL = "relabel"


class FindingDiff(BaseModel):
    """A diff scan's state verdict for one finding; absent on a full scan."""
    # Lives on the ``RankedFinding`` wrapper, never on ``Finding`` itself --
    # ``Finding`` is the shared S4/S6 response schema and every checkpoint
    # already keys on its exact shape, so this stays additive and out-of-band.
    state: Literal["new", "existing", "resolved", "regressed"]
    detected_this_scan: bool
    examined_scope: Literal["in_scope", "out_of_scope"]
    # None only for an unmatched "new" -- a matched pair always carries the tier that matched it.
    # Tier 3: same site, title-overlap match -- tolerates an LLM relabeling the same,
    # untouched CWE between scans.
    match_tier: MatchTier | None = None
    # Set on an "existing" match whose CWE differs from the prior scan's: a relabel inside one
    # weakness family on any tier, or a tier-3 family change whose region was NOT touched by
    # this diff -- the prior CWE, so a reader can see what changed without it being promoted
    # to "regressed" (relabeling untouched code is tolerated). Also set on every relabel link
    # (link_tier "relabel"), "regressed" too: that link exists to show the label change.
    prior_cwe: str | None = None
    # Set whenever the severity got worse (vs. the matched prior finding). On a finding whose
    # own region this diff did NOT touch it stays "existing" -- same tolerate-but-disclose
    # pattern as prior_cwe: an LLM re-rating the same untouched finding between scans is not
    # promoted to "regressed" -- and on a touched one it is "regressed"; either way the prior
    # severity is surfaced here.
    prior_severity: Severity | None = None
    # Whether THIS finding's own lines were actually touched by the diff --
    # None when unknown (the file's hunks couldn't be computed: binary, or carried
    # forward without re-examination).
    region_changed: bool | None = None
    # Set only on a matched "existing" finding: whether the matched PRIOR finding's own
    # (resolution-narrowed) lines were touched by this diff -- i.e. a change landed at this
    # exact site, yet the same weakness is still detected. Surfaces an incomplete fix
    # (the attempted change didn't close the gap) without claiming it as "resolved" --
    # a false "resolved" is the one thing this taxonomy must never produce, since a
    # consumer can close an issue on it. False when the prior file was never in this diff's
    # changed set at all (known untouched by construction); None only when the file WAS
    # changed but its hunks couldn't be computed (binary) -- genuinely unknown.
    prior_region_modified: bool | None = None
    # Why a CARRIED-forward finding (detected_this_scan=False) wasn't
    # resolved. None for every current-scan finding (new/existing/regressed with
    # detected_this_scan=True) -- it's only meaningful for a carry.
    carry_reason: CarryReason | None = None
    # The matched prior finding's case_id, on a match of any tier; "" on a new or carried finding.
    prior_finding_id: str = ""
    # The matcher tier that linked the pair (LINK_TIER_*); "" when one of diff mode's own tiers did
    link_tier: str = ""


class RankedFinding(BaseModel):
    finding: Finding
    severity: Severity
    exploitability_notes: str        # "" on a chain, NOT_RANKED_NOTE off one, or the fallback note
    # Diff-scan reconciliation verdict; set only when the scan ran in diff mode (reconcile.py).
    diff: FindingDiff | None = None

    @property
    def carried_forward(self) -> bool:
        """Whether this finding was copied from the reference scan, not re-examined this run."""
        # The single canonical check -- a carried-forward finding is one reconcile.py's
        # ``_build_carried_forward`` appended because it couldn't re-verify it this scan
        # (file out of diff scope, region unchanged, degraded, etc), never this scan's own
        # detection output. Callers that must never let a carried finding drive fresh
        # action (S10/S11 selection, ``is_hollow()``, remediation discovery) key on this.
        d = self.diff
        return bool(d and d.state == "existing" and not d.detected_this_scan)


DropReason = Literal["FALSE_POSITIVE", "VERIFY_ERROR", "DUPLICATE", "UNCONFIRMED",
                     "EXCLUDED", "GUARDRAIL_BLOCKED"]

#: The `merge_rule` of a finding that S4 merged inside one investigation session, before S5 ran.
INVESTIGATION_MERGE = "investigation_same_site"
#: The start of the `detail` of an EXCLUDED row for a finding over the S4 per-session cap.
INVESTIGATION_CAP = "investigation cap"

#: Each rule a DUPLICATE row can name in `merge_rule`, with the plain words its `detail` prints.
MERGE_RULES = {
    "same_key": "same site key, same weakness class",
    "same_line": "same line, same weakness",
    "alias_tag": "alias CWE of the same control at the same place, as verification judged",
    "same_control": "same control at the same place, as verification judged",
    INVESTIGATION_MERGE: "same site key, CWE and line bucket in one investigation session",
}

#: The `DupLocation.reasoning` of a site that S7 merged from a finding S6 verified on its own.
_VERIFIED_MERGE_REASONS = frozenset({MERGE_RULES["alias_tag"], MERGE_RULES["same_control"]})


def verified_on_its_own(site: DupLocation) -> bool:
    """True for a merged location that S6 verified before S7 judged it the same control."""
    return site.reasoning in _VERIFIED_MERGE_REASONS


class DroppedFinding(_CheckpointFields):
    """Audit-trail entry for a finding removed before the final report."""
    file: str
    line: int
    vuln_class: VulnClass
    title: str
    chunk_id: str
    reason: DropReason
    detail: str = ""                 # verdict_reason / error text / dedup reasoning
    canonical_idx: int | None = None # for DUPLICATE: index into FinalReport.findings
    site_key: str = ""
    cwe: str | None = None
    severity: str = ""
    category: str = ""
    verdict_confidence: int | None = None
    # The rule of this row's own merge, a plain string so a retired rule still loads; the
    # survivor fields name the finding this row merged into, the root of an S5 chain, by its
    # identity key. A later S7 merge of that finding has its own row
    merge_rule: str = ""
    survivor_site_key: str = ""
    survivor_line: int = 0
    survivor_cwe: str | None = None
    survivor_verdict: str = ""       # the survivor's verdict, else its own drop reason
    content_id: str = ""
    place_id: str = ""
    survivor_candidate_id: str = ""
    # The finding S4 removed, set on S4's own rows only; the S4 checkpoint keeps its text
    candidate: Finding | None = None

    CHECKPOINT_ONLY: ClassVar[tuple[str, ...]] = (
        *_CheckpointFields.CHECKPOINT_ONLY, "survivor_candidate_id", "candidate")

    @field_validator("reason", mode="before")
    @classmethod
    def _legacy_reason(cls, v: object) -> object:
        """Read a 1.6.0 INCONCLUSIVE drop as UNCONFIRMED, the drop a held verdict now takes."""
        return "UNCONFIRMED" if v == "INCONCLUSIVE" else v

    @property
    def merged_in_investigation(self) -> bool:
        """S4 merged this finding before S5: outside the raw count and every duplicate count."""
        return self.reason == "DUPLICATE" and self.merge_rule == INVESTIGATION_MERGE

    @property
    def capped_in_investigation(self) -> bool:
        """The S4 per-session cap cut this finding, so it never reached verification."""
        return self.reason == "EXCLUDED" and self.detail.startswith(INVESTIGATION_CAP)

    @property
    def merged_before_verification(self) -> bool:
        """S5 merged this finding ("DUP (pre-verify)"); an S7 merge names its canonical."""
        return (self.reason == "DUPLICATE" and self.canonical_idx is None
                and not self.merged_in_investigation)

    @classmethod
    def of(cls, f: Finding, reason: DropReason, detail: str = "", *,
           identity: bool = False, keep: bool = False) -> DroppedFinding:
        """The audit row for *f*; *identity* adds its identity fields, *keep* holds *f* itself."""
        extra = {"site_key": f.site_key, "cwe": f.cwe, "severity": f.severity.value,
                 "category": f.category,
                 "verdict_confidence": f.verdict_confidence} if identity else {}
        return cls(file=f.file, line=f.line_start, vuln_class=f.vuln_class, title=f.title,
                   chunk_id=f.chunk_id, reason=reason, detail=detail, content_id=f.content_id,
                   place_id=f.place_id, candidate_id=f.candidate_id, anchor_tier=f.anchor_tier,
                   candidate=f if keep else None, **extra)
