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

"""S6's output contract: one binary verdict per finding (verification only, never new findings), plus the batch reducer."""
from __future__ import annotations

import math
import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator
from pydantic.json_schema import SkipJsonSchema

from vvaharness.models.scan.findings import Finding
from vvaharness.models.scan._coerce import flag as _coerce_bool
from vvaharness.report.cvss import rating as cvss_rating
from vvaharness.report.cvss import score as cvss_score
from vvaharness.util.counters import COUNTERS
from vvaharness.util.json_extract import extract_json

# `"9/10"` / `"9 / 10"`: the prompt's own score notation echoed back.
_OUT_OF_TEN = re.compile(r"\s*([^/]*?)\s*/\s*10\s*")


class VerificationOutcome(BaseModel):
    finding_id: str = Field(description="Echo the FINDING id you were given, verbatim.")
    verdict: Literal["TRUE_POSITIVE", "FALSE_POSITIVE"] = Field(description=
        "TRUE_POSITIVE = the weakness is real and reachable. FALSE_POSITIVE = you read the code "
        "and it does not hold; name the control or fact that refutes it in `reason`. There is no "
        "third answer: decide from the evidence you reached, and let `confidence` carry how sure "
        "you are.")

    @model_validator(mode="before")
    @classmethod
    def _unknown_verdict(cls, data: object) -> object:
        """A verdict that is neither answer reads as a TRUE_POSITIVE at confidence 0, so one bad item is held, never drops the batch."""
        if not isinstance(data, dict) or "finding_id" not in data:
            return data
        verdict = re.sub(r"[\s-]+", "_", str(data.get("verdict") or "").strip()).upper()
        if verdict in ("TRUE_POSITIVE", "FALSE_POSITIVE"):
            return {**data, "verdict": verdict}
        COUNTERS.bump("s6_verdict_unknown")
        return {**data, "verdict": "TRUE_POSITIVE", "confidence": 0}

    confidence: int = Field(ge=0, le=10, description=
        "0-10 on the evidence you actually saw. This is a hard gate for either verdict: an answer "
        "below the configured floor is held as unconfirmed, neither confirmed nor refuted, so do "
        "not deflate a verdict you reached, and do not inflate one you did not.")

    @field_validator("confidence", mode="before")
    @classmethod
    def _clamp_confidence(cls, v: object) -> object:
        """Clamp a model-emitted score into 0-10 instead of failing the whole batch; a "N/10" string (the prompt's own scale) reads as N, any other fraction still fails."""
        m = _OUT_OF_TEN.fullmatch(v) if isinstance(v, str) else None
        try:
            f = float(m.group(1) if m else v)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return v
        except OverflowError:
            # float(10**400) overflows where float("1e999") reads inf: same saturation, by sign
            f = math.inf if isinstance(v, int) and v > 0 else -math.inf
        if not math.isfinite(f):
            # int(inf) raises OverflowError the except misses, so 1e999 drops the batch; NaN floors
            score = 10 if f > 0 else 0
        else:
            score = min(10, max(0, int(f)))
        if score != f:
            # Invisible downstream (stderr prints the stored value), so the rewrite is counted here
            COUNTERS.bump("s6_confidence_clamped")
        return score
    reason: str = Field(description="Why, in one or two sentences. Required for every verdict.")
    cvss_vector: str = Field(default="", description=
        "A CVSS 3.1 base vector, e.g. 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'. Empty "
        "string if you cannot justify one — never invent metrics to fill it.")
    control_absence: bool = Field(default=False, description=
        "True when this finding describes a missing or absent control — a check, gate, limit or "
        "protection that is not there — rather than a value, privilege, or reachable state an "
        "attacker takes forward. 'No rate limiting on the login route' is an absent control "
        "(true); 'SQL injection returns the password hashes' hands the attacker data (false). "
        "When unsure, leave false.")
    channel: str = Field(default="main", description=
        "'posture' when the finding describes how the artifact is built or deployed — container, "
        "CI, or dependency hygiene — rather than a defect in the application's own code; "
        "otherwise 'main'. 'The container runs as root' is posture; 'the upload handler writes "
        "unsanitised filenames' is main. When unsure, leave 'main'.")

    @field_validator("control_absence", mode="before")
    @classmethod
    def _coerce_flag(cls, v: object) -> bool:
        """Coerce a model-emitted flag to bool, falling back to False rather than failing the batch."""
        return _coerce_bool(v)

    @field_validator("channel", mode="before")
    @classmethod
    def _coerce_channel(cls, v: object) -> str:
        """Return 'posture' only for exactly that stamp, and the 'main' default for anything else."""
        return "posture" if (isinstance(v, str)
                             and v.strip().lower() == "posture") else "main"

    same_control_as: str = Field(default="", description=
        "After the verdicts: the id of the other TRUE_POSITIVE finding that is one control with "
        "this one. Empty otherwise.")

    @field_validator("same_control_as", mode="before")
    @classmethod
    def _coerce_finding_id(cls, v: object) -> str:
        """Read anything but a string as no judgement, rather than failing the batch."""
        return v.strip() if isinstance(v, str) else ""

    # Harness-only, hidden from the model schema; verify_batch overwrites what the model sent
    replayed: SkipJsonSchema[bool] = False


class VerificationOutcomes(BaseModel):
    outcomes: list[VerificationOutcome] = Field(description=
        "ONE entry per FINDING you were given, each echoing that finding's own id. A finding you "
        "omit is recorded as unverified, which drops it — so judge every one, including the ones "
        "you are refuting.")


def _validate_direct(raw: str) -> VerificationOutcomes | None:
    try:
        return VerificationOutcomes.model_validate_json(raw)
    except ValueError:
        return None


def _validate_salvaged(raw: str) -> VerificationOutcomes | None:
    try:
        return VerificationOutcomes.model_validate(extract_json(raw))
    except ValueError:
        return None


def _validate_lone(raw: str) -> VerificationOutcomes | None:
    try:
        return VerificationOutcomes(outcomes=[VerificationOutcome.model_validate_json(raw)])
    except ValueError:
        return None


def parse_outcomes(raw: str) -> VerificationOutcomes | None:
    """Parse a reply into outcomes, tolerating JSON-in-prose and a bare single outcome."""
    for attempt in (_validate_direct, _validate_salvaged, _validate_lone):
        parsed = attempt(raw)
        if parsed is not None:
            return parsed
    stripped = (raw or "").strip()
    COUNTERS.bump("s6_outcome_truncated" if stripped and not stripped.endswith("}")
                  else "s6_outcome_malformed")
    return None


def split_batch_reply(raw: str, finding_ids: list[str]) -> dict[str, VerificationOutcome]:
    """Fan one batched reply out per finding, dropping ids we never asked about."""
    parsed = parse_outcomes(raw)
    if parsed is None:
        return {}
    wanted = set(finding_ids)
    by_id: dict[str, VerificationOutcome] = {}
    for outcome in parsed.outcomes:
        if outcome.finding_id not in wanted:
            COUNTERS.bump("s6_batch_finding_id_invented")
            continue
        by_id[outcome.finding_id] = outcome
    return by_id


# `reason` ships to the report, so batching.py's fN ids remap
_REASON_PROSE_ID_RX = re.compile(r"(?<![\w./$-])f\d+\b(?!\.\w)")


def remap_reason_ids(reason: str, display: dict[str, str]) -> str:
    """Rewrite each batch-local ``fN`` token in *reason* to *display*'s ``file:line``, leaving an unknown id as written."""
    if not reason:
        return reason
    return _REASON_PROSE_ID_RX.sub(
        lambda m: display.get(m.group(0), m.group(0)), reason)


def _corrections(f: Finding, max_line: int | None = None) -> dict:
    """Clamp *f*'s `line_end` to *max_line*, the file's EOF, since S5 checks only `line_start`."""
    fixed: dict = {}
    if max_line is not None and f.line_end > max_line:
        fixed["line_end"] = max_line
        COUNTERS.bump("s6_finding_line_end_clamped_eof")
    return fixed


def _trait_stamps(outcome: VerificationOutcome) -> dict:
    """The verifier's trait stamps, writing only non-default values so a missing stamp keeps the Finding's defaults."""
    stamped: dict = {}
    if outcome.control_absence:
        stamped["control_absence"] = True
    if outcome.channel == "posture":
        stamped["channel"] = "posture"
    return stamped


def _verdict_fields(outcome: VerificationOutcome) -> dict:
    """The verdict half of the update, with CVSS scored from the vector the verifier gave."""
    vector = outcome.cvss_vector.strip() or None
    score = cvss_score(vector) if vector else None
    if outcome.verdict == "TRUE_POSITIVE" and vector and score == 0.0:
        # A real weakness scored zero-impact must not rank last by that 0.0; ship it unscored
        COUNTERS.bump("s6_cvss_zero_impact_on_tp")
        vector, score = None, None
    return {
        "verdict": outcome.verdict,
        "verdict_confidence": outcome.confidence,
        "verdict_reason": outcome.reason,
        "cvss_vector": vector,
        "cvss_score": score,
        "cvss_rating": cvss_rating(score) if score is not None else None,
    }


def classify(outcome: VerificationOutcome, min_confidence: int) -> str:
    """The bucket this outcome routes to: its verdict, or UNCONFIRMED when its confidence is below the floor, whichever way it points."""
    return "UNCONFIRMED" if outcome.confidence < min_confidence else outcome.verdict


def apply_outcome(f: Finding, outcome: VerificationOutcome, *, stamps: bool = True,
                  max_line: int | None = None) -> Finding:
    """*f* carrying the verdict."""
    update = {**_verdict_fields(outcome), **_corrections(f, max_line)}
    if stamps:
        update.update(_trait_stamps(outcome))
    return f.model_copy(update=update)


def unverified(f: Finding, detail: str) -> Finding:
    """*f* left with no verdict, so a lost reply reads as undetermined rather than clean."""
    return f.model_copy(update={"verdict": None, "verdict_confidence": 0,
                                "verdict_reason": detail})
