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

"""The seven site categories, each rule family's category, and the CWE-to-category resolver."""
from __future__ import annotations

from dataclasses import dataclass
from functools import cache

from vvaharness.codegraph.security.ruleset import (
    DATAFLOW_FAMILIES,
    cwe_family_index,
    load_families,
)
from vvaharness.rules.cwe import norm_cwe, weakness_key

SOURCE = "source"
INJECTION_SINK = "injection-sink"
MISSING_CONTROL = "missing-control"
INSECURE_SETTING = "insecure-setting"
SECRET = "secret"  # noqa: S105  # a site category, not a credential
WEAK_CRYPTO = "weak-crypto"
DATA_EXPOSURE = "data-exposure"
OTHER_WEAKNESS = "other-weakness"



@dataclass(frozen=True)
class SiteCategory:
    """One kind of site, with the question an agent answers about it and where a finding goes."""

    name: str
    title: str
    question: str
    report_at: str
    triage: str
    verify: str
    reach: bool = False


CATEGORIES: tuple[SiteCategory, ...] = (
    SiteCategory(
        SOURCE, "UNTRUSTED INPUTS", "What can untrusted input reach?",
        "not a finding; it is where a path starts",
        "trace what each input reaches; the input itself is not a threat.",
        "", reach=True),
    SiteCategory(
        INJECTION_SINK, "INJECTION SINKS",
        "Does untrusted input reach it without a working defence?", "the sink line",
        "each site is a candidate threat of its CWE; emit it when untrusted input can reach the "
        "call, and leave it out only when the argument is constant or bound as a parameter.",
        "TRUE_POSITIVE needs untrusted input reaching this call by a real path, with no defence "
        "(parameter binding, allow-list, encoding) covering every route in.",
        reach=True),
    SiteCategory(
        MISSING_CONTROL, "MISSING CONTROLS", "Is the control truly absent on this route?",
        "the handler or route line",
        "each site is a candidate threat of its CWE at that route; emit it unless the code shows "
        "the control is supplied centrally (middleware, decorator, base class, framework default).",
        "There is no dangerous call or taint path to find. TRUE_POSITIVE when the actor the "
        "control stops can reach this route and no decorator, middleware, base class, proxy "
        "setting or framework default supplies the control on this path. Refute only by naming "
        "where the control is applied."),
    SiteCategory(
        INSECURE_SETTING, "INSECURE SETTINGS",
        "Is the setting effective in the deployed configuration?", "the setting line",
        "each site is a candidate threat of its CWE; emit it unless a production profile or "
        "environment override visibly replaces the value.",
        "No source-to-sink path applies. TRUE_POSITIVE when this value is the one the application "
        "runs with, not replaced by a production settings module, environment variable or "
        "deployment file. Refute only by naming the override."),
    SiteCategory(
        SECRET, "SECRETS", "Is it a real credential, and what does it unlock?", "the literal",
        "each site is a candidate threat of its CWE; emit it unless the value is plainly a "
        "placeholder or test fixture.",
        "No caller or taint path is needed: a committed credential is exposed to everyone who "
        "can read the source. TRUE_POSITIVE when the value is a real secret (not a placeholder, "
        "empty string or test fixture) that signs, encrypts or authenticates something; name "
        "what it unlocks."),
    SiteCategory(
        WEAK_CRYPTO, "WEAK CRYPTO AND CREDENTIAL STORAGE", "Is it used for a security purpose?",
        "the call",
        "each site is a candidate threat of its CWE; emit it when the value protects a password, "
        "token, session, signature or key.",
        "No untrusted input needs to reach it. TRUE_POSITIVE when the weak algorithm, generator "
        "or storage protects a password, token, session id, signature or key. Refute only when "
        "its use is plainly not a security one (a cache key, a checksum, jitter)."),
    SiteCategory(
        DATA_EXPOSURE, "DATA EXPOSURE",
        "Does sensitive internal data reach the caller, a log or the page?",
        "the output line",
        "each site is a candidate threat of its CWE; emit it when the output can carry exception "
        "detail, secrets, personal data, or a whole record with fields the caller should not see.",
        "TRUE_POSITIVE when exception text, a stack, a secret or personal data reaches a response, "
        "log or page at this line with no filtering in between. For a serialized record, name a "
        "field the caller should not see."),
    SiteCategory(
        OTHER_WEAKNESS, "OTHER WEAKNESSES", "Does the weakness its CWE names hold here?",
        "the line that carries the weakness",
        "each site is a candidate threat of its CWE; emit it when the code at that line shows it.",
        "TRUE_POSITIVE when the code at this line shows the weakness its CWE names and an attacker "
        "or a real operating condition can trigger it. Judge it on what that CWE describes, not on "
        "tainted input reaching a call unless the CWE is about input."),
)

_BY_NAME = {c.name: c for c in CATEGORIES}

#: The secondary graph label each sink category adds beside ``SecuritySink``
GRAPH_LABELS: dict[str, str] = {
    INJECTION_SINK: "InjectionSink", MISSING_CONTROL: "MissingControl",
    INSECURE_SETTING: "InsecureSetting", SECRET: "Secret", WEAK_CRYPTO: "WeakCrypto",
    DATA_EXPOSURE: "DataExposure",
}

CATEGORY_OF_FAMILY: dict[str, str] = {n: f.category for n, f in load_families().items()}

_CWE_CATEGORY: dict[str, str] = {
    **dict.fromkeys(("CWE-73", "CWE-707"), INJECTION_SINK),
    **dict.fromkeys(("CWE-284", "CWE-613", "CWE-620", "CWE-770", "CWE-799", "CWE-915"),
                    MISSING_CONTROL),
    **dict.fromkeys(("CWE-311", "CWE-1188", "CWE-1275", "CWE-1327"), INSECURE_SETTING),
    "CWE-547": SECRET,
    **dict.fromkeys(("CWE-312", "CWE-328"), WEAK_CRYPTO),
    "CWE-200": DATA_EXPOSURE,
}


def site_category(name: str) -> SiteCategory:
    """The category called *name*, or the injection-sink category for an unknown name."""
    return _BY_NAME.get(name, _BY_NAME[INJECTION_SINK])


def category_of(family: str) -> str:
    """The category a rule family's sites belong to; injection-sink when *family* is unknown."""
    return CATEGORY_OF_FAMILY.get(family, INJECTION_SINK)


def _direct(cwe: str) -> str:
    """The category *cwe* names on its own, through a rule's family or the table above, else ''."""
    family = cwe_family_index().get(cwe)
    return category_of(family) if family else _CWE_CATEGORY.get(cwe, "")


@cache
def category_for_cwe(cwe: str | None) -> str:
    """*cwe*'s own category, else its nearest MITRE ancestor's, else its Pillar's, else other."""
    from vvaharness.orchestrator.store.cwe_relationships import ancestor_levels, pillars_of
    norm = norm_cwe(cwe) if cwe else None
    if not norm:
        return OTHER_WEAKNESS
    for level in [[norm], *ancestor_levels(norm), pillars_of(norm)]:
        found = next((c for c in map(_direct, level) if c), "")
        if found:
            return found
    return OTHER_WEAKNESS


@cache
def weakness_class(cwe: str | None) -> str:
    """The class of *cwe*: the rule family of its weakness, else the weakness key, else ''."""
    norm = norm_cwe(cwe) if cwe else None
    if not norm:
        return ""
    key = weakness_key(norm) or norm
    families = cwe_family_index()
    return families.get(key) or families.get(norm) or key


def carries_flow(family: str) -> bool:
    """Whether this family asks source-reaches-sink: injection, or output fed by input."""
    return family in DATAFLOW_FAMILIES


def category_order(name: str) -> int:
    """*name*'s position in CATEGORIES, so groups render in the table's order."""
    return next((i for i, c in enumerate(CATEGORIES) if c.name == name), len(CATEGORIES))


__all__ = [
    "CATEGORIES", "CATEGORY_OF_FAMILY", "DATA_EXPOSURE", "GRAPH_LABELS", "INJECTION_SINK",
    "INSECURE_SETTING", "MISSING_CONTROL", "OTHER_WEAKNESS", "SECRET", "SOURCE", "WEAK_CRYPTO",
    "SiteCategory",
    "carries_flow", "category_for_cwe", "category_of", "category_order", "site_category",
    "weakness_class",
]
