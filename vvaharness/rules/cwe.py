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

"""CWE id normalisation, weakness-class equivalence, and the MITRE reference constants."""

from __future__ import annotations

import re

# MITRE reference data: the pinned releases, where setup fetches them, and the links reports emit.
CWE_VERSION = "4.20"
CAPEC_VERSION = "3.9"
#: The newest CWE release this code was checked against; bump it deliberately on each refresh.
LATEST_KNOWN_CWE_VERSION = "4.20"
CWE_HOME_URL = "https://cwe.mitre.org/"
CWE_ZIP_URL = f"https://cwe.mitre.org/data/xml/cwec_v{CWE_VERSION}.xml.zip"
CAPEC_ZIP_URL = f"https://capec.mitre.org/data/archive/capec_v{CAPEC_VERSION}.zip"
CWE_HELP_URL_TEMPLATE = "https://cwe.mitre.org/data/definitions/{number}.html"
CWE_TERMS_URL = "https://cwe.mitre.org/about/termsofuse.html"
CWE_XML_NS = "{http://cwe.mitre.org/cwe-7}"
CAPEC_XML_NS = "{http://capec.mitre.org/capec-3}"

# A CWE id has at most a few digits; a longer run names none, and int() of it can raise
_CWE_RE = re.compile(r"CWE[-_ ]?0*(\d{1,9})(?!\d)", re.IGNORECASE)
_BARE_ID = re.compile(r"\s*0*(\d{1,9})\s*")


def norm_cwe(value: object) -> str | None:
    """Canonical 'CWE-N' for 'cwe_089', 'CWE-0089' or '89'; None when *value* names no CWE."""
    text = str(value if value is not None else "")
    match = _CWE_RE.search(text) or _BARE_ID.fullmatch(text)
    return f"CWE-{int(match.group(1))}" if match and int(match.group(1)) else None


def norm_cwes(values: list[str]) -> list[str]:
    """Each value's canonical CWE id once, in order; a value that names no CWE is dropped."""
    return [c for c in dict.fromkeys(norm_cwe(v) for v in values) if c]


def tag_cwes(tags: list[str], main: object) -> list[str]:
    """The canonical CWE ids of *tags*, once each, without the *main* CWE itself."""
    own = norm_cwe(main)
    return [c for c in norm_cwes(tags) if c != own]


# Labels models give a specific injection or input bug when unsure; 20 vs 74 never fold together
VAGUE_LABEL_CWES: frozenset[str] = frozenset({"CWE-20", "CWE-74"})


def distinct_named_weaknesses(a: object, b: object) -> bool:
    """Both CWEs name a weakness, neither a vague label, of two families: one can tag the other."""
    ka, kb = weakness_key(a), weakness_key(b)
    return (ka is not None and kb is not None and ka != kb
            and not {norm_cwe(a), norm_cwe(b)} & VAGUE_LABEL_CWES)


#: Pairs of separate controls, unordered and by weakness family: each needs its own fix, so no
#: model judgement makes the two one finding
RULED_SEPARATE_PAIRS: frozenset[frozenset[str]] = frozenset(map(frozenset, (
    ("CWE-798", "CWE-256"), ("CWE-384", "CWE-1004"), ("CWE-384", "CWE-614"),
    ("CWE-384", "CWE-1275"), ("CWE-1336", "CWE-79"), ("CWE-306", "CWE-434"),
    ("CWE-306", "CWE-639"), ("CWE-1327", "CWE-306"), ("CWE-502", "CWE-306"),
    ("CWE-502", "CWE-319"))))


def ruled_separate(a: object, b: object) -> bool:
    """The two CWEs are a pair of RULED_SEPARATE_PAIRS: neither merges into the other or tags it."""
    ka, kb = weakness_key(a), weakness_key(b)
    return ka is not None and kb is not None and frozenset((ka, kb)) in RULED_SEPARATE_PAIRS


# One weakness per row (s4 fan-out, s5/s7 collapse, s5 re-anchor); the first id names a survivor
_WEAKNESS_CLUSTERS: tuple[tuple[str, ...], ...] = (
    # SQL injection, Data Query Logic neutralization, and the dedicated SQL-injection variant.
    ("CWE-89", "CWE-943", "CWE-564"),
    # OS Command Injection / Command Injection.
    ("CWE-78", "CWE-77"),
    # Path Traversal family.
    ("CWE-22", "CWE-23", "CWE-36"),
    # XSS family.
    ("CWE-79", "CWE-80"),
    # Missing Authorization / Improper Access Control family.
    ("CWE-862", "CWE-285", "CWE-284"),
)
# Disjoint clusters make key equality an equivalence, so a dedup pass may test the group root alone.
_WEAKNESS_KEY: dict[str, str] = {c: cluster[0] for cluster in _WEAKNESS_CLUSTERS for c in cluster}


def weakness_key(value: object) -> str | None:
    """norm_cwe(*value*) with cluster siblings folded onto one id; None when unparseable."""
    cwe = norm_cwe(value)
    return _WEAKNESS_KEY.get(cwe, cwe) if cwe else None


def same_weakness(cwe_a: object, cwe_b: object) -> bool:
    """True when *cwe_a* and *cwe_b* name the same underlying weakness."""
    # An input that fails to normalise returns False: "cannot tell" is never evidence of a match.
    a = norm_cwe(cwe_a)
    b = norm_cwe(cwe_b)
    if not a or not b:
        return False
    if a == b:
        return True
    a_generic = a in VAGUE_LABEL_CWES
    b_generic = b in VAGUE_LABEL_CWES
    if a_generic != b_generic:
        return True
    if a_generic and b_generic:
        return False
    return weakness_key(a) == weakness_key(b)


__all__ = [
    "CAPEC_VERSION",
    "CAPEC_XML_NS",
    "CAPEC_ZIP_URL",
    "CWE_HELP_URL_TEMPLATE",
    "CWE_HOME_URL",
    "CWE_TERMS_URL",
    "CWE_VERSION",
    "CWE_XML_NS",
    "CWE_ZIP_URL",
    "LATEST_KNOWN_CWE_VERSION",
    "RULED_SEPARATE_PAIRS",
    "VAGUE_LABEL_CWES",
    "distinct_named_weaknesses",
    "norm_cwe",
    "norm_cwes",
    "ruled_separate",
    "same_weakness",
    "tag_cwes",
    "weakness_key",
]
