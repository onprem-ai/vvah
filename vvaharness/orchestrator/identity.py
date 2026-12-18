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
"""One finding identity, `finding_key` plus `weakness_group`, and the parts every other key is built from."""
from __future__ import annotations

import re
import unicodedata
from typing import TYPE_CHECKING, NamedTuple

from vvaharness.rules.cwe import norm_cwe, weakness_key

if TYPE_CHECKING:
    from vvaharness.models.scan.threat import Threat

_NO_CWE_GROUP = "\x00nocwe"
_SITE_KEY = re.compile(r"(.+?):(\d+):(.+)")


class FindingIdentity(NamedTuple):
    """Who a finding is across scans: the store row key and the SARIF/store weakness group."""

    key: str
    group: str


def weakness_group(cwe: str | None) -> str:
    """The second half of a finding's identity: its weakness class, cluster siblings folded together."""
    return weakness_key(cwe) or norm_cwe(cwe) or _NO_CWE_GROUP


def finding_key(site_key: str, file: str, line: int, cwe: str | None, vuln_class: str) -> str:
    """*site_key*, or `file:line:weakness` for a finding no stage keyed (an S6 discovery)."""
    return site_key or f"{file}:{line}:{weakness_key(cwe) or vuln_class}"


def threat_key(cwe: str | None, stride_type: str, actor: str) -> str:
    """A threat's cross-scan identity: weakness_group(cwe)+stride_type+actor, the only fields S2 never free-texts."""
    return f"{weakness_group(cwe)}:{stride_type}:{actor}"


def split_site_key(site_key: str) -> tuple[str, int, str] | None:
    """`(file, line, function)` of a `file:line:function` site key, else None."""
    m = _SITE_KEY.fullmatch(site_key)
    return (m[1], int(m[2]), m[3]) if m else None


def anchor_of(site_key: str) -> str:
    """`file:function` of a `file:line:function` site key, else "": the part of a site that survives a line shift."""
    parts = split_site_key(site_key)
    return f"{parts[0]}:{parts[2]}" if parts else ""


def threat_identity(t: Threat) -> str:
    """A threat's identity across scans: its `threat_key` plus the anchor of its site."""
    return f"{threat_key(t.cwe, t.stride_type, t.actor)}@{anchor_of(t.site_key)}"


def _line_of(f: object) -> int:
    """The finding's anchor line: `line_start` on a Finding, `line` on a DroppedFinding."""
    line = getattr(f, "line_start", None)
    return int(line if line is not None else getattr(f, "line", 0) or 0)


def weakness_label(f: object) -> str:
    """The class a finding is filed under: its CWE when it has one, else its vuln_class value."""
    vuln_class = getattr(f, "vuln_class", "")
    return getattr(f, "cwe", None) or getattr(vuln_class, "value", vuln_class) or ""


def identity_of(f: object) -> FindingIdentity:
    """*f*'s cross-scan identity, for a Finding or a DroppedFinding alike."""
    vuln_class = getattr(f, "vuln_class", "")
    cwe = getattr(f, "cwe", None)
    key = finding_key(getattr(f, "site_key", "") or "", getattr(f, "file", ""), _line_of(f), cwe,
                      getattr(vuln_class, "value", vuln_class) or "")
    return FindingIdentity(key, weakness_group(cwe))


def repo_relative(repo_root: str, raw: str) -> str:
    """Fold *raw* to a repo-relative POSIX path in NFC, so one file never yields two ids."""
    text = unicodedata.normalize("NFC", (raw or "").replace("\\", "/")).strip()
    root = unicodedata.normalize("NFC", (repo_root or "").replace("\\", "/")).rstrip("/")
    if root and text.startswith(f"{root}/"):
        text = text[len(root) + 1:]
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


__all__ = ["FindingIdentity", "anchor_of", "finding_key", "identity_of", "repo_relative", "threat_identity",
           "threat_key", "weakness_group", "weakness_label"]
