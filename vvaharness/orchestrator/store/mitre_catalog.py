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
"""Download MITRE's pinned CWE and CAPEC XML releases and extract the reference-DB rows from them."""
from __future__ import annotations

import io
import os
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path

from vvaharness.rules.cwe import CAPEC_VERSION, CWE_VERSION
from vvaharness.rules.cwe import CAPEC_XML_NS as _CAPEC_NS
from vvaharness.rules.cwe import CAPEC_ZIP_URL as CAPEC_URL
from vvaharness.rules.cwe import CWE_XML_NS as _CWE_NS
from vvaharness.rules.cwe import CWE_ZIP_URL as CWE_URL

CWE_ZIP_ENV = "VVAH_MITRE_CWE_ZIP"
CAPEC_ZIP_ENV = "VVAH_MITRE_CAPEC_ZIP"

_RESEARCH_VIEW = "1000"
_DOMAINS_VIEW = "3000"
_MECHANISMS_VIEW = "1000"
_TIMEOUT_S = 120


def _archive(url: str, env: str) -> bytes:
    """The zip bytes for *url*, read from the file *env* names when it is set."""
    local = os.environ.get(env, "")
    if local:
        return Path(local).read_bytes()
    with urllib.request.urlopen(url, timeout=_TIMEOUT_S) as resp:
        return resp.read()


def _xml(blob: bytes) -> ET.Element:
    """The root of the one XML document inside MITRE's zip *blob*."""
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        members = [n for n in zf.namelist() if n.endswith(".xml")]
        if len(members) != 1:
            raise zipfile.BadZipFile(f"expected one XML document in the MITRE archive, found {len(members)}")
        try:
            data = zf.read(members[0])
        except zlib.error as exc:
            raise zipfile.BadZipFile(f"damaged data in the MITRE archive: {exc}") from exc
    return ET.fromstring(data)


def download() -> tuple[ET.Element, ET.Element]:
    """The parsed CWE and CAPEC catalogs at the pinned releases."""
    return _xml(_archive(CWE_URL, CWE_ZIP_ENV)), _xml(_archive(CAPEC_URL, CAPEC_ZIP_ENV))


def _text(el: ET.Element | None) -> str:
    """Every text node under *el*, whitespace-flattened, since MITRE nests prose in xhtml:p."""
    if el is None:
        return ""
    return " ".join(" ".join(el.itertext()).split())


def _mitigations(weakness: ET.Element) -> str:
    """MITRE's potential-mitigation descriptions for *weakness*, blank-line separated."""
    pm = weakness.find(f"{_CWE_NS}Potential_Mitigations")
    if pm is None:
        return ""
    texts = [_text(m.find(f"{_CWE_NS}Description")) for m in pm.findall(f"{_CWE_NS}Mitigation")]
    return "\n\n".join(t for t in texts if t)


def _usage(weakness: ET.Element) -> str:
    """MITRE's Mapping_Notes usage for *weakness*, or "" when it records none."""
    usage = weakness.find(f"{_CWE_NS}Mapping_Notes/{_CWE_NS}Usage")
    return (usage.text or "").strip() if usage is not None else ""


def weaknesses(cwe: ET.Element) -> list[tuple[str, ...]]:
    """One cwe_weaknesses row per weakness, sorted by numeric id."""
    rows = [(f"CWE-{w.get('ID')}", w.get("Name") or "", _text(w.find(f"{_CWE_NS}Description")),
             _mitigations(w), w.get("Abstraction") or "", w.get("Status") or "", _usage(w))
            for w in cwe.iter(f"{_CWE_NS}Weakness")]
    return sorted(rows, key=lambda r: int(r[0].removeprefix("CWE-")))


def relationships(cwe: ET.Element) -> list[tuple[str, str, str]]:
    """Every (cwe, related cwe, nature) triple, with ChildOf taken from the research view only."""
    rows = {(f"CWE-{w.get('ID')}", f"CWE-{rel.get('CWE_ID')}", rel.get("Nature") or "")
            for w in cwe.iter(f"{_CWE_NS}Weakness")
            for rel in w.findall(f".//{_CWE_NS}Related_Weaknesses/{_CWE_NS}Related_Weakness")
            if rel.get("Nature") != "ChildOf" or rel.get("View_ID") == _RESEARCH_VIEW}
    return sorted(rows)


def cwe_capec(cwe: ET.Element) -> list[tuple[str, str]]:
    """Every (cwe, capec) pair a weakness cites in its Related_Attack_Patterns."""
    rows = {(f"CWE-{w.get('ID')}", f"CAPEC-{ref.get('CAPEC_ID')}")
            for w in cwe.iter(f"{_CWE_NS}Weakness")
            for ref in w.findall(f"{_CWE_NS}Related_Attack_Patterns/{_CWE_NS}Related_Attack_Pattern")}
    return sorted(rows)


def _execution_flow(pattern: ET.Element) -> str:
    """The pattern's attack steps, one ``phase: description`` per line."""
    lines = []
    for step in pattern.findall(f"{_CAPEC_NS}Execution_Flow/{_CAPEC_NS}Attack_Step"):
        phase = _text(step.find(f"{_CAPEC_NS}Phase"))
        desc = _text(step.find(f"{_CAPEC_NS}Description"))
        if phase or desc:
            lines.append(f"{phase}: {desc}" if phase else desc)
    return "\n".join(lines)


def _prerequisites(pattern: ET.Element) -> str:
    """The pattern's prerequisites, one per line."""
    found = (_text(p) for p in pattern.findall(f"{_CAPEC_NS}Prerequisites/{_CAPEC_NS}Prerequisite"))
    return "\n".join(t for t in found if t)


def _view_categories(capec: ET.Element, view_id: str) -> dict[str, str]:
    """``{category id: name}`` for the categories *view_id* lists as members."""
    view = next((v for v in capec.iter(f"{_CAPEC_NS}View") if v.get("ID") == view_id), None)
    ids = {m.get("CAPEC_ID") for m in view.iter(f"{_CAPEC_NS}Has_Member")} if view is not None else set()
    return {c.get("ID"): c.get("Name") or "" for c in capec.iter(f"{_CAPEC_NS}Category")
            if c.get("ID") in ids}


def _memberships(capec: ET.Element, categories: dict[str, str]) -> dict[str, set[str]]:
    """``{pattern id: category names}`` for the patterns each of *categories* lists directly."""
    found: dict[str, set[str]] = {}
    for c in capec.iter(f"{_CAPEC_NS}Category"):
        if c.get("ID") in categories:
            for m in c.iter(f"{_CAPEC_NS}Has_Member"):
                found.setdefault(m.get("CAPEC_ID"), set()).add(categories[c.get("ID")])
    return found


def _parents(capec: ET.Element) -> dict[str, list[str]]:
    """``{pattern id: ChildOf parent ids}`` across the catalog."""
    return {p.get("ID"): [r.get("CAPEC_ID") for r in p.findall(
                f"{_CAPEC_NS}Related_Attack_Patterns/{_CAPEC_NS}Related_Attack_Pattern")
                if r.get("Nature") == "ChildOf"]
            for p in capec.iter(f"{_CAPEC_NS}Attack_Pattern")}


def _nearest(pattern_id: str, members: dict[str, set[str]], parents: dict[str, list[str]]) -> str:
    """The categories listing *pattern_id* or its nearest ChildOf ancestors, `;`-joined."""
    frontier, seen = [pattern_id], {pattern_id}
    while frontier:
        hit = set().union(*(members.get(i, set()) for i in frontier))
        if hit:
            return ";".join(sorted(hit))
        frontier = [q for i in frontier for q in parents.get(i, []) if q not in seen]
        seen.update(frontier)
    return ""


def attack_patterns(capec: ET.Element, wanted: set[str]) -> list[tuple[str, ...]]:
    """One capec_attack_patterns row per pattern in *wanted*, sorted by numeric id."""
    domains = _memberships(capec, _view_categories(capec, _DOMAINS_VIEW))
    mechanisms = _memberships(capec, _view_categories(capec, _MECHANISMS_VIEW))
    parents = _parents(capec)
    rows = [(f"CAPEC-{p.get('ID')}", p.get("Name") or "", _text(p.find(f"{_CAPEC_NS}Description")),
             _prerequisites(p), _execution_flow(p), p.get("Abstraction") or "", p.get("Status") or "",
             _nearest(p.get("ID"), domains, parents), _nearest(p.get("ID"), mechanisms, parents))
            for p in capec.iter(f"{_CAPEC_NS}Attack_Pattern") if f"CAPEC-{p.get('ID')}" in wanted]
    return sorted(rows, key=lambda r: int(r[0].removeprefix("CAPEC-")))


def versions(cwe: ET.Element, capec: ET.Element) -> list[tuple[str, str]]:
    """``(meta key, value)`` rows recording each catalog's release and date."""
    return [(f"{name}_{field.lower()}", root.get(field) or "")
            for name, root in (("capec", capec), ("cwe", cwe)) for field in ("Date", "Version")]


__all__ = ["CAPEC_URL", "CAPEC_VERSION", "CAPEC_ZIP_ENV", "CWE_URL", "CWE_VERSION", "CWE_ZIP_ENV",
           "attack_patterns", "cwe_capec", "download", "relationships", "versions", "weaknesses"]
