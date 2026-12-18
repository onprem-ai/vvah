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

"""CWE id -> canonical MITRE name and the one label/link format every report surface uses."""
from __future__ import annotations

from vvaharness.report.cwe_names import CWE_NAMES
from vvaharness.rules.cwe import CWE_HELP_URL_TEMPLATE, norm_cwe, tag_cwes


def cwe_name(cwe_id: str | None) -> str:
    """Return the MITRE name for any spelling of a CWE id, or '' if unknown/None."""
    norm = norm_cwe(cwe_id)
    return CWE_NAMES.get(norm, "") if norm else ""


# VulnClass -> CWE fallback, so cwe_for resolves deterministically, not from an LLM-emitted CWE
VULNCLASS_CWE: dict[str, str] = {
    "use-after-free":         "CWE-416",
    "heap-overflow":          "CWE-122",
    "stack-overflow":         "CWE-121",
    "format-string":          "CWE-134",
    "integer-overflow":       "CWE-190",
    "type-confusion":         "CWE-843",
    "race-condition":         "CWE-362",
    "injection":              "CWE-74",     # generic injection parent
    "unsafe-deserialization": "CWE-502",
    "logic-flaw":             "CWE-841",
    "info-leak":              "CWE-200",
    "other":                  "",           # unresolved → no CWE
}


def cwe_for(cwe_id: str | None, vuln_class) -> str | None:
    """The canonical 'CWE-N' for `cwe_id`, else the VulnClass fallback, else None."""
    norm = norm_cwe(cwe_id)
    if norm:
        return norm
    key = getattr(vuln_class, "value", None) or str(vuln_class or "")
    return VULNCLASS_CWE.get(key, "") or None


def also_cwe_line(tags: list[str], main: str | None) -> str:
    """The ``**Also CWE:**`` line of a finding that holds other CWEs of one control, else ""."""
    other = tag_cwes(tags, main)
    return f"**Also CWE:** {', '.join(other)}" if other else ""


def cwe_label(cwe_id: str | None) -> str:
    """'CWE-862: Missing Authorization', or just 'CWE-862' when MITRE has no name for it."""
    norm = norm_cwe(cwe_id)
    if not norm:
        return ""
    name = CWE_NAMES.get(norm, "")
    return f"{norm}: {name}" if name else norm


def cwe_help_uri(cwe_id: str | None) -> str:
    """MITRE's definition page for *cwe_id*, or '' when it names no CWE."""
    norm = norm_cwe(cwe_id)
    return CWE_HELP_URL_TEMPLATE.format(number=norm.removeprefix("CWE-")) if norm else ""
