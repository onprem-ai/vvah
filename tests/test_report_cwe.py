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

"""``report.cwe``: the CWE id -> MITRE name lookup (generated from mitre.db) and the one
label/link format the Markdown report, SARIF and the remediation render all share."""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

import pytest

from vvaharness.report.cwe import CWE_NAMES, cwe_for, cwe_help_uri, cwe_label, cwe_name


@pytest.mark.parametrize("cwe_id,name", [
    ("CWE-88", ("Improper Neutralization of Argument Delimiters in a Command "
               "('Argument Injection')")),
    ("CWE-256", "Plaintext Storage of a Password"),
    ("CWE-1004", "Sensitive Cookie Without 'HttpOnly' Flag"),
    ("CWE-89", ("Improper Neutralization of Special Elements used in an SQL Command "
               "('SQL Injection')")),
])
def test_names_are_mitres_own_verbatim(cwe_id, name):
    assert cwe_name(cwe_id) == name
    assert cwe_label(cwe_id) == f"{cwe_id}: {name}"


@pytest.mark.parametrize("spelling", ["cwe_089", "CWE-0089", "89", " cwe-89 "])
def test_every_spelling_resolves_to_one_id_label_and_link(spelling):
    assert cwe_for(spelling, None) == "CWE-89"
    assert cwe_label(spelling) == cwe_label("CWE-89")
    assert cwe_help_uri(spelling) == "https://cwe.mitre.org/data/definitions/89.html"


def test_an_unnamed_or_unparseable_id_falls_back_to_the_bare_shape():
    assert cwe_label("CWE-9999") == "CWE-9999"
    assert cwe_label("not a cwe") == "" and cwe_help_uri(None) == ""


def test_deprecated_weaknesses_carry_no_name():
    assert not any(n.startswith("DEPRECATED") for n in CWE_NAMES.values())


def _module_imports(module: str) -> set[str]:
    """Top-level modules *module* imports at import time."""
    path = Path(sys.modules[module].__file__)
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {n.module if isinstance(n, ast.ImportFrom) else n.names[0].name
            for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))}


def test_report_cwe_stays_a_leaf_the_contracts_can_import():
    import vvaharness.report.cwe_names
    import vvaharness.rules.cwe  # noqa: F401
    allowed = {"__future__", "re", "vvaharness.report.cwe_names", "vvaharness.rules.cwe"}
    for module in ("vvaharness.report.cwe", "vvaharness.report.cwe_names", "vvaharness.rules.cwe"):
        assert _module_imports(module) <= allowed, module


#: MITRE categories, not weaknesses, that the remediation deny lists name on purpose.
_DENY_LIST_CATEGORIES = frozenset({"CWE-310", "CWE-840"})


def test_every_hardcoded_cwe_id_is_a_current_mitre_weakness():
    """Every CWE id the code tables, rule files, skill cards and shipped inputs hold is in
    ``CWE_NAMES``, which holds only non-deprecated MITRE weaknesses, so a deprecated id,
    a category or a typo fails here with no reference DB."""
    from vvaharness.exploit_verification.classify._tables import _CWE
    from vvaharness.exploit_verification.verify.oracle import _CORROBORATE_CWE
    from vvaharness.plugins.semgrep.findings import _CWE_TO_CLASS
    from vvaharness.rules.cwe import norm_cwe
    from vvaharness.skills import skill_cards

    root = Path(__file__).resolve().parents[1]
    package = root / "vvaharness"
    texts = [(r'"(CWE-\d+)"', p) for p in package.rglob("*.py")]
    texts += [(r"(CWE-\d+)", p) for glob in ("*.yaml", "*.yml") for p in package.rglob(glob)]
    ids = {c for pattern, p in texts for c in re.findall(pattern, p.read_text(encoding="utf-8"))}
    ids |= {c for card in skill_cards().values() for c in card.cwes}
    bare = (*_CWE, *_CWE_TO_CLASS, *(c for group in _CORROBORATE_CWE.values() for c in group))
    ids |= {norm_cwe(c) for c in bare}
    inputs = {c for p in (root / "inputs").glob("*.yaml*")
              for c in re.findall(r"CWE-\d+", p.read_text(encoding="utf-8"))}
    stale = sorted(str(c) for c in ids | (inputs - _DENY_LIST_CATEGORIES) if c not in CWE_NAMES)
    assert not stale, f"hardcoded CWE ids that are not current MITRE weaknesses: {stale}"
