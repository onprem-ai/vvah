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

"""The never-merge list: a ruled pair of separate controls stays two findings through S7."""

import pytest

from vvaharness.models import ContextPackage, Finding, VulnClass
from vvaharness.pipeline.stages import s7_dedup
from vvaharness.rules.cwe import RULED_SEPARATE_PAIRS, ruled_separate
from vvaharness.util.counters import COUNTERS

_CTX = ContextPackage(repo_root="/r", language="python")


def _cfg():
    from types import SimpleNamespace
    return SimpleNamespace(step7_dedup=SimpleNamespace())


def _verified(cwe: str, **fields) -> Finding:
    """A verified true positive on line 13 of users.xml."""
    f = Finding(chunk_id="c", file="users.xml", line_start=13, line_end=13,
                vuln_class=VulnClass.OTHER, title="t", description="d", code_snippet="x", cwe=cwe)
    f.verdict = "TRUE_POSITIVE"
    for name, value in fields.items():
        setattr(f, name, value)
    return f


@pytest.mark.parametrize("a, b, expected", [
    ("CWE-798", "CWE-256", True), ("cwe-256", "798", True), ("CWE-79", "CWE-1336", True),
    # By weakness family: CWE-80 is in the XSS family of the ruled CWE-79
    ("CWE-80", "CWE-1336", True),
    ("CWE-1004", "CWE-614", False), ("CWE-798", "CWE-522", False), ("CWE-798", "CWE-798", False),
    ("CWE-798", None, False), ("not a cwe", "CWE-256", False),
])
def test_ruled_separate_is_unordered_normalised_and_by_family(a, b, expected):
    assert ruled_separate(a, b) is expected
    assert ruled_separate(b, a) is expected


def test_the_product_list_is_the_list_the_s7_tests_pin():
    from test_s7_dedup import _RULED_ALIAS, _RULED_SEPARATE
    assert {frozenset(p) for p in _RULED_SEPARATE} == RULED_SEPARATE_PAIRS
    assert not any(ruled_separate(a, b) for a, b in _RULED_ALIAS)


@pytest.mark.parametrize("main, other", sorted(tuple(sorted(p)) for p in RULED_SEPARATE_PAIRS))
@pytest.mark.parametrize("alias", [False, True], ids=["same-control", "alias-copy"])
def test_a_stored_judgement_on_a_ruled_pair_merges_nothing(main, other, alias):
    """A judgement stored before the pair joined RULED_SEPARATE_PAIRS, as a resume or a fork replays it, is checked again."""
    second = _verified(other, same_control_as=main, alias_of=main if alias else "")
    kept, rows = s7_dedup.run([_verified(main), second], _cfg(), ctx=_CTX)
    assert ([(f.cwe, f.tags) for f in kept], rows) == ([(main, []), (other, [])], [])
    assert COUNTERS.get("s7_same_control_ruled_separate") == 1


@pytest.mark.parametrize("survivor_score", [9.0, 1.0], ids=["ruled-pair-ends", "ruled-pair-middle"])
def test_a_chain_of_judgements_does_not_join_a_ruled_pair(survivor_score):
    """256 names 522 and 522 names 798: whichever survives, 798 and 256 never share a finding."""
    plaintext = _verified("CWE-256", cvss_score=survivor_score, same_control_as="CWE-522")
    exposed = _verified("CWE-522", cvss_score=5.0, same_control_as="CWE-798")
    hardcoded = _verified("CWE-798", cvss_score=2.0)
    kept, rows = s7_dedup.run([plaintext, exposed, hardcoded], _cfg(), ctx=_CTX)
    for f in kept:
        held = {f.cwe, *f.tags}
        assert not {"CWE-256", "CWE-798"} <= held, (f.cwe, f.tags)
    assert len(kept) == 2 and len(rows) == 1
    assert COUNTERS.get("s7_same_control_ruled_separate") == 1


def test_a_chain_without_a_ruled_pair_still_merges_as_one_group():
    """The guard refuses ruled pairs only: three cookie flags judged as a chain stay one finding."""
    findings = [_verified("CWE-1004", cvss_score=6.0, same_control_as="CWE-614"),
                _verified("CWE-614", same_control_as="CWE-1275"), _verified("CWE-1275")]
    kept, rows = s7_dedup.run(findings, _cfg(), ctx=_CTX)
    assert [(f.cwe, f.tags) for f in kept] == [("CWE-1004", ["CWE-614", "CWE-1275"])]
    assert len(rows) == 2 and COUNTERS.get("s7_same_control_ruled_separate") == 0
