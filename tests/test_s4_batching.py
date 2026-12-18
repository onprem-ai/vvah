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

"""S4 batching: a session never carries more distinct weakness classes than the cap."""
from __future__ import annotations

from vvaharness.models import InvestigationUnit
from vvaharness.pipeline.stages.s3.claims import unit_class
from vvaharness.pipeline.stages.s4.batching import plan_batches
from vvaharness.pipeline.stages.s4.prompts import lens_coverage


def _unit(uid: str, cwe: str, files: list[str], rank: int = 1) -> InvestigationUnit:
    return InvestigationUnit(id=uid, threat="t", surface="s", actor="remote_unauth", asset="a",
                             impact="high", likelihood="likely", file_ids=files,
                             cwes=[cwe] if cwe else [], risk_rank=rank)


def test_batch_never_exceeds_the_class_cap():
    cwes = ["CWE-89", "CWE-78", "CWE-79", "CWE-502", "CWE-22", "CWE-918"]
    units = [_unit(f"u{i}", c, ["a.py"], i) for i, c in enumerate(cwes)]

    batches = plan_batches(units, 4, max_classes=2)

    assert all(len({unit_class(u) for u in b}) <= 2 for b in batches)
    assert sorted(u.id for b in batches for u in b) == sorted(u.id for u in units)


def test_a_same_class_unit_joins_a_batch_before_a_file_sharing_unit_of_another_class():
    units = [_unit("a1", "CWE-89", ["a.py"], 1), _unit("b", "CWE-78", ["a.py"], 2),
             _unit("a2", "CWE-89", ["z.py"], 3)]

    batches = plan_batches(units, 2, max_classes=2)

    assert [[u.id for u in b] for b in batches] == [["a1", "a2"], ["b"]]


def test_units_with_no_class_each_count_as_a_class_of_their_own():
    units = [_unit(f"u{i}", "", ["a.py"], i) for i in range(4)]

    batches = plan_batches(units, 4, max_classes=2)

    assert [len(b) for b in batches] == [2, 2]


def test_without_a_cap_units_batch_on_file_overlap_alone():
    units = [_unit("a1", "CWE-89", ["a.py"], 1), _unit("b", "CWE-78", ["a.py"], 2),
             _unit("a2", "CWE-89", ["z.py"], 3)]

    batches = plan_batches(units, 2)

    assert [[u.id for u in b] for b in batches] == [["a1", "b"], ["a2"]]


def test_lens_coverage_counts_units_with_no_lens_and_lenses_the_session_cap_cut():
    alone = [_unit("u1", "CWE-89", ["a.py"]), _unit("u2", "CWE-9999", ["a.py"])]
    crowded = [_unit(f"v{i}", cwe, ["b.py"]) for i, cwe in
               enumerate(["CWE-89", "CWE-79", "CWE-918", "CWE-502", "CWE-798", "CWE-352"])]
    counts = lens_coverage([alone, crowded])
    assert counts["s4_units_without_lens"] == 1
    assert counts["s4_units_lens_cut_by_session_cap"] == 2
