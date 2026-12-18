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

"""The S3->S4 unit filter. It must record a reason for
every skip -- no silent drop."""
from __future__ import annotations

from vvaharness.diffscan.filter import in_scope, split_units
from vvaharness.models import EntryPoint, InvestigationUnit, Sink


def _unit(uid: str, files: list[str] | None = None, sinks: list[Sink] | None = None,
         entry_points: list[EntryPoint] | None = None) -> InvestigationUnit:
    return InvestigationUnit(
        id=uid, threat="t", surface="s", actor="external", asset="a",
        impact="low", likelihood="low", files=files or [],
        sinks=sinks or [], entry_points=entry_points or [],
    )


def test_in_scope_true_when_a_file_is_in_scope():
    unit = _unit("u1", files=["a.py", "b.py"])
    assert in_scope(unit, {"b.py"}) is True


def test_in_scope_false_when_nothing_matches():
    unit = _unit("u1", files=["a.py"])
    assert in_scope(unit, {"b.py"}) is False


def test_in_scope_true_via_sink_file_even_when_unit_files_differ():
    sink = Sink(file="sink.py", line=5, function="system")
    unit = _unit("u1", files=["a.py"], sinks=[sink])
    assert in_scope(unit, {"sink.py"}) is True


def test_in_scope_true_via_entry_point_file():
    ep = EntryPoint(file="routes.py", function="handler", kind="network")
    unit = _unit("u1", files=["a.py"], entry_points=[ep])
    assert in_scope(unit, {"routes.py"}) is True


def test_in_scope_false_for_empty_unit_and_empty_scope():
    unit = _unit("u1")
    assert in_scope(unit, set()) is False


def test_split_units_preserves_order_and_partitions_correctly():
    u1 = _unit("u1", files=["a.py"])
    u2 = _unit("u2", files=["b.py"])
    u3 = _unit("u3", files=["a.py", "c.py"])
    kept, skipped = split_units([u1, u2, u3], {"a.py"})
    assert [u.id for u in kept] == ["u1", "u3"]
    assert skipped == ["u2"]


def test_split_units_empty_scope_skips_everything():
    u1 = _unit("u1", files=["a.py"])
    kept, skipped = split_units([u1], set())
    assert kept == []
    assert skipped == ["u1"]


def test_split_units_full_scope_match_keeps_everything():
    u1 = _unit("u1", files=["a.py"])
    u2 = _unit("u2", files=["b.py"])
    kept, skipped = split_units([u1, u2], {"a.py", "b.py"})
    assert [u.id for u in kept] == ["u1", "u2"]
    assert skipped == []
