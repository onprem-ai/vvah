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

"""S2 renumbers threats T1..Tn; each threat's ``enables`` must follow its targets to their new ids."""

from __future__ import annotations

from fixtures.ctx_builders import make_ctx

from vvaharness.models import Threat, ThreatModel
from vvaharness.models.scan.threat import _cap_threats
from vvaharness.pipeline.stages.s2.outcomes import _finalize_threats


def _threat(tid: str, enables=()) -> Threat:
    return Threat(id=tid, threat=f"threat {tid}", cwe="CWE-89", actor="remote_unauth",
                  surface="GET /", surface_files=["a.py"], asset="db", impact="high",
                  likelihood="likely", enables=enables)


def test_enables_follow_the_threats_they_name_after_renumbering():
    tm = ThreatModel(threats=[_threat("login-bypass", enables=["sqli"]),
                              _threat("T1"), _threat("sqli", enables=["T1"])])
    _finalize_threats(tm, make_ctx(all_files=["a.py"]))
    assert [t.id for t in tm.threats] == ["T1", "T2", "T3"]
    assert tm.threats[0].enables == ("T3",)
    assert tm.threats[2].enables == ("T2",)
    once = tm.model_dump()
    _finalize_threats(tm, make_ctx(all_files=["a.py"]))
    assert tm.model_dump() == once


def test_keep_ids_keeps_recorded_ids_names_empty_ones_without_collision_and_sanitises_enables():
    tm = ThreatModel(threats=[_threat("RT1", enables=["RT2", "gone", "RT1", "T1"]), _threat("RT2"),
                              _threat(""), _threat("T1")])
    ctx = make_ctx(all_files=["a.py"])
    _finalize_threats(tm, ctx, keep_ids=True)
    assert [t.id for t in tm.threats] == ["RT1", "RT2", "T2", "T1"]
    assert tm.threats[0].enables == ("RT2", "T1")
    once = tm.model_dump()
    _finalize_threats(tm, ctx, keep_ids=True)
    assert tm.model_dump() == once


def test_enables_naming_no_threat_are_dropped():
    tm = ThreatModel(threats=[_threat("a", enables=["gone", "b"]), _threat("b")])
    _finalize_threats(tm, make_ctx(all_files=["a.py"]))
    assert tm.threats[0].enables == ("T2",)


def test_enables_keep_only_real_kept_threats():
    tm = ThreatModel(threats=[_threat("a", enables=["T2", "a", "b"]), _threat("b")])
    _finalize_threats(tm, make_ctx(all_files=["a.py"]))
    assert tm.threats[0].enables == ("T2",)
    capped = _cap_threats(ThreatModel(threats=[_threat("T1", enables=("T2",)), _threat("T2")]), 1)
    assert capped.threats[0].enables == ()


def test_an_enabler_ranks_first_among_equal_threats():
    tm = ThreatModel(threats=[_threat("T1"), _threat("T2", enables=("T3",)), _threat("T3")])
    assert [t.id for t in _cap_threats(tm, 10).threats] == ["T2", "T1", "T3"]
