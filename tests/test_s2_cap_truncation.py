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

"""S2 caps that cut coverage must warn, naming the cap, and leave a report counter."""
from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace

from vvaharness.codegraph.security.categories import category_order
from vvaharness.evidence import gather
from vvaharness.evidence.gather import _Caps, _gather_with_caps
from vvaharness.models import ContextPackage, EntryPoint, Sink
from vvaharness.pipeline.stages import s2
from vvaharness.util.counters import COUNTERS
from vvaharness.util.events import Event


def _ctx() -> ContextPackage:
    return ContextPackage(
        repo_root="/repo",
        language="python",
        all_files=["a.py", "b.py", "c.py", "d.py"],
        entry_points=[EntryPoint(file=f, function="handler", kind="http")
                      for f in ("a.py", "b.py", "d.py")],
        unsafe_sinks=[Sink(file="c.py", function="run_query")],
    )


def _cap_warnings(caplog) -> dict[str, dict]:
    return {r.msg["kind"]: r.msg for r in caplog.records
            if Event.S2_CAP_TRUNCATED.value in r.getMessage()}


def test_file_cap_warns_for_files_and_the_items_it_pushed_out(tmp_path, caplog):
    with caplog.at_level("WARNING"):
        _gather_with_caps(str(tmp_path), _ctx(), replace(_Caps(), max_graph_files=2))
    warned = _cap_warnings(caplog)
    assert warned["files"]["cap"] == "_Caps.max_graph_files"
    assert (warned["files"]["kept"], warned["files"]["total"]) == (2, 4)
    # Entry points and sinks lost to the file cap name the file cap, not their own
    assert warned["entry_points"]["cap"] == "_Caps.max_graph_files"
    assert warned["sinks"]["cap"] == "_Caps.max_graph_files"
    assert COUNTERS.get("s2_frontier_files_excluded") == 2
    assert COUNTERS.get("s2_frontier_entry_points_excluded") == 1
    assert COUNTERS.get("s2_frontier_sinks_excluded") == 1


def test_own_cap_is_named_when_every_file_fits(tmp_path, caplog):
    with caplog.at_level("WARNING"):
        _gather_with_caps(str(tmp_path), _ctx(), replace(_Caps(), max_entry_points=1))
    warned = _cap_warnings(caplog)
    assert set(warned) == {"entry_points"}
    assert warned["entry_points"]["cap"] == "_Caps.max_entry_points"
    assert COUNTERS.get("s2_frontier_entry_points_excluded") == 2


def test_prompt_caps_warn_after_the_frontier(tmp_path, caplog):
    caps = replace(_Caps(), max_inventory_files=1)
    with caplog.at_level("WARNING"):
        ev = _gather_with_caps(str(tmp_path), _ctx(), caps)
    assert ev.inventory_truncated and len(ev.inventory) == 1
    warned = _cap_warnings(caplog)
    assert set(warned) == {"inventory_files"}
    assert warned["inventory_files"]["cap"] == "_Caps.max_inventory_files"
    assert COUNTERS.get("s2_inventory_files_truncated") == 3


def test_inventory_is_called_complete_only_when_the_cap_cut_nothing(tmp_path):
    full = _gather_with_caps(str(tmp_path), _ctx(), _Caps())
    cut = _gather_with_caps(str(tmp_path), _ctx(), replace(_Caps(), max_inventory_files=1))
    assert "This is the COMPLETE" in s2._build_user_prompt("r", full, [], [])
    text = s2._build_user_prompt("r", cut, [], [])
    assert "COMPLETE" not in text and "first in-scope files in path order" in text


def test_sinks_prompt_cap_warns_and_truncates(tmp_path, caplog):
    ctx = ContextPackage(
        repo_root="/repo", language="python", all_files=["a.py", "b.py"],
        unsafe_sinks=[Sink(file="a.py", line=1, function="eval", cwe=["CWE-78"]),
                     Sink(file="b.py", line=2, function="exec", cwe=["CWE-78"])],
    )
    with caplog.at_level("WARNING"):
        ev = _gather_with_caps(str(tmp_path), ctx, replace(_Caps(), max_sinks_prompt=1))
    assert ev.sinks_truncated and len(ev.sinks) == 1
    warned = _cap_warnings(caplog)
    assert warned["prompt_sinks"]["cap"] == "_Caps.max_sinks_prompt"
    assert COUNTERS.get("s2_prompt_sinks_truncated") == 1


def test_sinks_cap_keeps_one_per_cwe_and_file_before_any_repeat(tmp_path):
    noisy = [Sink(file="templates/a.html", line=n, function="output", cwe=["CWE-79"])
             for n in range(1, 30)]
    ctx = ContextPackage(
        repo_root="/repo", language="python", all_files=["templates/a.html", "db.py", "auth.py"],
        unsafe_sinks=[*noisy,
                      Sink(file="db.py", line=9, function="execute", cwe=["CWE-89"]),
                      Sink(file="auth.py", line=4, function="login", cwe=["CWE-307"])],
    )
    ev = _gather_with_caps(str(tmp_path), ctx, replace(_Caps(), max_sinks_prompt=3))
    assert {(cwe, f) for _, cwe, f, _, _ in ev.sinks} == {
        ("CWE-79", "templates/a.html"), ("CWE-89", "db.py"), ("CWE-307", "auth.py")}
    assert list(ev.sinks) == sorted(ev.sinks, key=lambda r: (category_order(r[0]), *r[1:]))


def test_nothing_cut_means_no_warning_and_no_counter(tmp_path, caplog):
    with caplog.at_level("WARNING"):
        gather(str(tmp_path), _ctx())
    assert not _cap_warnings(caplog)
    assert not any(k.startswith(("s2_frontier_", "s2_prompt_", "s2_inventory_"))
                   for k in COUNTERS.snapshot())


def test_assets_and_trust_boundaries_are_never_capped(monkeypatch):
    reply = json.dumps({
        "assets": [{"name": f"asset-{i}"} for i in range(50)],
        "trust_boundaries": [{"entry_point": f"/ep{i}", "crossing": "x"} for i in range(70)],
        "threats": [], "open_questions": []})
    monkeypatch.setattr(s2._deepagents, "dispatch_agentic", lambda *_a, **_kw: reply)
    cfg = SimpleNamespace(step2=SimpleNamespace(baseline="none", empty_retry=False),
                          models=SimpleNamespace(threatmodel="stub-model"))

    tm = s2.run("/nonexistent-repo", "repo", cfg, [], [])

    assert (len(tm.assets), len(tm.trust_boundaries)) == (50, 70)
