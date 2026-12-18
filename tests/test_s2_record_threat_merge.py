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

"""RecordThreat mode keeps one row per threat through S2's merge, finalise and the post-S2 save."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from fixtures.ctx_builders import make_ctx

from vvaharness.codegraph.security.view import SecurityView
from vvaharness.models import ThreatModel
from vvaharness.orchestrator import store
from vvaharness.pipeline.stages import s2
from vvaharness.pipeline.stages.s2.outcomes import _finalize_threats
from vvaharness.util.counters import COUNTERS

_SQL = {"threat": "SQL injection in search", "cwe": "CWE-89"}
_CMD = {"threat": "Command injection in export", "cwe": "CWE-78"}


@pytest.fixture(autouse=True)
def _state_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))


def _fields(threat: dict) -> dict:
    return {"actor": "remote_unauth", "surface": "GET /", "surface_files": ["a.py"], "asset": "db",
            "impact": "high", "likelihood": "likely", **threat}


def _tools(scan_id: str, ctx) -> dict:
    from vvaharness.pipeline.stages.s2.record_threat_tool import (
        build_record_threat_tools,
    )
    return {t.name: t for t in build_record_threat_tools(scan_id, ctx)}


def _run_s2(monkeypatch, recorded: list[dict], reply: list[dict], *, then=None):
    """Runs S2 in RecordThreat mode: the model records *recorded*, runs *then*, then replies with *reply*."""
    scan_id = store.start_scan("repo")
    handle = SimpleNamespace(node_count=50, edge_count=100, security_view=SecurityView())
    ctx = make_ctx(graph_handle=handle, all_files=["a.py"])

    def fake_dispatch_agentic(_user_prompt, **_kw):
        record = _tools(scan_id, ctx)["RecordThreat"]
        for t in recorded:
            record.invoke(_fields(t))
        if then is not None:
            then()
        return json.dumps({"assets": [], "trust_boundaries": [], "open_questions": [],
                           "threats": [_fields(t) for t in reply]})

    monkeypatch.setattr(s2._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    cfg = SimpleNamespace(
        step2=SimpleNamespace(baseline="none", file_coverage=True),
        models=SimpleNamespace(threatmodel=SimpleNamespace(id="m", via="deepagents")))
    tm = s2.run("/nonexistent-repo", "repo", cfg, [], [], ctx=ctx, scan_id=scan_id)
    store.save_threats(scan_id, tm.threats, ctx.entry_points, ctx.unsafe_sinks)
    return tm, scan_id


def _stored_refs(scan_id: str) -> list[str]:
    return [t.id for t in store.load_threats(scan_id)]


def test_record_mode_stores_each_threat_once_with_no_t_duplicate(monkeypatch):
    tm, scan_id = _run_s2(monkeypatch, recorded=[_SQL, _CMD], reply=[])

    assert [t.id for t in tm.threats] == ["RT1", "RT2"]
    assert _stored_refs(scan_id) == ["RT1", "RT2"]


def test_a_reply_threat_the_model_never_recorded_is_stored_and_kept(monkeypatch):
    tm, scan_id = _run_s2(monkeypatch, recorded=[_SQL], reply=[_SQL, _CMD])

    assert sorted((t.id, t.threat) for t in tm.threats) == [
        ("RT1", _SQL["threat"]), ("T1", _CMD["threat"])]
    assert sorted(_stored_refs(scan_id)) == ["RT1", "T1"]


def test_record_threat_description_names_the_optional_links():
    for tool in _tools("scan", make_ctx()).values():
        assert all(f in tool.description for f in ("related_sinks", "related_entry_points", "enables"))


def test_a_batch_of_six_is_refused_and_saves_nothing():
    scan_id = store.start_scan("repo")
    batch = [_fields({**_SQL, "ref": f"T{i}"}) for i in range(6)]

    result = _tools(scan_id, make_ctx())["RecordThreats"].invoke({"threats": batch})

    assert "at most 5" in result["error"]
    assert store.load_threats(scan_id) == []


@pytest.mark.parametrize("as_string", [False, True], ids=["list", "json-string"])
def test_a_batch_with_one_bad_item_saves_the_rest_and_keeps_its_enables(as_string):
    scan_id = store.start_scan("repo")
    ctx = make_ctx(all_files=["a.py"])
    batch = [_fields({**_SQL, "ref": "T1", "enables": ["T2"]}), _fields({**_CMD, "ref": "T2"}),
             {"cwe": "CWE-1"},
             _fields({"threat": "XSS in banner", "cwe": "CWE-79", "ref": "T4"}),
             _fields({"threat": "SSRF in fetch", "cwe": "CWE-918", "ref": "T5"})]

    result = _tools(scan_id, ctx)["RecordThreats"].invoke(
        {"threats": json.dumps(batch) if as_string else batch})

    assert result["recorded"] == ["T1", "T2", None, "T4", "T5"]
    assert [r["index"] for r in result["rejected"]] == [2]
    tm = ThreatModel(threats=store.load_threats(scan_id))
    _finalize_threats(tm, ctx, keep_ids=True)
    assert {t.id: t.enables for t in tm.threats}["T1"] == ("T2",)



def test_the_call_cap_ending_a_record_session_warns(monkeypatch, capsys):
    _run_s2(monkeypatch, recorded=[_SQL], reply=[],
            then=lambda: COUNTERS.bump("s2_model_call_budget_final_turn"))

    err = capsys.readouterr().err
    assert err.count("WARN [s2]: the model-call cap (step2.max_model_calls) ended the RecordThreat "
                     "session after 1 recorded threat(s)") == 1


def test_a_failed_session_keeps_the_threats_it_recorded(monkeypatch, capsys):
    def die():
        raise RuntimeError("cli MCP bridge failed [s2 threatmodel]: subtype='error_max_turns'")

    tm, _ = _run_s2(monkeypatch, recorded=[_SQL, _CMD], reply=[], then=die)

    assert [t.id for t in tm.threats] == ["RT1", "RT2"]
    assert COUNTERS.get("s2_partial_threat_model") == 2
    assert COUNTERS.get("s2_degraded") == 1
    assert "continuing with the 2 threat(s) it had recorded" in capsys.readouterr().err
