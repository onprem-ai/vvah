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

"""S8's chain review session on scripted model replies: tools, limits, fallbacks."""
from __future__ import annotations

import json

import pytest

from vvaharness.backends.harness.deepagents import profiles as prof
from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
from vvaharness.backends.harness.deepagents.profiles import stage_excluded_natives
from vvaharness.backends.harness.models import AuthenticationError, CallTimeoutError
from vvaharness.backends.llm.models import ModelRefusal
from vvaharness.config import load
from vvaharness.models import ContextPackage, Finding, VulnClass
from vvaharness.pipeline.stages.s8 import links as L
from vvaharness.pipeline.stages.s8 import session as S
from vvaharness.pipeline.stages.s8.prompts import build_chain_system
from vvaharness.pipeline.stages.s8.windows import build_windows
from vvaharness.util.counters import COUNTERS

_REPLY = json.dumps({"chains": [{
    "steps": ["f0", "f1"], "rule_chain": 1, "hops": ["f0 reads the file that holds f1"],
    "judgements": [{"finding": "f0", "likelihood": "high", "reason": "reached"},
                   {"finding": "f1", "likelihood": "medium", "reason": "needs the file"}],
    "impact": "high", "impact_reason": "the secret signs sessions",
    "realism": "realistic", "realism_reason": "nothing contradicts"}]})


def _cfg(tmp_path, step8: str = ""):
    p = tmp_path / "config.yaml"
    p.write_text("models:\n  verify: {id: m-v, via: deepagents}\n"
                 + (f"step8:\n{step8}" if step8 else ""), encoding="utf-8")
    return load(p)


def _f(file: str, line: int, cwe: str) -> Finding:
    return Finding(file=file, line_start=line, line_end=line, cwe=cwe, title=f"{cwe} in {file}",
                   vuln_class=VulnClass.OTHER)


def _scan(tmp_path, windows: int = 1):
    findings = [_f("app/views.py", 10, "CWE-22"), _f("app/settings.py", 3, "CWE-798")]
    if windows == 2:
        findings += [_f("db.py", 5, "CWE-89"), _f("db.py", 90, "CWE-89")]
    reach = L._Reach(None, findings, frozenset())
    paths = L.best_paths(findings, reach)
    ctx = ContextPackage(repo_root=str(tmp_path), language="python")
    return findings, reach, paths, build_windows(findings, reach, paths, None), ctx


def _record(monkeypatch, reply=_REPLY):
    calls: list[dict] = []

    def fake(prompt, **kw):
        calls.append({"prompt": prompt, **kw})
        result = reply(kw) if callable(reply) else reply
        if isinstance(result, BaseException):
            raise result
        return result

    monkeypatch.setattr(S._deepagents, "dispatch_agentic", fake)
    return calls


def _judge(tmp_path, cfg, windows: int = 1):
    findings, reach, paths, built, ctx = _scan(tmp_path, windows)
    assert len(built) == windows
    return S.judge_windows(built, findings, reach, paths, ctx, cfg)


def test_the_session_gets_read_grep_and_two_graph_tools_and_never_a_writer(tmp_path, monkeypatch):
    calls = _record(monkeypatch)
    monkeypatch.setattr(S, "graph_is_degenerate", lambda ctx: False)
    (result,) = _judge(tmp_path, _cfg(tmp_path))
    assert result.status == "judged" and result.judgements.chains[0].rule_chain == 1
    assert calls[0]["allowed_tools"] == ["Read", "Grep"]
    assert calls[0]["fact_tools"] == ("InspectCode", "TraceImpact")
    assert calls[0]["graph_name"] == "s8-chain" and "ls" in stage_excluded_natives("s8-chain")
    assert calls[0]["graph_first"] is True
    monkeypatch.setattr(S, "graph_is_degenerate", lambda ctx: True)
    _judge(tmp_path, _cfg(tmp_path, "  require_graph: true\n"))
    assert (calls[1]["fact_tools"], calls[1]["tool_builder"]) == ((), None)
    assert calls[1]["graph_name"] == "s8-chain" and calls[1]["graph_first"] is False
    assert "degenerate-graph" in S._WARNED
    assert COUNTERS.get("evidence_gate_stood_down_degenerate_graph") == 1


def test_session_limits_come_from_the_step8_config(tmp_path, monkeypatch):
    calls = _record(monkeypatch)
    _judge(tmp_path, _cfg(tmp_path, "  max_turns: 7\n  deadline: 100\n  max_tokens: 1000\n"
                                    "  max_budget_usd: 2.5\n  effort: low\n"))
    kw = calls[0]
    assert (kw["max_turns"], kw["max_output_tokens"], kw["max_budget_usd"], kw["effort"]) == (
        7, 1000, 2.5, "low")
    assert 0 < kw["timeout"] < 100
    (budget,) = [m for m in kw["parent_middleware"] if isinstance(m, ModelCallBudget)]
    assert budget._limit == 7


def test_a_refused_window_keeps_its_rule_chains_and_the_other_window_is_judged(
        tmp_path, monkeypatch):
    _record(monkeypatch, lambda kw: ModelRefusal("declined", route="deepagents",
                                                 category="cyber")
            if kw["tag"] == "s8 window 1" else _REPLY)
    errors: list[tuple] = []
    events: list[tuple] = []
    monkeypatch.setattr(S._errlog, "log", lambda *a, **k: errors.append((a, k)))
    monkeypatch.setattr(S.log, "warning", lambda event, **k: events.append((event, k)))
    results = _judge(tmp_path, _cfg(tmp_path), windows=2)
    assert [r.status for r in results] == ["refused", "judged"]
    assert results[1].judgements is not None
    assert COUNTERS.get("s8_agent_refused") == 1
    assert errors == [(("s8", "s8 window 1", errors[0][0][2]),
                       {"recovered": True, "findings": 2})]
    assert events == [(S.Event.S8_AGENT_REFUSED, {"route": "deepagents", "stage": "s8",
                                                  "window": 1, "category": "cyber"})]
    assert "refused:deepagents" in S._WARNED


def test_a_deadline_resumes_the_session_once_and_its_reply_parses(tmp_path, monkeypatch):
    _record(monkeypatch, CallTimeoutError("slow", stage="s8 window 1"))
    resumed: list[str] = []

    def resume(session_id, replay, **kw):
        resumed.append(kw["instruction"])
        return _REPLY

    monkeypatch.setattr(S, "resume_or_replay", resume)
    (result,) = _judge(tmp_path, _cfg(tmp_path, "  deadline: 100\n"))
    assert result.status == "judged" and resumed == [S.S8_REPLAY_INSTRUCTION]


def test_with_a_zero_deadline_a_timeout_fails_the_window_and_never_resumes(tmp_path, monkeypatch):
    """With the clock at 0 a timeout is a dead connection, not a deadline: the window fails. A
    config file cannot set 0, but a config built in code can."""
    _record(monkeypatch, CallTimeoutError("dead connection", stage="s8 window 1"))
    resumed: list[str] = []
    monkeypatch.setattr(S, "resume_or_replay", lambda *a, **kw: resumed.append(1) or _REPLY)
    cfg = _cfg(tmp_path)
    cfg._data["step8"]["deadline"] = 0
    (result,) = _judge(tmp_path, cfg)
    assert result.status == "failed" and resumed == []


def test_an_unparseable_reply_gets_one_repair_turn_then_no_judgements(tmp_path, monkeypatch):
    _record(monkeypatch, "I found two chains, see above.")
    repairs: list[tuple] = []
    monkeypatch.setattr(S._deepagents, "dispatch_prompt",
                        lambda prompt, **kw: repairs.append((prompt, kw)) or "still prose")
    (result,) = _judge(tmp_path, _cfg(tmp_path))
    assert (result.status, result.judgements) == ("unparseable", None)
    ((prompt, kw),) = repairs
    assert kw["tag"] == "s8 window 1 json-repair" and kw["system_prompt"] == S.REPLY_SHAPE
    assert '"judgements"' in prompt and "I found two chains" in prompt
    assert COUNTERS.get("s8_agent_reply_unparseable") == 1


def test_a_reply_wrapped_in_prose_parses():
    assert S.parse_reply(f"Here they are:\n```json\n{_REPLY}\n```").chains[0].impact == "high"


def test_no_dispatch_when_the_review_is_off_or_there_is_no_window(tmp_path, monkeypatch):
    calls = _record(monkeypatch)
    assert _judge(tmp_path, _cfg(tmp_path, "  agent_chains: false\n")) == []
    assert S.judge_windows([], [], L._Reach(None, [], frozenset()), [],
                           ContextPackage(repo_root=".", language="python"), _cfg(tmp_path)) == []
    assert calls == []


def test_a_route_without_a_tool_seam_reviews_with_file_tools_only(tmp_path, monkeypatch):
    calls = _record(monkeypatch)
    monkeypatch.setattr(S, "graph_is_degenerate", lambda ctx: False)
    monkeypatch.setattr(S._deepagents, "route_carries_tools", lambda cfg, via: (False, "no seam"))
    _judge(tmp_path, _cfg(tmp_path))
    assert calls[0]["fact_tools"] == () and "InspectCode" not in calls[0]["system_prompt"]
    assert "no-graph:deepagents" in S._WARNED


def test_a_halt_error_aborts_the_review_and_stops_running_sessions(tmp_path, monkeypatch):
    _record(monkeypatch, AuthenticationError("bad key"))
    aborted: list[bool] = []
    monkeypatch.setattr(S.cli, "abort", lambda: aborted.append(True) or 0)
    with pytest.raises(AuthenticationError):
        _judge(tmp_path, _cfg(tmp_path))
    assert aborted == [True]


def test_windows_past_max_windows_are_counted_and_keep_their_rule_chains(tmp_path, monkeypatch):
    calls = _record(monkeypatch)
    results = _judge(tmp_path, _cfg(tmp_path, "  max_windows: 1\n"), windows=2)
    assert [r.status for r in results] == ["judged"] and len(calls) == 1
    assert COUNTERS.get("s8_agent_windows_skipped") == 1
    assert "You have 10 model rounds" in calls[0]["prompt"]


def test_the_chain_prompts_keep_a_hand_off_hop():
    texts = (build_chain_system(True), build_chain_system(False), prof._graph_first_suffix("s8-chain"))
    assert not any("is not a hop" in t for t in texts)
    assert all("Hand-off hop" in t for t in texts[:2])


def test_the_system_prompt_names_no_tool_the_session_lacks():
    assert not any(t in build_chain_system(False) for t in ("InspectCode", "TraceImpact"))
    assert not any(t in build_chain_system(True)
                   for t in ("FindSources", "FindSinks", "TraceReach", "execute", "edit_file"))


def test_the_no_graph_warning_names_no_route_specific_tool(monkeypatch, capsys):
    monkeypatch.setattr(S, "_WARNED", set())
    monkeypatch.setattr(S._deepagents, "route_carries_tools", lambda cfg, via: (False, "r"))
    assert S._graph(ContextPackage(repo_root=".", language="python"), None, "sdk") is False
    err = capsys.readouterr().err
    assert "read_file" not in err and "file reads and searches" in err
