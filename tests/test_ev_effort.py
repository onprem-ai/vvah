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

"""``step6_exploit_verification.<role>.effort`` reaches every EV model call.

One knob per EV role (``classify`` / ``mapper`` / ``judge`` / ``attacker``, the
``EV_MODULES`` vocabulary), read by ONE helper (``settings.ev_effort``) at each
role's dispatch site and forwarded on every route the role can run on. The
backends are stubbed at the seam the backend effort tests stub, so these are hermetic;
the per-route tier mapping itself is covered by the per-backend effort tests.

``null`` (the shipped default) must be today's request exactly: no ``effort``
kwarg on a legacy call, ``effort=None`` on the DeepAgents options.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from vvaharness import manifest
from vvaharness.backends.harness.models import TruncatedResponseError
from vvaharness.backends.llm import deepagents as _da_backend
from vvaharness.backends.llm import registry as _registry
from vvaharness.exploit_verification import _route
from vvaharness.exploit_verification.classify import llm as classify_llm
from vvaharness.exploit_verification.mapping import _agent as map_agent
from vvaharness.exploit_verification.settings import EV_MODULES, ev_effort
from vvaharness.exploit_verification.verify import _da_attacker, judge
from vvaharness.exploit_verification.verify import agent as attacker_agent
from vvaharness.util.counters import COUNTERS

_ALL_VIAS = ["cli", "sdk", "openai", "deepagents"]


def _cfg(**efforts):
    """A profile node whose EV sub-blocks carry the given ``effort`` values."""
    ev = SimpleNamespace(**{role: SimpleNamespace(effort=efforts.get(role))
                            for role in EV_MODULES})
    return SimpleNamespace(step6_exploit_verification=ev, sdk="SDK", openai="OAI",
                           _data={"_config_dir": "/profiles"})


def _node(via):
    return SimpleNamespace(id="m", via=via)


@pytest.fixture
def spies(monkeypatch):
    """Record the kwargs each route's backend entry point receives."""
    calls: dict[str, dict] = {}

    def _record(name):
        def fake(user, **kw):
            calls[name] = kw
            return "{}"
        return fake

    monkeypatch.setattr(_route._da, "prompt", _record("da_prompt"))
    monkeypatch.setattr(_route._da, "agentic", _record("da_agentic"))
    monkeypatch.setattr(_route._registry, "prompt", _record("legacy_prompt"))
    monkeypatch.setattr(_route._registry, "agentic", _record("legacy_agentic"))
    return calls


# ── the one reader ───────────────────────────────────────────────────────────

def test_ev_effort_reads_each_roles_own_knob():
    cfg = _cfg(classify="low", mapper="medium", judge="high", attacker="max")
    assert [ev_effort(cfg, r) for r in ("classify", "mapper", "judge", "attacker")] == [
        "low", "medium", "high", "max"]


@pytest.mark.parametrize("cfg", [
    None,
    SimpleNamespace(),
    SimpleNamespace(step6_exploit_verification=SimpleNamespace()),
], ids=["no cfg", "no ev", "no role"])
def test_ev_effort_unset_reads_the_registered_tier(cfg):
    assert ev_effort(cfg, "judge") == "high"


@pytest.mark.parametrize("cfg", [
    _cfg(),                                                          # effort: null
    _cfg(judge=""),                                                  # effort: ""
    _cfg(judge="   "),
    _cfg(judge=3),                                                   # not a tier
    _cfg(judge={"x": 1}),
], ids=["null", "empty", "blank", "int", "mapping"])
def test_ev_effort_null_or_unusable_reads_as_no_tier(cfg):
    assert ev_effort(cfg, "judge") is None


def test_ev_effort_rejects_an_unknown_role():
    with pytest.raises(KeyError):
        ev_effort(_cfg(), "verify")


# ── classify / judge: single-shot prompts ───────────────────────────────────

@pytest.mark.parametrize("via", _ALL_VIAS)
def test_classify_forwards_its_effort_on_every_route(spies, via):
    classify_llm._call("S", "U", model=_node(via), cfg=_cfg(classify="high", judge="low"))
    sent = spies["da_prompt" if via == "deepagents" else "legacy_prompt"]
    assert sent["effort"] == "high"


@pytest.mark.parametrize("via", _ALL_VIAS)
def test_judge_forwards_its_effort_on_every_route(spies, via):
    judge._call("S", "U", model=_node(via), cfg=_cfg(judge="xhigh", classify="low"))
    sent = spies["da_prompt" if via == "deepagents" else "legacy_prompt"]
    assert sent["effort"] == "xhigh"


def test_remediation_judge_rides_the_judge_knob(spies):
    """ev-replay's remediation judge shares `_call`, so it honours `judge.effort` too."""
    judge.judge_remediation(
        finding=SimpleNamespace(title="SQLi via id", cwe="CWE-89", description=""),
        subtype="sqli", original_evidence="SQL error",
        old_response={"status": 200, "body": "SQL syntax error"},
        new_response={"status": 200, "body": "ok"}, variants_tried=0,
        principal_changed=False, model=_node("sdk"), cfg=_cfg(judge="medium"))
    assert spies["legacy_prompt"]["effort"] == "medium"


# ── mapper: read-only agentic loop through `_route` ──────────────────────────

@pytest.mark.parametrize("via", _ALL_VIAS)
def test_mapper_forwards_its_effort_on_every_route(spies, via):
    map_agent.run_code_agent("S", "U", repo_root="/repo", model=_node(via), max_turns=3,
                             cfg=_cfg(mapper="medium", attacker="max"))
    sent = spies["da_agentic" if via == "deepagents" else "legacy_agentic"]
    assert sent["effort"] == "medium"


# ── attacker: its own tool loop (not `_route`) ──────────────────────────────

@pytest.mark.parametrize("via", ["sdk", "openai"])       # via: cli is rejected upstream
def test_attacker_forwards_its_effort_on_the_legacy_loop(monkeypatch, via):
    seen = {}
    monkeypatch.setattr(_registry, "agentic", lambda user, **kw: seen.update(kw) or "")
    attacker_agent.run_loop("S", "U", lambda a: "", model=_node(via), max_turns=2,
                            cfg=_cfg(attacker="high", mapper="low"))
    assert seen["effort"] == "high"


def test_attacker_forwards_its_effort_on_deepagents(monkeypatch):
    captured = {}
    monkeypatch.setattr(_da_backend, "drain_streaming",
                        lambda user, options, **kw: captured.setdefault("options", options))
    monkeypatch.setattr(_da_backend, "build_harness_env", lambda *a, **k: {})
    monkeypatch.setattr(_da_backend, "terminal_text", lambda t: "")
    attacker_agent.run_loop("S", "U", lambda a: "", model=_node("deepagents"),
                            max_turns=2, cfg=_cfg(attacker="high"))
    assert captured["options"].effort == "high"


@pytest.mark.parametrize("think", [False, True])
def test_think_in_prompt_knob_reaches_attacker_and_classify_on_deepagents(spies, monkeypatch,
                                                                          think):
    cfg = _cfg(attacker="high")
    cfg.think_in_prompt = think
    # The attacker rides the shared dispatch_agentic seam, so it lands on the `agentic` spy
    attacker_agent.run_loop("S", "U", lambda a: "", model=_node("deepagents"),
                            max_turns=2, cfg=cfg)
    assert spies["da_agentic"]["think_in_prompt"] is think
    classify_llm._call("S", "U", model=_node("deepagents"), cfg=cfg)
    assert spies["da_prompt"]["think_in_prompt"] is think


# ── effort: null is today's request ─────────────────────────────────────────

@pytest.mark.parametrize("via", ["cli", "sdk", "openai"])
def test_null_effort_sends_no_effort_kwarg_on_legacy_routes(spies, monkeypatch, via):
    cfg = _cfg()
    classify_llm._call("S", "U", model=_node(via), cfg=cfg)
    assert "effort" not in spies["legacy_prompt"]
    judge._call("S", "U", model=_node(via), cfg=cfg)
    assert "effort" not in spies["legacy_prompt"]
    map_agent.run_code_agent("S", "U", repo_root="/r", model=_node(via), max_turns=1,
                             cfg=cfg)
    assert "effort" not in spies["legacy_agentic"]
    if via != "cli":
        seen = {}
        monkeypatch.setattr(_registry, "agentic",
                            lambda user, **kw: seen.update(kw) or "")
        attacker_agent.run_loop("S", "U", lambda a: "", model=_node(via), max_turns=1,
                                cfg=cfg)
        assert "effort" not in seen


def test_null_effort_leaves_deepagents_options_unset(spies, monkeypatch):
    cfg = _cfg()
    classify_llm._call("S", "U", model=_node("deepagents"), cfg=cfg)
    assert spies["da_prompt"]["effort"] is None
    map_agent.run_code_agent("S", "U", repo_root="/r", model=_node("deepagents"),
                             max_turns=1, cfg=cfg)
    assert spies["da_agentic"]["effort"] is None
    seen = {}
    monkeypatch.setattr(_da_attacker, "run", lambda **kw: seen.update(kw) or "")
    attacker_agent.run_loop("S", "U", lambda a: "", model=_node("deepagents"),
                            max_turns=1, cfg=cfg)
    assert seen["effort"] is None


# ── the manifest records the tier each EV role was sent ─────────────────────

def test_manifest_records_each_ev_roles_effort(tmp_path):
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        "models:\n"
        "  exploit_verification:\n"
        "    judge:    {id: model-j, via: sdk}\n"
        "    classify: {id: model-c, via: sdk}\n"
        "step6_exploit_verification:\n"
        "  judge: {effort: xhigh}\n")
    roles = manifest._models(cfg)
    assert roles["exploit_verification.judge"]["effective_effort"] == "xhigh"
    assert roles["exploit_verification.classify"]["effective_effort"] == "high"


# ── classify clipped at a budget the route could not grow: one resend without the tier ──
# A via: deepagents one-shot with no max_tokens runs at the 64k ceiling, so a clip there has
# no doubling left (retried=0); the shared seam resends once without the tier.

def _clip_then(replies):
    """Backend stand-in: records each call's effort; raises an at-cap E005 on the first send."""
    efforts: list = []

    def fake(_user, **kw):
        efforts.append(kw.get("effort"))
        if len(efforts) == 1:
            raise TruncatedResponseError("at cap", stage="s6-ev classify", requested=64000)
        return replies[len(efforts) - 2]
    return fake, efforts


def test_classify_at_cap_truncation_on_deepagents_retries_once_without_the_tier(monkeypatch):
    fake, efforts = _clip_then(["ok"])
    monkeypatch.setattr(_route._da, "prompt", fake)
    out = classify_llm._call("S", "U", model=_node("deepagents"), cfg=_cfg(classify="high"))
    assert out == "ok"
    assert efforts == ["high", None]
    assert COUNTERS.get("ev_classify_truncated_retry_attempted") == 1
    assert COUNTERS.get("ev_classify_truncated_retry_recovered") == 1


def test_classify_at_cap_truncation_on_cli_is_not_resent(monkeypatch):
    fake, efforts = _clip_then(["ok"])
    monkeypatch.setattr(_route._registry, "prompt", fake)
    with pytest.raises(TruncatedResponseError):
        classify_llm._call("S", "U", model=_node("cli"), cfg=_cfg(classify="high"))
    assert efforts == ["high"]
    assert COUNTERS.get("ev_classify_truncated_retry_attempted") == 0


def test_classify_null_effort_truncation_is_not_retried(monkeypatch):
    # The deepagents leg always passes effort= (None) to _da.prompt; nothing to drop
    fake, efforts = _clip_then(["ok"])
    monkeypatch.setattr(_route._da, "prompt", fake)
    with pytest.raises(TruncatedResponseError):
        classify_llm._call("S", "U", model=_node("deepagents"), cfg=_cfg())
    assert efforts == [None]
    assert COUNTERS.get("ev_classify_truncated_retry_attempted") == 0
