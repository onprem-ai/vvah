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

"""Shrinking the profiles to overrides changed no effective setting except the listed ones."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from vvaharness.config import _STEP_DEFAULTS, _deep_merge, read_primary
from vvaharness.scope.walk import _DEDUP_DEFAULTS

_PROFILES = Path(__file__).resolve().parent.parent / "vvaharness" / "config" / "profiles"
_BEFORE = Path(__file__).resolve().parent / "fixtures" / "effective_config"

#: Keys the old profiles resolved that no longer exist: hardcoded, dead, or moved to code.
_REMOVED = {
    "models.preprocess", "models.decompose", "models.dedup",
    "step0.callgraph_detection", "step0.languages", "step1.allowed_tools", "step1.follow_symlinks",
    "step1.config_dedup",
    "step4.batch_size", "step6_verify.batch_size", "step6_verify.min_confidence",
    "step5_prefilter.line_tolerance", "step7_dedup.line_tolerance",
    "step7_dedup.semantic", "step7_dedup.effort", "step6_verify.reframe_enabled",
    "step8.severity_lift_gate",
}

#: Keys whose value changed on purpose, as (before, after).
_CHANGED: dict[str, tuple[object, object]] = {
    "step6_exploit_verification.allow_state_changing_methods": (True, False),
    "step_validate.allowed_tools": (["Read", "Grep"], ["Read", "Grep", "Glob"]),
    "step1.auto_exclude": (True, False),
    "step6_verify.batch_wall_clock_ceiling": (900, 2400),
    "step_validate.effort": ("high", None),
}

#: Keys added on purpose: registered defaults a profile may override (turn limits, model-call caps, stage clocks, graph-tool budgets, S8 chain review, EV budgets and auth timing, the auto-exclude warning threshold).
_ADDED: dict[str, object] = {
    "step6_exploit_verification.max_requests_per_finding": 200,
    "step6_exploit_verification.max_payloads_per_finding": 25,
    "step6_exploit_verification.timeout_s": 15, "step6_exploit_verification.auth_expiry_skew_s": 60,
    "step6_exploit_verification.max_reauth": 10, "step6_exploit_verification.attacker.max_turns": 15,
    "step2.max_turns": 128, "step4.max_turns": 100, "step6_verify.max_turns": 100,
    "step2.max_model_calls": 64, "step4.max_model_calls": 50, "step6_verify.max_model_calls": 50,
    "step3.sweep_max_sites": 12, "step3.sweep_max_units": 40, "step4.max_classes_per_session": 3,
    "step2.deadline": 1800, "step2.resume_timeout": 1800, "step2.replay_timeout": 1800,
    "step2.timeout": 2400, "step4.deadline": 1800, "step4.resume_timeout": 1800,
    "step4.replay_timeout": 1800, "step6_verify.batch_deadline": 1800,
    "step6_verify.resume_timeout": 1800, "step6_verify.replay_timeout": 1800,
    "step2.size_scale.per_files": 100, "step2.size_scale.max_factor": 5, "step2.mode": "llm",
    "step2.graph_tool_budget": 48, "step4.graph_tool_budget": 32, "step4.cwe_tool_budget": 8,
    "step6_verify.graph_tool_budget": 32,
    "diff_scan.closure_depth": 2, "diff_scan.max_changed_ratio": 0.07,
    "diff_scan.threshold_action": "full", "diff_scan.require_reference": False,
    "diff_scan.max_reference_age_days": None, "diff_scan.relabel_link": True,
    "step7_dedup.merge_same_control": True,
    "step8.window_findings": 40, "step8.title_chars": 120, "step8.detail_chars": 400,
    "step8.agent_chains": True, "step8.max_turns": 10, "step8.deadline": 1800,
    "step8.resume_timeout": 1800, "step8.replay_timeout": 1800, "step8.max_tokens": 32000,
    "step8.max_budget_usd": 10.0, "step8.parallel": 4, "step8.max_windows": 8,
    "step8.graph_tool_budget": 20, "step8.evidence_gate_refusals": 3,
    "step8.require_graph": False, "step8.allowed_tools": ["Read", "Grep"], "step8.effort": "high",
    "models.chain.id": "claude-opus-5-5", "models.chain.via": "deepagents",
    "models.chain.provider": "anthropic",
    "step8.hop_chars": 300, "step8.severity_matrix": [
        ["critical", "high", "medium"], ["high", "medium", "low"], ["medium", "low", "low"],
        ["low", "low", "low"]],
    "step2.file_coverage": False,
    "step2.record_threat_max_rejections": 2, "step2.sink_coverage": False,
    "step1.auto_exclude_warn_keep_ratio": 0.1,
}

#: Every model id the profiles set is now one model; every effort tier stays the built-in `high`.
_MODEL = "claude-opus-5-5"


def _retuned(key: str, value: object) -> object:
    """*value* as the profiles now set it: the one model id."""
    if key.startswith("models.") and key.endswith(".id"):
        return _MODEL
    return value


def _plain(value: object) -> object:
    """The JSON shape of a config value: tuples become lists."""
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


def _leaves(tree: dict, prefix: str = "") -> dict[str, object]:
    """Dotted leaf paths of *tree*, stopping at any removed key; an empty section has none."""
    out: dict[str, object] = {}
    for key, value in tree.items():
        path = f"{prefix}.{key}" if prefix else key
        if path in _REMOVED:
            out[path] = value
        elif isinstance(value, dict):
            out.update(_leaves(value, path))
        else:
            out[path] = value
    return out


def _effective(profile: str) -> dict:
    """What load() starts from for *profile*: built-in defaults under the raw profile."""
    return _plain(_deep_merge(_STEP_DEFAULTS, read_primary(_PROFILES / f"{profile}.yaml")))


@pytest.mark.parametrize("profile", ["default", "semgrep"])
def test_profile_resolves_to_the_same_effective_config_as_before(profile: str) -> None:
    before = _leaves(json.loads((_BEFORE / f"{profile}.json").read_text(encoding="utf-8")))
    after = _leaves(_effective(profile))
    assert {k for k in before if k in _REMOVED} == {k for k in _REMOVED if k in before}
    assert not _REMOVED & set(after), sorted(_REMOVED & set(after))
    kept = {k: v for k, v in before.items() if k not in _REMOVED}
    changed = {k: _CHANGED[k][1] if k in _CHANGED else v for k, v in kept.items()}
    expected = {k: _retuned(k, v) for k, v in changed.items()} | _ADDED
    assert {k: kept[k] for k in _CHANGED} == {k: v[0] for k, v in _CHANGED.items()}
    assert after == expected


@pytest.mark.parametrize("profile", ["default", "semgrep"])
def test_config_dedup_settings_the_profile_dropped_are_now_the_code_defaults(profile: str) -> None:
    before = json.loads((_BEFORE / f"{profile}.json").read_text(encoding="utf-8"))
    for key, value in before["step1"]["config_dedup"].items():
        assert _DEDUP_DEFAULTS[key] == value, key
