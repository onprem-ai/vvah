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

"""Every stage clock has a finite default of at least 30 minutes, and a config cannot set one to 0."""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from vvaharness.config import _STEP_DEFAULTS, ConfigPolicyError, load
from vvaharness.remediation_agent import plugin_runner
from vvaharness.validation.config import load_config

_PROFILES = Path(__file__).resolve().parent.parent / "vvaharness" / "config" / "profiles"
_FLOOR_S = 1800

_CLOCKS = (
    ("step2", "deadline"), ("step2", "resume_timeout"), ("step2", "replay_timeout"),
    ("step2", "timeout"),
    ("step4", "deadline"), ("step4", "resume_timeout"), ("step4", "replay_timeout"),
    ("step6_verify", "batch_deadline"), ("step6_verify", "resume_timeout"),
    ("step6_verify", "replay_timeout"), ("step6_verify", "batch_wall_clock_ceiling"),
    ("step8", "deadline"), ("step8", "resume_timeout"), ("step8", "replay_timeout"),
)


def _defaults() -> dict[str, int]:
    return {f"{s}.{k}": _STEP_DEFAULTS[s][k] for s, k in _CLOCKS}


def test_every_stage_clock_defaults_to_at_least_thirty_minutes():
    assert all(v >= _FLOOR_S for v in _defaults().values()), _defaults()


def test_an_outer_clock_stays_above_the_clock_it_outlasts():
    d = _defaults()
    assert d["step2.timeout"] > d["step2.deadline"]
    assert d["step6_verify.batch_wall_clock_ceiling"] > d["step6_verify.batch_deadline"]


@pytest.mark.parametrize("profile", ["default", "semgrep", "sandbox", "advanced"])
def test_every_shipped_profile_loads_the_registered_clocks(profile):
    cfg = load(_PROFILES / f"{profile}.yaml")
    assert {f"{s}.{k}": getattr(getattr(cfg, s), k) for s, k in _CLOCKS} == _defaults()


def test_the_sandbox_profile_ends_a_contained_run_after_eight_hours():
    text = (_PROFILES / "sandbox.yaml").read_text(encoding="utf-8")
    assert "timeout_seconds: 28800" in text


def test_a_zero_clock_fails_to_load(tmp_path):
    """A stage clock cannot be turned off, so a session that hangs still ends."""
    zero = tmp_path / "zero.yaml"
    zero.write_text("step2:\n  deadline: 0\n", encoding="utf-8")
    with pytest.raises(ConfigPolicyError, match="step2.deadline must be a whole number"):
        load(zero)


def test_the_remediation_and_validation_clocks_default_to_an_hour(tmp_path):
    assert plugin_runner._TIMEOUT == 3600
    assert load_config(tmp_path).agent.timeout == 3600


def test_a_remediation_session_with_a_zero_clock_runs_to_completion(monkeypatch):
    async def finishes_later(prompt, options, *, verbose):
        await asyncio.sleep(0.05)
        return "verdict"

    monkeypatch.setattr(plugin_runner, "_consume_deepagents", finishes_later)
    assert asyncio.run(plugin_runner._consume_deepagents_bounded(
        "fix it", None, verbose=False, timeout=0)) == "verdict"
