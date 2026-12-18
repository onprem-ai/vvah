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

"""The per-stage harness-profile seam: resolution, isolation, and the shipped graph-first table."""

from __future__ import annotations

import pytest
from deepagents.profiles.harness.harness_profiles import (
    _HARNESS_PROFILES,
    _ensure_harness_profiles_loaded,
    _get_harness_profile,
)

from vvaharness.backends.harness.deepagents import profiles as prof
from vvaharness.backends.harness.deepagents.options.graph_builder import (
    _restaged_harness_profiles,
)
from vvaharness.backends.harness.models import Provider

_GLM = "openai:glm-5.2"
_S2 = "s2-threatmodel"


@pytest.fixture(autouse=True)
def _registered():
    prof.register_vvah_harness_profiles()
    _ensure_harness_profiles_loaded()
    saved = dict(_HARNESS_PROFILES)
    yield
    _HARNESS_PROFILES.clear()
    _HARNESS_PROFILES.update(saved)


def _stage_table(monkeypatch, table: dict[str, dict[str, str]]) -> None:
    monkeypatch.setattr(prof, "_STAGE_SUFFIX", table)


def test_stage_table_ships_graph_first_for_the_agentic_detection_stages_only():
    assert prof.STAGE_PROFILE_KEYS == ("s2-threatmodel", "s4-deepdive", "s6-verify", "s8-chain")
    for stage in prof.STAGE_PROFILE_KEYS:
        assert set(prof._STAGE_SUFFIX[stage]) == set(prof.GRAPH_FIRST_PROVIDERS)


def test_other_stages_change_no_suffix_under_the_shipped_table():
    for stage in ("s1-autoexclude", "s7-dedup", "agent", None):
        for key in dict(_HARNESS_PROFILES):
            assert prof.stage_profile_suffix(stage, key) is None


def test_an_override_reaches_only_its_own_stage_and_provider(monkeypatch):
    _stage_table(monkeypatch, {_S2: {"openai": "SENTINEL"}})
    with _restaged_harness_profiles(_S2, blank=False):
        assert _get_harness_profile(_GLM).system_prompt_suffix == "SENTINEL"
        assert _get_harness_profile("openai:another-id").system_prompt_suffix == "SENTINEL"
    for stage in ("s4-deepdive", "s6-verify", "agent"):
        with _restaged_harness_profiles(stage, blank=False):
            assert _get_harness_profile(_GLM).system_prompt_suffix == prof._INVESTIGATION_FLOOR


def test_an_unshipped_model_gets_its_providers_stage_suffix():
    with _restaged_harness_profiles(_S2, blank=False):
        got = _get_harness_profile(f"{Provider.ANTHROPIC.value}:any-unshipped-id").system_prompt_suffix
    assert prof._STAGE_LINE[_S2] in got


def test_blank_still_wins_over_a_stage_override(monkeypatch):
    _stage_table(monkeypatch, {_S2: {"openai": "SENTINEL"}})
    with _restaged_harness_profiles(_S2, blank=True):
        assert all(not p.system_prompt_suffix for p in _HARNESS_PROFILES.values())


def test_the_registry_is_restored_when_the_build_raises(monkeypatch):
    _stage_table(monkeypatch, {_S2: {"openai": "SENTINEL"}})
    originals = dict(_HARNESS_PROFILES)
    with pytest.raises(RuntimeError, match="boom"), _restaged_harness_profiles(_S2, blank=False):
        raise RuntimeError("boom")
    for key, original in originals.items():
        assert _HARNESS_PROFILES[key] is original
