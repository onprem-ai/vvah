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

"""diff_scan.* config validation: hard-fail-at-load, modeled on
_check_refusal_retries. Scope knobs here are load-bearing for the coverage
invariant, so a silently-ignored typo is unacceptable."""
from __future__ import annotations

from pathlib import Path

import pytest

from vvaharness.config import ConfigPolicyError, load


def _write(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "config.yaml"
    p.write_text(body, encoding="utf-8")
    return p


def test_diff_scan_defaults_present_when_key_omitted(tmp_path):
    cfg = load(_write(tmp_path, "models:\n  deepdive: claude-opus-4-7\n"))
    assert cfg.diff_scan.closure_depth == 2
    assert cfg.diff_scan.max_changed_ratio == 0.07
    assert cfg.diff_scan.threshold_action == "full"
    assert cfg.diff_scan.require_reference is False
    assert cfg.diff_scan.relabel_link is True
    assert cfg.diff_scan.max_reference_age_days is None


def test_diff_scan_accepts_valid_overrides(tmp_path):
    cfg = load(_write(tmp_path, (
        "diff_scan:\n"
        "  closure_depth: 4\n"
        "  max_changed_ratio: 0.2\n"
        "  threshold_action: fail\n"
        "  require_reference: true\n"
        "  relabel_link: true\n"
        "  max_reference_age_days: 30\n"
    )))
    assert cfg.diff_scan.closure_depth == 4
    assert cfg.diff_scan.max_changed_ratio == 0.2
    assert cfg.diff_scan.threshold_action == "fail"
    assert cfg.diff_scan.require_reference is True
    assert cfg.diff_scan.relabel_link is True
    assert cfg.diff_scan.max_reference_age_days == 30


def test_diff_scan_must_be_a_mapping(tmp_path):
    with pytest.raises(ConfigPolicyError, match="diff_scan must be a mapping"):
        load(_write(tmp_path, "diff_scan: not-a-mapping\n"))


@pytest.mark.parametrize("depth", [-1, 11, 3.5])
def test_closure_depth_out_of_range_refused(tmp_path, depth):
    with pytest.raises(ConfigPolicyError, match="closure_depth"):
        load(_write(tmp_path, f"diff_scan:\n  closure_depth: {depth}\n"))


def test_closure_depth_bool_refused(tmp_path):
    # bool is an int subclass: `true` must not silently read as the integer 1.
    with pytest.raises(ConfigPolicyError, match="closure_depth"):
        load(_write(tmp_path, "diff_scan:\n  closure_depth: true\n"))


def test_closure_depth_boundary_values_accepted(tmp_path):
    assert load(_write(tmp_path, "diff_scan:\n  closure_depth: 0\n")).diff_scan.closure_depth == 0
    assert load(_write(tmp_path, "diff_scan:\n  closure_depth: 10\n")).diff_scan.closure_depth == 10


@pytest.mark.parametrize("ratio", [-0.1, 1.1])
def test_max_changed_ratio_out_of_range_refused(tmp_path, ratio):
    with pytest.raises(ConfigPolicyError, match="max_changed_ratio"):
        load(_write(tmp_path, f"diff_scan:\n  max_changed_ratio: {ratio}\n"))


def test_max_changed_ratio_seven_percent_as_bare_seven_refused(tmp_path):
    # The exact mistake the error message calls out: `7` meaning "7%" is a 100x scope error.
    with pytest.raises(ConfigPolicyError, match="max_changed_ratio"):
        load(_write(tmp_path, "diff_scan:\n  max_changed_ratio: 7\n"))


def test_max_changed_ratio_bool_refused(tmp_path):
    with pytest.raises(ConfigPolicyError, match="max_changed_ratio"):
        load(_write(tmp_path, "diff_scan:\n  max_changed_ratio: true\n"))


def test_max_changed_ratio_accepts_int_boundary(tmp_path):
    assert load(_write(tmp_path,
                       "diff_scan:\n  max_changed_ratio: 1\n")).diff_scan.max_changed_ratio == 1


def test_threshold_action_invalid_enum_refused(tmp_path):
    with pytest.raises(ConfigPolicyError, match="threshold_action"):
        load(_write(tmp_path, "diff_scan:\n  threshold_action: ignore\n"))


def test_require_reference_non_bool_refused(tmp_path):
    with pytest.raises(ConfigPolicyError, match="require_reference"):
        load(_write(tmp_path, "diff_scan:\n  require_reference: yes-please\n"))


def test_relabel_link_non_bool_refused(tmp_path):
    with pytest.raises(ConfigPolicyError, match="relabel_link"):
        load(_write(tmp_path, "diff_scan:\n  relabel_link: sometimes\n"))


def test_merge_same_control_non_bool_refused(tmp_path):
    with pytest.raises(ConfigPolicyError, match="merge_same_control"):
        load(_write(tmp_path, "step7_dedup:\n  merge_same_control: \"false\"\n"))


def test_max_reference_age_days_negative_refused(tmp_path):
    with pytest.raises(ConfigPolicyError, match="max_reference_age_days"):
        load(_write(tmp_path, "diff_scan:\n  max_reference_age_days: -1\n"))


def test_max_reference_age_days_bool_refused(tmp_path):
    with pytest.raises(ConfigPolicyError, match="max_reference_age_days"):
        load(_write(tmp_path, "diff_scan:\n  max_reference_age_days: false\n"))


def test_max_reference_age_days_null_is_valid(tmp_path):
    cfg = load(_write(tmp_path, "diff_scan:\n  max_reference_age_days: null\n"))
    assert cfg.diff_scan.max_reference_age_days is None
