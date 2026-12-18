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

"""A yes/no setting is refused unless it is a boolean: the readers take its truth value, so a
quoted "false" would turn the setting on."""
from __future__ import annotations

from pathlib import Path

import pytest

from vvaharness.config import ConfigPolicyError, apply_step1_overlay, load


@pytest.fixture(autouse=True)
def _no_local_overlay(monkeypatch):
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")


def _write(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    return path


def test_a_quoted_false_cannot_turn_fix_mode_on(tmp_path, monkeypatch):
    """Every refused key is named in one error with the file that set it, a key outside the stage
    defaults included."""
    monkeypatch.delenv("VVAHARNESS_NO_LOCAL_CONFIG")
    config = _write(tmp_path / "config.yaml", 'step_remediate:\n  enabled: "false"\n'
                                              'scan_progress:\n  enabled: "no"\n')
    overlay = _write(tmp_path / "config.local.yaml", "step2:\n  bash: 1\n")
    with pytest.raises(ConfigPolicyError) as refused:
        load(config)
    for source, key in ((config, "step_remediate.enabled"), (config, "scan_progress.enabled"),
                        (overlay, "step2.bash")):
        assert f"{source}: {key} (got" in str(refused.value)


def test_a_step1_config_file_cannot_set_a_yes_no_setting_to_text(tmp_path):
    cfg = load(_write(tmp_path / "config.yaml", "step1:\n  auto_exclude: false\n"))
    overlay = _write(tmp_path / "step1.yaml", "config_dedup:\n  promote_on_secret_hit: \"false\"\n")
    with pytest.raises(ConfigPolicyError, match=r"step1\.yaml: step1\.config_dedup\.promote_on_secret_hit"):
        apply_step1_overlay(cfg, overlay)
