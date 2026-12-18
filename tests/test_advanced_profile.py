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

"""Every knob a shipped profile names is real and read; advanced.yaml lists them all."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from vvaharness import config as config_mod
from vvaharness.config import _STEP_DEFAULTS, _deep_merge, read_primary
from vvaharness.scope.walk import _DEDUP_DEFAULTS

_PKG = Path(__file__).resolve().parents[1] / "vvaharness"
_PROFILES = _PKG / "config/profiles"
_SHIPPED = ("default", "semgrep", "advanced")
_MODEL = "claude-opus-5-5"
_TIER = "high"
_PINNED_TIER = "step_validate.effort"

_PROVIDER = "backends/harness/provider_routing.py"
_TLS = "backends/harness/deepagents/options/model_building.py"

#: Knobs the registry leaves to code defaults, each with the module that reads it.
#: Registered knobs need no entry: test_config_read_api proves every one has a knob() read.
_READ_BY = {
    **dict.fromkeys(("sdk.api_key", "sdk.base_url", "openai.api_key", "openai.base_url"), _PROVIDER),
    **dict.fromkeys(("sdk.verify_ssl", "sdk.ca_cert", "sdk.client_cert", "sdk.no_proxy",
                     "openai.verify_ssl", "openai.ca_cert", "openai.client_cert",
                     "openai.no_proxy"), _TLS),
    "sdk.cache_markers": "backends/llm/cache.py",
    "sdk.plugins": "sdk/loading.py",
    "openai.organization": "backends/llm/openai.py",
    **dict.fromkeys(("cli.verify_ssl", "cli.ca_cert", "cli.no_proxy", "cli.effort"),
                    "backends/llm/cli/env.py"),
    **dict.fromkeys(("batch.git_token", "batch.git_base_url", "batch.skip_repo_patterns"),
                    "orchestrator/batch.py"),
    **dict.fromkeys(("inject.cve_file", "inject.controls_file"), "orchestrator/scan/core.py"),
    "inject.cmdb_file": "orchestrator/cmdb.py",
    **dict.fromkeys(("output.ingest_url", "output.ingest_token", "output.ingest_verify"),
                    "orchestrator/scan/reporting.py"),
    "output.preserve_on_cleanup": "orchestrator/cleanup.py",
    **dict.fromkeys(("scan_progress.enabled", "scan_progress.style"), "util/scan_progress.py"),
    **dict.fromkeys(("step1.exclude_dirs", "step1.exclude_exts", "step1.exclude_globs"),
                    "scope/walk.py"),
    "step_remediate.allowed_tools": "remediation_agent/plugin_runner/helpers.py",
    "step_validate.allowed_tools": "validation/cli/_model.py",
}

#: Model roles, each with the module that routes it; a role's id, via and provider are its spec.
_ROLE_READ_BY = {
    **dict.fromkeys((f"models.{role}" for role in (
        "autoexclude", "threatmodel", "deepdive", "verify", "chain", "remediate")),
        "backends/llm/registry.py"),
    **dict.fromkeys((f"models.exploit_verification.{role}" for role in (
        "attacker", "judge", "classify", "mapper")), "backends/llm/registry.py"),
    **dict.fromkeys((f"models.validate.{role}" for role in (
        "orchestrator", "security_architect", "penetration_tester", "cross_repo_analyzer")),
        "validation/cli/_model.py"),
}

#: Per profile section, the settings default.yaml and semgrep.yaml list beside `effort`.
_LISTED = {
    "step1": ("max_file_kb", "auto_exclude", "auto_exclude_effort", "auto_exclude_protect_templates",
              "auto_exclude_protect_key_material", "auto_exclude_protect_secrets",
              "auto_exclude_protect_graph_sinks"),
    "step2": ("effort", "max_turns", "max_model_calls", "deadline", "resume_timeout",
              "replay_timeout", "timeout", "graph_tool_budget"),
    "step4": ("effort", "max_turns", "max_model_calls", "deadline", "resume_timeout",
              "replay_timeout", "graph_tool_budget", "cwe_tool_budget"),
    "step6_verify": ("effort", "max_turns", "max_model_calls", "batch_deadline", "resume_timeout",
                     "replay_timeout", "batch_wall_clock_ceiling", "graph_tool_budget"),
    "step6_exploit_verification": ("enabled", "classify.effort", "mapper.effort",
                                   "attacker.effort", "judge.effort"),
    "step7_dedup": ("per_sink_keep", "merge_same_control"),
    "step8": ("effort", "max_turns", "deadline", "resume_timeout", "replay_timeout",
              "graph_tool_budget"),
    "step_validate": ("enabled", "effort"),
    "step_remediate": ("enabled",),
    "diff_scan": ("relabel_link",),
}


def _leaves(tree: object, prefix: str = "") -> dict[str, object]:
    """Dotted paths of the leaf values under *tree*; an empty mapping holds none."""
    if isinstance(tree, dict):
        out: dict[str, object] = {}
        for key, value in tree.items():
            out.update(_leaves(value, f"{prefix}{key}."))
        return out
    return {prefix[:-1]: list(tree) if isinstance(tree, (list, tuple)) else tree}


def _plain(value: object) -> object:
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


def _written(profile: str) -> dict[str, object]:
    return _leaves(yaml.safe_load((_PROFILES / f"{profile}.yaml").read_text(encoding="utf-8")))


def _effective(profile: str) -> dict[str, object]:
    return _leaves(_plain(_deep_merge(_STEP_DEFAULTS, read_primary(_PROFILES / f"{profile}.yaml"))))


def _dedup_paths() -> dict[str, object]:
    return {f"step1.config_dedup.{key}": _plain(value) for key, value in _DEDUP_DEFAULTS.items()}


def _reader(path: str) -> tuple[str | None, str]:
    """The module that reads *path*, and the name it must mention."""
    if path.startswith("models."):
        role = path.rsplit(".", 1)[0]
        return _ROLE_READ_BY.get(role), role.rsplit(".", 1)[-1]
    return _READ_BY.get(path), path.rsplit(".", 1)[-1]


def test_advanced_profile_sets_every_knob() -> None:
    knobs = set(_leaves(_STEP_DEFAULTS)) | set(_READ_BY) | set(_dedup_paths())
    missing = sorted(knobs - set(_written("advanced")))
    assert not missing, missing


@pytest.mark.parametrize("profile", _SHIPPED)
def test_every_knob_a_profile_names_is_registered_or_read(profile: str) -> None:
    registered = set(_leaves(_STEP_DEFAULTS))
    unread = []
    for path in _written(profile):
        if path in registered or path in _dedup_paths():
            continue
        module, name = _reader(path)
        if module is None or not re.search(rf"\b{name}\b", (_PKG / module).read_text("utf-8")):
            unread.append(path)
    assert not unread, unread


def test_advanced_profile_config_dedup_equals_the_code_defaults() -> None:
    written = {k: v for k, v in _written("advanced").items() if k.startswith("step1.config_dedup.")}
    assert written == _dedup_paths()


def test_advanced_profile_behaves_like_default() -> None:
    advanced, default = _effective("advanced"), _effective("default")
    assert {k: advanced.get(k) for k in default} == default
    assert set(advanced) - set(default) <= set(_READ_BY) | set(_dedup_paths())


def test_advanced_profile_loads_without_a_retired_key_warning(monkeypatch, capsys) -> None:
    monkeypatch.setattr(config_mod, "_WARNED_RETIRED", set())
    monkeypatch.setenv(config_mod.NO_LOCAL_CONFIG_ENV, "1")
    config_mod.load(_PROFILES / "advanced.yaml")
    assert "retired" not in capsys.readouterr().err.lower()


def test_every_advanced_knob_has_a_one_line_description() -> None:
    lines = (_PROFILES / "advanced.yaml").read_text(encoding="utf-8").splitlines()
    bare = [line.strip() for i, line in enumerate(lines)
            if re.match(r"\s*[A-Za-z_]\w*:", line) and not lines[i - 1].lstrip().startswith("#")]
    assert not bare, bare


@pytest.mark.parametrize("profile", ["default", "semgrep"])
def test_shipped_profiles_list_the_stage_settings(profile: str) -> None:
    written, registry = _written(profile), _leaves(_STEP_DEFAULTS)
    listed = [f"{section}.{key}" for section, keys in _LISTED.items() for key in keys]
    assert not [k for k in listed if k not in written]
    stale = {k: written[k] for k in listed
             if not k.endswith("effort") and _plain(written[k]) != _plain(registry[k])}
    assert not stale, stale


@pytest.mark.parametrize("profile", _SHIPPED)
def test_every_model_and_effort_a_profile_sets_is_the_chosen_one(profile: str) -> None:
    written = _written(profile)
    ids = {k: v for k, v in written.items() if k.startswith("models.") and k.endswith(".id")}
    tiers = {k: v for k, v in written.items() if k.endswith("effort") and k != _PINNED_TIER}
    assert set(ids.values()) == {_MODEL}, ids
    assert set(tiers.values()) == {_TIER}, tiers
    # The personas run with no reasoning tier unless a profile opts in.
    assert written[_PINNED_TIER] is None


@pytest.mark.parametrize("profile", _SHIPPED)
def test_remediation_validation_and_exploit_verification_are_off(profile: str) -> None:
    written = _written(profile)
    assert written["step_remediate.enabled"] is False
    assert written["step_validate.enabled"] is False
    assert written["step6_exploit_verification.enabled"] in ("auto", False)
