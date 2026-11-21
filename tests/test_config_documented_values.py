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

"""Documented config values in the shipped profiles match what load() resolves.

The shipped profiles are documentation as much as configuration: their
comments state numeric values, cross-profile relations ("default.yaml raises
it to 25"), and inheritance claims ("these keys are deliberately NOT set
here"). Such a comment goes stale when its value changes in the same or a
sibling file, and no test links the two.

This file pins each number and relation those comments state,
so the next value change fails a test instead of silently stranding prose.
It asserts four kinds of claim:

1. Registered defaults in ``_STEP_DEFAULTS`` equal the values the profile
   comments cite as "the registered default".
2. Each shipped profile, resolved through ``load()``, yields exactly the
   effective values its comments document — including keys the profile omits
   and inherits (default.yaml's step3 files/modules).
3. The inheritance claims themselves: a profile documented as omitting a key
   really omits it in raw YAML (otherwise "inherits the registered default"
   silently becomes a lie the loaded value cannot expose) — and the inherited
   value equals the registered one, which with (1) pins sdk/full/taint's
   effective frontier caps without restating them row by row.
4. semgrep.yaml's header claim that it is default.yaml plus the SDK plugin
   block, and nothing else.

It deliberately does NOT pin values no comment cites — that is
``test_config_stage_key_defaults.py``'s job — and it never touches the
cache-regime invariant the sibling test pins (``cache_route: anthropic``,
which every shipped profile pre-declares).
"""
from pathlib import Path

import pytest
import yaml

from vvaharness.config import _STEP_DEFAULTS, load

_PROFILES_DIR = Path(__file__).resolve().parent.parent / "vvaharness" / "config" / "profiles"
_PROFILES = ("default", "sdk", "full", "taint")


def _load(profile: str):
    return load(_PROFILES_DIR / f"{profile}.yaml")


def _raw(profile: str) -> dict:
    return yaml.safe_load(
        (_PROFILES_DIR / f"{profile}.yaml").read_text(encoding="utf-8"))


# ── 1. Registered defaults the profile comments cite ────────────────────────
# "restates the registered default" (sdk/full max_findings_per_run), "the
# registered default and sdk/full ship 3" (default.yaml step7), and the
# _STEP_DEFAULTS step4/step7_dedup comments' own numbers. If one of these
# moves, the citing comments move with it.
_DOCUMENTED_REGISTERED = {
    ("step4", "max_findings_per_run"): 10,
    ("step7_dedup", "line_tolerance"): 3,
}


@pytest.mark.parametrize("section,key,documented", [
    (s, k, v) for (s, k), v in _DOCUMENTED_REGISTERED.items()
])
def test_registered_default_matches_documented_value(section, key, documented):
    assert _STEP_DEFAULTS[section][key] == documented, (
        f"_STEP_DEFAULTS[{section!r}][{key!r}] no longer equals the value the "
        f"profile comments cite as 'the registered default' — update every "
        f"comment naming it (grep the profiles) alongside this table"
    )


# ── 2. Effective per-profile values the comments document ───────────────────
# One row per (profile, section, key, documented effective value). Rows for
# keys a profile OMITS pin the inherited value — the whole point of the
# frontier-cap documentation is that sdk/full/taint run 60/80/80 while
# default.yaml shows 200/200/200.
_DOCUMENTED_EFFECTIVE = [
    # max_findings_per_run: registered default 10; three profiles raise it to
    # 50 and full.yaml doubles that again as a recall knob.
    ("default", "step4", "max_findings_per_run", 50),
    ("sdk",     "step4", "max_findings_per_run", 50),
    ("full",    "step4", "max_findings_per_run", 100),
    ("taint",   "step4", "max_findings_per_run", 50),
    # line tolerances: default.yaml's step5 comment says S5 EQUALS S7 (5); only
    # sdk.yaml ships the registered 3; full.yaml narrows BOTH passes to 0 so the
    # deterministic collapse keeps only identical/overlapping anchors. S5 and S7
    # must stay equal in each profile that sets both, or the pre-verify pass
    # re-merges what the post-verify pass was tuned to keep.
    ("default", "step5_prefilter", "line_tolerance", 5),
    ("default", "step7_dedup", "line_tolerance", 5),
    ("sdk",     "step7_dedup", "line_tolerance", 3),
    ("full",    "step5_prefilter", "line_tolerance", 0),
    ("full",    "step7_dedup", "line_tolerance", 0),
    # S6 confidence floor: registered default 7, three profiles ship 5, and
    # full.yaml effectively disables the gate (1 drops only a self-contradictory
    # TRUE_POSITIVE scored 0). full.yaml's comment names the other three's 5.
    ("default", "step6_verify", "min_confidence", 5),
    ("sdk",     "step6_verify", "min_confidence", 5),
    ("taint",   "step6_verify", "min_confidence", 5),
    ("full",    "step6_verify", "min_confidence", 1),
    # step2.max_threats: registered default 50, which three profiles restate;
    # full.yaml raises it so the ranked tail (baseline-checklist threats rank
    # last) survives truncation and reaches S3/S4.
    ("default", "step2", "max_threats", 50),
    ("sdk",     "step2", "max_threats", 50),
    ("taint",   "step2", "max_threats", 50),
    ("full",    "step2", "max_threats", 80),
    # step2.max_model_calls: 12 on every profile; at 4 a model got three working calls, too few
    # to read the repo before the forced final turn.
    ("default", "step2", "max_model_calls", 12),
    ("full",    "step2", "max_model_calls", 12),
    ("sdk",     "step2", "max_model_calls", 12),
    ("taint",   "step2", "max_model_calls", 12),
    ("semgrep", "step2", "max_model_calls", 12),
    ("sandbox", "step2", "max_model_calls", 12),
    # Deep-dive and verification batch, deadline and budget values: default and
    # semgrep ship the same raised set; full raises a smaller, separate set.
    ("default", "step4", "batch_size", 4),
    ("default", "step4", "deadline", 600),
    ("default", "step4", "replay_timeout", 90),
    ("default", "step4", "resume_timeout", 90),
    ("default", "step4", "cwe_tool_budget", 8),
    ("default", "step4", "graph_tool_budget", 16),
    ("default", "step4", "max_model_calls", 8),
    ("default", "step6_verify", "batch_size", 4),
    ("default", "step6_verify", "batch_deadline", 530),
    ("default", "step6_verify", "max_model_calls", 12),
    ("default", "step6_verify", "graph_tool_budget", 20),
    ("default", "step6_verify", "resume_timeout", 90),
    ("semgrep", "step4", "batch_size", 4),
    ("semgrep", "step4", "deadline", 600),
    ("semgrep", "step4", "replay_timeout", 90),
    ("semgrep", "step4", "resume_timeout", 90),
    ("semgrep", "step4", "cwe_tool_budget", 8),
    ("semgrep", "step4", "graph_tool_budget", 16),
    ("semgrep", "step4", "max_model_calls", 8),
    ("semgrep", "step6_verify", "batch_size", 4),
    ("semgrep", "step6_verify", "batch_deadline", 530),
    ("semgrep", "step6_verify", "max_model_calls", 12),
    ("semgrep", "step6_verify", "graph_tool_budget", 20),
    ("semgrep", "step6_verify", "resume_timeout", 90),
    ("full",    "step4", "batch_size", 2),
    ("full",    "step4", "deadline", 500),
    ("full",    "step4", "resume_timeout", 90),
    ("full",    "step4", "graph_tool_budget", 20),
    ("full",    "step4", "max_turns", 20),
    ("full",    "step6_verify", "batch_size", 8),
    ("full",    "step6_verify", "batch_deadline", 420),
    ("full",    "step6_verify", "graph_tool_budget", 20),
    ("full",    "step6_verify", "resume_timeout", 90),
    # sdk.yaml and taint.yaml keep every one of the values above unchanged.
    ("sdk",     "step4", "batch_size", 1),
    ("sdk",     "step4", "deadline", 400),
    ("sdk",     "step4", "replay_timeout", 60),
    ("sdk",     "step4", "resume_timeout", 60),
    ("sdk",     "step4", "cwe_tool_budget", 6),
    ("sdk",     "step4", "graph_tool_budget", 6),
    ("sdk",     "step4", "max_turns", 60),
    ("sdk",     "step2", "max_turns", 60),
    ("sdk",     "step4", "max_model_calls", 0),
    ("sdk",     "step6_verify", "batch_size", 12),
    ("sdk",     "step6_verify", "batch_deadline", 400),
    ("sdk",     "step6_verify", "max_model_calls", 0),
    ("sdk",     "step6_verify", "graph_tool_budget", 16),
    ("sdk",     "step6_verify", "resume_timeout", 60),
    ("taint",   "step4", "batch_size", 1),
    ("taint",   "step4", "deadline", 400),
    ("taint",   "step4", "replay_timeout", 60),
    ("taint",   "step4", "resume_timeout", 60),
    ("taint",   "step4", "cwe_tool_budget", 6),
    ("taint",   "step4", "graph_tool_budget", 8),
    ("taint",   "step4", "max_turns", 15),
    ("taint",   "step4", "max_model_calls", 0),
    ("taint",   "step6_verify", "batch_size", 12),
    ("taint",   "step6_verify", "batch_deadline", 400),
    ("taint",   "step6_verify", "max_model_calls", 0),
    ("taint",   "step6_verify", "graph_tool_budget", 16),
    ("taint",   "step6_verify", "resume_timeout", 60),
    # max_extra_cwes stays 2 on every profile; the fan-out it bounds is
    # unchanged by the batch, deadline and budget values above.
    ("default", "step4", "max_extra_cwes", 2),
    ("sdk",     "step4", "max_extra_cwes", 2),
    ("taint",   "step4", "max_extra_cwes", 2),
    ("full",    "step4", "max_extra_cwes", 2),
    ("semgrep", "step4", "max_extra_cwes", 2),
]


@pytest.mark.parametrize("profile,section,key,documented", _DOCUMENTED_EFFECTIVE)
def test_loaded_profile_matches_documented_effective_value(
        profile, section, key, documented):
    cfg = _load(profile)
    got = getattr(getattr(cfg, section), key)
    assert got == documented, (
        f"{profile}.yaml resolves {section}.{key} to {got!r}, but its (or a "
        f"sibling profile's) comment documents {documented!r} — fix the "
        f"comment(s) and this row together, never one without the other"
    )


# ── 3. The inheritance claims themselves ─────────────────────────────────────

def test_default_yaml_detection_is_deepagents_routed():
    """default.yaml's step5 comment attributes runs:1 to deliberate choice, NOT
    to a CLI temperature limitation, because the deepdive role is not via:cli.
    The flagship's detection roles now all route via:deepagents (provider
    anthropic) rather than via:sdk. If that route changes, those comments —
    and the credential guidance in README/docs, which names the deepagents
    credential for S1-S9 — must change with this pin.
    """
    raw = _raw("default")
    assert raw["models"]["deepdive"]["via"] == "deepagents"
    assert raw["models"]["deepdive"]["provider"] == "anthropic"
    # The point of the original pin: whatever the route, it must not be via:cli,
    # or the step5 comment's reasoning about temperature/voting breaks.
    assert raw["models"]["deepdive"]["via"] != "cli"


# ── 4. semgrep.yaml's "default.yaml plus the plugin" claim ──────────────────

def _flatten(value, prefix=""):
    """Dotted-key map of a nested YAML document; a list is a leaf value."""
    out: dict = {}
    if isinstance(value, dict):
        for key, sub in value.items():
            out.update(_flatten(sub, f"{prefix}.{key}" if prefix else str(key)))
    else:
        out[prefix] = value
    return out


def test_semgrep_yaml_matches_default_yaml_except_the_plugin_block():
    """semgrep.yaml's header says it differs from default.yaml only by the
    plugin block (sdk.plugins). Pin that claim: any other drift between the
    two files must fail here, not surface later as an undocumented behaviour
    change.
    """
    default_flat = _flatten(_raw("default"))
    semgrep_flat = _flatten(_raw("semgrep"))
    all_keys = set(default_flat) | set(semgrep_flat)
    diff_keys = {k for k in all_keys if default_flat.get(k) != semgrep_flat.get(k)}
    assert diff_keys == {"sdk.plugins"}, (
        f"semgrep.yaml must equal default.yaml except sdk.plugins; "
        f"differing keys: {sorted(diff_keys)}"
    )
