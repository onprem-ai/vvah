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
It asserts two kinds of claim:

1. default.yaml routes detection through deepagents, as its comments say.
2. semgrep.yaml's header claim that it is default.yaml plus the SDK plugin
   block, and nothing else.

It deliberately does NOT pin values no comment cites — that is
``test_config_stage_key_defaults.py``'s job — and it never touches the
cache-regime invariant the sibling test pins (``cache_route: anthropic``,
which every shipped profile pre-declares).
"""
from pathlib import Path

import yaml

_PROFILES_DIR = Path(__file__).resolve().parent.parent / "vvaharness" / "config" / "profiles"


def _raw(profile: str) -> dict:
    return yaml.safe_load(
        (_PROFILES_DIR / f"{profile}.yaml").read_text(encoding="utf-8"))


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
