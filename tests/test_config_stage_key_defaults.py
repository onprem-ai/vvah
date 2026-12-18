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

"""Stage configuration keys are registered with their defaults.

``Config`` is not a permissive attribute bag: ``Config.__getattr__`` raises
``AttributeError`` for any key absent from the loaded mapping
(config/__init__.py:56-67). So the silence this file guards against does not
come from ``Config`` swallowing typos. It comes from the pipeline's call
convention, ``getattr(cfg.stepN, key, default)``, which substitutes ``default``
for any unknown key — typo or otherwise — with no error at all.

Registering a key in ``_STEP_DEFAULTS`` does not change that convention. What it
buys is that the key flows through ``_deep_merge(_STEP_DEFAULTS, raw)``
(in ``load``, `~config/__init__.py:272`) as the base for *every* profile, including
user-authored ones that never mention it, rather than only the shipped profiles
that happen to set it. An unregistered key is therefore undiscoverable and
un-overridable for anyone not editing a bundled profile.

Scope is deliberately limited to the keys registered alongside this test. A
blanket "every ``getattr`` must have a ``_STEP_DEFAULTS`` entry" scan would fail
on the many intentional inline-default scalars elsewhere in the pipeline, for
reasons unrelated to what this file is checking.
"""
from pathlib import Path

import pytest

from vvaharness.config import _STEP_DEFAULTS, Config, load

_PROFILES_DIR = Path(__file__).resolve().parent.parent / "vvaharness" / "config" / "profiles"

# The keys registered alongside this test, grouped by _STEP_DEFAULTS section.
_NEW_KEYS: dict[str, dict[str, object]] = {
    "step2": {
        # allowed_tools is replace-merged (step2 has no append semantics) and
        # re-validated in the stage against {Read, Glob, Grep}.
        # A tuple, deliberately: _STEP_DEFAULTS values are assigned by object
        # into every load()'d config, so a mutable default would be shared
        # process-wide and one in-place mutation would poison later loads.
        "allowed_tools": ("Read", "Grep"),
        "graph_tools": True,
        # Kill switch for the bounded hollow-threat-model re-invocation.
        "empty_retry": True,
    },
    # The stage control knobs. Most are kill switches whose OFF state
    # restores pre-feature output, so the DEFAULT is the contract: a profile or
    # a _STEP_DEFAULTS edit that flips one silently changes what every scan
    # ships. `require_graph` is the boolean registered OFF (an opt-in), and a
    # profile turning it on is exactly the drift this pins.
    "step1": {"auto_exclude_protect_templates": True,
             "auto_exclude_protect_key_material": True,
             "auto_exclude_protect_secrets": True,
             "auto_exclude_protect_graph_sinks": True},
    "step5_prefilter": {"sink_reanchor": True,
                        "sink_reanchor_max_move_lines": 40},
    "step4": {"allowed_tools": ("Read", "Glob", "Grep"), "split_retry": True},
    "step6_verify": {"batch_wall_clock_ceiling": 2400,
                     "trait_stamps": True,
                     "split_retry": True,
                     "require_graph": False},
    "step7_dedup": {"per_sink_keep": True, "merge_same_control": True},
    "step8": {"chain_quality_checks": True, "chain_dedup": True},
    "step9": {"duplicate_result_guard": True},
    "output": {"posture_channel": True},
    # The `cli:` gateway block. ONLY mcp_tools is registered: the TLS/effort keys
    # are read straight off the profile node, and a missing `cli:` block must stay
    # "no CLI settings" rather than a synthesized one. mcp_tools is different
    # because a STAGE asks about it before dispatching (S2's graph-tool gate,
    # preflight's step4 tool-seam gate, dispatch_agentic's bridge branch), so it
    # needs a value even in a hand-written config with no `cli:` block at all.
    # ON: the alternative is an agentic session whose prompt advertises tools it
    # cannot call — the exact hole the bridge closes.
    # restricted is the read jail: without `--restricted` a via:cli detection session
    # reads any file the operator can, which is the
    # cwd-jail every other route already has. ON is therefore the contract, and the only
    # reason to turn it off is an apiKeyHelper in user settings, which the flag ignores.
    "cli": {"mcp_tools": True, "restricted": True},
}

# Top-level (not per-step) new keys. `cache_min_block_tokens` defaults to
# None — "use the published per-model minimum" — because a single global
# number is wrong in both directions across the model range (512 to 4096);
# a configured integer is an operator override for a gateway that enforces
# its own floor. `cache_route` defaults to "auto" so behaviour without the
# key is exactly the host detection, fail-closed included; the shipped
# profiles declare their regime.
_NEW_TOP_LEVEL_KEYS: dict[str, object] = {
    "cache_min_block_tokens": None,
    "cache_markers": "on",
    "cache_route": "auto",
    "refusal_retries": 1,
}


@pytest.mark.parametrize("section,key,default", [
    (section, key, default)
    for section, keys in _NEW_KEYS.items()
    for key, default in keys.items()
])
def test_new_key_registered_in_step_defaults(section, key, default):
    """Each new key has a _STEP_DEFAULTS entry with the stated default, which
    is what makes it reachable from a user-authored profile that never mentions
    it (see the module docstring)."""
    assert section in _STEP_DEFAULTS, f"missing section {section!r} in _STEP_DEFAULTS"
    assert key in _STEP_DEFAULTS[section], (
        f"{section}.{key} not registered in _STEP_DEFAULTS — a user profile "
        f"that omits it would silently fall back to whatever default the "
        f"call site's getattr(...) happens to hard-code, not this one"
    )
    assert _STEP_DEFAULTS[section][key] == default


# The control knobs, set explicitly or inherited from _STEP_DEFAULTS; the resolved
# value is what is pinned. Scoped to this set deliberately: the step2 keys above
# include replace-merged sequence keys whose YAML shape may differ from the
# registered tuple, which is a separate contract.
_CONTROL_KNOBS: list[tuple[str, str, object]] = [
    (section, key, default)
    for section, keys in _NEW_KEYS.items() if section != "step2"
    for key, default in keys.items()
] + [("step2", "empty_retry", True)]


# A profile in this exemption set raises the named knob on purpose; its value is
# pinned exactly in tests/test_config_documented_values.py instead.
_CONTROL_KNOB_EXEMPTIONS: set[tuple[str, str, str]] = set()


@pytest.mark.parametrize("profile", ["default"])
def test_every_shipped_profile_resolves_the_control_knobs(profile):
    """Each knob resolves to its registered default through ``load()`` on every
    shipped profile. This is what the ``_STEP_DEFAULTS`` test above cannot see:
    a profile may restate a key with the WRONG value, and the merge lets the
    profile win. The registered default is the shipped contract for every
    profile parametrized above."""
    cfg = load(_PROFILES_DIR / f"{profile}.yaml")
    for section, key, default in _CONTROL_KNOBS:
        if (profile, section, key) in _CONTROL_KNOB_EXEMPTIONS:
            continue
        got = getattr(getattr(cfg, section), key)
        assert got == default, (
            f"{profile}.yaml resolves {section}.{key} to {got!r}, expected "
            f"{default!r} — a shipped profile disagreeing with the registered "
            f"default changes what every scan using it emits"
        )


# The per-stage effort knobs, all registered as "high" (matching S2/S4). The
# checks below pin the registry entry itself and the value every shipped profile
# resolves to (high). A path is (section, [subsection,] key); the nested ones are the EV roles.
_EFFORT_KNOBS: list[tuple[str, ...]] = [
    ("step1", "auto_exclude_effort"),
    ("step6_verify", "effort"),
    ("step6_exploit_verification", "classify", "effort"),
    ("step6_exploit_verification", "mapper", "effort"),
    ("step6_exploit_verification", "attacker", "effort"),
    ("step6_exploit_verification", "judge", "effort"),
]


@pytest.mark.parametrize("path", _EFFORT_KNOBS, ids=".".join)
def test_effort_knob_registered_as_high(path):
    node = _STEP_DEFAULTS
    for part in path[:-1]:
        assert part in node, f"missing {part!r} on the way to {'.'.join(path)}"
        node = node[part]
    assert path[-1] in node, f"{'.'.join(path)} not registered in _STEP_DEFAULTS"
    assert node[path[-1]] == "high"


@pytest.mark.parametrize("profile", ["default", "semgrep"])
@pytest.mark.parametrize("path", _EFFORT_KNOBS, ids=".".join)
def test_every_shipped_profile_resolves_the_effort_knob_to_high(profile, path):
    node = load(_PROFILES_DIR / f"{profile}.yaml")
    for part in path:
        node = getattr(node, part)
    assert node == "high", f"{profile}.yaml resolves {'.'.join(path)} to {node!r}"


@pytest.mark.parametrize("key,default", list(_NEW_TOP_LEVEL_KEYS.items()))
def test_new_top_level_key_registered_in_step_defaults(key, default):
    assert key in _STEP_DEFAULTS, f"missing top-level key {key!r} in _STEP_DEFAULTS"
    assert _STEP_DEFAULTS[key] == default


@pytest.mark.parametrize("value", ["2", "true", "-1"])
def test_refusal_retries_above_its_cap_is_refused_at_load(tmp_path, value):
    from vvaharness.config import ConfigPolicyError

    p = tmp_path / "config.yaml"
    p.write_text(f"refusal_retries: {value}\n", encoding="utf-8")
    with pytest.raises(ConfigPolicyError, match="refusal_retries"):
        load(p)


def test_config_getattr_raises_on_unknown_key():
    """Config is NOT a permissive attribute bag: an unregistered key raises
    AttributeError rather than silently returning None. This is why the
    silence this test file guards against lives at pipeline call sites
    (getattr(cfg.stepN, key, default)), not in Config itself."""
    cfg = Config({"step3": {"known": 1}})
    with pytest.raises(AttributeError):
        cfg.step3.this_key_does_not_exist_anywhere


def test_load_each_shipped_profile_succeeds():
    """Smoke: every shipped profile still loads through load(), including
    with the new _STEP_DEFAULTS keys merged underneath it."""
    for profile in ("default",):
        path = _PROFILES_DIR / f"{profile}.yaml"
        assert path.is_file(), f"expected shipped profile at {path}"
        cfg = load(path)
        # New keys are reachable through the loaded Config for every profile.
        assert cfg.step2.graph_tools is True
        # None -> the sdk backend's published per-model minimum applies.
        assert cfg.cache_min_block_tokens is None
        # Cache regime, per profile. Only the `via: sdk` transport reads this key:
        # via:cli places no markers, via:openai has no marker regime to declare,
        # and via:deepagents never consults it. `auto` classifies the endpoint by
        # hostname and withholds markers when it cannot recognise one —
        # fail-closed, and the built-in default.
        #
        # `default.yaml` pre-declares `anthropic` instead. Note what that does:
        # with `sdk.base_url` unset, `auto` already resolves to the Anthropic
        # regime, so the declaration only bites against a gateway `auto` cannot
        # classify, where it forces the regime rather than forfeiting caching.
        # Changing this means updating the profile's comment block and
        # docs/USER_GUIDE.md alongside.
        expected_route = "anthropic"   # the shipped profile pre-declares it
        assert cfg.cache_route == expected_route, (
            f"{profile}.yaml resolves cache_route to {cfg.cache_route!r}, "
            f"expected {expected_route!r}"
        )


def test_no_shipped_profile_advertises_specialist_lenses():
    """No profile ships `step3.specialists` — the dispatch was never wired.

    This assertion replaces one that pinned an eleven-lens set in all four
    profiles. That pin was checking a config key, not a capability: the lens
    TEXT now lives in `vvaharness/skills/<name>/SKILL.md`, which S2 and S4 inject
    directly via `skill_root`, and nothing reads `cfg.step3.specialists` except the run
    manifest, which merely recorded it. So an operator editing the list
    changed a line in a JSON artifact and nothing else, while the key's own
    comment and the docs promised eleven review passes.

    Shipping config that looks effective and is not is the kind of defect that
    costs an external user a scan's worth of trust, so the key is gone rather
    than annotated. The coverage it claimed comes from the threat model (S2,
    which drives one investigation unit per threat). Restoring a lens list
    means building the dispatch first, and this test then becomes a pin on
    the real thing.
    """
    for profile in ("default",):
        cfg = load(_PROFILES_DIR / f"{profile}.yaml")
        step3 = getattr(cfg, "step3", None)
        got = getattr(step3, "specialists", None) if step3 is not None else None
        assert not got, (
            f"{profile}.yaml re-advertises step3.specialists ({got!r}) — wire "
            f"the lens dispatch in s4/s3 before shipping the key again"
        )


# Keys that were registered and/or shipped in a profile while NO stage read
# them. Each replaced an assertion that pinned the *value* — most sharply
# `test_step1_call_graph_default_pin_is_deliberate`, which asserted
# `_STEP_DEFAULTS["step1"]["call_graph"] == "regex"` plus a tree_sitter opt-in
# in three profiles, and cited "the in-code getattr fallback in s1_preprocess".
# There is no such fallback: `s1_preprocess.run` makes no model call and builds
# no call graph, and the annotator/graph builder these keys configured lived in
# the deleted `pipeline/stages/callgraph_engine/` package. So the pin was
# checking a value nothing consumed.
#
# `step5_prefilter.pre_verify_semantic` / `pre_verify_threshold` are the same
# defect one stage over: they advertised a pre-S6 semantic dedup pass, but
# `s5.run` only calls `s5.dedup.prefilter` (deterministic) — `s7_dedup.run`,
# which owns the LLM pass, is invoked once, from the S7 step.
#
# Restoring any of these means wiring the consumer first; this test then
# becomes a pin on the real thing. Config is non-strict, so a leftover key in
# an operator's own file stays harmless and keeps doing nothing.
#
# `step2.max_function_sites` is the same defect again: it configured the same
# deleted call-graph-engine annotator as the `step1` keys above (alongside the
# since-removed `max_notes_chars`), and neither `evidence/gather.py` (the only
# reader of the sibling `max_graph_*` keys) nor anything else in
# `s2_threatmodel.py` has a function-sites concept to read it.
#
# Every other step2 numeric budget/limit key below is deregistered for a
# different reason: it is still read, but no longer from config — gather.py's
# `_Caps`, s2/__init__.py and s2/session.py now hardcode each as a module
# constant, so a profile override would silently do nothing.
_DEREGISTERED_STEP_KEYS: list[tuple[str, str]] = [
    ("step1", "mode"), ("step1", "call_graph"),
    ("step1", "call_graph_validate"), ("step1", "call_graph_supplement"),
    ("step1", "call_graph_rounds"), ("step1", "call_graph_max_targets"),
    ("step1", "max_turns"), ("step1", "max_budget_usd"),
    ("step2", "max_function_sites"),
    ("step2", "max_tokens"), ("step2", "max_threats"),
    ("step2", "max_assets"), ("step2", "max_trust_boundaries"),
    ("step2", "max_manifest_depth"), ("step2", "max_manifests"),
    ("step2", "max_manifests_per_kind"), ("step2", "max_manifest_total_chars"),
    ("step2", "max_doc_chars"), ("step2", "max_manifest_chars"),
    ("step2", "max_config_rep_chars"), ("step2", "max_config_rep_bodies"),
    ("step2", "max_config_reps"), ("step2", "max_api_artefacts"),
    ("step2", "max_modules"), ("step2", "max_entry_points"),
    ("step2", "max_graph_files"), ("step2", "max_graph_sinks"),
    ("step2", "max_graph_edges"), ("step2", "max_graph_chains"),
    ("step2", "max_prompt_modules"), ("step2", "max_prompt_entry_points"),
    ("step2", "max_prompt_chains"), ("step2", "max_inventory_files"),
    ("step2", "require_graph_rejections"), ("step2", "replay_max_tokens"),
    # step4's numeric budget/limit keys: same reason, hardcoded in s4/session.py now.
    ("step4", "replay_max_tokens"),
    ("step4", "max_tokens"),
    ("step4", "evidence_gate_refusals"), ("step4", "max_extra_cwes"),
    ("step4", "max_findings_per_run"),
    # step6_verify's numeric budget/limit keys: same reason, hardcoded in
    # s6/session.py now. batch_wall_clock_ceiling is NOT here: a real-time
    # sweep thread enforces it and stays config (see s6/batching.py).
    ("step6_verify", "max_tokens"),
    ("step6_verify", "replay_max_tokens"),
    ("step6_verify", "evidence_gate_refusals"), ("step6_verify", "max_budget_usd"),
    # step0's own floor: hardcoded in codegraph/build.py now (MIN_GRAPH_NODES_FOR_GATE).
    ("step0", "min_graph_nodes_for_gate"),
    # auto_exclude's own token budget: hardcoded in s1_autoexclude.py now
    # (_AUTO_EXCLUDE_MAX_TOKENS). max_file_kb stays config -- it is a scan-scope
    # threshold the auto-exclude model itself proposes raising/lowering per repo,
    # not an LLM-cost cap.
    ("step1", "auto_exclude_max_tokens"),
    # step7_dedup's semantic pass is deleted, with its token budget, switch and
    # effort tier; only per_sink_keep stays config.
    ("step7_dedup", "max_tokens"), ("step7_dedup", "semantic"), ("step7_dedup", "effort"),
    # Only fed S6's removed reframe path; apply_outcome never read it.
    ("step6_verify", "reframe_enabled"),
    # Hardcoded at the read sites: s4_deepdive/s6_verify _BATCH_SIZE, s6_verify
    # _MIN_CONFIDENCE, s5 _LINE_TOLERANCE.
    ("step4", "batch_size"), ("step6_verify", "batch_size"),
    ("step6_verify", "min_confidence"), ("step7_dedup", "line_tolerance"),
    ("step5_prefilter", "line_tolerance"),
    # Only gated preflight checks of two S0 roles that are never dispatched.
    ("step0", "callgraph_detection"),
    # Only printed a note that it had no effect: off-root symlinks are always dropped.
    ("step1", "follow_symlinks"),
    # S8's chain review uses max_turns as both its turn limit and its model-call budget, its
    # replay uses max_tokens and its deadline replaces timeout, so these have no reader; the
    # prompt-shaping toggles and the severity lift are deleted.
    ("step8", "timeout"), ("step8", "severity_lift_gate"), ("step8", "max_model_calls"),
    ("step8", "replay_max_tokens"), ("step8", "prompt_token_budget"),
    ("step8", "hop_text"), ("step8", "prompt_fact_blocks"),
    # Remediation and validation caps: hardcoded in remediation_agent and
    # validation/constants/artifacts.py; --top / --max-findings still override.
    ("step_remediate", "max_budget_usd"), ("step_remediate", "max_turns"),
    ("step_remediate", "timeout"), ("step_remediate", "top_n_findings"),
    ("step_validate", "max_turns"), ("step_validate", "max_budget_usd"),
    ("step_validate", "max_findings"),
    ("step2", "coverage_gate"), ("step4", "coverage_gate"),
]

#: Profile-only dead keys: never registered, but shipped in YAML. `step0`'s
#: `callgraph.llm.*` subtree and `call_graph_max_targets` configured the
#: deleted annotator; the two `step5_prefilter` keys are described above.
_REMOVED_PROFILE_KEYS: list[tuple[str, str]] = [
    ("step0", "callgraph"), ("step0", "call_graph_max_targets"),
    # S1 makes no agentic call, so no stage reads its tool list.
    ("step1", "allowed_tools"),
    ("step5_prefilter", "pre_verify_semantic"),
    ("step5_prefilter", "pre_verify_threshold"),
]


@pytest.mark.parametrize("section,key", _DEREGISTERED_STEP_KEYS)
def test_dead_key_stays_deregistered(section, key):
    assert key not in _STEP_DEFAULTS.get(section, {}), (
        f"{section}.{key} is registered again — wire a consumer for it first, "
        f"or a configured value looks effective while changing nothing")


@pytest.mark.parametrize("section,key", _DEREGISTERED_STEP_KEYS + _REMOVED_PROFILE_KEYS)
def test_no_shipped_profile_ships_a_dead_key(section, key):
    import yaml

    for profile in ("default", "semgrep"):
        raw = yaml.safe_load(
            (_PROFILES_DIR / f"{profile}.yaml").read_text(encoding="utf-8"))
        assert key not in (raw.get(section) or {}), (
            f"{profile}.yaml re-advertises {section}.{key} — nothing reads it, "
            f"so wire the consumer before shipping the key again")
