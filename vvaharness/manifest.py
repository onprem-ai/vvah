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

"""The run manifest, the only output that sees the whole run: versions, models, config hash, git SHA and per-stage time, tokens and cost; a contained run writes it beside the report."""
from __future__ import annotations

import contextlib
import datetime as _dt
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import types
from datetime import datetime
from pathlib import Path
from typing import Final

from vvaharness.util import console
from vvaharness.util.config import effort_tier, knob

# Flags whose VALUE is a secret: case-insensitive substring; bare "key" excluded (--keep-clones)
_SECRET_FLAG_RX = re.compile(
    r"(?i)(token|password|passwd|pwd|secret|api[_-]?key|access[_-]?key"
    r"|client[_-]?secret|auth|credential|bearer|private[_-]?key|_contained)")


_RUN_MANIFEST_STEM = "run_manifest"

#: The running scan's artifacts dir, published by orchestrator.scan so a default-dest
#: manifest lands beside the report instead of in cwd — cwd is the read-only image dir
#: under containment, where the write degrades to a warning and the cost record is lost.
_run_artifacts_dir: Path | None = None


def set_run_artifacts_dir(path: Path | None) -> None:
    """Publish the run's artifacts dir as the default manifest destination."""
    # A batch run publishes once per repo while the manifest is invocation-wide, so the
    # last repo's dir holds it; an explicit ``out=`` always wins.
    global _run_artifacts_dir
    _run_artifacts_dir = Path(path) if path is not None else None


def _manifest_ts_from_started(started_iso: str) -> str:
    """Return the UTC timestamp token used in default run-manifest names."""
    try:
        dt = _dt.datetime.fromisoformat(started_iso.replace("Z", "+00:00"))
    except Exception:
        dt = _dt.datetime.now(_dt.UTC)
    return dt.astimezone(_dt.UTC).strftime("%Y%m%dT%H%M%SZ")


def _default_manifest_dest(started_iso: str, cwd: Path | None = None) -> Path:
    """Choose a timestamped manifest path without overwriting: the scan's artifacts dir when a contained run published one, else cwd."""
    root = cwd or _run_artifacts_dir or Path.cwd()
    ts = _manifest_ts_from_started(started_iso)
    i = 0
    while True:
        suffix = "" if i == 0 else f"_{i:02d}"
        candidate = root / f"{_RUN_MANIFEST_STEM}_{ts}{suffix}.json"
        try:
            os.close(os.open(candidate, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644))
            return candidate
        except FileExistsError:
            i += 1


def _state_root_dest(started_iso: str, dest: Path) -> Path | None:
    """A non-overwriting manifest path in the state root, or None when *dest* is already there."""
    try:
        from vvaharness.orchestrator.store import ensure_state_dir
        root = ensure_state_dir()
        if root == dest.parent:
            return None
        return _default_manifest_dest(started_iso, cwd=root)
    except Exception:                       # noqa: BLE001 — last-resort path, never fatal
        return None


def _scrub_argv(argv: list[str]) -> list[str]:
    """Redact secret-bearing values from a captured argv before it persists to run_manifest.json (defense-in-dep..."""
    out: list[str] = []
    i, n = 0, len(argv)
    while i < n:
        tok = argv[i]
        if tok.startswith("-") and "=" in tok:                 # --flag=VALUE
            flag, _eq, val = tok.partition("=")
            if val and _SECRET_FLAG_RX.search(flag):
                out.append(f"{flag}=***")
                i += 1
                continue
        if (tok.startswith("-") and _SECRET_FLAG_RX.search(tok)  # --flag VALUE
                and i + 1 < n and not argv[i + 1].startswith("-")):
            out.append(tok)
            out.append("***")
            i += 2
            continue
        out.append(tok)
        i += 1
    # Shape-based second pass — catches secret-looking values regardless of flag.
    from vvaharness.report.redact import redact_tree
    return redact_tree(out)


def _metadata_failure(phase: str, error: Exception) -> None:
    try:
        from vvaharness.report.redact import redact

        console.write(f"  [manifest] {phase}: {type(error).__name__}: {redact(str(error))}")
    except Exception:
        pass


def _repo_dir_from_args(args: list[str]) -> Path | None:
    """The resolved ``--repo`` directory parsed out of argv, or ``None`` when absent/invalid."""
    # Shared by :func:`_git_sha` and the manifest's ``diff`` block below --
    # both need the same repo path and neither has it passed in directly,
    # since ``capture()`` wraps the whole ``orchestrator`` ``main(args)`` call
    # and only ever sees raw argv.
    #
    # Same argv reader the containment gate mounts from, so the resolved path
    # describes the target that actually ran
    # (vvaharness.backends.sandbox.remap.scan_flags).
    from vvaharness.backends.sandbox.remap import scan_flags
    repo = scan_flags(args, {"--repo"}).get("--repo")
    if not repo:
        return None
    # --repo is data: validated here pre-orchestrator, cwd= not -C; hardening, not a live exploit
    try:
        repo_dir = Path(repo).resolve()
        if not repo_dir.is_dir():
            return None
    except (OSError, ValueError):
        return None
    return repo_dir


def _git_sha(args: list[str]) -> str | None:
    repo_dir = _repo_dir_from_args(args)
    if repo_dir is None:
        return None
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo_dir),
                             capture_output=True, text=True, timeout=10)
        if out.returncode != 0:
            _metadata_failure("git revision unavailable", RuntimeError(f"git exited {out.returncode}"))
            return None
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError, UnicodeError) as error:
        _metadata_failure("git revision unavailable", error)
        return None
    except Exception as error:
        _metadata_failure("unexpected git metadata failure", error)
        return None


# Mirrors config_paths' role list; kept local to avoid the heavy import
_MODEL_ROLES = ("autoexclude", "threatmodel", "deepdive", "verify", "chain", "remediate",
                "validate")
# EV omitted by design, N sub-roles recorded below; test_manifest_covers_every_top_level_model_role


# Only via:deepagents picks vendor per model; never heuristic a fixed via — a name is not a route
_FIXED_VIA_ROUTES = {"cli": "anthropic", "sdk": "anthropic", "openai": "openai"}


def _resolved_route(via: str, model_id: str, provider: str | None) -> str | None:
    """Return the vendor route this role's calls actually reach."""
    fixed = _FIXED_VIA_ROUTES.get(via)
    if fixed is not None:
        return fixed
    if via == "deepagents":
        # Import-light: provider_routing, not the registry and its backend imports; _models() swallows errors → models: {}
        from vvaharness.backends.harness.provider_routing import routes_to_anthropic
        return "anthropic" if routes_to_anthropic(model_id, provider) else "openai"
    return None


#: The one via that selects its vendor and transport per model.
_DEEPAGENTS_VIA = "deepagents"

#: The fixed Chat-Completions route that hops to Responses only on a pin or a learned conflict.
_OPENAI_VIA = "openai"


def _resolved_transport_openai(model_id: str, override: bool | None) -> str:
    """The transport `via: openai` actually uses: an explicit pin, or a learned tools conflict, vetoed by a learned Chat-only failure."""
    from vvaharness.backends.harness.provider_routing import (
        TRANSPORT_CHAT_COMPLETIONS,
        TRANSPORT_RESPONSES,
    )
    from vvaharness.backends.llm.models import EFFORT_REJECTIONS, TRANSPORT_MEMORY
    if model_id in TRANSPORT_MEMORY.chat_only:
        return TRANSPORT_CHAT_COMPLETIONS
    if override is True:
        return TRANSPORT_RESPONSES
    from vvaharness.backends.harness.deepagents.options.model_building import (
        resolve_use_responses_api,
    )
    if (model_id in EFFORT_REJECTIONS.tools_off
            and resolve_use_responses_api(model_id, None, override)):
        return TRANSPORT_RESPONSES
    return TRANSPORT_CHAT_COMPLETIONS


def _resolved_transport(via: str, model_id: str, provider: str | None,
                        node: object) -> str | None:
    """The OpenAI-branch transport this role's calls actually use, resolved the same way the client builds them."""
    override = getattr(node, "use_responses_api", None)
    if via == _OPENAI_VIA:
        return _resolved_transport_openai(model_id, override)
    if via != _DEEPAGENTS_VIA:
        return None
    from vvaharness.backends.harness.deepagents.options.model_building import (
        resolve_use_responses_api,
    )
    from vvaharness.backends.harness.provider_routing import (
        TRANSPORT_CHAT_COMPLETIONS,
        TRANSPORT_RESPONSES,
    )
    allowed = resolve_use_responses_api(model_id, provider, override)
    return (None if allowed is None
            else TRANSPORT_RESPONSES if allowed else TRANSPORT_CHAT_COMPLETIONS)


def _effective_effort(cfg: object, name: str) -> str | None:
    """The effort tier actually driving *name*'s calls, or None when it has none."""
    from vvaharness.orchestrator.config_paths import role_effort
    return role_effort(cfg, name)


def _models(cfg_path: Path) -> dict:
    phase = "could not load model roles"
    try:
        from vvaharness import config as config_mod
        cfg = config_mod.load(cfg_path)
        phase = "could not extract model roles"
        roles = {}
        for name in _MODEL_ROLES:
            r = getattr(cfg.models, name, None)
            is_validate = name == "validate"
            if is_validate and r is not None:
                r = getattr(r, "orchestrator", None)
            if r is not None:
                model_id = getattr(r, "id", str(r))
                # null provider = unpinned (manifest null-for-absent); route = the vendor reached
                provider = getattr(r, "provider", None)
                # `or "cli"` mirrors registry.resolve() coercing a falsy via (absent or null) to cli
                via = getattr(r, "via", None) or "cli"
                # Pre-normalize capture: declared_via is what the profile said, not the route
                declared_via = via
                if is_validate:
                    # Runtime's normalizer: models.validate cannot disagree with validation_panel
                    from vvaharness.validation.config.validate_role import (
                        normalize_validate_backend,
                    )
                    via, provider = normalize_validate_backend(via, provider)
                use_responses_api = getattr(r, "use_responses_api", None)
                roles[name] = {
                    "id": model_id,
                    "via": via,
                    "provider": provider,
                    "resolved_route": _resolved_route(via, model_id, provider),
                    "resolved_transport": _resolved_transport(
                        via, model_id, provider, r),
                    "use_responses_api": (
                        use_responses_api
                        if isinstance(use_responses_api, bool) else None),
                    "declared_via": declared_via,
                    "effective_effort": _effective_effort(cfg, name),
                }
        # EV roles nest, so the loop misses them; dotted names, else EV stamps have no known author
        ev = getattr(cfg.models, "exploit_verification", None)
        if ev is not None:
            from vvaharness.exploit_verification.settings import EV_MODULES, ev_effort
            for sub_name in EV_MODULES:
                node = getattr(ev, sub_name, None)
                if node is None:          # optional by design (no attacker = no loop)
                    continue
                # Same shape and `or "cli"` coercion as the loop above, so EV roles audit alike
                model_id = getattr(node, "id", str(node))
                provider = getattr(node, "provider", None)
                via = getattr(node, "via", None) or "cli"
                use_responses_api = getattr(node, "use_responses_api", None)
                roles[f"exploit_verification.{sub_name}"] = {
                    "id": model_id,
                    "via": via,
                    "provider": provider,
                    "resolved_route": _resolved_route(via, model_id, provider),
                    "resolved_transport": _resolved_transport(
                        via, model_id, provider, node),
                    "use_responses_api": (
                        use_responses_api
                        if isinstance(use_responses_api, bool) else None),
                    # == via always (only validate normalizes); shape parity, test_manifest.py
                    "declared_via": via,
                    # step6_exploit_verification.<role>.effort, via the dispatch sites' own helper
                    "effective_effort": ev_effort(cfg, sub_name),
                }
        return roles
    except Exception as e:
        _metadata_failure(phase, e)
        return {}


def _model_spec(role) -> dict | None:
    if role is None:
        return None
    spec = {"id": getattr(role, "id", str(role)),
            "via": getattr(role, "via", "cli")}
    provider = getattr(role, "provider", None)
    if provider:
        spec["provider"] = provider
    use_responses_api = getattr(role, "use_responses_api", None)
    if isinstance(use_responses_api, bool):
        spec["use_responses_api"] = use_responses_api
    return spec


_PANEL_ORCHESTRATOR = "orchestrator"
_PANEL_PERSONAS = ("security_architect", "penetration_tester",
                   "cross_repo_analyzer")


def _panel_specs(validate: object) -> dict:
    """Collect the present models.validate role specs, orchestrator first."""
    specs = {}
    orch = getattr(validate, _PANEL_ORCHESTRATOR, None)
    if orch is not None:
        specs[_PANEL_ORCHESTRATOR] = orch
    for name in _PANEL_PERSONAS:
        spec = getattr(validate, name, None)
        if spec is not None:
            specs[name] = spec
    return specs


def _panel_entry(spec: object, via: str, provider: str | None,
                  declared_via: str) -> dict:
    model_id = getattr(spec, "id", str(spec))
    return {
        "id": model_id,
        "via": via,
        "provider": provider,
        "resolved_route": _resolved_route(via, model_id, provider),
        # Pre-normalization via, so `via: openai` silently rerouted to deepagents stays visible
        "declared_via": declared_via,
    }


def _validation_panel(validate: object) -> dict:
    """Serialize models.validate with every entry on the orchestrator's route."""
    # Personas are orchestrator subagents, so persona via/provider is dead config, never read here
    if validate is None:
        return {}
    specs = _panel_specs(validate)
    orch = specs.get(_PANEL_ORCHESTRATOR)
    if orch is None:
        # No orchestrator: validation cannot run and no route is derivable.
        return {name: {"id": getattr(spec, "id", str(spec))}
                for name, spec in specs.items()}
    # Lazy import for the same reason as provider_routing in _resolved_route.
    from vvaharness.validation.config.validate_role import (
        normalize_validate_backend,
    )
    # `or "cli"`: mirror registry.resolve()'s coercion of a falsy via (_models).
    via = getattr(orch, "via", None) or "cli"
    # Pre-normalize capture (declared_via, same convention as _models())
    declared_via = via
    via, provider = normalize_validate_backend(via, getattr(orch, "provider", None))
    return {name: _panel_entry(spec, via, provider, declared_via)
            for name, spec in specs.items()}


def _effective(cfg, path: str):
    """The value *path* runs with: the registered default when unset, else the raw value or None."""
    try:
        return knob(cfg, path)
    except KeyError:
        return knob(cfg, path, None)


def _pick(cfg, section: str, *names: str) -> dict:
    prefix = f"{section}." if section else ""
    return {name: _effective(cfg, prefix + name) for name in names}


def _s4_controls(cfg) -> dict:
    """S4's controls with the plan gate reported as effective: it only exists when planning is on."""
    picked = _pick(cfg, "step4", "parallel", "max_turns", "max_model_calls", "deadline",
                   "resume_timeout", "replay_timeout", "graph_tool_budget", "cwe_tool_budget",
                   "line_bucket",
                   "cwe_tools", "planning", "inline_source",
                   "evidence_gate", "skills", "effort", "require_graph", "bash",
                   "split_retry", "allowed_tools", "max_classes_per_session")
    picked["evidence_gate"] = bool(picked["planning"]) and bool(picked["evidence_gate"])
    picked["effort"] = effort_tier(cfg, "step4.effort")
    return picked


def _input_fingerprint(value, config_dir: Path) -> dict | None:
    if value is None or not str(value).strip():
        return None
    configured_path = Path(str(value))
    resolved_path = configured_path if configured_path.is_absolute() else config_dir / configured_path
    return {
        "path": str(configured_path),
        "sha256": _config_sha256(resolved_path),
    }


def _effective_scan_controls(cfg_path: Path) -> dict:
    """Return the non-secret configuration that materially changes scan output."""
    try:
        from vvaharness import config as config_mod
        cfg = config_mod.load(cfg_path)
        panel = _validation_panel(getattr(cfg.models, "validate", None))

        config_dir = Path(getattr(cfg, "_config_dir", cfg_path.parent))
        inject = getattr(cfg, "inject", None)
        controls = {
            "cache": _pick(cfg, "", "cache_markers", "cache_route", "cache_min_block_tokens"),
            "thinking": _pick(cfg, "", "think_in_prompt"),
            "refusals": _pick(cfg, "", "refusal_retries"),
            # mode/call_graph*/max_turns/max_budget_usd removed: dead keys of the deleted engine
            # auto_exclude_max_tokens removed: hardcoded in s1_autoexclude.py now
            "step1": _pick(cfg, "step1", "auto_exclude",
                           "auto_exclude_protect_templates",
                           "auto_exclude_protect_key_material",
                           "auto_exclude_protect_secrets",
                           "auto_exclude_protect_graph_sinks",
                           "auto_exclude_warn_keep_ratio", "max_file_kb",
                           "config_dedup"),
            # Session limits and clocks; tool budgets and token caps are constants
            "step2": _pick(cfg, "step2", "baseline", "bash", "max_turns", "max_model_calls",
                           "deadline", "resume_timeout", "replay_timeout", "timeout",
                           "graph_tool_budget",
                           # Declared; effective = counter evidence_gate_stood_down_degenerate_graph
                           "graph_tools", "require_graph", "empty_retry", "mode",
                           "file_coverage", "sink_coverage",
                           "record_threat_max_rejections")
                     | {"size_scale": _pick(cfg, "step2.size_scale", "per_files", "max_factor")},
            # step3 makes no model call; its controls size and cap the sweep units
            "step3": _pick(cfg, "step3", "sweep_max_sites", "sweep_max_units"),
            # Session limits and clocks; tool budgets and token caps are constants
            "step4": _s4_controls(cfg),
            # line_tolerance removed: s5 groups findings by anchor, not by line distance
            "step5_prefilter": _pick(cfg, "step5_prefilter",
                                     "sink_reanchor",
                                     "sink_reanchor_max_move_lines"),
            # Session limits and clocks; tool budgets and token caps are constants
            # (batch_wall_clock_ceiling stays: a real-time sweep enforces it, see s6/batching.py)
            # batch_size and min_confidence removed: hardcoded in s6_verify.py now
            "step6_verify": _pick(cfg, "step6_verify", "parallel", "max_turns", "max_model_calls",
                                    "batch_deadline", "resume_timeout", "replay_timeout",
                                    "graph_tool_budget",
                                    "allowed_tools", "inline_source",
                                    "graph_tools", "batch_wall_clock_ceiling",
                                    "trait_stamps", "split_retry",
                                    # Declared only; see evidence_gate_stood_down_degenerate_graph
                                    "require_graph"),
            "step7_dedup": _pick(cfg, "step7_dedup", "per_sink_keep", "merge_same_control"),
            "step8": _pick(cfg, "step8", "chain_quality_checks", "chain_dedup",
                           "window_findings", "title_chars", "detail_chars", "agent_chains",
                           "max_turns", "parallel", "max_windows", "allowed_tools",
                           "require_graph", "hop_chars", "severity_matrix"),
            "step9": _pick(cfg, "step9",
                           "duplicate_result_guard"),
            "output": _pick(cfg, "output", "posture_channel",
                            "emit_unreachable_appendix"),
            # Registered cli: keys only; TLS/effort unregistered by design; restricted = read jail
            "cli": _pick(cfg, "cli", "mcp_tools", "restricted"),
            # Numeric caps removed: hardcoded in remediation_agent now
            "step_remediate": _pick(cfg, "step_remediate", "enabled", "enforce_policy", "allowed_tools"),
            "remediation_model": _model_spec(getattr(cfg.models, "remediate", None)),
            # Numeric caps removed: validation/constants/artifacts.py defaults now
            "step_validate": _pick(cfg, "step_validate", "enabled", "effort", "allowed_tools")
                             | {"effort": effort_tier(cfg, "step_validate.effort")},
            "validation_panel": panel,
            "input_hashes": {
                "cve_file": _input_fingerprint(getattr(inject, "cve_file", None), config_dir),
                "controls_file": _input_fingerprint(getattr(inject, "controls_file", None), config_dir),
                "cmdb_file": _input_fingerprint(getattr(inject, "cmdb_file", None), config_dir),
                "policy_file": _input_fingerprint(knob(cfg, "step_remediate.policy_file"), config_dir),
                "playbook_file": _input_fingerprint(knob(cfg, "step_remediate.playbook_file"), config_dir),
            },
        }
        return controls
    except Exception as e:
        console.write(
            f"  [manifest] could not capture effective scan controls from {cfg_path}: {e}"
        )
        return {}


def _pricing_file(cfg_path: Path) -> str | None:
    try:
        from vvaharness import config as config_mod
        cfg = config_mod.load(cfg_path)
        return knob(cfg, "pricing.file")
    except Exception as e:
        console.write(f"  [manifest] could not read pricing.file from {cfg_path}: {e}")
        return None


def _telemetry_fields(cfg_path: Path, models: dict) -> dict:
    """Compose the per-stage duration/token/cost fields for this run."""
    # Deferred imports + wrap: telemetry failure degrades the section, never loses the manifest
    try:
        from vvaharness.util import stage_telemetry
        from vvaharness.util.pricing import load_pricing_cached
        from vvaharness.util.tokens import TOKENS
        role_models = {role: spec["id"] for role, spec in models.items()
                       if isinstance(spec, dict) and spec.get("id")}
        # load_pricing_cached: batch runs and util/metrics.py re-resolve pricing.file; read once
        section = stage_telemetry.compose_stage_section(
            stage_telemetry.STAGES.snapshot(), TOKENS.snapshot(),
            role_models, load_pricing_cached(_pricing_file(cfg_path)),
            # A --resume'd stage reports the model/tokens it was ACTUALLY produced under
            stage_telemetry.CACHED_PROVENANCE.snapshot())
        return dict(section)
    except Exception as e:
        console.write(f"  [manifest] WARNING: per-stage telemetry unavailable: {e}")
        return {}


def _config_sha256(cfg_path: Path) -> str | None:
    if not cfg_path.exists():
        return None
    try:
        return hashlib.sha256(cfg_path.read_bytes()).hexdigest()
    except OSError as e:
        console.write(f"  [manifest] could not hash config {cfg_path}: {e}")
        return None
def _ev_collection() -> Path | None:
    """The configured EV collection path, or ``None``."""
    # EV's own resolver so manifest and run agree on "configured"; wrapped, never fatal
    try:
        from vvaharness.exploit_verification.options import collection_path
        path = collection_path()
        return Path(path) if path else None
    except Exception as e:                      # noqa: BLE001 — reporting, never fatal
        console.write(f"  [manifest] could not read EV_API_COLLECTION: {e}")
        return None


def _ev_collection_sha256(path: Path | None) -> str | None:
    """Digest of the EV collection, or ``None`` when unset, absent, unreadable or a network path."""
    # A network (UNC) path is recorded by the caller but never opened here: the run refuses it,
    # and on Windows the first stat or read of \\host\share contacts that host.
    if path is None:
        return None
    from vvaharness import config as config_mod
    if config_mod.is_network_path(path):
        return None
    return _config_sha256(path)


def _refresh_resolved_transport(m: dict) -> None:
    """Recompute each role's resolved_transport, so a mid-run hop is not reported stale."""
    for role in (m.get("models") or {}).values():
        node = types.SimpleNamespace(use_responses_api=role.get("use_responses_api"))
        role["resolved_transport"] = _resolved_transport(
            role["via"], role["id"], role.get("provider"), node)


#: Baked into the sandbox image by docker/sandbox/Dockerfile (same values as its
#: org.vvaharness.image-* labels) so a contained run can record which image executed it;
#: absent on the host and on a pre-handshake image.
_IMAGE_VERSION_ENV: Final = "VVAHARNESS_IMAGE_VERSION"
_IMAGE_GIT_SHA_ENV: Final = "VVAHARNESS_IMAGE_GIT_SHA"


def _forwarded_config(argv: list[str]) -> str | None:
    """The explicit ``--config`` value in *argv*, or ``None`` when there is none."""
    # Reads ``--config`` with the same reader the gate consults at ``forwarded_argv``
    # (``remap.scan_flags``, last occurrence wins). The gate's forwarded VALUE comes from
    # ``cli._config_selection`` via ``trusted_config_path``; that reader re-examines the token
    # after a split flag rather than consuming it, so the two can still differ on argv argparse
    # rejects. ``cli._config_path_from`` collapses "absent" into the packaged default, and
    # absence is exactly what the assertion below has to see, so this reports it instead.
    from vvaharness.backends.sandbox.remap import scan_flags
    return scan_flags(argv, {"--config"}).get("--config")


def _containment(argv: list[str]) -> tuple[bool, str | None]:
    """Whether this process is the contained one, and how that was established."""
    # Both answers are argv-derived: `cli._maybe_contain` consumes the gate's
    # ``--_contained <nonce>`` before this module sees the argv and hands it to
    # `record_provenance`, which sets ``VVAHARNESS_IN_SANDBOX`` to that nonce and CLEARS an
    # ambient host value — so ``"env-nonce"`` is the normal in-container answer, and
    # ``"argv-nonce"`` only shows up for a caller that captures before the strip.
    from vvaharness.backends.sandbox.entry import strip_contained_flag
    from vvaharness.backends.sandbox.models import IN_SANDBOX_ENV
    # The gate's own splitter decides "flag present": a second scanner here could drift from it.
    if strip_contained_flag(argv)[1] is not None:
        return True, "argv-nonce"
    if os.environ.get(IN_SANDBOX_ENV):
        return True, "env-nonce"
    return False, None


def _sandbox_provenance(cfg_path: Path, argv: list[str]) -> dict:
    """The containment record: whether this run was contained, in which image, on which config."""
    # Asserts the forwarded-config contract — a contained run must carry an explicit
    # ``--config``, and it must hash to the profile this manifest loaded. Records the verdict
    # and WARNs rather than raising: capture() runs in a ``finally`` on the CLI exit path, and
    # a completed scan must not lose its cost record over an audit field.
    sandboxed, provenance = _containment(argv)
    forwarded = _forwarded_config(argv)
    record: dict = {
        "sandboxed": sandboxed,
        "containment_provenance": provenance,
        "image_version": os.environ.get(_IMAGE_VERSION_ENV),
        "image_git_sha": os.environ.get(_IMAGE_GIT_SHA_ENV),
        "forwarded_config": forwarded,
        "forwarded_config_sha256": (_config_sha256(Path(forwarded))
                                    if forwarded else None),
        "config_forward_ok": True,
        "config_forward_detail": None,
    }
    if not sandboxed:
        return record
    if forwarded is None:
        record["config_forward_ok"] = False
        record["config_forward_detail"] = (
            "contained argv carries no explicit --config; the container resolved its own "
            "profile and may have run different models/steps/limits")
    elif record["forwarded_config_sha256"] != _config_sha256(cfg_path):
        record["config_forward_ok"] = False
        record["config_forward_detail"] = (
            f"forwarded --config {forwarded} does not hash to the profile this run "
            f"loaded ({cfg_path})")
    if not record["config_forward_ok"]:
        print("  [manifest] WARNING: containment config drift — "
              "see sandbox.config_forward_detail in the run manifest", file=sys.stderr)
    return record


class _Terminated(SystemExit):
    """A SIGTERM, converted here by `cli._dispatch`'s handler so `capture()` can record cause and stage."""


@contextlib.contextmanager
def capture(cfg_path: Path, args: list[str], out: Path | None = None):
    cfg_path = Path(cfg_path)
    # This capture brackets exactly one invocation, so a dir published by an earlier
    # one in this process (an in-process caller, a test) must not claim its manifest.
    set_run_artifacts_dir(None)
    from vvaharness import __version__
    from vvaharness.orchestrator.store.reference import reference_versions
    ev_collection = _ev_collection()
    m: dict = {
        "tool": "vvaharness",
        "version": __version__,
        "started": datetime.now(_dt.UTC).isoformat(),
        "argv": _scrub_argv(args),
        "config_profile": str(cfg_path),
        "config_sha256": _config_sha256(cfg_path),
        # config.local.yaml silently overrides the profile, so hash it too (None when absent)
        "config_local_sha256": _config_sha256(cfg_path.with_name("config.local.yaml")),
        # Reads the RAW argv, not m["argv"]: the scrubbed copy has already masked the nonce.
        "sandbox": _sandbox_provenance(cfg_path, args),
        # From EV_API_COLLECTION, not argv; hashed (path ≠ contents); CONFIGURED, not whether EV ran
        "ev_api_collection": (str(ev_collection) if ev_collection else None),
        "ev_api_collection_sha256": _ev_collection_sha256(ev_collection),
        "models": _models(cfg_path),
        "effective_scan_controls": _effective_scan_controls(cfg_path),
        "target_git_sha": _git_sha(args),
        "reference_data": reference_versions(),
        "exit_code": None,
    }
    t0 = time.time()
    try:
        yield m
    except (KeyboardInterrupt, _Terminated) as e:
        # Shell convention: SIGINT (Ctrl-C) exits 130, SIGTERM exits 143.
        if m.get("exit_code") is None:
            m["exit_code"] = 130 if isinstance(e, KeyboardInterrupt) else 143
        m["exit_cause"] = "SIGINT" if isinstance(e, KeyboardInterrupt) else "SIGTERM"
        raise
    finally:
        # Never `return` in this finally: it eats a live SystemExit; None exit_code = no write
        if m.get("exit_code") is not None:
            m["ended"] = datetime.now(_dt.UTC).isoformat()
            m["duration_sec"] = round(time.time() - t0, 1)
            try:
                _refresh_resolved_transport(m)
            except Exception:  # noqa: BLE001, S110 — best-effort, matches sibling finalize blocks
                pass
            m.update(_telemetry_fields(cfg_path, m.get("models") or {}))
            # Per-stage error counts, so the manifest shows health; best-effort, missing log = {}
            try:
                from vvaharness.util import errlog as _errlog
                errors = _errlog.counts_by_stage()
                if errors:
                    m["errors_by_stage"] = errors
            except Exception:
                pass
            # S11's rollup, omitted when S11 did not run: no validation is unknown, not clean
            try:
                from vvaharness.orchestrator import case_rollup
                rollup = case_rollup.totals()
                if rollup:
                    m["remediation"] = rollup
            except Exception:
                pass
            # The diff-scan summary, omitted on a full scan (report.diff_scan is None) or
            # when no --repo was resolvable from argv. report itself never reaches capture()
            # -- it wraps the whole orchestrator main(args) call -- so this re-reads the SAME
            # findings.json write_findings_json() already persisted during the scan, the same
            # way _git_sha() above re-derives its answer from argv rather than a passed-in object.
            try:
                repo_dir = _repo_dir_from_args(args)
                if repo_dir is not None:
                    from vvaharness.diffscan import policy as _diffscan_policy
                    from vvaharness.orchestrator.findings_json import (
                        findings_json_path,
                        read_findings_json,
                    )
                    fj_path = findings_json_path(repo_dir)
                    # Only trust THIS run's own findings.json -- if the current run
                    # exits (crash, or an early --stop-after) before writing its own
                    # fresh copy, the file on disk is still whatever a PREVIOUS run of
                    # this same repo left behind; attaching that stale run's diff-scan
                    # metadata to THIS run's manifest would be misleading provenance.
                    # Reuses t0 (captured at the top of this function) as the cutoff.
                    if fj_path.is_file() and fj_path.stat().st_mtime >= t0:
                        found = read_findings_json(repo_dir)
                        if found is not None and found.diff_scan is not None:
                            m["diff"] = found.diff_scan.model_dump(mode="json")
                            policy_sha = _diffscan_policy.policy_sha256()
                            if policy_sha:
                                m["diff_policy_sha256"] = policy_sha
            except Exception:
                pass
            # Every counter verbatim: util/metrics.py's whitelist rots; notes must stay secret-free
            try:
                from vvaharness.report.redact import redact_tree
                from vvaharness.util.counters import COUNTERS as _COUNTERS
                # Cumulative, not snapshot(): a batch resets per repo, so snapshot = last repo only
                snap = _COUNTERS.snapshot_cumulative()
                if snap:
                    # Redacted like every block; a tripwire test pins masked manifest writes
                    m["counters"] = redact_tree(
                        {k: snap[k] for k in sorted(snap)})
            except Exception:
                pass
            started = str(m.get("started") or "")
            dest: Path | None = out
            try:
                # Resolve INSIDE the try: _default_manifest_dest reserves the path with O_EXCL,
                # which itself raises (PermissionError/EROFS) on a read-only cwd — that failure
                # must reach the state-root fallback below, not escape capture().
                if dest is None:
                    dest = _default_manifest_dest(started)
                # default=str, and deliberately NOT a wide except: a stray Path would TypeError
                dest.write_text(json.dumps(m, indent=2, default=str),
                                encoding="utf-8")
                console.write(f"  [manifest] wrote {dest}")
            except OSError as e:
                # A run that failed before the artifacts dir existed still defaults to cwd,
                # which is read-only under containment — retry in the state root rather than
                # lose the only cost/provenance record. No `return` in this finally (see
                # above): the retry has to fall through to the warning instead.
                failed_dir = (dest.parent if dest is not None else Path.cwd())
                alt = _state_root_dest(started, dest or (Path.cwd() / f"{_RUN_MANIFEST_STEM}.json"))
                if alt is not None:
                    try:
                        alt.write_text(json.dumps(m, indent=2, default=str),
                                       encoding="utf-8")
                    except OSError:
                        alt = None
                if alt is not None:
                    print(f"  [manifest] {failed_dir} unwritable ({e}); "
                          f"wrote {alt}", file=sys.stderr)
                else:
                    print(f"  [manifest] WARNING: failed to write run manifest "
                          f"in {failed_dir}: {e}", file=sys.stderr)
