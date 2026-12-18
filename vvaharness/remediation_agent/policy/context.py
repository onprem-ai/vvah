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

"""Load the gate, the playbook, and the repo's detected frameworks once per run."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import cast

from vvaharness.config import is_network_path
from vvaharness.orchestrator.config_paths import _resolve_against
from vvaharness.remediation_agent.frameworks import detect_frameworks
from vvaharness.remediation_agent.playbook import Playbook
from vvaharness.remediation_agent.policy_gate import RemediationGate
from vvaharness.util import logs
from vvaharness.util.config import knob

log = logs.get_logger(__name__)


def policy_enabled(cfg) -> bool:
    """Whether the policy gate / playbook are active for this run."""
    return bool(knob(cfg, "step_remediate.enforce_policy"))


@dataclass
class PolicyContext:
    """Everything the per-finding loop needs to enforce policy."""
    gate: RemediationGate
    playbook: Playbook
    frameworks: set[str]
    enabled: bool = True



def _resolve_input(cfg, raw: str | None) -> str | None:
    """Resolve a configured input path, or ``None`` when it is unset or does not exist."""
    # None → bundled default: a missing file fails closed and denies EVERY finding (default profile)
    if not raw:
        return None
    # _resolve_against only rejects UNC when cfg_dir is set; unguarded, a UNC override leaks NTLM
    if is_network_path(raw):
        raise ValueError(
            f"refusing network/UNC remediation input path {raw!r} "
            f"(reading it could leak credentials over SMB)")
    cfg_dir = getattr(cfg, "_data", {}).get("_config_dir") if cfg else None
    resolved = _resolve_against(Path(cfg_dir), raw) if cfg_dir else raw
    if resolved and not Path(resolved).exists():
        log.warning("configured remediation input %r not found at %s — "
                    "falling back to bundled default", raw, resolved)
        return None
    return resolved


def build_context(cfg, repo_root: str | Path) -> PolicyContext:
    """Load the gate + playbook (honouring profile path overrides) and detect the repo's frameworks once."""
    policy_file = _resolve_input(cfg, cast("str | None", knob(cfg, "step_remediate.policy_file")))
    playbook_file = _resolve_input(
        cfg, cast("str | None", knob(cfg, "step_remediate.playbook_file"))
    )
    gate = RemediationGate(policy_file)
    pb = Playbook(playbook_file)
    try:
        fw = detect_frameworks(repo_root)
    except Exception:                                  # noqa: BLE001
        fw = set()
    return PolicyContext(gate=gate, playbook=pb, frameworks=fw,
                         enabled=policy_enabled(cfg))


def policy_banner(ctx: PolicyContext) -> list[str]:
    """Console lines announcing the policy gate's state for one run; empty when disabled."""
    # "policy gate ENABLED" alone reads as CWE/path-restrictive. With the shipped
    # policy (``default_action: allow``, empty ``deny``/``deny_paths``) that is
    # false: everything except ``forbid_patch_paths`` (CI/VCS/build files) is
    # patch-eligible. A second line makes that explicit instead of letting
    # "enabled" imply restrictions the operator never configured.
    if not ctx.enabled:
        return []
    lines = [("  [Remediation Agent] policy gate ENABLED "
              "(deny-list + playbook + diff post-gate)")]
    if ctx.gate.is_permissive_default:
        lines.append(
            "  [Remediation Agent] ⚠ effective policy is PERMISSIVE: "
            "default_action=allow, deny=0 CWE(s), deny_paths=0 — every CWE "
            "and path is patch-eligible except forbid_patch_paths "
            f"({len(ctx.gate.forbid_patch_paths)} glob(s): CI/VCS/build "
            "files). Add entries to remediation_policy.yaml's deny/"
            "deny_paths (or point step_remediate.policy_file at your own) "
            "if you expected CWE or path restrictions.")
    return lines
