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

"""The gate itself: patch eligibility for a finding, and which changed files must be reverted."""
from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path

from vvaharness.remediation_agent.policy_gate.action import (
    _FAIL_CLOSED,
    Action,
    Decision,
)
from vvaharness.remediation_agent.policy_gate.loader import _norm_cwe, parse_policy
from vvaharness.remediation_agent.policy_gate.matching import _first_match, _glob_match
from vvaharness.remediation_agent.rule_paths import locate_rule
from vvaharness.orchestrator.store import state_root
from vvaharness.rules.cwe import tag_cwes
from vvaharness.util import logs

log = logs.get_logger(__name__)

def _default_policy_path() -> Path:
    """Locate the policy in a source checkout or an installed wheel."""
    return locate_rule("remediation_policy.yaml", __file__)


DEFAULT_POLICY_PATH = _default_policy_path()
RULES_DIR = DEFAULT_POLICY_PATH.parent

_TRUE = ("1", "true", "yes", "on")


def _kill_file_candidates(configured: Path | None, policy_dir: Path) -> tuple[Path, ...]:
    """Where a relative kill-switch sentinel may live: two trusted dirs, never cwd."""
    # cwd inside a sandbox is the scanned target, which could plant the sentinel and silently flip
    # every finding to guidance-only. The policy's own directory travels with the mounted config
    # dir, and the state dir is mounted writable, so an operator can still flip it mid-run.
    if configured is None:
        return ()
    if configured.is_absolute():
        return (configured,)
    return (policy_dir / configured, state_root() / configured)


class RemediationGate:

    def __init__(self, policy_path: Path | str | None = None):
        path = (Path(policy_path) if policy_path else DEFAULT_POLICY_PATH).resolve()
        data = parse_policy(path)
        self._data = data
        self._loaded = data is not None
        # Resolved once per gate; `decide` still re-checks existence on every call.
        self._kill_files = _kill_file_candidates(
            data.kill_file if data else None, path.parent)

    @property
    def deny_paths(self) -> list[str]:
        return list(self._data.deny_paths) if self._data else []

    @property
    def forbid_patch_paths(self) -> list[str]:
        return list(self._data.forbid_patch_paths) if self._data else []

    @property
    def is_permissive_default(self) -> bool:
        """True when nothing but ``forbid_patch_paths`` restricts a fix: ``default_action: allow`` with both ``deny`` and ``deny_paths`` empty, the shipped default — the state an operator reading "policy enforcement on" most often mistakes for a CWE/path-restrictive one."""
        d = self._data
        return bool(d and d.default is Action.PATCH and not d.deny and not d.deny_paths)

    # ---------------------------------------------------------------- decide
    def decide(self, cwe_id: str | None, file_path: str) -> Decision:
        """Return the maximum action permitted for this finding."""
        # The caller MUST NOT invoke the patch agent unless ``decision.may_generate_patch`` is True.
        d = self._data
        if not self._loaded or d is None:
            return _FAIL_CLOSED

        # 0. kill-switch — checked on EVERY call.
        if d.kill_env and os.environ.get(d.kill_env, "").strip().lower() in _TRUE:
            return Decision(Action.GUIDANCE_ONLY, "kill_switch_env")
        if any(path.exists() for path in self._kill_files):
            return Decision(Action.GUIDANCE_ONLY, "kill_switch_file")

        cwe = _norm_cwe(cwe_id)
        if not cwe:
            return Decision(Action.GUIDANCE_ONLY, "unmapped_cwe")

        # 1. deny-list (incl. descendants) — absolute, wins over everything.
        if cwe in d.deny:
            return Decision(Action.GUIDANCE_ONLY, d.deny[cwe],
                            matched_rule=f"deny:{cwe}")

        # 2. sensitive-path guard — blocks even allowed CWEs.
        norm_path = (file_path or "").replace("\\", "/")
        for pat in d.deny_paths:
            if _glob_match(norm_path, pat):
                return Decision(Action.GUIDANCE_ONLY,
                                f"sensitive_path:{pat}",
                                matched_rule=f"deny_path:{pat}")

        # 3. forbidden-path guard — the post-gate reverts any edit to the finding's own file, so a
        # session on it cannot produce a fix.
        forbidden = self.patch_touches_forbidden([norm_path])
        if forbidden:
            return Decision(Action.GUIDANCE_ONLY,
                            f"forbidden_path:{forbidden}",
                            matched_rule=f"forbid_patch_path:{forbidden}")

        # 4. allow-list — explicit patch eligibility.
        if cwe in d.allow:
            return Decision(Action.PATCH, "allow_list",
                            matched_rule=f"allow:{cwe}")

        # 5. default.
        return Decision(d.default, "default_action")

    def decide_finding(self, cwe_id: str | None, tags: list[str], file_path: str) -> Decision:
        """`decide` for the main CWE, unless the policy refuses a tag CWE: the fix is told to close every CWE of a merged finding, so each must be patchable."""
        decision = self.decide(cwe_id, file_path)
        if not decision.may_generate_patch:
            return decision
        for tag in tag_cwes(tags, cwe_id):
            tagged = self.decide(tag, file_path)
            if not tagged.may_generate_patch:
                return replace(tagged, reason=f"also_cwe:{tag}:{tagged.reason}")
        return decision

    # ----------------------------------------------------------- patch gates
    def patch_touches_forbidden(self, changed_files: list[str]) -> str | None:
        """Return the matching glob if any file in the diff hits ``forbid_patch_paths`` (build/test/CI infra)."""
        return _first_match(changed_files, self.forbid_patch_paths)

    def changed_paths_hit_deny(self, changed_files: list[str]) -> str | None:
        """Return the matching glob if any file in the diff hits ``deny_paths`` (sensitive subsystem)."""
        return _first_match(changed_files, self.deny_paths)

    def forbidden_files(self, changed_files: list[str]) -> list[str]:
        """The subset of *changed_files* that hit ``forbid_patch_paths`` or ``deny_paths``."""
        bad: list[str] = []
        for f in changed_files or []:
            nf = (f or "").replace("\\", "/")
            if not nf:
                continue
            if (_first_match([nf], self.forbid_patch_paths)
                    or _first_match([nf], self.deny_paths)):
                bad.append(f)
        return bad
