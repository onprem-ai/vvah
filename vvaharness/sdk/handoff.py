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

"""Bringing your own findings: seed a stage's checkpoint, then resume from the stage after it."""
from __future__ import annotations

import warnings
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from vvaharness.models import Finding
from vvaharness.orchestrator import store as _store
from vvaharness.orchestrator.checkpoints import (
    DISCOVERY_STAGES,
    repo_id_for,
    seed_external_findings,
)

MAX_INJECTED_FINDINGS = 2_000

class HandoffError(ValueError):
    """Raised when findings cannot be handed to the pipeline."""


@dataclass(frozen=True)
class Handoff:
    """A seeded checkpoint: the repo and scan it belongs to, and how to resume onto it."""

    repo_id: str
    scan_id: str
    stage: str
    finding_count: int
    skipped: tuple[str, ...] = ()

    @property
    def run_id(self) -> str:
        """Deprecated alias of :attr:`repo_id`, kept for one release."""
        warnings.warn("Handoff.run_id is deprecated; use Handoff.repo_id", DeprecationWarning,
                      stacklevel=2)
        return self.repo_id

    @property
    def resume_argv(self) -> tuple[str, ...]:
        """The flag a scan needs to pick this up instead of recomputing the stage."""
        return ("--resume",)


def inject_findings(repo: Path | str, findings: Sequence[Finding], *,
                    skip_discovery: bool = True) -> Handoff:
    """Seeds the S4 checkpoint with *findings* so a resumed scan runs S5 onward on them."""
    if not findings:
        raise HandoffError("no findings to inject")
    if len(findings) > MAX_INJECTED_FINDINGS:
        raise HandoffError(
            f"{len(findings)} findings exceeds MAX_INJECTED_FINDINGS={MAX_INJECTED_FINDINGS}")
    bad = [f for f in findings if not isinstance(f, Finding)]
    if bad:
        raise HandoffError(f"every item must be a Finding; got {type(bad[0]).__name__}")
    repo_path = Path(repo).expanduser().resolve()
    if not repo_path.is_dir():
        raise HandoffError(f"repo is not a directory: {repo}")
    repo_id = repo_id_for(repo_path)
    ckpt_dir = _store.state_root() / "checkpoints" / repo_id
    _store.register_repo(repo_id, repo_root=str(repo_path), repo_name=repo_path.name)
    scan_id = _store.start_scan(repo_id, stop_after="inject")
    skipped = seed_external_findings(ckpt_dir, scan_id, findings, skip_discovery=skip_discovery)
    _store.finish_scan(scan_id)
    return Handoff(repo_id=repo_id, scan_id=scan_id, stage="s4", finding_count=len(findings),
                   skipped=skipped)


__all__ = ["DISCOVERY_STAGES", "MAX_INJECTED_FINDINGS", "Handoff", "HandoffError",
           "inject_findings"]
