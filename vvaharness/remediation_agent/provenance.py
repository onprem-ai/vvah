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

"""Which on-disk finding cases this machine's S10 remediation actually produced — ``owned_cases`` is the read side of the trust boundary between the untrusted in-repo ``security-remediation/`` and the state store's own checkpoint rows, matching on both finding id and artifact directory."""

from __future__ import annotations

from pathlib import Path

from vvaharness.orchestrator import store
from vvaharness.orchestrator.checkpoints import (
    REMEDIATE_PREFIX,
    contained_repo_path,
    load_ckpt,
)

__all__ = ["owned_cases"]

#: Mirrors backends.sandbox.config.REPO_TARGET as a literal, not an import: the sandbox package
#: must stay off every validate run's import path.
_CONTAINED_REPO = Path("/workspace")


def owned_cases(scan_id: str, repo: Path | str | None = None) -> set[tuple[str, Path]]:
    """Return ``{(finding_id, artifact_dir.resolve()), ...}`` for every S10 record *scan_id* holds; matching both (not either alone) stops a planted case reusing a real id under a different slug, or vice versa."""
    # With *repo*, a directory recorded under the container's mount name, or the host path from
    # inside one, is re-rooted onto *repo* so host and contained runs see each other's cases;
    # only the root changes, the slug directory must still match exactly
    roots = _repo_roots(repo) if repo is not None else ()
    owned: set[tuple[str, Path]] = set()
    for step in store.steps_with_prefix(scan_id, REMEDIATE_PREFIX):
        record = load_ckpt(Path(), scan_id, step)
        if not isinstance(record, dict):
            continue
        finding_id = record.get("finding_id")
        artifact_dir = record.get("artifact_dir")
        if not finding_id or not artifact_dir:
            continue
        try:
            owned.add((finding_id, _rebased(Path(artifact_dir).resolve(), roots)))
        except OSError:
            continue
    return owned


def _repo_roots(repo: Path | str) -> tuple[Path, ...]:
    """*repo* resolved, then every name the same repository has on either side of the mount."""
    here = Path(repo).resolve()
    return (here, Path(contained_repo_path(repo)).resolve(), _CONTAINED_REPO)


def _rebased(path: Path, roots: tuple[Path, ...]) -> Path:
    """*path* moved from whichever of *roots* it sits under onto ``roots[0]``; else unchanged."""
    for root in roots:
        if path.is_relative_to(root):
            return (roots[0] / path.relative_to(root)).resolve()
    return path
