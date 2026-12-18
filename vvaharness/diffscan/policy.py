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

"""Change-class routing: force a full scan ahead of the ratio gate."""
# A dependency-manifest or security-posture change forces a full scan ahead
# of the change-ratio gate, not instead of it. Fail-closed, modeled on
# ``remediation_agent/policy_gate/loader.py``: a missing or malformed policy
# file never reads as "no match" (fail-open on a safety gate) -- it reads as
# a force-full trigger of its own.
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import yaml

from vvaharness.scope import glob_hit
from vvaharness.util import logs

log = logs.get_logger(__name__)

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "diff_policy.yaml"


@dataclass
class DiffPolicy:
    """The parsed change-class glob lists."""
    # ``None`` instead of this type means load failed; callers must treat
    # that as fail-closed, never as empty.
    dependency_manifest: tuple[str, ...] = field(default_factory=tuple)
    security_posture: tuple[str, ...] = field(default_factory=tuple)
    docs_test_format: tuple[str, ...] = field(default_factory=tuple)


def load_policy(path: Path = DEFAULT_POLICY_PATH) -> DiffPolicy | None:
    """Parse the change-class policy file, or ``None`` on any load/parse error."""
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        log.exception("diff-scan change-class policy load failed -- fail-closed to force-full")
        return None
    if not isinstance(doc, dict):
        log.error("diff-scan change-class policy at %s is not a mapping -- fail-closed to force-full",
                  path)
        return None
    return DiffPolicy(
        dependency_manifest=tuple(doc.get("dependency_manifest") or ()),
        security_posture=tuple(doc.get("security_posture") or ()),
        docs_test_format=tuple(doc.get("docs_test_format") or ()),
    )


def policy_sha256(path: Path = DEFAULT_POLICY_PATH) -> str | None:
    """Fingerprint the policy file for the manifest."""
    # The same way ``manifest.py``'s ``_input_fingerprint`` hashes ``policy_file``.
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _matches_any(rel: str, globs: tuple[str, ...]) -> bool:
    # Identical glob semantics to scope/walk.py's own glob_hit() (fnmatch-based, same
    # "**/" root-level basename fallback) -- delegated rather than reimplemented, so
    # the two can't silently drift apart.
    return glob_hit(rel, globs) is not None


#: The two change classes that force a full scan; a subset of plan.py's broader ForceFullReason.
ChangeClassReason = Literal["dependency_manifest", "security_posture"]


def classify_change(rel: str, policy: DiffPolicy) -> ChangeClassReason | None:
    """Return the change class a changed path belongs to that forces a full scan."""
    # One of ``"dependency_manifest"`` or ``"security_posture"``, or ``None``
    # when it matches neither force-full class. ``docs_test_format`` is
    # informational only and never returned here -- it never forces a scan.
    if _matches_any(rel, policy.dependency_manifest):
        return "dependency_manifest"
    if _matches_any(rel, policy.security_posture):
        return "security_posture"
    return None


def any_force_full(changed: list[str], policy: DiffPolicy | None) -> ChangeClassReason | None:
    """The ``force_full_reason`` for a changed-file set under *policy*."""
    # ``None`` when nothing in it trips a change class. A ``None`` *policy* (load
    # failed) is handled by the caller as ``"policy_unavailable"`` -- this
    # function never silently treats a missing policy as "no match".
    for rel in changed:
        reason = classify_change(rel, policy) if policy is not None else None
        if reason is not None:
            return reason
    return None
