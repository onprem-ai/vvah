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

"""Artefact folder names (lock-step with ``orchestrator.scan``) and scan-report discovery."""
from __future__ import annotations

from pathlib import Path

from vvaharness.orchestrator.artifacts import artifact_dir

# Must stay in lock-step with ``out_dir = repo / "security-scan"`` in orchestrator.scan.scan_repo.
SCAN_DIR_NAME = "security-scan"
REMEDIATION_DIR_NAME = "security-remediation"
REPORT_GLOB = "*_report.md"


def mtime_or_missing(path: Path) -> float:
    """*path*'s mtime, or ``-1.0`` when it cannot be stat'ed."""
    # A sort key has to tolerate an entry that vanished mid-sort: a concurrent
    # ``vvaharness gc`` rmtrees exactly the state-artifacts dirs being ranked here, and a
    # ``stat`` inside ``sorted`` sits outside any caller's ``try`` — the escaping
    # ``FileNotFoundError`` surfaced as a bare traceback out of ``remediate``.
    try:
        return path.stat().st_mtime
    except OSError:
        return -1.0


def find_scan_dir(repo: Path) -> Path | None:
    """Return ``<repo>/security-scan`` if it exists, else None."""
    # Validated through ``artifact_dir``: a symlinked ``security-scan``
    # would otherwise let a planted link redirect the report/findings.json read
    # anywhere on disk, the same way an unguarded write would (``artifacts.py``).
    # Raises ``UnsafeArtifactDir`` on a symlink or an escape; the caller decides
    # how to surface that.
    scan_dir = artifact_dir(repo, SCAN_DIR_NAME)
    return scan_dir if scan_dir.is_dir() else None


def latest_report(scan_dir: Path) -> Path | None:
    """Return the newest ``*_report.md`` in *scan_dir*, or None if there are none."""
    reports = sorted(
        Path(scan_dir).glob(REPORT_GLOB),
        key=lambda p: (p.name, mtime_or_missing(p)),
    )
    return reports[-1] if reports else None
