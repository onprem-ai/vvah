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
from __future__ import annotations

import hashlib
import subprocess
from itertools import chain
from pathlib import Path

from vvaharness.models import DroppedFinding, Finding
from vvaharness.models.scan.findings import ORIGIN_LEGACY_DISCOVERY
from vvaharness.orchestrator.identity import (
    FindingIdentity,
    identity_of,
    weakness_group,
)
from vvaharness.util.counters import COUNTERS
from vvaharness.util.stage_telemetry import STAGES


def _head_sha(repo: Path) -> str | None:
    """Return the scanned repo's current git HEAD SHA, or None for a non-git target / git failure."""
    try:
        r = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=20, check=False)
        return r.stdout.strip() if r.returncode == 0 else None
    except Exception:                                  # noqa: BLE001
        return None


def _config_file_sha256(config_path: str | Path) -> str | None:
    """Hash the raw config file bytes for a stage's provenance envelope."""
    # Its own helper, not manifest.py's private ``_config_sha256``: scan.py imports nothing from it
    try:
        return hashlib.sha256(Path(config_path).read_bytes()).hexdigest()
    except OSError:
        return None


#: The chunk-id suffix of the drops of a 1.6.0 S6 for the findings it discovered itself.
_LEGACY_DISCOVERY_CHUNK_SUFFIX = "+s6"


def _ledger_imbalance(s5_out_count: int, verified: list, dropped: list) -> str | None:
    """The finding-ledger balance check, from typed fields only (never COUNTERS, which are process-wide and read..."""
    # A 1.6.0 checkpoint resumed here still holds the findings its S6 discovered; they never entered verification
    discovered = sum(1 for f in verified if f.origin == ORIGIN_LEGACY_DISCOVERY)
    discovered_drops = sum(1 for d in dropped if d.chunk_id.endswith(_LEGACY_DISCOVERY_CHUNK_SUFFIX))
    accounted = len(verified) + len(dropped) - discovered - discovered_drops
    if accounted == s5_out_count:
        return None
    diff = s5_out_count - accounted
    if diff > 0:
        return (f"finding ledger does not balance: {s5_out_count} entered "
               f"verification, {accounted} accounted for in verified/dropped "
               f"({diff} missing)")
    return (f"finding ledger does not balance: {s5_out_count} entered "
           f"verification, {accounted} accounted for in verified/dropped "
           f"({-diff} more than entered — a double-count, not a loss)")


def _verified_counts(verified: list[Finding]) -> tuple[int, int]:
    """(TRUE_POSITIVE, EV-rescued) counts over *verified*."""
    # A row without a TRUE_POSITIVE verdict can only be an EV rescue of a static drop (_rescue).
    tps = sum(1 for f in verified if f.verdict == "TRUE_POSITIVE")
    return tps, len(verified) - tps


#: The S5 merge rules that join findings of one statement or route only, so the survivor's verdict applies to the row.
_ONE_PLACE_MERGE_RULES = frozenset({"same_key", "same_line"})


def _survivor_verdict(row: DroppedFinding, values: dict[FindingIdentity, set[str]]) -> DroppedFinding:
    """*row* with its survivor's one S6 verdict or drop reason; no value, two, or another rule leave it empty and counted."""
    found = (values.get(FindingIdentity(row.survivor_site_key, weakness_group(row.survivor_cwe)), set())
             if row.merge_rule in _ONE_PLACE_MERGE_RULES else set())
    verdict = next(iter(found)) if len(found) == 1 else ""
    if not verdict:
        COUNTERS.bump("s5_merge_survivor_verdict_unknown")
    return row.model_copy(update={"survivor_verdict": verdict})


def _with_survivor_verdicts(pre_dropped: list[DroppedFinding], verified: list[Finding],
                            dropped: list[DroppedFinding]) -> list[DroppedFinding]:
    """*pre_dropped* with `survivor_verdict` on each S5 merge row, read off S6's verified findings and drop rows."""
    if not any(r.merged_before_verification for r in pre_dropped):
        return pre_dropped
    values: dict[FindingIdentity, set[str]] = {}
    for f, value in chain(((f, f.verdict or "") for f in verified), ((d, d.reason) for d in dropped)):
        values.setdefault(identity_of(f), set()).add(value)
    return [_survivor_verdict(r, values) if r.merged_before_verification else r for r in pre_dropped]


def _verified_order(verified: list) -> list:
    """Sort S6 output into a stable order before it is checkpointed and handed to S7."""
    return sorted(verified, key=lambda f: (
        f.file, f.line_start, f.line_end, f.cwe or "", f.vuln_class or "",
        f.title or "", f.chunk_id or ""))


def _recorded_stage_outcome(step_id: str, fallback: str) -> str:
    """The outcome STAGES actually recorded for *step_id*, else *fallback*."""
    # status.stage() may close a stage as ``completed_with_errors``, so echo the record, not the arg
    rec = STAGES.snapshot().get(step_id) or {}
    recorded = rec.get("outcome")
    if recorded in (None, "running", "not_run"):
        return fallback
    return recorded
