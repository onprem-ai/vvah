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
"""The S0-S11 scan pipeline (`scan_repo`); every name is re-exported here because core.py reads them back so tests can patch them."""
from __future__ import annotations

import httpx

from vvaharness import config as config_mod
from vvaharness.backends.harness.models import is_halt_error
from vvaharness.backends.llm.registry import resolve as resolve_model
from vvaharness.codegraph import build_graph
from vvaharness.codegraph.security import SecurityEnricher
from vvaharness.codegraph.security.view import view_for
from vvaharness.injectors.cve_feed import load_cves
from vvaharness.injectors.design_controls import load_controls
from vvaharness.manifest import set_run_artifacts_dir
from vvaharness.orchestrator import store as _store
from vvaharness.orchestrator.artifacts import (
    SCAN_DIR_NAME,
    artifact_dir,
    contained,
    scan_output_dir,
)
from vvaharness.orchestrator.checkpoints import (
    contained_repo_path,
    load_ckpt,
    load_stage_provenance,
    repo_id_for,
    s4_stage_complete,
    save_ckpt,
    save_stage_provenance,
    seed_external_findings,
)
from vvaharness.orchestrator.cmdb import _load_app_profile
from vvaharness.orchestrator.config_paths import _iter_model_roles, _resolve_against
from vvaharness.orchestrator.enrich_findings import _enrich_findings
from vvaharness.orchestrator.scan._util import (
    _config_file_sha256,
    _head_sha,
    _ledger_imbalance,
    _recorded_stage_outcome,
    _verified_counts,
    _verified_order,
    _with_survivor_verdicts,
)
from vvaharness.orchestrator.scan.ev_bridge import (
    _ev_collection_in,
    _ev_oob_selftest,
    _ev_prep,
)
from vvaharness.orchestrator.scan.phase4 import (
    _is_complete_scan,
    _prune_ev_replays,
    _record_candidates,
    _record_findings,
)
from vvaharness.orchestrator.scan.remediation import (
    _progress_detail,
    _remediate_preflight,
    _run_remediation,
    _run_validation,
    _validate_preflight,
)
from vvaharness.orchestrator.scan.reporting import (
    DiffReportInputs,
    _apply_degradation_flags,
    _artifact_module_name,
    _upload_to_ingest,
    _write_reports,
    refresh_report_tokens,
    token_total_line,
)
from vvaharness.pipeline import reconcile
from vvaharness.pipeline.stages import (
    s0_seed,
    s1_autoexclude,
    s1_preprocess,
    s2,
    s3_decompose,
    s4_deepdive,
    s5,
    s6_verify,
    s7_dedup,
    s8_chain,
    s9_sarif,
)
from vvaharness.report.redact import redact
from vvaharness.scope import scope_after
from vvaharness.sdk.loading import load_plugin_set
from vvaharness.skills import with_injected_skills
from vvaharness.util import console
from vvaharness.util import errlog as _errlog
from vvaharness.util import metrics as _metrics
from vvaharness.util.counters import COUNTERS
from vvaharness.util.events import Event
from vvaharness.util.exceptions import S2HollowAfterRetry
from vvaharness.util.pricing import load_pricing_cached
from vvaharness.util.scan_progress import ScanProgress, set_active_tracker
from vvaharness.util.stage_telemetry import (
    CACHED_PROVENANCE,
    STAGE_ROLES,
    STAGES,
    stage_token_bucket,
)
from vvaharness.util.stage_telemetry import _resolve_model as _resolve_stage_role
from vvaharness.util.status import stage
from vvaharness.util.tokens import TOKENS

# Last, deliberately: core.py's `@_scan.with_injected_skills` decorator runs at import time,
# so with_injected_skills (and every other name core.py reaches via `_scan.<name>`) must
# already be bound on this module before core is imported.
from vvaharness.orchestrator.scan.core import ScanOutcome, scan_repo  # isort: skip

__all__ = [
    "CACHED_PROVENANCE",
    "COUNTERS",
    "SCAN_DIR_NAME",
    "STAGES",
    "STAGE_ROLES",
    "TOKENS",
    "DiffReportInputs",
    "Event",
    "S2HollowAfterRetry",
    "ScanOutcome",
    "ScanProgress",
    "SecurityEnricher",
    "_apply_degradation_flags",
    "_artifact_module_name",
    "_config_file_sha256",
    "_enrich_findings",
    "_errlog",
    "_ev_collection_in",
    "_ev_oob_selftest",
    "_ev_prep",
    "_head_sha",
    "_is_complete_scan",
    "_iter_model_roles",
    "_ledger_imbalance",
    "_load_app_profile",
    "_metrics",
    "_progress_detail",
    "_prune_ev_replays",
    "_record_candidates",
    "_record_findings",
    "_recorded_stage_outcome",
    "_remediate_preflight",
    "_resolve_against",
    "_resolve_stage_role",
    "_run_remediation",
    "_run_validation",
    "_store",
    "_upload_to_ingest",
    "_validate_preflight",
    "_verified_counts",
    "_verified_order",
    "_with_survivor_verdicts",
    "_write_reports",
    "artifact_dir",
    "build_graph",
    "config_mod",
    "console",
    "contained",
    "contained_repo_path",
    "httpx",
    "is_halt_error",
    "load_ckpt",
    "load_controls",
    "load_cves",
    "load_plugin_set",
    "load_pricing_cached",
    "load_stage_provenance",
    "reconcile",
    "redact",
    "refresh_report_tokens",
    "repo_id_for",
    "resolve_model",
    "s0_seed",
    "s1_autoexclude",
    "s1_preprocess",
    "s2",
    "s3_decompose",
    "s4_deepdive",
    "s4_stage_complete",
    "s5",
    "s6_verify",
    "s7_dedup",
    "s8_chain",
    "s9_sarif",
    "save_ckpt",
    "save_stage_provenance",
    "scan_output_dir",
    "scan_repo",
    "scope_after",
    "seed_external_findings",
    "set_active_tracker",
    "set_run_artifacts_dir",
    "stage",
    "stage_token_bucket",
    "token_total_line",
    "view_for",
    "with_injected_skills",
]
