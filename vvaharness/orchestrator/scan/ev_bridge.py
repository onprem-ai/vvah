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
"""Orchestrator-side glue calling into the real `vvaharness.exploit_verification` package."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from vvaharness.orchestrator.checkpoints import EV_COLLECTION_STEP, load_ckpt, save_ckpt
from vvaharness.util import console
from vvaharness.util.counters import COUNTERS


def _is_batch(args) -> bool:
    """A ``--repo-file`` run: EV is single-repo only, so a batch arms it from no source."""
    return bool(getattr(args, "repo_file", None))


def _record_ev_input(col, resumed: bool) -> None:
    """Name the collection EV runs on in the manifest's ``counters`` (env names no resumed one)."""
    # Hash of the parsed collection, which is what the checkpoint stores: a resume matches its origin.
    # "parsed" in the name: it never equals the top-level ev_api_collection_sha256 (the file's bytes)
    canonical = json.dumps(col.model_dump(mode="json"), sort_keys=True, default=str)
    COUNTERS.note("ev_collection_source", "checkpoint" if resumed else "env")
    COUNTERS.bump("ev_collection_endpoints", len(col.endpoints))
    COUNTERS.note("ev_collection_parsed_sha256",
                  hashlib.sha256(canonical.encode("utf-8")).hexdigest())


def _ev_collection_in(repo: Path, args, ckpt_dir: Path, scan_id: str, collection_in=None):
    """Resolve the collection EV should work from: ``(collection, resumed)``."""
    # Precedence: EV_API_COLLECTION then the ev_collection checkpoint, --resume ONLY (EV sends live)
    from vvaharness.exploit_verification import options as ev_options

    # A batch entry can share its run id with an earlier single-repo EV scan of the same path,
    # so its --resume would re-arm EV from that scan's checkpoint: a batch never verifies
    if _is_batch(args):
        return None, False
    if ev_options.collection_path(os.environ):
        if collection_in is None:
            # No gate object means a direct caller (e.g. a test): nothing to verify against, EV off
            console.write("  [ev-probe] no parsed collection handed to the scan; skipping "
                          "exploit verification")
            return None, False
        return collection_in, False

    if not getattr(args, "resume", False):
        return None, False
    col = load_ckpt(ckpt_dir, scan_id, EV_COLLECTION_STEP)
    if col is None:
        # Silent for an ordinary SAST-only resume; a --stop-after ev resume asked for a check.
        if getattr(args, "stop_after", None) == "ev":
            console.write("  [ev] no checkpointed collection for this run — set "
                          "EV_API_COLLECTION")
        return None, False
    console.write(f"  [ev] reusing the checkpointed collection "
                  f"({len(col.endpoints)} endpoint(s), {col.source_format}) — exploit "
                  f"verification is ON for this resumed run")
    return col, True


def _ev_prep(repo: Path, args, cfg, *, ckpt_dir: Path, scan_id: str,
             collection_in=None) -> dict | None:
    """Exploit-verification prep: probe the collection's reachability against the live target and return the (re..."""
    # Pre-S1: --stop-after ev needs no graph/spend; EVUnreachableError -> exit 2; never edits repo
    from vvaharness.exploit_verification import options as ev_options
    from vvaharness.exploit_verification import probe as ev_probe
    from vvaharness.exploit_verification.errors import EVInputError
    from vvaharness.exploit_verification.executor._core import method_notice
    from vvaharness.exploit_verification.settings import ev_source

    # Master switch first: resolving a collection reads disk and logs, which an EV-off run must not
    if ev_options.profile_disabled(cfg):
        return None
    # Before the `enabled: true` check below: a batch is off, not missing a collection
    # (entry warns once for the whole batch, and refuses `enabled: true` outright)
    if _is_batch(args):
        return None
    from vvaharness.orchestrator import scan as _scan
    col_in, resumed = _scan._ev_collection_in(repo, args, ckpt_dir, scan_id, collection_in)
    if col_in is None:
        # `enabled: true` = REQUIRED, and this is the first point that knows if a collection exists
        if ev_options.required(cfg):
            raise EVInputError(
                "step6_exploit_verification.enabled: true requires a collection, and "
                "this run resolved none (EV_API_COLLECTION unset, and no checkpointed "
                "collection to resume). Set EV_API_COLLECTION, or set "
                "enabled: auto to make verification optional.")
        return None
    opts = ev_options.load_options(cfg, os.environ, resumed_collection=resumed)
    if not opts.enabled:
        return None

    # Checked here too: a resumed run's collection came from a checkpoint preflight cannot read
    _model_err = ev_options.model_preflight(cfg)
    if _model_err:
        raise EVInputError(_model_err)

    if resumed:
        # The offline gate had no path to run on, so its env-dependent checks run here, pre-S1
        from vvaharness.exploit_verification import gate as ev_gate
        result = ev_gate.run_gate(opts, os.environ, collection=col_in)
        if result.checks:
            console.write("  [exploit-verification] collection gate (from checkpoint):")
            console.write(ev_gate.format_checks(result.checks))
    else:
        # Persist the parsed input, not the probe's annotations: reachability is per-deployment
        save_ckpt(ckpt_dir, scan_id, EV_COLLECTION_STEP, col_in)

    # Recorded before the probe: from here on the run sends live traffic from this collection
    _record_ev_input(col_in, resumed)
    allow_sc = bool(ev_options.ev_knob(cfg, "allow_state_changing_methods"))
    console.write("  [ev] " + method_notice(
        allow_state_changing=allow_sc, safe_mode=bool(opts.safe_mode),
        opened_by=ev_source(cfg, "allow_state_changing_methods"),
        delete_by=ev_source(cfg, "safe_mode")))
    col = ev_probe.run_probe(col_in, opts, allow_state_changing=allow_sc)
    # None → the on_unreachable=abort policy disabled EV for this run.
    if col is None:
        return None
    _scan._ev_oob_selftest(opts)
    return col.model_dump()


def _ev_oob_selftest(opts) -> None:
    """Validate the OOB listener early (before model spend) and log the outcome."""
    from vvaharness.exploit_verification.executor.oob import resolve_oob

    mgr = resolve_oob(opts)
    if not mgr.enabled:
        if (opts.oob_mode or "auto") != "off":
            console.write("  [ev-oob] out-of-band listener off (no EV_OOB_URL and the "
                          "target is not loopback) — blind-only findings will fall to "
                          "static")
        return
    try:
        mgr.start()
        ok = mgr.self_test()
        console.mark("ok" if ok else "fail",
                     f"[ev-oob] listener {'reachable' if ok else 'NOT reachable'} "
                     f"(self-test {mgr.advertised_url}); the target must be able to "
                     f"reach this URL")
    finally:
        mgr.stop()
