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

"""Per-repo state reset in vvaharness.orchestrator.batch.

Batch runs scan repos back-to-back in ONE process, so any process-global
one-shot state armed by repo 1 would silence the same diagnostic for every
later repo. The driver already reset TOKENS/STAGES/COUNTERS, the
response-quality counters and the CLI abort flag; these tests pin the
warn-once registries to the same contract: a warn-once diagnostic provoked by
repo N and again by repo N+1 must print for BOTH. That matters concretely for
the deepagents "no token usage recorded" WARN — on that route it is the only
signal that a stage's usage went unrecorded (the calls == calls_with_usage
check is vacuous there), so losing it hides a silent zero-cost stage in every
repo after the first.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

import vvaharness.backends.harness.deepagents.client as da_client
import vvaharness.backends.harness.deepagents.tools as da_tools
import vvaharness.backends.harness.deepagents.usage as da_usage
import vvaharness.backends.llm.cli as llm_cli
import vvaharness.backends.llm.deepagents as da
import vvaharness.backends.llm.openai as llm_openai
import vvaharness.backends.llm.registry as llm_registry
import vvaharness.backends.llm.tools as llm_tools
import vvaharness.codegraph.tools as graph_tools
import vvaharness.config as config_mod
import vvaharness.orchestrator.store.reference as store_reference
import vvaharness.pipeline.stages.s4.session as s4_session
import vvaharness.pipeline.stages.s5.anchor as s5_anchor
import vvaharness.pipeline.stages.s6.session as s6_session
import vvaharness.pipeline.stages.s8.session as s8_session
import vvaharness.util.warn_once as warn_once_mod
from vvaharness import skills
from vvaharness.backends.harness import middleware_hooks
from vvaharness.backends.harness.deepagents import (
    evidence_gate,
    tool_budget,
)
from vvaharness.backends.harness.deepagents.options import (
    model_building,
    response_format,
)
from vvaharness.backends.llm import cli_mcp, sdk
from vvaharness.orchestrator import batch, content_id, store
from vvaharness.orchestrator.scan import ScanOutcome
from vvaharness.pipeline.stages import s2, s4_deepdive
from vvaharness.remediation_agent import plugin_runner
from vvaharness.remediation_agent.plugin_runner import run as plugin_runner_run
from vvaharness.util import scan_progress
from vvaharness.util.warn_once import reset_warn_once_registries, warn_once
from vvaharness.validation.config import validate_role

# (registry set, distinctive one-shot message) — one entry per warn-once
# scope in the process. The sets are pinned BY NAME on their owning modules,
# matching how sibling tests address them; the reset must clear these exact
# objects in place, never re-home them.
_SCOPES = (
    (store._PERM_WARNED, "WARNONCE-TEST perm"),
    (store_reference._WARNED_REFERENCE, "WARNONCE-TEST reference"),
    (skills._WARNED_INJECT, "WARNONCE-TEST skills-inject"),
    (da._NO_USAGE_WARNED_TAGS, "WARNONCE-TEST no-usage"),
    (da._WARNED_LEGACY_KW, "WARNONCE-TEST legacy-kw"),
    (da_tools._WARNED_UNKNOWN_TOOLS, "WARNONCE-TEST unknown-tool"),
    (sdk._CACHE_ROUTE_NOTED, "WARNONCE-TEST cache-route"),
    # Registered for reset but previously unexercised here — found by
    # test_scopes_cover_every_registered_warn_once_site below.
    (da_usage._EXCLUSIVE_USAGE_WARNED, "WARNONCE-TEST exclusive-usage"),
    (da_client._EFFORT_UNSUPPORTED_WARNED, "WARNONCE-TEST effort"),
    (da_client._TRANSPORT_FALLBACK_WARNED, "WARNONCE-TEST transport-fallback"),
    # Same gap, closed for the batch of sites added to _REGISTRY_SITES
    # alongside them — each was a real one-shot registry with no reset
    # coverage, so repo N>1 in a batch run silently lost these diagnostics.
    (llm_openai._WARNED_DROPS, "WARNONCE-TEST openai-drops"),
    (sdk._WARNED_DROPS, "WARNONCE-TEST sdk-drops"),
    (middleware_hooks._WARNED, "WARNONCE-TEST middleware-hooks"),
    (cli_mcp._WARNED, "WARNONCE-TEST cli-mcp"),
    (da._WARNED_DROPPED_KNOBS, "WARNONCE-TEST dropped-knobs"),
    (llm_registry._WARNED_CLI_DROPPED, "WARNONCE-TEST cli-dropped"),
    (llm_cli._WARNED_CAPS, "WARNONCE-TEST caps"),
    (s2._WARNED_NO_GRAPH_TOOLS, "WARNONCE-TEST s2-no-graph-tools"),
    (s2.session._WARNED_DEGENERATE_GRAPH, "WARNONCE-TEST s2-degenerate-graph"),
    (s4_session._WARNED_DEGENERATE_GRAPH, "WARNONCE-TEST s4-degenerate-graph"),
    (s6_session._WARNED_NO_GRAPH, "WARNONCE-TEST s6-no-graph"),
    (s6_session._WARNED_DEGENERATE_GRAPH, "WARNONCE-TEST s6-degenerate-graph"),
    (s8_session._WARNED, "WARNONCE-TEST s8-chain-review"),
    (model_building._INFERRED_VENDOR_WARNED, "WARNONCE-TEST inferred-vendor"),
    (plugin_runner._WARNED_CLI_REDACTION, "WARNONCE-TEST cli-redaction"),
    (plugin_runner._WARNED_DEEPAGENTS_EGRESS, "WARNONCE-TEST deepagents-fix-egress"),
    (plugin_runner_run._WARNED_SYMLINK_ESCAPE, "WARNONCE-TEST symlink-escape"),
    (plugin_runner_run._WARNED_TREE_BUDGET, "WARNONCE-TEST tree-budget"),
    (s4_deepdive._WARNED_REDACTED_SOURCE, "WARNONCE-TEST s4-redacted-source"),
    (s5_anchor._WARNED_CALL_SITES, "WARNONCE-TEST s5-anchor-call-sites"),
    (content_id._WARNED, "WARNONCE-TEST s5-content-id-no-function"),
    (validate_role._WARNED_VIA_REWRITE, "WARNONCE-TEST validate-via-rewrite"),
    (tool_budget._WARNED_EXHAUSTED, "WARNONCE-TEST tool-budget-exhausted"),
    (evidence_gate._WARNED_RELENTED, "WARNONCE-TEST evidence-gate-relented"),
    (response_format._WARNED_DROPS, "WARNONCE-TEST response-format-drops"),
    (llm_tools._WARNED_POST_SCAN_READ, "WARNONCE-TEST post-scan read"),
    (config_mod._WARNED_RETIRED, "WARNONCE-TEST retired-config-keys"),
    (config_mod._WARNED_STATE_CHANGING, "WARNONCE-TEST state-changing-methods"),
    (config_mod._WARNED_S8_TURNS, "WARNONCE-TEST short-s8-review"),
    (graph_tools._WARNED_TOOL_FAILED, "WARNONCE-TEST graph-tool-failed"),
    (scan_progress._WARNED_LLM_REDACTION_FAILURE, "WARNONCE-TEST progress-redaction"),
)


def test_scopes_cover_every_registered_warn_once_site():
    """Parity guard: this file's _SCOPES must not drift from _REGISTRY_SITES.

    The batch re-arm test only proves what _SCOPES lists. A new warn-once site
    registered for reset but absent here silently drops out of coverage — which
    is exactly what happened when the cache-route note was added.
    """
    import sys as _sys
    registered = set()
    for mod_name, attr in warn_once_mod._REGISTRY_SITES:
        mod = _sys.modules.get(mod_name)
        if mod is not None:
            registered.add(id(getattr(mod, attr)))
    covered = {id(reg) for reg, _ in _SCOPES}
    assert registered <= covered, (
        "warn_once registries registered for reset but not exercised by "
        "_SCOPES — add them above"
    )


def _clear_scopes():
    for reg, _ in _SCOPES:
        reg.clear()


def _provoke_all_scopes():
    """What a scan stage does: fire each one-shot diagnostic once."""
    for reg, msg in _SCOPES:
        warn_once(reg, "batch-reset-probe", msg)


def _mk_repos(tmp_path, n=2):
    refs = []
    for i in range(n):
        d = tmp_path / f"repo{i}"
        d.mkdir()
        (d / "app.py").write_text("print('x')\n", encoding="utf-8")
        refs.append(d)
    return refs


def _args(tmp_path, **over):
    base = {
        "workspace": str(tmp_path / "ws"), "group_by_app": False,
        "stop_after": None, "keep_clones": True, "resume": False,
    }
    base.update(over)
    return SimpleNamespace(**base)


@pytest.mark.parametrize("grouped", [False, True])
def test_batch_auth_failure_stops_remaining_repositories(tmp_path, monkeypatch, grouped):
    from vvaharness.backends.harness.models import AuthenticationError

    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    refs = _mk_repos(tmp_path)
    list_file = tmp_path / "repos.txt"
    list_file.write_text("".join(f"app{index},repo{index},{repo}\n"
                                 for index, repo in enumerate(refs)))
    calls = []

    def fail(repo, module, app_id, args, cfg, path_prefix=None):
        calls.append(module)
        raise AuthenticationError("expired token", status_code=401)

    monkeypatch.setattr(batch, "scan_repo", fail)
    with pytest.raises(AuthenticationError):
        batch.run_batch(list_file, _args(tmp_path, group_by_app=grouped),
                        SimpleNamespace())
    assert len(calls) == 1


def test_reset_warn_once_registries_clears_in_place():
    _clear_scopes()
    _provoke_all_scopes()
    ids = [id(reg) for reg, _ in _SCOPES]
    assert all(reg for reg, _ in _SCOPES)
    reset_warn_once_registries()
    # Cleared, and the module-level set OBJECTS are untouched (sibling tests
    # pin them by name, so re-binding instead of clearing would break them).
    assert all(not reg for reg, _ in _SCOPES)
    assert ids == [id(reg) for reg, _ in _SCOPES]


def test_batch_rearms_warn_once_between_repos(tmp_path, monkeypatch, capsys):
    """Two repos in one batch, both provoking the same warn-once conditions:
    the warning must appear for BOTH repos, not just the first."""
    _clear_scopes()
    refs = _mk_repos(tmp_path)
    list_file = tmp_path / "repos.txt"
    list_file.write_text(
        "".join(f"app{i},repo{i},{d}\n" for i, d in enumerate(refs)),
        encoding="utf-8")

    def fake_scan(repo, module, app_id, args, cfg, path_prefix=None):
        _provoke_all_scopes()
        return ScanOutcome(report_path=None, finding_count=0, exit_code=0)

    monkeypatch.setattr(batch, "scan_repo", fake_scan)
    rc = batch.run_batch(list_file, _args(tmp_path), SimpleNamespace())
    err = capsys.readouterr().err
    assert rc == 0
    for _, msg in _SCOPES:
        assert err.count(msg) == 2, (
            f"one-shot diagnostic {msg!r} must fire once per repo "
            f"(saw {err.count(msg)}) — warn-once registries not re-armed "
            f"between batch repos")


def test_batch_grouped_rearms_warn_once_between_app_groups(
        tmp_path, monkeypatch, capsys):
    _clear_scopes()
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    refs = _mk_repos(tmp_path)
    list_file = tmp_path / "repos.txt"
    list_file.write_text(
        "".join(f"app{i},repo{i},{d}\n" for i, d in enumerate(refs)),
        encoding="utf-8")

    def fake_scan(repo, module, app_id, args, cfg, path_prefix=None):
        _provoke_all_scopes()
        return ScanOutcome(report_path=None, finding_count=0, exit_code=0)

    monkeypatch.setattr(batch, "scan_repo", fake_scan)
    rc = batch.run_batch(list_file, _args(tmp_path, group_by_app=True),
                         SimpleNamespace())
    err = capsys.readouterr().err
    assert rc == 0
    for _, msg in _SCOPES:
        assert err.count(msg) == 2, (
            f"one-shot diagnostic {msg!r} must fire once per app-group "
            f"(saw {err.count(msg)})")


@pytest.mark.skipif(not store._POSIX, reason="symlink refusal is POSIX-only")
@pytest.mark.parametrize("grouped", [False, True], ids=["per-repo", "grouped"])
def test_batch_symlinked_state_dir_exits_2_once(tmp_path, monkeypatch, capsys,
                                                grouped):
    """A refused state store is environment-wide: --repo-file exits 2 with one
    line on the first repo, rather than recording every repo as FAILED."""
    from unittest.mock import MagicMock

    import vvaharness.config as cfg_mod
    from vvaharness.orchestrator import entry

    real = tmp_path / "real-state"
    real.mkdir(mode=0o700)
    link = tmp_path / "state"
    link.symlink_to(real)
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(link))
    refs = _mk_repos(tmp_path)
    list_file = tmp_path / "repos.txt"
    list_file.write_text(
        "".join(f"app{i},repo{i},{d}\n" for i, d in enumerate(refs)),
        encoding="utf-8")

    scanned = []

    def fake_scan(repo, module, app_id, args, cfg, path_prefix=None):
        scanned.append(module)
        store.connect()
        return ScanOutcome(report_path=None, finding_count=0, exit_code=0)

    cfg = MagicMock()
    cfg._data = {}
    monkeypatch.setattr(cfg_mod, "load", MagicMock(return_value=cfg))
    monkeypatch.setattr(entry, "configure_backends", MagicMock())
    monkeypatch.setattr(entry, "_set_cmdb_path", MagicMock())
    monkeypatch.setattr(entry, "_cmdb_path", MagicMock(return_value=None))
    monkeypatch.setattr(batch, "scan_repo", fake_scan)
    argv = ["--repo-file", str(list_file), "--workspace", str(tmp_path / "ws"),
            "--keep-clones", "--skip-preflight"]
    if grouped:
        argv.append("--group-by-app")
    assert entry.main(argv) == 2
    err = capsys.readouterr().err
    assert "symlink" in err and "Traceback" not in err
    assert "FAILED" not in err and "scan failed" not in err
    assert len(scanned) <= 1  # the second repo/app is never attempted
