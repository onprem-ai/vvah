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

"""Unit tests for vvaharness.util.metrics — pure aggregation helpers.

Offline & deterministic: no network, no LLM, no subprocess. The only global
state touched is util.tokens.TOKENS; an autouse fixture resets it so the full
suite is order-independent.
"""
from __future__ import annotations

import re

import pytest

from vvaharness.models import (
    ContextPackage,
    DroppedFinding,
    FinalReport,
    InvestigationUnit,
    ScanMetrics,
    ScopeEntry,
    TaskManifest,
    Threat,
    ThreatModel,
)
from vvaharness.util import metrics
from vvaharness.util.counters import COUNTERS
from vvaharness.util.pricing import ModelPricing, PricingTable
from vvaharness.util.tokens import TOKENS

# Global-state isolation: TOKENS and COUNTERS are process-wide singletons.
# Both are reset before AND after every test by the autouse fixtures in
# tests/conftest.py (_reset_token_counter / _reset_stage_counters), so neither
# prior accounting nor our own writes leak into sibling test files.


# now_iso
def test_now_iso_matches_utc_zulu_format():
    ts = metrics.now_iso()
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", ts), ts


def test_now_iso_roundtrips_via_fromisoformat():
    from datetime import datetime, timezone

    ts = metrics.now_iso()
    parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    assert parsed.tzinfo == timezone.utc


# _loc — counts non-blank lines, swallows OSError
def test_loc_counts_only_nonblank_lines(tmp_path):
    p = tmp_path / "code.py"
    # 3 non-blank lines, 2 blank/whitespace-only lines
    p.write_text("alpha\n\nbeta\n   \ngamma\n", encoding="utf-8")
    assert metrics._loc(p) == 3


def test_loc_empty_file_is_zero(tmp_path):
    p = tmp_path / "empty.py"
    p.write_text("", encoding="utf-8")
    assert metrics._loc(p) == 0


def test_loc_missing_file_returns_zero(tmp_path):
    # OSError path: file does not exist.
    assert metrics._loc(tmp_path / "does-not-exist.py") == 0


def test_loc_directory_returns_zero(tmp_path):
    # Opening a directory raises OSError (IsADirectoryError) -> 0.
    assert metrics._loc(tmp_path) == 0


# Helpers to build inputs for build()
def _write(repo, rel, text):
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return rel


def _ctx(repo_root, all_files, excluded=None):
    return ContextPackage(
        repo_root=str(repo_root),
        language="python",
        all_files=list(all_files),
        excluded=excluded if excluded is not None else {},
    )


def _unit(unit_id, files, **kw):
    """A minimally-valid InvestigationUnit: only `id`/`files` vary across
    these tests, so the required threat-surface fields get fixed filler."""
    return InvestigationUnit(
        id=unit_id, threat="t", surface="s", actor="external", asset="a",
        impact="low", likelihood="low", files=files, **kw,
    )


def test_drop_counts_split_the_merges_before_verification_from_the_s4_removals(tmp_path):
    def row(reason, **over):
        return DroppedFinding(file="a.py", line=1, vuln_class="other", title="t", chunk_id="c",
                              reason=reason, **over)

    rows = [row("DUPLICATE", merge_rule="same_line"), row("DUPLICATE", merge_rule="span_overlap"),
            row("DUPLICATE", merge_rule="investigation_same_site"),
            row("EXCLUDED", detail="investigation cap: unit c keeps its first 50 findings"),
            row("FALSE_POSITIVE"), row("DUPLICATE", canonical_idx=0)]
    assert metrics.drop_counts(rows) == (2, 2)
    m = metrics.build(
        _ctx(tmp_path, []), TaskManifest(units=[]),
        repo_name="repo", start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=1,
        merged_before_verification=2, investigation_dropped=2)
    assert (m.duplicate_count, m.merged_before_verification_count,
            m.investigation_dropped_count) == (1, 2, 2)


# build — unit classification (risk / catchall / specialist / taint /
# threat / other), keyed on the unit id's prefix.
def test_build_classifies_chunk_kinds(tmp_path):
    repo = tmp_path / "repo"
    f_risk = _write(repo, "src/a.py", "x = 1\n")
    f_catch = _write(repo, "src/b.py", "y = 2\n")
    f_spec = _write(repo, "src/c.py", "z = 3\n")

    manifest = TaskManifest(units=[
        _unit("chunk-01", [f_risk]),
        _unit("catchall-1", [f_catch]),
        _unit("spec-crypto-01", [f_spec]),
    ])
    ctx = _ctx(repo, [f_risk, f_catch, f_spec])

    m = metrics.build(
        ctx, manifest,
        repo_name="repo", start_ts="2026-01-01T00:00:00Z",
        end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )

    assert m.chunks_total == 3
    assert m.chunks_specialist == 1
    assert m.chunks_catchall == 1
    assert m.chunks_risk == 1
    # scope entries carry sorted files + classified kind
    kinds = {e.name: e.kind for e in m.scope}
    assert kinds == {
        "chunk-01": "risk",
        "catchall-1": "catchall",
        "spec-crypto-01": "specialist",
    }
    assert all(isinstance(e, ScopeEntry) for e in m.scope)


def test_build_taint_and_threat_chunks_are_not_counted_as_risk(tmp_path):
    # This is the defect the reclassification fixes: taint-derived and
    # per-threat units never start with "catchall-", so the old
    # logic counted them as "risk" -- meaning a report could not tell an
    # operator whether the risk-ranking model call (the actual "chunk-*"
    # units) had run at all.
    repo = tmp_path / "repo"
    f_taint = _write(repo, "app/handlers.py", "x = 1\n")
    f_threat = _write(repo, "app/routes.py", "y = 2\n")
    f_risk = _write(repo, "app/util.py", "z = 3\n")

    manifest = TaskManifest(units=[
        _unit("taint-01", [f_taint]),
        _unit("threat-t1", [f_threat]),
        _unit("chunk-01", [f_risk]),
    ])
    ctx = _ctx(repo, [f_taint, f_threat, f_risk])
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    # Only the "chunk-01" unit is "risk" now.
    assert m.chunks_risk == 1
    kinds = {e.name: e.kind for e in m.scope}
    assert kinds == {
        "taint-01": "taint",
        "threat-t1": "threat",
        "chunk-01": "risk",
    }
    assert m.chunks_by_kind == {"taint": 1, "threat": 1, "risk": 1}


def test_build_classifies_one_chunk_of_each_five_kinds_into_five_buckets(tmp_path):
    repo = tmp_path / "repo"
    files = {
        name: _write(repo, f"{name}.py", "x = 1\n")
        for name in ("taint", "catchall", "spec", "threat", "chunk")
    }
    manifest = TaskManifest(units=[
        _unit("taint-01", [files["taint"]]),
        _unit("catchall-1", [files["catchall"]]),
        _unit("spec-crypto-01", [files["spec"]]),
        _unit("threat-t9", [files["threat"]]),
        _unit("chunk-01", [files["chunk"]]),
    ])
    ctx = _ctx(repo, list(files.values()))
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.chunks_by_kind == {
        "taint": 1, "catchall": 1, "specialist": 1, "threat": 1, "risk": 1,
    }
    assert m.chunks_risk == 1  # counts exactly the "chunk-" unit
    assert len({e.kind for e in m.scope}) == 5


def test_build_classifies_unrecognised_id_prefix_as_other_and_counts_it(tmp_path):
    # A unit id that matches none of the five known prefixes must be visible
    # as its own bucket rather than silently folded into "risk".
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x = 1\n")
    manifest = TaskManifest(units=[_unit("weird-shape-01", [f])])
    ctx = _ctx(repo, [f])
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.scope[0].kind == "other"
    assert m.chunks_by_kind == {"other": 1}
    assert m.chunks_risk == 0
    assert m.chunks_catchall == 0
    assert m.chunks_specialist == 0


# build — analyzed-file coverage (only files that are also in ctx.all_files)
def test_build_analyzed_unique_intersects_scope(tmp_path):
    repo = tmp_path / "repo"
    a = _write(repo, "a.py", "x=1\n")
    b = _write(repo, "b.py", "y=2\n")
    # "ghost.py" is referenced by a unit but NOT in all_files -> excluded.
    manifest = TaskManifest(units=[_unit("c1", [a, b, "ghost.py"])])
    ctx = _ctx(repo, [a, b])
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.total_files_in_scope == 2
    # ghost.py is analyzed but not in scope -> not counted
    assert m.analyzed_files_unique == 2


def test_build_folders_scanned_includes_dot_and_dirs(tmp_path):
    repo = tmp_path / "repo"
    top = _write(repo, "top.py", "a=1\n")          # no slash -> not a folder
    nested = _write(repo, "pkg/sub/mod.py", "b=2\n")
    manifest = TaskManifest(units=[_unit("c1", [top, nested])])
    ctx = _ctx(repo, [top, nested])
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert "." in m.folders_scanned
    assert "pkg/sub" in m.folders_scanned
    # sorted output
    assert m.folders_scanned == sorted(m.folders_scanned)


# build — LOC by language (in-scope vs scanned)
def test_build_loc_by_language_scope_vs_scanned(tmp_path):
    repo = tmp_path / "repo"
    # 2 python files, only one analyzed; 1 unknown-ext file -> "other"
    py_scanned = _write(repo, "scanned.py", "a\nb\nc\n")     # 3 loc
    py_unscanned = _write(repo, "skipped.py", "x\ny\n")      # 2 loc
    other = _write(repo, "data.unknownext", "k\n")           # 1 loc -> other

    manifest = TaskManifest(units=[_unit("c1", [py_scanned])])
    ctx = _ctx(repo, [py_scanned, py_unscanned, other])
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.loc_in_scope_by_language["python"] == 5   # 3 + 2
    assert m.loc_scanned_by_language["python"] == 3     # only scanned.py
    assert m.loc_in_scope_by_language["other"] == 1
    # "other" not analyzed -> absent or zero in scanned map
    assert m.loc_scanned_by_language.get("other", 0) == 0


def test_loc_pass_announces_itself_and_runs_on_a_worker_pool(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "repo"
    files = [_write(repo, f"m{i}.py", "a\nb\n") for i in range(5)]
    workers = []

    class _Spy(metrics.ThreadPoolExecutor):
        def __init__(self, max_workers=None, **kw):
            workers.append(max_workers)
            super().__init__(max_workers, **kw)

    monkeypatch.setattr(metrics, "ThreadPoolExecutor", _Spy)
    m = metrics.build(
        _ctx(repo, files), TaskManifest(units=[_unit("c1", files)]), repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )

    assert workers and workers[0] > 1
    assert m.loc_in_scope_by_language["python"] == 10
    err = capsys.readouterr().err
    assert err.count("[metrics] counting lines in 5 files") == 1
    assert "[metrics] loc" in err


# build — duration parsing (happy + malformed timestamps)
def test_build_duration_from_valid_timestamps(tmp_path):
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    ctx = _ctx(repo, [f])
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:01:30Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.duration_sec == 90.0


def test_build_duration_zero_on_malformed_timestamp(tmp_path):
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    ctx = _ctx(repo, [f])
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="not-a-timestamp", end_ts="also-bad",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.duration_sec == 0.0


# build — token accounting (available vs unavailable)
def test_build_tokens_unavailable_when_no_usage(tmp_path):
    # No TOKENS.add(dict) call -> calls_with_usage == 0 -> token fields None.
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    ctx = _ctx(repo, [f])
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.prompt_tokens is None
    assert m.completion_tokens is None
    assert m.total_tokens is None
    assert m.tokens_by_phase is None


def test_build_tokens_populated_from_usage(tmp_path):
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    ctx = _ctx(repo, [f])

    # Record real usage on the global counter under a labelled phase.
    with TOKENS.phase("s4"):
        TOKENS.add({
            "input_tokens": 100,
            "cache_creation_input_tokens": 20,
            "cache_read_input_tokens": 5,
            "output_tokens": 40,
        })

    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    # prompt = fresh + cache-write = 100 + 20
    assert m.prompt_tokens == 120
    assert m.completion_tokens == 40
    assert m.total_tokens == 160
    assert m.tokens_by_phase is not None
    assert m.tokens_by_phase["s4"]["prompt"] == 120
    assert m.tokens_by_phase["s4"]["completion"] == 40
    assert m.tokens_by_phase["s4"]["cache_read"] == 5


def test_build_priced_cost_uses_the_role_models_and_price_table(tmp_path):
    """The token counts stage_telemetry already prices for the run manifest
    must reach ScanMetrics too — previously computed nowhere but the manifest
    section, so a report/findings.json consumer had no way to see run cost at
    all on a route that reports no cost of its own (openai/sdk/deepagents)."""
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    ctx = _ctx(repo, [f])

    with TOKENS.phase("s4-deepdive"):
        TOKENS.add({"input_tokens": 1_000_000, "output_tokens": 0})

    pricing = PricingTable(
        models={"gpt-x": ModelPricing(input_per_mtok=3.0, output_per_mtok=15.0)},
        path="p.yaml", sha256="x", source="config",
    )
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
        role_models={"deepdive": "gpt-x"}, pricing=pricing,
    )
    assert m.priced_cost_usd == pytest.approx(3.0)


def test_build_priced_cost_is_none_without_a_price_table(tmp_path):
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    ctx = _ctx(repo, [f])

    with TOKENS.phase("s4-deepdive"):
        TOKENS.add({"input_tokens": 100, "output_tokens": 40})
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.priced_cost_usd is None


def test_build_priced_cost_is_none_when_pricing_is_configured_but_no_call_reported_usage(
        tmp_path):
    """A price table alone must not synthesize a $0.00 cost: a run where
    every model call returned no usage (a gateway that strips it, or every
    call failing) has to read as "unknown", not "definitely zero" — the
    same None-vs-zero distinction reported_cost_usd already gets."""
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    ctx = _ctx(repo, [f])

    pricing = PricingTable(
        models={"gpt-x": ModelPricing(input_per_mtok=3.0, output_per_mtok=15.0)},
        path="p.yaml", sha256="x", source="config",
    )
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
        role_models={"deepdive": "gpt-x"}, pricing=pricing,
    )
    assert m.priced_cost_usd is None
    assert m.reported_cost_usd is None


def test_build_reported_cost_reads_the_usd_channel_not_a_zero(tmp_path):
    """`reported_cost_usd` must stay None when no backend reported a cost —
    unreported and a genuine $0 must never collapse into the same value."""
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    ctx = _ctx(repo, [f])

    m_unreported = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m_unreported.reported_cost_usd is None

    TOKENS.add({"input_tokens": 1}, usd=0.0, turns=1)
    m_reported = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m_reported.reported_cost_usd == 0.0


# refresh_tokens — the post-s8 re-snapshot
def test_refresh_tokens_picks_up_spend_after_build(tmp_path):
    """build() runs before s8, so s8's own phase must land via refresh."""
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    ctx = _ctx(repo, [f])

    with TOKENS.phase("s4-deepdive"):
        TOKENS.add({"input_tokens": 100, "output_tokens": 40})
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:10Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.tokens_by_phase is not None
    assert "s8-chain" not in m.tokens_by_phase

    with TOKENS.phase("s8-chain"):
        TOKENS.add({"input_tokens": 10, "output_tokens": 5})
    metrics.refresh_tokens(m, end_ts="2026-01-01T00:00:30Z")

    assert m.prompt_tokens == 110
    assert m.completion_tokens == 45
    assert m.total_tokens == 155
    assert m.tokens_by_phase["s8-chain"]["prompt"] == 10
    assert m.end_ts == "2026-01-01T00:00:30Z"
    assert m.duration_sec == 30.0


def test_refresh_tokens_keeps_end_ts_when_not_supplied(tmp_path):
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    m = metrics.build(
        _ctx(repo, [f]), manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:10Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    metrics.refresh_tokens(m)
    assert m.end_ts == "2026-01-01T00:00:10Z"
    assert m.duration_sec == 10.0


def test_refresh_tokens_carries_the_s8_counters_into_metrics_and_diagnostics(tmp_path):
    """s8 bumps its counters after build(); the post-s8 refresh must carry them to the report."""
    m = _min_build(tmp_path)
    COUNTERS.bump("s8_windows_built", 3)
    COUNTERS.bump("s8_agent_refused")
    COUNTERS.bump("s8_agent_chains_proven", 2)
    metrics.refresh_tokens(m)
    assert m.model_dump()["s8_agent_chains_proven"] == 2
    md = FinalReport(repo_root=str(tmp_path), findings=[], chains=[],
                     metrics=m, summary="s").to_markdown()
    assert "**Chain review not applied (3 window(s) built):** refused 1" in md


def test_refresh_tokens_leaves_unavailable_tokens_as_none(tmp_path):
    """No call reported usage: "unavailable" must not become 0."""
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    m = metrics.build(
        _ctx(repo, [f]), manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:10Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    metrics.refresh_tokens(m, end_ts="2026-01-01T00:00:20Z")
    assert m.prompt_tokens is None
    assert m.total_tokens is None
    assert m.tokens_by_phase is None
    assert m.end_ts == "2026-01-01T00:00:20Z"


def test_refresh_tokens_on_none_metrics_is_a_noop():
    """A --resume can load a report whose metrics were never built."""
    metrics.refresh_tokens(None, end_ts="2026-01-01T00:00:00Z")


def test_refresh_tokens_picks_up_an_error_logged_after_build(tmp_path, monkeypatch):
    """build() runs before the last stage that can fail, so a failure logged
    strictly between build() and refresh_tokens() must still reach the
    persisted metrics — mirrors the token-refresh case one screen up, for
    the error-log fields instead of the token fields."""
    from vvaharness.util import errlog
    target = tmp_path / "errors.jsonl"
    monkeypatch.setattr(errlog, "_path", target)
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    ctx = _ctx(repo, [f], excluded={})
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:10Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.errors_log_path == ""
    assert "late-stage" not in m.errors_by_stage

    errlog.log("late-stage", "unit", "a failure logged after build() ran")
    metrics.refresh_tokens(m, end_ts="2026-01-01T00:00:20Z")

    assert m.errors_log_path == str(target)
    assert m.errors_by_stage.get("late-stage") == 1


def test_refresh_tokens_picks_up_a_counter_bumped_after_build(tmp_path):
    """An s8 bump after build() reaches the metrics, except the turn-cap counter,
    which would flip coverage_degraded() on a healthy scan."""
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    m = metrics.build(
        _ctx(repo, [f]), manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:10Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    COUNTERS.bump("llm_model_refusals")
    COUNTERS.bump("llm_turn_cap_exhausted")
    metrics.refresh_tokens(m)
    assert m.llm_model_refusals == 1
    assert m.llm_turn_cap_exhausted == 0


def test_refresh_tokens_on_a_clean_run_leaves_errors_log_path_empty(tmp_path,
                                                                    monkeypatch):
    from vvaharness.util import errlog
    monkeypatch.setattr(errlog, "_path", tmp_path / "never-written.jsonl")
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    ctx = _ctx(repo, [f], excluded={})
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:10Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    metrics.refresh_tokens(m, end_ts="2026-01-01T00:00:20Z")
    assert m.errors_log_path == ""


# build — identity / passthrough fields
def test_build_scan_id_and_counts_and_excluded(tmp_path):
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    excluded = {"dirs": {"vendor": 12}, "oversize": 3}
    ctx = _ctx(repo, [f], excluded=excluded)
    m = metrics.build(
        ctx, manifest, repo_name="acme-svc",
        start_ts="2026-03-04T05:06:07Z", end_ts="2026-03-04T05:06:08Z", scan_id="0f" * 16,
        raw_findings=10, true_pos=6, false_pos=3, duplicates=1,
    )
    assert m.scan_id == "0f" * 16
    assert m.module_name == "acme-svc"
    assert m.raw_findings_count == 10
    assert m.true_positive_count == 6
    assert m.false_positive_count == 3
    assert m.duplicate_count == 1
    assert m.excluded == excluded


def test_build_excluded_none_coerced_to_empty_dict(tmp_path):
    # ctx.excluded falsy -> `ctx.excluded or {}` yields {}.
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    ctx = _ctx(repo, [f], excluded={})
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.excluded == {}


def test_build_errors_log_path_empty_when_nothing_was_written(tmp_path, monkeypatch):
    """`errlog.current_path()` returns the configured path unconditionally,
    even when errlog.log() was never called on a clean run — the field must
    not point at a file that does not exist on disk."""
    from vvaharness.util import errlog
    monkeypatch.setattr(errlog, "_path", tmp_path / "never-written.jsonl")
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    ctx = _ctx(repo, [f], excluded={})
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.errors_log_path == ""


def test_build_errors_log_path_set_once_something_was_logged(tmp_path, monkeypatch):
    from vvaharness.util import errlog
    target = tmp_path / "errors.jsonl"
    monkeypatch.setattr(errlog, "_path", target)
    errlog.log("s2", "repo", "a genuine loss")
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("c1", [f])])
    ctx = _ctx(repo, [f], excluded={})
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.errors_log_path == str(target)


def test_build_empty_manifest_no_chunks(tmp_path):
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[])
    ctx = _ctx(repo, [f])
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.chunks_total == 0
    assert m.chunks_risk == 0
    assert m.analyzed_files_unique == 0
    # No analyzed files -> folders is just "."
    assert m.folders_scanned == ["."]
    assert m.scope == []


# build — unit-outcome health tally (a failed/timed-out unit must surface)
@pytest.mark.parametrize("with_units", [False, True])
@pytest.mark.parametrize("outcome", ["injected", "confirmed"])
def test_external_input_never_claims_deepdive_coverage(tmp_path, with_units, outcome):
    from vvaharness.pipeline.stages.s9.health import scan_health

    repo = tmp_path / "repo"
    source = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("supplier", [source])] if with_units else [])
    result = metrics.build(
        _ctx(repo, [source]), manifest, repo_name="repo",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=1, true_pos=0, false_pos=0, duplicates=0,
        unit_outcomes={"supplier": outcome}, external_input=True)
    assert result.chunks_failed == result.chunks_attempted == result.analyzed_files_unique == 0
    assert not result.loc_scanned_by_language
    assert result.deepdive_skipped
    report = FinalReport(repo_root=str(repo), findings=[], chains=[], metrics=result, summary="s")
    rendered = report.to_markdown()
    assert "S4 deep-dive intentionally skipped" in rendered
    assert "failed or timed out" not in rendered
    assert "zero_analysis" in report.coverage_degraded()
    assert scan_health(report)["deepdive_skipped"] is True
    assert ScanMetrics.model_validate_json(result.model_dump_json()).deepdive_skipped


def test_external_input_does_not_hide_real_unit_failures(tmp_path):
    repo = tmp_path / "repo"
    source = _write(repo, "a.py", "x=1\n")
    result = metrics.build(
        _ctx(repo, [source]), TaskManifest(units=[_unit("unit", [source]),
                                               _unit("unreported", [source])]), repo_name="repo",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=1, true_pos=0, false_pos=0, duplicates=0,
        unit_outcomes={"supplier": "injected", "unit": "error"}, external_input=True)
    assert result.chunks_failed == 1
    assert result.analyzed_files_unique == 0
    assert not result.deepdive_skipped


def test_build_chunk_outcomes_tally_and_health_render(tmp_path):
    repo = tmp_path / "repo"
    fa = _write(repo, "a.py", "x=1\n")
    fb = _write(repo, "b.py", "y=2\n")
    manifest = TaskManifest(units=[
        _unit("chunk-01", [fa]),
        _unit("chunk-02", [fb]),
    ])
    ctx = _ctx(repo, [fa, fb])
    m = metrics.build(
        ctx, manifest, repo_name="repo",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
        unit_outcomes={"chunk-01": "completed", "chunk-02": "error"},
    )
    assert m.chunks_attempted == 2
    assert m.chunks_failed == 1
    # The degraded-coverage warning is surfaced in the rendered report.
    rep = FinalReport(repo_root=str(repo), findings=[], chains=[],
                      raw_findings_count=0, metrics=m, summary="s")
    md = rep.to_markdown()
    assert "## Scan Health" in md
    assert "1/2" in md and "failed or timed out" in md


def test_scan_metrics_markdown_labels_unscoped_token_phase(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    m = ScanMetrics(
        scan_id="s",
        module_name="repo",
        start_ts="2026-01-01T00:00:00Z",
        end_ts="2026-01-01T00:00:01Z",
        duration_sec=1.0,
        total_files_in_scope=0,
        analyzed_files_unique=0,
        chunks_total=0,
        chunks_risk=0,
        chunks_catchall=0,
        chunks_specialist=0,
        prompt_tokens=10,
        completion_tokens=5,
        total_tokens=15,
        tokens_by_phase={
            "unlabeled": {
                "calls": 1,
                "prompt": 10,
                "completion": 5,
                "cache_read": 0,
                "cache_write": 0,
            }
        },
    )
    rep = FinalReport(repo_root=str(repo), findings=[], chains=[],
                      raw_findings_count=0, metrics=m, summary="s")
    md = rep.to_markdown()
    assert "unscoped (outside stage wrapper)" in md
    assert "| unlabeled |" not in md


def test_build_no_outcomes_reports_zero_failures(tmp_path):
    # A legacy --resume with no outcome data must not raise a false alarm.
    repo = tmp_path / "repo"
    fa = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("chunk-01", [fa])])
    ctx = _ctx(repo, [fa])
    m = metrics.build(
        ctx, manifest, repo_name="repo",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
    )
    assert m.chunks_failed == 0


# build — file-level coverage must not vouch for files whose every hosting
# unit failed: a failed unit produced NO findings for its files, so counting
# them as analyzed overstates assurance while chunks_failed discloses the loss.
def test_build_failed_chunk_files_are_not_counted_as_analyzed(tmp_path):
    repo = tmp_path / "repo"
    fa = _write(repo, "a.py", "x=1\n")
    fb = _write(repo, "b.py", "y=2\n")
    shared = _write(repo, "shared.py", "z=3\n")
    manifest = TaskManifest(units=[
        _unit("chunk-01", [fa, shared]),
        _unit("chunk-02", [fb, shared]),
    ])
    ctx = _ctx(repo, [fa, fb, shared])
    m = metrics.build(
        ctx, manifest, repo_name="repo",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
        unit_outcomes={"chunk-01": "completed", "chunk-02": "error"},
    )
    # b.py lived ONLY in the failed unit -> not analyzed; shared.py is still
    # covered because a completed unit also carried it.
    assert m.analyzed_files_unique == 2
    assert m.chunks_failed == 1
    # Derived views follow the honest set: only a.py + shared.py were scanned.
    assert m.loc_scanned_by_language["python"] == 2
    assert m.loc_in_scope_by_language["python"] == 3


def test_build_skipped_chunk_files_not_analyzed_but_not_failed(tmp_path):
    # "skipped" is a designed outcome (unit deliberately never sent): it must
    # not count as a failure, but it vouches for no file either.
    repo = tmp_path / "repo"
    fa = _write(repo, "a.py", "x=1\n")
    fb = _write(repo, "b.py", "y=2\n")
    manifest = TaskManifest(units=[
        _unit("chunk-01", [fa]),
        _unit("chunk-02", [fb]),
    ])
    ctx = _ctx(repo, [fa, fb])
    m = metrics.build(
        ctx, manifest, repo_name="repo",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
        unit_outcomes={"chunk-01": "completed", "chunk-02": "skipped"},
    )
    assert m.chunks_failed == 0
    assert m.analyzed_files_unique == 1


def test_build_chunk_without_recorded_outcome_still_counts_its_files(tmp_path):
    # Treat-as-clean parity with chunks_failed: an outcome dict that simply
    # lacks a unit id (legacy checkpoint) must not shrink coverage.
    repo = tmp_path / "repo"
    fa = _write(repo, "a.py", "x=1\n")
    fb = _write(repo, "b.py", "y=2\n")
    manifest = TaskManifest(units=[
        _unit("chunk-01", [fa]),
        _unit("chunk-02", [fb]),
    ])
    ctx = _ctx(repo, [fa, fb])
    m = metrics.build(
        ctx, manifest, repo_name="repo",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
        unit_outcomes={"chunk-01": "error"},   # chunk-02 unrecorded
    )
    assert m.analyzed_files_unique == 1          # b.py counted, a.py not
    assert m.chunks_failed == 1


# build — process-wide counter fields (vvaharness.util.counters.COUNTERS),
# read once here exactly like TOKENS and errlog.counts_by_stage() above.
def _min_build(tmp_path, **kw):
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("chunk-01", [f])])
    ctx = _ctx(repo, [f])
    return metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0,
        **kw,
    )


def test_build_populates_plain_int_counters_when_stages_reported_them(tmp_path):
    COUNTERS.bump("s2_threats_raw", 12)
    COUNTERS.bump("s4_findings_truncated", 3)
    COUNTERS.bump("s4_findings_truncated", 2)  # additive
    m = _min_build(tmp_path)
    assert m.s2_threats_raw == 12
    assert m.s4_findings_truncated == 5


def test_build_leaves_int_counters_at_their_default_when_stage_never_ran(tmp_path):
    # Nothing bumped "s2_threats_truncated" -> the field keeps its declared
    # default (0), which must not be confused with "ran and found none".
    m = _min_build(tmp_path)
    assert m.s2_threats_truncated == 0


def test_build_populates_s4_findings_truncated_from_counter(tmp_path):
    COUNTERS.bump("s4_findings_truncated", 2)
    COUNTERS.bump("s4_findings_truncated", 3)  # additive across s4 calls
    m = _min_build(tmp_path)
    assert m.s4_findings_truncated == 5


def test_build_s4_findings_truncated_defaults_zero_when_never_bumped(tmp_path):
    m = _min_build(tmp_path)
    assert m.s4_findings_truncated == 0


def test_build_populates_s4_unit_key_deduped_from_counter(tmp_path):
    # investigate_unit's canonical_key dedup (s4/session.py) bumps this once
    # per unit that collapsed >0 raw findings into an existing row.
    COUNTERS.bump("s4_unit_key_deduped", 2)
    COUNTERS.bump("s4_unit_key_deduped", 1)  # additive across units
    m = _min_build(tmp_path)
    assert m.s4_unit_key_deduped == 3


def test_build_populates_s4_batch_member_counters_from_counter(tmp_path):
    # reduce_outcomes/investigate_batch bump these for a batch member the
    # shared reply omitted or whose entry didn't parse.
    COUNTERS.bump("s4_unit_no_outcome", 2)
    COUNTERS.bump("s4_batch_member_uninvestigated", 2)
    COUNTERS.bump("s4_batch_member_failed", 1)
    m = _min_build(tmp_path)
    assert m.s4_unit_no_outcome == 2
    assert m.s4_batch_member_uninvestigated == 2
    assert m.s4_batch_member_failed == 1


def test_build_s4_unit_key_deduped_defaults_zero_when_never_bumped(tmp_path):
    m = _min_build(tmp_path)
    assert m.s4_unit_key_deduped == 0


def test_build_populates_deepagents_oversize_prompts_from_counter(tmp_path):
    COUNTERS.bump("deepagents_oversize_prompts", 2)
    COUNTERS.bump("deepagents_oversize_prompts")  # additive across refusals
    m = _min_build(tmp_path)
    assert m.deepagents_oversize_prompts == 3


def test_build_deepagents_oversize_prompts_defaults_zero_when_never_bumped(tmp_path):
    m = _min_build(tmp_path)
    assert m.deepagents_oversize_prompts == 0


def test_build_populates_deepagents_tool_state_not_roundtripped_from_counter(tmp_path):
    COUNTERS.bump("deepagents_tool_state_not_roundtripped", 2)
    COUNTERS.bump("deepagents_tool_state_not_roundtripped")  # additive
    m = _min_build(tmp_path)
    assert m.deepagents_tool_state_not_roundtripped == 3


def test_build_deepagents_tool_state_not_roundtripped_defaults_zero_when_never_bumped(
    tmp_path,
):
    m = _min_build(tmp_path)
    assert m.deepagents_tool_state_not_roundtripped == 0


def test_build_populates_llm_truncated_replies_from_counter(tmp_path):
    COUNTERS.bump("llm_truncated_replies", 2)
    COUNTERS.bump("llm_truncated_replies")  # additive across truncations
    m = _min_build(tmp_path)
    assert m.llm_truncated_replies == 3


def test_build_llm_truncated_replies_defaults_zero_when_never_bumped(tmp_path):
    m = _min_build(tmp_path)
    assert m.llm_truncated_replies == 0


def test_build_populates_s3_unreachable_files_from_the_checkpointed_manifest_field(tmp_path):
    """Read off `TaskManifest.unreachable_files` directly, NOT a COUNTERS
    snapshot — build() runs on every scan.py path, including a --resume
    past s3 where s3_decompose.run (the only bump site a counter-based
    version would have) never executes again; the manifest field survives
    that resume unchanged, the same resume-safe pattern
    analyzed_files_unique already uses."""
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("chunk-01", [f])],
                            unreachable_files=["b.py", "c.py"])
    ctx = _ctx(repo, [f])
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0)
    assert m.s3_unreachable_files == 2
    # Never a COUNTERS-driven field: bumping the old counter name must have
    # no effect, proving the two mechanisms are fully decoupled.
    COUNTERS.bump("s3_unreachable_files", 99)
    m2 = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0)
    assert m2.s3_unreachable_files == 2


def test_build_counts_the_site_ledger_by_state(tmp_path):
    from vvaharness.models.scan.work import SiteDisposition

    ledger = [SiteDisposition(site_key="a:1:f", state="claimed", owner_unit_id="threat-t1"),
              SiteDisposition(site_key="a:2:g", state="swept", owner_unit_id="sweep-x-1"),
              SiteDisposition(site_key="a:3:h", state="unclaimed")]
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("chunk-01", [f])], site_ledger=ledger)
    m = metrics.build(
        _ctx(repo, [f]), manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0)

    assert (m.s3_sites_enriched, m.s3_sites_swept, m.s3_sites_unclaimed) == (3, 1, 1)


def test_build_s3_unreachable_files_defaults_zero_when_manifest_field_empty(tmp_path):
    m = _min_build(tmp_path)   # _min_build's manifest carries no unreachable_files
    assert m.s3_unreachable_files == 0


def test_build_populates_s3_threats_without_unit_from_the_checkpointed_manifest_field(
    tmp_path,
):
    """Same resume-safe pattern as s3_unreachable_files just above: read off
    `TaskManifest.threats_without_unit` directly, NOT a COUNTERS snapshot, so
    the count survives a --resume past s3 where s3_decompose.run never
    executes again."""
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    manifest = TaskManifest(units=[_unit("chunk-01", [f])],
                            threats_without_unit=["T2", "T3"])
    ctx = _ctx(repo, [f])
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0)
    assert m.s3_threats_without_unit == 2
    # Never a COUNTERS-driven field: bumping the old (now-dead) counter name
    # must have no effect, proving the two mechanisms are fully decoupled.
    COUNTERS.bump("s3_unit_no_validated_surface", 99)
    m2 = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0)
    assert m2.s3_threats_without_unit == 2


def test_build_s3_threats_without_unit_defaults_zero_when_manifest_field_empty(tmp_path):
    m = _min_build(tmp_path)  # _min_build's manifest carries no threats_without_unit
    assert m.s3_threats_without_unit == 0


def test_build_s3_threats_without_unit_counts_threats_the_manifest_holds_no_unit_for(
    tmp_path,
):
    """Reconciled against the threat model ctx carries, not read off s3's recorded
    list: on --resume a re-run s2 can pair with a cached manifest that predates it."""
    repo = tmp_path / "repo"
    f = _write(repo, "a.py", "x=1\n")
    tm = ThreatModel(threats=[
        Threat(id=tid, threat=f"threat {tid}", actor="remote_unauth", surface="s",
               surface_files=[f], asset="a", impact="high", likelihood="likely")
        for tid in ("T1", "T2")])
    ctx = _ctx(repo, [f]).model_copy(update={"threat_model": tm})
    manifest = TaskManifest(units=[_unit("chunk-01", [f])])  # no threat-* unit, no record
    m = metrics.build(
        ctx, manifest, repo_name="r",
        start_ts="2026-01-01T00:00:00Z", end_ts="2026-01-01T00:00:00Z",
        raw_findings=0, true_pos=0, false_pos=0, duplicates=0)
    assert m.s3_threats_without_unit == 2


def test_build_s2_degraded_is_bool_from_a_nonzero_bump_count(tmp_path):
    COUNTERS.bump("s2_degraded")
    m = _min_build(tmp_path)
    assert m.s2_degraded is True


def test_build_s2_degraded_defaults_false_when_never_bumped(tmp_path):
    m = _min_build(tmp_path)
    assert m.s2_degraded is False


def test_build_splits_comma_joined_note_into_list_str(tmp_path):
    COUNTERS.note("s2_baseline_undisposed", "B002,B001,B010")
    COUNTERS.note("s2_repo_kinds", "library,service")
    m = _min_build(tmp_path)
    assert m.s2_baseline_undisposed == ["B002", "B001", "B010"]
    assert m.s2_repo_kinds == ["library", "service"]


def test_build_empty_note_yields_empty_list_not_list_with_blank_string(tmp_path):
    # "ran and found none" (note called with "") must stay [], not [""].
    COUNTERS.note("s2_baseline_undisposed", "")
    m = _min_build(tmp_path)
    assert m.s2_baseline_undisposed == []


def test_build_list_str_counters_default_empty_when_stage_never_ran(tmp_path):
    m = _min_build(tmp_path)
    assert m.s2_baseline_undisposed == []
    assert m.s2_repo_kinds == []


def test_build_chunks_by_kind_is_computed_from_chunks_not_from_counters(tmp_path):
    # chunks_by_kind is a property of the manifest's own units, not an event
    # a stage reports through COUNTERS -- bumping an unrelated counter must
    # not affect it.
    COUNTERS.bump("s4_findings_truncated", 7)
    m = _min_build(tmp_path)  # single "chunk-01" unit
    assert m.chunks_by_kind == {"risk": 1}


def test_int_counter_names_are_all_registered_scanmetrics_fields():
    # The tripwire: a name in _INT_COUNTER_NAMES with no matching ScanMetrics
    # field is a silent drop -- COUNTERS.snapshot() has the count, build()
    # reads it into counter_fields, and pydantic's extra-ignored constructor
    # discards it with no error anywhere. Land this before adding any new name.
    assert set(metrics._INT_COUNTER_NAMES) <= set(ScanMetrics.model_fields)


def test_build_carries_the_graph_coverage_counters_into_findings_json_metrics(tmp_path):
    COUNTERS.bump("security_enrich_dropped", 4)
    COUNTERS.bump("graph_tool_crashed")
    m = _min_build(tmp_path)
    assert (m.security_enrich_dropped, m.graph_tool_crashed) == (4, 1)


def test_build_populates_llm_adapter_evidence_gate_unenforced_from_counter(tmp_path):
    COUNTERS.bump("llm_adapter_evidence_gate_unenforced", 2)
    COUNTERS.bump("llm_adapter_evidence_gate_unenforced")  # additive
    m = _min_build(tmp_path)
    assert m.llm_adapter_evidence_gate_unenforced == 3


def test_build_populates_s6_confidence_counters(tmp_path):
    COUNTERS.bump("s6_confidence_clamped", 7)
    COUNTERS.bump("s6_confidence_uniform", 12)
    COUNTERS.bump("s6_verdict_unknown", 2)
    m = _min_build(tmp_path)
    assert m.s6_confidence_clamped == 7
    assert m.s6_confidence_uniform == 12
    assert m.s6_verdict_unknown == 2


def test_build_llm_adapter_evidence_gate_unenforced_defaults_zero_when_never_bumped(
        tmp_path):
    m = _min_build(tmp_path)
    assert m.llm_adapter_evidence_gate_unenforced == 0


def test_build_populates_cli_mcp_evidence_gate_unenforced_from_counter(tmp_path):
    COUNTERS.bump("cli_mcp_evidence_gate_unenforced", 4)
    m = _min_build(tmp_path)
    assert m.cli_mcp_evidence_gate_unenforced == 4


def test_build_cli_mcp_evidence_gate_unenforced_defaults_zero_when_never_bumped(
        tmp_path):
    m = _min_build(tmp_path)
    assert m.cli_mcp_evidence_gate_unenforced == 0


def test_build_populates_llm_turn_cap_exhausted_from_counter(tmp_path):
    COUNTERS.bump("llm_turn_cap_exhausted", 1)
    COUNTERS.bump("llm_turn_cap_exhausted")  # additive across sessions
    m = _min_build(tmp_path)
    assert m.llm_turn_cap_exhausted == 2


def test_build_llm_turn_cap_exhausted_defaults_zero_when_never_bumped(tmp_path):
    m = _min_build(tmp_path)
    assert m.llm_turn_cap_exhausted == 0


# ScanMetrics derived properties (pure aggregations)
def test_coverage_pct_normal():
    m = ScanMetrics(total_files_in_scope=4, analyzed_files_unique=1)
    assert m.coverage_pct == 25.0


def test_coverage_pct_zero_scope_guard():
    m = ScanMetrics(total_files_in_scope=0, analyzed_files_unique=0)
    assert m.coverage_pct == 0.0


def test_scope_appendix_lists_symlinks_with_excluded_targets(tmp_path):
    m = ScanMetrics(excluded={"symlink_targets": {"src/looks_normal.js": 1}})
    md = FinalReport(repo_root=str(tmp_path), findings=[], chains=[],
                     metrics=m, summary="s").to_markdown()
    assert "### Excluded from scan (1 files)" in md
    assert "**Symlinks** (target is excluded from scope):" in md
    assert "- `src/looks_normal.js`" in md


def test_s6_truncated_retry_counters_reach_metrics():
    """The S6 pair sits beside its _structured_retry_* sibling in the findings.json metrics."""
    pair = {"s6_truncated_retry_attempted", "s6_truncated_retry_recovered"}
    assert pair <= set(metrics._INT_COUNTER_NAMES)
    assert pair <= set(ScanMetrics.model_fields)


def test_build_populates_stage_structured_retry_and_repair_counters(tmp_path):
    """Every counter dispatch_or_retry_unforced and the stages' repair seams bump reaches
    ScanMetrics, not only run_manifest.counters."""
    COUNTERS.bump("s4_structured_retry_attempted", 3)
    COUNTERS.bump("s2_structured_retry_recovered")
    COUNTERS.bump("s4_truncated_retry_attempted", 2)
    COUNTERS.bump("ev_classify_truncated_retry_recovered")
    COUNTERS.bump("s4_outcome_repaired_attempt", 2)
    COUNTERS.bump("s2_parse_repair_recovered")
    COUNTERS.bump("s2_empty_retry_attempted")
    COUNTERS.bump("llm_structured_retry_truncated", 2)
    m = _min_build(tmp_path)
    assert (m.s4_structured_retry_attempted, m.s2_structured_retry_recovered,
            m.s4_truncated_retry_attempted, m.ev_classify_truncated_retry_recovered,
            m.s4_outcome_repaired_attempt, m.s2_parse_repair_recovered,
            m.s2_empty_retry_attempted, m.llm_structured_retry_truncated) == (3, 1, 2, 1, 2, 1, 1, 2)


def test_build_reads_s2_surface_files_dropped_counter(tmp_path):
    COUNTERS.bump("s2_surface_files_dropped", 2)
    assert _min_build(tmp_path).s2_surface_files_dropped == 2
def test_build_copies_rescued_count(tmp_path):
    m = _min_build(tmp_path, ev_rescued=1)
    assert m.ev_rescued_count == 1


def test_build_rescued_count_defaults_to_zero(tmp_path):
    assert _min_build(tmp_path).ev_rescued_count == 0


def test_add_stage_tokens_totals_and_costs_need_every_part():
    s10 = {"prompt": 4, "completion": 1, "usd": 0.5}
    s11 = {"prompt": 2, "completion": 1, "usd": None}
    base = {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12, "reported_cost_usd": 1.0}
    billed, partial = ScanMetrics(**base), ScanMetrics(**base)
    unbilled = ScanMetrics(**{**base, "reported_cost_usd": None})
    unavailable = ScanMetrics()

    assert metrics.add_stage_tokens(billed, {"by_phase": {"s10-remediate": s10}}, ("s10", "s11"))
    assert metrics.add_stage_tokens(
        partial, {"by_phase": {"s10-remediate": s10, "s11-validate": s11}}, ("s10", "s11"))
    assert metrics.add_stage_tokens(unbilled, {"by_phase": {"s10-remediate": s10}}, ("s10", "s11"))
    assert not metrics.add_stage_tokens(unavailable, {"by_phase": {"s10-remediate": s10}}, ("s10", "s11"))
    assert billed.reported_cost_usd == 1.5
    assert (billed.prompt_tokens, billed.completion_tokens, billed.total_tokens) == (14, 3, 17)
    assert partial.reported_cost_usd is None  # S11 spent tokens and reported no cost
    assert partial.total_tokens == 12 + 5 + 3
    assert unbilled.reported_cost_usd is None
    assert unavailable.total_tokens is None and unavailable.tokens_by_phase is None
    assert not metrics.add_stage_tokens(billed, {"by_phase": {"s10-remediate": s10}}, ("s11",))
