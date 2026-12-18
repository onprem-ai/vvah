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

"""Behavioral tests for the step-2 threat-model stage.

Covers: deterministic, coverage-preserving threat ranking (replacing the old
positional truncation); capping of assets/trust boundaries; the mandatory
baseline-disposition convention and its machine-checkable audit; the two
SYSTEM prompt edits; timeout/error/emptiness handling; the repo-kind
classifier (including the `framework` entry-point kind and the bounded
manifest search); cap sanitization; repo-shape evidence sourced from the
full file list rather than the AST frontier sample; document and manifest
budgeting (including structural, format-aware manifest truncation);
containment of on-disk reads to the repository root; and the prompt block
reorder that removes the absolute host path from the rendered prompt.
"""
from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
from types import SimpleNamespace

import pytest
from fixtures import repo_builders
from fixtures.ctx_builders import make_ctx

from vvaharness.codegraph.security.view import SecurityView
from vvaharness.evidence import (
    ThreatEvidence,
    _apply_manifest_total_cap,
    _find_manifests,
    _read_capped,
    _select_config_reps,
    _structural_truncate,
    gather,
)
from vvaharness.models import (
    AppProfile,
    Asset,
    Sink,
    Threat,
    ThreatModel,
    TrustBoundary,
)
from vvaharness.models.scan.threat import _id_ordinal
from vvaharness.pipeline.stages import s2
from vvaharness.rules.repo_kinds import BASELINES, STRIDE_BY_KIND, repo_kind
from vvaharness.util import errlog
from vvaharness.util.counters import COUNTERS
from vvaharness.util.paths import within_repo

# COUNTERS isolation is provided by the autouse _reset_stage_counters fixture
# in tests/conftest.py (reset before and after every test).


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path, monkeypatch):
    """Keep this file's scans out of the developer's real ~/.vvaharness/state."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))


def _threat(tid: str, *, surface: str, threat: str = "threat",
           actor: str = "remote_unauth", asset: str = "primary-asset",
           impact: str = "medium", likelihood: str = "possible",
           controls: str = "", evidence: str = "") -> Threat:
    return Threat(surface_files=[], id=tid, threat=threat, actor=actor, surface=surface,
                 asset=asset, impact=impact, likelihood=likelihood,
                 controls=controls, evidence=evidence)


def _minimal_ev(**overrides) -> ThreatEvidence:
    fields = {
        "file_count": 0, "original_file_count": 0, "primary_language": "",
        "languages": (), "top_dirs": (), "modules": (),
        "entry_points": (),
        "config_reps": (), "api_artefacts": (), "docs": (), "manifests": (),
        "s1_notes": "",
    }
    fields.update(overrides)
    return ThreatEvidence(**fields)



def test_ascending_severity_input_keeps_the_most_severe_threats():
    tm = ThreatModel(threats=[
        _threat("T1", surface="ep1", impact="low", likelihood="very_rare"),
        _threat("T2", surface="ep2", impact="medium", likelihood="possible"),
        _threat("T3", surface="ep3", impact="critical", likelihood="almost_certain"),
        _threat("T4", surface="ep4", impact="existential", likelihood="likely"),
    ])
    capped = s2._cap_threats(tm, 2)
    assert {t.id for t in capped.threats} == {"T3", "T4"}


def test_asset_sensitivity_breaks_ties_between_otherwise_identical_threats():
    tm = ThreatModel(
        assets=[Asset(name="crit-asset", sensitivity="critical"),
               Asset(name="low-asset", sensitivity="low")],
        threats=[
            _threat("T1", surface="ep1", asset="low-asset", impact="high",
                   likelihood="likely", actor="remote_unauth"),
            _threat("T2", surface="ep2", asset="crit-asset", impact="high",
                   likelihood="likely", actor="remote_unauth"),
        ],
    )
    capped = s2._cap_threats(tm, 1)
    assert capped.threats[0].id == "T2"


def test_non_numeric_threat_id_does_not_raise():
    tm = ThreatModel(threats=[
        _threat("THREAT-A", surface="ep1"),
        _threat("T2", surface="ep2"),
    ])
    capped = s2._cap_threats(tm, 2)
    assert {t.id for t in capped.threats} == {"THREAT-A", "T2"}


def test_truncation_to_one_with_two_sole_covered_boundaries_declines_promotion():
    """Two boundaries, each covered by exactly one threat, max_threats=1. There
    is no way to keep both boundaries covered with one slot, and the survivor
    is a sole cover of its own boundary, so promotion must be DECLINED rather
    than evicting the only kept threat — the specific outcome, not merely
    "some threat survives"."""
    tm = ThreatModel(
        trust_boundaries=[
            TrustBoundary(entry_point="ep-a", crossing="x -> y"),
            TrustBoundary(entry_point="ep-b", crossing="x -> y"),
        ],
        threats=[
            _threat("T1", surface="ep-a", impact="high", likelihood="likely"),
            _threat("T2", surface="ep-b", impact="medium", likelihood="possible"),
        ],
    )
    capped = s2._cap_threats(tm, 1)
    assert [t.id for t in capped.threats] == ["T1"]
    assert COUNTERS.get("s2_threats_promoted") == 0


@pytest.mark.parametrize("n_threats,n_boundaries,cap", [
    (10, 3, 5), (10, 8, 4), (1, 0, 5), (0, 0, 5), (5, 5, 0), (5, 5, 100),
])
def test_output_length_and_id_membership_invariant(n_threats, n_boundaries, cap):
    threats = [_threat(f"T{i}", surface=f"ep{i % max(n_boundaries, 1)}")
              for i in range(n_threats)]
    boundaries = [TrustBoundary(entry_point=f"ep{i}", crossing="x")
                 for i in range(n_boundaries)]
    tm = ThreatModel(threats=threats, trust_boundaries=boundaries)
    capped = s2._cap_threats(tm, cap)
    assert len(capped.threats) == min(n_threats, cap)
    input_ids = {t.id for t in threats}
    assert {t.id for t in capped.threats} <= input_ids


def test_no_dedup_fields_exist_on_the_threat_model():
    fields = Threat.model_fields
    for banned in ("stride", "group", "related_ids", "merged_from"):
        assert banned not in fields


def test_near_duplicate_threats_on_different_surfaces_both_survive():
    """The synthetic pair that trips a Jaccard-based dedup predicate
    ("tampers with the session token" vs "steals the session token") must
    both survive ranking/capping — merging them would erase per-boundary
    coverage, which is exactly the failure mode deduplication was rejected
    over."""
    tm = ThreatModel(
        trust_boundaries=[TrustBoundary(entry_point="ep-a", crossing="x"),
                          TrustBoundary(entry_point="ep-b", crossing="x")],
        threats=[
            _threat("T1", surface="ep-a", threat="attacker tampers with the session token"),
            _threat("T2", surface="ep-b", threat="attacker steals the session token"),
        ],
    )
    capped = s2._cap_threats(tm, 50)
    assert {t.id for t in capped.threats} == {"T1", "T2"}



def test_omit_silently_language_is_absent_from_the_module():
    src = Path(s2.__file__).read_text(encoding="utf-8")
    assert "omit silently" not in src


def test_baseline_audit_flags_items_with_neither_disposition():
    kinds = {"library"}
    tm = ThreatModel(
        threats=[_threat("T1", surface="ep", evidence="baseline: BL-LIB-INJ")],
        open_questions=["BL-LIB-PATH: no matching surface in this snapshot"],
    )
    undisposed = s2._baseline_audit(tm, kinds)
    assert undisposed == {"BL-LIB-DESER", "BL-LIB-REDOS"}


def test_baseline_audit_credits_every_id_a_threat_names():
    tm = ThreatModel(threats=[_threat("T1", surface="ep",
                                      evidence="baseline: BL-IAC-PRIV; baseline: BL-IAC-NET")])
    assert s2._baseline_audit(tm, {"iac"}) == {
        bid for bid, _ in BASELINES["iac"]} - {"BL-IAC-PRIV", "BL-IAC-NET"}


def test_baseline_audit_reports_nothing_undisposed_once_every_item_has_a_trace():
    kinds = {"iac"}
    ids = [bid for bid, _ in BASELINES["iac"]]
    tm = ThreatModel(threats=[_threat(f"T{i}", surface="ep", evidence=f"baseline: {bid}")
                              for i, bid in enumerate(ids)])
    assert s2._baseline_audit(tm, kinds) == set()


def test_record_threat_prompts_tell_the_model_to_use_the_name_its_tool_list_shows():
    from vvaharness.pipeline.stages.s2.prompts import (
        _RECORD_THREAT_SYSTEM_LINE,
        _record_threat_reminder,
    )
    note = "call each by the name your tool list shows"
    assert note in _RECORD_THREAT_SYSTEM_LINE
    assert note in _record_threat_reminder(True)


def test_record_threat_prompts_and_the_batch_tool_keep_one_threat_per_weakness_and_surface():
    from vvaharness.pipeline.stages.s2.prompts import (
        _RECORD_THREAT_SYSTEM_LINE,
        _record_threat_reminder,
    )
    from vvaharness.pipeline.stages.s2.record_threat_tool import (
        ONE_THREAT_PER_ITEM,
        build_record_threat_tools,
    )
    batch = build_record_threat_tools("scan", None)[1]  # type: ignore[arg-type]
    for text in (_RECORD_THREAT_SYSTEM_LINE, _record_threat_reminder(True), batch.description):
        assert ONE_THREAT_PER_ITEM in text


def test_baseline_block_compiles_and_renders_kind_set_and_evidence_prefix():
    ev = _minimal_ev()
    kinds, text = s2._baseline_block(ev, None, "owasp")
    assert kinds == {"web-api"}
    assert "{web-api}" in text
    assert '"baseline: <ID>"' in text
    assert "[BL-WEB-A01]" in text
    assert "OWASP A01 Broken Access Control" in text


def test_baseline_block_mode_none_yields_no_text():
    kinds, text = s2._baseline_block(_minimal_ev(), None, "none")
    assert kinds == set()
    assert text == ""


def test_surface_files_rule_accepts_a_seen_path_outside_a_cut_inventory():
    assert ("When that list was cut, a real in-scope path that you saw elsewhere in this prompt or in "
            "a file you read is valid too.") in " ".join(s2.SYSTEM.split())


def test_baseline_rule_asks_for_a_path_in_the_field_that_gets_a_review_unit():
    _, text = s2._baseline_block(_minimal_ev(), None, "owasp")
    assert 'give "surface_files" a real path' in text


def test_baseline_ids_match_the_documented_set():
    expected = {
        "web-api": {"BL-WEB-A01", "BL-WEB-A02", "BL-WEB-A03", "BL-WEB-A04",
                   "BL-WEB-A05", "BL-WEB-A07", "BL-WEB-A08", "BL-WEB-A10",
                   "BL-WEB-XSS", "BL-WEB-CSRF"},
        "mobile": {"BL-MOB-M1", "BL-MOB-M3", "BL-MOB-M5", "BL-MOB-M8", "BL-MOB-M9"},
        "native": {"BL-NAT-119", "BL-NAT-416", "BL-NAT-190", "BL-NAT-134",
                  "BL-NAT-362", "BL-NAT-78"},
        "iac": {"BL-IAC-IAM", "BL-IAC-NET", "BL-IAC-SECRETS", "BL-IAC-PRIV", "BL-IAC-TLS"},
        "library": {"BL-LIB-INJ", "BL-LIB-DESER", "BL-LIB-PATH", "BL-LIB-REDOS"},
    }
    for kind, ids in expected.items():
        assert {bid for bid, _ in BASELINES[kind]} == ids



def test_system_prompt_no_longer_asks_the_model_to_sort():
    assert "Sort by (impact,likelihood)" not in s2.SYSTEM


def test_system_prompt_states_the_caller_ranks_and_recall_posture():
    assert "the caller ranks" in s2.SYSTEM
    assert "Do NOT drop a threat because you are unsure" in s2.SYSTEM


def test_system_prompt_requires_baseline_disposition():
    assert "Every MINIMUM BASELINE item" in s2.SYSTEM
    assert '"evidence" starting "baseline: <ID>"' in s2.SYSTEM
    assert "Never drop a baseline item without a" in s2.SYSTEM


def test_system_prompt_has_no_stride_output_field():
    assert '"stride"' not in s2.SYSTEM


def test_system_prompt_has_an_enables_step():
    assert "ENABLES" in s2.SYSTEM
    assert '"enables"' in s2.SYSTEM
    assert "not speculative" in s2.SYSTEM


def test_system_prompt_makes_a_threat_one_cwe_at_one_surface():
    assert "ONE weakness class at ONE surface" in s2.SYSTEM
    assert '"cwe"' in s2.SYSTEM


def test_system_prompt_never_claims_the_source_is_unavailable():
    from vvaharness.pipeline.stages.s2.prompts import agentic_system
    for text in (s2.SYSTEM, agentic_system(True)):
        assert "NOT the source code" not in text
        assert "not source code" not in text


def test_tool_route_submits_by_tool_and_carries_the_procedure():
    from vvaharness.pipeline.stages.s2.prompts import agentic_system
    text = agentic_system(True)
    assert "calling the ThreatModel tool" in text
    assert "ONLY a JSON object" not in text
    assert "# Threat-Modeling Procedure" in text


def test_text_route_keeps_the_json_contract():
    from vvaharness.pipeline.stages.s2.prompts import agentic_system
    assert "ONLY a JSON object" in agentic_system(False)


def test_system_prompt_asks_for_stride_type_and_site_citations():
    assert '"stride_type"' in s2.SYSTEM
    assert '"related_sinks"' in s2.SYSTEM
    assert '"related_entry_points"' in s2.SYSTEM
    assert "Copy, never" in s2.SYSTEM



def _cfg(**step2_kwargs):
    return SimpleNamespace(
        step2=SimpleNamespace(baseline="none", **step2_kwargs),
        models=SimpleNamespace(threatmodel="stub-model"),
    )


class _AgenticStub:
    """Callable stand-in for the primary agentic dispatch seam
    (`_deepagents.dispatch_agentic`), recording every call's kwargs."""

    def __init__(self, response: str | None = None) -> None:
        self.response = response
        self.calls: list[dict] = []
        self.exc: BaseException | None = None

    def __call__(self, user_prompt, **kw):
        self.calls.append({"prompt": user_prompt, "kw": dict(kw)})
        if self.exc is not None:
            raise self.exc
        return self.response


def _agentic(monkeypatch, response: str | None = None) -> _AgenticStub:
    stub = _AgenticStub(response)
    monkeypatch.setattr(s2._deepagents, "dispatch_agentic", stub)
    return stub


def test_provider_failure_is_recorded_and_propagated(monkeypatch):
    """A failed provider call must not be reported as a successful stage.

    The caller already wraps this stage, marks it failed and continues without a
    threat model, and every later stage handles its absence. Swallowing the
    error here would show the stage as succeeding while merely finding nothing,
    and would hand downstream an empty-but-present model, which renders as a
    hollow threat-model block in later prompts instead of being skipped.
    """
    stub = _agentic(monkeypatch)
    stub.exc = TimeoutError("simulated provider timeout")
    with pytest.raises(TimeoutError):
        s2.run("/nonexistent-repo", "repo", _cfg(), [], [])
    assert errlog.counts_by_stage().get("s2", 0) >= 1


def test_unparseable_response_is_recorded_and_propagated(monkeypatch):
    """An unparseable response means there is no threat model, which is not the
    same thing as a threat model that found nothing."""
    _agentic(monkeypatch, "this is not json at all")
    with pytest.raises(Exception):
        s2.run("/nonexistent-repo", "repo", _cfg(), [], [])
    assert errlog.counts_by_stage().get("s2", 0) >= 1


def test_empty_json_response_yields_empty_model_and_zero_threat_record(monkeypatch):
    _agentic(monkeypatch, "{}")
    tm = s2.run("/nonexistent-repo", "repo", _cfg(), [], [])
    assert tm.threats == []
    assert errlog.counts_by_stage().get("s2", 0) >= 1


def test_ctx_present_prints_no_stray_console_line(monkeypatch, capsys):
    """An unconditional `[s2] ctx: ...` print used to duplicate the
    log.debug call right after it on every run with a ctx — pure console
    noise with no opt-out. Only the gated log.debug form remains."""
    _agentic(monkeypatch, _valid_tm_json())
    s2.run("/nonexistent-repo", "repo", _cfg(), [], [], ctx=make_ctx())
    err = capsys.readouterr().err
    assert "[s2] ctx:" not in err


def test_legitimately_empty_result_does_not_raise(monkeypatch):
    """Regression pin: a prior draft placed the zero-threat check inside the
    except handler, so a well-formed, legitimately empty response crashed
    instead of degrading gracefully."""
    _agentic(monkeypatch, json.dumps({
        "system_context": "nothing plausible here",
        "assets": [], "trust_boundaries": [], "threats": [], "open_questions": [],
    }))
    tm = s2.run("/nonexistent-repo", "repo", _cfg(), [], [])
    assert tm.threats == []
    assert errlog.counts_by_stage().get("s2", 0) >= 1


def test_errlog_module_is_imported_and_used_as_a_module_not_called_directly():
    src = Path(s2.__file__).read_text(encoding="utf-8")
    assert "from vvaharness.util import errlog as _errlog" in src
    assert "_errlog.log(" in src



def test_framework_kind_entry_points_alone_classify_as_web_api(ctx_framework_eps):
    """300 unauthenticated `framework`-kind entry points and no
    other web-api signal (no API artefacts, no framework-name manifest text)
    must still be classified web-api, not the 4-item library default."""
    ev = gather("/nonexistent-repo", ctx_framework_eps)
    assert "web-api" in repo_kind(ev, ctx_framework_eps)


def test_render_known_chains_block_formats_one_chain_per_line():
    from vvaharness.evidence import render_known_chains_block

    ev = _minimal_ev(chains=(("request.args", "app.py", 2, "app.py", 5, "execute", "CWE-89"),))
    block = render_known_chains_block(ev)
    assert block == "  - request.args (app.py:2) -> app.py:5::execute [CWE-89]"


def test_gather_reads_chains_straight_off_the_graph_handle():
    """A confirmed source reaching a confirmed sink shows up in `ev.chains`, read straight off
    `ctx.graph_handle` rather than through the AST frontier that bounds sinks/entry_points."""
    from vvaharness.codegraph.security.reach import CodeIndex, Symbol
    from vvaharness.codegraph.security.view import EntryPointNode, SecurityView
    from vvaharness.codegraph.security.view import Sink as ViewSink
    from vvaharness.codegraph.security.view import Source as ViewSource

    index = CodeIndex(symbols={
        "sym1": Symbol(id="sym1", name="handle", path="app.py", start=1, end=10, body=""),
    })
    view = SecurityView(
        index=index,
        entry_points={"sym1": EntryPointNode(label="handle", kind="network", path="app.py",
                                             line1=1, end1=10)},
        sinks=[ViewSink(path="app.py", line=5, callee="execute", family="sql",
                        construction="", symbol_id="sym1", status="reached", entry="handle",
                        cwe="CWE-89")],
        sources=[ViewSource(path="app.py", line=2, name="request.args", symbol_id="sym1")],
    )
    ctx = make_ctx(all_files=["app.py"], graph_handle=SimpleNamespace(security_view=view))

    ev = gather("/nonexistent-repo", ctx)

    assert ev.chains == (("request.args", "app.py", 2, "app.py", 5, "execute", "CWE-89"),)


def test_stride_by_kind_covers_framework_like_network():
    assert STRIDE_BY_KIND["framework"] == "S T R I D E"


def test_nested_manifest_is_found_and_node_modules_manifest_is_not(repo_nested_manifests):
    hits = _find_manifests(repo_nested_manifests, max_depth=3,
                           max_total=12, max_per_kind=2)
    rels = {(kind, str(p.relative_to(repo_nested_manifests))) for kind, p in hits}
    assert ("pom.xml", "services/api/pom.xml") in rels
    assert not any(kind == "package.json" for kind, _ in hits)


def test_manifest_under_a_case_variant_excluded_dir_is_not_selected(tmp_path):
    root = tmp_path / "repo"
    (root / "Node_Modules" / "dep").mkdir(parents=True)
    (root / "Node_Modules" / "dep" / "package.json").write_text("{}", encoding="utf-8")
    hits = _find_manifests(root, max_depth=3, max_total=12, max_per_kind=2)
    rels = {str(p.relative_to(root)) for _, p in hits}
    assert "Node_Modules/dep/package.json" not in rels


def test_csproj_under_excluded_dir_is_not_selected(tmp_path):
    root = tmp_path / "repo"
    (root / "node_modules" / "pkg").mkdir(parents=True)
    (root / "node_modules" / "pkg" / "fake.csproj").write_text("<Project/>", encoding="utf-8")
    (root / "src").mkdir()
    (root / "src" / "Real.csproj").write_text("<Project/>", encoding="utf-8")
    hits = _find_manifests(root, max_depth=3, max_total=12, max_per_kind=2)
    rels = {str(p.relative_to(root)) for _, p in hits}
    assert "src/Real.csproj" in rels
    assert not any("node_modules" in r for r in rels)


def test_symlinked_manifest_to_in_root_secret_is_not_read(tmp_path):
    from vvaharness.evidence.manifests import gather_manifests
    root = tmp_path / "repo"
    for d in (".git", "secrets", "sub"):
        (root / d).mkdir(parents=True)
    (root / ".git" / "config").write_text("url = https://u:ghp_SENTINEL@x.invalid\n")
    (root / "secrets" / "deploy.pem").write_text("-----BEGIN RSA PRIVATE KEY-----\nK\n")
    try:
        (root / "requirements.txt").symlink_to(".git/config")
        (root / "sub" / "Dockerfile").symlink_to("../secrets/deploy.pem")
        (root / "sub" / "evil.csproj").symlink_to("../secrets/deploy.pem")
    except OSError:
        pytest.skip("symlinks not supported")
    (root / "pom.xml").write_text("<project/>", encoding="utf-8")
    out = gather_manifests(root, (3, 12, 2), 4000, 24000)
    assert [rel for rel, _ in out] == ["pom.xml"]
    assert not any("SENTINEL" in t or "PRIVATE KEY" in t for _, t in out)

def test_manifest_under_target_dir_is_found_without_build_marker(tmp_path):
    """Mirrors s1_preprocess's target/ carve-out
    (tests/test_s1_preprocess.py::test_walk_repo_scans_target_dir_without_build_marker):
    a directory literally named target/ with NO Maven/Gradle/Cargo/sbt/Leiningen
    marker beside it is ordinary app code, so a manifest inside it is found."""
    root = tmp_path / "repo"
    (root / "target").mkdir(parents=True)
    (root / "target" / "package.json").write_text("{}", encoding="utf-8")
    hits = _find_manifests(root, max_depth=3, max_total=12, max_per_kind=2)
    rels = {(kind, str(p.relative_to(root))) for kind, p in hits}
    assert rels == {("package.json", "target/package.json")}


def test_manifest_under_target_dir_next_to_pom_xml_is_not_selected(tmp_path):
    """Mirrors tests/test_s1_preprocess.py::test_walk_repo_excludes_target_dir_next_to_pom_xml:
    a target/ dir beside a pom.xml is Maven build output, so the walk must not
    descend into it -- the pom.xml itself is still selected."""
    root = tmp_path / "repo"
    (root / "target").mkdir(parents=True)
    (root / "pom.xml").write_text("<project/>", encoding="utf-8")
    (root / "target" / "package.json").write_text("{}", encoding="utf-8")
    hits = _find_manifests(root, max_depth=3, max_total=12, max_per_kind=2)
    rels = {(kind, str(p.relative_to(root))) for kind, p in hits}
    assert rels == {("pom.xml", "pom.xml")}


def test_twelve_package_json_do_not_crowd_out_the_one_pom_xml(tmp_path):
    root = tmp_path / "repo"
    for i in range(12):
        d = root / f"svc_{i:02d}"
        d.mkdir(parents=True)
        (d / "package.json").write_text("{}", encoding="utf-8")
    (root / "pom.xml").write_text("<project/>", encoding="utf-8")
    hits = _find_manifests(root, max_depth=3, max_total=12, max_per_kind=2)
    kinds = [kind for kind, _ in hits]
    assert "pom.xml" in kinds
    assert kinds.count("package.json") <= 2



def test_shape_blocks_see_every_top_level_directory_not_just_the_frontier(repo_deep):
    """repo_deep has repo_builders.N_SERVICES (12) top-level
    service directories and 240 files, more than the 220-file default AST
    frontier cap. Shape blocks (top_dirs, config_reps) must be computed from
    the full file list, or the last service — including its config file —
    disappears from the evidence entirely despite being real."""
    all_files = repo_builders.all_files_of(repo_deep)
    ctx = make_ctx(repo_root=str(repo_deep), all_files=all_files)
    ev = gather(str(repo_deep), ctx)
    assert len(ev.top_dirs) == repo_builders.N_SERVICES
    assert len(ev.config_reps) == repo_builders.N_SERVICES


def test_config_reps_dedup_by_immediate_parent_not_top_level_directory():
    full_files = [f"services/svc_{i:02d}/config.yml" for i in range(12)]
    reps = _select_config_reps(full_files, max_reps=80)
    assert len(reps) == 12


def test_config_reps_prefer_breadth_before_a_second_rep_in_one_directory():
    full_files = ["a/one.yml", "a/two.yml", "b/three.yml"]
    reps = _select_config_reps(full_files, max_reps=2)
    dirs = {str(PurePosixPath(r).parent) for r in reps}
    assert dirs == {"a", "b"}


def test_config_reps_prefer_security_named_basenames_within_a_directory():
    full_files = ["svc/random.yml", "svc/application.yml"]
    reps = _select_config_reps(full_files, max_reps=1)
    assert reps == ["svc/application.yml"]



def test_threat_model_doc_is_not_starved_by_readme_and_security(tmp_path):
    """Regression: with a README-first candidate order, README.md and
    SECURITY.md alone can exhaust the whole document budget, so
    THREAT_MODEL.md and ARCHITECTURE.md never get read at all — not
    truncated, simply never opened. Reordering the candidates and dividing
    the remaining budget into thirds instead of halves fixes it."""
    for name in ("README.md", "SECURITY.md", "THREAT_MODEL.md", "ARCHITECTURE.md"):
        (tmp_path / name).write_text("x" * 15000, encoding="utf-8")
    ev = gather(str(tmp_path), None)
    names = {n for n, _ in ev.docs}
    assert "THREAT_MODEL.md" in names


def test_large_readme_is_truncated_while_small_threat_model_doc_survives_whole(tmp_path):
    (tmp_path / "README.md").write_text("R" * 60000, encoding="utf-8")
    (tmp_path / "THREAT_MODEL.md").write_text("T" * 2000, encoding="utf-8")
    ev = gather(str(tmp_path), None)
    docs = dict(ev.docs)
    assert docs["THREAT_MODEL.md"] == "T" * 2000
    assert docs["README.md"].startswith("R" * 100)
    assert "…(truncated" in docs["README.md"]


def test_manifest_aggregate_cap_bounds_the_whole_block():
    manifests = [(f"m{i}.json", "x" * 4000) for i in range(17)]
    capped = _apply_manifest_total_cap(manifests, 24000)
    assert sum(len(t) for _, t in capped) <= 24000


def test_package_json_structural_truncation_preserves_the_framework_signal():
    raw = json.dumps({"_comment": "m" * 5000, "dependencies": {"express": "^4.18.0"}})
    text = _structural_truncate("package.json", raw, 4000)
    assert "express" in text
    assert len(text) <= 4000 + 40


def test_pyproject_toml_uses_tomllib_and_preserves_the_framework_signal():
    padding = "# padding line\n" * 800
    raw = padding + '[project]\nname = "x"\ndependencies = ["fastapi"]\n'
    text = _structural_truncate("pyproject.toml", raw, 4000)
    assert "fastapi" in text


def test_malformed_manifest_of_each_format_falls_back_without_raising():
    for kind in ("package.json", "composer.json", "pyproject.toml", "pom.xml"):
        text = _structural_truncate(kind, "{not valid at all!!", 100)
        assert isinstance(text, str)


def test_web_framework_signal_survives_manifest_truncation_package_json(tmp_path):
    payload = {"_comment": "m" * 5000, "dependencies": {"express": "^4.18.0"}}
    (tmp_path / "package.json").write_text(json.dumps(payload), encoding="utf-8")
    ev = gather(str(tmp_path), None)
    assert "web-api" in repo_kind(ev, None)


def test_web_framework_signal_survives_manifest_truncation_pyproject_toml(tmp_path):
    padding = "# padding line\n" * 800
    (tmp_path / "pyproject.toml").write_text(
        padding + '[project]\nname = "x"\ndependencies = ["fastapi"]\n', encoding="utf-8")
    ev = gather(str(tmp_path), None)
    assert "web-api" in repo_kind(ev, None)



def test_symlink_escaping_the_repo_root_is_not_read(repo_symlink_escape):
    ns = repo_symlink_escape
    ev = gather(str(ns.root), None)
    bodies = " ".join(body for _, body in ev.docs)
    assert ns.escape_marker not in bodies


def test_in_repo_symlink_is_still_read(repo_symlink_escape):
    ns = repo_symlink_escape
    ev = gather(str(ns.root), None)
    bodies = " ".join(body for _, body in ev.docs)
    assert ns.in_repo_marker in bodies


def test_repo_root_itself_as_a_symlink_still_works(tmp_path):
    real_root = tmp_path / "real_repo"
    real_root.mkdir()
    (real_root / "README.md").write_text("hello from the real root", encoding="utf-8")
    link_root = tmp_path / "link_repo"
    link_root.symlink_to(real_root)
    ev = gather(str(link_root), None)
    assert dict(ev.docs).get("README.md") == "hello from the real root"


def test_symlink_escape_is_logged_once_via_errlog(repo_symlink_escape):
    ns = repo_symlink_escape
    gather(str(ns.root), None)
    assert errlog.counts_by_stage().get("s2", 0) >= 1


def test_dangling_symlink_returns_empty_without_raising(tmp_path):
    link = tmp_path / "README.md"
    link.symlink_to(tmp_path / "does-not-exist.txt")
    assert _read_capped(tmp_path, link, 100) == ""


def test_within_repo_rejects_a_path_that_merely_shares_a_string_prefix(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    evil = tmp_path / "repo-evil"
    evil.mkdir()
    (evil / "secret.txt").write_text("nope", encoding="utf-8")
    assert within_repo(root, evil / "secret.txt") is None



def test_repo_root_is_not_a_parameter_of_the_user_prompt_builder():
    import inspect
    params = inspect.signature(s2._build_user_prompt).parameters
    assert "repo_root" not in params


def test_repo_root_does_not_appear_anywhere_in_the_rendered_prompt(tmp_path):
    host_marker = str(tmp_path)
    ev = gather(str(tmp_path), None)
    text = s2._build_user_prompt("fixture-repo", ev, [], [])
    assert host_marker not in text


def test_prompt_block_header_sequence_matches_the_layout_law(tmp_path):
    ev = gather(str(tmp_path), None)
    text = s2._build_user_prompt("fixture-repo", ev, [], [])
    headers = [
        "LANGUAGE BREAKDOWN:",
        "COMPONENTS (top-level directories):",
        "REPRESENTATIVE CONFIGURATION",
        "API CONTRACT ARTEFACTS",
        "DOCUMENTATION:",
        "BUILD / DEPENDENCY MANIFESTS:",
        "KNOWN PRIOR CVEs",
        "DESIGN CONTROLS",
        "TARGET:",
        "MODULES (",
        "ENTRY POINTS (",
    ]
    positions = [text.index(h) for h in headers]
    assert positions == sorted(positions)


def test_known_sinks_block_renders_none_when_the_graph_has_no_sinks(tmp_path):
    ev = gather(str(tmp_path), None)
    text = s2._build_user_prompt("fixture-repo", ev, [], [])
    assert "KNOWN SITES" in text
    assert text.index("KNOWN SITES") > text.index("ENTRY POINTS (")
    assert "(none)" in text.split("KNOWN SITES")[1].split("KNOWN SOURCE")[0]


def test_known_sinks_block_lists_a_graph_sourced_sink(tmp_path):
    ctx = make_ctx(all_files=["handlers.py"],
                   unsafe_sinks=[Sink(file="handlers.py", line=42, function="check_output",
                                      cwe=["CWE-78"])])
    ev = gather(str(tmp_path), ctx)
    assert ev.sinks == (("injection-sink", "CWE-78", "handlers.py", 42, "check_output"),)
    text = s2._build_user_prompt("fixture-repo", ev, [], [])
    assert "handlers.py:42::check_output" in text


def test_cmdb_block_omitted_when_app_profile_is_absent(tmp_path):
    ev = gather(str(tmp_path), None)
    text = s2._build_user_prompt("fixture-repo", ev, [], [], app_profile=None)
    assert "CMDB APPLICATION PROFILE" not in text


def test_cmdb_block_present_and_ordered_before_language_breakdown(tmp_path):
    ev = gather(str(tmp_path), None)
    profile = AppProfile(application_id="APP1", externally_facing=True)
    text = s2._build_user_prompt("fixture-repo", ev, [], [], app_profile=profile)
    assert text.index("CMDB APPLICATION PROFILE") < text.index("LANGUAGE BREAKDOWN:")


def test_minimum_baseline_block_is_ordered_first(tmp_path):
    ev = gather(str(tmp_path), None)
    _, baseline = s2._baseline_block(ev, None, "owasp")
    text = s2._build_user_prompt("fixture-repo", ev, [], [],
                                             baseline_block=baseline)
    assert text.index("MINIMUM BASELINE") < text.index("LANGUAGE BREAKDOWN:")


def test_reorder_preserves_every_block_header(tmp_path):
    """Content-preservation check for the block reorder.

    Named for what it actually asserts. It does NOT measure prompt length —
    an earlier name claimed a five-percent bound that the body never checked,
    so the test could not fail on any length change at all.
    """
    ev = gather(str(tmp_path), None)
    text = s2._build_user_prompt("fixture-repo", ev, [], [])
    for header in ("LANGUAGE BREAKDOWN:", "COMPONENTS (top-level directories):",
                  "DOCUMENTATION:", "BUILD / DEPENDENCY MANIFESTS:"):
        assert header in text



def _minimal_scan_cfg(tmp_path):
    return SimpleNamespace(
        models=SimpleNamespace(threatmodel="stub-threatmodel", preprocess="stub-preprocess"),
        step0=SimpleNamespace(), step1=SimpleNamespace(), step2=SimpleNamespace(),
        diff_scan=SimpleNamespace(),
        inject=SimpleNamespace(cve_file=str(tmp_path / "no-cves.json"),
                               controls_file=str(tmp_path / "no-controls.yaml")),
        _data={},
    )


def _run_scan_through_s2(tmp_path, monkeypatch, *, tm: ThreatModel):
    from vvaharness.orchestrator import scan as scan_mod

    repo = tmp_path / "repo"
    repo.mkdir()
    cfg = _minimal_scan_cfg(tmp_path)

    monkeypatch.setattr(scan_mod.s0_seed, "run",
                        lambda *a, **k: SimpleNamespace(entry_points=[], unsafe_sinks=[]))
    monkeypatch.setattr(scan_mod.s1_preprocess, "run",
                        lambda *a, **k: SimpleNamespace(all_files=[]))
    monkeypatch.setattr(scan_mod.s2, "run", lambda *a, **k: tm)

    saved: list[tuple[str, object]] = []
    monkeypatch.setattr(scan_mod, "save_ckpt",
                        lambda ckpt_dir, repo_id, step, obj: saved.append((step, obj)))
    monkeypatch.setattr(scan_mod._store, "register_repo", lambda *a, **k: None)

    args = SimpleNamespace(resume=False, stop_after="s2",
                           config=str(tmp_path / "config.yaml"), auto_step1=False)
    scan_mod.scan_repo(repo, "fixture-repo", None, args, cfg)
    return saved


def test_scan_repo_does_not_double_log_a_call_failure_s2_already_recorded(
    tmp_path, monkeypatch,
):
    """s2 logs its own call/parse failures with `reason=` context
    on the SAME exception object before re-raising it; scan_repo's own outer
    except must not log that exact exception a second time under the same
    stage label, or one underlying s2 loss reads as two records in
    errors_by_stage. This exercises scan_repo's real except block end to
    end (not just the already_logged() primitive in isolation)."""
    from vvaharness.orchestrator import scan as scan_mod

    def _raise_already_logged(*a, **k):
        exc = RuntimeError("threat-model call failed")
        errlog.log("s2", "fixture-repo", exc, reason="threat_model_call_failed")
        raise exc

    repo = tmp_path / "repo"
    repo.mkdir()
    cfg = _minimal_scan_cfg(tmp_path)
    monkeypatch.setattr(scan_mod.s0_seed, "run",
                        lambda *a, **k: SimpleNamespace(entry_points=[], unsafe_sinks=[]))
    monkeypatch.setattr(scan_mod.s1_preprocess, "run",
                        lambda *a, **k: SimpleNamespace(all_files=[]))
    monkeypatch.setattr(scan_mod.s2, "run", _raise_already_logged)
    monkeypatch.setattr(scan_mod, "save_ckpt", lambda *a, **k: None)
    monkeypatch.setattr(scan_mod._store, "register_repo", lambda *a, **k: None)

    args = SimpleNamespace(resume=False, stop_after="s2",
                           config=str(tmp_path / "config.yaml"), auto_step1=False)
    scan_mod.scan_repo(repo, "fixture-repo", None, args, cfg)

    assert errlog.count_for_stage("s2") == 1


def test_empty_threat_model_is_not_checkpointed(tmp_path, monkeypatch):
    saved = _run_scan_through_s2(tmp_path, monkeypatch, tm=ThreatModel())
    assert not any(step == "s2" for step, _ in saved)
    assert COUNTERS.get("s2_degraded") == 1


def test_nonempty_threat_model_is_checkpointed(tmp_path, monkeypatch):
    tm = ThreatModel(threats=[_threat("T1", surface="ep")])
    saved = _run_scan_through_s2(tmp_path, monkeypatch, tm=tm)
    assert any(step == "s2" and obj is tm for step, obj in saved)
    assert COUNTERS.get("s2_degraded") == 0


def test_threat_model_with_only_assets_no_threats_is_still_checkpointed(tmp_path, monkeypatch):
    """The guard is `tm.threats or tm.assets or tm.trust_boundaries` — an
    asset- or boundary-only model is not the degenerate all-defaults case
    `ThreatModel.model_validate({})` produces, and must still be kept."""
    tm = ThreatModel(assets=[Asset(name="a", sensitivity="high")])
    saved = _run_scan_through_s2(tmp_path, monkeypatch, tm=tm)
    assert any(step == "s2" and obj is tm for step, obj in saved)
    assert COUNTERS.get("s2_degraded") == 0


# ── Model-supplied ids are not unique, and must not be treated as keys ────────

def test_duplicate_ids_do_not_collapse_the_threat_list():
    """A weak model labelling every threat "T1" is a routine failure mode.

    Addressing threats by id would make those threats indistinguishable and
    return a single one from a cap of twenty — fewer threats than the old
    positional truncation kept, in exactly the case the ranking rewrite was
    meant to survive.
    """
    threats = [
        Threat(surface_files=[], id="T1", threat=f"distinct threat {i}", actor="remote_unauth",
               surface=f"endpoint {i}", asset="data", impact="high",
               likelihood="possible")
        for i in range(30)
    ]
    tm = ThreatModel(threats=threats)
    out = s2._cap_threats(tm, 20)
    assert len(out.threats) == 20, (
        f"expected the cap to be filled, got {len(out.threats)}"
    )
    assert len({t.threat for t in out.threats}) == 20, "distinct threats were merged"


def test_duplicate_ids_below_the_cap_are_all_retained():
    threats = [
        Threat(surface_files=[], id="T1", threat=f"t{i}", actor="remote_unauth", surface=f"s{i}",
               asset="a", impact="high", likelihood="possible")
        for i in range(3)
    ]
    out = s2._cap_threats(ThreatModel(threats=threats), 10)
    assert len(out.threats) == 3


def test_an_unparseable_id_does_not_take_down_the_stage():
    """`str.isdigit()` is true for characters `int()` cannot parse, and the sort
    runs on every call whether or not truncation is needed — so one odd
    character in one id would otherwise discard a fully parsed threat model."""
    threats = [
        Threat(surface_files=[], id="T²", threat="superscript id", actor="remote_unauth",
               surface="s", asset="a", impact="high", likelihood="possible"),
        Threat(surface_files=[], id="T2", threat="ordinary id", actor="remote_unauth",
               surface="s2", asset="a", impact="high", likelihood="possible"),
    ]
    out = s2._cap_threats(ThreatModel(threats=threats), 10)
    assert len(out.threats) == 2
    assert _id_ordinal("T²") == 1_000_000
    assert _id_ordinal("T7") == 7
    assert _id_ordinal("THREAT-A") == 1_000_000


# ── The baseline audit must judge the model, not the harness's own cap ────────

def test_baseline_audit_is_not_confounded_by_truncation(stub_prompt):
    """Baseline dispositions are deliberately low-likelihood, so they rank last
    and truncation removes them first. Auditing after the cap would report a
    fully compliant model as being in breach."""
    disposed = [
        Threat(surface_files=[], id=f"B{i}", threat=f"baseline item {i}", actor="remote_unauth",
               surface=f"surface {i}", asset="data", impact="low",
               likelihood="rare", evidence=f"baseline: BL-WEB-A0{i}")
        for i in range(1, 4)
    ]
    strong = [
        Threat(surface_files=[], id=f"T{i}", threat=f"strong finding {i}", actor="remote_unauth",
               surface=f"ep {i}", asset="data", impact="existential",
               likelihood="almost_certain")
        for i in range(1, 6)
    ]
    tm = ThreatModel(threats=strong + disposed)

    # The cap keeps only the strong threats; every baseline disposition is cut.
    capped = s2._cap_threats(tm, 5)
    assert all(not (t.evidence or "").startswith("baseline:") for t in capped.threats)

    required = {"BL-WEB-A01", "BL-WEB-A02", "BL-WEB-A03"}
    pre_cap = s2._baseline_audit(tm, {"web-api"})
    post_cap = s2._baseline_audit(capped, {"web-api"})

    assert not (required & pre_cap), (
        "a compliant model was reported as undisposed before any truncation"
    )
    assert required & post_cap, (
        "sanity check: auditing after the cap is what produced the false report"
    )


def test_a_sole_covering_threat_is_promoted_back_over_the_cap():
    """The coverage-preserving half of truncation, asserted positively.

    Only the decline case had a test, so the mechanism this rewrite exists for —
    promoting a dropped threat back when it is a boundary's only cover — had no
    positive assertion at all.

    Three boundaries; the threat covering the third ranks last and would be cut
    by a cap of two. One of the two survivors covers a boundary that the other
    also covers, so it can be evicted without uncovering anything, which is what
    makes room.
    """
    tm = ThreatModel(
        trust_boundaries=[
            TrustBoundary(entry_point="ep-a", crossing="x"),
            TrustBoundary(entry_point="ep-b", crossing="x"),
        ],
        threats=[
            # Two high-ranked threats both covering ep-a: the second is
            # redundant for coverage purposes and is therefore evictable.
            _threat("T1", surface="ep-a", impact="existential",
                    likelihood="almost_certain"),
            _threat("T2", surface="ep-a", impact="critical",
                    likelihood="almost_certain"),
            # Sole cover of ep-b, ranked last, cut by a cap of two.
            _threat("T3", surface="ep-b", impact="low", likelihood="very_rare"),
        ],
    )
    capped = s2._cap_threats(tm, 2)
    surfaces = {t.surface for t in capped.threats}
    assert surfaces == {"ep-a", "ep-b"}, (
        f"every boundary must keep a cover; got {surfaces}"
    )
    assert "T3" in {t.id for t in capped.threats}
    assert len(capped.threats) == 2, "the cap must still be respected"
    assert COUNTERS.get("s2_threats_promoted") == 1


def test_boundary_matching_ignores_case_and_surrounding_whitespace():
    """Boundary-to-surface matching is the hinge of the whole promotion step, so
    pin its normalisation explicitly."""
    tm = ThreatModel(
        trust_boundaries=[TrustBoundary(entry_point="  EP-A  ", crossing="x"),
                          TrustBoundary(entry_point="ep-b", crossing="x")],
        threats=[
            _threat("T1", surface="ep-b", impact="existential",
                    likelihood="almost_certain"),
            _threat("T2", surface="ep-b", impact="critical",
                    likelihood="likely"),
            _threat("T3", surface="eP-a", impact="low", likelihood="very_rare"),
        ],
    )
    capped = s2._cap_threats(tm, 2)
    assert "T3" in {t.id for t in capped.threats}, (
        "case/whitespace difference defeated boundary matching"
    )


def test_run_audits_the_baseline_before_applying_the_cap(monkeypatch, tmp_path):
    """Drive the stage, not just the audit helper.

    The helper's pre/post-cap semantics were already covered, but nothing
    exercised the ORDERING inside `run()` — which is the thing that matters,
    because baseline dispositions are deliberately low-likelihood, rank last,
    and are the first thing truncation removes. Auditing after the cap reports a
    fully compliant model as being in breach and blames it for the harness's own
    truncation.
    """
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"express": "^4.18.0"}}', encoding="utf-8")

    strong = [
        {"id": f"T{i}", "threat": f"strong finding {i}", "surface_files": [], "actor": "remote_unauth",
         "surface": f"ep {i}", "asset": "data", "impact": "existential",
         "likelihood": "almost_certain"}
        for i in range(1, 6)
    ]
    # Compliant dispositions for the web-api checklist, ranked last by design.
    disposed = [
        {"id": f"B{n}", "threat": f"baseline {bid}", "surface_files": [], "actor": "remote_unauth",
         "surface": f"surface {n}", "asset": "data", "impact": "low",
         "likelihood": "rare", "evidence": f"baseline: {bid}"}
        for n, bid in enumerate(
            [b for b, _ in BASELINES["web-api"]], start=1)
    ]
    _agentic(monkeypatch, json.dumps({"threats": strong + disposed}))

    cfg = _cfg()
    cfg.step2.baseline = "auto"      # _cfg pins it to "none"; the audit needs a kind
    s2.run(str(tmp_path), "repo", cfg, [], [],
                       ctx=make_ctx(repo_root=str(tmp_path),
                                    all_files=["package.json"]))

    undisposed = COUNTERS.snapshot().get("s2_baseline_undisposed", "")
    assert undisposed == "", (
        "a model that disposed of every baseline item was reported as being in "
        f"breach because the audit ran after truncation: {undisposed!r}"
    )


def _valid_tm_json() -> str:
    return json.dumps({
        "system_context": "ctx",
        "assets": [{"name": "a", "sensitivity": "high"}],
        "trust_boundaries": [{"entry_point": "ep", "crossing": "x",
                              "reachable_assets": ["a"]}],
        "threats": [{"id": "T1", "threat": "t", "surface_files": ["app.py"],
                     "actor": "remote_unauth",
                     "surface": "ep", "asset": "a", "impact": "high",
                     "likelihood": "possible"}],
        "open_questions": [],
    })


def _deepagents_cfg(**step2_kwargs):
    return SimpleNamespace(
        step2=SimpleNamespace(baseline="none", **step2_kwargs),
        models=SimpleNamespace(
            threatmodel=SimpleNamespace(id="harness-model", via="deepagents")),
    )


def test_deepagents_via_reaches_the_harness_oneshot_rooted_at_the_repo(
        stub_prompt, monkeypatch):
    """Fakes the dispatch seam itself, proving the stage's PRIMARY call goes
    through `dispatch_agentic` with the scanned repo as cwd and the resolved
    model node, not merely that it called something."""
    seen = {}

    def fake_dispatch_agentic(_user_prompt, **kw):
        seen.update(kw)
        return _valid_tm_json()

    monkeypatch.setattr(s2._deepagents, "dispatch_agentic",
                        fake_dispatch_agentic)
    cfg = _deepagents_cfg()
    tm = s2.run("/nonexistent-repo", "repo", cfg, [], [])
    assert tm.threats and tm.threats[0].id == "T1"
    assert seen["cwd"] == "/nonexistent-repo"
    assert seen["model"] is cfg.models.threatmodel
    assert stub_prompt.calls == [], \
        "a deepagents role must never reach registry.prompt for the primary call"


def test_repair_retry_stays_on_the_deepagents_route(stub_prompt, monkeypatch):
    """The primary call is agentic (`dispatch_agentic`); its json-repair retry
    is a one-shot completion through `dispatch_prompt`, which still branches
    on via — a deepagents role's repair must reach the harness's
    `run_oneshot` too, since the registry has no deepagents backend and would
    raise `Unknown backend` instead of repairing."""
    prompts = []

    def fake_dispatch_agentic(user_prompt, **_kw):
        prompts.append(user_prompt)
        return '{"assets": ["bare-string-breaks-schema"]}'

    def fake_run_oneshot(user_prompt, options, **_kw):
        prompts.append(user_prompt)
        return SimpleNamespace(result_text=_valid_tm_json())

    monkeypatch.setattr(s2._deepagents, "dispatch_agentic",
                        fake_dispatch_agentic)
    monkeypatch.setattr(s2._deepagents, "run_oneshot",
                        fake_run_oneshot)
    tm = s2.run("/nonexistent-repo", "repo",
                            _deepagents_cfg(), [], [])
    assert tm.threats, "the repair retry must recover the threat model"
    assert len(prompts) == 2, "original call plus exactly one repair"
    assert prompts[1].startswith("REPAIR TASK:")
    assert stub_prompt.calls == [], \
        "neither the original call nor the retry may reach registry.prompt"


def _hollow_tm_json() -> str:
    return json.dumps({
        "system_context": "ctx", "assets": [], "trust_boundaries": [],
        "threats": [], "open_questions": [],
    })


@pytest.mark.parametrize("error_name", ["AuthenticationError", "ProxyError"])
def test_hollow_retry_propagates_halt_errors(stub_prompt, monkeypatch, error_name):
    from vvaharness.backends.harness import models

    error_type = getattr(models, error_name)
    error = error_type("invalid credentials", status_code=401)
    monkeypatch.setattr(s2._deepagents, "dispatch_agentic",
                        lambda *args, **kwargs: _hollow_tm_json())

    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(s2._deepagents, "dispatch_prompt", fail)
    with pytest.raises(error_type) as caught:
        s2.run("/nonexistent-repo", "repo", _deepagents_cfg(), [], [],
               ctx=make_ctx(all_files=["app.py"]))
    assert caught.value is error


def test_hollow_retry_stays_on_the_deepagents_route(stub_prompt, monkeypatch):
    """The hollow retry's snapshot ask is a one-shot completion through
    `dispatch_prompt`, which still branches on via — a deepagents role's
    snapshot ask must reach the harness's `run_oneshot` too (`registry.prompt`
    has no deepagents backend), with an EMPTY tool policy: the forced choice
    that produced the hollow reply (schema or a tool, every turn) does not
    exist on this leg."""
    captured: dict = {}

    def fake_dispatch_agentic(user_prompt, **_kw):
        return _hollow_tm_json()

    def fake_run_oneshot(user_prompt, options, **_kw):
        captured["prompt"] = user_prompt
        captured["options"] = options
        return SimpleNamespace(result_text=_valid_tm_json())

    monkeypatch.setattr(s2._deepagents, "dispatch_agentic", fake_dispatch_agentic)
    monkeypatch.setattr(s2._deepagents, "run_oneshot", fake_run_oneshot)
    ctx = make_ctx(all_files=["app.py"])
    tm = s2.run("/nonexistent-repo", "repo", _deepagents_cfg(), [], [], ctx=ctx)

    assert tm.threats, "the snapshot ask must recover the threat model"
    assert captured["options"].response_model is ThreatModel
    assert captured["options"].tool_policy.allowed_tools == ()
    assert stub_prompt.calls == [], \
        "the snapshot ask must never reach registry.prompt on this route"


_GRAPH_NAMES = ("FindSinks", "FindSources", "InspectCode", "TraceImpact", "TraceReach")


def test_procedure_names_graph_tools_only_when_the_session_has_them():
    from vvaharness.pipeline.stages.s2.prompts import threat_procedure
    assert any(n in threat_procedure(graph=True) for n in _GRAPH_NAMES)
    assert not any(n in threat_procedure(graph=False) for n in _GRAPH_NAMES)
    assert "At every entry point, check every family" in threat_procedure(graph=False)


def test_tool_free_retry_keeps_the_family_table_and_the_json_contract():
    from vvaharness.pipeline.stages.s2.prompts import snapshot_system
    text = snapshot_system()
    assert "This call has no tools" in text
    assert "At every entry point, check every family" in text
    assert "ONLY a JSON object" in text
    assert not any(n in text for n in _GRAPH_NAMES)


def test_procedure_hardcodes_no_call_count():
    from vvaharness.pipeline.stages.s2.prompts import threat_procedure
    assert "12 graph calls" not in threat_procedure(graph=True)


def test_a_defect_in_the_chain_walk_is_not_read_as_no_chains(monkeypatch):
    from vvaharness.evidence.gather import _sorted_chains

    def _broken(self):
        raise AttributeError("defect")

    monkeypatch.setattr(SecurityView, "chains", _broken)
    ctx = make_ctx(graph_handle=SimpleNamespace(security_view=SecurityView()))
    with pytest.raises(AttributeError):
        _sorted_chains(ctx, 10)


def test_threat_model_schema_uses_only_keywords_every_route_has_carried():
    allowed = {"$defs", "$ref", "default", "description", "enum", "items", "maximum", "minimum",
               "properties", "required", "title", "type"}

    def keywords(node) -> set[str]:
        if isinstance(node, list):
            return set().union(*map(keywords, node), set())
        if not isinstance(node, dict):
            return set()
        found = set(node)
        for key, value in node.items():
            subs = value.values() if key in ("properties", "$defs") and isinstance(value, dict) else [value]
            found.update(*map(keywords, subs), set())
        return found

    assert keywords(ThreatModel.model_json_schema()) <= allowed
    coerced = Threat(id="T1", threat="t", actor="remote_unauth", surface="s", surface_files=[],
                     asset="a", impact="medium", likelihood="possible",
                     related_sinks=[["a.py", "42"]])
    assert coerced.related_sinks == (("a.py", 42),)
