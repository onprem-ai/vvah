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
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from vvaharness import config as config_mod
from vvaharness.models import (
    ContextPackage,
    FinalReport,
    Finding,
    TaskManifest,
    Threat,
    ThreatModel,
)
from vvaharness.models.scan import SeedPackage
from vvaharness.orchestrator import checkpoints as ck
from vvaharness.orchestrator import entry, scan, store
from vvaharness.orchestrator.checkpoints import load_ckpt, run_id_for
from vvaharness.pipeline.stages.s9.typed_sarif import build_sarif
from vvaharness.util import stage_telemetry


def _finding(**kw) -> Finding:
    base = dict(
        chunk_id="chunk-01",
        file="app.py",
        line_start=1,
        line_end=1,
        vuln_class="other",
        title="finding",
        description="description",
        code_snippet="sink(value)",
        )
    base.update(kw)
    return Finding(**base)


def _args(config_path: Path, *, resume: bool, stop_after: str) -> SimpleNamespace:
    return SimpleNamespace(
        resume=resume,
        stop_after=stop_after,
        config=str(config_path),
        auto_step1=False,
    )


def _stub_scan_stages(monkeypatch, repo: Path, calls: list[str], *,
                      empty_s2: bool = False) -> None:
    finding = _finding()

    monkeypatch.setattr(scan, "load_cves", lambda *args, **kwargs: [])
    monkeypatch.setattr(scan, "load_controls", lambda *args, **kwargs: [])
    monkeypatch.setattr(scan, "_load_app_profile", lambda *args: (None, None))
    monkeypatch.setattr(scan, "_ev_prep", lambda *args, **kwargs: None)
    monkeypatch.setattr(scan, "_enrich_findings", lambda *args, **kwargs: None)
    monkeypatch.setattr(scan, "_prune_ev_replays", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        scan.s0_seed, "run",
        lambda *args, **kwargs: calls.append("s0") or SeedPackage())
    # Default s2 to a non-empty threat model: an empty ThreatModel() never checkpoints
    # (scan.py only saves s2 when it has threats/assets/boundaries -- an empty row would
    # otherwise pin --resume forever), which would make s2 read as "re-ran" on every single
    # resume and cascade s3 onward, masking whatever each test below is actually isolating.
    # Callers that specifically want that cascade pass empty_s2=True.
    tm = (ThreatModel() if empty_s2 else
          ThreatModel(threats=[
              Threat(id="t1", threat="threat t1", actor="remote_unauth", surface="s",
                     surface_files=["app.py"], asset="x", impact="high", likelihood="likely")]))
    monkeypatch.setattr(scan.s2, "run", lambda *args, **kwargs: tm)
    monkeypatch.setattr(
        scan.s1_preprocess, "run",
        lambda *args, **kwargs: calls.append("s1") or ContextPackage(
            repo_root=str(repo), language="python", all_files=["app.py"]))
    monkeypatch.setattr(
        scan.s3_decompose, "run",
        lambda *args, **kwargs: calls.append("s3") or TaskManifest(units=[]))
    monkeypatch.setattr(
        scan.s4_deepdive, "run",
        lambda *args, **kwargs: calls.append("s4") or (
            [finding], {"chunk-01": "completed"}))
    monkeypatch.setattr(
        scan.s5, "run",
        lambda *args, **kwargs: calls.append("s5") or ([finding], []))
    monkeypatch.setattr(
        scan.s6_verify, "run",
        lambda *args, **kwargs: calls.append("s6") or ([finding], []))
    monkeypatch.setattr(
        scan.s7_dedup, "run",
        lambda *args, **kwargs: calls.append("s7") or ([finding], []))


def test_repo_name_falls_back_to_resolved_directory_for_dot(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert entry._repo_name(Path("."), None) == tmp_path.name
    assert entry._repo_name(Path("."), "   ") == tmp_path.name
    assert entry._repo_name(Path("."), "explicit-name") == "explicit-name"


def test_artifact_module_name_never_empty():
    assert scan._artifact_module_name("") == "repo"
    assert scan._artifact_module_name("...") == "repo"
    assert scan._artifact_module_name("module name") == "module_name"


@pytest.mark.parametrize("legacy", [False, True])
def test_injected_checkpoint_passes_provenance_through_scan(tmp_path, monkeypatch, legacy):
    from vvaharness.orchestrator.checkpoints import save_ckpt
    from vvaharness.sdk.handoff import inject_findings

    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls = []
    _stub_scan_stages(monkeypatch, repo, calls)
    monkeypatch.setattr(scan, "build_graph", lambda *args, **kwargs: None)
    monkeypatch.setattr(scan, "_head_sha", lambda *args: None)
    captured = []

    def chain(findings, ctx, cfg, **kwargs):
        captured.append(kwargs["metrics"])
        return FinalReport(repo_root=str(repo), findings=[], chains=[],
                           summary="synthetic", metrics=kwargs["metrics"])

    monkeypatch.setattr(scan.s8_chain, "run", chain)
    findings = [_finding(origin="external-scanner")]
    inject_findings(repo, findings)
    if legacy:
        save_ckpt(None, run_id_for(repo), "s4",
                  {"findings": findings, "outcomes": {"external-scanner": "confirmed"}})
    scan.scan_repo(repo, "repo", None, _args(config_path, resume=True, stop_after="s8"), cfg)
    # _seed_discovery seeds both s2 and s3, so all three stages read as restored and
    # skip_discovery still works even though each stage now also checks its upstream dependency.
    assert "s2" not in calls and "s3" not in calls and "s4" not in calls
    assert len(captured) == 1
    assert captured[0].deepdive_skipped
    assert captured[0].chunks_failed == captured[0].chunks_attempted == 0
    assert captured[0].analyzed_files_unique == 0
    cached = load_ckpt(None, run_id_for(repo), "s8")
    assert cached.metrics.deepdive_skipped


@pytest.mark.parametrize("stage_name", ["s1.autoexclude", "s2", "s7", "s8"])
@pytest.mark.parametrize("error_name", ["AuthenticationError", "ProxyError"])
def test_halt_error_stops_scan_before_later_stages(
        tmp_path, monkeypatch, stage_name, error_name):
    from vvaharness.backends.harness import models

    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls = []
    _stub_scan_stages(monkeypatch, repo, calls)
    error_type = getattr(models, error_name)
    error = error_type("invalid credentials", status_code=401)

    def fail(*args, **kwargs):
        calls.append(stage_name)
        raise error

    modules = {"s1.autoexclude": scan.s1_autoexclude, "s2": scan.s2,
               "s7": scan.s7_dedup, "s8": scan.s8_chain}
    monkeypatch.setattr(modules[stage_name], "run", fail)
    monkeypatch.setattr(scan.s9_sarif, "run",
                        lambda *args, **kwargs: calls.append("s9"))
    args = _args(config_path, resume=False, stop_after="s9")
    args.auto_step1 = stage_name == "s1.autoexclude"
    with pytest.raises(error_type) as caught:
        scan.scan_repo(repo, "repo", None, args, cfg)
    assert caught.value is error
    expected = {
        "s1.autoexclude": ["s1.autoexclude"],
        "s2": ["s0", "s1", "s2"],
        "s7": ["s0", "s1", "s3", "s4", "s5", "s6", "s7"],
        "s8": ["s0", "s1", "s3", "s4", "s5", "s6", "s7", "s8"],
    }
    assert calls == expected[stage_name]
    if stage_name != "s1.autoexclude":
        assert load_ckpt(None, run_id_for(repo), stage_name) is None


def test_resume_after_s6_continues_at_s7(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)

    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=False, stop_after="s6"), cfg)

    run_id = run_id_for(repo)
    assert calls == ["s0", "s1", "s3", "s4", "s5", "s6"]
    assert load_ckpt(None, run_id, "s5") is not None
    assert load_ckpt(None, run_id, "s6") is not None
    assert load_ckpt(None, run_id, "s7") is None

    calls.clear()
    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=True, stop_after="s7"), cfg)

    assert calls == ["s7"]
    s7_checkpoint = load_ckpt(None, run_id, "s7")
    assert s7_checkpoint is not None
    # 6-tuple as of this change: the 6th member is the
    # post-s5 count (s5_out_count) the ledger balance check and the
    # redefined raw_findings_count need on a --resume.
    assert len(s7_checkpoint) == 6
    # The s7 checkpoint just saved for the first time: a resume hint names
    # this run and the flag that continues it.
    err = capsys.readouterr().err
    assert run_id in err
    assert "--resume" in err

    calls.clear()
    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=True, stop_after="s7"), cfg)

    assert calls == [], "the existing S7 row remains the authoritative fast path"


def test_resume_hint_shell_quotes_a_path_with_a_space(tmp_path, monkeypatch, capsys):
    """A repo or config path with a space must print a resume command that
    runs as pasted, not one a shell splits into extra, wrong arguments."""
    import shlex

    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "my repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)

    scan.scan_repo(
        repo, "repo", "app id",
        _args(config_path, resume=False, stop_after="s7"), cfg)

    err = capsys.readouterr().err
    hint = err.split("resume with: ", 1)[1].splitlines()[0]
    tokens = shlex.split(hint)
    assert tokens[:3] == ["vvaharness", "scan", "--repo"]
    assert tokens[3] == str(repo)
    assert tokens[-2:] == ["--application-id", "app id"]


def test_resume_after_s5_continues_at_s6(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)

    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=False, stop_after="s5"), cfg)

    run_id = run_id_for(repo)
    assert calls == ["s0", "s1", "s3", "s4", "s5"]
    assert load_ckpt(None, run_id, "s5") is not None
    assert load_ckpt(None, run_id, "s6") is None

    calls.clear()
    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=True, stop_after="s6"), cfg)

    assert calls == ["s6"]
    assert load_ckpt(None, run_id, "s6") is not None


def test_resume_across_a_config_switch_does_not_misattribute_a_cached_stage(
        tmp_path, monkeypatch):
    """A --resume under a DIFFERENT --config must report a cached
    stage's model/via as what its checkpoint was ACTUALLY produced under,
    never blended into the resume's own (possibly different) config."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg_a = config_mod.load(config_path)
    cfg_a._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)

    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=False, stop_after="s1"), cfg_a)
    assert calls == ["s0", "s1"]

    # A profile edit between invocations: s1's role (preprocess) now names a
    # different model/via than it did when s1 actually ran.
    cfg_b = config_mod.load(config_path)
    cfg_b._data["scan_progress"]["enabled"] = False
    cfg_b._data["models"]["preprocess"] = {"id": "gpt-5.5", "via": "openai"}

    calls.clear()
    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=True, stop_after="s1"), cfg_b)
    assert calls == [], "s1 must load from its checkpoint, not re-run under cfg_b"

    prov = stage_telemetry.CACHED_PROVENANCE.snapshot()["s1"]
    assert prov["model"] == "claude-sonnet-5-5"   # cfg_a's, never cfg_b's gpt-5.5
    assert prov["via"] == "deepagents"
    assert prov["config_sha256"] == hashlib.sha256(config_path.read_bytes()).hexdigest()


def test_successful_ingest_upload_is_checkpointed_and_resume_skips(
        tmp_path, monkeypatch):
    """A successful upload saves the "ingest" checkpoint (unregistered,
    this raised KeyError and crashed the scan after the artifacts were written)
    and a --resume must not re-send the same pair."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    cfg._data["output"]["ingest_url"] = "https://ingest.invalid/api"
    cfg._data["output"]["ingest_token"] = "token"
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)
    report = FinalReport(repo_root=str(repo), summary="s",
                         raw_findings_count=1, chains=[], findings=[])
    monkeypatch.setattr(scan.s8_chain, "run", lambda *args, **kwargs: report)
    monkeypatch.setattr(scan.s9_sarif, "run", lambda *args, **kwargs: None)
    uploads: list[int] = []
    monkeypatch.setattr(
        scan, "_upload_to_ingest",
        lambda *args, **kwargs: uploads.append(1) or True)

    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=False, stop_after="s9"), cfg)

    run_id = run_id_for(repo)
    assert uploads == [1]
    assert load_ckpt(None, run_id, "ingest") is True

    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=True, stop_after="s9"), cfg)

    assert uploads == [1], "resume must skip the already-checkpointed upload"


def test_legacy_4tuple_s7_resume_appends_degraded_reason(tmp_path, monkeypatch):
    """A legacy 4-tuple s7 row loses the S5 drop audit; the report
    must say so, APPENDED to (never replacing) any reason S8 already wrote.

    load_ckpt itself refuses a 4-tuple at HEAD (strict 5-tuple schema), so the
    seam faked here is exactly the contract scan.py's unpack defends against.

    S7's own checkpoint is only ever consulted when s4_resumed is True (the
    cascade), so s0..s4 must first be seeded and genuinely restored --
    not just stubbed cold -- or the legacy s7 fake below is never reached.
    """
    repo, cfg, config_path, run_id, calls = _seed_resume_cascade(
        tmp_path, monkeypatch, stop_after="s4")
    finding = _finding()
    report = FinalReport(repo_root=str(repo), summary="s", raw_findings_count=1,
                         chains=[], findings=[],
                         degraded_reason="chain call failed")
    monkeypatch.setattr(scan.s8_chain, "run", lambda *args, **kwargs: report)
    real_load = scan.load_ckpt

    def legacy_s7(ckpt_dir, run_id, step):
        if step == "s7":
            return ([finding], [], [finding], [])  # pre-branch 4-tuple
        return real_load(ckpt_dir, run_id, step)

    monkeypatch.setattr(scan, "load_ckpt", legacy_s7)

    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=True, stop_after="s8"), cfg)

    assert report.degraded_reason == (
        "chain call failed; s5 drop audit unavailable (legacy checkpoint)")
    # degraded_reason text is invisible downstream unless
    # `degraded` is also True -- the Markdown/SARIF renderers gate on the
    # flag, not the string (report.py's Scan Health section, typed_sarif.py's
    # toolExecutionNotifications).
    assert report.degraded is True
    assert report.degraded_reason in report.to_markdown()
    doc = build_sarif(report, None, None)
    notif_texts = [n["message"]["text"] for n in
                   doc["runs"][0]["invocations"][0].get(
                       "toolExecutionNotifications", [])]
    assert any(report.degraded_reason in t for t in notif_texts)


def test_s2_hard_failure_folds_into_degraded_reason(tmp_path, monkeypatch):
    """degraded_reason used to name only an s8-level failure. s2's own
    except-handler (scan.py) already logs the exception and continues with
    tm=None -- everything downstream is starved of a real threat model --
    but that never reached this field. Same "; "-append discipline as
    legacy_s7_note: appended, redacted, one clause per failed detection stage."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)

    def _boom(*_a, **_k):
        raise RuntimeError("boom")
    monkeypatch.setattr(scan.s2, "run", _boom)

    report = FinalReport(repo_root=str(repo), summary="s", raw_findings_count=1,
                         chains=[], findings=[])
    monkeypatch.setattr(scan.s8_chain, "run", lambda *args, **kwargs: report)

    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=False, stop_after="s8"), cfg)

    assert report.degraded_reason == "s2 failed: RuntimeError: boom"
    # A full s2 failure must also flip `degraded`, same as
    # legacy_s7_note above, or the reason text never reaches the rendered
    # Markdown/SARIF output.
    assert report.degraded is True
    assert report.degraded_reason in report.to_markdown()
    doc = build_sarif(report, None, None)
    notif_texts = [n["message"]["text"] for n in
                   doc["runs"][0]["invocations"][0].get(
                       "toolExecutionNotifications", [])]
    assert any(report.degraded_reason in t for t in notif_texts)


def test_resume_that_reruns_s2_reruns_every_downstream_stage_and_lists_the_new_threats(
    tmp_path, monkeypatch,
):
    """A failed s2 leaves no s2 row but s3 still checkpoints (built from tm=None). On --resume
    a fresh s2 must invalidate s3..s8 -- the cached manifest/findings/report were all built from
    the previous (empty) threat model, so reusing them silently drops every new threat from
    investigation while every artefact still claims full coverage."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)

    def _boom(*_a, **_k):
        raise RuntimeError("boom")
    monkeypatch.setattr(scan.s2, "run", _boom)
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=False, stop_after="s4"), cfg)
    run_id = run_id_for(repo)
    assert load_ckpt(None, run_id, "s2") is None
    assert load_ckpt(None, run_id, "s3") is not None

    tm = ThreatModel(threats=[
        Threat(id=tid, threat=f"threat {tid}", actor="remote_unauth", surface="s",
               surface_files=["app.py"], asset="x", impact="high", likelihood="likely")
        for tid in ("T1", "T2")])
    monkeypatch.setattr(scan.s2, "run",
                        lambda *args, **kwargs: calls.append("s2") or tm)
    report = FinalReport(repo_root=str(repo), summary="s", raw_findings_count=1,
                         chains=[], findings=[])
    captured: dict = {}
    monkeypatch.setattr(scan.s8_chain, "run",
                        lambda *args, **kwargs: captured.update(kwargs) or report)
    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s8"), cfg)

    # A rerun s2 must cascade: s3..s7 all re-run (s8 has no stub -- it's the s8_chain.run patch above)
    assert calls == ["s2", "s3", "s4", "s5", "s6", "s7"]
    assert report.threats_without_unit == ["T1", "T2"]
    assert captured["metrics"].s3_threats_without_unit == 2
    props = build_sarif(report, None, None)["runs"][0]["properties"]
    assert props["threatsTotal"] == 2
    assert props["threatsWithoutUnit"] == ["T1", "T2"]


def test_resume_that_fails_s2_still_cascades_s3_onward(tmp_path, monkeypatch):
    """s2_reran used to flip True only after s2.run() returned successfully, so
    an s2 that throws ON THE RESUME ITSELF (not the initial run) left s2_reran False and let
    s3..s8 reuse checkpoints built from the PREVIOUS threat model -- the same silent staleness
    the cascade exists to prevent, just reached via a crash instead of an empty result."""
    repo, cfg, config_path, run_id, calls = _seed_resume_cascade(tmp_path, monkeypatch)
    _delete_checkpoint(run_id, "s2")  # force s2 to attempt a re-run instead of restoring

    def _boom(*_a, **_k):
        raise RuntimeError("boom")
    monkeypatch.setattr(scan.s2, "run", _boom)

    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s7"), cfg)

    assert calls == ["s3", "s4", "s5", "s6", "s7"]


def test_legacy_5tuple_s7_resume_suppresses_the_ledger_warn(tmp_path, monkeypatch):
    """The finding-ledger balance check needs the 6th s7-checkpoint member
    (the post-s5 count) that a pre-package 5-tuple row never captured — this
    row DOES still carry the s5 drop audit (pre_dropped), so it must not get
    the 4-tuple's "s5 drop audit unavailable" note, only its own, narrower
    ledger-specific one, and the balance check itself must not run at all.

    S7's own checkpoint is only ever consulted when s4_resumed is True (the
     cascade), so s0..s4 must first be seeded and genuinely restored --
    not just stubbed cold -- or the legacy s7 fake below is never reached.
    """
    repo, cfg, config_path, run_id, calls = _seed_resume_cascade(
        tmp_path, monkeypatch, stop_after="s4")
    finding = _finding()
    report = FinalReport(repo_root=str(repo), summary="s", raw_findings_count=1,
                         chains=[], findings=[])
    monkeypatch.setattr(scan.s8_chain, "run", lambda *args, **kwargs: report)
    real_load = scan.load_ckpt

    def legacy_s7(ckpt_dir, run_id, step):
        if step == "s7":
            return ([], [finding], [], [finding], [])  # pre-6-tuple 5-tuple
        return real_load(ckpt_dir, run_id, step)

    monkeypatch.setattr(scan, "load_ckpt", legacy_s7)

    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=True, stop_after="s8"), cfg)

    assert report.degraded_reason == (
        "s5 post-enrich count unavailable for the finding "
        "ledger balance check (legacy checkpoint)")
    assert "s5 drop audit unavailable" not in report.degraded_reason


def test_resume_from_a_6tuple_s7_checkpoint_reuses_the_ledger_count(
        tmp_path, monkeypatch):
    """A fresh run's own 6-tuple s7 row carries the post-s5 count, so a
    --resume from it must redefine raw_findings_count from THAT number, not
    fall back to the s4-only snapshot, and must run the ledger check (which
    balances here, so no WARN and no degraded_reason note)."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)

    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=False, stop_after="s7"), cfg)
    run_id = run_id_for(repo)
    s7_checkpoint = load_ckpt(None, run_id, "s7")
    assert len(s7_checkpoint) == 6
    assert s7_checkpoint[-1] == 1     # one finding survived s5 in the stub

    captured = {}

    def fake_s8_run(canonical, ctx, cfg, *, dropped, raw_findings_count, metrics):
        captured["raw_findings_count"] = raw_findings_count
        return FinalReport(repo_root=str(repo), summary="s",
                          raw_findings_count=raw_findings_count,
                          chains=[], findings=[])
    monkeypatch.setattr(scan.s8_chain, "run", fake_s8_run)

    calls.clear()
    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=True, stop_after="s8"), cfg)

    assert calls == []   # the 6-tuple row is reused wholesale, s5/s6/s7 skip
    assert captured["raw_findings_count"] == 1


def test_raw_findings_count_includes_detector_rows_added_at_s5(
        tmp_path, monkeypatch):
    """REVISED semantics: raw_findings_count used to snapshot the finding
    count BEFORE s5 appended detector rows, so a run whose s4 pass found
    nothing but whose deterministic detector pass minted findings printed a
    nonsensical "Raw findings: 0" beside real true positives. It is now
    taken AFTER s5 — everything that actually entered
    verification, which is what the report's own "pre-verification" label
    already claimed."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)
    # s4 finds nothing on its own; s5's deterministic detector pass mints one.
    minted = _finding()
    monkeypatch.setattr(
        scan.s4_deepdive, "run",
        lambda *a, **kw: calls.append("s4") or ([], {}))
    monkeypatch.setattr(
        scan.s5, "run",
        lambda *a, **kw: calls.append("s5") or ([minted], []))
    monkeypatch.setattr(
        scan.s6_verify, "run",
        lambda *a, **kw: calls.append("s6") or ([minted], []))
    monkeypatch.setattr(
        scan.s7_dedup, "run",
        lambda *a, **kw: calls.append("s7") or ([minted], []))
    captured = {}

    def fake_s8_run(canonical, ctx, cfg, *, dropped, raw_findings_count, metrics):
        captured["raw_findings_count"] = raw_findings_count
        return FinalReport(repo_root=str(repo), summary="s",
                          raw_findings_count=raw_findings_count,
                          chains=[], findings=[])
    monkeypatch.setattr(scan.s8_chain, "run", fake_s8_run)

    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=False, stop_after="s8"), cfg)

    assert calls == ["s0", "s1", "s3", "s4", "s5", "s6", "s7"]
    assert captured["raw_findings_count"] == 1


def test_ledger_imbalance_none_when_balanced():
    from vvaharness.models import DroppedFinding

    verified = [_finding()]
    dropped = [DroppedFinding(file="app.py", line=2, vuln_class="other",
                              title="t", chunk_id="chunk-02",
                              reason="FALSE_POSITIVE")]
    assert scan._ledger_imbalance(2, verified, dropped) is None


def test_ledger_imbalance_subtracts_marked_repeat_clones():
    """REVISED: a confirmed repeat site clones its parent and now carries the
    typed `is_repeat_clone` marker (`s6/outcomes.py:apply_outcome`), so the
    check subtracts it back out and stays a real EQUALITY rather than a
    floor that clone growth could hide a same-sized loss behind (see the
    next test)."""
    verified = [_finding(), _finding(line_start=99, is_repeat_clone=True)]
    assert scan._ledger_imbalance(1, verified, []) is None


def test_ledger_imbalance_detects_loss_masked_by_repeat_clone_growth():
    """The exact defect a floor-based check could not see: two findings are
    silently lost to a routing bug, but two OTHER findings each confirm one
    repeat clone, so the raw `len(verified)` still equals `s5_out_count` —
    a floor check (accounted >= s5_out_count) reads this as balanced. The
    equality check, with clones subtracted back out, still catches it."""
    verified = ([_finding(line_start=n) for n in range(1, 9)]        # 8 real primaries
                + [_finding(line_start=100, is_repeat_clone=True),
                  _finding(line_start=101, is_repeat_clone=True)])   # 2 clones
    msg = scan._ledger_imbalance(10, verified, [])
    assert msg is not None
    assert "2 missing" in msg


def test_ledger_imbalance_excludes_discovered_and_reverify_refuted_from_both_sides():
    from vvaharness.models import DroppedFinding

    verified = [_finding(), _finding(origin="s6_discovered", line_start=5)]
    dropped = [DroppedFinding(file="app.py", line=6, vuln_class="other",
                              title="t", chunk_id="chunk-01+s6",
                              reason="FALSE_POSITIVE")]
    # 1 real primary entered verification; the discovered/re-verify-refuted
    # pair never did, on either side of the check.
    assert scan._ledger_imbalance(1, verified, dropped) is None


def test_ledger_imbalance_detects_real_loss():
    """The actual defect this check exists to catch: fewer findings land in
    verified/dropped than ever entered verification — genuine, silent loss."""
    msg = scan._ledger_imbalance(3, [_finding()], [])
    assert msg is not None
    assert "2 missing" in msg


def _seed_resume_cascade(tmp_path, monkeypatch, *, stop_after="s7"):
    """Shared setup for the resume-cascade tests below: a stubbed full run to `stop_after`,
    returning (repo, cfg, config_path, run_id, calls) so the caller can delete a checkpoint
    row and resume. _stub_scan_stages's default s2 is already non-empty, so its checkpoint
    actually saves and a plain resume doesn't itself cascade -- which would mask what each
    test below is actually isolating."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=False, stop_after=stop_after), cfg)
    run_id = run_id_for(repo)
    return repo, cfg, config_path, run_id, calls


def _delete_checkpoint(run_id: str, step: str) -> None:
    con = store.connect()
    with con:
        con.execute("DELETE FROM checkpoints WHERE run_id=? AND step=?", (run_id, step))
    con.close()


def test_resume_that_reruns_s3_reruns_s4_onward(tmp_path, monkeypatch):
    """s3 mints a new unit on resume, but a cached s4 never investigates it. Deleting only the
    s3 row must force s4..s7 to re-run too, not just s3 alone."""
    repo, cfg, config_path, run_id, calls = _seed_resume_cascade(tmp_path, monkeypatch)
    _delete_checkpoint(run_id, "s3")

    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s7"), cfg)

    assert calls == ["s3", "s4", "s5", "s6", "s7"]


def test_resume_that_reruns_s4_reruns_s7_even_from_its_own_cache(tmp_path, monkeypatch):
    """s7's own checkpoint short-circuits s5+s6+s7 unconditionally -- deleting only s4 must
    still force s5/s6/s7 to re-run, not be masked by a cached s7 bundle."""
    repo, cfg, config_path, run_id, calls = _seed_resume_cascade(tmp_path, monkeypatch)
    _delete_checkpoint(run_id, "s4")

    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s7"), cfg)

    assert calls == ["s4", "s5", "s6", "s7"]


def test_resume_does_not_reuse_an_s4_checkpoint_with_an_unresolved_unit_failure(
        tmp_path, monkeypatch, capsys):
    """A halted/error/uninvestigated/failed unit outcome must force s4 (and everything downstream) to rerun on --resume, not silently republish an empty/degraded result with no warning."""
    from vvaharness.orchestrator.checkpoints import save_ckpt

    repo, cfg, config_path, run_id, calls = _seed_resume_cascade(tmp_path, monkeypatch)
    # Simulate a credential expiring mid-s4: lands as a halted unit, same as a real auth/transport halt.
    save_ckpt(None, run_id, "s4", {"findings": [], "outcomes": {"chunk-01": "halted"}})

    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s7"), cfg)

    assert calls == ["s4", "s5", "s6", "s7"]
    assert "unresolved unit failure" in capsys.readouterr().err


def test_resume_that_reruns_s7_reruns_s8(tmp_path, monkeypatch):
    """A rerun s7 produces new canonical findings a cached s8 report would never see. s5/s6 stay
    cached here -- deleting only the s7 row doesn't touch their own (s4_resumed / s5_resumed)
    gates -- only s7 itself and s8, which depends on it, must re-run."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    # _stub_scan_stages's default s2 is already non-empty, so its checkpoint actually saves
    # and this resume doesn't itself cascade s3 onward -- masking the s7-only isolation here.
    _stub_scan_stages(monkeypatch, repo, calls)
    monkeypatch.setattr(scan, "build_graph", lambda *args, **kwargs: None)
    monkeypatch.setattr(scan, "_head_sha", lambda *args: None)
    report = FinalReport(repo_root=str(repo), summary="s", chains=[], findings=[])
    monkeypatch.setattr(
        scan.s8_chain, "run",
        lambda *args, **kwargs: calls.append("s8") or report)

    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=False, stop_after="s8"), cfg)
    run_id = run_id_for(repo)
    _delete_checkpoint(run_id, "s7")

    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s8"), cfg)

    assert calls == ["s7", "s8"]


def test_resume_with_a_cached_s2_never_invalidates_downstream(tmp_path, monkeypatch):
    """When s2 produced a real (non-empty) threat model and checkpointed it, a resume must
    restore it rather than treat it as "re-ran" -- two consecutive resumes must keep reusing
    s3..s7, or every resume cascades the whole pipeline even when nothing upstream changed."""
    repo, cfg, config_path, run_id, calls = _seed_resume_cascade(tmp_path, monkeypatch)

    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s7"), cfg)
    assert calls == []

    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s7"), cfg)
    assert calls == []


def test_resume_with_an_empty_s2_cascades_every_time(tmp_path, monkeypatch):
    """An empty threat model is deliberately never checkpointed (an empty row would otherwise
    pin --resume forever), so s2 re-runs on every resume -- and that must cascade s3..s7 every
    time, not just once. This is the exact gap reported: on a repo whose threat model
    legitimately comes back empty, a stale resume must never let later stages go stale."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls, empty_s2=True)  # opt into the empty default
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=False, stop_after="s7"), cfg)

    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s7"), cfg)
    assert calls == ["s3", "s4", "s5", "s6", "s7"]

    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s7"), cfg)
    assert calls == ["s3", "s4", "s5", "s6", "s7"]


def test_resume_does_not_trust_s6_without_s5(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)

    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=False, stop_after="s6"), cfg)
    run_id = run_id_for(repo)
    con = store.connect()
    with con:
        con.execute(
            "DELETE FROM checkpoints WHERE run_id=? AND step='s5'", (run_id,))
    con.close()

    calls.clear()
    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=True, stop_after="s6"), cfg)

    assert calls == ["s5", "s6"]

def test_resume_refuses_checkpoints_written_for_a_different_head(tmp_path,
                                                                monkeypatch,
                                                                capsys):
    """run_id is a pure function of the resolved PATH, and the batch staging
    layer legitimately re-clones a DIFFERENT ref into the SAME dest. Without a
    provenance binding, --resume republished the previous tree's findings under
    the new repository's name. HEAD is recorded at scan start and a mismatch
    discards the rows instead of mixing two trees."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)

    # Stand in for git: the first scan's tree is at HEAD "aaa…".
    heads = ["a" * 40]
    monkeypatch.setattr(scan, "_head_sha", lambda _repo: heads[-1])

    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=False, stop_after="s6"), cfg)
    run_id = run_id_for(repo)
    assert calls == ["s0", "s1", "s3", "s4", "s5", "s6"]
    assert load_ckpt(None, run_id, "s6") is not None

    # A different repository is now staged at the same path.
    heads.append("b" * 40)
    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s6"), cfg)

    assert calls == ["s0", "s1", "s3", "s4", "s5", "s6"], \
        "the other tree's rows must not be reused"
    err = capsys.readouterr().err
    assert "the target at this path changed" in err
    # And the fresh run rebound the identity, so a same-tree resume still works.
    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s6"), cfg)
    assert calls == []


def test_resume_is_unaffected_on_a_non_git_target(tmp_path, monkeypatch):
    """The binding is git-HEAD based, so a plain directory (no HEAD to record)
    resumes exactly as before rather than being refused."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)
    monkeypatch.setattr(scan, "_head_sha", lambda _repo: None)

    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=False, stop_after="s6"), cfg)
    run_id = run_id_for(repo)
    from vvaharness.orchestrator.checkpoints import REPO_IDENTITY_STEP
    assert load_ckpt(None, run_id, REPO_IDENTITY_STEP) is None
    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s6"), cfg)
    assert calls == []


def test_resume_revets_a_stale_unvetted_autoexclude_overlay(tmp_path,
                                                             monkeypatch,
                                                             capsys):
    """REGRESSION: --resume used to reuse a previously-written auto-step1
    overlay file (checkpoints/<run_id>/step1.yaml) exactly as-is, never
    running it back through s1_autoexclude's vetoes. An overlay written by an
    older build (or one that predates a veto added since) would therefore
    keep re-applying an unsafe exclusion forever. This pins that resume now
    re-vets the stored file via s1_autoexclude.vet_overlay/vet_config_dedup
    and rewrites it when anything gets dropped."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)

    # Stand in for an overlay written by an OLDER build, before this veto
    # existed: a bare language-wide extension and a config_dedup flag flip
    # that today's s1_autoexclude.run() would refuse outright.
    def _write_unvetted_overlay(_repo, _cfg, *, out_path):
        Path(out_path).write_text(
            "exclude_dirs: []\n"
            "exclude_exts:\n  - .pug\n"
            "exclude_globs: []\n"
            "config_dedup:\n  promote_on_secret_hit: false\n",
            encoding="utf-8")
        return Path(out_path)

    monkeypatch.setattr(scan.s1_autoexclude, "run", _write_unvetted_overlay)

    args = _args(config_path, resume=False, stop_after="s6")
    args.auto_step1 = True
    scan.scan_repo(repo, "repo", None, args, cfg)

    state_dir = store.state_root()
    run_id = run_id_for(repo)
    auto_path = state_dir / "checkpoints" / run_id / "step1.yaml"
    written = config_mod.yaml.safe_load(auto_path.read_text(encoding="utf-8"))
    assert written["exclude_exts"] == [".pug"]                   # unvetted on write
    assert written["config_dedup"] == {"promote_on_secret_hit": False}

    calls.clear()
    capsys.readouterr()
    args2 = _args(config_path, resume=True, stop_after="s7")
    args2.auto_step1 = True
    scan.scan_repo(repo, "repo", None, args2, cfg)

    err = capsys.readouterr().err
    assert "re-vetted stored overlay" in err

    revetted = config_mod.yaml.safe_load(auto_path.read_text(encoding="utf-8"))
    assert revetted["exclude_exts"] == []                        # vetoed
    assert "config_dedup" not in revetted                        # flag refused


def test_missing_ingest_ca_bundle_skips_the_upload_instead_of_disabling_tls(
        tmp_path, monkeypatch, capsys):
    """`ingest_verify: /path/to/ca.pem` asks for STRICTER-than-default
    verification. A path that does not resolve used to degrade to verify=False,
    so the bearer token plus the whole findings report went out over an
    unverified channel. It must fail CLOSED — `ingest_verify: false` stays the
    only way to consent to that."""
    md = tmp_path / "r.md"
    md.write_text("# report\n", encoding="utf-8")
    sarif = tmp_path / "r.sarif"
    sarif.write_text("{}\n", encoding="utf-8")
    cfg = SimpleNamespace(output=SimpleNamespace(
        ingest_url="https://ingest.invalid/api", ingest_token="tok",
        ingest_verify=str(tmp_path / "absent-ca.pem")))

    def _never(*a, **k):                       # the POST must not happen
        raise AssertionError("upload attempted without TLS verification")

    monkeypatch.setattr(scan.httpx, "Client", _never)

    assert scan._upload_to_ingest(
        md, sarif, repository_name="repo", application_id=None,
        cfg=cfg, cfg_dir=tmp_path) is False
    err = capsys.readouterr().err
    assert "ingest CA bundle not found; skipping upload" in err
    assert "ingest_verify to a readable bundle" in err


def test_verified_counts_partition_verified_by_provenance():
    """Counts (TRUE_POSITIVE, verifier-discovered, repeat clone, kept without a
    verdict) off the typed fields the ledger check reads; the last is an
    EV-rescued row (verdict None/FALSE_POSITIVE), in the report but not a TP."""
    verified = [_finding(verdict="TRUE_POSITIVE"),
                _finding(line_start=5, origin="s6_discovered", verdict="TRUE_POSITIVE"),
                _finding(line_start=9, is_repeat_clone=True, verdict="TRUE_POSITIVE"),
                _finding(line_start=12)]
    assert scan._verified_counts(verified) == (3, 1, 1, 1)


def test_metrics_build_receives_verified_counts(tmp_path, monkeypatch):
    """The three verified-count ScanMetrics fields are filled on the one production
    build() call every route reaches, beside true_positive_count."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls)
    a, b = _finding(), _finding(line_start=2)
    verified = [a.model_copy(update={"verdict": "TRUE_POSITIVE"}),
                b,                                         # EV-rescued shape: no verdict
                _finding(line_start=5, origin="s6_discovered", verdict="TRUE_POSITIVE"),
                _finding(line_start=9, is_repeat_clone=True, verdict="TRUE_POSITIVE")]
    # Ledger: (4 verified − 1 discovered − 1 clone) + 0 dropped == 2 entered; balanced
    monkeypatch.setattr(scan.s5, "run", lambda *a_, **kw: ([a, b], []))
    monkeypatch.setattr(scan.s6_verify, "run", lambda *a_, **kw: (verified, []))
    monkeypatch.setattr(scan.s7_dedup, "run", lambda *a_, **kw: (list(verified), []))
    captured = {}

    def fake_s8_run(canonical, ctx, cfg, *, dropped, raw_findings_count, metrics):
        captured["metrics"] = metrics
        return FinalReport(repo_root=str(repo), summary="s",
                          raw_findings_count=raw_findings_count,
                          chains=[], findings=[], metrics=metrics)
    monkeypatch.setattr(scan.s8_chain, "run", fake_s8_run)

    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=False, stop_after="s8"), cfg)

    m = captured["metrics"]
    assert m.true_positive_count == 3
    assert m.discovered_true_positive_count == 1
    assert m.repeat_clone_true_positive_count == 1
    assert m.ev_rescued_count == 1


def test_a_hollow_s2_after_its_retry_stops_the_scan_before_s3(tmp_path, monkeypatch):
    """Primary-empty plus retry-empty is terminal: no threat-dependent stage may run after it."""
    from vvaharness.util.counters import COUNTERS
    from vvaharness.util.exceptions import S2HollowAfterRetry

    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls = []
    _stub_scan_stages(monkeypatch, repo, calls)

    def hollow(*args, **kwargs):
        calls.append("s2")
        raise S2HollowAfterRetry("no_validated_surface")

    monkeypatch.setattr(scan.s2, "run", hollow)
    monkeypatch.setattr(scan.s9_sarif, "run",
                        lambda *args, **kwargs: calls.append("s9"))
    COUNTERS.reset_all()
    outcome = scan.scan_repo(repo, "repo", None,
                             _args(config_path, resume=False, stop_after="s9"), cfg)

    assert outcome.exit_code == 1, "a scan with no usable threat model must not report success"
    assert outcome.report_path is None and outcome.finding_count == 0
    assert calls == ["s0", "s1", "s2"], f"a stage ran after the hollow s2: {calls}"
    assert COUNTERS.get("s2_degraded") >= 1


def test_a_hollow_s2_writes_no_s2_checkpoint_to_poison_a_resume(tmp_path, monkeypatch):
    """A saved empty s2 would pin --resume forever, so the terminal path must leave none."""
    from vvaharness.util.exceptions import S2HollowAfterRetry

    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    calls = []
    _stub_scan_stages(monkeypatch, repo, calls)
    monkeypatch.setattr(scan.s2, "run",
                        lambda *a, **k: (_ for _ in ()).throw(
                            S2HollowAfterRetry("no_threats")))
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=False, stop_after="s9"), cfg)

    assert load_ckpt(None, run_id_for(repo), "s2") is None


@pytest.mark.skip(
    reason="needs an s6 harness this suite does not have: _stub_scan_stages takes no "
           "stub_s6 kwarg, and s6_verify exposes no _deepagents dispatch seam to stub")
def test_per_finding_cache_respects_the_s5_gate_with_the_real_verifier(
        tmp_path, monkeypatch):
    """The existing canary stubs ``s6_verify.run`` wholesale, so it is blind
    to a per-finding cache. This sibling drives the REAL ``run()``:

    (a) the fresh pass writes one verdict row (one model dispatch);
    (b) a resume with the s6 stage row deleted but s5 intact re-runs S6 and
        serves the verdict from the row — zero new dispatches;
    (c) with s5 deleted too, the read gate closes and S6 re-dispatches.
    """
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["step2"]["enabled"] = False
    cfg._data["scan_progress"]["enabled"] = False
    calls: list[str] = []
    _stub_scan_stages(monkeypatch, repo, calls, stub_s6=False)

    dispatches: list[str] = []

    def fake_dispatch(user, *, tag="", **kw):
        dispatches.append(tag)
        return ("VERDICT: TRUE_POSITIVE (confidence: 9/10) — ok\n"
                "CVSS: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\n")
    monkeypatch.setattr(
        scan.s6_verify._deepagents, "dispatch_agentic", fake_dispatch)

    def _scan(*, resume: bool) -> None:
        scan.scan_repo(repo, "repo", None,
                       _args(config_path, resume=resume, stop_after="s6"), cfg)

    def _delete(*steps: str) -> None:
        con = store.connect()
        with con:
            for step in steps:
                con.execute("DELETE FROM checkpoints WHERE run_id=? AND step=?",
                            (run_id, step))
        con.close()

    run_id = run_id_for(repo)
    _scan(resume=False)
    assert dispatches == ["s6 verify#0"]

    _delete("s6")
    _scan(resume=True)
    assert dispatches == ["s6 verify#0"], "s5 intact — the row must be served"
    checkpoint = load_ckpt(None, run_id, "s6")
    assert len(checkpoint["verified"]) == 1
    assert checkpoint["verified"][0].verdict == "TRUE_POSITIVE"

    _delete("s5", "s6")
    _scan(resume=True)
    assert dispatches == ["s6 verify#0"] * 2, (
        "s5 re-ran — the per-finding rows must not be trusted")


# ── instance-keyed state ──────────────────────────────────────────────────────

#: A pre-v4 database's keyed tables, verbatim from the shipped v3 schema.
_V3_SHAPE = """
CREATE TABLE runs (
  run_id     TEXT PRIMARY KEY,
  repo_root  TEXT NOT NULL,
  repo_name  TEXT,
  app_id     TEXT,
  started_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE checkpoints (
  run_id     TEXT    NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  step       TEXT    NOT NULL,
  payload    BLOB    NOT NULL,
  size       INTEGER NOT NULL CHECK (size <= 104857600),
  created_at TEXT    NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (run_id, step)
);
"""


def _instance_state(tmp_path, monkeypatch) -> None:
    """Private state dir + a process with no instance begun (the legacy default)."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    monkeypatch.setattr(store, "_CURRENT_INSTANCE", None)


def test_two_instances_of_one_run_do_not_overwrite_each_other(tmp_path, monkeypatch):
    """Regression guard, twice over: save_ckpt has no instance_id keyword there
    (TypeError), and checkpoints' PK is (run_id, step), so the second INSERT OR REPLACE
    would clobber the first even if it did."""
    _instance_state(tmp_path, monkeypatch)
    rid = "run-a"
    # Minted-shaped ids throughout: the store only validates ids it READS (a container
    # can poison those), but a fixture must not read as evidence that any id is supported.
    a, b, c = "1a" * 16, "1b" * 16, "1c" * 16
    ck.save_ckpt(None, rid, "s9", "/a/report.sarif", quiet=True, instance_id=a)
    ck.save_ckpt(None, rid, "s9", "/b/report.sarif", quiet=True, instance_id=b)

    assert ck.load_ckpt(None, rid, "s9", quiet=True, instance_id=a) == "/a/report.sarif"
    assert ck.load_ckpt(None, rid, "s9", quiet=True, instance_id=b) == "/b/report.sarif"
    assert ck.load_ckpt(None, rid, "s9", quiet=True, instance_id=c) is None


def test_resume_adopts_the_latest_completed_instance(tmp_path, monkeypatch):
    _instance_state(tmp_path, monkeypatch)
    rid = "run-b"
    old = store.begin_instance(rid)
    ck.save_ckpt(None, rid, "s9", "/old.sarif", quiet=True)
    store.finish_instance(rid, old)
    new = store.begin_instance(rid)
    ck.save_ckpt(None, rid, "s9", "/new.sarif", quiet=True)
    store.finish_instance(rid, new)
    assert old != new

    assert store.latest_instance_with_step(rid, "s9") == new
    monkeypatch.setattr(store, "_CURRENT_INSTANCE", None)
    assert store.begin_instance(rid, resume=True) == new
    assert ck.load_ckpt(None, rid, "s9", quiet=True) == "/new.sarif"
    # A fresh scan of the same target never lands on either instance.
    assert store.begin_instance(rid) not in {old, new}


def test_legacy_rows_survive_the_rebuild_and_still_resume(tmp_path, monkeypatch):
    """Regression guard: _SCHEMA_VERSION is 3, so nothing rebuilds and
    ``checkpoints`` has no instance_id column for the assertion to read."""
    _instance_state(tmp_path, monkeypatch)
    blob = b'"/legacy.sarif"'
    con = sqlite3.connect(store.db_path())
    con.executescript(_V3_SHAPE)
    con.executescript(store._DDL_V3)          # v3's ev tables, pre-instance shape
    con.execute("INSERT INTO runs(run_id, repo_root) VALUES ('run-c', '/r')")
    con.execute("INSERT INTO checkpoints(run_id, step, payload, size) "
                "VALUES ('run-c', 's9', ?, ?)", (blob, len(blob)))
    con.execute("INSERT INTO ev_replays(run_id, finding_key, payload, size) "
                "VALUES ('run-c', 'k1', ?, ?)", (b"{}", 2))
    con.execute("PRAGMA user_version = 3")
    con.commit()
    con.close()

    c = store.connect()
    try:
        assert c.execute("PRAGMA user_version").fetchone()[0] == store._SCHEMA_VERSION
        assert c.execute("SELECT instance_id FROM checkpoints WHERE run_id='run-c'"
                         ).fetchone()[0] == store.LEGACY_INSTANCE_ID
        assert c.execute("SELECT instance_id FROM ev_replays WHERE run_id='run-c'"
                         ).fetchone()[0] == store.LEGACY_INSTANCE_ID
        assert "instance_id" in {r[1] for r in c.execute("PRAGMA table_info(ev_probes)")}
        assert c.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' "
                         "AND name='run_instances'").fetchone()[0] == 1
    finally:
        c.close()

    # No instance begun: the default read still finds the migrated row.
    assert ck.load_ckpt(None, "run-c", "s9", quiet=True) == "/legacy.sarif"
    assert store.latest_instance_with_step("run-c", "s9") == store.LEGACY_INSTANCE_ID


def test_reset_run_only_clears_the_current_instance(tmp_path, monkeypatch):
    """Regression guard: reset_run deletes every checkpoint row for the run_id,
    so a concurrent scan of the same path loses state it is still using."""
    _instance_state(tmp_path, monkeypatch)
    rid = "run-d"
    other = "1d" * 16
    ck.save_ckpt(None, rid, "s9", "/keep.sarif", quiet=True, instance_id=other)
    mine = store.begin_instance(rid)
    ck.save_ckpt(None, rid, "s9", "/mine.sarif", quiet=True)

    assert store.reset_run(rid) == 1
    assert ck.load_ckpt(None, rid, "s9", quiet=True, instance_id=mine) is None
    assert ck.load_ckpt(None, rid, "s9", quiet=True,
                        instance_id=other) == "/keep.sarif"


def test_ev_replays_are_instance_scoped_and_ev_replay_reads_the_newest(tmp_path,
                                                                      monkeypatch):
    _instance_state(tmp_path, monkeypatch)
    rid = "run-e"
    # Minted-shaped ids: an unqualified read resolves the instance out of the DB, and
    # store refuses any id it could not have minted itself (see _validated_instance_id).
    old, new = "0a" * 16, "0b" * 16
    store.save_replays(rid, [("k-old", b"{}")], instance_id=old)
    store.save_replays(rid, [("k-new", b"{}")], instance_id=new)

    assert {k for k, _ in store.load_replays(rid, instance_id=old)} == {"k-old"}
    # `ev-replay` is a separate invocation with no instance: newest wins, never a mix.
    assert {k for k, _ in store.load_replays(rid)} == {"k-new"}


def test_resume_picks_up_the_crashed_instance_not_the_older_completed_one(tmp_path,
                                                                         monkeypatch):
    """Regression guard: the ORDER BY led with ``status = 'completed'``, and only the success
    path marks an instance finished — so after a crash, --resume adopted the PREVIOUS
    completed run, re-emitted its old report under a fresh timestamp and abandoned the
    crashed run's work. The per-run_id flock makes "still-running sibling" (the case that
    ordering was written for) impossible, so a running row can only be a crash.
    """
    _instance_state(tmp_path, monkeypatch)
    rid = "run-crash"
    done = store.begin_instance(rid)
    ck.save_ckpt(None, rid, "s9", "/old.sarif", quiet=True)
    store.finish_instance(rid, done)
    # A later scan that died at s3: registered, holding checkpoints, never finished.
    crashed = store.begin_instance(rid)
    ck.save_ckpt(None, rid, "s3", TaskManifest(units=[]),
                 quiet=True)

    assert store.latest_instance_with_step(rid) == crashed
    monkeypatch.setattr(store, "_CURRENT_INSTANCE", None)
    assert store.begin_instance(rid, resume=True) == crashed
    # The completed run's rows are still there — resuming the crash must not destroy them.
    assert ck.load_ckpt(None, rid, "s9", quiet=True, instance_id=done) == "/old.sarif"


def test_reset_run_can_purge_every_other_instance_of_the_run(tmp_path, monkeypatch):
    """What a FRESH scan needs: its own instance was minted empty, so the rows a later
    --resume could wrongly adopt are the prior instances'. Regression guard: reset_run could
    only delete the current (empty) instance, making the fresh-scan purge a no-op."""
    _instance_state(tmp_path, monkeypatch)
    rid = "run-purge"
    ck.save_ckpt(None, rid, "s9", "/prior.sarif", quiet=True, instance_id="ab" * 16)
    mine = store.begin_instance(rid)
    ck.save_ckpt(None, rid, "s1", ContextPackage(repo_root="/r", language="python"),
                 quiet=True)

    assert store.reset_run(rid, other_instances=True) == 1
    assert ck.load_ckpt(None, rid, "s9", quiet=True, instance_id="ab" * 16) is None
    assert ck.load_ckpt(None, rid, "s1", quiet=True, instance_id=mine) is not None


@pytest.mark.parametrize("finish_the_drop", [False, True])
def test_an_interrupted_v4_rebuild_still_opens(tmp_path, monkeypatch, finish_the_drop):
    """Regression guard: the rebuild's first statement was a bare ``CREATE TABLE
    checkpoints_v4``, so a migration interrupted after the scratch table existed left
    every later open failing on the duplicate table — the DB was unopenable forever.

    Both interruption points: scratch beside the original, and scratch alone with the
    original already dropped.
    """
    _instance_state(tmp_path, monkeypatch)
    blob = b'"/legacy.sarif"'
    con = sqlite3.connect(store.db_path())
    con.executescript(_V3_SHAPE)
    con.executescript(store._DDL_V3)
    con.execute("INSERT INTO runs(run_id, repo_root) VALUES ('run-i', '/r')")
    con.execute("INSERT INTO checkpoints(run_id, step, payload, size) "
                "VALUES ('run-i', 's9', ?, ?)", (blob, len(blob)))
    # Replay the rebuild and stop partway, exactly as a Ctrl-C between statements would.
    con.executescript("""
      CREATE TABLE checkpoints_v4 (
        run_id      TEXT    NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        instance_id TEXT    NOT NULL DEFAULT 'legacy',
        step        TEXT    NOT NULL,
        payload     BLOB    NOT NULL,
        size        INTEGER NOT NULL CHECK (size <= 104857600),
        created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
        PRIMARY KEY (run_id, instance_id, step)
      );
      INSERT INTO checkpoints_v4(run_id, instance_id, step, payload, size, created_at)
        SELECT run_id, 'legacy', step, payload, size, created_at FROM checkpoints;
    """)
    if finish_the_drop:
        con.execute("DROP TABLE checkpoints")
    con.execute("PRAGMA user_version = 3")
    con.commit()
    con.close()

    c = store.connect()
    try:
        assert c.execute("PRAGMA user_version").fetchone()[0] == store._SCHEMA_VERSION
        assert c.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' "
                         "AND name='checkpoints_v4'").fetchone()[0] == 0
    finally:
        c.close()
    assert ck.load_ckpt(None, "run-i", "s9", quiet=True) == "/legacy.sarif"


def _scan_instance_with_a_remediate_row(repo) -> tuple[str, str, str]:
    """An in-scan S10's state: one instance holding s9 plus one ``remediate_*`` row."""
    rid = run_id_for(repo)
    inst = store.begin_instance(rid)
    key = ck.step_key_for(ck.REMEDIATE_PREFIX, engine_id="rem", engine_version="1",
                          case_id="finding-1")
    ck.save_ckpt(None, rid, "s9", "/report.sarif", quiet=True)
    ck.save_ckpt(None, rid, key, {"verdict": "fixed"}, quiet=True)
    store.finish_instance(rid, inst)
    return rid, inst, key


def test_standalone_remediate_adopts_the_scan_instance(tmp_path, monkeypatch):
    """Regression guard: prepare_layout left the process on LEGACY_INSTANCE_ID, so
    `remediate --resume` after `scan --remediate` saw none of the rows the scan wrote and
    re-ran the agent on every finding at full model spend."""
    from vvaharness.remediation_agent.discovery import prepare_layout

    _instance_state(tmp_path, monkeypatch)
    repo = tmp_path / "repo"
    repo.mkdir()
    rid, inst, key = _scan_instance_with_a_remediate_row(repo)

    # A separate invocation: no instance of its own.
    monkeypatch.setattr(store, "_CURRENT_INSTANCE", None)
    assert ck.load_ckpt(None, rid, key, quiet=True) is None, "legacy bucket is empty"

    layout = prepare_layout(repo)

    assert layout.run_id == rid
    assert store.current_instance_id() == inst
    assert ck.load_ckpt(None, rid, key, quiet=True) == {"verdict": "fixed"}
    # …and the prune now reaps the instance the rows are actually in.
    assert ck.prune_stale_steps(rid, ck.REMEDIATE_PREFIX, []) == [key]


def test_standalone_validate_adopts_the_scan_instance(tmp_path, monkeypatch):
    """Same defect on the validate entry point, where run_validation read
    and pruned `legacy` while the in-scan S11 rows sat under the scan's instance."""
    from types import SimpleNamespace

    from vvaharness.validation import cli as vcli

    _instance_state(tmp_path, monkeypatch)
    repo = tmp_path / "repo"
    repo.mkdir()
    rid, inst, _key = _scan_instance_with_a_remediate_row(repo)
    monkeypatch.setattr(store, "_CURRENT_INSTANCE", None)

    seen: list[str] = []
    monkeypatch.setattr(vcli, "_apply_model_env", lambda _p: (0, {}))
    monkeypatch.setattr(vcli, "load_config", lambda **_kw: SimpleNamespace(max_findings=1))
    monkeypatch.setattr(
        vcli, "run_validation",
        lambda **_kw: seen.append(store.current_instance_id()) or SimpleNamespace(
            exit_code=0))

    assert vcli._dispatch(["--repo", str(repo)]) == 0
    assert seen == [inst], "validation must read the instance the checkpoints are in"
    assert store.latest_instance_with_step(rid, "s9") == inst


def test_an_in_scan_stage_keeps_the_scan_instance(tmp_path, monkeypatch):
    """Adoption must be a no-op when the process already began an instance: in-scan S10/S11
    run inside the scan's, and re-pointing them at an older one would split the run."""
    _instance_state(tmp_path, monkeypatch)
    repo = tmp_path / "repo"
    repo.mkdir()
    rid, older, _key = _scan_instance_with_a_remediate_row(repo)
    mine = store.begin_instance(rid)
    assert mine != older

    assert ck.adopt_run_instance(rid) == mine
    assert store.current_instance_id() == mine


def test_a_state_dir_with_no_instanced_rows_stays_on_legacy(tmp_path, monkeypatch):
    """A pre-v4 (or empty) state dir has nothing to adopt and must keep resuming legacy."""
    _instance_state(tmp_path, monkeypatch)
    # No state root at all: answered without creating one (api.remediate calls this).
    assert ck.adopt_run_instance("run-none") == store.LEGACY_INSTANCE_ID
    assert not store.state_root().exists()
    # Root and DB present, but this run has no rows.
    ck.save_ckpt(None, "run-other", "s9", "/x.sarif", quiet=True)
    assert ck.adopt_run_instance("run-none") == store.LEGACY_INSTANCE_ID
    assert store.current_instance_id() == store.LEGACY_INSTANCE_ID
    # A legacy row IS adoptable as the sentinel, which is where it already reads.
    assert ck.adopt_run_instance("run-other") == store.LEGACY_INSTANCE_ID


def test_prune_checkpoints_also_reaps_the_relocated_artifacts(tmp_path, monkeypatch):
    """Regression guard: prune_checkpoints dropped the rows and left the artifacts — report,
    SARIF, findings.json, *_errors.jsonl, all quoting scanned source — on disk forever."""
    _instance_state(tmp_path, monkeypatch)
    # Minted-shaped run_id: gc validates every id it reads out of `runs` against the shape
    # run_id_for produces, so a fixture id must be one this code could have written.
    rid, inst = "da" * 16, "ab" * 16
    store.register_run(rid, repo_root="/r")
    ck.save_ckpt(None, rid, "s9", "/report.sarif", quiet=True, instance_id=inst)
    art = store.state_artifacts_dir(rid, inst)
    (art / "repo_report.md").write_text("# quotes scanned source\n", encoding="utf-8")

    kept = ck.prune_checkpoints(keep_runs=0, dry_run=True)
    assert kept["deleted"] == [rid]
    assert art.is_dir(), "a dry run must touch nothing"

    result = ck.prune_checkpoints(keep_runs=0)

    assert result["deleted"] == [rid]
    assert not store.state_artifacts_root(rid).exists()
    assert ck.load_ckpt(None, rid, "s9", quiet=True, instance_id=inst) is None


def test_prune_checkpoints_never_derives_a_path_from_a_planted_run_id(tmp_path, monkeypatch):
    """The state DB is container-writable, so a `runs` row can carry a run_id this code
    could not have written — and the prune turns a run_id into a lock path and two rmtree
    paths. A planted id loses its row and nothing else: the directory it names survives,
    and the good victim beside it is still pruned, so one junk row cannot block gc.
    """
    _instance_state(tmp_path, monkeypatch)
    good, inst = "ba" * 16, "bb" * 16
    store.register_run(good, repo_root="/r")
    # Where `artifacts/../escape` and `graphs/../escape` both land
    canary = store.state_root() / "escape"
    canary.mkdir()
    (canary / "keep.txt").write_text("keep", encoding="utf-8")
    ck.save_ckpt(None, good, "s9", "/report.sarif", quiet=True, instance_id=inst)
    art = store.state_artifacts_dir(good, inst)
    (art / "repo_report.md").write_text("# quotes scanned source\n", encoding="utf-8")
    con = store.connect()
    with con:
        con.execute("INSERT INTO runs(run_id, repo_root) VALUES ('../escape', '/r')")
        con.execute("UPDATE runs SET updated_at = datetime('now', '-10 days') "
                    "WHERE run_id = ?", (good,))
    con.close()

    result = ck.prune_checkpoints(keep_runs=0)

    assert set(result["deleted"]) == {good, "../escape"}
    assert (canary / "keep.txt").exists(), "no path may be built from a planted id"
    assert not (art / "repo_report.md").exists()
    con = store.connect()
    try:
        assert con.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0
    finally:
        con.close()


def test_gc_leaves_alone_a_run_whose_scan_still_holds_the_lock(tmp_path, monkeypatch):
    """Bulk gc deletes files now, and takes no run lock: without this skip it rmtree'd the
    report and SARIF a scan older than --max-age-days was still writing."""
    _instance_state(tmp_path, monkeypatch)
    rid, inst = "ca" * 16, "cb" * 16
    store.register_run(rid, repo_root="/r")
    ck.save_ckpt(None, rid, "s9", "/report.sarif", quiet=True, instance_id=inst)
    art = store.state_artifacts_dir(rid, inst)
    (art / "repo_report.md").write_text("# still being written\n", encoding="utf-8")

    with store.run_lock(rid) as held:   # stands in for the scan process
        assert held
        result = ck.prune_checkpoints(keep_runs=0)

    assert result["skipped"] == [rid]
    assert result["deleted"] == []
    assert (art / "repo_report.md").exists()
    assert ck.load_ckpt(None, rid, "s9", quiet=True, instance_id=inst) == "/report.sarif"


def test_gc_skips_a_planted_run_id_with_a_control_character(tmp_path, monkeypatch):
    """Regression guard: a check that only asked for a single path component ACCEPTED a planted
    ``"ba\\x00d"``, and the next step — ``run_lock``'s ``os.open`` — raised
    ``ValueError: embedded null character in path``, a bare traceback out of `gc`."""
    _instance_state(tmp_path, monkeypatch)
    # Canary OUTSIDE the state dir: a planted id must touch nothing anywhere.
    canary = tmp_path / "canary"
    canary.mkdir()
    (canary / "keep.txt").write_text("keep", encoding="utf-8")
    good, inst = "ea" * 16, "eb" * 16
    store.register_run(good, repo_root="/r")
    ck.save_ckpt(None, good, "s9", "/report.sarif", quiet=True, instance_id=inst)
    art = store.state_artifacts_dir(good, inst)
    (art / "repo_report.md").write_text("# quotes scanned source\n", encoding="utf-8")
    con = store.connect()
    with con:
        con.execute("INSERT INTO runs(run_id, repo_root) VALUES (?, '/r')", ("ba\x00d",))
    con.close()

    result = ck.prune_checkpoints(keep_runs=0)

    assert set(result["deleted"]) == {good, "ba\x00d"}
    assert not (art / "repo_report.md").exists()
    assert (canary / "keep.txt").exists()


def test_gc_holds_the_run_lock_while_it_deletes_each_victim(tmp_path, monkeypatch):
    """Regression guard: gc probed every victim's lock and THEN deleted, so a scan that acquired
    the lock in that window had its row and its artifacts deleted underneath it."""
    _instance_state(tmp_path, monkeypatch)
    rid, inst = "fa" * 16, "fb" * 16
    store.register_run(rid, repo_root="/r")
    ck.save_ckpt(None, rid, "s9", "/report.sarif", quiet=True, instance_id=inst)
    store.state_artifacts_dir(rid, inst)
    real_purge = store.purge_run_artifacts
    held_at_delete: list[bool] = []

    def probing_purge(victim: str) -> int:
        # flock conflicts across fds even inside one process, so "someone holds it" here
        # can only be gc itself — i.e. the delete happens under the lock.
        held_at_delete.append(ck._scan_is_running(victim))
        return real_purge(victim)

    monkeypatch.setattr(store, "purge_run_artifacts", probing_purge)

    assert ck.prune_checkpoints(keep_runs=0)["deleted"] == [rid]
    assert held_at_delete == [True]


def test_an_adopted_prune_re_probes_the_lock_before_deleting(tmp_path, monkeypatch):
    """Regression guard: adoption's liveness check was the only one, so a scan that started
    between adoption and the prune lost its remediate rows — and its later --resume then
    re-edited operator source it had already fixed."""
    _instance_state(tmp_path, monkeypatch)
    repo = tmp_path / "repo"
    repo.mkdir()
    rid, inst, key = _scan_instance_with_a_remediate_row(repo)
    monkeypatch.setattr(store, "_CURRENT_INSTANCE", None)
    monkeypatch.setattr(ck, "_PRUNED", set())
    monkeypatch.setattr(ck, "_NO_PRUNE", set())
    monkeypatch.setattr(ck, "_ADOPTED", set())

    assert ck.adopt_run_instance(rid) == inst    # nothing running at adoption time
    assert rid not in ck._NO_PRUNE

    with store.run_lock(rid) as held:            # …a scan starts in the window
        assert held
        assert ck.prune_stale_steps(rid, ck.REMEDIATE_PREFIX, []) == []

    assert store.steps_with_prefix(rid, ck.REMEDIATE_PREFIX, instance_id=inst) == [key]


def test_an_in_scan_prune_still_reaps_its_own_stale_rows(tmp_path, monkeypatch):
    """The other side of that re-probe: it must NOT fire for a process holding the run lock
    itself. flock conflicts across fds within one process, so an unconditional probe would
    silently disable every in-scan prune (S6's verdict cache, S10's remediate rows)."""
    _instance_state(tmp_path, monkeypatch)
    repo = tmp_path / "repo"
    repo.mkdir()
    rid = run_id_for(repo)
    store.begin_instance(rid)                    # this process owns it: nothing adopted
    key = ck.step_key_for(ck.REMEDIATE_PREFIX, engine_id="v", engine_version="1",
                          case_id="finding-1")
    ck.save_ckpt(None, rid, key, {"verdict": "tp"}, quiet=True)
    monkeypatch.setattr(ck, "_PRUNED", set())
    monkeypatch.setattr(ck, "_NO_PRUNE", set())
    monkeypatch.setattr(ck, "_ADOPTED", set())

    with store.run_lock(rid) as held:            # the lock scan_repo holds for the run
        assert held
        assert ck.prune_stale_steps(rid, ck.REMEDIATE_PREFIX, []) == [key]


def test_a_failure_before_the_artifacts_dir_exists_points_at_no_error_log(
        tmp_path, monkeypatch, capsys):
    """Regression guard: the generic handler always pointed at "the *_errors.jsonl in the run's
    artifacts dir", including for a failure that fires before scan_repo resolves that dir or
    configures the log. (A store refusal now exits 2 via its own handler, so the generic
    'scan failed' path is exercised here with a plain exception instead.)"""
    from unittest.mock import MagicMock

    from vvaharness.util import errlog as _el

    _instance_state(tmp_path, monkeypatch)
    monkeypatch.setattr(_el, "_path", tmp_path / "unconfigured-errors.jsonl")
    cfg_mock = MagicMock()
    cfg_mock._data = {}
    monkeypatch.setattr(config_mod, "load", MagicMock(return_value=cfg_mock))
    monkeypatch.setattr(entry, "configure_backends", MagicMock())
    monkeypatch.setattr(entry, "_set_cmdb_path", MagicMock())
    monkeypatch.setattr(entry, "_cmdb_path", MagicMock(return_value=None))
    monkeypatch.setattr(entry, "scan_repo", MagicMock(
        side_effect=RuntimeError("boom")))
    repo = tmp_path / "repo"
    repo.mkdir()

    rc = entry.main(["--repo", str(repo), "--application-id", "APP-TEST",
                     "--skip-preflight"])

    err = capsys.readouterr().err
    assert rc == 1
    assert "scan failed" in err
    assert "artifacts dir" not in err
    assert "_errors.jsonl" not in err


def test_the_error_log_pointer_fires_only_for_the_per_run_log(tmp_path, monkeypatch):
    """The pointer's precondition: the log is the one scan_repo configured under the state
    root, not the module default in cwd."""
    from vvaharness.util import errlog as _el

    _instance_state(tmp_path, monkeypatch)
    default = tmp_path / "cwd-errors.jsonl"
    default.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(_el, "_path", default)
    assert entry._errlog_in_artifacts_dir() is False

    per_run = (store.state_artifacts_dir("ad" * 16, "ae" * 16)
               / "repo_20260101T000000Z_errors.jsonl")
    per_run.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(_el, "_path", per_run)
    assert entry._errlog_in_artifacts_dir() is True


def test_a_running_scans_rows_survive_a_concurrent_standalone_run(tmp_path, monkeypatch):
    """A standalone command takes no run lock, so adoption can land it inside the instance
    of a scan that is still running. RED before the guard: `prune_stale_steps` keys on the
    adopted instance and reaped that scan's remediate rows, making its later --resume
    re-edit operator source it had already fixed."""
    _instance_state(tmp_path, monkeypatch)
    repo = tmp_path / "repo"
    repo.mkdir()
    # finish_instance has already marked this instance 'completed' (scan.py does that at
    # report time, with S10/S11 still to come), so the flock is the only live signal.
    rid, inst, key = _scan_instance_with_a_remediate_row(repo)
    monkeypatch.setattr(store, "_CURRENT_INSTANCE", None)
    monkeypatch.setattr(ck, "_PRUNED", set())
    monkeypatch.setattr(ck, "_NO_PRUNE", set())

    with store.run_lock(rid) as held:   # stands in for the running scan
        assert held
        assert ck.adopt_run_instance(rid) == inst
        assert ck.load_ckpt(None, rid, key, quiet=True) == {"verdict": "fixed"}
        assert ck.prune_stale_steps(rid, ck.REMEDIATE_PREFIX, []) == []

    assert store.steps_with_prefix(rid, ck.REMEDIATE_PREFIX, instance_id=inst) == [key]


def test_remediate_reports_a_planted_instance_id_instead_of_a_traceback(
        tmp_path, monkeypatch, capsys):
    """Adoption is the first DB instance-id read on the remediate path, and the store
    refuses a planted one: the CLI boundary has to name that refusal and exit non-zero."""
    from vvaharness import cli, remediation_agent
    from vvaharness.cli import _commands as cmds
    from vvaharness.remediation_agent.discovery import prepare_layout

    _instance_state(tmp_path, monkeypatch)
    repo = tmp_path / "repo"
    repo.mkdir()
    ck.save_ckpt(None, run_id_for(repo), "s9", "/x.sarif", quiet=True,
                 instance_id="../../../etc")
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    (cfg_dir / "config.yaml").write_text("{}\n", encoding="utf-8")
    # _remediate looks _load_and_configure up in its own module, so patch it there.
    monkeypatch.setattr(cmds, "_load_and_configure", lambda *_a: SimpleNamespace())
    # The real adoption path runs; only config loading and the agent itself are stubbed.
    monkeypatch.setattr(remediation_agent, "remediate",
                        lambda repo_, _rest, _cfg: prepare_layout(Path(repo_)) and 0)

    rc = cli._remediate(["--repo", str(repo),
                         "--config", str(cfg_dir / "config.yaml")])

    err = capsys.readouterr().err
    assert rc == 1
    assert "remediate: refusing instance id" in err
    assert "Traceback" not in err


def test_ev_replay_reports_a_planted_instance_id_instead_of_a_traceback(
        tmp_path, monkeypatch, capsys):
    """`ev-replay`'s first act is `latest_replay_instance` — a validated DB read, before
    any EV env check — and `cli.main` catches only KeyboardInterrupt. RED before the
    guard: the refusal left the CLI as a bare StateIntegrityError traceback."""
    from vvaharness import cli
    from vvaharness.cli import _commands as cmds

    _instance_state(tmp_path, monkeypatch)
    repo = tmp_path / "repo"
    repo.mkdir()
    store.save_replays(run_id_for(repo), [("k1", b"{}")], instance_id="../../../etc")
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    (cfg_dir / "config.yaml").write_text("{}\n", encoding="utf-8")
    # _ev_replay looks _load_and_configure up in its own module, so patch it there.
    monkeypatch.setattr(cmds, "_load_and_configure", lambda *_a: SimpleNamespace())

    rc = cli._ev_replay(["--repo", str(repo),
                         "--config", str(cfg_dir / "config.yaml")])

    err = capsys.readouterr().err
    assert rc == 1
    assert "ev-replay: refusing instance id" in err
    assert "Traceback" not in err


def test_validate_reports_a_planted_instance_id_as_a_refusal(tmp_path, monkeypatch,
                                                             capsys):
    """Same read on the validate path: a typed refusal, not 'unexpected error'."""
    from vvaharness.validation import cli as vcli

    _instance_state(tmp_path, monkeypatch)
    repo = tmp_path / "repo"
    repo.mkdir()
    ck.save_ckpt(None, run_id_for(repo), "s9", "/x.sarif", quiet=True,
                 instance_id="../../../etc")
    monkeypatch.setattr(vcli, "_apply_model_env", lambda _p: (0, {}))
    monkeypatch.setattr(vcli, "load_config", lambda **_kw: SimpleNamespace(max_findings=1))

    rc = vcli.main(["--repo", str(repo)])

    err = capsys.readouterr().err
    assert rc == 1
    assert "validate: refusing instance id" in err
    assert "unexpected error" not in err


def test_dynamic_step_pruning_stays_inside_the_instance(tmp_path, monkeypatch):
    """The S6 verdict cache is a checkpoint row, so one instance's prune must not reap
    another's — the wrong-verdict hazard instance keying exists to close."""
    _instance_state(tmp_path, monkeypatch)
    rid = "run-f"
    one, two = "1e" * 16, "1f" * 16
    ck.save_ckpt(None, rid, "remediate_aaa", {"v": 1}, quiet=True, instance_id=one)
    ck.save_ckpt(None, rid, "remediate_bbb", {"v": 2}, quiet=True, instance_id=two)

    assert store.steps_with_prefix(rid, "remediate_", instance_id=one) == ["remediate_aaa"]
    assert store.delete_steps(rid, "remediate_", (), instance_id=one) == ["remediate_aaa"]
    assert store.steps_with_prefix(rid, "remediate_", instance_id=two) == ["remediate_bbb"]
