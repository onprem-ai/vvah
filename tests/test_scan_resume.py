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
import os
import shlex
from contextlib import contextmanager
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
from vvaharness.orchestrator.checkpoints import load_ckpt, repo_id_for
from vvaharness.orchestrator.scan import core as scan_core
from vvaharness.pipeline.stages.s9.typed_sarif import build_sarif
from vvaharness.util import stage_telemetry

@pytest.mark.parametrize("url", [
    "http://[::1/api?token=synthetic-private",
    "https://ingest.invalid\uff0fprivate/api?token=synthetic-private",
    "ingest.invalid/private?token=synthetic-private",
])
def test_malformed_ingest_url_is_nonfatal_and_sanitized(tmp_path, monkeypatch, capsys, url):
    from vvaharness.orchestrator.scan import reporting

    md, sarif = tmp_path / "report.md", tmp_path / "report.sarif"
    md.write_text("report", encoding="utf-8")
    sarif.write_text("{}", encoding="utf-8")
    cfg = SimpleNamespace(output=SimpleNamespace(
        ingest_url=url, ingest_token="synthetic-token", ingest_verify=True))
    seen = []
    origins = []
    scheme_host = reporting._scheme_host

    def capture_origin(value):
        origins.append(value)
        return scheme_host(value)

    class Client:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, target, **kwargs):
            seen.append(target)
            raise reporting.httpx.InvalidURL(f"invalid URL: {target}")

    monkeypatch.setattr(reporting, "_scheme_host", capture_origin)
    monkeypatch.setattr(reporting.httpx, "Client", Client)
    assert reporting._upload_to_ingest(
        md, sarif, repository_name="repo", application_id=None,
        cfg=cfg, cfg_dir=tmp_path) is False
    assert seen == [url]  # Formatting diagnostics must not abort before the upload handler.
    assert origins == [url]  # Compute once, including on the exception path.
    err = capsys.readouterr().err
    assert "upload failed (non-fatal)" in err
    assert "(unparseable)" in err
    assert "synthetic-private" not in err
    assert url not in err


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
        save_ckpt(None, store.latest_scan(repo_id_for(repo)), "s4",
                  {"findings": findings, "outcomes": {"external-scanner": "confirmed"}})
    scan.scan_repo(repo, "repo", None, _args(config_path, resume=True, stop_after="s8"), cfg)
    # _seed_discovery seeds both s2 and s3, so all three stages read as restored and
    # skip_discovery still works even though each stage now also checks its upstream dependency.
    assert "s2" not in calls and "s3" not in calls and "s4" not in calls
    assert len(captured) == 1
    assert captured[0].deepdive_skipped
    assert captured[0].chunks_failed == captured[0].chunks_attempted == 0
    assert captured[0].analyzed_files_unique == 0
    cached = load_ckpt(None, store.latest_scan(repo_id_for(repo)), "s8")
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
        assert load_ckpt(None, store.latest_scan(repo_id_for(repo)), stage_name) is None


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

    repo_id = repo_id_for(repo)
    assert calls == ["s0", "s1", "s3", "s4", "s5", "s6"]
    assert load_ckpt(None, store.latest_scan(repo_id), "s5") is not None
    assert load_ckpt(None, store.latest_scan(repo_id), "s6") is not None
    assert load_ckpt(None, store.latest_scan(repo_id), "s7") is None

    calls.clear()
    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=True, stop_after="s7"), cfg)

    assert calls == ["s7"]
    s7_checkpoint = load_ckpt(None, store.latest_scan(repo_id), "s7")
    assert s7_checkpoint is not None
    # 6-tuple as of this change: the 6th member is the
    # post-s5 count (s5_out_count) the ledger balance check and the
    # redefined raw_findings_count need on a --resume.
    assert len(s7_checkpoint) == 6
    # The s7 checkpoint just saved for the first time: a resume hint names
    # this run and the flag that continues it.
    err = capsys.readouterr().err
    assert repo_id in err
    assert "--resume" in err

    calls.clear()
    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=True, stop_after="s7"), cfg)

    assert calls == [], "the existing S7 row remains the authoritative fast path"


def test_resume_hint_shell_quotes_a_path_with_a_space(tmp_path, monkeypatch, capsys):
    """A repo or config path with a space must print a resume command that
    runs as pasted, not one a shell splits into extra, wrong arguments."""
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
    assert tokens[:3] == ["vvaharness", "scan", f"--repo={repo}"]
    assert tokens[-1] == "--application-id=app id"


def test_the_resume_command_parses_back_to_the_flags_of_the_run(tmp_path, monkeypatch):
    """Each flag is one absolute --flag=value token: a value that starts with "-" stays a value."""
    monkeypatch.chdir(tmp_path)
    args = SimpleNamespace(config="p.yaml", diff_base=None, diff_file="change.patch",
                           diff_reference=None, force_full=True)
    hint = scan_core._resume_command(Path("/r"), args, "-APP",
                                     SimpleNamespace(requested_base_sha=None))
    parsed = entry.build_parser().parse_args(shlex.split(hint)[2:])
    assert (parsed.config, parsed.diff_file, parsed.force_full, parsed.application_id) == (
        str(Path.cwd() / "p.yaml"), str(Path.cwd() / "change.patch"), True, "-APP")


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

    repo_id = repo_id_for(repo)
    assert calls == ["s0", "s1", "s3", "s4", "s5"]
    assert load_ckpt(None, store.latest_scan(repo_id), "s5") is not None
    assert load_ckpt(None, store.latest_scan(repo_id), "s6") is None

    calls.clear()
    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=True, stop_after="s6"), cfg)

    assert calls == ["s6"]
    assert load_ckpt(None, store.latest_scan(repo_id), "s6") is not None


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

    # A profile edit between invocations: s1's role (autoexclude) now names a
    # different model/via than it did when s1 actually ran.
    cfg_b = config_mod.load(config_path)
    cfg_b._data["scan_progress"]["enabled"] = False
    cfg_b._data["models"]["autoexclude"] = {"id": "gpt-5.5", "via": "openai"}

    calls.clear()
    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=True, stop_after="s1"), cfg_b)
    assert calls == [], "s1 must load from its checkpoint, not re-run under cfg_b"

    prov = stage_telemetry.CACHED_PROVENANCE.snapshot()["s1"]
    assert prov["model"] == cfg_a.models.autoexclude.id != "gpt-5.5"     # cfg_a's, never cfg_b's
    assert prov["via"] == "deepagents"
    assert prov["config_sha256"] == hashlib.sha256(config_path.read_bytes()).hexdigest()


def test_resume_through_cached_s1_reregisters_tool_scope(tmp_path, monkeypatch):
    """A --resume that hits a cached s1 checkpoint must re-register _SCOPE,
    not just skip s1's own call to set_scope() -- otherwise every agentic
    stage after this branch reads the whole repo (minus the five hardcoded
    always-excluded dirs) while the scan still reports a narrow `scanned`
    set it never actually enforced."""
    from vvaharness.backends.llm import tools as lt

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

    try:
        scan.scan_repo(
            repo, "repo", None,
            _args(config_path, resume=False, stop_after="s1"), cfg)
        assert calls == ["s0", "s1"]

        # Simulate another process/stage having since narrowed or dropped the
        # jail -- the thing a stale _SCOPE from a prior test run, or a fresh
        # interpreter, could also leave in this state.
        lt._SCOPE.pop(str(repo.resolve()), None)
        assert lt._scope_for(repo) is None

        calls.clear()
        scan.scan_repo(
            repo, "repo", None,
            _args(config_path, resume=True, stop_after="s1"), cfg)
        assert calls == [], "s1 must load from its checkpoint, not re-run it"
        assert lt._SCOPE.get(str(repo.resolve())) == frozenset({"app.py"})
    finally:
        lt._SCOPE.pop(str(repo.resolve()), None)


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

    repo_id = repo_id_for(repo)
    assert uploads == [1]
    assert load_ckpt(None, store.latest_scan(repo_id), "ingest") is True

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
    repo, cfg, config_path, repo_id, calls = _seed_resume_cascade(
        tmp_path, monkeypatch, stop_after="s4")
    finding = _finding()
    report = FinalReport(repo_root=str(repo), summary="s", raw_findings_count=1,
                         chains=[], findings=[],
                         degraded_reason="chain call failed")
    monkeypatch.setattr(scan.s8_chain, "run", lambda *args, **kwargs: report)
    real_load = scan.load_ckpt

    def legacy_s7(ckpt_dir, repo_id, step):
        if step == "s7":
            return ([finding], [], [finding], [])  # pre-branch 4-tuple
        return real_load(ckpt_dir, repo_id, step)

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
    repo_id = repo_id_for(repo)
    assert load_ckpt(None, store.latest_scan(repo_id), "s2") is None
    assert load_ckpt(None, store.latest_scan(repo_id), "s3") is not None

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
    repo, cfg, config_path, repo_id, calls = _seed_resume_cascade(tmp_path, monkeypatch)
    _delete_checkpoint(repo_id, "s2")  # force s2 to attempt a re-run instead of restoring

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
    repo, cfg, config_path, repo_id, calls = _seed_resume_cascade(
        tmp_path, monkeypatch, stop_after="s4")
    finding = _finding()
    report = FinalReport(repo_root=str(repo), summary="s", raw_findings_count=1,
                         chains=[], findings=[])
    monkeypatch.setattr(scan.s8_chain, "run", lambda *args, **kwargs: report)
    real_load = scan.load_ckpt

    def legacy_s7(ckpt_dir, repo_id, step):
        if step == "s7":
            return ([], [finding], [], [finding], [])  # pre-6-tuple 5-tuple
        return real_load(ckpt_dir, repo_id, step)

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
    repo_id = repo_id_for(repo)
    s7_checkpoint = load_ckpt(None, store.latest_scan(repo_id), "s7")
    assert len(s7_checkpoint) == 6
    assert s7_checkpoint[-1] == 1     # one finding survived s5 in the stub

    captured = {}

    def fake_s8_run(canonical, ctx, cfg, *, dropped, raw_findings_count, metrics,
                    unit_threats=None):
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


def test_s4_drop_rows_reach_the_report_once_after_a_resume_from_the_s4_checkpoint(
        tmp_path, monkeypatch):
    from vvaharness.models import DroppedFinding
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
    finding = _finding()

    def fake_s4(units, ctx, cfg, *, dropped):
        calls.append("s4")
        dropped.append(DroppedFinding.of(finding, "EXCLUDED", "investigation cap: kept 50"))
        return [finding], {"chunk-01": "completed"}

    captured = {}

    def fake_s8_run(canonical, ctx, cfg, *, dropped, raw_findings_count, metrics,
                    unit_threats=None):
        captured["dropped"] = dropped
        return FinalReport(repo_root=str(repo), summary="s",
                          raw_findings_count=raw_findings_count, chains=[], findings=[])
    monkeypatch.setattr(scan.s4_deepdive, "run", fake_s4)
    monkeypatch.setattr(scan.s8_chain, "run", fake_s8_run)

    scan.scan_repo(repo, "repo", None, _args(config_path, resume=False, stop_after="s4"), cfg)
    calls.clear()
    scan.scan_repo(repo, "repo", None, _args(config_path, resume=True, stop_after="s8"), cfg)

    assert calls == ["s5", "s6", "s7"]
    assert [d.detail for d in captured["dropped"]] == ["investigation cap: kept 50"]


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

    def fake_s8_run(canonical, ctx, cfg, *, dropped, raw_findings_count, metrics,
                    unit_threats=None):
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


def test_ledger_imbalance_ignores_what_a_1_6_0_s6_discovered():
    from vvaharness.models import DroppedFinding

    discovered = _finding().model_copy(update={"origin": "s6_discovered"})
    discovered_drop = DroppedFinding(file="app.py", line=9, vuln_class="other", title="d",
                                     chunk_id="chunk-01+s6", reason="FALSE_POSITIVE")
    assert scan._ledger_imbalance(1, [_finding(), discovered], [discovered_drop]) is None


def test_ledger_imbalance_detects_real_loss():
    """The actual defect this check exists to catch: fewer findings land in
    verified/dropped than ever entered verification — genuine, silent loss."""
    msg = scan._ledger_imbalance(3, [_finding()], [])
    assert msg is not None
    assert "2 missing" in msg


def _seed_resume_cascade(tmp_path, monkeypatch, *, stop_after="s7"):
    """Shared setup for the resume-cascade tests below: a stubbed full run to `stop_after`,
    returning (repo, cfg, config_path, repo_id, calls) so the caller can delete a checkpoint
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
    repo_id = repo_id_for(repo)
    return repo, cfg, config_path, repo_id, calls


def _delete_checkpoint(repo_id: str, step: str) -> None:
    con = store.connect()
    with con:
        con.execute("DELETE FROM checkpoints WHERE stage=? AND scan_id IN "
                    "(SELECT scan_id FROM scans WHERE repo_id=?)", (step, repo_id))
    con.close()


def test_resume_that_reruns_s3_reruns_s4_onward(tmp_path, monkeypatch):
    """s3 mints a new unit on resume, but a cached s4 never investigates it. Deleting only the
    s3 row must force s4..s7 to re-run too, not just s3 alone."""
    repo, cfg, config_path, repo_id, calls = _seed_resume_cascade(tmp_path, monkeypatch)
    _delete_checkpoint(repo_id, "s3")

    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s7"), cfg)

    assert calls == ["s3", "s4", "s5", "s6", "s7"]


def test_resume_that_reruns_s4_reruns_s7_even_from_its_own_cache(tmp_path, monkeypatch):
    """s7's own checkpoint short-circuits s5+s6+s7 unconditionally -- deleting only s4 must
    still force s5/s6/s7 to re-run, not be masked by a cached s7 bundle."""
    repo, cfg, config_path, repo_id, calls = _seed_resume_cascade(tmp_path, monkeypatch)
    _delete_checkpoint(repo_id, "s4")

    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s7"), cfg)

    assert calls == ["s4", "s5", "s6", "s7"]


def test_resume_does_not_reuse_an_s4_checkpoint_with_an_unresolved_unit_failure(
        tmp_path, monkeypatch, capsys):
    """A halted/error/uninvestigated/failed unit outcome must force s4 (and everything downstream) to rerun on --resume, not silently republish an empty/degraded result with no warning."""
    from vvaharness.orchestrator.checkpoints import save_ckpt

    repo, cfg, config_path, repo_id, calls = _seed_resume_cascade(tmp_path, monkeypatch)
    # Simulate a credential expiring mid-s4: lands as a halted unit, same as a real auth/transport halt.
    save_ckpt(None, store.latest_scan(repo_id), "s4",
              {"findings": [], "outcomes": {"chunk-01": "halted"}})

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
    repo_id = repo_id_for(repo)
    _delete_checkpoint(repo_id, "s7")

    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s8"), cfg)

    assert calls == ["s7", "s8"]


def test_resume_with_a_cached_s2_never_invalidates_downstream(tmp_path, monkeypatch):
    """When s2 produced a real (non-empty) threat model and checkpointed it, a resume must
    restore it rather than treat it as "re-ran" -- two consecutive resumes must keep reusing
    s3..s7, or every resume cascades the whole pipeline even when nothing upstream changed."""
    repo, cfg, config_path, repo_id, calls = _seed_resume_cascade(tmp_path, monkeypatch)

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
    repo_id = repo_id_for(repo)
    _delete_checkpoint(repo_id, "s5")

    calls.clear()
    scan.scan_repo(
        repo, "repo", None,
        _args(config_path, resume=True, stop_after="s6"), cfg)

    assert calls == ["s5", "s6"]

def test_resume_refuses_checkpoints_written_for_a_different_head(tmp_path,
                                                                monkeypatch,
                                                                capsys):
    """repo_id is a pure function of the resolved PATH, and the batch staging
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
    repo_id = repo_id_for(repo)
    assert calls == ["s0", "s1", "s3", "s4", "s5", "s6"]
    assert load_ckpt(None, store.latest_scan(repo_id), "s6") is not None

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
    repo_id = repo_id_for(repo)
    assert store.scan_head(store.latest_scan(repo_id)) is None
    calls.clear()
    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=True, stop_after="s6"), cfg)
    assert calls == []


def test_resume_revets_a_stale_unvetted_autoexclude_overlay(tmp_path,
                                                             monkeypatch,
                                                             capsys):
    """REGRESSION: --resume used to reuse a previously-written auto-step1
    overlay file (checkpoints/<repo_id>/step1.yaml) exactly as-is, never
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
    def _write_unvetted_overlay(_repo, _cfg, *, out_path, graph_handle=None):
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
    repo_id = repo_id_for(repo)
    auto_path = state_dir / "checkpoints" / repo_id / "step1.yaml"
    written = config_mod.yaml.safe_load(auto_path.read_text(encoding="utf-8"))
    assert written["exclude_exts"] == [".pug"]                   # unvetted on write
    assert written["config_dedup"] == {"promote_on_secret_hit": False}

    calls.clear()
    capsys.readouterr()
    args2 = _args(config_path, resume=True, stop_after="s7")
    args2.auto_step1 = True
    scan.scan_repo(repo, "repo", None, args2, cfg)

    captured = capsys.readouterr()
    assert "re-vetted stored overlay" in captured.err
    assert "removes 0 of 1 files" in captured.out + captured.err

    revetted = config_mod.yaml.safe_load(auto_path.read_text(encoding="utf-8"))
    assert revetted["exclude_exts"] == []                        # vetoed
    assert "config_dedup" not in revetted                        # flag refused


def test_resume_regates_a_stored_overlay_that_empties_the_scope(tmp_path, monkeypatch, capsys):
    """--resume re-runs the scope gate on a stored overlay, not only the vetoes:
    a catch-all glob passes every veto and would otherwise empty the scope."""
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

    def _write_ungated_overlay(_repo, _cfg, *, out_path, graph_handle=None):
        Path(out_path).write_text(
            "exclude_dirs: []\nexclude_exts: []\nexclude_globs:\n  - '**/*'\n",
            encoding="utf-8")
        return Path(out_path)

    monkeypatch.setattr(scan.s1_autoexclude, "run", _write_ungated_overlay)

    args = _args(config_path, resume=False, stop_after="s6")
    args.auto_step1 = True
    scan.scan_repo(repo, "repo", None, args, cfg)

    auto_path = store.state_root() / "checkpoints" / repo_id_for(repo) / "step1.yaml"
    calls.clear()
    capsys.readouterr()
    args2 = _args(config_path, resume=True, stop_after="s7")
    args2.auto_step1 = True
    scan.scan_repo(repo, "repo", None, args2, cfg)

    err = capsys.readouterr().err
    assert "overlay would empty the scope" in err
    assert "re-vetted stored overlay" in err
    regated = config_mod.yaml.safe_load(auto_path.read_text(encoding="utf-8"))
    assert regated["exclude_globs"] == []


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


def test_verified_counts_partition_true_positive_from_rescued():
    """(TRUE_POSITIVE, kept without a verdict) off the typed fields the ledger reads."""
    verified = [_finding(verdict="TRUE_POSITIVE"),
                _finding(line_start=5, verdict="TRUE_POSITIVE"),
                _finding(line_start=12)]
    assert scan._verified_counts(verified) == (2, 1)


def test_metrics_build_receives_verified_counts(tmp_path, monkeypatch):
    """The ev_rescued and drop-row ScanMetrics fields are filled on the one production build() call beside true_positive_count."""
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
                b]                                         # EV-rescued shape: no verdict
    from vvaharness.models import DroppedFinding
    pre_dropped = [DroppedFinding.of(a, "DUPLICATE").model_copy(update={"merge_rule": "same_line"}),
                   DroppedFinding.of(b, "EXCLUDED", "investigation cap: unit c keeps 50")]
    # Ledger: 2 verified + 0 dropped == 2 entered; balanced
    monkeypatch.setattr(scan.s5, "run", lambda *a_, **kw: ([a, b], pre_dropped))
    monkeypatch.setattr(scan.s6_verify, "run", lambda *a_, **kw: (verified, []))
    monkeypatch.setattr(scan.s7_dedup, "run", lambda *a_, **kw: (list(verified), []))
    captured = {}

    def fake_s8_run(canonical, ctx, cfg, *, dropped, raw_findings_count, metrics,
                    unit_threats=None):
        captured["metrics"] = metrics
        return FinalReport(repo_root=str(repo), summary="s",
                          raw_findings_count=raw_findings_count,
                          chains=[], findings=[], metrics=metrics)
    monkeypatch.setattr(scan.s8_chain, "run", fake_s8_run)

    scan.scan_repo(repo, "repo", None,
                   _args(config_path, resume=False, stop_after="s8"), cfg)

    m = captured["metrics"]
    assert m.true_positive_count == 1
    assert m.ev_rescued_count == 1
    assert (m.merged_before_verification_count, m.investigation_dropped_count) == (1, 1)


@pytest.mark.parametrize("resume", [False, True])
def test_s8_receives_the_survivor_verdict_on_an_s5_merge_row(tmp_path, monkeypatch, resume):
    """An S5 merge row whose survivor S6 rejected reaches S8 with that drop reason, fresh or resumed from S7."""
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
    from vvaharness.models import DroppedFinding
    from vvaharness.pipeline.reconcile import merge_row
    survivor = _finding(site_key="app.py:1:sink", cwe="CWE-78")
    row = merge_row(_finding(title="copy", cwe="CWE-78"), survivor, "same_line")
    rejected = DroppedFinding.of(survivor, "FALSE_POSITIVE", "refuted", identity=True)
    monkeypatch.setattr(scan.s5, "run", lambda *a_, **kw: ([survivor], [row]))
    monkeypatch.setattr(scan.s6_verify, "run", lambda *a_, **kw: ([], [rejected]))
    monkeypatch.setattr(scan.s7_dedup, "run", lambda *a_, **kw: calls.append("s7") or ([], []))
    captured = {}

    def fake_s8_run(canonical, ctx, cfg, *, dropped, raw_findings_count, metrics,
                    unit_threats=None):
        captured["dropped"] = dropped
        return FinalReport(repo_root=str(repo), summary="s", chains=[], findings=[],
                           metrics=metrics)
    monkeypatch.setattr(scan.s8_chain, "run", fake_s8_run)

    if resume:
        scan.scan_repo(repo, "repo", None, _args(config_path, resume=False, stop_after="s7"), cfg)
    scan.scan_repo(repo, "repo", None, _args(config_path, resume=resume, stop_after="s8"), cfg)

    assert calls.count("s7") == 1
    assert [d.survivor_verdict for d in captured["dropped"]
            if d.merged_before_verification] == ["FALSE_POSITIVE"]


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

    assert load_ckpt(None, store.latest_scan(repo_id_for(repo)), "s2") is None


def _private_state(tmp_path, monkeypatch) -> None:
    """A private state dir and no local config overlay."""
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")


def _scan_with_a_report(repo_id: str) -> tuple[str, Path]:
    """A scan of *repo_id* holding s9 and a report relocated under the state artifacts tree."""
    store.register_repo(repo_id, repo_root="/r")
    scan_id = store.start_scan(repo_id)
    ck.save_ckpt(None, scan_id, "s9", "/report.sarif")
    art = store.state_artifacts_dir(repo_id, scan_id)
    (art / "repo_report.md").write_text("# quotes scanned source\n", encoding="utf-8")
    return scan_id, art


def test_prune_checkpoints_also_reaps_the_relocated_artifacts(tmp_path, monkeypatch):
    """Regression guard: gc dropped the rows and left the artifacts — report, SARIF,
    findings.json, *_errors.jsonl, all quoting scanned source — on disk forever."""
    _private_state(tmp_path, monkeypatch)
    rid = "da" * 16
    scan_id, art = _scan_with_a_report(rid)

    kept = ck.prune_checkpoints(keep_runs=0, dry_run=True)
    assert kept["deleted"] == [scan_id]
    assert art.is_dir(), "a dry run must touch nothing"

    result = ck.prune_checkpoints(keep_runs=0)

    assert result["deleted"] == [scan_id]
    assert not store.state_artifacts_root(rid).exists()
    assert ck.load_ckpt(None, scan_id, "s9") is None


@pytest.mark.parametrize("planted", ["../escape", "ba\x00d"])
def test_prune_checkpoints_never_derives_a_path_from_a_planted_id(tmp_path, monkeypatch,
                                                                   planted):
    """The state DB is container-writable, so a row can carry a repo or scan id this code could
    not have written, and gc turns ids into lock and rmtree paths. A planted id loses its row
    and nothing else, and the good victim beside it is still pruned."""
    _private_state(tmp_path, monkeypatch)
    good = "ba" * 16
    scan_id, art = _scan_with_a_report(good)
    # Where artifacts/../escape and graphs/../escape both land
    canary = store.state_root() / "escape"
    canary.mkdir()
    (canary / "keep.txt").write_text("keep", encoding="utf-8")
    con = store.connect()
    with con:
        con.execute("INSERT INTO repos(repo_id, repo_root) VALUES (?, '/r')", (planted,))
        con.execute("INSERT INTO scans(scan_id, repo_id) VALUES (?, ?)", (planted, planted))
        con.execute("INSERT INTO scans(scan_id, repo_id) VALUES (?, ?)", (f"{planted}-s", good))
    con.close()

    result = ck.prune_checkpoints(keep_runs=0)

    assert set(result["deleted"]) == {scan_id, planted, f"{planted}-s"}
    assert (canary / "keep.txt").exists(), "no path may be built from a planted id"
    assert not (art / "repo_report.md").exists()
    con = store.connect()
    try:
        assert con.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0
        assert con.execute("SELECT COUNT(*) FROM repos").fetchone()[0] == 0
    finally:
        con.close()


@pytest.mark.skipif(os.name != "posix", reason="the run lock is an flock")
def test_a_scan_is_not_refused_while_another_process_holds_the_repos_run_lock(
        tmp_path, monkeypatch):
    """Regression guard: each scan keeps its own scan_id rows, so a second scan of one checkout
    runs, as in 1.5.1, instead of stopping with exit 2."""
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

    with _lock_held_elsewhere(repo_id_for(repo)):
        outcome = scan.scan_repo(repo, "repo", None,
                                 _args(config_path, resume=False, stop_after="s5"), cfg)

    assert outcome.exit_code == 0
    assert calls == ["s0", "s1", "s3", "s4", "s5"]


@contextmanager
def _lock_held_elsewhere(repo_id: str):
    """The repo's run lock as another process holds it: its own fd, outside run_lock."""
    import fcntl
    path = store.ensure_state_dir("locks") / f"{repo_id}.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


@pytest.mark.skipif(os.name != "posix", reason="the run lock is an flock")
def test_resume_picks_up_the_crashed_scan_not_the_older_finished_one(tmp_path, monkeypatch):
    """Only a clean exit finishes a scan, so after a crash a resume that preferred finished
    scans would re-emit the previous run's report and abandon the crashed run's work."""
    _private_state(tmp_path, monkeypatch)
    rid = "c0" * 16
    store.register_repo(rid, repo_root="/r")
    done = store.start_scan(rid)
    ck.save_ckpt(None, done, "s9", "/old.sarif")
    store.finish_scan(done)
    # A later scan that died at s3: holding checkpoints, never finished
    crashed = store.start_scan(rid)
    ck.save_ckpt(None, crashed, "s3", TaskManifest(units=[]))

    assert scan.core._resume_source(rid, None) == crashed
    # The finished scan's rows are still there; resuming the crash must not destroy them
    assert ck.load_ckpt(None, done, "s9") == "/old.sarif"


def test_a_failure_before_the_artifacts_dir_exists_points_at_no_error_log(
        tmp_path, monkeypatch, capsys):
    """Regression guard: the generic handler always pointed at "the *_errors.jsonl in the run's
    artifacts dir", including for a failure that fires before scan_repo resolves that dir or
    configures the log. (A store refusal now exits 2 via its own handler, so the generic
    'scan failed' path is exercised here with a plain exception instead.)"""
    from unittest.mock import MagicMock

    from vvaharness.util import errlog as _el

    _private_state(tmp_path, monkeypatch)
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


def test_a_failed_graph_build_closes_the_scan_and_removes_its_directory(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n")
    config_path = Path("vvaharness/config/profiles/default.yaml").resolve()
    cfg = config_mod.load(config_path)
    cfg._data["scan_progress"]["enabled"] = False
    finished = []
    real_finish = store.finish_scan
    monkeypatch.setattr(store, "finish_scan",
                        lambda scan_id, *a, **k: (finished.append(scan_id), real_finish(scan_id, *a, **k)))

    def boom(*_args, **_kwargs):
        raise RuntimeError("graph boom")

    monkeypatch.setattr(scan, "build_graph", boom)
    monkeypatch.setattr(scan, "_head_sha", lambda *args: None)
    with pytest.raises(RuntimeError, match="graph boom"):
        scan.scan_repo(repo, "repo", None, _args(config_path, resume=False, stop_after="s8"), cfg)

    assert len(finished) == 1
    assert list((tmp_path / "state" / "graphs" / repo_id_for(repo)).iterdir()) == []
