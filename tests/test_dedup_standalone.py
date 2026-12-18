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

"""The standalone dedup session's mechanical proof check and verdict sorting."""
import json
import types
import subprocess

import pytest

from vvaharness.dedup import deterministic as det
from vvaharness.dedup import sarif, standalone
from vvaharness.dedup.deterministic import CodeState
from vvaharness.dedup.standalone import (
    DedupReport,
    DedupTargetError,
    Pool,
    _ask,
    _parse,
    _plan,
    _proven,
    _prompt,
    _sort,
    _Verdict,
    run_dedup,
)
from vvaharness.orchestrator import store
from vvaharness.orchestrator.artifacts import UnsafeArtifactDir
from vvaharness.orchestrator.checkpoints import repo_id_for

_NO_PLAN = standalone._Plan({}, {}, frozenset())
_CODE = "def q(uid):\n    sql = 'SELECT * FROM u WHERE id=' + uid\n    return db.execute(sql)\n"


def _state(changed=(), tracked=("app.py", "old.py")):
    return CodeState(frozenset(changed), frozenset(tracked))


def _sorted(kind, target, prior, verdicts, root, plan=None, dropped=()):
    pool = Pool(list(target), list(prior), list(dropped))
    return _sort(kind, pool, verdicts, root, _NO_PLAN if plan is None else plan)


def _planned(target, prior, dropped, changed, root):
    return _plan(Pool(target, prior, dropped), changed, root)


def _repo(tmp_path):
    (tmp_path / "app.py").write_text(_CODE)
    return str(tmp_path)


def _row(title="SQLi", file="app.py", line=2):
    return {"title": title, "cwe": "CWE-89", "file": file, "line": line}


def test_a_verbatim_quote_at_the_cited_lines_is_proof(tmp_path):
    v = _Verdict(id="PF0", present=True, file="app.py", line=2,
                 quote="sql = 'SELECT * FROM u WHERE id='   +  uid")
    assert _proven(_repo(tmp_path), _row(), v)


def test_a_paraphrased_or_misplaced_quote_is_not_proof(tmp_path):
    root = _repo(tmp_path)
    assert not _proven(root, _row(), _Verdict(id="PF0", file="app.py", line=2,
                                              quote="sql built by string concat"))
    assert not _proven(root, _row(), _Verdict(id="PF0", file="app.py", line=2, quote=""))
    assert not _proven(root, _row(), _Verdict(id="PF0", file="../etc/passwd", line=1,
                                              quote="root"))


def test_a_deleted_file_proves_only_its_own_items_resolved(tmp_path):
    root = _repo(tmp_path)
    gone = _row(file="old.py")
    assert _proven(root, gone, _Verdict(id="PF0", present=False, file="old.py"))
    assert not _proven(root, gone, _Verdict(id="PF0", present=True, file="old.py"))
    assert not _proven(root, _row(), _Verdict(id="PF0", present=False, file="old.py"))


def test_every_prior_item_lands_in_exactly_one_bucket(tmp_path):
    root = _repo(tmp_path)
    quote = "return db.execute(sql)"
    target = [_row("SQLi"), _row("XSS", line=3)]
    prior = [_row("SQLi"), _row("still there"), _row("fixed", file="old.py"),
             _row("bad quote"), _row("no verdict")]
    verdicts = {
        "PF0": _Verdict(id="PF0", same_as="NF0", present=True, file="app.py", line=3, quote=quote),
        "PF1": _Verdict(id="PF1", present=True, file="app.py", line=3, quote=quote),
        "PF2": _Verdict(id="PF2", present=False, file="old.py"),
        "PF3": _Verdict(id="PF3", same_as="NF1", present=True, file="app.py", line=3,
                        quote="invented"),
    }
    r = _sorted("finding", target, prior, verdicts, root)
    assert [j.prior["title"] for j in r.matched] == ["SQLi"]
    assert r.matched[0].match is target[0]
    assert [j.prior["title"] for j in r.missed] == ["still there"]
    assert [j.prior["title"] for j in r.resolved] == ["fixed"]
    assert [j.prior["title"] for j in r.unproven] == ["bad quote", "no verdict"]
    assert [row["title"] for row in r.new] == ["XSS"]


def test_an_unparseable_reply_leaves_every_prior_item_unproven(tmp_path):
    assert _parse("not json") == {}
    r = _sorted("finding", [], [_row()], _parse("not json"), _repo(tmp_path))
    assert len(r.unproven) == 1 and not (r.matched or r.missed or r.resolved)


def test_sarif_carries_the_proof_and_skips_matched_items(tmp_path):
    root = _repo(tmp_path)
    v = _Verdict(id="PF0", present=True, file="app.py", line=2, quote="sql = 'SELECT",
                 reasoning="still concatenated")
    findings = _sorted("finding", [], [_row()], {"PF0": v}, root)
    threats = _sorted("threat", [], [], {}, root)
    doc = sarif.build_sarif(DedupReport("r", "t", ("p",), threats, findings))
    (res,) = doc["runs"][0]["results"]
    assert res["ruleId"] == "dedup-missed"
    assert res["properties"]["proof"]["quote"] == "sql = 'SELECT"
    assert doc["runs"][0]["properties"]["findings"]["missed"] == 1


def _f(title="SQLi", file="app.py", line=2, cwe="CWE-89", key=None, group="g", verdict=None, conf=None):
    return {"title": title, "cwe": cwe, "file": file, "line": line, "finding_key": key,
            "weakness_group": group, "verdict": verdict, "verdict_confidence": conf, "scan_id": "p"}


def test_exact_identity_matches_without_the_agent(tmp_path):
    target, prior = [_f(key="k1", line=9)], [_f(key="k1", line=2)]
    plan = _planned(target, prior, [], {}, str(tmp_path))
    assert plan.matched == {0: (0, "same scan identity")}
    r = _sorted("finding", target, prior, {}, str(tmp_path), plan)
    assert len(r.matched) == 1 and not r.new and r.matched[0].basis == "same scan identity"


def test_near_match_needs_same_file_related_cwe_nearby_line_and_a_unique_pair(tmp_path):
    root = str(tmp_path)
    assert _planned([_f(line=4)], [_f(line=2)], [], {}, root).matched
    assert not _planned([_f(line=9)], [_f(line=2)], [], {}, root).matched
    assert not _planned([_f(file="b.py")], [_f()], [], {}, root).matched
    assert not _planned([_f(cwe="CWE-79")], [_f()], [], {}, root).matched
    assert not _planned([_f(line=2), _f(line=3)], [_f(line=2)], [], {}, root).matched


def test_a_drop_the_target_recorded_is_missed_when_the_code_is_unchanged(tmp_path):
    root = _repo(tmp_path)
    dropped = [_f(verdict="FALSE_POSITIVE", conf=8)]
    prior = [_f(title="renamed by the model")]
    plan = _planned([], prior, dropped, {"p": _state()}, root)
    assert plan.held and plan.unchanged
    r = _sorted("finding", [], prior, {}, root, plan, dropped)
    assert [j.prior["title"] for j in r.missed] == ["renamed by the model"]
    assert "FALSE_POSITIVE (8/10)" in r.missed[0].basis and not r.resolved


def test_an_unchanged_file_can_never_be_resolved(tmp_path):
    root = _repo(tmp_path)
    prior = [_f(title="gone?")]
    plan = _planned([], prior, [], {"p": _state()}, root)
    v = {"PF0": _Verdict(id="PF0", present=False, file="app.py", line=2, quote="sql = 'SELECT")}
    r = _sorted("finding", [], prior, v, root, plan)
    assert len(r.missed) == 1 and not r.resolved


def test_a_changed_file_still_resolves_on_proof(tmp_path):
    root = _repo(tmp_path)
    prior = [_f(title="gone?", file="old.py")]
    plan = _planned([], prior, [], {"p": _state(changed=("old.py",))}, root)
    v = {"PF0": _Verdict(id="PF0", present=False, file="old.py")}
    assert len(_sorted("finding", [], prior, v, root, plan).resolved) == 1


def test_the_agent_can_point_at_a_dropped_target_item(tmp_path):
    root = _repo(tmp_path)
    dropped = [_f(title="other", verdict="UNCONFIRMED", conf=3)]
    prior = [_f(title="mine")]
    v = {"PF0": _Verdict(id="PF0", same_as="DF0", present=True, file="app.py", line=3,
                         quote="return db.execute(sql)")}
    r = _sorted("finding", [], prior, v, root, _NO_PLAN, dropped)
    assert [j.prior["title"] for j in r.missed] == ["mine"]
    assert "UNCONFIRMED (3/10)" in r.missed[0].basis


def test_prompt_shows_each_items_scan_verdict_and_confidence():
    row = _f(verdict="FALSE_POSITIVE", conf=7)
    text = _prompt({"finding": standalone._View([], [("DF0", row)], [("PF0", _f())])})
    assert "scan verdict: FALSE_POSITIVE 7/10" in text and "TARGET DROPPED" in text


def test_no_agent_session_runs_when_everything_is_settled(tmp_path):
    pools = {"finding": Pool([_f(key="k")], [_f(key="k")], [])}
    plans = {"finding": _plan(pools["finding"], {}, str(tmp_path))}
    assert _ask(pools, plans, str(tmp_path), object()) == {}


def test_sort_key_orders_rows_independently_of_input_order():
    rows = [_f("b", line=5), _f("a", line=1), _f("c", file="a.py", line=9)]
    assert sorted(rows, key=det.sort_key) == sorted(reversed(rows), key=det.sort_key)
    assert [r["title"] for r in sorted(rows, key=det.sort_key)] == ["c", "a", "b"]


def test_a_threat_site_key_unique_on_both_sides_matches_despite_a_reworded_title(tmp_path):
    t = lambda title, key: {"title": title, "site_key": key, "cwe": "CWE-798", "asset": "a"}  # noqa: E731
    plan = _planned([t("reworded", "k1"), t("x", "k2"), t("y", "k2")],
                 [t("original", "k1"), t("p", "k2")], [], {}, str(tmp_path))
    assert plan.matched == {0: (0, "same threat site_key, the only one on each side")}


def _age(scan_id, modifier):
    con = store.connect()
    with con:
        con.execute("UPDATE scans SET started_at = datetime('now', ?) WHERE scan_id = ?",
                    (modifier, scan_id))
    con.close()


def _recorded(repo_id, rows, modifier):
    scan_id = store.start_scan(repo_id)
    store.record_findings(repo_id, scan_id, rows)
    store.finish_scan(scan_id)
    _age(scan_id, modifier)
    return scan_id


def _frow(key="app.py:2:execute", verdict="TRUE_POSITIVE", dropped=False, line=2, title="SQLi", **kw):
    return store.FindingRow(finding_key=key, file="app.py", line=line, title=title, cwe="CWE-89",
                            verdict=verdict, verdict_confidence=kw.pop("conf", 8),
                            verdict_reason="r", evidence_json="" if dropped else "{}", **kw)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(_CODE)
    monkeypatch.setattr(standalone._deepagents, "dispatch_agentic",
                        lambda *a, **k: pytest.fail("the agent must not run"))
    return root, repo_id_for(root)


def test_run_dedup_matches_by_identity_without_the_agent(repo):
    root, rid = repo
    old = _recorded(rid, [_frow()], "-2 days")
    new = _recorded(rid, [_frow()], "-1 days")
    report = run_dedup(str(root), object(), scan_id=new)
    assert report.prior_scan_ids == (old,)
    assert (len(report.findings.matched), len(report.findings.new)) == (1, 0)


def test_run_dedup_defaults_to_the_newest_complete_scan_and_picks_the_window(repo):
    root, rid = repo
    first = _recorded(rid, [_frow()], "-3 days")
    second = _recorded(rid, [_frow()], "-2 days")
    third = _recorded(rid, [_frow()], "-1 days")
    assert run_dedup(str(root), object()).target_scan_id == third
    assert run_dedup(str(root), object(), against="prev").prior_scan_ids == (second,)
    assert run_dedup(str(root), object(), against="all").prior_scan_ids == (second, first)
    assert run_dedup(str(root), object(), against=first).prior_scan_ids == (first,)


def test_run_dedup_refuses_a_missing_window(repo):
    root, rid = repo
    only = _recorded(rid, [_frow()], "-1 days")
    with pytest.raises(DedupTargetError):
        run_dedup(str(root), object(), scan_id=only)
    _recorded(rid, [_frow()], "-0 days")
    with pytest.raises(DedupTargetError):
        run_dedup(str(root), object(), against="nosuchscan")


def test_run_dedup_refuses_a_scan_of_another_repo(repo, tmp_path):
    root, rid = repo
    _recorded(rid, [_frow()], "-1 days")
    other = tmp_path / "other"
    other.mkdir()
    foreign = _recorded(repo_id_for(other), [_frow()], "-0 days")
    with pytest.raises(DedupTargetError):
        run_dedup(str(root), object(), scan_id=foreign)


def test_run_dedup_files_a_finding_the_target_dropped_as_missed_on_unchanged_code(repo, monkeypatch):
    root, rid = repo
    _recorded(rid, [_frow(key="app.py:2:execute")], "-2 days")
    new = _recorded(rid, [_frow(key="app.py:2:execute", verdict="FALSE_POSITIVE", conf=7, dropped=True)], "-1 days")
    monkeypatch.setattr(standalone._det, "code_states",
                        lambda root, heads: dict.fromkeys(set(heads), _state(tracked=("app.py",))))
    report = run_dedup(str(root), object(), scan_id=new)
    (judged,) = report.findings.missed
    assert "FALSE_POSITIVE (7/10)" in judged.basis and not report.findings.resolved


def test_write_sarif_writes_the_document_to_disk(tmp_path):
    root = _repo(tmp_path)
    findings = _sorted("finding", [], [_row()], {}, root)
    report = DedupReport("r", "t", ("p",), _sorted("threat", [], [], {}, root), findings)
    out = sarif.write_sarif(report, tmp_path / "dedup.sarif")
    assert json.loads(out.read_text())["runs"][0]["results"][0]["ruleId"] == "dedup-unproven"


def _states(root, head):
    return det.code_states(root, [head])[head]


def _git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout.strip()


def _monorepo(tmp_path):
    for rel in ("svc/a.py", "svc/b.py", "other/c.py"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("x = 1\n")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base")
    return _git(tmp_path, "rev-parse", "HEAD")


def test_a_subfolder_scan_sees_its_own_changes_as_paths_relative_to_it(tmp_path):
    head = _monorepo(tmp_path)
    (tmp_path / "svc/a.py").write_text("x = 2\n")
    (tmp_path / "other/c.py").write_text("x = 2\n")
    svc = str(tmp_path / "svc")
    state = _states(svc, head)
    assert state.changed == frozenset({"a.py"}) and state.tracked == frozenset({"a.py", "b.py"})
    assert det.is_unchanged(svc, ["b.py"], state)
    assert not det.is_unchanged(svc, ["a.py"], state)


def test_git_on_the_scanned_repo_runs_none_of_its_own_configured_programs(tmp_path):
    head = _monorepo(tmp_path)
    marker = tmp_path.parent / f"{tmp_path.name}-ran"
    hook = tmp_path.parent / f"{tmp_path.name}-hook.sh"
    hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
    hook.chmod(0o755)
    _git(tmp_path, "config", "core.fsmonitor", str(hook))
    (tmp_path / "svc/a.py").write_text("x = 2\n")
    assert _states(str(tmp_path), head).changed == frozenset({"svc/a.py"})
    assert not marker.exists()


def test_a_head_that_is_not_a_commit_hash_is_refused(tmp_path):
    _monorepo(tmp_path)
    assert _states(str(tmp_path), "--output=leak") is None
    assert _states(str(tmp_path), "HEAD") is None


def test_pair_site_never_pairs_on_an_unresolved_site_key():
    t = {"title": "a", "cwe": "CWE-798", "asset": "x", "site_key": ""}
    assert det.pair_site([t], [{**t, "title": "b"}], set(), set()) == {}


def test_the_default_sarif_path_refuses_a_symlinked_artifact_directory(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "security-scan").symlink_to(outside)
    with pytest.raises(UnsafeArtifactDir):
        sarif.resolve_out(str(repo_dir), None)
    assert list(outside.iterdir()) == []


def test_a_symlinked_sarif_file_is_refused_and_nothing_is_created_by_resolving(tmp_path):
    repo_dir = tmp_path / "repo"
    (repo_dir / "security-scan").mkdir(parents=True)
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    (repo_dir / "security-scan" / "dedup.sarif").symlink_to(victim)
    with pytest.raises(UnsafeArtifactDir):
        sarif.resolve_out(str(repo_dir), None)
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    assert sarif.resolve_out(str(fresh), None) == fresh / "security-scan" / "dedup.sarif"
    assert not (fresh / "security-scan").exists()
    assert victim.read_text() == "keep"


def test_an_out_path_that_is_a_directory_is_refused_before_any_session(tmp_path):
    with pytest.raises(UnsafeArtifactDir):
        sarif.resolve_out(str(tmp_path), str(tmp_path))


def _dedup_cli(monkeypatch, tmp_path, *flags):
    from vvaharness import orchestrator
    from vvaharness.cli import _commands as cmds
    monkeypatch.setattr(cmds, "_load_and_configure", lambda path, label: object())
    monkeypatch.setattr(orchestrator, "trusted_config", lambda path, repo, explicit=False: path)
    return cmds._dedup(["--repo", str(tmp_path), *flags])


def test_a_malformed_dedup_flag_is_a_usage_error_and_runs_no_session(monkeypatch, tmp_path):
    monkeypatch.setattr(standalone, "run_dedup", lambda *a, **k: pytest.fail("must not run"))
    assert _dedup_cli(monkeypatch, tmp_path, "--scan-id") == 2


def test_a_symlinked_artifact_directory_stops_dedup_before_any_session(monkeypatch, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (tmp_path / "security-scan").symlink_to(outside)
    monkeypatch.setattr(standalone, "run_dedup", lambda *a, **k: pytest.fail("must not run"))
    assert _dedup_cli(monkeypatch, tmp_path) == 2
    assert list(outside.iterdir()) == []


def test_findings_the_report_carried_are_told_apart_from_drops_by_membership_not_verdict(repo):
    root, rid = repo
    rescued = _frow(key="app.py:2:rescued", verdict="FALSE_POSITIVE")
    plain = _frow(key="app.py:2:plain", verdict="TRUE_POSITIVE")
    unjudged = _frow(key="app.py:2:unjudged", verdict=None)
    dropped = _frow(key="app.py:2:dropped", verdict="FALSE_POSITIVE", dropped=True)
    scan = _recorded(rid, [rescued, plain, unjudged, dropped], "-1 days")
    reported, held = standalone._split(scan)
    assert {r["finding_key"] for r in reported} == {"app.py:2:rescued", "app.py:2:plain", "app.py:2:unjudged"}
    assert [r["finding_key"] for r in held] == ["app.py:2:dropped"]


def test_a_rescued_target_finding_matches_its_prior_instead_of_reading_as_dropped(repo):
    root, rid = repo
    _recorded(rid, [_frow(key="app.py:2:execute")], "-2 days")
    new = _recorded(rid, [_frow(key="app.py:2:execute", verdict="FALSE_POSITIVE")], "-1 days")
    report = run_dedup(str(root), object(), scan_id=new)
    assert (len(report.findings.matched), len(report.findings.missed)) == (1, 0)


def _reply(*entries):
    return json.dumps({"verdicts": list(entries)})


def test_one_null_field_costs_only_its_own_verdict_not_the_reply():
    counters = standalone.COUNTERS
    before = counters.get("dedup_verdict_malformed")
    verdicts = _parse(_reply({"id": "PF0", "file": None, "line": None, "quote": None, "present": True},
                             {"no_id_here": 1}, {"id": "PF1", "present": False, "file": "old.py"}))
    assert set(verdicts) == {"PF0", "PF1"} and verdicts["PF0"].line == 0 and verdicts["PF0"].file == ""
    assert counters.get("dedup_verdict_malformed") == before + 1


def test_an_unusable_reply_is_counted_not_silent():
    before = standalone.COUNTERS.get("dedup_reply_unparsable")
    assert _parse("no json at all") == {} and _parse('{"verdicts": "nope"}') == {}
    assert standalone.COUNTERS.get("dedup_reply_unparsable") == before + 2


def test_a_reply_with_no_usable_verdict_is_retried_once_in_halves(tmp_path, monkeypatch):
    prior = [_f(title=f"t{i}", file=f"f{i}.py", cwe=f"CWE-{i + 1}") for i in range(4)]
    pools = {"finding": Pool([], prior, [])}
    plans = {"finding": _plan(pools["finding"], {}, str(tmp_path))}
    seen = []

    def fake(prompt, **kw):
        seen.append(prompt)
        ids = [f"PF{i}" for i in range(4) if f"[PF{i}]" in prompt.split("PRIOR items")[1]]
        return "garbage" if len(seen) == 1 else _reply(*({"id": i} for i in ids))

    monkeypatch.setattr(standalone._deepagents, "dispatch_agentic", fake)
    cfg = types.SimpleNamespace(models=types.SimpleNamespace(verify="m"))
    verdicts = _ask(pools, plans, str(tmp_path), cfg)
    assert len(seen) == 3 and set(verdicts) == {"PF0", "PF1", "PF2", "PF3"}


def test_against_all_folds_a_repeated_issue_to_one_prior_item(repo):
    root, rid = repo
    _recorded(rid, [_frow(key="app.py:2:execute")], "-3 days")
    _recorded(rid, [_frow(key="app.py:2:execute")], "-2 days")
    new = _recorded(rid, [_frow(key="app.py:9:other")], "-1 days")
    pools = standalone._pools(new, standalone._resolve_window(new, "all"))
    assert len(pools["finding"].prior) == 1


def test_fold_newest_keeps_the_newest_scans_copy_of_each_identity():
    rows = [{"scan_id": "new", "finding_key": "k", "weakness_group": "g", "title": "a"},
            {"scan_id": "old", "finding_key": "k", "weakness_group": "g", "title": "b"},
            {"scan_id": "old", "finding_key": "j", "weakness_group": "g", "title": "c"}]
    assert [r["title"] for r in det.fold_newest(rows)] == ["a", "c"]


def _proof_repo(tmp_path, text, name="app.py"):
    (tmp_path / name).write_text(text)
    return str(tmp_path)


def test_a_non_positive_cited_line_is_never_proof(tmp_path):
    root = _proof_repo(tmp_path, _CODE)
    v = _Verdict(id="PF0", present=True, file="app.py", line=-500, quote="def q(uid):")
    assert not _proven(root, _row(), v)
    assert not _proven(root, _row(), _Verdict(id="PF0", present=True, file="app.py", line=0, quote="def q(uid):"))


def test_a_one_token_quote_is_not_proof(tmp_path):
    root = _proof_repo(tmp_path, _CODE)
    assert not _proven(root, _row(), _Verdict(id="PF0", present=True, file="app.py", line=3, quote="return"))


def test_a_threat_is_proven_resolved_by_deletion_only_when_all_its_files_are_gone(tmp_path):
    root = _proof_repo(tmp_path, _CODE)
    threat = {"title": "t", "asset": "svc", "surface_files": ["app.py", "gone.py"]}
    assert not _proven(root, threat, _Verdict(id="PT0", present=False, file="gone.py"))
    (tmp_path / "app.py").unlink()
    assert _proven(root, threat, _Verdict(id="PT0", present=False, file="gone.py"))
    assert not _proven(root, threat, _Verdict(id="PT0", present=False, file="other.py"))


def test_a_fix_quoted_from_another_file_is_not_proof(tmp_path):
    root = _proof_repo(tmp_path, _CODE)
    (tmp_path / "other.py").write_text(_CODE)
    fix = _Verdict(id="PF0", present=False, file="other.py", line=2, quote="sql = 'SELECT * FROM u")
    assert not _proven(root, _row(), fix)
    assert _proven(root, _row(), fix.model_copy(update={"file": "app.py"}))


def test_a_file_that_resolves_outside_the_repo_proves_nothing(tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("secret = 'a long enough quote'\n")
    inside = tmp_path / "repo"
    inside.mkdir()
    (inside / "link.py").symlink_to(outside)
    v = _Verdict(id="PF0", present=True, file="link.py", line=1, quote="secret = 'a long enough quote'")
    assert not _proven(str(inside), _row(file="link.py", line=1), v)


def test_a_form_feed_does_not_move_the_cited_window(tmp_path):
    body = "a\fb\fc\fd\fe\n" + "".join(f"filler line {i}\n" for i in range(2, 10)) + "the cited code here\n"
    root = _proof_repo(tmp_path, body)
    v = _Verdict(id="PF0", present=True, file="app.py", line=10, quote="the cited code here")
    assert _proven(root, _row(line=10), v)


def test_a_file_git_does_not_track_at_the_scan_head_is_never_unchanged(tmp_path):
    head = _monorepo(tmp_path)
    (tmp_path / "svc" / "new.py").write_text("x = 1\n")
    state = _states(str(tmp_path), head)
    assert not det.is_unchanged(str(tmp_path), ["svc/new.py"], state)
    assert det.is_unchanged(str(tmp_path), ["svc/b.py"], state)


def test_code_states_asks_git_once_per_distinct_head_through_one_hardened_git(tmp_path, monkeypatch):
    head = _monorepo(tmp_path)
    built, asked = [], []
    real_host, real_state = det.host_git, det._code_state
    monkeypatch.setattr(det, "host_git", lambda root: built.append(root) or real_host(root))
    monkeypatch.setattr(det, "_code_state", lambda git, h: asked.append(h) or real_state(git, h))
    states = det.code_states(str(tmp_path), [head, head, None, head])
    assert len(built) == 1 and sorted(map(str, asked)) == sorted([str(head), "None"])
    assert states[head] is not None and states[None] is None


def test_the_target_error_belongs_to_the_store_error_family():
    assert issubclass(DedupTargetError, store.StoreError)


def test_the_removed_dedup_reconcile_skill_is_no_longer_excluded_by_name():
    from vvaharness.backends.harness.deepagents import profiles
    assert all("dedup-reconcile" not in names for names in profiles._STAGE_SKILLS_EXCLUDE.values())


def _c(content_id="vvac1_a", line=40, cwe="CWE-89", key=None, title="SQLi"):
    return {**_f(title=title, line=line, cwe=cwe, key=key), "content_id": content_id}


def test_one_content_id_links_rows_that_moved_beyond_the_near_window():
    prior, target = [_c(line=40)], [_c(line=60)]
    assert det.pair_content(prior, target, set(), set()) == {0: 0}
    assert det.pair_exact(prior, target) == {}
    assert det.pair_near(prior, target, set(), set()) == {}


def test_the_matcher_tiers_link_one_to_one():
    assert det.pair_content([_c()], [_c(), _c()], set(), set()) == {0: 0}
    assert det.pair_content([_c(), _c()], [_c()], set(), set()) == {0: 0}
    assert det.pair_exact([_f(key="k"), _f(key="k")], [_f(key="k")]) == {0: 0}
    assert det.pair_exact([_f(key="k"), _f(key="k")], [_f(key="k"), _f(key="k")]) == {0: 0, 1: 1}
    assert det.pair_content([_c(), _c()], [_c()], {0}, set()) == {1: 0}
    assert det.pair_content([_c()], [_c(), _c()], set(), {0}) == {0: 1}


def test_rows_of_one_content_id_link_in_sort_key_order():
    prior = [_c(cwe="CWE-943"), _c(cwe="CWE-89")]
    target = [_c(cwe="CWE-89", line=60), _c(cwe="CWE-943", line=60)]
    assert det.pair_content(prior, target, set(), set()) == {0: 1, 1: 0}
    assert det.pair_content(prior, [_c(cwe="CWE-943", line=60)], set(), set()) == {0: 0}
    assert det.pair_content([_c(cwe="CWE-89"), _c(cwe="CWE-943")], [_c(cwe="CWE-943")],
                            set(), set()) == {1: 0}


def test_the_content_tier_ignores_row_order():
    prior = [_c("vvac1_a", cwe="CWE-89"), _c("vvac1_a", cwe="CWE-943"), _c("vvac1_b", line=9)]
    target = [_c("vvac1_b", line=19), _c("vvac1_a", cwe="CWE-943", line=50),
              _c("vvac1_a", cwe="CWE-89", line=50)]
    links = det.pair_content(prior, target, set(), set())
    pairs = {(prior[i]["cwe"], prior[i]["line"], target[j]["line"]) for i, j in links.items()}
    flipped = det.pair_content(prior[::-1], target[::-1], set(), set())
    assert pairs == {(prior[::-1][i]["cwe"], prior[::-1][i]["line"], target[::-1][j]["line"])
                     for i, j in flipped.items()}
    assert pairs == {("CWE-89", 40, 50), ("CWE-943", 40, 50), ("CWE-89", 9, 19)}


def test_a_line_less_prior_key_links_to_its_line_key_by_content_id():
    prior, target = [_c(key="app.py:CWE-89")], [_c(key="app.py:40:CWE-89")]
    assert det.pair_exact(prior, target) == {}
    assert det.pair_content(prior, target, set(), set()) == {0: 0}


def test_a_row_without_a_content_id_gets_no_content_link():
    assert det.pair_content([_c("")], [_c("")], set(), set()) == {}
    assert det.pair_content([_f()], [_f()], set(), set()) == {}


def _moved(line, content_id="vvac1_" + "d" * 32, **kw):
    return _frow(f"app.py:{line}:execute", line=line, content_id=content_id, **kw)


def test_run_dedup_matches_a_moved_finding_by_its_content_id_without_the_agent(repo):
    root, rid = repo
    _recorded(rid, [_moved(40, title="SQL injection in the lookup")], "-2 days")
    new = _recorded(rid, [_moved(60, title="Unsanitised id reaches the query")], "-1 days")
    report = run_dedup(str(root), object(), scan_id=new)
    (pair,) = report.findings.matched
    assert pair.basis == "same statement and weakness, by content id"
    assert not report.findings.new


def test_with_two_prior_scans_the_newer_row_of_one_content_id_matches(repo):
    root, rid = repo
    _recorded(rid, [_moved(40)], "-3 days")
    newer = _recorded(rid, [_moved(50)], "-2 days")
    new = _recorded(rid, [_moved(60)], "-1 days")
    report = run_dedup(str(root), object(), scan_id=new, against="all")
    (pair,) = report.findings.matched
    assert (pair.prior["scan_id"], pair.prior["line"]) == (newer, 50)


def test_a_dropped_row_holds_one_prior_row_by_content_id_and_no_second(tmp_path):
    prior = [_c("vvac1_x", line=40, key="k1"), _f(line=61, key="k2")]
    dropped = [_c("vvac1_x", line=60, key="k3")]
    held = _planned([], prior, dropped, {}, str(tmp_path)).held
    assert {i: k for i, (k, _basis) in held.items()} == {0: 0}


def test_fold_newest_gives_each_content_id_to_the_newest_scan_that_recorded_it():
    rows = [{**_c("vvac1_1", key="a"), "scan_id": "N"}, {**_c("vvac1_3", key="a"), "scan_id": "M"},
            {**_c("vvac1_3", key="d"), "scan_id": "O"}]
    assert [r["scan_id"] for r in det.fold_newest(rows)] == ["N"]


def _p(place_id="vvac1_p", cwe="CWE-89", group=None):
    return {**_f(cwe=cwe, group=group or cwe), "place_id": place_id}


def test_one_statement_under_another_family_links_by_its_place_id():
    assert det.pair_relabel([_p(cwe="CWE-89")], [_p(cwe="CWE-20")], set(), set()) == {0: 0}


def test_the_relabel_tier_needs_one_row_on_each_side_and_another_family():
    assert det.pair_relabel([_p(cwe="CWE-89")], [_p(cwe="CWE-20"), _p(cwe="CWE-79")],
                            set(), set()) == {}
    assert det.pair_relabel([_p(cwe="CWE-89")], [_p(cwe="CWE-89")], set(), set()) == {}
    assert det.pair_relabel([_p("")], [_p("", cwe="CWE-20")], set(), set()) == {}


def test_the_relabel_tier_needs_a_cwe_on_both_rows():
    assert det.pair_relabel([_p(cwe="CWE-89")], [_p(cwe=None, group="none")], set(), set()) == {}
