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

"""S8's code gate over scripted chain judgements: hop status, the matrix, partitions."""
from __future__ import annotations

import itertools
import json
from types import SimpleNamespace

import pytest

from vvaharness.models import (
    ContextPackage,
    Control,
    FinalReport,
    Finding,
    Severity,
    VulnClass,
)
from vvaharness.models.scan.findings import NOT_RANKED_NOTE
from vvaharness.pipeline.stages.s8 import judged as J
from vvaharness.pipeline.stages.s8 import links as L
from vvaharness.pipeline.stages.s8.outcomes import finish_chains, rank
from vvaharness.pipeline.stages.s8.session import ChainJudgements, WindowResult
from vvaharness.pipeline.stages.s8.windows import build_windows
from vvaharness.util.counters import COUNTERS

_TABLE = {"critical": ("critical", "high", "medium"), "high": ("high", "medium", "low"),
          "medium": ("medium", "low", "low"), "low": ("low", "low", "low")}


def _f(file: str, line: int, cwe: str = "CWE-89", **over) -> Finding:
    return Finding(file=file, line_start=line, line_end=line, cwe=cwe,
                   title=over.pop("title", f"{cwe} in {file}:{line}"),
                   vuln_class=VulnClass.OTHER, **over)


def _scan():
    """f0 reads a file, f1 commits a secret (rule chain R1), f2 and f3 share db.py, f4 is a
    missing control beside f0, f5 shares f2's location, f6 is a query beside f0."""
    findings = [_f("app/views.py", 10, "CWE-22"), _f("app/settings.py", 3, "CWE-798"),
                _f("db.py", 5), _f("db.py", 90), _f("app/views.py", 70, control_absence=True),
                _f("db.py", 5, "CWE-79"), _f("app/views.py", 60)]
    reach = L._Reach(None, findings, frozenset())
    paths = L.best_paths(findings, reach)
    assert [L.path_steps(p) for p in paths] == [[0, 1]]
    windows = build_windows(findings, reach, paths, None)
    assert [(w.members, w.context) for w in windows] == [((0, 1, 6), (4,)), ((2, 3, 5), ())]
    return findings, reach, paths, windows


def _chain(steps, *, likelihood=("high", "high"), impact="high", realism="realistic",
           requires=(), hops=(), blocked=(), infeasible=None, rule=None):
    return {"steps": list(steps), "rule_chain": rule, "hops": list(hops),
            "judgements": [{"finding": s, "likelihood": lk, "reason": f"{s} is reached",
                            "requires": list(requires) if k == 0 else []}
                           for k, (s, lk) in enumerate(zip(steps, likelihood, strict=True))],
            "impact": impact, "impact_reason": "the secret signs sessions", "realism": realism,
            "realism_reason": "f0 needs no login", "infeasible_step": infeasible,
            "blocked_by": list(blocked)}


def _results(windows, *per_window):
    return [WindowResult(w, ChainJudgements.model_validate({"chains": list(chains)}), "judged")
            for w, chains in zip(windows, per_window, strict=True)]


def _report(per_window, ctx=None):
    findings, reach, paths, windows = _scan()
    ctx = ctx or ContextPackage(repo_root=".", language="python")
    judged = J.check(_results(windows, *per_window), findings, reach, paths, ctx, None)
    ranked, number, _ = rank(findings, J.members(judged, paths), [])
    chains = finish_chains(J.apply(judged, paths, findings, reach, number, None), ranked, ".",
                           None)
    report = FinalReport(repo_root=".", findings=ranked, chains=chains, summary="s",
                         chains_invalid=judged.invalid, chains_dropped=judged.dropped,
                         chains_deduped=judged.deduped)
    return report, judged, number


@pytest.mark.parametrize(("impact", "likelihood"),
                         list(itertools.product(J.IMPACTS, J.LIKELIHOODS)))
def test_every_matrix_cell_rates_impact_by_the_least_likely_step(impact, likelihood):
    band = J.rate(impact, likelihood, None)
    assert band.value == _TABLE[impact][J.LIKELIHOODS.index(likelihood)]
    assert band is not Severity.INFO


def test_a_low_likelihood_step_rates_a_chain_two_bands_below_its_impact():
    report, _, _ = _report([[_chain(["f0", "f1"], likelihood=("high", "low"),
                                    impact="critical")], []])
    (chain,) = report.chains
    assert chain.severity is Severity.MEDIUM
    assert "Likelihood: low, lowest at #" in chain.narrative


def test_hop_status_is_decided_in_code_rule_graph_or_claim(monkeypatch):
    findings, reach, paths, windows = _scan()
    ctx = ContextPackage(repo_root=".", language="python")
    results = _results(windows, [_chain(["f0", "f1"])],
                       [_chain(["f2", "f3"], hops=["f2 passes the {id} to f3."])])
    claim = J.check(results, findings, reach, paths, ctx, None)
    assert [s for s, _ in claim.rule[0].hops] == ["rule"]
    assert claim.proposed[0].hops == (("claim", "f2 passes the {id} to f3"),)
    monkeypatch.setattr(reach, "linked", lambda a, b: True)
    graph = J.check(results, findings, reach, paths, ctx, None)
    assert [s for s, _ in graph.proposed[0].hops] == ["graph"]
    _, number = rank(findings, J.members(graph, paths), [])[:2]
    proposed = J.apply(graph, paths, findings, reach, number, None)[-1]
    (link,) = proposed.link_evidence
    assert link.mechanism == (f"#{number[2] + 1} passes the {{id}} to #{number[3] + 1} "
                              "(the code graph puts both steps on one request path).")
    unproven = J.apply(claim, paths, findings, reach, number, None)[-1]
    assert unproven.link_evidence[0].mechanism.endswith("(not confirmed in code).")
    assert COUNTERS.get("s8_agent_hop_claim") == 1 and COUNTERS.get("s8_agent_hop_graph") == 1


@pytest.mark.parametrize(("steps", "counter"), [
    (["f9", "f1"], "invalid"), (["f0", "f0"], "invalid"), (["f0", "f2"], "invalid"),
    (["f4", "f1"], "invalid"), (["f0"], "invalid"),
    (["f2", "f5"], "dropped")])
def test_a_chain_the_checks_refuse_is_counted_and_never_kept(steps, counter):
    window = 1 if steps[0] in ("f2",) else 0
    per = [[], []]
    per[window] = [_chain(steps, likelihood=("high",) * len(steps))]
    report, judged, _ = _report(per)
    assert (judged.invalid, judged.dropped) == ((1, 0) if counter == "invalid" else (0, 1))
    assert report.chains == [] or all(c.severity_decision == "" for c in report.chains)
    assert not judged.proposed


def test_a_rule_chain_judged_twice_keeps_the_first_judgement_and_counts_no_proposal():
    report, judged, _ = _report([[_chain(["f0", "f1"]), _chain(["f0", "f1"], impact="low")], []])
    assert (judged.deduped, len(judged.proposed), len(report.chains)) == (0, 0, 1)
    assert judged.rule[0].impact == "high" and COUNTERS.get("s8_agent_chain_reassessed") == 1


def test_a_context_finding_in_the_window_becomes_a_condition_others_are_dropped():
    report, _, number = _report([[_chain(["f0", "f1"], requires=["f4", "f6"])],
                                 [_chain(["f2", "f3"], requires=["f4"])]])
    rule = next(c for c in report.chains if c.steps == [number[0], number[1]])
    assert f"#{number[4] + 1} (CWE-89 in app/views.py:70)" in rule.preconditions
    assert COUNTERS.get("s8_agent_condition_dropped") == 2


def test_infeasible_without_its_step_reads_unlikely():
    _, judged, _ = _report([[_chain(["f0", "f1"], realism="infeasible")], []])
    assert judged.rule[0].realism == "unlikely"
    assert COUNTERS.get("s8_agent_realism_downgraded") == 1


def test_an_infeasible_rule_chain_is_a_rejected_path_and_ranks_nothing():
    report, judged, number = _report([[_chain(["f0", "f1"], realism="infeasible",
                                              infeasible="f1")], []])
    (chain,) = report.chains
    assert chain.severity_decision == "infeasible"
    md = report.to_markdown()
    assert md.index("### Rejected paths") < md.index("f0 needs no login".replace("f0",
                                                                               f"#{number[0] + 1}"))
    assert json.loads(report.model_dump_json())["chains"][0]["severity_decision"] == "infeasible"
    assert report.findings[number[0]].exploitability_notes == NOT_RANKED_NOTE
    assert J.members(judged, _scan()[2]) == set()


def test_an_unproven_chain_is_lower_confidence_ranks_nothing_and_notes_no_rule_chain():
    report, _judged, number = _report([[_chain(["f0", "f1"]), _chain(["f6", "f1"])], []])
    (proposed,) = [c for c in report.chains if c.severity_decision == "unproven"]
    assert proposed.disclosures[:2] == [
        J.PROPOSED_NOTE, ("Unproven: 1 of 1 step link(s) have no evidence the scan could check "
                         "in code.")]
    md = report.to_markdown()
    assert md.index("### Lower-confidence chains") < md.index(proposed.title)
    assert report.findings[number[6]].exploitability_notes == NOT_RANKED_NOTE
    rule = next(c for c in report.chains if c.severity_decision == "")
    assert rule.disclosures == []


def test_a_declared_control_covering_a_step_is_marked_declared_others_are_not():
    ctx = ContextPackage(repo_root=".", language="python", design_controls=[
        Control(name="waf", kind="input-validation", protects=["app/views.py"]),
        Control(name="gateway", kind="auth", protects=["other/*"])])
    report, _, number = _report([[_chain(["f0", "f1"],
                                         blocked=["waf", "rate limiting", "gateway"])], []], ctx)
    assert report.chains[0].blocked_by_controls == [
        f"waf (declared; covers #{number[0] + 1})", "rate limiting (not declared)",
        "gateway (declared, for other files)"]


def test_a_rule_chain_number_that_does_not_match_its_steps_is_invalid():
    _, judged, _ = _report([[_chain(["f0", "f1"], rule=2), _chain(["f6", "f1"], rule=1)], []])
    assert (judged.invalid, judged.rule, judged.proposed) == (2, {}, [])


def test_a_declared_control_matches_whatever_its_case():
    ctx = ContextPackage(repo_root=".", language="python", design_controls=[
        Control(name="CSRF middleware", kind="other")])
    report, _, number = _report([[_chain(["f0", "f1"], blocked=["csrf Middleware"])], []], ctx)
    assert report.chains[0].blocked_by_controls == [
        f"csrf Middleware (declared; covers #{number[0] + 1})"]


def test_a_proposed_chain_repeating_a_location_is_dropped():
    findings, reach, paths, windows = _scan()
    results = _results(windows, [], [_chain(["f2", "f3", "f5"], likelihood=("high",) * 3)])
    judged = J.check(results, findings, reach, paths,
                     ContextPackage(repo_root=".", language="python"), None)
    assert (judged.dropped, judged.proposed) == (1, [])
    assert COUNTERS.get("s8_agent_hop_claim") == 0


def test_a_proposal_inside_a_known_chain_is_a_duplicate():
    assert L.within(("a", "b"), ("x", "a", "b")) and not L.within(("a", "b"), ("a", "x", "b"))


def test_check_reads_the_matrix_from_config():
    cfg = SimpleNamespace(step8=SimpleNamespace(severity_matrix=[["low"] * 3] * 4))
    assert J.rate("critical", "high", cfg) is Severity.LOW


def _run(monkeypatch, per_window, **kw):
    from vvaharness.pipeline.stages import s8_chain
    findings, _, _, _ = _scan()
    seen: dict = {}

    def review(windows, *a, **k):
        seen["unit_threats"] = a[-1] if len(a) > 5 else k.get("unit_threats")
        return _results(windows, *per_window)

    monkeypatch.setattr(s8_chain, "judge_windows", review)
    report = s8_chain.run(findings, ContextPackage(repo_root=".", language="python"), None, **kw)
    return report, seen


def test_the_stage_rates_reviewed_rule_chains_and_states_its_coverage(monkeypatch):
    report, _ = _run(monkeypatch, [[_chain(["f0", "f1"], likelihood=("high", "low"),
                                           impact="critical")], []])
    assert report.chains[0].severity is Severity.MEDIUM
    assert ("The chain review covered 2 of 2 window(s) of related findings (6 of 7 finding(s))."
            in report.summary)


def test_a_failing_check_ships_the_rule_chains_as_without_the_review(monkeypatch):
    from vvaharness.pipeline.stages import s8_chain
    findings, _, _, _ = _scan()
    ctx = ContextPackage(repo_root=".", language="python")
    plain = s8_chain.run(findings, ctx, None)
    monkeypatch.setattr(s8_chain, "check", lambda *a, **k: 1 / 0)
    report, _ = _run(monkeypatch, [[_chain(["f0", "f1"], impact="low")], []])
    assert [c.model_dump() for c in report.chains] == [c.model_dump() for c in plain.chains]
    assert COUNTERS.get("s8_agent_failed") == 1


def test_the_threat_model_units_reach_the_review(monkeypatch):
    _, seen = _run(monkeypatch, [[], []], unit_threats={"threat-t1": ("T1",)})
    assert seen["unit_threats"] == {"threat-t1": ("T1",)}


def test_the_manifest_maps_each_unit_to_its_own_and_folded_threats():
    from vvaharness.models import InvestigationUnit, TaskManifest
    from vvaharness.models.scan.threat import Threat, ThreatModel
    tm = ThreatModel(threats=[Threat(id=t, threat="t", actor="remote_unauth", surface="s",
                                     surface_files=[], asset="a", impact="high",
                                     likelihood="likely") for t in ("T1", "T2")])
    units = [InvestigationUnit(id="threat-t1", files=["a.py"], merged_threat_ids=["threat-t2"],
                               threat="t", surface="s", actor="remote_unauth", asset="a",
                               impact="high", likelihood="likely")]
    assert TaskManifest(units=units).threats_by_unit(tm) == {"threat-t1": ("T1", "T2")}
    assert TaskManifest(units=units).threats_by_unit(None) == {}


def test_a_halt_error_in_the_review_stops_the_scan(monkeypatch):
    from vvaharness.backends.harness.models import AuthenticationError
    from vvaharness.pipeline.stages import s8_chain

    def halt(*a, **k):
        raise AuthenticationError("expired")

    monkeypatch.setattr(s8_chain, "judge_windows", halt)
    with pytest.raises(AuthenticationError):
        s8_chain.run(_scan()[0], ContextPackage(repo_root=".", language="python"), None)


def test_the_summary_names_only_the_partitions_that_hold_chains(monkeypatch):
    report, _ = _run(monkeypatch, [[_chain(["f0", "f1"]), _chain(["f6", "f1"])], []])
    assert "1 chain(s) rest on a link the scan could not check." in report.summary
    assert "judged infeasible" not in report.summary
    assert COUNTERS.get("s8_agent_chains_unproven") == 1
