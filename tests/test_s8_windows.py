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

"""S8's evidence windows and the prompt payload each chain review reads."""
from __future__ import annotations

from types import SimpleNamespace

from vvaharness.models import CVE, ContextPackage, Control, Finding, Severity, VulnClass
from vvaharness.models.scan.surface import EntryPoint
from vvaharness.models.scan.threat import Threat, ThreatModel
from vvaharness.pipeline.stages.s8 import links as L
from vvaharness.pipeline.stages.s8.windows import build_windows, window_payload
from vvaharness.util.counters import COUNTERS


def _f(file: str, line: int, cwe: str = "CWE-89", severity: Severity = Severity.HIGH,
       **over) -> Finding:
    return Finding(file=file, line_start=line, line_end=line, cwe=cwe,
                   title=over.pop("title", f"{cwe} at {file}:{line}"),
                   vuln_class=VulnClass.OTHER, severity=severity, **over)


def _reach(findings, entry_files=()):
    return L._Reach(None, findings, frozenset(entry_files))


def _locations(findings, windows):
    return [(sorted(findings[i].location() for i in w.members),
             sorted(findings[i].location() for i in w.context)) for w in windows]


def _cfg(**step8):
    return SimpleNamespace(step8=SimpleNamespace(**step8))


def _mixed():
    return [_f("app/views.py", 10, "CWE-22"), _f("app/settings.py", 3, "CWE-798"),
            _f("db.py", 5), _f("db.py", 90), _f("lone.py", 1),
            _f("db.py", 40, control_absence=True)]


def test_windows_do_not_depend_on_the_order_of_the_findings():
    findings = _mixed()
    shuffled = [findings[k] for k in (4, 2, 5, 0, 3, 1)]
    first = _locations(findings, build_windows(findings, _reach(findings), [], None))
    assert first == _locations(shuffled, build_windows(shuffled, _reach(shuffled), [], None))
    assert len(first) == 2


def test_a_file_read_and_the_secret_it_reads_share_a_window_without_a_graph():
    findings = [_f("app/views.py", 10, "CWE-22"), _f("app/settings.py", 3, "CWE-798")]
    (window,) = build_windows(findings, _reach(findings), [], None)
    assert window.members == (0, 1)


def test_an_oversized_window_splits_into_even_stable_chunks():
    findings = [_f("pkg/a.py", 100 * k) for k in range(7)]
    windows = build_windows(findings, _reach(findings), [], _cfg(window_findings=3))
    assert [len(w.members) for w in windows] == [2, 2, 3]
    assert sorted(i for w in windows for i in w.members) == list(range(7))
    assert _locations(findings, windows) == _locations(
        findings, build_windows(findings, _reach(findings), [], _cfg(window_findings=3)))
    assert COUNTERS.get("s8_window_split") == 2


def test_a_split_keeps_each_rule_chains_steps_in_one_window():
    findings = [_f("a/r.py", 1, "CWE-22"), _f("a/r.py", 100), _f("a/r.py", 200),
                _f("z/s.py", 1, "CWE-798"), _f("z/s.py", 100), _f("z/s.py", 200)]
    reach = _reach(findings)
    paths = L.best_paths(findings, reach)
    assert [L.path_steps(p) for p in paths] == [[0, 3]]
    windows = build_windows(findings, reach, paths, _cfg(window_findings=3))
    assert [len(w.members) for w in windows] == [3, 3]
    (home,) = [w for w in windows if 0 in w.members]
    assert 3 in home.members
    assert "R1: f0 -> f3" in window_payload(home, findings, reach, paths, ContextPackage(
        repo_root=".", language="python"), None)


def test_a_contextual_finding_joins_its_files_window_as_context_only():
    findings = [_f("db.py", 5), _f("db.py", 90), _f("db.py", 40, control_absence=True),
                _f("elsewhere.py", 1, channel="posture")]
    (window,) = build_windows(findings, _reach(findings), [], None)
    assert (window.members, window.context) == ((0, 1), (2,))
    assert COUNTERS.get("s8_window_context_unplaced") == 1


def test_an_entry_reached_window_precedes_a_stronger_one_then_band_orders():
    findings = [_f("crit.py", 1, severity=Severity.CRITICAL),
                _f("crit.py", 90, severity=Severity.CRITICAL),
                _f("low.py", 1, severity=Severity.LOW), _f("low.py", 90, severity=Severity.LOW),
                _f("high.py", 1), _f("high.py", 90)]
    windows = build_windows(findings, _reach(findings, entry_files=("low.py",)), [], None)
    assert [findings[w.members[0]].file for w in windows] == ["low.py", "crit.py", "high.py"]
    assert [w.reached for w in windows] == [True, False, False]


def test_the_payload_names_findings_by_index_and_cuts_each_free_text_field():
    findings = [_f("app/views.py", 10, "CWE-22", verdict_reason="read " * 100,
                   cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"),
                _f("app/settings.py", 3, "CWE-798"), _f("app/views.py", 70, control_absence=True)]
    reach = _reach(findings)
    (window,) = build_windows(findings, reach, [], None)
    ctx = ContextPackage(repo_root=".", language="python", design_controls=[
        Control(name="waf", kind="input-validation", protects=["app/*"]),
        Control(name="sandbox", kind="sandbox", protects=["worker/*"]),
        Control(name="gateway", kind="auth")],
        known_cves=[CVE(id="CVE-1", summary="old lib", affected_files=["app/settings.py"]),
                    CVE(id="CVE-2", summary="other", affected_files=["worker/x.py"])])
    text = window_payload(window, findings, reach, L.best_paths(findings, reach), ctx,
                          _cfg(detail_chars=30))
    assert "#" not in text
    assert "f0 app/views.py:10 CWE-22" in text and "CVSS AV:N AC:L PR:N UI:R" in text
    assert "  verdict: " + "read " * 5 + "read…" in text
    assert "f2 app/views.py:70 (missing control)" in text
    assert "R1: f0 -> f1" in text and "f0 -> f1 [file handoff]" in text
    assert "waf" in text and "gateway" in text and "sandbox" not in text
    assert "CVE-1 in app/settings.py" in text and "CVE-2" not in text


def test_the_payload_carries_the_threat_models_enables_edges_as_a_hint():
    findings = [_f("a.py", 1, chunk_id="threat-t1"), _f("a.py", 90, chunk_id="threat-t2")]
    reach = _reach(findings)
    (window,) = build_windows(findings, reach, [], None)
    ctx = ContextPackage(repo_root=".", language="python",
                         entry_points=[EntryPoint(file="a.py", function="h", kind="network")])
    ctx.threat_model = ThreatModel(threats=[
        Threat(id="T1", threat="t", actor="remote_unauth", surface="s", surface_files=[],
               asset="a", impact="high", likelihood="likely", enables=("T2",)),
        Threat(id="T2", threat="t", actor="remote_unauth", surface="s", surface_files=[],
               asset="a", impact="high", likelihood="likely")])
    text = window_payload(window, findings, reach, [], ctx, None,
                          unit_threats={"threat-t1": ("T1",), "threat-t2": ("T2",)})
    assert "f0 may enable f1" in text and "f1 may enable" not in text
