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

"""The shipped Semgrep enricher: what it writes onto the graph, and how it degrades."""
from __future__ import annotations

import re
import time
from pathlib import Path

import pytest
from vvaharness.context_graph_sdk.identity import ProjectId, SnapshotId
from vvaharness.context_graph_sdk.models import (
    AnalysisVersion,
    FrozenMap,
    GraphMutation,
    GraphNode,
    GraphSnapshot,
    ProjectMetadata,
    freeze_properties,
)
from vvaharness.context_graph_sdk.pipeline import PluginContext
from vvaharness.context_graph_sdk.plugins import GraphEnricher, PluginPhase
from vvaharness.context_graph_sdk.plugins.context import BufferedPluginReporter, CancellationToken

from vvaharness.plugins.semgrep import tools as semgrep_tools
from vvaharness.plugins.semgrep.enricher import (
    DETECTED_BY,
    FINDING_LABEL,
    FLAGGED_BY,
    LOCATION_LABEL,
    MAX_FINDING_NODES,
    RULE_LABEL,
    SCAN_LABEL,
    TRACE_TOUCHES,
    SemgrepEnricher,
    _mutation,
)
from vvaharness.plugins.semgrep.findings import relative_path

PROJECT = ProjectId("demo")
_META = ProjectMetadata(project_id=PROJECT, display_name="demo", source_path="/tmp/demo")
_VERSION = AnalysisVersion(sdk_version="0")


def _symbol(local_id: str, path: str, start: int, end: int, name: str) -> GraphNode:
    """One Symbol node with the line span a Semgrep finding is matched against."""
    return GraphNode(project_id=PROJECT, local_id=local_id, labels=("Symbol", "Function"),
                     properties=freeze_properties(
                         {"name": name, "filePath": path, "startLine": start, "endLine": end}))


def _file(local_id: str, path: str) -> GraphNode:
    """One File node, the fallback subject when no symbol encloses the flagged line."""
    return GraphNode(project_id=PROJECT, local_id=local_id, labels=("File",),
                     properties=freeze_properties({"name": path, "filePath": path}))


def _snapshot(*nodes: GraphNode) -> GraphSnapshot:
    return GraphSnapshot(project=_META, snapshot_id=SnapshotId("s1"), analysis_version=_VERSION,
                         nodes=nodes)


def _graph() -> GraphSnapshot:
    return _snapshot(
        _file("f-db", "app/db.py"),
        _symbol("sym-outer", "app/db.py", 10, 60, "Repository"),
        _symbol("sym-inner", "app/db.py", 40, 50, "run_query"),
        _symbol("sym-view", "app/views.py", 1, 20, "handler"),
    )


def _result(check_id: str, path: str, line: int, *, cwe: object = None, severity: str = "ERROR",
            trace: dict | None = None) -> dict:
    """One semgrep result in the shape `semgrep --json` emits."""
    extra: dict = {"message": f"{check_id} fired", "severity": severity,
                   "metadata": {} if cwe is None else {"cwe": cwe}}
    if trace is not None:
        extra["dataflow_trace"] = trace
    return {"check_id": check_id, "path": path, "start": {"line": line}, "end": {"line": line},
            "extra": extra}


def _nodes_labelled(mutation: GraphMutation, label: str) -> list[GraphNode]:
    return [n for n in mutation.nodes if label in n.labels]


def _props(node: GraphNode) -> dict:
    return node.properties.to_dict()


def _edges(mutation: GraphMutation, relationship: str) -> list:
    return [e for e in mutation.edges if e.relationship_type == relationship]


def test_a_finding_is_written_as_a_node_wired_to_its_rule() -> None:
    m = _mutation(PROJECT, _graph(), {"results": [_result("py.sqli", "app/db.py", 45,
                                                          cwe=["CWE-89: SQLi"])]})
    finding = _nodes_labelled(m, FINDING_LABEL)[0]
    rule = _nodes_labelled(m, RULE_LABEL)[0]
    assert _props(finding)["ruleId"] == "py.sqli"
    assert _props(finding)["filePath"] == "app/db.py"
    assert _props(finding)["semgrepStartLine"] == 45
    assert _props(rule)["cweIds"] == ["CWE-89"]
    assert [(e.source_id, e.target_id) for e in _edges(m, DETECTED_BY)] == [(finding.id, rule.id)]


def test_the_subject_is_the_innermost_symbol_containing_the_flagged_line() -> None:
    """Two symbols span line 45; attaching to the outer one loses the localisation."""
    graph = _graph()
    m = _mutation(PROJECT, graph, {"results": [_result("py.sqli", "app/db.py", 45)]})
    inner = next(n for n in graph.nodes if _props(n).get("name") == "run_query")
    assert [e.source_id for e in _edges(m, FLAGGED_BY)] == [inner.id]


def test_a_line_no_symbol_covers_falls_back_to_that_files_node() -> None:
    graph = _graph()
    m = _mutation(PROJECT, graph, {"results": [_result("py.conf", "app/db.py", 3)]})
    file_node = next(n for n in graph.nodes if "File" in n.labels)
    assert [e.source_id for e in _edges(m, FLAGGED_BY)] == [file_node.id]


def test_a_path_the_graph_never_walked_gets_a_minted_stand_in_subject() -> None:
    """The walk skips dotfiles, so a finding there would otherwise be invisible to the tools."""
    m = _mutation(PROJECT, _graph(), {"results": [_result("yaml.secret", ".github/ci.yml", 2)]})
    minted = _nodes_labelled(m, LOCATION_LABEL)
    assert [_props(n)["filePath"] for n in minted] == [".github/ci.yml"]
    assert [e.source_id for e in _edges(m, FLAGGED_BY)] == [minted[0].id]


def test_one_rule_cited_by_many_findings_is_one_rule_node() -> None:
    m = _mutation(PROJECT, _graph(), {"results": [_result("py.sqli", "app/db.py", 45),
                                                  _result("py.sqli", "app/views.py", 5)]})
    assert len(_nodes_labelled(m, RULE_LABEL)) == 1
    assert len(_nodes_labelled(m, FINDING_LABEL)) == 2


def test_two_findings_on_the_same_rule_and_line_stay_two_nodes() -> None:
    """Semgrep can report the same rule twice on one line; collapsing them would lose a finding."""
    m = _mutation(PROJECT, _graph(), {"results": [_result("py.sqli", "app/db.py", 45),
                                                  _result("py.sqli", "app/db.py", 45)]})
    assert len(_nodes_labelled(m, FINDING_LABEL)) == 2


_TRACE = {
    "taint_source": [["CliLoc", [{"path": "app/views.py", "start": {"line": 5}}, "request.args"]]],
    "intermediate_vars": [{"path": "app/db.py", "start": {"line": 45}}],
    "taint_sink": [["CliLoc", [{"path": "app/db.py", "start": {"line": 45}}, "execute"]]],
}


def test_a_dataflow_trace_becomes_ordered_role_carrying_edges() -> None:
    m = _mutation(PROJECT, _graph(),
                  {"results": [_result("py.sqli", "app/db.py", 45, trace=_TRACE)]})
    steps = sorted((e.properties.to_dict()["step"], e.properties.to_dict()["role"])
                   for e in _edges(m, TRACE_TOUCHES))
    assert [role for _, role in steps] == ["source", "intermediate", "sink"]


def test_a_trace_step_the_graph_cannot_resolve_is_dropped_not_faked() -> None:
    trace = {"taint_source": [{"path": "vendor/gone.py", "start": {"line": 1}}],
             "taint_sink": [{"path": "app/db.py", "start": {"line": 45}}]}
    m = _mutation(PROJECT, _snapshot(_symbol("s", "app/db.py", 40, 50, "run_query")),
                  {"results": [_result("py.sqli", "app/db.py", 45, trace=trace)]})
    assert [e.properties.to_dict()["role"] for e in _edges(m, TRACE_TOUCHES)] == ["sink"]


def test_a_malformed_trace_costs_the_trace_not_the_finding() -> None:
    m = _mutation(PROJECT, _graph(),
                  {"results": [_result("py.sqli", "app/db.py", 45, trace={"taint_sink": "nope"})]})
    assert len(_nodes_labelled(m, FINDING_LABEL)) == 1
    assert not _edges(m, TRACE_TOUCHES)


def test_a_result_with_no_location_is_dropped_rather_than_anchored_anywhere() -> None:
    m = _mutation(PROJECT, _graph(), {"results": [{"check_id": "x", "extra": {}},
                                                  _result("ok", "app/db.py", 45)]})
    assert [_props(n)["ruleId"] for n in _nodes_labelled(m, FINDING_LABEL)] == ["ok"]


def test_the_scan_node_is_written_even_when_there_is_nothing_to_report() -> None:
    """GraphSemgrepCoverage must always have a row, or an absent scan looks like a clean scan."""
    m = _mutation(PROJECT, _graph(), {"results": []})
    scan = _nodes_labelled(m, SCAN_LABEL)[0]
    assert _props(scan)["complete"] is True
    assert _props(scan)["findingCount"] == 0


def test_semgreps_own_errors_make_the_scan_incomplete() -> None:
    m = _mutation(PROJECT, _graph(), {"results": [_result("py.sqli", "app/db.py", 45)],
                                      "errors": [{"message": "timeout"}],
                                      "paths": {"skipped": [{"path": "big.min.js"}]}})
    scan = _props(_nodes_labelled(m, SCAN_LABEL)[0])
    assert scan["complete"] is False
    assert (scan["errorCount"], scan["skippedCount"]) == (1, 1)


def test_the_finding_cap_drops_the_least_severe_and_says_so() -> None:
    errors = [_result(f"e{i}", "app/db.py", 45, severity="ERROR")
              for i in range(MAX_FINDING_NODES)]
    infos = [_result(f"i{i}", "app/db.py", 45, severity="INFO") for i in range(5)]
    m = _mutation(PROJECT, _graph(), {"results": [*infos, *errors]})
    kept = {_props(n)["severity"] for n in _nodes_labelled(m, FINDING_LABEL)}
    scan = _props(_nodes_labelled(m, SCAN_LABEL)[0])
    assert kept == {"ERROR"}
    assert len(_nodes_labelled(m, FINDING_LABEL)) == MAX_FINDING_NODES
    assert scan["complete"] is False
    assert "MAX_FINDING_NODES" in scan["note"]


def test_the_mutation_still_validates_as_a_snapshot() -> None:
    """Every edge endpoint must exist, or the SDK rejects the whole graph at publication."""
    graph = _graph()
    m = _mutation(PROJECT, graph,
                  {"results": [_result("py.sqli", "app/db.py", 45, trace=_TRACE),
                               _result("yaml.secret", ".github/ci.yml", 2)]})
    GraphSnapshot(project=_META, snapshot_id=SnapshotId("s2"), analysis_version=_VERSION,
                  nodes=(*graph.nodes, *m.nodes), edges=m.edges)


def _context(graph: GraphSnapshot, *, cancelled: bool = False, seconds: float = 300.0,
             source_path: str | None = "/tmp/demo") -> PluginContext:
    token = CancellationToken()
    if cancelled:
        token.cancel()
    return PluginContext(
        ProjectMetadata(project_id=PROJECT, display_name="demo", source_path=source_path),
        graph, None, BufferedPluginReporter(), token, FrozenMap(),
        time.monotonic() + seconds)


def _only_scan(mutation: GraphMutation) -> dict:
    assert [n.labels for n in mutation.nodes] == [(SCAN_LABEL,)]
    assert not mutation.edges
    return mutation.nodes[0].properties.to_dict()


@pytest.mark.parametrize(("kwargs", "expected"), [
    ({"cancelled": True}, "cancelled"),
    ({"source_path": None}, "no source path"),
    ({"seconds": 1.0}, "floor a Semgrep scan needs"),
])
def test_a_refusal_degrades_to_a_scan_node_rather_than_raising(kwargs, expected) -> None:
    """A raising enricher costs the whole graph, so every refusal must be reported, not thrown."""
    enricher = SemgrepEnricher(configs=(Path(__file__),))
    scan = _only_scan(enricher.enrich(_context(_graph(), **kwargs)))
    assert scan["complete"] is False
    assert expected in scan["note"]


def test_no_rules_at_all_degrades_with_the_reason() -> None:
    scan = _only_scan(SemgrepEnricher().enrich(_context(_graph())))
    assert "no local rule files and no rulesets" in scan["note"]


def test_a_missing_semgrep_executable_degrades_with_the_reason(tmp_path: Path) -> None:
    """The variant must be installable on a host with no semgrep; the tools then report absence."""
    enricher = SemgrepEnricher(configs=(Path(__file__),),
                               executable="vvah-semgrep-does-not-exist")
    scan = _only_scan(enricher.enrich(_context(_graph(), source_path=str(tmp_path))))
    assert "FileNotFoundError" in scan["note"]


def test_a_report_that_never_appears_names_the_exit_code(tmp_path: Path) -> None:
    enricher = SemgrepEnricher(configs=(Path(__file__),), executable="false")
    scan = _only_scan(enricher.enrich(_context(_graph(), source_path=str(tmp_path))))
    assert "semgrep exited 1 without a report" in scan["note"]


def test_a_degraded_scan_warns_and_counts_separately_from_a_healthy_one(tmp_path, caplog) -> None:
    """the reason only ever reached a graph node, and the ran-counter looked healthy."""
    from vvaharness.util.counters import COUNTERS
    from vvaharness.util.events import Event

    before = COUNTERS.snapshot().get("semgrep_scan_degraded", 0)
    enricher = SemgrepEnricher(configs=(Path(__file__),), executable="false")
    with caplog.at_level("WARNING"):
        scan = _only_scan(enricher.enrich(_context(_graph(), source_path=str(tmp_path))))
    assert "without a report" in scan["note"]
    assert COUNTERS.snapshot().get("semgrep_scan_degraded", 0) == before + 1
    warned = [r for r in caplog.records if Event.SEMGREP_SCAN_DEGRADED.value in r.getMessage()]
    assert warned, "a degraded Semgrep scan must reach the operator, not just the graph"
    assert "semgrep" in warned[0].msg.get("remedy", "")


def _fake_semgrep(tmp_path: Path, exit_code: int, document: dict) -> str:
    """A stand-in `semgrep` that writes *document* to its --output path, then exits *exit_code*."""
    import json

    report = tmp_path / "canned-report.json"
    report.write_text(json.dumps(document), encoding="utf-8")
    script = tmp_path / "fake-semgrep"
    script.write_text(
        "#!/bin/sh\n"
        'while [ $# -gt 0 ]; do [ "$1" = --output ] && cp "' + str(report) + '" "$2"; shift; done\n'
        f"exit {exit_code}\n", encoding="utf-8")
    script.chmod(0o755)
    return str(script)


def test_a_report_from_a_scan_that_did_not_finish_warns(tmp_path, caplog) -> None:
    """A rule Semgrep cannot load stops the whole scan, yet it still writes a report listing the
    error, so a file on disk is not a successful scan: the exit code says which it was."""
    from vvaharness.util.counters import COUNTERS
    from vvaharness.util.events import Event

    failed = {"results": [], "errors": [{"type": "InvalidRuleSchemaError", "level": "error"},
                                        {"type": ["PartialParsing", []], "level": "warn"}]}
    before = COUNTERS.snapshot()
    enricher = SemgrepEnricher(configs=(Path(__file__),),
                               executable=_fake_semgrep(tmp_path, 7, failed))
    with caplog.at_level("WARNING"):
        scan = _only_scan(enricher.enrich(_context(_graph(), source_path=str(tmp_path))))
    assert scan["note"] == "semgrep exited 7: InvalidRuleSchemaError, PartialParsing"
    assert scan["complete"] is False
    after = COUNTERS.snapshot()
    assert after.get("semgrep_scan_incomplete", 0) == before.get("semgrep_scan_incomplete", 0) + 1
    assert after.get("semgrep_scan_degraded", 0) == before.get("semgrep_scan_degraded", 0)
    assert any(Event.SEMGREP_SCAN_INCOMPLETE.value in r.getMessage() for r in caplog.records)


def test_a_finished_scan_with_per_file_errors_does_not_warn(tmp_path, caplog) -> None:
    """A file Semgrep could not parse keeps the exit code at 0: that is coverage, not failure."""
    from vvaharness.util.events import Event

    parsed = {"results": [], "errors": [{"type": "Syntax error", "level": "warn"}]}
    enricher = SemgrepEnricher(configs=(Path(__file__),),
                               executable=_fake_semgrep(tmp_path, 0, parsed))
    with caplog.at_level("WARNING"):
        scan = _only_scan(enricher.enrich(_context(_graph(), source_path=str(tmp_path))))
    assert scan["note"] == "ok" and scan["errorCount"] == 1 and scan["complete"] is False
    assert not any(Event.SEMGREP_SCAN_INCOMPLETE.value in r.getMessage()
                   for r in caplog.records)


def test_a_refusal_also_warns_rather_than_only_landing_in_the_graph(caplog) -> None:
    """A refusal (no rules configured) is as invisible as a failure if it only writes a node."""
    from vvaharness.util.events import Event

    with caplog.at_level("WARNING"):
        scan = _only_scan(SemgrepEnricher().enrich(_context(_graph())))
    assert scan["note"]
    assert any(Event.SEMGREP_SCAN_DEGRADED.value in r.getMessage() for r in caplog.records)


def test_the_enricher_satisfies_the_sdk_protocol_and_runs_after_derivation() -> None:
    enricher = SemgrepEnricher(configs=(Path(__file__),))
    assert isinstance(enricher, GraphEnricher)
    assert enricher.metadata.phase is PluginPhase.POST_DERIVATION
    assert enricher.metadata.name == "semgrep"


_LABELS = {SCAN_LABEL, FINDING_LABEL, RULE_LABEL}
_RELATIONSHIPS = {FLAGGED_BY, DETECTED_BY, TRACE_TOUCHES}


def _tool_queries() -> str:
    return "\n".join(v for k, v in vars(semgrep_tools).items()
                     if k.isupper() and isinstance(v, str))


def test_every_label_and_relationship_the_tools_query_is_one_the_enricher_writes() -> None:
    """The tools and the enricher are one contract; a rename on either side silently empties them."""
    queries = _tool_queries()
    assert {m for m in re.findall(r":(Semgrep[A-Za-z]+)", queries)} <= _LABELS
    assert {m for m in re.findall(r"\[(?:\w+)?:([A-Z_]+)\]", queries)} <= _RELATIONSHIPS | {"CALLS"}


def test_every_property_the_tools_read_off_a_semgrep_node_is_one_the_enricher_writes() -> None:
    """A property key mismatch returns rows of nulls, which reads as 'Semgrep found nothing'."""
    m = _mutation(PROJECT, _graph(),
                  {"results": [_result("py.sqli", "app/db.py", 45, cwe=["CWE-89"], trace=_TRACE)]})
    written = {k for n in m.nodes for k in _props(n)}
    written |= {k for e in m.edges for k in e.properties.to_dict()}
    read = set(re.findall(r"\b(?:f|r|s|trace)\.([a-zA-Z]+)", _tool_queries()))
    assert read <= written, f"queried but never written: {sorted(read - written)}"


_ROOT = "/build/ci/checkout"


def test_semgreps_absolute_paths_resolve_against_the_graphs_relative_ones() -> None:
    """Semgrep reports absolute paths; the graph stores repo-relative. Regression pin.

    Without normalisation every finding fell through to a minted SemgrepLocation, so FLAGGED_BY
    never reached a symbol and GraphSemgrepSinkCallers could never answer reachability. The
    fallback made it degrade silently instead of failing, which is why fixtures missed it."""
    graph = _graph()
    absolute = _result("py.sqli", f"{_ROOT}/app/db.py", 45)
    m = _mutation(PROJECT, graph, {"results": [absolute]}, _ROOT)
    inner = next(n for n in graph.nodes if _props(n).get("name") == "run_query")
    assert [e.source_id for e in _edges(m, FLAGGED_BY)] == [inner.id]
    assert not _nodes_labelled(m, LOCATION_LABEL)


def test_the_finding_node_stores_the_path_the_model_will_ask_for() -> None:
    """The model has repo-relative paths from the DTOs, so GraphSemgrepFindings is keyed on those."""
    m = _mutation(PROJECT, _graph(), {"results": [_result("r", f"{_ROOT}/app/db.py", 45)]}, _ROOT)
    assert _props(_nodes_labelled(m, FINDING_LABEL)[0])["filePath"] == "app/db.py"


def test_an_absolute_trace_step_resolves_too() -> None:
    trace = {"taint_source": [{"path": f"{_ROOT}/app/views.py", "start": {"line": 5}}],
             "taint_sink": [{"path": f"{_ROOT}/app/db.py", "start": {"line": 45}}]}
    m = _mutation(PROJECT, _graph(),
                  {"results": [_result("py.sqli", f"{_ROOT}/app/db.py", 45, trace=trace)]}, _ROOT)
    assert sorted(e.properties.to_dict()["role"] for e in _edges(m, TRACE_TOUCHES)) == [
        "sink", "source"]


@pytest.mark.parametrize(("path", "root", "expected"), [
    (f"{_ROOT}/app/db.py", _ROOT, "app/db.py"),
    ("app/db.py", _ROOT, "app/db.py"),
    ("./app/db.py", _ROOT, "app/db.py"),
    ("/elsewhere/app/db.py", _ROOT, "/elsewhere/app/db.py"),
    ("app/db.py", "", "app/db.py"),
])
def test_path_normalisation_cases(path, root, expected) -> None:
    """A path outside the repo stays absolute rather than being mangled into a wrong relative one."""
    assert relative_path(path, root) == expected


def test_a_repo_path_that_crosses_a_symlink_still_relativises(tmp_path) -> None:
    """semgrep reports the path it was given, so only one side being resolved dropped all."""
    real = tmp_path / "real"
    (real / "app").mkdir(parents=True)
    (real / "app" / "db.py").write_text("x = 1\n", encoding="utf-8")
    link = tmp_path / "via-link"
    link.symlink_to(real)

    assert relative_path(f"{link}/app/db.py", str(link)) == "app/db.py"
    assert relative_path(f"{real}/app/db.py", str(link)) == "app/db.py"


def test_a_path_truly_outside_the_repo_is_reported_not_silently_dropped(tmp_path, caplog) -> None:
    """The old code returned an unusable absolute path with no signal; S5 then dropped it quietly."""
    from vvaharness.util.counters import COUNTERS
    from vvaharness.util.events import Event

    before = COUNTERS.snapshot().get("semgrep_path_outside_repo", 0)
    with caplog.at_level("WARNING"):
        kept = relative_path("/etc/hosts", str(tmp_path))
    assert kept == "/etc/hosts"
    assert COUNTERS.snapshot().get("semgrep_path_outside_repo", 0) == before + 1
    assert any(Event.SEMGREP_PATH_NOT_RELATIVE.value in r.getMessage() for r in caplog.records)
