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

"""The S2 coverage trace the gates write."""
import json

from vvaharness.backends.harness.deepagents.file_coverage_gate import FileCoverageGate
from vvaharness.util import coverage_log


def _lines(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_write_is_a_noop_until_a_trace_is_open(tmp_path):
    coverage_log.close()
    coverage_log.write({"phase": "x"})
    path = tmp_path / "c.jsonl"
    coverage_log.init(path)
    coverage_log.write({"phase": "y"})
    coverage_log.close()
    coverage_log.write({"phase": "z"})
    assert [e["phase"] for e in _lines(path)] == ["y"]
    assert "ts_ns" in _lines(path)[0]


def test_a_gate_traces_its_start_credits_and_pass(tmp_path):
    path = tmp_path / "c.jsonl"
    coverage_log.init(path)
    scope = {"a.py", "b.py"}
    gate = FileCoverageGate(scope=frozenset(scope), repo_root=str(tmp_path))
    gate.note_tool_result("ReadFiles", {}, json.dumps({"files": {"a.py": "x"}}))
    gate.note_tool_result("ReadFiles", {}, json.dumps({"files": {"b.py": "x"}}))
    coverage_log.close()
    events = _lines(path)
    assert [e["phase"] for e in events] == ["start", "credit", "credit", "passed"]
    assert {e["key"] for e in events if e["phase"] == "credit"} == scope
    assert all(e["basis"] == "read" and e["detail"] == "" for e in events if e["phase"] == "credit")
    assert all(e["gate"] == "coverage" and e["stage"] == "s2" for e in events)


def test_a_scan_whose_gates_never_ran_writes_no_trace(tmp_path):
    path = tmp_path / "c.jsonl"
    coverage_log.init(path)
    coverage_log.close()
    assert not path.exists()


def test_an_unwritable_trace_is_logged_and_dropped(tmp_path, monkeypatch):
    warned = []
    monkeypatch.setattr(coverage_log._log, "warning", lambda *a, **k: warned.append(k))
    coverage_log.init(tmp_path / "missing-dir" / "c.jsonl")
    coverage_log.write({"phase": "start"})
    coverage_log.write({"phase": "credit"})
    coverage_log.close()
    assert len(warned) == 1 and "missing-dir" in warned[0]["path"]


def test_trace_strings_are_redacted_and_paths_stay_readable(tmp_path):
    path = tmp_path / "c.jsonl"
    coverage_log.init(path)
    coverage_log.write({"phase": "credit", "key": "src/access_token.py",
                        "detail": "1 matched line, pattern 'AKIAIOSFODNN7EXAMPLE'"})
    coverage_log.close()
    event = _lines(path)[0]
    assert event["key"] == "src/access_token.py"
    assert "AKIAIOSFODNN7EXAMPLE" not in event["detail"] and "REDACTED" in event["detail"]
