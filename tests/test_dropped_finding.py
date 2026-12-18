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

"""One DroppedFinding builder, with the same fields per stage as before it was shared."""
from vvaharness.models import DroppedFinding, Finding, Severity, VulnClass
from vvaharness.pipeline.stages import s6_verify
from vvaharness.pipeline.stages.s5 import dedup


def _finding(**over) -> Finding:
    base = {
        "chunk_id": "c1", "file": "app.py", "line_start": 12, "line_end": 14,
        "vuln_class": VulnClass.INJECTION, "title": "SQL built from input", "description": "d",
        "code_snippet": "x", "cwe": "CWE-89", "severity": Severity.HIGH,
        "site_key": "app.py:12:execute", "category": "injection-sink", "verdict_confidence": 8,
    }
    base.update(over)
    return Finding(**base)


def _plain(d: DroppedFinding) -> tuple:
    return (d.file, d.line, d.vuln_class, d.title, d.chunk_id, d.reason, d.detail)


def test_s5_and_s7_rows_carry_location_only():
    d = DroppedFinding.of(_finding(), "EXCLUDED", "test/mock/example path")
    assert _plain(d) == ("app.py", 12, VulnClass.INJECTION, "SQL built from input", "c1",
                         "EXCLUDED", "test/mock/example path")
    assert (d.site_key, d.cwe, d.severity, d.category, d.verdict_confidence) == ("", None, "", "", None)


def test_s5_prefilter_duplicate_rows_carry_identity():
    # A folded duplicate keeps its site key and CWE
    _, dropped = dedup.prefilter([_finding(), _finding(line_start=13, line_end=15)])
    assert [(d.reason, d.site_key, d.cwe) for d in dropped] == [
        ("DUPLICATE", "app.py:12:execute", "CWE-89")]


def test_s6_rows_carry_identity():
    d = s6_verify._drop(_finding(), "FALSE_POSITIVE", "parameterised")
    assert _plain(d)[5:] == ("FALSE_POSITIVE", "parameterised")
    assert (d.site_key, d.cwe, d.severity, d.category, d.verdict_confidence) == (
        "app.py:12:execute", "CWE-89", "high", "injection-sink", 8)
