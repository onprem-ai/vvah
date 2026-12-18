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

"""A line number in model or report text is read only from decimal digits that int() accepts."""
from __future__ import annotations

import pytest

from vvaharness.backends.harness.deepagents.sink_coverage_gate import _line_of
from vvaharness.diffscan.reconcile import _sink_line
from vvaharness.exploit_verification.mapping._signals import _split_ref
from vvaharness.models import Finding, VulnClass
from vvaharness.pipeline.stages.s9.typed_sarif import _ref_related_location


@pytest.mark.parametrize("tail", ["²", "12³", "①", "1" * 5000])
def test_a_superscript_digit_or_a_huge_number_is_no_line_number(tail):
    # str.isdigit() accepts the first three and int() refuses them; int() raises past 4,300 digits
    finding = Finding(title="t", file="app.py", line_start=3, vuln_class=VulnClass.INJECTION,
                      sink_ref=f"app.py:{tail}")
    assert _sink_line(finding) is None
    assert _line_of(tail) is None
    assert _split_ref(f"app.py:{tail}") == ("app.py", 0)
    assert "region" not in _ref_related_location("sink", f"app.py:{tail}")["physicalLocation"]
