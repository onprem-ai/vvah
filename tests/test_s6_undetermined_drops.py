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

"""VERIFY_ERROR and GUARDRAIL_BLOCKED drops are counted as undetermined coverage loss."""
from __future__ import annotations

from vvaharness.models import VulnClass
from vvaharness.models.scan.findings import DroppedFinding
from vvaharness.models.scan.report import FinalReport


def _dropped(reason: str) -> DroppedFinding:
    return DroppedFinding(
        file="src/app.py", line=10, vuln_class=VulnClass.INJECTION,
        title="SQL injection in handler", chunk_id="chunk-01", reason=reason)


def test_undetermined_drop_count_still_includes_verify_error_and_guardrail():
    rep = FinalReport(repo_root="/x", findings=[], chains=[], summary="s",
                      dropped=[_dropped("VERIFY_ERROR"), _dropped("GUARDRAIL_BLOCKED")])
    assert rep._undetermined_drop_count() == 2


def test_a_verdict_held_below_the_floor_is_undetermined_but_is_not_a_verifier_error():
    rep = FinalReport(repo_root="/x", findings=[], chains=[], summary="s",
                      dropped=[_dropped("UNCONFIRMED"), _dropped("VERIFY_ERROR")])
    assert rep._undetermined_drop_count() == 2
    assert rep._verifier_error_count() == 1


def test_undetermined_drop_count_excludes_false_positive():
    rep = FinalReport(repo_root="/x", findings=[], chains=[], summary="s",
                      dropped=[_dropped("FALSE_POSITIVE")])
    assert rep._undetermined_drop_count() == 0
