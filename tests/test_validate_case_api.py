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

"""sdk.validate: the in-memory S11 entry point, its refusals, and what it must not touch."""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

import vvaharness.sdk as sdk
from vvaharness.models import Finding, Remediation, VulnClass
from vvaharness.validation.case_api import (
    ENGINE,
    ValidationBusyError,
    ValidationCaseError,
    case_for,
    validate_case,
)

_DIFF = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-eval(x)\n+ast.literal_eval(x)\n"


def _finding(file: str = "app.py") -> Finding:
    return Finding(title="eval on request input", file=file, line_start=1,
                   vuln_class=VulnClass.INJECTION, description="eval reached from a route",
                   cwe="CWE-95", origin="test")


def _remediation(diff: str = _DIFF) -> Remediation:
    return Remediation(kind="diff_proposed", summary="swap eval for literal_eval", diff=diff)


def test_validate_is_exported_and_no_longer_raises_not_implemented() -> None:
    """The whole point: sdk.validate was a stub whose only statement was `raise`."""
    import inspect

    assert "validate" in sdk.__all__
    assert "NotImplementedError" not in inspect.getsource(sdk.validate)


def test_every_name_the_sdk_declares_resolves() -> None:
    """A name in __all__ that does not resolve breaks `from vvaharness.sdk import *`."""
    unresolved = [n for n in sdk.__all__ if not hasattr(sdk, n)]
    assert not unresolved, f"declared but missing: {unresolved}"


@pytest.mark.parametrize("name", ["Remediation", "Verdict", "MergeReadiness", "ScoringPolicy",
                                  "merge_readiness_for", "state_of"])
def test_the_sdk_exports_the_types_its_own_signatures_name(name: str) -> None:
    """remediate() returns Remediation and validate() returns Verdict; both must be nameable."""
    assert hasattr(sdk, name), f"{name} is used by the SDK's own API but not exported"


def test_case_for_builds_one_attempt_carrying_the_diff() -> None:
    """validate_case judges `case.attempts[-1]`, so the attempt must carry the diff it staged."""
    case = case_for(_finding(), _remediation())
    assert len(case.attempts) == 1
    assert case.attempts[-1].remediation.diff == _DIFF
    assert case.case_id


def test_a_repo_that_is_not_a_directory_is_refused(tmp_path: Path) -> None:
    """Refusals land before any workspace is staged or any token is spent."""
    with pytest.raises(ValidationCaseError, match="not a directory"):
        validate_case(_finding(), _remediation(), repo=tmp_path / "nope")


def test_a_remediation_with_no_diff_is_refused(tmp_path: Path) -> None:
    """`Remediation.diff` defaults to "", so a caller can hand over nothing to apply."""
    with pytest.raises(ValidationCaseError, match="no diff"):
        validate_case(_finding(), _remediation(diff=""), repo=tmp_path)


def test_a_finding_with_no_file_is_refused(tmp_path: Path) -> None:
    """Without a file there is no location to stage a workspace around."""
    with pytest.raises(ValidationCaseError, match="no file"):
        validate_case(_finding(file=""), _remediation(), repo=tmp_path)


def test_calling_from_inside_an_event_loop_raises_instead_of_deadlocking(tmp_path: Path) -> None:
    """`asyncio.run` refuses a running loop; say so clearly rather than surfacing its RuntimeError."""
    async def _inner() -> None:
        validate_case(_finding(), _remediation(), repo=tmp_path)

    with pytest.raises(ValidationBusyError, match="running event loop"):
        asyncio.run(_inner())


def test_the_busy_check_runs_after_the_cheap_refusals(tmp_path: Path) -> None:
    """A bad repo is reported as a bad repo even from a loop, not as a busy-loop error."""
    async def _inner() -> None:
        validate_case(_finding(), _remediation(), repo=tmp_path / "nope")

    with pytest.raises(ValidationCaseError):
        asyncio.run(_inner())


def test_the_engine_stamp_distinguishes_a_programmatic_verdict() -> None:
    """A verdict from the SDK must be tellable from one the CLI produced over a discovered case."""
    assert ENGINE == "vvaharness.sdk.validate"


def test_provenance_carries_reported_tokens() -> None:
    """prompt/completion/total tokens come from what the backend reported for THIS call."""
    from datetime import UTC, datetime

    from vvaharness.util.tokens import TOKENS
    from vvaharness.validation.case_api import _provenance

    spend_before = TOKENS.spend()
    TOKENS.add({"input_tokens": 30, "output_tokens": 6})
    stamp = _provenance(datetime.now(UTC), spend_before)
    assert (stamp.prompt_tokens, stamp.completion_tokens, stamp.total_tokens) == (30, 6, 36)


def test_provenance_leaves_tokens_absent_when_unreported() -> None:
    """No call happened between spend_before and now, so tokens must not read as a fake zero."""
    from datetime import UTC, datetime

    from vvaharness.util.tokens import TOKENS
    from vvaharness.validation.case_api import _provenance

    stamp = _provenance(datetime.now(UTC), TOKENS.spend())
    assert stamp.prompt_tokens is None
    assert stamp.completion_tokens is None
    assert stamp.total_tokens is None


def test_validate_case_writes_nothing_into_the_repo(tmp_path: Path, monkeypatch) -> None:
    """The SDK contract is read-only on the caller's tree; the CLI is what writes verdicts back."""
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "app.py").write_text("eval(input())\n")
    before = {p.relative_to(repo) for p in repo.rglob("*")}

    def _boom(*_args, **_kwargs):
        raise RuntimeError("stop before the model call")

    monkeypatch.setattr("vvaharness.validation.case_api.execute_plan", _boom)
    with pytest.raises(RuntimeError, match="stop before"):
        validate_case(_finding(), _remediation(), repo=repo)

    assert {p.relative_to(repo) for p in repo.rglob("*")} == before
