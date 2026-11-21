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

"""The deny-by-default permission gate is ALWAYS wired into a validation session.

`build_validation_options` must unconditionally attach a PermissionsPolicy bound to the
staged workspace, and `build_streaming_sdk_options` must turn that into the SDK
`can_use_tool` callback. A regression that dropped `permissions` would silently run the
agent ungated against an untrusted repo, so this invariant is locked down here."""
from __future__ import annotations

from pathlib import Path

import pytest

from vvaharness.backends.harness import PermissionsPolicy
from vvaharness.backends.harness.claude.options import build_streaming_sdk_options
from vvaharness.backends.llm import tools as llm_tools
from vvaharness.util.counters import COUNTERS
from vvaharness.validation.config import load_config
from vvaharness.validation.models import Manifest
from vvaharness.validation.session.launcher import build_validation_options


def _options(workspace: Path):
    return build_validation_options(
        config=load_config(),
        manifest=Manifest(jira_key="TEST-1", session_id="s1"),
        workspace=workspace,
        output_dir=workspace / "out",
        system_prompt=None,
    )


def test_build_validation_options_always_sets_permissions(tmp_path: Path) -> None:
    options = _options(tmp_path)
    assert isinstance(options.permissions, PermissionsPolicy)
    # The gate confines writes/reads to the staged workspace, not some other dir.
    assert options.permissions.target_dir == tmp_path


def test_permissions_become_the_sdk_can_use_tool_gate(tmp_path: Path) -> None:
    sdk_opts = build_streaming_sdk_options(_options(tmp_path))
    assert sdk_opts.can_use_tool is not None


def test_session_log_dir_is_outside_the_staged_workspace(tmp_path: Path) -> None:
    """No session tool can read the live log: it must sit outside the staged copy it logs."""
    from vvaharness.validation.session.setup import validation_log_dir

    ws = tmp_path / "ws"
    log_dir = Path(_options(ws).env["VALIDATION_LOG_DIR"])
    assert not log_dir.is_relative_to(ws)
    assert log_dir == validation_log_dir(ws)


def test_streaming_options_install_a_read_jail_hook(tmp_path: Path) -> None:
    """S11 never restricts tool availability, so a hook is the only read confinement a
    streaming session gets — on `cli` and `sdk` alike."""
    import asyncio

    ws = tmp_path / "ws"
    ws.mkdir()
    opts = build_streaming_sdk_options(_options(ws))

    matchers = [m for m in (opts.hooks or {}).get("PreToolUse", [])
                if m.matcher and "Read" in m.matcher]
    assert len(matchers) == 1
    gate = matchers[0].hooks[0]

    denied = asyncio.run(gate({"tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"}},
                              "id", None))
    assert denied.get("hookSpecificOutput", {}).get("permissionDecision") == "deny"

    allowed = asyncio.run(gate({"tool_name": "Read", "tool_input": {"file_path": "diff.patch"}},
                               "id", None))
    assert allowed == {}


def test_read_jail_hook_still_denies_when_the_counter_raises(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A hook error is non-blocking in the CLI, so a failing diagnostic must not replace the deny;
    the failure is logged once per counter."""
    import asyncio

    ws = tmp_path / "ws"
    ws.mkdir()
    gate = next(m for m in build_streaming_sdk_options(_options(ws)).hooks["PreToolUse"]
                if m.matcher and "Read" in m.matcher).hooks[0]
    logged: list[str] = []

    def _raise(*_a: object, **_kw: object) -> None:
        raise OSError("counter sink unavailable")

    monkeypatch.setattr(COUNTERS, "bump", _raise)
    monkeypatch.setattr(llm_tools, "_WARNED_POST_SCAN_READ", set())
    monkeypatch.setattr(llm_tools.log, "warning", lambda event, **_kw: logged.append(event))
    for _ in range(2):
        denied = asyncio.run(gate(
            {"tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"}}, "id", None))
        assert denied["hookSpecificOutput"]["permissionDecision"] == "deny"

    assert len(logged) == 1
