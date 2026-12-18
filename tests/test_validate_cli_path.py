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

"""Validation backend pins the claude executable (CWE-426/427).

VVAHARNESS_CLAUDE_BINARY was previously read into config and then DROPPED — the
SDK resolved a bare 'claude' against PATH. These tests lock in that (a) the
configured binary is resolved to an absolute path and (b) it reaches the SDK as
ClaudeAgentOptions.cli_path, so the override is actually effective."""
import asyncio
import subprocess
import sys
from pathlib import Path

import pytest
from claude_agent_sdk import create_sdk_mcp_server
from claude_agent_sdk._internal.transport import subprocess_cli

from vvaharness.backends.harness import HarnessCLINotFoundError, OneShotOptions, StreamingOptions
from vvaharness.backends.harness.claude.options import (
    build_oneshot_sdk_options,
    build_streaming_sdk_options,
)
from vvaharness.backends.llm import agent_sdk, cli_mcp
from vvaharness.validation.session import launcher


def test_resolve_binary_explicit_existing_path(tmp_path):
    p = tmp_path / "claude"
    p.write_text("#!/bin/sh\n", encoding="utf-8")
    assert launcher._resolve_binary(str(p)) == str(p)


def test_resolve_binary_bare_name_resolved_to_abs(monkeypatch):
    monkeypatch.setenv("PATH", "/opt/bin")
    monkeypatch.setattr(launcher.shutil, "which", lambda n: "/opt/bin/claude")
    assert launcher._resolve_binary("claude") == "/opt/bin/claude"


def test_resolve_binary_unresolvable_fails_closed(monkeypatch):
    monkeypatch.setattr(launcher.shutil, "which", lambda n: None)
    with pytest.raises(HarnessCLINotFoundError):
        launcher._resolve_binary("claude-nope")


def test_resolve_binary_ignores_planted_cwd_and_relative_path_entries(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    installed = tmp_path / "installed"
    repo.mkdir()
    installed.mkdir()
    planted = repo / "claude"
    planted.write_text("not executed")
    planted.chmod(0o755)
    trusted = installed / "claude"
    trusted.write_text("not executed")
    trusted.chmod(0o755)
    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", launcher.os.pathsep.join(
        ["", ".", "relative-bin", str(repo), str(installed)]))
    assert launcher._resolve_binary("claude") == str(trusted)


@pytest.mark.parametrize("binary", ["./claude", "bin/claude", "bin\\claude", "C:claude", ""])
def test_resolve_binary_rejects_relative_configured_paths(binary):
    with pytest.raises(HarnessCLINotFoundError):
        launcher._resolve_binary(binary)


def test_resolve_binary_missing_absolute_path_fails_closed(tmp_path):
    with pytest.raises(HarnessCLINotFoundError):
        launcher._resolve_binary(str(tmp_path / "missing"))


def test_resolve_binary_which_receives_absolute_candidates(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    installed = tmp_path / "installed"
    repo.mkdir()
    installed.mkdir()
    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", str(installed))
    seen = []

    def windows_style_which(candidate):
        seen.append(candidate)
        return str(installed / "claude.CMD")

    monkeypatch.setattr(launcher.shutil, "which", windows_style_which)
    assert launcher._resolve_binary("claude") == str(installed / "claude.CMD")
    assert seen == [str(installed / "claude")]


def test_resolve_binary_refuses_symlink_into_cwd(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    installed = tmp_path / "installed"
    repo.mkdir()
    installed.mkdir()
    planted = repo / "claude"
    planted.write_text("not executed")
    planted.chmod(0o755)
    (installed / "claude").symlink_to(planted)
    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", str(installed))
    with pytest.raises(HarnessCLINotFoundError):
        launcher._resolve_binary("claude")


def test_deepagents_options_do_not_discover_claude(tmp_path, monkeypatch):
    from vvaharness.validation.config import load_config
    from vvaharness.validation.models import Manifest

    config = load_config()
    config.agent.via = "deepagents"

    def unexpected_lookup(*args, **kwargs):
        pytest.fail("DeepAgents must not discover the Claude executable")

    monkeypatch.setattr(launcher, "_resolve_binary", unexpected_lookup)
    for persona in launcher._personas(config):
        options = launcher.build_persona_options(
            config, Manifest(jira_key="TEST-1", session_id="s1"),
            tmp_path, tmp_path / "out", persona)
        assert options.cli_path is None


def test_oneshot_options_sets_cli_path():
    o = OneShotOptions(model="m", cwd=Path("."), cli_path="/abs/claude")
    opts = build_oneshot_sdk_options(o)
    assert opts.cli_path == "/abs/claude"


def test_oneshot_options_cli_path_defaults_none():
    o = OneShotOptions(model="m", cwd=Path("."))
    opts = build_oneshot_sdk_options(o)
    assert opts.cli_path is None      # untouched -> SDK default resolution


def test_streaming_options_sets_cli_path():
    o = StreamingOptions(model="m", cwd=Path("."), cli_path="/abs/claude")
    opts = build_streaming_sdk_options(o)
    assert opts.cli_path == "/abs/claude"


def _connect_and_capture_spawn_kwargs(monkeypatch, opts) -> dict:
    """Connect a SubprocessCLITransport with open_process captured; return the
    kwargs the SDK would have spawned the child process with."""
    seen: dict[str, object] = {}

    async def _capture(_cmd, **kwargs):
        seen.update(kwargs)
        raise RuntimeError("captured")

    monkeypatch.setattr(subprocess_cli.anyio, "open_process", _capture)
    with pytest.raises(subprocess_cli.CLIConnectionError):
        asyncio.run(subprocess_cli.SubprocessCLITransport("x", opts).connect())
    return seen


def test_harness_spawned_cli_env_pins_no_refusal_resend_over_ambient(monkeypatch):
    keys = ("CLAUDE_CODE_DISABLE_REFUSAL_RETRY", "CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK")
    for key in keys:
        monkeypatch.setenv(key, "0")
    monkeypatch.setenv("CLAUDE_AGENT_SDK_SKIP_VERSION_CHECK", "1")
    o = StreamingOptions(model="m", cwd=Path("."), cli_path=sys.executable,
                         env={"CLAUDE_CODE_DISABLE_REFUSAL_RETRY": "0"})
    opts = build_streaming_sdk_options(o)
    seen = _connect_and_capture_spawn_kwargs(monkeypatch, opts)
    assert {key: seen["env"][key] for key in keys} == dict.fromkeys(keys, "1")


def _s11():
    return build_streaming_sdk_options(
        StreamingOptions(model="m", cwd=Path("."), cli_path=sys.executable))


def _bridge():
    return cli_mcp._build_options(
        model="m", system_prompt=None, allowed_tools=["Read"], cwd=".", mcp_tool_names=[],
        max_turns=None, max_budget_usd=None, effort=None, allow_shell=False,
        server=create_sdk_mcp_server("x", tools=[]))


def _remediate():
    return agent_sdk._build_options(
        model="m", system_prompt=None, allowed_tools=["Read"], cwd=".",
        max_budget_usd=None, max_turns=None)


@pytest.mark.parametrize("build", [_s11, _bridge, _remediate],
                         ids=["s11", "cli-bridge", "sdk-remediate"])
def test_sdk_spawned_cli_never_inherits_parent_stderr(monkeypatch, build):
    monkeypatch.setenv("CLAUDE_AGENT_SDK_SKIP_VERSION_CHECK", "1")
    opts = build()
    opts.cli_path = sys.executable
    seen = _connect_and_capture_spawn_kwargs(monkeypatch, opts)
    assert seen["stderr"] is subprocess.PIPE
