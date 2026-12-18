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

"""S10 fix mode on `via: cli`: schema-validated verdict + write confinement.

The deepagents branch gets all of this from `StreamingOptions` (a ToolPolicy that
strips Bash, `writable_paths` jailed under the repo, a forced `response_model`). The
`via: cli` branch had none of it: edits happened under `--permission-mode acceptEdits`
with the CLI's FULL default toolset available, the verdict was salvaged out of free
text, and the target repo's own `.claude/settings.json` / `.mcp.json` were loaded into
the fix session — so a scanned repository could re-grant Bash to the agent editing it.

Everything here reads the argv `cli.agentic()` builds, with the subprocess mocked. No
`claude` process, no network, no model spend.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from vvaharness.backends.llm import cli as claude_cli
from vvaharness.remediation_agent import plugin_runner
from vvaharness.remediation_agent.models import RemediationVerdict
from vvaharness.util import write_jail


@pytest.fixture(autouse=True)
def _fresh_warnings():
    claude_cli._WARNED_CAPS.clear()
    plugin_runner._WARNED_CLI_REDACTION.clear()
    yield
    claude_cli._WARNED_CAPS.clear()
    plugin_runner._WARNED_CLI_REDACTION.clear()


def _caps(monkeypatch, **over):
    caps = {"effort": True, "max_turns": False, "max_budget": True,
            "json_schema": True, "tools": True, "disallowed_tools": True,
            "permission_prompts": True, "strict_mcp_config": True,
            "setting_sources": True, "disable_slash_commands": True,
            "settings": True,
            "permission_modes": {"acceptEdits", "auto", "default", "dontAsk",
                                 "manual", "plan", "bypassPermissions"},
            "probed": True}
    caps.update(over)
    monkeypatch.setattr(claude_cli.discovery, "_cli_capabilities", lambda: caps)
    # /repo does not exist; the hook's own self-test runs for real in tests/test_write_jail.py
    monkeypatch.setattr(write_jail, "_require_blocking", lambda command, root: None)


def _verdict_envelope():
    """A terminal event carrying a schema-valid verdict, as --json-schema produces."""
    payload = {"finding_index": 1, "status": "Fixed",
               "summary": "parameterised the query",
               "files_changed": ["app/db.py"]}
    return json.dumps([
        {"type": "result", "result": json.dumps(payload),
         "structured_output": payload, "usage": {}, "num_turns": 3},
    ])


def _capture(monkeypatch, stdout=None):
    seen = {}

    def fake_rwr(cmd, *, label, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(
            ["claude"], 0, stdout if stdout is not None else _verdict_envelope(), "")

    monkeypatch.setattr(claude_cli.retry, "_run_with_retry", fake_rwr)
    return seen


def _target(index=1):
    from vvaharness.models import Finding
    from vvaharness.remediation_agent.target import RemediationTarget

    return RemediationTarget(
        finding=Finding(title="SQLi", file="app/db.py", line_start=10,
                        vuln_class="injection"),
        index=index)


def _cfg(allowed_tools=None):
    return SimpleNamespace(
        models=SimpleNamespace(remediate=SimpleNamespace(id="claude-x", via="cli")),
        step_remediate=SimpleNamespace(max_budget_usd=10.0, max_turns=40,
                                       allowed_tools=allowed_tools),
        sdk=None, openai=None,
    )


def _run(monkeypatch, mode="fix", allowed_tools=None, stdout=None):
    seen = _capture(monkeypatch, stdout=stdout)
    _caps(monkeypatch)
    cfg = _cfg(allowed_tools)
    raw = plugin_runner._invoke_cli(
        "FIX THIS", cfg=cfg, repo=Path("/repo"), mode=mode,
        verbose=False, tag="t")
    return seen["cmd"], raw


def _flag_values(cmd, flag):
    """Every argv token following *flag* up to the next `--`-prefixed token."""
    if flag not in cmd:
        return None
    i = cmd.index(flag) + 1
    out = []
    while i < len(cmd) and not cmd[i].startswith("--"):
        out.append(cmd[i])
        i += 1
    return out


# ── PART A: schema-validated verdict ─────────────────────────────────────────

def test_fix_mode_forces_the_remediation_verdict_schema(monkeypatch):
    """--json-schema makes the CLI force StructuredOutput — the analogue of the
    deepagents branch's response_model=RemediationVerdict."""
    cmd, _ = _run(monkeypatch)
    schema = json.loads(_flag_values(cmd, "--json-schema")[0])
    assert set(RemediationVerdict.model_json_schema()["properties"]) == \
        set(schema["properties"])


def test_the_schema_valid_reply_coerces_on_the_first_try(monkeypatch):
    """The point of the schema: _coerce_verdict validates rather than salvages."""
    from vvaharness.remediation_agent.plugin_runner.helpers import _coerce_verdict

    _, raw = _run(monkeypatch)
    verdict = _coerce_verdict(raw, _target())
    assert isinstance(verdict, RemediationVerdict)
    assert verdict.finding_index == 1


def test_an_old_binary_omits_the_schema_and_names_what_is_lost(monkeypatch, capsys):
    seen = _capture(monkeypatch)
    _caps(monkeypatch, json_schema=False)
    cfg = _cfg()
    plugin_runner._invoke_cli("FIX", cfg=cfg, repo=Path("/repo"), mode="fix",
                              verbose=False, tag="t")
    assert "--json-schema" not in seen["cmd"]
    assert "not schema-validated" in capsys.readouterr().err


# ── PART B: write confinement ────────────────────────────────────────────────

def test_fix_mode_restricts_tool_availability_to_readers_plus_two_writers(monkeypatch):
    """`--tools` is the restriction; `--allowedTools` alone leaves 28 tools live.

    `--allowedTools Read Glob Grep` alone keeps Bash, Edit, Write, NotebookEdit and
    WebFetch AVAILABLE, so the permission classifier could approve them. Adding
    `--tools` cuts the session to exactly the named set.
    """
    cmd, _ = _run(monkeypatch, mode="fix")
    available = _flag_values(cmd, "--tools")[0].split(",")
    assert set(available) == {"Read", "Glob", "Grep", "Edit", "Write"}
    assert "Bash" not in available
    assert "NotebookEdit" not in available


def test_fix_mode_denies_bash_explicitly_too(monkeypatch):
    """Defence in depth behind the availability restriction; deny beats allow.

    Membership, not equality: the backend appends its own repo-internal Read denies
    (.git, checkpoints, security-scan) to the same flag — see test_cli_agentic_bounds.
    """
    cmd, _ = _run(monkeypatch, mode="fix")
    assert "Bash" in _flag_values(cmd, "--disallowedTools")


def test_s10_cli_denies_earlier_remediation_cases(monkeypatch):
    """S10 `via: cli` denies earlier cases and the non-ASCII folds of every deny name; this route has no hook."""
    cmd, _ = _run(monkeypatch, mode="report")
    deny = _flag_values(cmd, "--disallowedTools")
    assert "Read(./security-remediation/**)" in deny
    assert "Read(./.ſvn/**)" in deny
    assert "Read(./ſecurity-scan/**)" in deny
    assert "Read(./chec\u212apoints/**)" in deny


def test_a_configured_bash_grant_is_stripped_in_fix_mode(monkeypatch):
    """RELEASE NOTE: an operator with Bash in step_remediate.allowed_tools loses it.

    This matches the deepagents branch, which also strips Bash from the fix session
    (`tools = tuple(t for t in _tools(cfg) if t != "Bash")`), so the two routes now
    agree rather than via:cli being the permissive one.
    """
    cmd, _ = _run(monkeypatch, mode="fix",
                  allowed_tools=["Read", "Grep", "Bash"])
    assert "Bash" not in _flag_values(cmd, "--tools")[0].split(",")
    assert "Bash" not in _flag_values(cmd, "--allowedTools")


def test_fix_mode_auto_approves_edits_and_hard_denies_prompts(monkeypatch):
    """acceptEdits scopes writes to the working dir (no --add-dir ⇒ exactly the repo);
    --permission-prompts none turns anything else into a deny, not a hang."""
    cmd, _ = _run(monkeypatch, mode="fix")
    assert _flag_values(cmd, "--permission-mode") == ["acceptEdits"]
    assert _flag_values(cmd, "--permission-prompts") == ["none"]
    assert "--add-dir" not in cmd


def test_fix_mode_installs_the_write_jail_for_the_repo(monkeypatch):
    """--restricted confines writes by path; the hook refuses one that resolves outside."""
    cmd, _ = _run(monkeypatch, mode="fix")
    settings = json.loads(_flag_values(cmd, "--settings")[0])
    (entry,) = settings["hooks"]["PreToolUse"]
    assert {"Edit", "Write"} <= set(entry["matcher"].split("|"))
    assert entry["hooks"][0]["command"] == write_jail.hook_command(Path("/repo").resolve())


def test_report_mode_installs_no_write_jail(monkeypatch):
    cmd, _ = _run(monkeypatch, mode="report-only")
    assert "--settings" not in cmd


def test_fix_mode_refuses_a_binary_that_cannot_carry_the_write_jail(monkeypatch):
    _capture(monkeypatch)
    _caps(monkeypatch, settings=False)
    with pytest.raises(RuntimeError, match="--settings"):
        plugin_runner._invoke_cli("FIX", cfg=_cfg(), repo=Path("/repo"), mode="fix",
                                  verbose=False, tag="t")


def test_report_mode_gets_no_writer_and_no_accept_edits(monkeypatch):
    """report-only must not be able to edit the target at all."""
    cmd, _ = _run(monkeypatch, mode="report")
    available = _flag_values(cmd, "--tools")[0].split(",")
    assert "Edit" not in available and "Write" not in available
    assert _flag_values(cmd, "--permission-mode") == ["default"]


def test_the_target_repos_own_config_cannot_reach_the_fix_session(monkeypatch):
    """A scanned repo re-granting Bash to the agent editing it is a real hole today.

    Without --strict-mcp-config a target repo's `.mcp.json` server is
    spawned on the scan host, and its `.claude/commands` become slash commands.
    """
    cmd, _ = _run(monkeypatch, mode="fix")
    assert "--strict-mcp-config" in cmd
    assert _flag_values(cmd, "--setting-sources") == ["user"]
    assert "--disable-slash-commands" in cmd


def test_user_settings_stay_loaded_so_gateway_auth_keeps_working(monkeypatch):
    """`--setting-sources user`, never `--restricted`: apiKeyHelper lives in user
    settings and `--restricted` ignores them, which would break gateway auth."""
    cmd, _ = _run(monkeypatch, mode="fix")
    assert _flag_values(cmd, "--setting-sources") == ["user"]


@pytest.mark.parametrize("cap,flag", [
    ("tools", "--tools"),
    ("disallowed_tools", "--disallowedTools"),
    ("permission_prompts", "--permission-prompts"),
    ("strict_mcp_config", "--strict-mcp-config"),
    ("setting_sources", "--setting-sources"),
    ("disable_slash_commands", "--disable-slash-commands"),
])
def test_each_flag_degrades_independently_with_a_named_warning(monkeypatch, capsys,
                                                              cap, flag):
    """An old binary must still RUN (warn-don't-abort), naming the property lost.

    Detection is already complete by S10, so aborting here loses the fix for no gain —
    but the operator has to be told the guarantee is now conditional on CLI version.
    """
    seen = _capture(monkeypatch)
    _caps(monkeypatch, **{cap: False})
    cfg = _cfg()
    plugin_runner._invoke_cli("FIX", cfg=cfg, repo=Path("/repo"), mode="fix",
                              verbose=False, tag="t")
    assert flag not in seen["cmd"]
    err = capsys.readouterr().err
    assert "WARN" in err and cap.replace("_", "-") in err


# ── PART C: the degradation that cannot be closed ────────────────────────────

def test_fix_mode_announces_the_missing_redaction_split_once(monkeypatch, capsys):
    """Declared, not faked. A `--agents` fixer without tool-result rewriting and a
    dispatch guard would add turns and cost while buying no security property."""
    seen = _capture(monkeypatch)
    _caps(monkeypatch)
    cfg = _cfg()
    for _ in range(2):
        plugin_runner._invoke_cli("FIX", cfg=cfg, repo=Path("/repo"), mode="fix",
                                  verbose=False, tag="t")
    err = capsys.readouterr().err
    assert err.count("UNREDACTED, secrets included") == 1, "notice must fire once per process"
    # the CLI's native reads reach the provider raw, so the notice must never say otherwise
    assert "still redacted" not in err
    # And no fake subagent was smuggled in to paper over it.
    assert "--agents" not in seen["cmd"]


def test_report_mode_makes_no_redaction_claim(monkeypatch, capsys):
    """report-only never edits, so the split is irrelevant there — stay quiet."""
    _run(monkeypatch, mode="report")
    assert "UNREDACTED" not in capsys.readouterr().err


# ── routing ──────────────────────────────────────────────────────────────────

def test_invoke_routes_a_cli_remediate_role_to_the_hardened_path(monkeypatch):
    called = {}

    def _fake(user, **kw):
        called.update(kw)
        return "raw"

    monkeypatch.setattr(plugin_runner, "_invoke_cli", _fake)
    monkeypatch.setattr(plugin_runner, "_build_user", lambda *a, **kw: "USER")
    out = plugin_runner._invoke(_target(), _cfg(), Path("/repo"), "fix")
    assert out == "raw"
    assert called["mode"] == "fix"


@pytest.mark.parametrize("via", ["sdk", "openai"])
def test_invoke_leaves_the_sdk_and_openai_branches_untouched(monkeypatch, via):
    """Those routes have their own confinement story; this change must not reach them."""
    def _explode(*a, **kw):
        raise AssertionError("the cli branch must not run for via=" + via)

    monkeypatch.setattr(plugin_runner, "_invoke_cli", _explode)
    monkeypatch.setattr(plugin_runner, "_build_user", lambda *a, **kw: "USER")
    monkeypatch.setattr(plugin_runner, "agentic", lambda user, **kw: "legacy")
    cfg = _cfg()
    cfg.models.remediate = SimpleNamespace(id="m", via=via)
    assert plugin_runner._invoke(_target(), cfg, Path("/repo"), "fix") == "legacy"
