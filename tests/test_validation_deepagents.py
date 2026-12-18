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

"""Contract and translation tests for the DeepAgents validation backend.

These tests do not hit real endpoints; they use stubbed LangGraph/LangChain
models to verify option translation, tool gating, message translation, the
host-run persona panel (``launch_session``: three persona sessions, no
orchestrator model), and real deepagents persona graphs driven by scripted
models.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import anyio
import pytest
from fixtures.deepagents_scaffolding import CRED, REFUSED, patch_models
from langchain.agents.structured_output import ToolStrategy
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import BaseModel

from vvaharness.backends.harness import (
    HarnessAssistantText,
    HarnessMessage,
    HarnessResult,
    HarnessSessionInit,
    HarnessToolResult,
    HarnessToolUse,
    PermissionsPolicy,
    StreamingOptions,
    SubagentDefinition,
)
from vvaharness.backends.harness.deepagents.client import DeepAgentHarness
from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
from vvaharness.backends.harness.deepagents.options import (
    build_model,
    get_subagent_specs,
)
from vvaharness.backends.harness.deepagents.options import subagents as da_subagents
from vvaharness.backends.harness.deepagents.options.filesystem import (
    _dir_excluded,
    _filesystem_permissions,
    _session_backend,
    _skill_sources,
)
from vvaharness.backends.harness.deepagents.options.graph_builder import (
    _CONNECTION_RETRY_MIDDLEWARE,
)
from vvaharness.backends.harness.deepagents.options.response_format import (
    _pydantic_response_format,
)
from vvaharness.backends.harness.deepagents.options.subagents import _subagent_tools
from vvaharness.backends.harness.deepagents.tools import build_tools
from vvaharness.backends.harness.deepagents.translate import (
    make_terminal_result,
    translate_final_state,
    translate_stream_events,
)
from vvaharness.backends.harness.repeat_guard import REPEAT_CALL_LIMIT
from vvaharness.models import (
    FIX_VALIDATION_GATES,
    Decision,
    Finding,
    GateStatus,
    VulnClass,
)
from vvaharness.validation.config import load_config
from vvaharness.validation.constants.artifacts import (
    DIFF_FILENAME,
    MANIFEST_FILENAME,
    SYNTHESIZED_GATES_FILENAME,
    VALIDATION_REPORT_FILENAME,
)
from vvaharness.validation.constants.paths import FIX_VALIDATION
from vvaharness.validation.constants.policy import VALIDATION_POLICY
from vvaharness.validation.constants.tools import DEFAULT_FACT_TOOLS, FACT_TOOLS
from vvaharness.validation.models import Manifest
from vvaharness.validation.models.persona_report import PersonaGateEntry, PersonaReport
from vvaharness.validation.session import launcher as launcher_mod
from vvaharness.validation.session.errors import ValidationSessionError
from vvaharness.validation.session.launcher import (
    _DEFAULT_VALIDATE_ENV_VARS,
    _build_env,
)
from vvaharness.validation.session.setup import validation_log_dir
from vvaharness.validation.synthesis._consensus import (
    synthesize_gates_for_finding,
)
from vvaharness.validation.tools.deep_tools import build_validation_tools
from vvaharness.validation.tools.diff_facts import (
    build_diff_impact_map,
    diff_touched,
    parse_diff_patch,
)


class _FakeChatModel:
    """Minimal LangChain-compatible chat model for exercising create_agent graphs."""

    def __init__(self, responses: list[AIMessage]) -> None:
        self._responses = list(responses)
        self._index = 0

    def bind(self, **kwargs: object) -> _FakeChatModel:
        return self

    def bind_tools(self, tools: Any, **kwargs: object) -> _FakeChatModel:
        return self

    async def ainvoke(self, messages: list[Any]) -> AIMessage:
        response = self._responses[self._index]
        self._index = min(self._index + 1, len(self._responses) - 1)
        return response

    @property
    def _llm_type(self) -> str:
        return "fake"


# Model resolution


def test_build_model_resolves_openai_provider() -> None:
    env = {"OPENAI_API_KEY": "sk-test", "OPENAI_BASE_URL": "http://openai"}
    model = build_model("gpt-4o", env, provider="openai")
    assert model._llm_type == "openai-chat"
    assert str(model.openai_api_key.get_secret_value()) == "sk-test"  # type: ignore[attr-defined]
    assert str(model.openai_api_base) == "http://openai"  # type: ignore[attr-defined]


def test_build_model_resolves_anthropic_provider() -> None:
    env = {
        "ANTHROPIC_API_KEY": "sk-ant-test",
        "ANTHROPIC_BASE_URL": "http://anthropic",
    }
    model = build_model("claude-sonnet-4-6", env, provider="anthropic")
    assert model._llm_type == "anthropic-chat"


def test_build_model_infers_openai_from_gpt_name() -> None:
    env = {"OPENAI_API_KEY": "sk-test"}
    model = build_model("gpt-5.5", env)
    assert model._llm_type == "openai-chat"


def test_openai_model_accepts_node_ca_bundle(monkeypatch: Any, tmp_path: Path) -> None:
    from vvaharness.backends.harness.deepagents.options import (
        model_building as deep_options,
    )

    ca = tmp_path / "ca.pem"
    ca.write_text("certificate placeholder", encoding="utf-8")
    sentinel = object()
    monkeypatch.setattr(deep_options.httpx2, "create_ssl_context", lambda **kwargs: sentinel)
    assert deep_options._ssl_context({"NODE_EXTRA_CA_CERTS": str(ca)}) is sentinel


def test_build_model_anthropic_no_base_url_when_unset() -> None:
    env = {"ANTHROPIC_API_KEY": "sk-ant"}
    model = build_model("claude-sonnet-4-6", env)
    assert model._llm_type == "anthropic-chat"


def test_build_model_infers_openai_from_nongpt_name() -> None:
    """A bare non-gpt, non-claude name (glm, kimi) routes to OpenAI-compatible."""
    model = build_model("glm-5.2", {"OPENAI_API_KEY": "sk-test"})
    assert model._llm_type == "openai-chat"


def test_build_model_explicit_provider_openai_wins_over_claude_name() -> None:
    model = build_model("claude-ish-model", {"OPENAI_API_KEY": "sk"}, provider="openai")
    assert model._llm_type == "openai-chat"


def test_build_model_explicit_provider_anthropic_wins_over_nonclaude_name() -> None:
    model = build_model("some-model", {"ANTHROPIC_API_KEY": "sk-ant"}, provider="anthropic")
    assert model._llm_type == "anthropic-chat"


# Permissioning and tool building


def _fresh_options(tmp_path: Path, **kwargs: Any) -> StreamingOptions:
    merged = {
        "model": "gpt-test",
        "cwd": tmp_path,
        "env": {},
        "tool_policy": VALIDATION_POLICY,
        "permissions": PermissionsPolicy(target_dir=tmp_path),
    }
    merged.update(kwargs)
    return StreamingOptions(**merged)  # type: ignore[arg-type]


def test_read_only_permissions_deny_write_everywhere() -> None:
    """Assert the DECISION, not the pattern list.

    The matcher runs without DOTGLOB and unmatched paths fail open, so a rule set
    that looks total can still leave `.git/config` writable -- which is RCE once the
    harness runs git in that tree. Only evaluating real paths catches that.
    """
    from deepagents.middleware.filesystem import _check_fs_permission

    perms = _filesystem_permissions(_fresh_options(Path("/tmp")))
    assert all(p.operations == ["write"] and p.mode == "deny" for p in perms)
    for path in (
        "/src/app.py",
        "/validation_report.json",
        "/.git/config",
        "/.git/hooks/pre-commit",
        "/.github/workflows/ci.yml",
        "/.env",
        "/.claude/settings.json",
        "/nested/.hidden/secret",
        "/a/.git/config",
    ):
        assert _check_fs_permission(perms, "write", path) == "deny", path


def test_build_tools_exposes_read_grep_glob_fact_tools_and_no_write() -> None:
    """Readers map to native middleware tools; only fact tools are built here."""
    from vvaharness.backends.harness.deepagents.tools import native_tool_names

    options = _fresh_options(Path("/tmp"))
    allowed = (
        "Read", "Grep", "Glob", "Write", "DiffTouched", "ChangedLines",
        "DiffImpactMap", "PatternScan", "TestInventory",
    )
    names = {t.name for t in build_validation_tools(options, allowed_tools=allowed)}
    assert {"DiffTouched", "ChangedLines", "DiffImpactMap", "PatternScan",
            "TestInventory"}.issubset(names)
    # Readers are NOT rebuilt - they resolve to the native middleware names.
    assert not ({"Read", "Grep", "Glob"} & names)
    assert native_tool_names(options, allowed) == (
        "read_file", "grep", "glob", "write_file",
    )


def test_build_tools_denies_bash_edit_notebook() -> None:
    """Unmapped logical names (Bash/NotebookEdit) resolve to no native tool."""
    from vvaharness.backends.harness.deepagents.tools import native_tool_names

    options = _fresh_options(Path("/tmp"))
    allowed = ("Bash", "Edit", "NotebookEdit", "Read")
    assert native_tool_names(options, allowed) == ("read_file", "edit_file")
    assert build_tools(options, allowed_tools=allowed) == []


def test_read_tool_confined_to_cwd(tmp_path: Path) -> None:
    """Path confinement for the DeepAgents backend now comes from FilesystemBackend.

    The repo no longer builds its own Read tool (see LOGICAL_TO_NATIVE); the
    native read_file is confined by FilesystemBackend(virtual_mode=True), which
    rejects traversal. localtools' own jail is covered by tests/test_localtools.py.
    """
    backend = _session_backend(_fresh_options(tmp_path, allow_writes=True))
    assert backend is not None
    assert Path(backend.cwd).resolve() == tmp_path.resolve()


# Inventory scoping: the root jail alone still exposes .git/, the scanner's own
# output, and operator-excluded directories. A construction that sets
# StreamingOptions.permitted_tool_calls (detection's backends/llm/deepagents.py
# agentic(), and now the S11 persona sessions' build_persona_options) gets a
# backend additionally confined to the file inventory s1_preprocess registers
# (backends.llm.tools.set_scope). A streaming construction that leaves the field
# unset (S10) keeps full read/write reach over target source; version-control
# metadata and harness output stay refused, because the stage never reads them.
# The S11 persona backend is pinned separately, in the persona-panel section below.

_DETECTION_NATIVES = frozenset({"read_file", "grep", "glob"})


@pytest.fixture
def scoped_repo(tmp_path: Path):
    """A target with in-scope files, an operator-excluded directory, VCS
    metadata and scanner output; registers the inventory, always deregisters."""
    from vvaharness.backends.llm import tools as lt

    (tmp_path / "sub").mkdir()
    (tmp_path / "a.txt").write_text("alpha\nneedle here\n", encoding="utf-8")
    (tmp_path / "sub" / "b.java").write_text("needle in java\n", encoding="utf-8")
    (tmp_path / "excluded").mkdir()
    (tmp_path / "excluded" / "notes.md").write_text(
        "needle excluded-only payload\n", encoding="utf-8")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text(
        "url = https://user:tok@host/r.git\n", encoding="utf-8")
    (tmp_path / "security-scan").mkdir()
    (tmp_path / "security-scan" / "report.md").write_text(
        "needle prior findings\n", encoding="utf-8")
    lt.set_scope(tmp_path, ["a.txt", "sub/b.java"])
    try:
        yield tmp_path
    finally:
        lt._SCOPE.pop(str(tmp_path.resolve()), None)


def _detection_backend(root: Path) -> Any:
    return _session_backend(
        _fresh_options(root, permitted_tool_calls=_DETECTION_NATIVES)
    )


def test_detection_read_outside_inventory_refused(scoped_repo: Path) -> None:
    """The excluded-directory case: a real file the operator excluded from the
    scan is refused, and none of its content leaves the backend."""
    res = _detection_backend(scoped_repo).read("/excluded/notes.md")
    assert res.file_data is None
    assert res.error is not None and "excluded from the scan scope" in res.error


def test_detection_scope_refusal_before_existence(scoped_repo: Path) -> None:
    """An excluded-but-missing path gets the scope error, not "not found" —
    the refusal must not double as an existence oracle."""
    res = _detection_backend(scoped_repo).read("/excluded/nope.md")
    assert res.error is not None and "excluded from the scan scope" in res.error
    assert "not found" not in res.error


def test_detection_in_scope_read_succeeds(scoped_repo: Path) -> None:
    res = _detection_backend(scoped_repo).read("/a.txt")
    assert res.error is None
    assert res.file_data is not None and "alpha" in res.file_data["content"]


def test_detection_grep_confined_to_inventory(scoped_repo: Path) -> None:
    backend = _detection_backend(scoped_repo)
    hits = backend.grep("needle")
    assert {m["path"] for m in hits.matches} == {"/a.txt", "/sub/b.java"}
    direct = backend.grep("needle", path="/excluded/notes.md")
    assert direct.matches == []
    assert direct.error is not None and "excluded from the scan scope" in direct.error


def test_detection_glob_and_ls_confined_to_inventory(scoped_repo: Path) -> None:
    backend = _detection_backend(scoped_repo)
    # "*.md" matches basenames at any depth; both hits are out of scope.
    assert backend.glob("*.md").matches == []
    listed = {e["path"] for e in backend.ls("/").entries}
    assert listed == {"/a.txt", "/sub/"}


def test_detection_ls_excludes_a_folded_git_spelling() -> None:
    """``_dir_excluded`` folds the name instead of lowering it, so an
    HFS+-ignored code point cannot smuggle a ``.git``-spelled directory past
    ``ls``."""
    assert _dir_excluded(".g\u200cit", None)


def test_detection_vcs_and_scan_output_refused_without_scope(tmp_path: Path) -> None:
    """No registered inventory (a stage before s1): version-control metadata and
    the scanner's own output directory are still refused unconditionally."""
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("url = x\n", encoding="utf-8")
    (tmp_path / "security-scan").mkdir()
    (tmp_path / "security-scan" / "report.md").write_text("prior\n", encoding="utf-8")
    (tmp_path / "a.txt").write_text("alpha\n", encoding="utf-8")
    backend = _detection_backend(tmp_path)
    for path in ("/.git/config", "/security-scan/report.md"):
        res = backend.read(path)
        assert res.error is not None and "excluded from the scan scope" in res.error
    assert backend.grep("prior").matches == []
    assert backend.read("/a.txt").error is None  # unscoped reads stay legal


def test_frozen_construction_retains_full_reach(scoped_repo: Path) -> None:
    """The constraint this whole seam protects: a streaming construction that
    leaves permitted_tool_calls unset (S10) — even with a scope registered
    for the very same root, as happens in-process after s1 — their backend
    still reads the operator-excluded directory exactly as before. The frozen
    invariant is this READ/WRITE REACH over target source, not the exact
    Python type: a _PathJail-mixed subclass that narrows no inventory scope
    (see _StockReadBackend) still satisfies it, so isinstance is the right
    check, not `type(...) is FilesystemBackend`."""
    from deepagents.backends import FilesystemBackend

    for kwargs in (
        {"allow_writes": True, "writable_paths": (str(scoped_repo),)},  # S10 fix mode
        {},  # S10 detect-only: read-only, no opt-in
    ):
        backend = _session_backend(_fresh_options(scoped_repo, **kwargs))
        assert isinstance(backend, FilesystemBackend)
        res = backend.read("/excluded/notes.md")
        assert res.error is None
        assert "excluded-only" in res.file_data["content"]


# Subagent tool filtering


def test_subagent_tools_inherit_policy_and_strip_writes() -> None:
    subagent = SubagentDefinition(
        name="security-architect",
        description="d",
        prompt="p",
        tools=None,
        disallowed_tools=None,
    )
    options = _fresh_options(Path("/tmp"))
    # VALIDATION_POLICY no longer grants Write at all -- the agent returns structured
    # output and the host persists it -- so a persona inherits the policy verbatim.
    assert set(_subagent_tools(subagent, options)) == set(VALIDATION_POLICY.allowed_tools)
    assert "Write" not in _subagent_tools(subagent, options)


def test_subagent_tools_apply_frontmatter_denylist(tmp_path: Path) -> None:
    subagent = SubagentDefinition(
        name="security-architect",
        description="d",
        prompt="p",
        tools=("Read", "Grep", "Glob", "Bash"),
        disallowed_tools=("Bash",),
    )
    options = _fresh_options(tmp_path)
    assert set(_subagent_tools(subagent, options)) == {"Read", "Grep", "Glob"}


def test_get_subagent_specs_reader_gets_middleware_in_fix_mode(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Non-writer subagents must have RedactToolResults even when allow_writes=True."""
    import vvaharness.backends.harness.deepagents.options.subagents as da_subagents
    from vvaharness.backends.harness.deepagents.redaction import RedactToolResults
    from vvaharness.backends.harness.models import ToolPolicy

    monkeypatch.setattr(da_subagents, "build_model_cached", lambda *a, **kw: _FakeChatModel([]))
    options = StreamingOptions(
        model="gpt-test",
        cwd=tmp_path,
        env={},
        allow_writes=True,
        writable_paths=(str(tmp_path),),
        tool_policy=ToolPolicy(allowed_tools=("Read", "Grep", "Glob")),
        agents={
            "analyzer": SubagentDefinition(
                name="analyzer",
                description="reads only",
                prompt="p",
            ),
        },
    )
    specs = get_subagent_specs(options)
    spec = next(s for s in specs if s["name"] == "analyzer")
    middleware = spec.get("middleware", [])
    assert any(isinstance(m, RedactToolResults) for m in middleware)


def test_get_subagent_specs_writer_subagent_skips_middleware_in_fix_mode(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Writer subagents (with Edit) must NOT get RedactToolResults: edit_file needs unredacted reads."""
    import vvaharness.backends.harness.deepagents.options.subagents as da_subagents
    from vvaharness.backends.harness.deepagents.redaction import RedactToolResults
    from vvaharness.backends.harness.models import ToolPolicy

    monkeypatch.setattr(da_subagents, "build_model_cached", lambda *a, **kw: _FakeChatModel([]))
    options = StreamingOptions(
        model="gpt-test",
        cwd=tmp_path,
        env={},
        allow_writes=True,
        writable_paths=(str(tmp_path),),
        tool_policy=ToolPolicy(allowed_tools=("Read", "Grep", "Glob", "Edit")),
        agents={
            "fixer": SubagentDefinition(
                name="fixer",
                description="applies edits",
                prompt="p",
                tools=("Read", "Grep", "Glob", "Edit"),
            ),
        },
    )
    specs = get_subagent_specs(options)
    spec = next(s for s in specs if s["name"] == "fixer")
    middleware = spec.get("middleware", [])
    assert not any(isinstance(m, RedactToolResults) for m in middleware)


def test_get_subagent_specs_use_native_deepagents_response_format(
    tmp_path: Path, monkeypatch: Any
) -> None:
    # get_subagent_specs resolves each subagent's chat model eagerly; stub the
    # factory (as the sibling spec tests do) so no provider credential is needed.
    # Patch the name subagents.py imported into ITS namespace — patching the
    # options package attribute would leave the real factory in place.
    import vvaharness.backends.harness.deepagents.options.subagents as da_subagents

    monkeypatch.setattr(da_subagents, "build_model_cached", lambda *a, **kw: _FakeChatModel([]))
    options = _fresh_options(
        tmp_path,
        tool_builder=build_validation_tools,
        fact_tools=DEFAULT_FACT_TOOLS,
        agents={
            "security-architect": SubagentDefinition(
                name="security-architect",
                description="d",
                prompt="p",
                response_model=PersonaReport,
            ),
        },
    )
    specs = get_subagent_specs(options)
    # The configured persona plus the always-present general-purpose shadow.
    assert {s["name"] for s in specs} == {"security-architect", "general-purpose"}
    spec = next(s for s in specs if s["name"] == "security-architect")
    # Subagents use the same per-provider strategy as the parent (see
    # test_response_format_selects_strategy_per_provider). No provider set here, so
    # the bare schema is passed through for LangChain's auto-detection.
    assert spec["response_format"] is PersonaReport
    # Fact tools are appended to the default parent tool list.
    tool_names = {t.name for t in spec["tools"]}
    assert {"DiffTouched", "PatternScan", "TestInventory"}.issubset(tool_names)
    assert "Bash" not in tool_names
    assert "Agent" not in tool_names


def test_get_subagent_specs_attach_a_fresh_model_call_budget_per_capped_persona(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """A capped persona gets a ModelCallBudget keyed to its report tool, inside retry."""
    monkeypatch.setattr(da_subagents, "build_model_cached", lambda *a, **kw: _FakeChatModel([]))
    options = _fresh_options(
        tmp_path,
        tool_builder=build_validation_tools,
        fact_tools=DEFAULT_FACT_TOOLS,
        agents={
            "security-architect": SubagentDefinition(
                name="security-architect", description="d", prompt="p",
                response_model=PersonaReport, max_model_calls=7,
            ),
            "penetration-tester": SubagentDefinition(
                name="penetration-tester", description="d", prompt="p",
                response_model=PersonaReport,
            ),
        },
    )

    def _budgets(spec: dict) -> list[ModelCallBudget]:
        return [m for m in spec["middleware"] if isinstance(m, ModelCallBudget)]

    specs = {s["name"]: s for s in get_subagent_specs(options)}
    capped = specs["security-architect"]
    (budget,) = _budgets(capped)
    assert budget._limit == 7
    assert budget._outcome == frozenset({"PersonaReport"})
    # Outside the connection retry, so a retried call is not counted twice
    stack = capped["middleware"]
    assert stack.index(budget) < stack.index(_CONNECTION_RETRY_MIDDLEWARE)
    assert _budgets(specs["penetration-tester"]) == []
    assert _budgets(specs["general-purpose"]) == []
    # Specs are rebuilt per session; a shared instance would carry one case's count into the next
    (again,) = _budgets(next(s for s in get_subagent_specs(options)
                             if s["name"] == "security-architect"))
    assert again is not budget


# Structured output / response format


def test_response_format_overrides_anthropic_only() -> None:
    """anthropic -> tool-calling; everything else defers to LangChain auto-detection.

    Forcing native output on models whose profile does not vouch for simultaneous
    tools + structured output suppresses tool calling entirely, so only the
    Anthropic gateway quirk is overridden here.
    """
    from vvaharness.backends.harness.deepagents.options.response_format import (
        _response_format,
    )

    assert isinstance(_response_format(PersonaReport, "gpt-test", "anthropic"), ToolStrategy)
    assert _response_format(PersonaReport, "gpt-test", "openai") is PersonaReport
    assert _response_format(PersonaReport, "gpt-test", None) is PersonaReport
    assert _response_format(None, "gpt-test", "openai") is None


def test_response_format_overrides_a_claude_model_with_no_explicit_provider() -> None:
    """The route decides, not `provider` alone.

    A claude-* id with no provider builds a ChatAnthropic, so it needs the same override an
    explicit `provider: anthropic` gets. Testing provider alone skipped it and left that pair
    on the gateway's native structured output, which returns invalid JSON.
    """
    from vvaharness.backends.harness.deepagents.options.response_format import (
        _response_format,
    )

    assert isinstance(_response_format(PersonaReport, "claude-opus-5", None), ToolStrategy)
    assert _response_format(PersonaReport, "claude-opus-5", "openai") is PersonaReport


def test_response_format_keeps_the_outcome_a_tool_for_a_known_rejecting_model() -> None:
    """A model pre-seeded as rejecting a forced tool_choice still gets ToolStrategy on the
    anthropic route, with `provider: anthropic` or with no provider: the bare schema goes out
    as a native structured-output format, which a gateway can hold for a long time before it
    answers or refuses. Its tool_choice binds auto instead."""
    from vvaharness.backends.harness.deepagents.options.response_format import (
        _response_format,
    )

    assert isinstance(_response_format(PersonaReport, "claude-opus-5-5", None), ToolStrategy)
    assert isinstance(_response_format(PersonaReport, "claude-opus-5-5", "anthropic"),
                      ToolStrategy)
    assert isinstance(_response_format(PersonaReport, "claude-sonnet-4-6", None), ToolStrategy)


def test_response_format_takes_no_effort_argument_so_thinking_cannot_unforce_it() -> None:
    """Adaptive thinking accepts a forced tool_choice. If this seam drops
    `ToolStrategy` whenever effort is set, every unit loses its structured reply
    and re-sends the whole session, so the signature must not accept an
    `effort` parameter."""
    import inspect

    from vvaharness.backends.harness.deepagents.options.response_format import (
        _response_format,
        _strategy_for,
    )

    for fn in (_strategy_for, _response_format):
        assert "effort" not in inspect.signature(fn).parameters, (
            f"{fn.__name__} takes effort again; thinking must not unforce the structured tool")
    assert isinstance(_response_format(PersonaReport, "claude-opus-5", None), ToolStrategy)
    assert isinstance(_response_format(PersonaReport, "gpt-test", "anthropic"), ToolStrategy)
    assert _response_format(PersonaReport, "gpt-test", "openai") is PersonaReport


def test_pydantic_response_format_builds_required_fields() -> None:
    schema = {
        "type": "object",
        "properties": {
            "verdict": {"type": "string"},
            "score": {"type": "integer"},
        },
        "required": ["verdict", "score"],
    }
    model = _pydantic_response_format(schema)
    instance = model(verdict="pass", score=8)
    assert instance.verdict == "pass"  # type: ignore[attr-defined]
    assert instance.score == 8  # type: ignore[attr-defined]


# Translation


def test_translate_final_state_prefers_structured_output() -> None:
    class Output(BaseModel):
        verdict: str

    state = {
        "messages": [AIMessage(content=" textual fallback")],
        "structured_response": Output(verdict="pass"),
    }
    result = translate_final_state(state, oneshot=True)
    assert result.structured is not None
    assert "pass" in str(result.structured)
    assert result.result_text == '{"verdict":"pass"}'


def test_translate_final_state_falls_back_to_last_ai_text() -> None:
    state = {
        "messages": [
            AIMessage(content="", tool_calls=[]),
            AIMessage(content="  final answer "),
        ],
    }
    result = translate_final_state(state, oneshot=True)
    assert result.result_text == "final answer"
    assert result.structured is None


def _run_sync(coro: Any) -> Any:
    return asyncio.run(coro)


def test_translate_stream_events_yields_text_tool_use_and_result() -> None:
    event = {
        "model": {
            "messages": [
                AIMessage(
                    content="think",
                    tool_calls=[{"id": "tc1", "name": "Read", "args": {"path": "x.py"}}],
                ),
            ],
        },
    }
    seen: set[str] = set()

    async def _collect() -> list[Any]:
        return [m async for m in translate_stream_events(event, seen)]

    messages = _run_sync(_collect())
    assert len(messages) == 2
    assert isinstance(messages[0], HarnessAssistantText)
    assert messages[0].text == "think"
    assert isinstance(messages[1], HarnessToolUse)
    assert messages[1].tool_id == "tc1"
    assert messages[1].name == "Read"
    assert messages[1].input == {"path": "x.py"}


def test_translate_stream_events_emits_tool_result() -> None:
    event = {
        "tools": {
            "messages": [ToolMessage(content="file body", tool_call_id="tc1")],
        },
    }

    async def _collect() -> list[Any]:
        return [m async for m in translate_stream_events(event, set())]

    messages = _run_sync(_collect())
    assert len(messages) == 1
    assert isinstance(messages[0], HarnessToolResult)
    assert messages[0].content == "file body"
    assert messages[0].is_error is False


def test_translate_stream_events_tags_subagent_by_persona() -> None:
    # subgraphs=True events are (namespace, payload) tuples; () is the parent.
    parent = ((), {"model": {"messages": [AIMessage(content="dispatch", name="validation")]}})
    ns = ("task:abc",)
    persona_ai = (
        ns,
        {"model": {"messages": [AIMessage(
            content="looking",
            name="security-architect",
            tool_calls=[{"id": "s1", "name": "Read", "args": {"path": "a.py"}}],
        )]}},
    )
    persona_tr = (ns, {"tools": {"messages": [ToolMessage(content="body", tool_call_id="s1")]}})
    seen: set[str] = set()
    ns_to_agent: dict[tuple, str] = {}

    async def _collect(ev: Any) -> list[Any]:
        return [m async for m in translate_stream_events(ev, seen, ns_to_agent)]

    parent_msgs = _run_sync(_collect(parent))
    assert parent_msgs[0].agent == "validation"
    assert parent_msgs[0].namespace is None  # empty namespace -> None

    ai_msgs = _run_sync(_collect(persona_ai))
    tool_use = next(m for m in ai_msgs if isinstance(m, HarnessToolUse))
    assert tool_use.agent == "security-architect"
    assert tool_use.namespace == ns

    tr_msgs = _run_sync(_collect(persona_tr))
    # A tool result carries only the tool name; it inherits the persona via ns.
    assert tr_msgs[0].agent == "security-architect"
    assert tr_msgs[0].namespace == ns


def test_read_only_harness_profile_excludes_write_tools() -> None:
    from vvaharness.backends.harness.deepagents.models import READ_ONLY_HARNESS_PROFILE

    assert READ_ONLY_HARNESS_PROFILE.excluded_tools == frozenset({"write_file", "edit_file"})


def test_write_permissions_are_scoped_to_workspace(tmp_path: Path) -> None:
    from vvaharness.backends.harness.deepagents.models import GIT_INTERNALS_DENY

    writable = StreamingOptions(
        model="test", cwd=tmp_path, allow_writes=True,
        writable_paths=(str(tmp_path),),
    )
    assert _filesystem_permissions(writable) == GIT_INTERNALS_DENY

    escaping = StreamingOptions(
        model="test", cwd=tmp_path, allow_writes=True,
        writable_paths=(str(tmp_path.parent),),
    )
    with pytest.raises(ValueError, match="escapes harness cwd"):
        _filesystem_permissions(escaping)


def test_fix_mode_still_denies_writes_into_git_internals(tmp_path: Path) -> None:
    """S10 fix mode is opted into writes generally, but `.git/config` stays denied.

    The harness itself later runs git in this tree, so a write there (e.g.
    core.fsmonitor/core.sshCommand, a [url] rewrite) is remote code execution --
    the same sharp case the read-only session test calls out, except here the
    write tools are legitimately live, so path-level denial is the only guard.
    """
    from deepagents.middleware.filesystem import _check_fs_permission

    options = StreamingOptions(
        model="test", cwd=tmp_path, allow_writes=True,
        writable_paths=(str(tmp_path),),
    )
    perms = _filesystem_permissions(options)
    for path in ("/.git/config", "/.git/hooks/pre-commit", "/a/.git/config"):
        assert _check_fs_permission(perms, "write", path) == "deny", path
    for path in ("/src/app.py", "/fixed.py", "/.env"):
        assert _check_fs_permission(perms, "write", path) == "allow", path


@pytest.mark.parametrize("path", ["/.GIT/config", "/.Git/HEAD", "/sub/.gIt/hooks/x"])
def test_fix_mode_denies_case_variant_git_writes(tmp_path: Path, path: str) -> None:
    """wcmatch is case-sensitive; a default macOS volume is not, so `.GIT/config`
    lands on `.git/config`. Both the permission globs and the backend refuse it."""
    from deepagents.middleware.filesystem import _check_fs_permission

    options = StreamingOptions(
        model="test", cwd=tmp_path, allow_writes=True,
        writable_paths=(str(tmp_path),),
    )
    assert _check_fs_permission(_filesystem_permissions(options), "write", path) == "deny"

    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    backend = _session_backend(options)
    assert backend.write(path, "[core]\n\tfsmonitor = evil\n").error
    assert backend.edit(path, "[core]", "[core]\n\tfsmonitor = evil").error
    assert backend.delete(path).error
    assert (tmp_path / ".git" / "config").read_text(encoding="utf-8") == "[core]\n"


def test_fix_mode_backend_writes_to_disk_and_confines_paths(tmp_path: Path) -> None:
    options = StreamingOptions(
        model="test", cwd=tmp_path, allow_writes=True,
        writable_paths=(str(tmp_path),),
    )
    backend = _session_backend(options)
    assert backend is not None
    assert backend.virtual_mode is True

    backend.write("/fixed.py", "safe = True\n")
    assert (tmp_path / "fixed.py").read_text() == "safe = True\n"
    # A traversal attempt comes back as error=... (via _PathJail's PermissionError,
    # caught by write()'s own except (OSError, RuntimeError)), not a raised
    # exception that would kill the whole S10 fix session.
    result = backend.write("../escaped.py", "unsafe = True\n")
    assert result.error is not None
    assert not (tmp_path.parent / "escaped.py").exists()


def test_read_only_backend_is_disk_backed_and_write_denied(tmp_path: Path) -> None:
    """Read-only sessions still need a real filesystem: the native read tools are
    the only read path, so StateBackend would show an empty workspace. Writes are
    denied by the permission rules instead."""
    from deepagents.middleware.filesystem import _check_fs_permission

    options = StreamingOptions(model="test", cwd=tmp_path, allow_writes=False)
    backend = _session_backend(options)
    assert backend is not None
    assert Path(backend.cwd).resolve() == tmp_path.resolve()
    perms = _filesystem_permissions(options)
    assert _check_fs_permission(perms, "write", "/fixed.py") == "deny"
    assert _check_fs_permission(perms, "write", "/.git/config") == "deny"


def test_skill_sources_are_virtual_paths_to_the_package_root(tmp_path: Path) -> None:
    """DeepAgents lists skill sources through the virtual-rooted backend, so a
    source must be a '/'-relative path to the directory CONTAINING packages."""
    root = tmp_path / ".claude" / "skills"
    (root / "validation-scoring").mkdir(parents=True)
    (root / "validation-scoring" / "SKILL.md").write_text("---\nname: x\n---\n")

    assert _skill_sources(root, tmp_path) == ["/.claude/skills"]
    assert _skill_sources(None, tmp_path) == []
    assert _skill_sources(tmp_path / "absent", tmp_path) == []


def test_skill_sources_reject_root_outside_cwd(tmp_path: Path) -> None:
    """A packaged-source path cannot be reached through the virtual backend: it
    would resolve to <cwd>/<host path> and silently load zero skills."""
    outside = tmp_path.parent / "installed-package-skills"
    outside.mkdir(exist_ok=True)
    with pytest.raises(ValueError, match="must live under the session cwd"):
        _skill_sources(outside, tmp_path)


def test_make_terminal_result_prefers_structured_over_last_ai_text() -> None:
    class Output(BaseModel):
        verdict: str

    state = {
        "messages": [
            HumanMessage(content="hi"),
            AIMessage(content="answer"),
        ],
        "structured_response": Output(verdict="pass"),
    }
    terminal = make_terminal_result(state)
    assert isinstance(terminal, HarnessResult)
    assert terminal.subtype == "success"
    assert terminal.result_text == '{"verdict":"pass"}'
    assert terminal.structured == Output(verdict="pass")
    assert terminal.total_cost_usd is None


def test_make_terminal_result_falls_back_to_last_ai_text_without_structured() -> None:
    state = {
        "messages": [
            HumanMessage(content="hi"),
            AIMessage(content="answer"),
        ],
    }
    terminal = make_terminal_result(state)
    assert terminal.result_text == "answer"
    assert terminal.structured is None


def test_make_terminal_result_preserves_pydantic_model() -> None:
    class Output(BaseModel):
        target_jira_status: str
        findings: list[int]

    state = {
        "messages": [AIMessage(content="done")],
        "structured_response": Output(target_jira_status="In Progress", findings=[1]),
    }
    terminal = make_terminal_result(state)
    assert isinstance(terminal.structured, Output)
    assert terminal.structured.target_jira_status == "In Progress"
    assert terminal.structured.findings == [1]


# Persona panel: launch_session runs three host-driven persona sessions, no orchestrator model

PERSONAS = FIX_VALIDATION.agent_names
CASE = "CASE-7"
_DIFF = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-eval(x)\n+ast.literal_eval(x)\n"


def _manifest() -> Manifest:
    finding = Finding(title="eval on request input", file="app.py", line_start=1,
                      vuln_class=VulnClass.INJECTION, description="eval reached from a route",
                      cwe="CWE-95", origin="test", case_id=CASE)
    return Manifest(case_id=CASE, session_id="sess", finding=finding, affected_files=["app.py"])


def _case_workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "ws" / CASE
    ws.mkdir(parents=True)
    (ws / "app.py").write_text("ast.literal_eval(x)\n", encoding="utf-8")
    (ws / DIFF_FILENAME).write_text(_DIFF, encoding="utf-8")
    _manifest().write(ws / MANIFEST_FILENAME)
    return ws


def _cfg(tmp_path: Path, **overrides: Any):
    return load_config(tmp_path, overrides=overrides or None)  # type: ignore[arg-type]


def _gate_dicts(status: str = "pass", summary: str = "ok") -> list[dict[str, Any]]:
    return [{"gate_name": g, "status": status, "summary": summary} for g in FIX_VALIDATION_GATES]


def _report(status: str = "pass", *, persona: str = "echoed", tracking_id: str = "ECHOED",
            summary: str = "ok") -> PersonaReport:
    return PersonaReport(persona=persona, tracking_id=tracking_id,
                         gates=_gate_dicts(status, summary))


def _split_report(persona: str) -> PersonaReport:
    """The penetration tester dissents on every gate, so the tie-breaker is started."""
    return _report("fail" if persona == "penetration-tester" else "pass")


def _persona_of(text: str) -> str:
    return next(p for p in PERSONAS if f"**{p}**" in text)


async def _stream(*messages: HarnessMessage) -> AsyncIterator[HarnessMessage]:
    for message in messages:
        yield message


def _reports(report: PersonaReport | None = None, **result: Any) -> AsyncIterator[HarnessMessage]:
    """A persona session that ends on *result* carrying *report* as its structured output."""
    result.setdefault("subtype", "success")
    return _stream(HarnessSessionInit(session_id="s"),
                   HarnessResult(session_id="s", structured=report, **result))


class _PanelHarness:
    """Answers each persona session from *stream_for(persona)*; records who ran with what."""

    def __init__(self, stream_for: Callable[[str], AsyncIterator[HarnessMessage]]) -> None:
        self.calls: list[tuple[str, StreamingOptions]] = []
        self._stream_for = stream_for

    async def run_streaming(self, prompt: str, options: StreamingOptions) -> Any:
        persona = _persona_of(prompt)
        self.calls.append((persona, options))
        async for message in self._stream_for(persona):
            yield message


def _launch(tmp_path: Path, harness: Any, *, extra_files: dict[str, str] | None = None,
            **overrides: Any) -> tuple[int, Path]:
    ws = _case_workspace(tmp_path)
    for name, text in (extra_files or {}).items():
        (ws / name).write_text(text, encoding="utf-8")
    code = asyncio.run(launcher_mod.launch_session(
        _cfg(tmp_path, **overrides), _manifest(), ws, ws, harness=harness))
    return code, ws


def _launch_fails(tmp_path: Path, harness: Any, match: str) -> Path:
    ws = _case_workspace(tmp_path)
    with pytest.raises(ValidationSessionError, match=match):
        asyncio.run(launcher_mod.launch_session(
            _cfg(tmp_path), _manifest(), ws, ws, harness=harness))
    return ws


def _gates_by_name(ws: Path) -> dict[str, dict[str, Any]]:
    (entry,) = json.loads((ws / SYNTHESIZED_GATES_FILENAME).read_text(encoding="utf-8"))
    assert entry["tracking_id"] == CASE
    return {g["gate_name"]: g for g in entry["gates"]}


def _assert_no_outputs(ws: Path) -> None:
    assert not (ws / SYNTHESIZED_GATES_FILENAME).exists()
    assert not (ws / VALIDATION_REPORT_FILENAME).exists()


def _persona_run(tmp_path: Path, harness: Any) -> tuple[Any, SubagentDefinition]:
    ws = _case_workspace(tmp_path)
    cfg = _cfg(tmp_path)
    run = launcher_mod._PersonaRun(harness, cfg, _manifest(), ws, ws)
    return run, launcher_mod._personas(cfg)[0]


def test_launch_session_writes_report_and_gates_from_each_terminal_structured(
    tmp_path: Path,
) -> None:
    """Each persona's terminal structured PersonaReport reaches the host writer."""
    harness = _PanelHarness(lambda persona: _reports(_split_report(persona)))
    code, ws = _launch(tmp_path, harness)
    assert code == 0
    assert sorted(p for p, _ in harness.calls) == sorted(PERSONAS)
    report = json.loads((ws / VALIDATION_REPORT_FILENAME).read_text(encoding="utf-8"))
    (finding,) = report["findings"]
    assert finding["tracking_id"] == CASE
    assert finding["finding_title"] == "eval on request input"
    assert finding["affected_files"] == "app.py"
    # The verdict is scored on the host later; the report carries no model-authored score.
    assert "fix_status" not in finding and "raw_score" not in finding
    gates = _gates_by_name(ws)
    assert set(gates) == set(FIX_VALIDATION_GATES)
    assert all(set(g["persona_votes"]) == set(PERSONAS) for g in gates.values())


def test_launch_session_falls_back_to_a_report_in_the_final_text(tmp_path: Path) -> None:
    """No structured output, but the final text is the report as JSON: it still counts."""
    text = _report("fail").model_dump_json()
    harness = _PanelHarness(lambda persona: _reports(None, result_text=f"\n{text}\n"))
    code, ws = _launch(tmp_path, harness)
    assert code == 0
    assert {g["status"] for g in _gates_by_name(ws).values()} == {"fail"}


def test_deepagents_persona_sessions_get_no_claude_config_or_cli(tmp_path: Path) -> None:
    harness = _PanelHarness(lambda persona: _reports(_split_report(persona)))
    _code, ws = _launch(tmp_path, harness)
    assert not (ws / ".claude").exists()
    for _persona, options in harness.calls:
        assert options.cli_path is None
        assert options.agents == {}
        assert options.response_model is PersonaReport
        assert options.force_verdict_only is True


def test_persona_sessions_log_under_their_own_persona_directory(tmp_path: Path) -> None:
    harness = _PanelHarness(lambda persona: _reports(_split_report(persona)))
    _code, ws = _launch(tmp_path, harness)
    log_root = validation_log_dir(ws)
    assert sorted(p.name for p in log_root.iterdir()) == sorted(PERSONAS)
    for persona in PERSONAS:
        assert (log_root / persona / "session.jsonl").is_file()
    assert not (log_root / "orchestrator").exists()


# Fail closed: no report from a failed, refused or looping session is ever scored


def test_failed_persona_sessions_leave_no_verdict_artifacts(tmp_path: Path) -> None:
    """A non-success terminal never contributes its attached report, even a clean pass."""
    harness = _PanelHarness(lambda persona: _reports(
        _report("pass"), subtype="error_max_turns", result_text="turn limit hit"))
    ws = _launch_fails(tmp_path, harness, "no persona returned a report")
    _assert_no_outputs(ws)


def test_a_failed_persona_report_is_dropped_from_the_consensus(tmp_path: Path) -> None:
    def stream_for(persona: str) -> AsyncIterator[HarnessMessage]:
        if persona == "security-architect":
            return _reports(_report("pass"), subtype="error_max_turns")
        return _reports(_report("fail"))

    code, ws = _launch(tmp_path, _PanelHarness(stream_for))
    assert code == 0
    for gate in _gates_by_name(ws).values():
        assert set(gate["persona_votes"]) == {"penetration-tester", "cross-repo-analyzer"}
        assert gate["status"] == "fail"
    report = json.loads((ws / VALIDATION_REPORT_FILENAME).read_text(encoding="utf-8"))
    assert "No report from: security-architect." in report["findings"][0]["justification"]


def test_structured_retry_exhaustion_is_named_as_a_schema_failure(tmp_path: Path) -> None:
    harness = _PanelHarness(lambda persona: _reports(
        None, subtype="error_max_structured_output_retries", errors=["bad gates"]))
    _launch_fails(tmp_path, harness,
                  "never returned a response matching the report schema.*errors: bad gates")


def test_refusal_behind_an_empty_success_is_named(tmp_path: Path) -> None:
    run, persona = _persona_run(tmp_path, _PanelHarness(lambda persona: _reports(
        None, refused=True, refusal_category="cyber")))
    with pytest.raises(ValidationSessionError,
                       match="refused turn: .*model refused the request .*category=cyber"):
        asyncio.run(launcher_mod._persona_terminal(run, persona))


def test_a_refused_session_report_is_never_scored(tmp_path: Path) -> None:
    """A refused turn is the session's failure even when a report rides along with it."""
    harness = _PanelHarness(lambda persona: _reports(
        _report("pass"), refused=True, refusal_category="cyber", state={"messages": []}))
    ws = _launch_fails(tmp_path, harness, "no persona returned a report.*category=cyber")
    _assert_no_outputs(ws)


def test_repeated_identical_tool_call_aborts_the_persona_session(tmp_path: Path) -> None:
    """A persona repeating one tool call aborts well short of the stage timeout (VVAH-E009)."""
    yielded: list[int] = []

    async def looping(_persona: str) -> AsyncIterator[HarnessMessage]:
        # One real call, then the SAME call forever -- never a terminal HarnessResult.
        for i in range(REPEAT_CALL_LIMIT + 5):
            yielded.append(i)
            yield HarnessToolUse(tool_id="t", name="read_file",
                                 input={"file_path": "/app.py", "limit": 1, "offset": 185})

    run, persona = _persona_run(tmp_path, _PanelHarness(looping))
    with pytest.raises(ValidationSessionError, match="RepeatedToolCallError") as excinfo:
        asyncio.run(launcher_mod._persona_terminal(run, persona))
    # The session stops at the guard, not after yielding every one of the extra calls.
    assert excinfo.value.cause is not None
    assert excinfo.value.cause.repeats == REPEAT_CALL_LIMIT  # type: ignore[union-attr]
    assert "VVAH-E009" in str(excinfo.value.cause)
    assert len(yielded) <= REPEAT_CALL_LIMIT + 1


def test_a_looping_persona_does_not_sink_the_panel(tmp_path: Path) -> None:
    async def stream_for(persona: str) -> AsyncIterator[HarnessMessage]:
        if persona == "penetration-tester":
            for _ in range(REPEAT_CALL_LIMIT + 5):
                yield HarnessToolUse(tool_id="t", name="grep", input={"pattern": "eval"})
            return
        async for message in _reports(_report()):
            yield message

    code, ws = _launch(tmp_path, _PanelHarness(stream_for))
    assert code == 0
    assert all(set(g["persona_votes"]) == {"security-architect", "cross-repo-analyzer"}
               for g in _gates_by_name(ws).values())


def test_varied_repeated_tool_calls_do_not_trip_the_guard(tmp_path: Path) -> None:
    """A persona re-reading many DIFFERENT lines must not trip the repeated-call guard."""
    async def stream_for(persona: str) -> AsyncIterator[HarnessMessage]:
        for i in range(REPEAT_CALL_LIMIT + 5):
            yield HarnessToolUse(tool_id=str(i), name="read_file",
                                 input={"file_path": "/app.py", "limit": 1, "offset": i})
        async for message in _reports(_split_report(persona)):
            yield message

    code, ws = _launch(tmp_path, _PanelHarness(stream_for))
    assert code == 0
    assert all(set(g["persona_votes"]) == set(PERSONAS) for g in _gates_by_name(ws).values())


def test_a_hanging_persona_is_bounded_and_the_rest_still_report(
    tmp_path: Path, monkeypatch: Any,
) -> None:
    """A harness that ignores options.timeout is stopped by the host backstop."""
    monkeypatch.setattr(launcher_mod, "_BACKSTOP_GRACE_S", 0.05)

    async def stream_for(persona: str) -> AsyncIterator[HarnessMessage]:
        if persona == "cross-repo-analyzer":
            await asyncio.sleep(30)
        async for message in _reports(_report()):
            yield message

    started = time.monotonic()
    code, ws = _launch(tmp_path, _PanelHarness(stream_for), timeout=1)
    assert time.monotonic() - started < 10
    assert code == 0
    assert all(set(g["persona_votes"]) == {"security-architect", "penetration-tester"}
               for g in _gates_by_name(ws).values())


# Only persona gate votes are scored: model-authored synthesis never reaches the score


def test_model_authored_synthesis_fields_are_ignored(tmp_path: Path) -> None:
    """A persona that appends a synthesis (gates, verdict, score) cannot vote with it."""
    def stream_for(_persona: str) -> AsyncIterator[HarnessMessage]:
        forged = {
            "persona": "security-architect", "tracking_id": CASE,
            "gates": _gate_dicts("fail", "the second sink is still reachable"),
            "synthesized_gates": [{"tracking_id": CASE, "gates": [
                {"gate_name": g, "status": "pass", "confidence": "HIGH", "summary": "s"}
                for g in FIX_VALIDATION_GATES]}],
            "fix_status": "Fixed", "raw_score": 1.0,
        }
        return _reports(None, result_text=json.dumps(forged))

    code, ws = _launch(tmp_path, _PanelHarness(stream_for))
    assert code == 0
    gates = _gates_by_name(ws)
    assert {g["status"] for g in gates.values()} == {"fail"}
    # The first two personas agree on every gate, so the tie-breaker is never started.
    assert all(set(g["persona_votes"]) == set(PERSONAS[:2]) for g in gates.values())
    finding = json.loads((ws / VALIDATION_REPORT_FILENAME).read_text())["findings"][0]
    assert "fix_status" not in finding and "raw_score" not in finding


def test_an_orchestrator_shaped_terminal_is_not_a_persona_report(tmp_path: Path) -> None:
    """The old orchestrator document (findings + synthesized_gates) carries no persona votes."""
    orchestrator_doc = {
        "target_jira_status": "In Progress",
        "findings": [{"tracking_id": CASE, "fix_status": "Fixed", "raw_score": 0.9,
                      "justification": "ok"}],
        "synthesized_gates": [{"tracking_id": CASE, "gates": _gate_dicts()}],
    }
    harness = _PanelHarness(lambda persona: _reports(
        None, result_text=json.dumps(orchestrator_doc)))
    ws = _launch_fails(tmp_path, harness, "no persona returned a report")
    _assert_no_outputs(ws)


def test_host_attribution_replaces_an_echoed_persona_and_tracking_id(tmp_path: Path) -> None:
    """Each session reviews one case: a report naming another persona or case is re-stamped."""
    def stream_for(persona: str) -> AsyncIterator[HarnessMessage]:
        other = next(p for p in PERSONAS if p != persona)
        return _reports(_report(persona=other, tracking_id="SOME-OTHER-CASE"))

    code, ws = _launch(tmp_path, _PanelHarness(stream_for))
    assert code == 0
    for gate in _gates_by_name(ws).values():
        # Both first-round personas voted, each under its own name, and agreed.
        assert set(gate["persona_votes"]) == set(PERSONAS[:2])
        assert gate["confidence"] == "HIGH"


# Parsing one session's report


@pytest.mark.parametrize("text", [
    "not-json",
    json.dumps({"persona": "security-architect"}),  # missing "gates"
    # A gate with no gate_name cannot be attributed to any gate: the report is unusable.
    json.dumps({"persona": "a", "tracking_id": CASE,
                "gates": [{"status": "pass", "summary": "x"}]}),
    json.dumps([{"persona": "a", "tracking_id": CASE, "gates": []}]),
])
def test_an_unusable_final_text_is_no_report(text: str) -> None:
    assert launcher_mod._report_from(HarnessResult(subtype="success", result_text=text)) is None


def test_no_terminal_result_is_no_report() -> None:
    assert launcher_mod._report_from(None) is None


def test_structured_output_wins_over_the_final_text() -> None:
    terminal = HarnessResult(subtype="success", structured=_report("fail"),
                             result_text=_report("pass").model_dump_json())
    report = launcher_mod._report_from(terminal)
    assert report is not None
    assert {g.status for g in report.gates} == {GateStatus.FAIL}


def test_an_unknown_gate_status_folds_to_invalid_and_is_kept(tmp_path: Path) -> None:
    """The status vocabulary fails closed instead of discarding the persona's whole report.

    INVALID scores 0.0 and stays in the scoring denominator, so keeping the report is
    strictly more conservative than dropping it (a dropped gate would be weight-neutral).
    """
    def stream_for(_persona: str) -> AsyncIterator[HarnessMessage]:
        gates = _gate_dicts()
        gates[0]["status"] = "INVALID_STATUS"
        text = json.dumps({"persona": "a", "tracking_id": CASE, "gates": gates})
        return _reports(None, result_text=text)

    code, ws = _launch(tmp_path, _PanelHarness(stream_for))
    assert code == 0
    assert _gates_by_name(ws)[FIX_VALIDATION_GATES[0]]["status"] == GateStatus.INVALID.value


# Missing personas are named


def _console_lines(monkeypatch: Any) -> list[str]:
    lines: list[str] = []
    monkeypatch.setattr(launcher_mod.console, "write", lines.append)
    return lines


def test_missing_persona_reports_are_named(tmp_path: Path, monkeypatch: Any) -> None:
    lines = _console_lines(monkeypatch)

    def stream_for(persona: str) -> AsyncIterator[HarnessMessage]:
        return _reports(_report() if persona == "security-architect" else None)

    code, ws = _launch(tmp_path, _PanelHarness(stream_for))
    assert code == 0
    missing = [line for line in lines if "no report from" in line]
    assert sorted(missing) == sorted(
        f"  [s11] no report from {p}: session returned no PersonaReport"
        for p in ("penetration-tester", "cross-repo-analyzer"))
    justification = json.loads((ws / VALIDATION_REPORT_FILENAME).read_text())[
        "findings"][0]["justification"]
    assert "No report from: penetration-tester, cross-repo-analyzer." in justification


def test_no_warning_when_every_persona_reports(tmp_path: Path, monkeypatch: Any) -> None:
    lines = _console_lines(monkeypatch)
    code, ws = _launch(tmp_path, _PanelHarness(lambda persona: _reports(_report())))
    assert code == 0
    assert not [line for line in lines if "no report from" in line]
    assert (ws / SYNTHESIZED_GATES_FILENAME).exists()
    justification = json.loads((ws / VALIDATION_REPORT_FILENAME).read_text())[
        "findings"][0]["justification"]
    assert "No report from" not in justification


def test_no_reports_names_every_persona(tmp_path: Path, monkeypatch: Any) -> None:
    lines = _console_lines(monkeypatch)
    ws = _launch_fails(tmp_path, _PanelHarness(lambda persona: _reports(None)),
                       "no persona returned a report")
    assert sorted(line.split(":")[0] for line in lines if "no report from" in line) == sorted(
        f"  [s11] no report from {p}" for p in PERSONAS)
    _assert_no_outputs(ws)


# The persona session's read backend on deepagents


def test_persona_backend_refuses_the_post_scan_deny_set(tmp_path: Path) -> None:
    """S11 reads refuse earlier remediation output, as S11 on the sdk route and pre-panel did."""
    ws = _case_workspace(tmp_path)
    (ws / "security-remediation").mkdir()
    (ws / "security-remediation" / "prior.json").write_text('{"fix_status": "Fixed"}\n')
    cfg = _cfg(tmp_path)
    persona = launcher_mod._personas(cfg)[0]
    backend = _session_backend(
        launcher_mod.build_persona_options(cfg, _manifest(), ws, ws, persona))
    res = backend.read("/security-remediation/prior.json")
    assert res.file_data is None
    assert res.error is not None and "security-remediation" in res.error


def test_persona_backend_is_read_only_and_refuses_vcs_metadata(tmp_path: Path) -> None:
    ws = _case_workspace(tmp_path)
    (ws / ".git").mkdir()
    (ws / ".git" / "config").write_text("url = https://user:tok@host/r.git\n")
    cfg = _cfg(tmp_path)
    persona = launcher_mod._personas(cfg)[0]
    backend = _session_backend(
        launcher_mod.build_persona_options(cfg, _manifest(), ws, ws, persona))
    assert backend.read("/app.py").error is None
    assert backend.read("/.git/config").file_data is None
    assert backend.write("/pwn.py", "x = 1\n").error
    assert not (ws / "pwn.py").exists()


# Real deepagents persona graphs, scripted models


class _ReactiveModel(GenericFakeChatModel):
    """Fake chat model whose reply is a function of the conversation and the tools bound."""

    respond: Any
    seen: list
    bound: frozenset[str] = frozenset()

    def bind_tools(self, tools: Any, **_kwargs: Any) -> _ReactiveModel:
        # A bound copy, not self: three persona sessions share this model concurrently.
        return self.model_copy(update={"bound": frozenset(
            getattr(t, "name", None) or (t.get("name") if isinstance(t, dict) else "")
            for t in tools)})

    def _generate(self, messages: list[BaseMessage], *args: Any, **kwargs: Any) -> ChatResult:
        self.seen.append((list(messages), self.bound))
        reply = self.respond(list(messages), self.bound)
        return ChatResult(generations=[ChatGeneration(message=reply)])


def _call(name: str, args: dict[str, Any], call_id: str) -> dict[str, Any]:
    return {"name": name, "args": args, "id": call_id, "type": "tool_call"}


def _persona_in(messages: list[BaseMessage]) -> str:
    first = next(m for m in messages if isinstance(m, HumanMessage))
    return _persona_of(str(first.content))


def _tool_messages(messages: list[BaseMessage]) -> list[ToolMessage]:
    return [m for m in messages if isinstance(m, ToolMessage)]


def _report_call(persona: str, status: str = "pass", call_id: str = "r") -> AIMessage:
    args = {"persona": persona, "tracking_id": CASE, "gates": _gate_dicts(status, persona)}
    return AIMessage(content="", tool_calls=[_call("PersonaReport", args, call_id)])


def _real_panel(tmp_path: Path, monkeypatch: Any, respond: Any, **launch: Any,
                ) -> tuple[_ReactiveModel, int, Path]:
    model = _ReactiveModel(messages=iter(()), respond=respond, seen=[])
    patch_models(monkeypatch, model)
    code, ws = _launch(tmp_path, None, **launch)  # harness=None: the configured deepagents
    return model, code, ws


def _calls_by_persona(model: _ReactiveModel) -> dict[str, list[tuple[list, frozenset]]]:
    grouped: dict[str, list[tuple[list, frozenset]]] = {}
    for messages, bound in model.seen:
        grouped.setdefault(_persona_in(messages), []).append((messages, bound))
    return grouped


def test_real_persona_graph_retries_an_invalid_report_and_scores_the_valid_one(
    tmp_path: Path, monkeypatch: Any,
) -> None:
    """First report fails the schema; the error goes back; only the corrected report votes."""
    def respond(messages: list[BaseMessage], _bound: frozenset[str]) -> AIMessage:
        persona = _persona_in(messages)
        if not _tool_messages(messages):
            # Missing `gates`: a schema-invalid report that must not be scored as anything.
            return AIMessage(content="", tool_calls=[_call(
                "PersonaReport", {"persona": persona, "tracking_id": CASE}, "bad")])
        return _report_call(persona, "fail", "good")

    model, code, ws = _real_panel(tmp_path, monkeypatch, respond)
    assert code == 0
    per_persona = _calls_by_persona(model)
    assert sorted(per_persona) == sorted(PERSONAS[:2])  # they agree, so no tie-breaker
    for calls in per_persona.values():
        assert len(calls) == 2
        retry_messages, _bound = calls[1]
        (error,) = _tool_messages(retry_messages)
        assert "gates" in str(error.content)
    gates = _gates_by_name(ws)
    assert {g["status"] for g in gates.values()} == {"fail"}
    assert all(set(g["persona_votes"]) == set(PERSONAS[:2]) for g in gates.values())


def test_real_persona_graph_binds_reads_facts_and_report_only(
    tmp_path: Path, monkeypatch: Any,
) -> None:
    model, code, _ws = _real_panel(
        tmp_path, monkeypatch, lambda messages, _bound: _report_call(
            _persona_in(messages), "fail" if _persona_in(messages) == "penetration-tester" else "pass"))
    assert code == 0
    assert len(model.seen) == len(PERSONAS)
    for _messages, bound in model.seen:
        # No `task`, no write/edit/execute: the persona's reads, its fact tools and its report.
        assert bound == {"ls", "read_file", "glob", "grep", *FACT_TOOLS, "PersonaReport"}


def test_real_persona_graph_refuses_forged_writes_and_dispatch(
    tmp_path: Path, monkeypatch: Any,
) -> None:
    """A persona forging write/edit/shell/task calls it was never offered gets refusals."""
    forged = [
        _call("write_file", {"file_path": "/pwn.py", "content": "x = 1\n"}, "w"),
        _call("edit_file", {"file_path": "/app.py", "old_string": "ast", "new_string": "e"}, "e"),
        _call("execute", {"command": "touch /tmp/vvah-pwned"}, "x"),
        _call("task", {"description": "review", "subagent_type": "general-purpose"}, "t"),
    ]

    def respond(messages: list[BaseMessage], _bound: frozenset[str]) -> AIMessage:
        if not _tool_messages(messages):
            return AIMessage(content="", tool_calls=forged)
        return _report_call(_persona_in(messages))

    model, code, ws = _real_panel(tmp_path, monkeypatch, respond)
    assert code == 0
    assert not (ws / "pwn.py").exists()
    assert (ws / "app.py").read_text(encoding="utf-8") == "ast.literal_eval(x)\n"
    for calls in _calls_by_persona(model).values():
        results = _tool_messages(calls[-1][0])
        assert {m.tool_call_id for m in results} == {"w", "e", "x", "t"}
        assert all(REFUSED in str(m.content) for m in results), [m.content for m in results]


def test_real_persona_graph_redacts_secrets_read_from_the_workspace(
    tmp_path: Path, monkeypatch: Any,
) -> None:
    def respond(messages: list[BaseMessage], _bound: frozenset[str]) -> AIMessage:
        if not _tool_messages(messages):
            return AIMessage(content="", tool_calls=[
                _call("read_file", {"file_path": "/settings.py"}, "rd")])
        return _report_call(_persona_in(messages))

    model, code, _ws = _real_panel(tmp_path, monkeypatch, respond,
                                   extra_files={"settings.py": f"KEY = '{CRED}'\n"})
    assert code == 0
    for calls in _calls_by_persona(model).values():
        (read,) = _tool_messages(calls[-1][0])
        assert "KEY =" in str(read.content)
        for secret in ("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"):
            assert secret not in str(read.content)


def test_real_persona_graph_budget_forces_the_final_report_turn(
    tmp_path: Path, monkeypatch: Any,
) -> None:
    """A persona that never stops reading is cut off with only the report tool left."""
    def respond(messages: list[BaseMessage], bound: frozenset[str]) -> AIMessage:
        if bound == {"PersonaReport"}:
            return _report_call(_persona_in(messages), "partial")
        offset = len(_tool_messages(messages))
        return AIMessage(content="", tool_calls=[_call(
            "read_file", {"file_path": "/app.py", "offset": offset, "limit": 1}, f"r{offset}")])

    model, code, ws = _real_panel(tmp_path, monkeypatch, respond, max_model_calls=2)
    assert code == 0
    for calls in _calls_by_persona(model).values():
        assert len(calls) == 2
        final_messages, final_bound = calls[-1]
        assert final_bound == {"PersonaReport"}
        assert "FINAL TURN" in str(final_messages[-1].content)
    assert {g["status"] for g in _gates_by_name(ws).values()} == {"partial"}


# Env propagation


def test_build_env_propagates_configurable_env_vars(tmp_path: Path, monkeypatch: Any) -> None:
    from vvaharness.validation.constants.artifacts import ANTHROPIC_API_KEY

    monkeypatch.setenv("OPENAI_API_KEY", "openai-secret")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://api.example.com/v1")
    cfg = SimpleNamespace(ghe=SimpleNamespace(token=None, archived_token=None))
    manifest = SimpleNamespace(case_id="CASE-1", session_id="s1")
    env = _build_env(cfg, manifest, tmp_path, tmp_path / "out")  # type: ignore[arg-type]
    assert env["OPENAI_API_KEY"] == "openai-secret"
    assert env["OPENAI_BASE_URL"] == "https://api.example.com/v1"
    assert ANTHROPIC_API_KEY in env


def test_default_validate_env_vars_is_the_propagated_set() -> None:
    """The default list is the whole contract: Anthropic + OpenAI-compatible endpoints."""
    assert list(_DEFAULT_VALIDATE_ENV_VARS) == [
        "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL",
        "OPENAI_API_KEY", "OPENAI_BASE_URL",
    ]


def test_validation_config_cannot_carry_a_step_validate_override() -> None:
    """Guards the removal of the always-None ``step_validate.env`` override.

    The launcher used to read ``getattr(config, "step_validate", None)`` off this
    pydantic Config. It has no such field and forbids extras, so the branch was
    unreachable and the default list always won. Re-adding an env override here
    would need a real typed field, not a getattr.
    """
    from vvaharness.validation.config import Config

    assert "step_validate" not in Config.model_fields
    assert Config.model_config.get("extra") == "forbid"


# Heartbeat


def test_heartbeat_ticker_fires_despite_continuous_activity(monkeypatch: Any) -> None:
    """The heartbeat ticks on a fixed cadence, even while tool calls keep arriving."""
    monkeypatch.setattr(launcher_mod, "_HEARTBEAT_SECS", 0.05)
    state = launcher_mod._HeartbeatState()
    lines: list[str] = []
    monkeypatch.setattr(launcher_mod.console, "write", lines.append)

    async def _run() -> None:
        async with anyio.create_task_group() as tg:
            tg.start_soon(launcher_mod._heartbeat_ticker, state, "case-1", time.monotonic())

            async def _keep_busy() -> None:
                # Simulated non-converging loop: activity never stops for a full tick.
                for _ in range(20):
                    state.last_activity = time.monotonic()
                    await anyio.sleep(0.01)
                tg.cancel_scope.cancel()

            tg.start_soon(_keep_busy)

    anyio.run(_run)
    assert any("[s11] heartbeat" in line for line in lines)


# CLI parity: registry accepts deepagents and it is an allowed validator backend


def test_get_harness_supports_deepagents() -> None:
    from vvaharness.backends.harness.registry import get_harness

    harness = get_harness("deepagents")
    assert isinstance(harness, DeepAgentHarness)


# CLI model env application


def test_apply_model_env_accepts_deepagents_backend(monkeypatch: Any, tmp_path: Path) -> None:
    from vvaharness.validation.cli._model import _apply_model_env

    cfg_path = tmp_path / "deepagents.yaml"
    cfg_path.write_text(
        "models:\n  validate:\n    orchestrator: {id: gpt-5.5, via: deepagents}\n"
        "step_validate:\n  enabled: true\n",
        encoding="utf-8",
    )

    rc, overrides = _apply_model_env(str(cfg_path))
    assert rc == 0
    assert overrides["model"] == "gpt-5.5"
    assert overrides["via"] == "deepagents"


def test_apply_model_env_routes_openai_backend_to_deepagents(monkeypatch: Any, tmp_path: Path) -> None:
    """A `via: openai` validate role is routed onto DeepAgents with the OpenAI provider.

    See tests/test_validate_backend_routing.py for the full routing contract; this
    asserts the DeepAgents-facing half — the pair the harness and model builder see.
    """
    from vvaharness.validation.cli._model import _apply_model_env

    cfg_path = tmp_path / "openai.yaml"
    cfg_path.write_text(
        "models:\n  validate:\n    orchestrator: {id: gpt-5.5, via: openai}\n"
        "step_validate:\n  enabled: true\n",
        encoding="utf-8",
    )

    rc, overrides = _apply_model_env(str(cfg_path))
    assert rc == 0
    assert overrides["model"] == "gpt-5.5"
    assert overrides["via"] == "deepagents"
    assert overrides["provider"] == "openai"


def test_apply_model_env_exports_persona_models_without_openai_rejection(tmp_path: Path) -> None:
    from vvaharness.validation.cli._model import _apply_model_env

    cfg_path = tmp_path / "personas.yaml"
    cfg_path.write_text(
        "models:\n"
        "  validate:\n"
        "    orchestrator: {id: gpt-5.5, via: deepagents}\n"
        "    security_architect: {id: gpt-mini, via: openai}\n"
        "    penetration_tester: {id: gpt-mini}\n"
        "step_validate:\n  enabled: true\n",
        encoding="utf-8",
    )

    rc, overrides = _apply_model_env(str(cfg_path))
    assert rc == 0
    # persona models now travel through overrides, not os.environ
    assert overrides["security_architect_model"] == "gpt-mini"
    assert overrides["penetration_tester_model"] == "gpt-mini"


# session_id propagation


def test_make_terminal_result_propagates_session_id() -> None:
    state = {
        "messages": [AIMessage(content="done")],
        "structured_response": {"verdict": "pass"},
    }
    terminal = make_terminal_result(state, session_id="abc123")
    assert terminal.session_id == "abc123"


def test_make_terminal_result_defaults_session_id_to_none() -> None:
    state = {"messages": [AIMessage(content="done")]}
    terminal = make_terminal_result(state)
    assert terminal.session_id is None


# error wrapping


def test_translate_stream_events_error_tool_message(tmp_path: Path) -> None:
    event = {
        "tools": {
            "messages": [ToolMessage(content="oops", tool_call_id="tc1", status="error")],
        },
    }

    async def _collect() -> list[Any]:
        return [m async for m in translate_stream_events(event, set())]

    messages = _run_sync(_collect())
    assert len(messages) == 1
    assert isinstance(messages[0], HarnessToolResult)
    assert messages[0].is_error is True


def test_translate_stream_events_deduplicates_tool_call_ids() -> None:
    seen: set[str] = {"tc1"}  # pre-seed tc1 as already seen
    event = {
        "model": {
            "messages": [
                AIMessage(
                    content="",
                    tool_calls=[{"id": "tc1", "name": "Read", "args": {}}],
                ),
            ],
        },
    }

    async def _collect() -> list[Any]:
        return [m async for m in translate_stream_events(event, seen)]

    messages = _run_sync(_collect())
    tool_uses = [m for m in messages if isinstance(m, HarnessToolUse)]
    assert len(tool_uses) == 0


def test_translate_stream_events_list_content_ai_message() -> None:
    event = {
        "model": {
            "messages": [
                AIMessage(content=[{"type": "text", "text": "from list"}]),
            ],
        },
    }

    async def _collect() -> list[Any]:
        return [m async for m in translate_stream_events(event, set())]

    messages = _run_sync(_collect())
    texts = [m for m in messages if isinstance(m, HarnessAssistantText)]
    assert len(texts) == 1
    assert texts[0].text == "from list"


# synthesize_gates_for_finding

def _make_report(persona: str, tracking_id: str, gate_name: str, status: str) -> PersonaReport:
    return PersonaReport(
        persona=persona,
        tracking_id=tracking_id,
        gates=[PersonaGateEntry(gate_name=gate_name, status=status, summary=f"{persona} says {status}")],
    )


def test_synthesize_gates_majority_agreement_gives_high_confidence() -> None:
    reports = [
        _make_report("security-architect", "t1", "root_cause", "pass"),
        _make_report("pen-tester", "t1", "root_cause", "pass"),
        _make_report("cross-repo-analyzer", "t1", "root_cause", "fail"),
    ]
    # Scoped to root_cause: this test is about vote tallying, not required-gate completeness.
    gates = synthesize_gates_for_finding(reports, "t1", required_gates=("root_cause",))
    assert len(gates) == 1
    assert gates[0].status == "pass"
    assert gates[0].confidence == "HIGH"


def test_synthesize_gates_single_voter_gives_flagged_confidence() -> None:
    reports = [_make_report("security-architect", "t1", "root_cause", "pass")]
    gates = synthesize_gates_for_finding(reports, "t1", required_gates=("root_cause",))
    assert len(gates) == 1
    assert gates[0].confidence == "FLAGGED"


def test_synthesize_gates_disagreement_picks_lowest_status() -> None:
    reports = [
        _make_report("security-architect", "t1", "root_cause", "pass"),
        _make_report("pen-tester", "t1", "root_cause", "fail"),
    ]
    gates = synthesize_gates_for_finding(reports, "t1")
    assert gates[0].status == "fail"
    assert gates[0].confidence == "FLAGGED"


def test_synthesize_gates_even_split_is_conservative_and_flagged() -> None:
    # 2 pass / 2 fail resolves to the conservative status (fail) at FLAGGED --
    # never an insertion-order winner at HIGH confidence.
    reports = [
        _make_report("a", "t1", "root_cause", "pass"),
        _make_report("b", "t1", "root_cause", "pass"),
        _make_report("c", "t1", "root_cause", "fail"),
        _make_report("d", "t1", "root_cause", "fail"),
    ]
    gates = synthesize_gates_for_finding(reports, "t1")
    assert gates[0].status == "fail"
    assert gates[0].confidence == "FLAGGED"


def test_score_fix_tolerates_unknown_gate_name() -> None:
    """An unrecognised gate name must neither raise nor be silently swallowed.

    Gate names are an OPEN vocabulary, so the name cannot be rejected at parse time; the
    engine's shape check refuses the criteria set instead (INCONCLUSIVE, unscored). The
    unknown gate is still carried on the result -- dropping it would hide the evidence for
    that refusal, and would let a hallucinated gate look like a gate that was never emitted.
    """
    from vvaharness.validation.scoring import score_fix

    gates = [
        {"gate_name": "root_cause", "status": "pass", "summary": "s"},
        {"gate_name": "instance_coverage", "status": "pass", "summary": "s"},
        {"gate_name": "no_new_vulnerabilities", "status": "pass", "summary": "s"},
        {"gate_name": "security_best_practices", "status": "pass", "summary": "s"},
        {"gate_name": "hallucinated_gate", "status": "pass", "summary": "s"},
    ]
    result = score_fix(gates)  # must not raise on the unknown name
    assert {g.name for g in result.gates} == {
        "root_cause",
        "instance_coverage",
        "no_new_vulnerabilities",
        "security_best_practices",
        "hallucinated_gate",
    }
    # Four perfect passes must not score Fixed when a fifth, unknown gate came with them.
    assert result.decision is Decision.INCONCLUSIVE
    assert result.raw_score == 0.0


def test_synthesize_gates_merges_evidence_from_multiple_personas() -> None:
    r1 = PersonaReport(
        persona="security-architect",
        tracking_id="t1",
        gates=[PersonaGateEntry(
            gate_name="root_cause",
            status="pass",
            summary="ok",
            evidence=[{"file": "a.py", "line": 1, "snippet": "x"}],
        )],
    )
    r2 = PersonaReport(
        persona="pen-tester",
        tracking_id="t1",
        gates=[PersonaGateEntry(
            gate_name="root_cause",
            status="pass",
            summary="good",
            evidence=[{"file": "b.py", "line": 2, "snippet": "y"}],
        )],
    )
    gates = synthesize_gates_for_finding([r1, r2], "t1")
    evidence_files = {e.file for e in gates[0].evidence}
    assert evidence_files == {"a.py", "b.py"}


def test_synthesize_gates_empty_reports_returns_empty() -> None:
    assert synthesize_gates_for_finding([], "t1") == []


def test_synthesize_gates_ignores_non_matching_tracking_id() -> None:
    reports = [_make_report("security-architect", "t2", "root_cause", "pass")]
    gates = synthesize_gates_for_finding(reports, "t1")
    assert gates == []


# diff_facts

_SIMPLE_DIFF = """\
--- a/src/auth.py
+++ b/src/auth.py
@@ -10,3 +10,4 @@
 context line
+new_line_1
+new_line_2
 another context
"""


def test_parse_diff_patch_returns_empty_when_no_file(tmp_path: Path) -> None:
    assert parse_diff_patch(tmp_path) == []


def test_parse_diff_patch_parses_added_ranges(tmp_path: Path) -> None:
    (tmp_path / "diff.patch").write_text(_SIMPLE_DIFF, encoding="utf-8")
    changes = parse_diff_patch(tmp_path)
    assert any(c.path == "src/auth.py" and c.added_ranges for c in changes)


def test_parse_diff_patch_tolerates_non_utf8_bytes(tmp_path: Path) -> None:
    """A non-UTF-8 byte in diff.patch (binary file patch, unusual source
    encoding) must not raise UnicodeDecodeError and kill the whole S11
    session over a read-only fact tool."""
    raw = _SIMPLE_DIFF.encode("utf-8") + b"\xff\xfe binary noise\n"
    (tmp_path / "diff.patch").write_bytes(raw)
    changes = parse_diff_patch(tmp_path)
    assert any(c.path == "src/auth.py" and c.added_ranges for c in changes)


def test_diff_touched_returns_true_for_changed_file(tmp_path: Path) -> None:
    (tmp_path / "diff.patch").write_text(_SIMPLE_DIFF, encoding="utf-8")
    result = diff_touched(tmp_path, "src/auth.py")
    assert result["touched"] is True


def test_diff_touched_returns_false_for_unchanged_file(tmp_path: Path) -> None:
    (tmp_path / "diff.patch").write_text(_SIMPLE_DIFF, encoding="utf-8")
    result = diff_touched(tmp_path, "src/unrelated.py")
    assert result["touched"] is False
    assert result["added_ranges"] == []


def test_build_diff_impact_map_detects_trust_boundary(tmp_path: Path) -> None:
    (tmp_path / "diff.patch").write_text(_SIMPLE_DIFF, encoding="utf-8")
    impact = build_diff_impact_map(tmp_path)
    assert impact.trust_boundary_touched is True  # "auth" in path


def test_build_diff_impact_map_no_trust_boundary(tmp_path: Path) -> None:
    diff = "--- a/src/utils.py\n+++ b/src/utils.py\n@@ -1,1 +1,2 @@\n context\n+added\n"
    (tmp_path / "diff.patch").write_text(diff, encoding="utf-8")
    impact = build_diff_impact_map(tmp_path)
    assert impact.trust_boundary_touched is False
    assert "src/utils.py" in impact.files_changed


# StreamingOptions.timeout on the DeepAgents route


def test_run_streaming_without_timeout_is_unaffected(tmp_path: Path, monkeypatch: Any) -> None:
    """options.timeout left unset (None) must take the original, unbounded code path."""
    import vvaharness.backends.harness.deepagents.client as da_client

    class _OneEventGraph:
        async def astream(self, *_a: Any, **_kw: Any) -> Any:
            yield ((), {"model": {"messages": [AIMessage(content="done")]}})

        async def aget_state(self, *_a: Any, **_kw: Any) -> Any:
            return SimpleNamespace(values={"messages": [AIMessage(content="done")]})

    monkeypatch.setattr(da_client, "build_streaming_agent", lambda options: (_OneEventGraph(), {}))

    harness = da_client.DeepAgentHarness()
    options = StreamingOptions(model="gpt-test", cwd=tmp_path, env={})

    async def _collect() -> list[Any]:
        return [m async for m in harness.run_streaming("prompt", options)]

    messages = _run_sync(_collect())
    assert any(isinstance(m, HarnessResult) for m in messages)


def test_run_streaming_times_out_and_raises_call_timeout_error(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """A graph whose astream() hangs forever must raise CallTimeoutError, not hang the run."""
    import vvaharness.backends.harness.deepagents.client as da_client
    from vvaharness.backends.harness.models import CallTimeoutError

    class _HangingGraph:
        async def astream(self, *_a: Any, **_kw: Any) -> Any:
            await asyncio.sleep(10)
            if False:  # pragma: no cover -- keeps this an async generator, never reached
                yield None

    monkeypatch.setattr(da_client, "build_streaming_agent", lambda options: (_HangingGraph(), {}))

    harness = da_client.DeepAgentHarness()
    options = StreamingOptions(model="gpt-test", cwd=tmp_path, env={}, timeout=0.02)

    async def _drain() -> None:
        async for _ in harness.run_streaming("prompt", options):
            pass

    with pytest.raises(CallTimeoutError) as excinfo:
        _run_sync(_drain())
    assert excinfo.value.route == "deepagents"
    assert excinfo.value.budget_s == options.timeout
    assert excinfo.value.error_code == "VVAH-E008"


def test_stream_session_heartbeat_reports_elapsed_and_per_agent_tool_counts(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """A session that sends one tool call then goes silent must print a heartbeat line
    naming the case, elapsed/quiet seconds, and a per-agent HarnessToolUse tally --
    mirroring s6_verify.py's heartbeat pattern."""
    import anyio

    from vvaharness.validation.session import launcher as launcher_mod

    monkeypatch.setattr(launcher_mod, "_HEARTBEAT_SECS", 0.02)
    monkeypatch.setattr(launcher_mod, "_BACKSTOP_GRACE_S", 0.05)

    lines: list[str] = []
    monkeypatch.setattr(launcher_mod.console, "write", lines.append)

    class _OneMessageThenSilentHarness:
        async def run_streaming(self, _prompt: str, _options: object) -> Any:
            yield HarnessToolUse(tool_id="t1", name="Read", agent="security-architect")
            await asyncio.sleep(10)
            if False:  # pragma: no cover -- keeps this an async generator, never reached
                yield None

    async def _run() -> None:
        await launcher_mod._stream_session(
            _OneMessageThenSilentHarness(),  # type: ignore[arg-type]
            "validate",
            StreamingOptions(model="test", cwd=tmp_path, timeout=0.08),
            session_id="s1",
            log_dir=tmp_path / "logs",
            case_label="F-9",
        )

    with pytest.raises(Exception):  # noqa: PT011, BLE001 -- any HarnessError/ValidationSessionError
        anyio.run(_run)

    heartbeats = [line for line in lines if "heartbeat" in line]
    assert heartbeats, f"no heartbeat line printed; captured: {lines}"
    assert any("F-9" in line for line in heartbeats)
    assert any("security-architect=1" in line for line in heartbeats)


def test_stream_session_heartbeat_attributes_unlabelled_tool_calls_to_the_persona(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """A top-level persona session's tool calls carry no agent name; the tally names the persona."""
    monkeypatch.setattr(launcher_mod, "_HEARTBEAT_SECS", 0.02)
    monkeypatch.setattr(launcher_mod, "_BACKSTOP_GRACE_S", 0.05)
    lines = _console_lines(monkeypatch)

    class _OneUnlabelledCallThenSilentHarness:
        async def run_streaming(self, _prompt: str, _options: object) -> Any:
            yield HarnessToolUse(tool_id="t1", name="read_file")
            await asyncio.sleep(10)

    async def _run() -> None:
        await launcher_mod._stream_session(
            _OneUnlabelledCallThenSilentHarness(),  # type: ignore[arg-type]
            "validate",
            StreamingOptions(model="test", cwd=tmp_path, timeout=0.08),
            session_id="s1",
            log_dir=tmp_path / "logs",
            case_label="F-9 [penetration-tester]",
            agent_label="penetration-tester",
        )

    with pytest.raises(ValidationSessionError, match="CallTimeoutError"):
        anyio.run(_run)
    heartbeats = [line for line in lines if "heartbeat" in line]
    assert heartbeats, f"no heartbeat line printed; captured: {lines}"
    assert any("tool calls: penetration-tester=1" in line for line in heartbeats)
    assert not any("session=" in line for line in heartbeats)


def test_run_streaming_tool_use_loop_also_times_out(tmp_path: Path, monkeypatch: Any) -> None:
    """A graph that streams forever (never a hang on a single await) still hits the deadline."""
    import vvaharness.backends.harness.deepagents.client as da_client
    from vvaharness.backends.harness.models import CallTimeoutError

    class _ForeverGraph:
        async def astream(self, *_a: Any, **_kw: Any) -> Any:
            n = 0
            while True:
                n += 1
                yield ((), {"model": {"messages": [AIMessage(
                    content="",
                    tool_calls=[{"id": f"tc{n}", "name": "Read", "args": {}}],
                )]}})
                await asyncio.sleep(0.005)

    monkeypatch.setattr(da_client, "build_streaming_agent", lambda options: (_ForeverGraph(), {}))

    harness = da_client.DeepAgentHarness()
    options = StreamingOptions(model="gpt-test", cwd=tmp_path, env={}, timeout=0.05)

    async def _drain() -> None:
        async for _ in harness.run_streaming("prompt", options):
            pass

    with pytest.raises(CallTimeoutError):
        _run_sync(_drain())
