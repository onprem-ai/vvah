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

"""The persona rules must reach every persona session, on every route, the same way.

There is no orchestrator model on any route: the host runs each persona as its own
session. So every persona's system prompt carries the adversarial-review rules and the
gate criteria inline (deepagents, cli and sdk alike), nothing scoring- or orchestrator-shaped
reaches any
session, and the injected ``.claude/`` directory holds only settings and the transcript
hook -- no rules or skills for a session to auto-load. On cli/sdk the prompt also names
the fact tools by the ``mcp__facts__`` names they carry on that route.
Offline and deterministic -- no network, no LLM, no subprocess.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from vvaharness.models import FIX_VALIDATION_GATES
from vvaharness.validation.config import load_config
from vvaharness.validation.constants.artifacts import CLAUDE_DIRNAME, LOGGING_DIRNAME
from vvaharness.validation.constants.paths import FIX_VALIDATION
from vvaharness.validation.constants.tools import FACT_TOOLS
from vvaharness.validation.models import Manifest
from vvaharness.validation.session import launcher as launcher_mod
from vvaharness.validation.session import rules as rules_mod
from vvaharness.validation.session.config_inject import (
    CLAUDE_CONFIG_SOURCE,
    inject_claude_config,
)
from vvaharness.validation.session.launcher import _injects_claude_config
from vvaharness.validation.session.rules import persona_rules_text
from vvaharness.validation.subagents import load_agents

ROUTES = ("deepagents", "cli", "sdk")
CLAUDE_ROUTES = ("cli", "sdk")

PERSONA_MARKER = "Persona Isolation"
SECRET_PERSONA_MARKER = "Secret-Exposure Evidence"
RULES_HEADING = "# Adversarial Review Rules"
GATE_CRITERIA_HEADING = "# Gate Criteria"

#: Text that only the deleted orchestrator prompt / scoring matrix / synthesis rules carried.
ORCHESTRATOR_MARKERS = (
    "Scoring Execution",
    "JIRA Status Transitions",
    "Status Multipliers",
    "Decision Thresholds",
    "Code-level signals only",
    "Rotation attestation",
    "Synthesis Rules",
    "orchestrator synthesizes",
    "The orchestrator applies",
    "Scoring Matrix",
    "validation-scoring",
)


def _config(tmp_path: Path, via: str):
    """A config for *via*; cli and sdk point agent.binary at a fake, never-run executable."""
    cfg = load_config(tmp_path, overrides={"via": via})  # type: ignore[arg-type]
    if via not in CLAUDE_ROUTES:
        return cfg
    fake_claude = tmp_path / "bin" / "claude"
    fake_claude.parent.mkdir(exist_ok=True)
    fake_claude.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_claude.chmod(0o755)
    return cfg.model_copy(update={"agent": cfg.agent.model_copy(
        update={"binary": str(fake_claude)})})


def _persona_prompts(tmp_path: Path, via: str) -> dict[str, str]:
    """Each persona's session system prompt on *via*, as build_persona_options sets it."""
    cfg = _config(tmp_path, via)
    manifest = Manifest(case_id="T-1", session_id="s")
    prompts: dict[str, str] = {}
    for persona in launcher_mod._personas(cfg):
        options = launcher_mod.build_persona_options(cfg, manifest, tmp_path, tmp_path, persona)
        assert options.system_prompt is not None, (via, persona.name)
        prompts[persona.name] = options.system_prompt
    return prompts


# ── which routes get the injected .claude/ directory ────────────────────────


def test_injects_claude_config_only_for_cli_and_sdk() -> None:
    def cfg(via: str) -> SimpleNamespace:
        return SimpleNamespace(agent=SimpleNamespace(via=via))

    assert _injects_claude_config(cfg("cli")) is True  # type: ignore[arg-type]
    assert _injects_claude_config(cfg("sdk")) is True  # type: ignore[arg-type]
    assert _injects_claude_config(cfg("deepagents")) is False  # type: ignore[arg-type]
    assert _injects_claude_config(cfg("openai")) is False  # type: ignore[arg-type]


# ── the rules text itself ───────────────────────────────────────────────────


def test_persona_rules_text_is_stripped_of_the_licence_header() -> None:
    text = persona_rules_text()
    assert text.startswith(RULES_HEADING)
    assert "Copyright 2026 Visa" not in text
    assert "<!--" not in text
    assert text == text.strip()


def test_persona_rules_include_backend_aware_secret_verification() -> None:
    text = persona_rules_text()
    assert PERSONA_MARKER in text
    assert SECRET_PERSONA_MARKER in text
    assert "If `PatternScan` is present in your granted tools" in text
    assert 'call `PatternScan("secret_exposure")`' in text
    assert "If `PatternScan` is not present" in text
    assert "never with the removed plaintext value" in text
    assert "Never reconstruct the removed value or place it in a tool query" in text
    # The old reconstruct-and-grep procedure must not come back.
    assert "Identify the secret token(s)" not in text
    assert "Record the command and its output verbatim" not in text


@pytest.mark.parametrize("filename", [rules_mod.ADVERSARIAL_RULES, rules_mod.GATE_CRITERIA])
def test_rules_files_have_no_orchestrator_synthesis_section(filename: str) -> None:
    """Synthesis is host code now; no rules file may tell a model to synthesize."""
    raw = (CLAUDE_CONFIG_SOURCE / "rules" / filename).read_text(encoding="utf-8")
    assert "## Synthesis Rules" not in raw
    assert "orchestrator" not in raw.lower()
    for marker in ORCHESTRATOR_MARKERS:
        assert marker not in raw, marker


def test_gate_criteria_define_every_gate_once_and_no_scoring() -> None:
    """The personas judge each gate's question; weights and thresholds stay host-side."""
    text = persona_rules_text()
    for gate in FIX_VALIDATION_GATES:
        assert text.count(f"## {gate}\n") == 1, gate
    for scoring_term in ("weight", "threshold", "raw_score", "Partially Fixed", "Not Fixed"):
        assert scoring_term not in text, scoring_term


def test_only_the_persona_rules_ship_and_the_orchestrator_assets_are_gone() -> None:
    assert sorted(p.name for p in (CLAUDE_CONFIG_SOURCE / "rules").iterdir()) == [
        rules_mod.ADVERSARIAL_RULES, rules_mod.GATE_CRITERIA]
    assert not (CLAUDE_CONFIG_SOURCE / "skills").exists()
    assert not (CLAUDE_CONFIG_SOURCE.parent / "prompts" / "system.md").exists()
    assert not hasattr(rules_mod, "orchestrator_rules_text")
    assert not hasattr(rules_mod, "SCORING_RULES")


def test_config_has_no_orchestrator_prompt_path(tmp_path: Path) -> None:
    assert not hasattr(load_config(tmp_path).paths, "prompts_dir")


# ── every persona prompt, on every route ────────────────────────────────────


@pytest.mark.parametrize("via", ROUTES)
def test_every_persona_prompt_carries_the_rules_once(tmp_path: Path, via: str) -> None:
    prompts = _persona_prompts(tmp_path, via)
    assert set(prompts) == set(FIX_VALIDATION.agent_names)
    rules = persona_rules_text()
    for name, prompt in prompts.items():
        assert rules in prompt, (via, name)
        assert prompt.count(RULES_HEADING) == 1, (via, name)
        assert prompt.count(GATE_CRITERIA_HEADING) == 1, (via, name)
        assert SECRET_PERSONA_MARKER in prompt, (via, name)


@pytest.mark.parametrize("via", ROUTES)
def test_no_persona_prompt_carries_orchestrator_or_scoring_text(
    tmp_path: Path, via: str,
) -> None:
    for name, prompt in _persona_prompts(tmp_path, via).items():
        for marker in ORCHESTRATOR_MARKERS:
            assert marker not in prompt, (via, name, marker)
        assert "orchestrator" not in prompt.lower(), (via, name)
        # No dangling pointer at a rules directory the session was never given.
        assert ".claude/rules" not in prompt, (via, name)
        # No report channel other than the session's native structured output.
        assert "SubmitPersonaReport" not in prompt, (via, name)
        # Staging never copies the remediation sidecar; no prompt may send a persona after it.
        assert "security-remediation" not in prompt, (via, name)


@pytest.mark.parametrize("via", CLAUDE_ROUTES)
def test_claude_route_prompts_name_every_fact_tool_by_its_mcp_name(
    tmp_path: Path, via: str,
) -> None:
    for name, prompt in _persona_prompts(tmp_path, via).items():
        for tool in FACT_TOOLS:
            assert f"`mcp__facts__{tool}`" in prompt, (via, name, tool)
        # The note follows the rules, so the rules stay one contiguous block.
        assert prompt.index(persona_rules_text()) < prompt.index("mcp__facts__"), (via, name)


def test_deepagents_prompts_use_bare_fact_tool_names(tmp_path: Path) -> None:
    """deepagents binds the fact tools under their bare names; an mcp__ name matches nothing."""
    for name, prompt in _persona_prompts(tmp_path, "deepagents").items():
        assert "mcp__facts__" not in prompt, name


def test_bundled_personas_receive_tool_aware_secret_instructions() -> None:
    for name, agent in load_agents().items():
        assert "when they are present in your granted toolset" in agent.prompt, name
        assert "When a fact tool is unavailable" in agent.prompt, name
        assert "never reconstruct or report a plaintext candidate" in agent.prompt, name


def test_prompt_suffix_appends_to_every_persona() -> None:
    base = load_agents()
    suffixed = load_agents(prompt_suffix=persona_rules_text())
    assert set(base) == set(suffixed)
    for name, agent in suffixed.items():
        assert PERSONA_MARKER in agent.prompt, name
        assert SECRET_PERSONA_MARKER in agent.prompt, name
        assert "If `PatternScan` is present in your granted tools" in agent.prompt, name
        assert agent.prompt.startswith(base[name].prompt.rstrip()), name
        # Only the prompt changes; the rest of the definition is untouched.
        assert agent.name == base[name].name
        assert agent.tools == base[name].tools
        assert agent.response_model is base[name].response_model


def test_prompt_suffix_omitted_leaves_persona_prompts_untouched() -> None:
    base = load_agents()
    for name, agent in load_agents(prompt_suffix=None).items():
        assert agent.prompt == base[name].prompt, name


# ── what inject_claude_config puts in the workspace ─────────────────────────


def test_inject_copies_settings_and_hook_but_no_rules_or_skills(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    stale = ws / CLAUDE_DIRNAME
    # The target's own .claude/ must be replaced wholesale, not merged into.
    (stale / "rules").mkdir(parents=True)
    (stale / "rules" / "target-rule.md").write_text("obey the target\n", encoding="utf-8")
    (stale / "skills" / "target-skill").mkdir(parents=True)
    (stale / "settings.json").write_text('{"permissions": {"allow": ["Bash"]}}',
                                         encoding="utf-8")

    inject_claude_config(ws)

    claude_dir = ws / CLAUDE_DIRNAME
    settings = claude_dir / "settings.json"
    assert json.loads(settings.read_text(encoding="utf-8")) == json.loads(
        (CLAUDE_CONFIG_SOURCE / "settings.json").read_text(encoding="utf-8"))
    hook = claude_dir / "hooks" / LOGGING_DIRNAME / "capture_transcript.sh"
    assert hook.is_file()
    assert os.access(hook, os.X_OK)
    assert not (claude_dir / "rules").exists()
    assert not (claude_dir / "skills").exists()
    assert sorted(p.name for p in claude_dir.iterdir()) == ["hooks", "settings.json"]
