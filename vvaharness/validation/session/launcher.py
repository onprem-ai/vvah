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

"""Run one case's fix-validation panel: the three persona sessions, then host synthesis."""

# There is no orchestrator model. The host runs each persona as its own read-only session,
# concurrently, on every route; the last persona is a tie-breaker, started only when the others do
# not agree on every gate; each returns a schema-validated PersonaReport as structured
# output. The host stamps the reports with the case id, runs the deterministic consensus, and
# writes validation_report.json + synthesized_gates.json for host scoring downstream.

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
import os
import shutil
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any, Final, NamedTuple

from pydantic import BaseModel, ValidationError

from vvaharness.backends.harness import (
    READ_TOOLS,
    Harness,
    HarnessCLINotFoundError,
    HarnessError,
    HarnessMessage,
    HarnessResult,
    HarnessToolUse,
    StreamingOptions,
    SubagentDefinition,
    ToolPolicy,
    get_harness,
)
from vvaharness.backends.harness.capabilities import capabilities_for
from vvaharness.backends.harness.claude.facts import mcp_name
from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
from vvaharness.backends.harness.models import permitted_natives
from vvaharness.backends.harness.repeat_guard import guard_repeats
from vvaharness.backends.llm.deepagents import raise_if_refused
from vvaharness.backends.llm.models import (
    TIMEOUT_STOP_GRACE_SECONDS,
    ModelRefusal,
    call_timeout_error,
)
from vvaharness.models.vocab import normalise_gate_name
from vvaharness.report.redact import redact_tree
from vvaharness.util import console, logs
from vvaharness.validation.config import Config
from vvaharness.validation.constants.artifacts import (
    ANTHROPIC_API_KEY,
    ANTHROPIC_AUTH_TOKEN,
    MANIFEST_FILENAME,
    SESSION_ENV_FLAG,
    SESSION_ENV_GH_ARCHIVED_TOKEN,
    SESSION_ENV_GH_TOKEN,
    SESSION_ENV_JIRA_KEY,
    SESSION_ENV_LOG_DIR,
    SESSION_ENV_MANIFEST,
    SESSION_ENV_OUTPUT_DIR,
    SESSION_ENV_PROJECT_DIR,
    SESSION_ENV_SESSION_ID,
    SESSION_ENV_TARGET_DIR,
    SYNTHESIZED_GATES_FILENAME,
    VALIDATION_REPORT_FILENAME,
)
from vvaharness.validation.constants.paths import FIX_VALIDATION
from vvaharness.validation.constants.policy import VALIDATION_POLICY
from vvaharness.validation.constants.tools import FACT_TOOLS
from vvaharness.validation.enums.synthesis import SynthesisConfidence
from vvaharness.validation.io.message_logger import stream_and_log
from vvaharness.validation.models import Manifest, PersonaReport
from vvaharness.validation.session.config_inject import inject_claude_config
from vvaharness.validation.session.errors import ValidationSessionError
from vvaharness.validation.session.launch_prompt import build_persona_prompt
from vvaharness.validation.session.rules import persona_rules_text
from vvaharness.validation.session.setup import (
    VALIDATION_GRAPH_NAME,
    build_validation_tools,
    validation_log_dir,
    validation_write_gate,
)
from vvaharness.validation.subagents import load_agents
from vvaharness.validation.synthesis._consensus import synthesize_gates_for_finding
from vvaharness.validation.synthesis._narrative import Narrative, compose_narrative
from vvaharness.validation.tools.fact_specs import build_validation_fact_specs

log = logs.get_logger(__name__)

__all__ = ["build_persona_options", "launch_session"]

# Environment variables propagated into validation sessions when the profile does not override them.
_DEFAULT_VALIDATE_ENV_VARS: tuple[str, ...] = (
    ANTHROPIC_API_KEY,
    ANTHROPIC_AUTH_TOKEN,
    "ANTHROPIC_BASE_URL",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
)

#: Route-independent backstop ABOVE options.timeout: a hard stop for a harness that ignores
#: it, or whose own graceful stop hangs. Module-level so tests can shrink it.
_BACKSTOP_GRACE_S: Final = 2 * TIMEOUT_STOP_GRACE_SECONDS

#: Heartbeat wake interval; module-level so tests can shrink it.
_HEARTBEAT_SECS: Final = 60.0

#: Appended to every persona's system prompt on the `cli` and `sdk` routes, which publish
#: the fact tools over MCP under a prefixed name.
_CLAUDE_FACT_TOOL_NOTE: Final = (
    "## Fact tool names (this run)\n\n"
    "Your fact tools are named with an `mcp__facts__` prefix on this run: "
    + ", ".join(f"`{mcp_name(name)}`" for name in FACT_TOOLS) + "."
)


@dataclasses.dataclass
class _HeartbeatState:
    """Shared bookkeeping between the logged message stream and the heartbeat ticker task."""

    #: Who a tool call is attributed to when the message names no agent: the persona.
    label: str = "session"
    last_activity: float = dataclasses.field(default_factory=time.monotonic)
    tool_counts: dict[str, int] = dataclasses.field(default_factory=dict)


async def _heartbeat_ticker(state: _HeartbeatState, case_label: str, started: float) -> None:
    """Print a progress line every _HEARTBEAT_SECS of wall clock, active or not."""
    while True:
        await asyncio.sleep(_HEARTBEAT_SECS)
        elapsed = int(time.monotonic() - started)
        quiet_now = int(time.monotonic() - state.last_activity)
        counts = " ".join(
            f"{agent}={n}" for agent, n in sorted(state.tool_counts.items())
        ) or "none"
        # Quiet for a whole interval: the stream is waiting on a model reply, not calling tools
        status = "waiting on model" if quiet_now >= _HEARTBEAT_SECS else "in progress"
        console.write(
            f"  [s11] heartbeat: {case_label} {status}; {elapsed}s elapsed, "
            f"last activity {quiet_now}s ago; tool calls: {counts}"
        )


def _build_env(
    config: Config,
    manifest: Manifest,
    workspace: Path,
    output_dir: Path,
) -> dict[str, str]:
    """Build the subprocess environment dict for a validation session."""
    # Propagate the API auth token so auth works inside Claude Code and standalone.
    effective_api_key = (
        os.environ.get(ANTHROPIC_AUTH_TOKEN) or os.environ.get(ANTHROPIC_API_KEY, "")
    )
    env: dict[str, str] = {
        ANTHROPIC_API_KEY: effective_api_key,
        SESSION_ENV_FLAG: "true",
        SESSION_ENV_TARGET_DIR: str(workspace),
        SESSION_ENV_OUTPUT_DIR: str(output_dir),
        SESSION_ENV_MANIFEST: str(workspace / MANIFEST_FILENAME),
        SESSION_ENV_LOG_DIR: str(validation_log_dir(workspace)),
        SESSION_ENV_JIRA_KEY: manifest.case_id,
        SESSION_ENV_SESSION_ID: manifest.session_id,
        SESSION_ENV_PROJECT_DIR: str(workspace),
    }
    for name in _DEFAULT_VALIDATE_ENV_VARS:
        value = os.environ.get(name)
        if value is not None:
            env[name] = value
    if config.ghe.token:
        env[SESSION_ENV_GH_TOKEN] = config.ghe.token
    if config.ghe.archived_token:
        env[SESSION_ENV_GH_ARCHIVED_TOKEN] = config.ghe.archived_token
    return env


def _persona_overrides(config: Config) -> dict[str, str]:
    """Map persona name → configured model id (omitting personas left to inherit validate)."""
    return {
        name: model
        for name, model in (
            ("security-architect", config.agent.security_architect_model),
            ("penetration-tester", config.agent.penetration_tester_model),
            ("cross-repo-analyzer", config.agent.cross_repo_analyzer_model),
        )
        if model
    }


def _resolve_binary(binary: str) -> str:
    """Pin an explicit absolute binary or discover one without searching cwd."""
    configured = Path(binary)
    if configured.is_absolute():
        if configured.is_file():
            return str(configured.resolve())
        raise HarnessCLINotFoundError(f"Claude binary does not exist: {binary}")
    if not binary or configured.name != binary or "\\" in binary or ":" in binary:
        raise HarnessCLINotFoundError(
            f"Claude binary must be an absolute path or a bare executable name: {binary!r}")
    cwd = Path.cwd().resolve()
    for entry in os.environ.get("PATH", os.defpath).split(os.pathsep):
        directory = Path(entry)
        if not directory.is_absolute() or directory.resolve().is_relative_to(cwd):
            continue
        found = shutil.which(str(directory / binary))
        if found:
            resolved = Path(found)
            if resolved.is_absolute() and not resolved.resolve().is_relative_to(cwd):
                return str(resolved.resolve())
    raise HarnessCLINotFoundError(
        f"Claude binary {binary!r} not found on an absolute, non-cwd PATH entry; "
        "configure agent.binary with an absolute installed executable path")


def _write_workspace_json(workspace: Path, filename: str, payload: Any) -> None:
    """Write *payload* to *workspace/filename* atomically, redacted; warn, not raise, on failure."""
    dest = workspace / filename
    tmp = dest.with_suffix(f"{dest.suffix}.tmp")
    try:
        text = json.dumps(redact_tree(payload), indent=2) + "\n"
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(dest)
    except (OSError, TypeError, ValueError):
        log.exception("cannot write %s", dest)
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)


def _injects_claude_config(config: Config) -> bool:
    """Whether this backend receives the injected ``.claude/`` directory."""
    return capabilities_for(config.agent.via).reads_injected_claude_config


# --------------------------------------------------------------------------- persona sessions


def _personas(config: Config) -> list[SubagentDefinition]:
    """The panel's persona definitions, in panel order, with this run's rules and overrides."""
    suffix = persona_rules_text()
    if _injects_claude_config(config):
        suffix = f"{suffix}\n\n{_CLAUDE_FACT_TOOL_NOTE}"
    agents = load_agents(
        FIX_VALIDATION.agent_names,
        model_overrides=_persona_overrides(config),
        tools_override=config.agent.validate_tools,
        prompt_suffix=suffix,
        max_model_calls=config.agent.max_model_calls,
    )
    return [agents[name] for name in FIX_VALIDATION.agent_names]


def _model_call_budget(persona: SubagentDefinition) -> ModelCallBudget | None:
    """The persona's model-call cap with a forced final report turn, or None when uncapped."""
    if not persona.max_model_calls:
        return None
    return ModelCallBudget(
        limit=persona.max_model_calls,
        outcome_tools=frozenset({PersonaReport.__name__}),
        counter=f"subagent_model_call_budget_final_turn[{persona.name}]",
        stage="s11",
    )


def build_persona_options(
    config: Config,
    manifest: Manifest,
    workspace: Path,
    output_dir: Path,
    persona: SubagentDefinition,
) -> StreamingOptions:
    """One persona's read-only session: its prompt, tools, budget and report schema."""
    granted = persona.tools or ()
    reads = tuple(t for t in granted if t in READ_TOOLS)
    facts = tuple(t for t in granted if t in FACT_TOOLS)
    denied = tuple(dict.fromkeys(
        [*VALIDATION_POLICY.disallowed_tools, *(persona.disallowed_tools or ())]))
    injects_claude = _injects_claude_config(config)
    return StreamingOptions(
        model=persona.model or config.agent.model,
        model_provider=config.agent.provider,
        use_responses_api=config.agent.use_responses_api,
        cwd=workspace,
        env=_build_env(config, manifest, workspace, output_dir),
        effort=config.agent.effort,
        max_turns=config.agent.max_turns,
        max_budget_usd=config.agent.max_budget_usd,
        timeout=config.agent.timeout,
        system_prompt=persona.prompt,
        setting_sources=("project",),
        cli_path=_resolve_binary(config.agent.binary) if injects_claude else None,
        tool_policy=ToolPolicy(allowed_tools=reads, disallowed_tools=denied),
        permissions=validation_write_gate(workspace),
        response_model=PersonaReport,
        # Force the report tool only on the turn that ends the session, not every turn.
        force_verdict_only=True,
        # deepagents builds the fact tools through the tool builder; the `cli` and `sdk` routes
        # publish fact_tool_specs over MCP.
        tool_builder=build_validation_tools,
        fact_tools=facts,
        fact_tool_specs=tuple(
            spec for spec in build_validation_fact_specs(workspace) if spec.name in facts),
        # Only the granted reads (and the session's own fact tools) run: no writes, no `task`.
        permitted_tool_calls=permitted_natives(reads),
        # ...and the gate must not trade the post-scan read deny set for the detection one.
        post_scan_reads=True,
        parent_middleware=tuple(m for m in (_model_call_budget(persona),) if m is not None),
        omit_empty_skills=True,
        graph_name=VALIDATION_GRAPH_NAME,
        cache_markers=config.agent.cache_markers,
    )


_STRUCTURED_RETRY_SUBTYPE = "error_max_structured_output_retries"


def _failure_reason(terminal: HarnessResult | None, exit_code: int) -> str:
    """Build an operator-actionable reason from the terminal result."""
    if terminal is None:
        return f"validation session produced no terminal result (exit={exit_code})"
    parts = [f"validation session ended with subtype={terminal.subtype!r}"]
    if terminal.subtype == _STRUCTURED_RETRY_SUBTYPE:
        parts.append(
            "the model never returned a response matching the report schema -- "
            "either schema-validation retries were exhausted, or a model fallback "
            "retracted the response and no retry replaced it"
        )
    if terminal.errors:
        parts.append("errors: " + " | ".join(str(e) for e in terminal.errors))
    return " -- ".join(parts)


async def _bounded_stream(
    do_stream: Callable[[], Awaitable[tuple[int, str]]],
    timeout: float | None,
    effort: str | None,
) -> tuple[int, str]:
    """*do_stream* within ``timeout + _BACKSTOP_GRACE_S`` (<= 0: no bound), or CallTimeoutError."""
    if timeout is None or timeout <= 0:
        return await do_stream()
    deadline = asyncio.timeout(timeout + _BACKSTOP_GRACE_S)
    try:
        async with deadline:
            return await do_stream()
    except TimeoutError as exc:
        # .expired() tells OUR backstop apart from a TimeoutError raised inside the drain
        # itself (e.g. a harness's own CallTimeoutError).
        if not deadline.expired():
            raise
        raise call_timeout_error(
            stage="s11", route="backstop", budget_s=timeout, effort=effort,
            cause_text=f"validation session timed out after {timeout + _BACKSTOP_GRACE_S:g}s",
        ) from exc


# PLR0913 noqa: args are independent session inputs; keyword-only covers PLR0917.
async def _stream_session(  # noqa: PLR0913
    harness: Harness,
    prompt: str,
    options: StreamingOptions,
    session_id: str,
    log_dir: Path,
    *,
    case_label: str = "",
    route: str = "",
    agent_label: str = "session",
) -> tuple[int, str | None, list[HarnessMessage]]:
    """Stream and log one session: exit, sid, messages; bounded drain, guard_repeats (VVAH-E009)."""
    # Collect every message alongside the flushed live log to recover the terminal HarnessResult.
    messages: list[HarnessMessage] = []
    heartbeat = _HeartbeatState(label=agent_label)
    started = time.monotonic()
    ticker = asyncio.create_task(
        _heartbeat_ticker(heartbeat, case_label or session_id, started)
    )

    async def _do_stream() -> tuple[int, str]:
        return await stream_and_log(
            _log_stream(
                guard_repeats(harness.run_streaming(prompt, options),
                              stage="s11", route=route),
                messages, heartbeat,
            ),
            log_dir=log_dir,
            session_id=session_id,
            live=False,
        )

    try:
        exit_code, observed_sid = await _bounded_stream(
            _do_stream, getattr(options, "timeout", None), getattr(options, "effort", None)
        )
    except HarnessCLINotFoundError:
        raise
    except HarnessError as e:
        raise ValidationSessionError(
            f"Harness error: {type(e).__name__}",
            cause=e,
            exit_code=getattr(e, "exit_code", None),
        ) from e
    finally:
        ticker.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await ticker
    return exit_code, observed_sid, messages


def _raise_if_session_refused(terminal: HarnessResult | None, exit_code: int) -> None:
    """Name a refused terminal as the session's failure; only deepagents marks ``refused``."""
    try:
        raise_if_refused(terminal, tag="s11")
    except ModelRefusal as exc:
        raise ValidationSessionError(
            f"validation session ended on a refused turn: {exc}",
            cause=exc, exit_code=exit_code,
        ) from exc


async def _log_stream(
    source: AsyncIterator[HarnessMessage],
    collected: list[HarnessMessage],
    heartbeat: _HeartbeatState | None = None,
) -> AsyncIterator[HarnessMessage]:
    """Yield each streamed message, appending to *collected*; updates heartbeat bookkeeping."""
    async for msg in source:
        collected.append(msg)
        if heartbeat is not None:
            heartbeat.last_activity = time.monotonic()
            if isinstance(msg, HarnessToolUse):
                agent = msg.agent or heartbeat.label
                heartbeat.tool_counts[agent] = heartbeat.tool_counts.get(agent, 0) + 1
        yield msg


class _PersonaOutcome(NamedTuple):
    """What one persona session produced: its report, or why there is none."""

    persona: str
    report: PersonaReport | None
    error: str | None


def _report_from(terminal: HarnessResult | None) -> PersonaReport | None:
    """The session's structured PersonaReport, else one parsed from its final text, else None."""
    if terminal is None:
        return None
    candidates: list[object] = [
        terminal.structured.model_dump(mode="json")
        if isinstance(terminal.structured, BaseModel) else terminal.structured]
    if terminal.result_text:
        with contextlib.suppress(ValueError):
            candidates.append(json.loads(terminal.result_text.strip()))
    for data in candidates:
        with contextlib.suppress(ValidationError):
            return PersonaReport.model_validate(data)
    return None


def _stamped(report: PersonaReport, persona: str, case_id: str) -> PersonaReport:
    """The report as the host attributes it: its persona, the case id, canonical gate names."""
    # Each session reviews exactly one case, so whatever the model echoed is replaced.
    gates = [g.model_copy(update={"gate_name": normalise_gate_name(g.gate_name)})
             for g in report.gates]
    return report.model_copy(update={"persona": persona, "tracking_id": case_id, "gates": gates})


class _PersonaRun(NamedTuple):
    """Everything one persona session needs besides the persona itself."""

    harness: Harness
    config: Config
    manifest: Manifest
    workspace: Path
    output_dir: Path


async def _persona_terminal(
    run: _PersonaRun, persona: SubagentDefinition,
) -> HarnessResult | None:
    """Stream one persona session to its terminal result; ValidationSessionError on failure."""
    exit_code, _sid, messages = await _stream_session(
        run.harness,
        build_persona_prompt(persona.name, run.manifest, run.workspace),
        build_persona_options(run.config, run.manifest, run.workspace, run.output_dir, persona),
        f"{run.manifest.session_id}-{persona.name}",
        validation_log_dir(run.workspace) / persona.name,
        case_label=f"{run.manifest.case_id or run.manifest.session_id} [{persona.name}]",
        route=run.config.agent.via,
        agent_label=persona.name,
    )
    terminal = next((m for m in reversed(messages) if isinstance(m, HarnessResult)), None)
    if exit_code != 0:
        raise ValidationSessionError(_failure_reason(terminal, exit_code), exit_code=exit_code)
    _raise_if_session_refused(terminal, exit_code)
    return terminal


async def _run_persona(run: _PersonaRun, persona: SubagentDefinition) -> _PersonaOutcome:
    """Run one persona session; any failure but a missing CLI becomes an outcome with no report."""
    try:
        terminal = await _persona_terminal(run, persona)
    except HarnessCLINotFoundError:
        raise
    except ValidationSessionError as exc:
        error = exc.reason_string()
    except Exception as exc:
        log.warning("persona %s session crashed: %s", persona.name, type(exc).__name__)
        error = f"{type(exc).__name__}: {exc}"[:500]
    else:
        report = _report_from(terminal)
        return _PersonaOutcome(
            persona.name, report, None if report else "session returned no PersonaReport")
    return _PersonaOutcome(persona.name, None, error)


# --------------------------------------------------------------------------- outputs


def _clear_outputs(workspace: Path) -> None:
    """Remove any earlier report/gates, so a run with no reports can never score a stale verdict."""
    for name in (SYNTHESIZED_GATES_FILENAME, VALIDATION_REPORT_FILENAME):
        try:
            (workspace / name).unlink(missing_ok=True)
        except OSError:
            log.warning("cannot remove stale %s", name)


def _reports_or_raise(outcomes: list[_PersonaOutcome], case_id: str) -> list[PersonaReport]:
    """The stamped reports, naming each persona that sent none; no report at all fails closed."""
    for outcome in outcomes:
        if outcome.error:
            console.write(f"  [s11] no report from {outcome.persona}: {outcome.error[:300]}")
    reports = [_stamped(o.report, o.persona, case_id) for o in outcomes if o.report is not None]
    if not reports:
        # Nothing to synthesize: the case is INCONCLUSIVE with no score.
        raise ValidationSessionError(
            "no persona returned a report -- "
            + " | ".join(f"{o.persona}: {(o.error or '')[:300]}" for o in outcomes))
    return reports


def _needs_tiebreak(outcomes: list[_PersonaOutcome], case_id: str) -> bool:
    """True unless the reports so far give every required gate a HIGH-confidence consensus."""
    reports = [_stamped(o.report, o.persona, case_id) for o in outcomes if o.report is not None]
    gates = synthesize_gates_for_finding(reports, case_id)
    return not gates or any(g.confidence is not SynthesisConfidence.HIGH for g in gates)


def _validation_report(manifest: Manifest, narrative: Narrative) -> dict[str, Any]:
    """The validation_report.json document; the verdict itself is scored on the host later."""
    finding = manifest.finding
    return {
        "target_jira_status": "",
        "findings": [{
            "tracking_id": manifest.case_id,
            "finding_title": finding.title if finding else manifest.case_id,
            "finding_description": finding.description if finding else "",
            "affected_files": ",".join(manifest.affected_files),
            "justification": narrative.rationale,
            "conditions_for_full_fix": narrative.conditions,
            "recommendations": narrative.recommendations,
        }],
    }


async def launch_session(
    config: Config,
    manifest: Manifest,
    workspace_dir: Path,
    output_dir: Path,
    harness: Harness | None = None,
) -> int:
    """Run the persona panel for one case and write its report and gates; 0 on success."""
    if _injects_claude_config(config):
        inject_claude_config(workspace_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    _clear_outputs(workspace_dir)
    harness = harness if harness is not None else get_harness(config.agent.via)
    personas = _personas(config)
    log.info("Launching validation panel %s for %s in %s",
             manifest.session_id, manifest.case_id, workspace_dir)
    run = _PersonaRun(harness, config, manifest, workspace_dir, output_dir)
    *primary, tiebreaker = personas
    outcomes = list(await asyncio.gather(*(_run_persona(run, persona) for persona in primary)))
    if _needs_tiebreak(outcomes, manifest.case_id):
        console.write(f"  [s11] panel did not agree on every gate; starting {tiebreaker.name}")
        outcomes.append(await _run_persona(run, tiebreaker))
    reports = _reports_or_raise(outcomes, manifest.case_id)
    missing = [o.persona for o in outcomes if o.report is None]
    gates = synthesize_gates_for_finding(reports, manifest.case_id)
    _write_workspace_json(workspace_dir, VALIDATION_REPORT_FILENAME,
                          _validation_report(manifest, compose_narrative(gates, reports, missing)))
    if gates:
        _write_workspace_json(workspace_dir, SYNTHESIZED_GATES_FILENAME, [{
            "tracking_id": manifest.case_id,
            "gates": [gate.model_dump(mode="json") for gate in gates],
        }])
    return 0
