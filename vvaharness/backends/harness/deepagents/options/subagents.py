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

"""Subagent tool resolution and native DeepAgents subagent spec construction."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from deepagents.middleware.subagents import (
    DEFAULT_GENERAL_PURPOSE_DESCRIPTION,
    DEFAULT_SUBAGENT_PROMPT,
)
from langchain.agents.middleware.types import AgentMiddleware
from langchain_core.tools import BaseTool

from vvaharness.backends.harness.deepagents.exclude_tools import ExcludeTools
from vvaharness.backends.harness.deepagents.force_verdict_only import ForceVerdictOnly
from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
from vvaharness.backends.harness.deepagents.progress_nudge import ProgressNudge
from vvaharness.backends.harness.deepagents.models import DELETE_TOOL_NAME, SubagentSpec
from vvaharness.backends.harness.deepagents.options.filesystem import _skill_sources
from vvaharness.backends.harness.deepagents.options.graph_builder import (
    _CONNECTION_RETRY_MIDDLEWARE,
)
from vvaharness.backends.harness.deepagents.options.model_building import build_model_cached
from vvaharness.backends.harness.deepagents.options.response_format import (
    _strategy_for,
    _tool_name_for,
)
from vvaharness.backends.harness.deepagents.permit_tools import PermitTools
from vvaharness.backends.harness.deepagents.prompt_caching import BlockMarkerPromptCaching
from vvaharness.backends.harness.deepagents.redaction import read_only_middleware
from vvaharness.backends.harness.deepagents.tools import build_tools
from vvaharness.backends.harness.models import (
    LEGACY_AGENT_TOOL,
    LOGICAL_TO_NATIVE,
    MUTATING_TOOLS,
    NATIVE_IMPLIED_READS,
    READ_TOOLS,
    OneShotOptions,
    StreamingOptions,
    SubagentDefinition,
    ToolPolicy,
)

# DeepAgents auto-adds an ungated builtin under this name; our own spec of that name suppresses it
GENERAL_PURPOSE_NAME = "general-purpose"


def _tool_policy(options: OneShotOptions | StreamingOptions) -> ToolPolicy:
    """Return the effective tool policy, falling back to an empty policy."""
    return options.tool_policy if options.tool_policy is not None else ToolPolicy()


def _build_session_tools(
    options: StreamingOptions, allowed_tools: tuple[str, ...]
) -> list[BaseTool]:
    """Build tools via the caller's injected ``tool_builder`` or the generic readers."""
    builder = options.tool_builder or build_tools
    return builder(options, allowed_tools=allowed_tools)


def _subagent_tools(subagent: SubagentDefinition, options: StreamingOptions) -> tuple[str, ...]:
    """Return the tool allow-list for a subagent, filtered by denied tools."""
    policy = _tool_policy(options)
    allowed = subagent.tools if subagent.tools is not None else policy.allowed_tools
    denied = set(subagent.disallowed_tools or policy.disallowed_tools)
    if not options.allow_writes:
        denied |= MUTATING_TOOLS
    return tuple(t for t in allowed if t not in denied)


def _subagent_tool_names(
    subagent: SubagentDefinition, options: StreamingOptions
) -> tuple[str, ...]:
    """Resolve a subagent's tool names: allow-list plus fact tools, minus denied tools."""
    granted = tuple(dict.fromkeys([*_subagent_tools(subagent, options), *options.fact_tools]))
    excluded = {LEGACY_AGENT_TOOL}
    if not options.allow_writes:
        excluded |= MUTATING_TOOLS
    return tuple(t for t in granted if t not in excluded)


def _general_purpose_agent(options: StreamingOptions) -> SubagentDefinition:
    """Shadow the builtin general-purpose subagent with a gated equivalent."""
    read_tools = tuple(t for t in _tool_policy(options).allowed_tools if t in READ_TOOLS)
    return SubagentDefinition(
        name=GENERAL_PURPOSE_NAME,
        description=DEFAULT_GENERAL_PURPOSE_DESCRIPTION,
        prompt=DEFAULT_SUBAGENT_PROMPT,
        tools=read_tools,
    )


def _permitted_for_spec(
    tool_names: Sequence[str], tools: Sequence[BaseTool]
) -> frozenset[str]:
    """Executor-permitted names for one sub-agent: its NATIVE tool names, not its logical ones."""
    native = {LOGICAL_TO_NATIVE.get(t, t) for t in tool_names}
    if native & {LOGICAL_TO_NATIVE[r] for r in READ_TOOLS}:
        native |= NATIVE_IMPLIED_READS
    return frozenset(native | {t.name for t in tools})


def _subagent_budget(subagent: SubagentDefinition) -> ModelCallBudget | None:
    """A fresh model-call cap for *subagent* (specs are rebuilt per session), or None for none."""
    limit = subagent.max_model_calls or 0
    if limit <= 0:
        return None
    outcome = (frozenset({_tool_name_for(subagent.response_model)})
               if subagent.response_model is not None else frozenset())
    return ModelCallBudget(
        limit=limit, outcome_tools=outcome,
        counter=f"subagent_model_call_budget_final_turn[{subagent.name}]",
    )


def _spec_middleware(
    tool_names: Sequence[str], tools: Sequence[BaseTool], options: object,
    budget: ModelCallBudget | None = None, *, has_outcome: bool = False,
) -> list[AgentMiddleware]:
    """Middleware for one sub-agent spec: redaction/exclusion, the executor gate, its budget."""
    # Redaction keyed per sub-agent, never on session allow_writes; PermitTools gates this tier too
    middleware: list[AgentMiddleware]
    if set(tool_names) & MUTATING_TOOLS:
        middleware = [ExcludeTools(frozenset({DELETE_TOOL_NAME}))]
    else:
        middleware = read_only_middleware()
    if getattr(options, "permitted_tool_calls", None) is not None:
        middleware.append(PermitTools(_permitted_for_spec(tool_names, tools)))
    # Budget outermost of the two, so its final turn reaches ForceVerdictOnly tools-withdrawn;
    # both sit outside the connection retry, so a retried call is not counted twice
    verdict_only: ForceVerdictOnly | None = None
    if getattr(options, "force_verdict_only", False):
        verdict_only = ForceVerdictOnly()
    elif has_outcome:
        verdict_only = ForceVerdictOnly(unforceable_only=True)
    middleware.extend(m for m in (budget, verdict_only) if m is not None)
    # onprem-ai lab delta: cadence watcher that reminds a working subagent to narrate its
    # progress, so a ticket relaying ASSISTANT_TEXT is not silent through a long tool loop.
    # Inner to the budget/verdict pair, so it never fires on the tools-withdrawn final turn.
    middleware.append(ProgressNudge())
    # Per-spec middleware merges into each sub-agent's stack, so every persona gets the markers
    middleware.append(
        BlockMarkerPromptCaching(enabled=bool(getattr(options, "cache_markers", True)))
    )
    middleware.append(_CONNECTION_RETRY_MIDDLEWARE)
    return middleware


def get_subagent_specs(
    options: StreamingOptions,
    *,
    agents: Mapping[str, SubagentDefinition] | None = None,
) -> list[SubagentSpec]:
    """Build native DeepAgents subagent specs, one per configured persona."""
    # Always includes a general-purpose spec so the builtin never dispatches ungated
    configured: dict[str, SubagentDefinition] = dict(
        options.agents if agents is None else agents
    )
    configured.setdefault(GENERAL_PURPOSE_NAME, _general_purpose_agent(options))
    specs: list[SubagentSpec] = []
    for name, subagent in configured.items():
        tool_names = _subagent_tool_names(subagent, options)
        tools = _build_session_tools(options, tool_names)
        # Resolve to configured Chat* instances; bare strings would bypass transport resolution.
        subagent_model_id = subagent.model or options.model
        subagent_model = build_model_cached(
            subagent_model_id,
            options.env,
            options.model_provider,
            use_responses_api=options.use_responses_api,
            think_in_prompt=options.think_in_prompt,
        )
        spec: SubagentSpec = {
            "name": name,
            "description": subagent.description,
            "system_prompt": subagent.prompt,
            "model": subagent_model,
            "tools": tools,
        }
        spec["middleware"] = _spec_middleware(
            tool_names, tools, options, budget=_subagent_budget(subagent),
            has_outcome=subagent.response_model is not None,
        )
        sources = _skill_sources(getattr(options, "skill_root", None), options.cwd)
        if sources:
            spec["skills"] = sources
        if subagent.response_model is not None:
            spec["response_format"] = _strategy_for(
                subagent.response_model, subagent_model_id, options.model_provider
            )
        specs.append(spec)
    return specs
