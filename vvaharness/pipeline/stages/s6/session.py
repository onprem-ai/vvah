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

"""One agentic verification session per batch of findings: tools, dispatch, reduction."""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from langchain.agents.middleware import AgentMiddleware

from vvaharness.backends.harness import ToolBuilder, compose_tool_builders
from vvaharness.backends.harness.deepagents.evidence_gate import EvidenceGate, gate_rule
from vvaharness.backends.harness.deepagents.model_call_budget import ModelCallBudget
from vvaharness.backends.harness.deepagents.tool_budget import ToolCallBudget
from vvaharness.backends.harness.models import CallTimeoutError
from vvaharness.backends.llm import cli
from vvaharness.backends.llm import deepagents as _deepagents
from vvaharness.backends.llm.models import RESPONSE_MODEL_VIAS
from vvaharness.backends.llm.registry import resolve
from vvaharness.codegraph.build import MIN_GRAPH_NODES_FOR_GATE, graph_is_degenerate
from vvaharness.codegraph.tools import (
    GRAPH_EVIDENCE_TOOL_NAMES,
    build_graph_tool_builder,
    graph_tool_names,
)
from vvaharness.models import ContextPackage, Finding
from vvaharness.pipeline.stages.replay import (
    S6_REPLAY_INSTRUCTION,
    RecordTranscript,
    Transcript,
    deadline_bound,
    release_pinned_session,
    replay_prompt,
    reraise_unless_clocked,
    resume_or_replay,
    run_with_deadline,
    session_id_for,
)
from vvaharness.pipeline.stages.s6.batching import ceiling_secs
from vvaharness.pipeline.stages.s6.outcomes import (
    VerificationOutcome,
    VerificationOutcomes,
    split_batch_reply,
)
from vvaharness.pipeline.stages.s6.prompts import (
    build_shared_context,
    build_system_prompt,
    build_verify_prompt,
    repair_prompt,
)
from vvaharness.util import console
from vvaharness.util import errlog as _errlog
from vvaharness.util.config import effort_tier, knob
from vvaharness.util.counters import COUNTERS
from vvaharness.util.response_quality import dispatch_or_retry_unforced, stage_floors
from vvaharness.util.warn_once import warn_once

#: The replay restates a transcript; it needs the smallest reasoning budget.
_REPLAY_EFFORT = "low"

_PRIMARY_MIN_CHARS = 40
_PRIMARY_MIN_TOKENS = 10

_EVIDENCE_GATE_REFUSALS = 3
_REPLAY_MAX_TOKENS = 12000
_MAX_TOKENS = 32000
_MAX_BUDGET_USD = 10.0

# The repair says "restate, do NOT reconsider", so a verdictless primary would fabricate one
_VERDICT_TOKENS = ("TRUE_POSITIVE", "FALSE_POSITIVE")


def _has_verdict_material(raw) -> bool:
    """Whether the primary reply committed to at least one verdict."""
    return isinstance(raw, str) and any(t in raw for t in _VERDICT_TOKENS)


#: Routes warned about once per process.
_WARNED_NO_GRAPH: set[str] = set()

#: Degenerate-graph stand-downs warned about once per process.
_WARNED_DEGENERATE_GRAPH: set[str] = set()


def _graph_enabled(cfg) -> bool:
    """Whether this scan composes the read-only graph tools onto the verifier."""
    if not knob(cfg, "step6_verify.graph_tools"):
        return False
    # Gate on the route too: naming tools the session cannot call invites fabricated tool output
    via = resolve(cfg.models.verify).via
    ok, reason = _deepagents.route_carries_tools(cfg, via)
    if not ok:
        warn_once(
            _WARNED_NO_GRAPH, via,
            f"WARN [s6]: step6_verify.graph_tools is on but {reason} — verifying "
            f"without the graph tools, and NOT telling the model about tools it "
            f"cannot call. Route models.verify via: deepagents, sdk or openai to "
            f"use them.")
    return ok


def _call_budget(cfg, members: int, gate: EvidenceGate | None = None) -> ModelCallBudget | None:
    """The session's model-call cap, `step6_verify.max_model_calls` per session (<= 0 means unmetered)."""
    limit = knob(cfg, "step6_verify.max_model_calls")
    if limit <= 0:
        return None
    return ModelCallBudget(limit=limit + max(0, members - 1),
                           outcome_tools=frozenset({VerificationOutcomes.__name__,
                                                    VerificationOutcome.__name__}),
                           counter="s6_model_call_budget_final_turn", evidence_gate=gate,
                           evidence_counter="s6_model_call_budget_evidence_turn")


def _per_item(base: int, members: int) -> int:
    """*base* as a PER-FINDING allowance, scaled up to cover the whole batch."""
    # Configured per finding, spent per SESSION: a flat cap starves a batch; members>=1 yields base
    return base * max(1, members)


def _tool_setup(ctx: ContextPackage, cfg, members: int = 1
                ) -> tuple[ToolBuilder | None, tuple[str, ...],
                           tuple[AgentMiddleware, ...]]:
    """Compose the verifier's tool builder, fact-tool names and per-session middleware."""
    middleware: list[AgentMiddleware | None] = []
    gate: EvidenceGate | None = None
    builder: ToolBuilder | None = None
    names: tuple[str, ...] = ()
    if _graph_enabled(cfg):
        builder = compose_tool_builders(build_graph_tool_builder(ctx))
        names = graph_tool_names()
        limit = knob(cfg, "step6_verify.graph_tool_budget")
        if limit > 0:
            middleware.append(ToolCallBudget(frozenset(names) - {"ReadFiles"},
                                             limit=_per_item(limit, members),
                                             counter="s6_graph_tool_budget_exhausted"))
        if knob(cfg, "step6_verify.require_graph"):
            # No TodoListMiddleware in s6, so an unsatisfiable requirement rejects EVERY verdict
            required_tools = frozenset(GRAPH_EVIDENCE_TOOL_NAMES)
            if graph_is_degenerate(ctx):
                warn_once(
                    _WARNED_DEGENERATE_GRAPH, "s6-require-graph",
                    "WARN [s6]: step6_verify.require_graph is on but the code "
                    "graph is absent or degenerate (zero edges, fewer "
                    f"than {MIN_GRAPH_NODES_FOR_GATE} nodes, or an unreadable security "
                    "index) — standing the graph-tool requirement down.")
                COUNTERS.bump("evidence_gate_stood_down_degenerate_graph")
                required_tools = frozenset()
            gate = EvidenceGate(
                max_rejections=_per_item(_EVIDENCE_GATE_REFUSALS, members),
                counter="s6_evidence_gate_rejected",
                required_tools=required_tools,
            )
    # Budget outside the gate: the gate then sees the final turn's withdrawn tools and accepts
    middleware.extend([_call_budget(cfg, members, gate), gate])
    return builder, names, tuple(m for m in middleware if m)


def _load_code(files: list[str], repo_root: Path, cfg) -> str | None:
    """Whole-file text for the batch when `step6_verify.inline_source` is on, else None."""
    if not knob(cfg, "step6_verify.inline_source"):
        return None
    from vvaharness.pipeline.stages.s4_deepdive import _load_files_full
    # stage="s6" keys the loader's redaction warn-once separately from s4's.
    return _load_files_full(files, repo_root, stage="s6")


_STRUCTURED_VIAS = RESPONSE_MODEL_VIAS


def _response_model(cfg) -> type[VerificationOutcomes] | None:
    """The structured-output model, on the routes that honour one."""
    return (VerificationOutcomes
            if resolve(cfg.models.verify).via in _STRUCTURED_VIAS else None)


def _effort(cfg) -> str | None:
    """`step6_verify.effort`: the registered tier when unset, None for an explicit null."""
    return effort_tier(cfg, "step6_verify.effort")


@dataclass
class _Attempt:
    """One dispatch attempt's provenance: whether its verdicts came from the transcript replay."""

    replayed: bool = False


def _dispatch(items: list[tuple[str, Finding]], ctx: ContextPackage, cfg,
              tools: list[str], tag: str, *, drop_thinking: bool = False,
              attempt: _Attempt | None = None) -> str:
    """Run one verification session over *items*, replaying its transcript if the deadline bites."""
    # Per attempt: dispatch_or_retry_unforced may call this twice, and a resend must not inherit
    # the first attempt's replay provenance
    attempt = _Attempt() if attempt is None else attempt
    attempt.replayed = False
    transcript = Transcript()
    session_id = session_id_for("s6", tag.replace(" ", "-"))
    deadline = knob(cfg, "step6_verify.batch_deadline")
    try:
        return run_with_deadline(
            lambda: _agentic_leg(items, ctx, cfg, tools, tag, transcript,
                                 session_id=session_id, drop_thinking=drop_thinking),
            seconds=deadline, stage=tag, effort=_effort(cfg))
    except CallTimeoutError as exc:
        reraise_unless_clocked(exc, deadline, ceiling_secs(cfg))
        console.write(f"  [s6-verify] {tag}: deadline {deadline}s hit — resuming the "
                      f"session for the verdicts")
        def _replay() -> str:
            attempt.replayed = True
            return _replay_leg(items, ctx, cfg, tag, transcript)
        return resume_or_replay(
            session_id, _replay,
            model=cfg.models.verify, cfg=cfg, instruction=S6_REPLAY_INSTRUCTION,
            stage="s6", tag=tag,
            timeout=knob(cfg, "step6_verify.resume_timeout"))
    finally:
        release_pinned_session(session_id)


def _replay_leg(items: list[tuple[str, Finding]], ctx: ContextPackage, cfg, tag: str,
                transcript: Transcript) -> str:
    """Re-ask for the verdicts with no tools, from the transcript the killed batch reached."""
    code = _load_code(list(dict.fromkeys(f.file for _, f in items)), Path(ctx.repo_root), cfg)
    # Lowest effort here too: the verification reasoning is already in the transcript
    started = time.monotonic()
    out = _deepagents.dispatch_prompt(
        replay_prompt(transcript, build_verify_prompt(items, ctx, code),
                      instruction=S6_REPLAY_INSTRUCTION, stage="s6"),
        model=cfg.models.verify,
        cfg=cfg,
        cwd=str(ctx.repo_root),
        graph_name="s6-verify",
        tag=f"{tag} replay",
        max_tokens=_REPLAY_MAX_TOKENS,
        timeout=knob(cfg, "step6_verify.replay_timeout"),
        response_model=_response_model(cfg),
        effort=_REPLAY_EFFORT,
    )
    console.write(f"  [s6-verify] {tag}: replay returned in {time.monotonic() - started:.1f}s")
    return out


def _agentic_leg(items: list[tuple[str, Finding]], ctx: ContextPackage, cfg,
                 tools: list[str], tag: str, transcript: Transcript,
                 *, session_id: str, drop_thinking: bool = False) -> str:
    """The unbounded verification session that the batch deadline wraps."""
    repo_root = Path(ctx.repo_root)
    files = list(dict.fromkeys(f.file for _, f in items))
    code = _load_code(files, repo_root, cfg)
    tool_builder, fact_tools, middleware = _tool_setup(ctx, cfg, len(items))
    middleware = (*middleware, RecordTranscript(transcript))
    # Tools register whenever the route carries them and a handle exists; the prompts, and on
    # deepagents the harness prompt, name them only when the graph can answer
    graph = _graph_enabled(cfg) and not graph_is_degenerate(ctx)
    with stage_floors(tag, min_chars=_PRIMARY_MIN_CHARS, min_tokens=_PRIMARY_MIN_TOKENS):
        return _deepagents.dispatch_agentic(
            build_verify_prompt(items, ctx, code, graph=graph, gate_rule=gate_rule(middleware)),
            model=cfg.models.verify,
            cfg=cfg,
            cwd=str(repo_root),
            system_prompt=build_system_prompt(
                graph=graph,
                trait_stamps=bool(knob(cfg, "step6_verify.trait_stamps"))),
            graph_name="s6-verify",
            graph_first=graph,
            tag=tag,
            allowed_tools=list(tools),
            tool_builder=tool_builder,
            fact_tools=fact_tools,
            response_model=_response_model(cfg),
            parent_middleware=middleware,
            cache_prefix=build_shared_context(ctx) or None,
            max_budget_usd=_MAX_BUDGET_USD,
            max_turns=knob(cfg, "step6_verify.max_turns"),
            # Primary only: the repair stays effort-less, since a dropped forced tool_choice
            # (memoised model or manual thinking) argues for it
            effort=None if drop_thinking else _effort(cfg),
            max_output_tokens=_MAX_TOKENS,
            # Already the discard deadline; a disabled ceiling (<=0) must arrive as None, not 0
            timeout=deadline_bound(ceiling_secs(cfg) or None,
                                   knob(cfg, "step6_verify.batch_deadline"),
                                   None if drop_thinking else _effort(cfg),
                                   via=resolve(cfg.models.verify).via),
            session_id=session_id,
        )


def verify_batch(items: list[tuple[str, Finding]], ctx: ContextPackage, cfg,
                 tools: list[str], *,
                 abandoned: Callable[[], bool] = lambda: False,
                 resend_refusal: bool = False
                 ) -> dict[str, VerificationOutcome]:
    """Verify one batch of (id, finding) pairs, returning the outcomes that parsed."""
    # s6_verify allows resend_refusal for a lone finding only; a refused multi-finding batch splits
    ids = [fid for fid, _ in items]
    tag = f"s6 verify[{len(items)}] {ids[0]}"
    effort = _effort(cfg)
    attempt = _Attempt()
    # effort can leave the tool unforced (via: deepagents drops forcing under thinking; a via: sdk
    # model may reject it) so prose can end the session, or clip at a budget the route could not
    # grow (a 64000 override; the shipped 32000 doubles first, so a still-clipped batch goes to
    # s6_verify's split as before); no retry without effort or if abandoned. The refusal resend is
    # also vetoed on abort: sdk/deepagents workers never poll cli.aborted()
    raw = dispatch_or_retry_unforced(
        lambda *, drop_thinking: _dispatch(items, ctx, cfg, tools, tag,
                                           drop_thinking=drop_thinking, attempt=attempt),
        tag, stage="s6",
        effort=_deepagents.droppable_effort(cfg.models.verify, effort, agentic=True),
        may_retry=lambda: effort is not None and not abandoned(),
        resend_refusal=resend_refusal,
        may_resend_refusal=lambda: not abandoned() and not cli.aborted())
    outcomes = split_batch_reply(raw, ids)
    if outcomes:
        return _stamped(outcomes, attempt.replayed)
    # The stage already discards this thread's result, so a repair call misattributes spend
    if abandoned():
        COUNTERS.bump("s6_outcome_repair_skipped_abandoned")
        return {}
    if not _has_verdict_material(raw):
        # recovered=True: this records the skipped repair, not the loss; members resolve downstream
        console.write(f"  [s6-verify] {tag}: primary reply had no verdict material; "
                      f"skipping the repair re-ask (it can only restate a verdict "
                      f"that was never reached)")
        _errlog.log("s6-verify", tag, "primary reply had no verdict material",
                    reason="s6_outcome_repair_skipped_no_verdict", recovered=True)
        COUNTERS.bump("s6_outcome_repair_skipped_no_verdict")
        return {}
    COUNTERS.bump("s6_outcome_repaired_attempt")
    # A differing tag means the global VVAH-E003 floors apply; one outcome is under 150 chars
    repair_tag = f"{tag} json-repair"
    with stage_floors(repair_tag, min_chars=_PRIMARY_MIN_CHARS,
                      min_tokens=_PRIMARY_MIN_TOKENS):
        repaired = _deepagents.dispatch_prompt(
            repair_prompt(raw, ids),
            model=cfg.models.verify,
            cfg=cfg,
            cwd=str(ctx.repo_root),
            graph_name="s6-verify",
            tag=repair_tag,
            # A repair re-emits the full outcome set, so a smaller budget makes it a truncation
            max_tokens=_MAX_TOKENS,
            response_model=_response_model(cfg),
        )
    outcomes = split_batch_reply(repaired, ids)
    if outcomes:
        COUNTERS.bump("s6_outcome_repaired_ok")
    # The repair restates the primary's raw reply, so it carries that reply's provenance
    return _stamped(outcomes, attempt.replayed)


def _stamped(outcomes: dict[str, VerificationOutcome],
             replayed: bool) -> dict[str, VerificationOutcome]:
    """*outcomes* with every replay flag set from the attempt, never from the model's reply."""
    for outcome in outcomes.values():
        outcome.replayed = replayed
    return outcomes
