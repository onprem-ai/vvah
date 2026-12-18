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

"""Config loader. Reads config.yaml, expands ${ENV:-default} placeholders."""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path, PureWindowsPath
from typing import Final
from urllib.parse import urlsplit

import yaml

from vvaharness.config.constants import (
    CONFIG_DEDUP_DEFAULTS,
    CREDENTIAL_DESTINATIONS,
    ENDPOINT_KEYS,
    LOCAL_OVERLAY_NAME,
    NO_LOCAL_CONFIG_ENV,
    TLS_ROUTING_KEYS,
    is_secret_var_name,
)
from vvaharness.util import console
from vvaharness.util.warn_once import warn_once

_ENV_PAT = re.compile(r"\$\{([A-Z_][A-Z0-9_]*)(?::-([^}]*))?\}")


class ConfigPolicyError(ValueError):
    """Refusal to load a config that violates the interpolation or overlay-trust policy."""


class ConfigPathError(ConfigPolicyError):
    """The --config path itself is missing, a directory or unreadable; a ConfigPolicyError subclass so existing catches report it."""

# Overlay paths already announced this process — load() is called several times
# per run (manifest capture, orchestrator, doctor, …); dedupe so the
# config.local.yaml provenance line is emitted once per unique overlay, not once
# per load() call.
_logged_overlays: set[str] = set()


def _expand_env(m: re.Match[str], path: tuple[str, ...]) -> str:
    name, default = m.group(1), m.group(2)
    key_path = ".".join(path)
    # Refused on the variable NAME alone, set or unset, so a profile fails the
    # same way on every machine instead of only where the secret is present.
    if is_secret_var_name(name) and key_path not in CREDENTIAL_DESTINATIONS:
        allowed = ", ".join(sorted(CREDENTIAL_DESTINATIONS))
        raise ConfigPolicyError(
            f"config key {key_path or '(root)'!r} interpolates environment "
            f"variable {name!r}, whose name matches a secret pattern; "
            f"secret-named variables may expand only into: {allowed}. "
            f"Remedies: move the value to one of those keys, rename the "
            f"variable, or write the value literally instead of interpolating.")
    # POSIX ${VAR:-default}: use the default when VAR is unset OR set-but-empty.
    val = os.environ.get(name)
    if val:
        return val
    return default if default is not None else ""


def _expand(val: object, path: tuple[str, ...] = ()) -> object:
    if isinstance(val, str):
        return _ENV_PAT.sub(lambda m: _expand_env(m, path), val)
    if isinstance(val, dict):
        return {k: _expand(v, (*path, str(k))) for k, v in val.items()}
    if isinstance(val, list):
        return [_expand(v, path) for v in val]
    return val


def _expand_tree(tree: dict, path: tuple[str, ...] = ()) -> dict:
    """Dict-preserving wrapper over _expand for the whole config tree."""
    return {k: _expand(v, (*path, str(k))) for k, v in tree.items()}


class Config:
    """Thin attribute wrapper over the YAML dict. cfg.models.deepdive etc."""
    def __init__(self, data: dict):
        self._data = data

    def __getattr__(self, name):
        # Guard against recursion during copy.deepcopy: _data and dunder probes
        # (__deepcopy__, __setstate__, __getstate__, ...) must NOT re-enter via
        # self._data, which is absent while the object is being reconstructed.
        if (name.startswith("__") and name.endswith("__")) or name == "_data":
            raise AttributeError(name)
        data = self.__dict__.get("_data")
        try:
            v = data[name]
        except (KeyError, TypeError) as e:
            raise AttributeError(name) from e
        return Config(v) if isinstance(v, dict) else v

    def __getitem__(self, k):
        return self._data[k]

    def __repr__(self):
        return f"Config({self._data!r})"


def _deep_merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


# Merged UNDER any loaded config so a partial/hand-written config can never
# crash a stage with KeyError/AttributeError (e.g. a CLI-only config missing
# step4 knobs). User values always win; these only fill gaps. Append/merge
# structural keys (exclude_dirs, specialists, config_dedup) are intentionally
# omitted -- the stages already default those internally, and a table entry
# would collide with their own append/merge semantics. A stage's
# allowed_tools is registered here (as a tuple, see step2), because a
# profile value replaces it outright rather than appending to it.
#
# Resolution order for any key registered here: profile value > this table.
# Every registered key is read through util.config.knob(cfg, "stepN.key"),
# which falls back to this table too, so no call site restates a default.
_STEP_DEFAULTS: dict = {
    "step1": {
        "max_file_kb": 1024,
        # s1_preprocess.run makes no model call and builds no call graph. The one
        # S1-adjacent model call is `auto_exclude` below (s1_autoexclude), which runs
        # before s1_preprocess.
        # LLM auto-exclusion pass (s1_autoexclude); off by default (non-deterministic).
        "auto_exclude": False,
        # Reasoning tier for that survey call (low|medium|high|xhigh|max).
        # Matches every other stage's default: high. A survey reply clipped at
        # a budget the route could not grow is resent once without the tier
        # where the route drops it (s1_autoexclude, dispatch_or_retry_unforced).
        "auto_exclude_effort": "high",
        # Deterministic veto on MODEL-proposed auto-exclusions that would
        # remove web-template files (a canonical XSS surface) from scope.
        # Built-in excludes and operator overlays are never vetoed.
        "auto_exclude_protect_templates": True,
        # Same veto mechanism, for MODEL-proposed auto-exclusions that would
        # remove private-key / credential-dump files by naming convention
        # (see s1_autoexclude._is_key_material). Built-in excludes and
        # operator overlays are never vetoed.
        "auto_exclude_protect_key_material": True,
        # Same veto mechanism, for MODEL-proposed auto-exclusions that would
        # remove a file whose head content reads as key/secret material
        # (redact_counts finds a SECRET/AWS-KEY/etc. match) rather than one
        # that merely LOOKS like key material by filename convention (see
        # auto_exclude_protect_key_material above). Built-in excludes and
        # operator overlays are never vetoed.
        "auto_exclude_protect_secrets": True,
        # Same veto mechanism, for MODEL-proposed auto-exclusions that would
        # remove a file the security graph already identified as holding a
        # sink or an entry point (see s1_autoexclude._graph_sink_files).
        # Built-in excludes and operator overlays are never vetoed.
        "auto_exclude_protect_graph_sinks": True,
        # Warn when an applied overlay keeps less than this fraction of the files in scope.
        # Reporting only: the overlay is still applied; only one that empties the scope is discarded.
        "auto_exclude_warn_keep_ratio": 0.10,
    },
    "step2": {
        # Session turn limit: a hard cap on sdk, openai and cli, a recursion floor on deepagents.
        "max_turns": 128,
        # Model calls per session on deepagents; the last keeps only the ThreatModel tool. The
        # other routes do not meter calls, so max_turns bounds them.
        # 0 is unbounded (opt-in); the default is bounded. step2.size_scale raises it with repo size.
        # With a coverage gate on, its re-ask rounds are added to this cap.
        "max_model_calls": 64,
        # Wall-clock seconds for the whole threat-model session, above 0. On expiry the
        # session is resumed once, else its transcript is replayed tool-free, and the route stops
        # itself a grace earlier.
        "deadline": 1800,
        # Seconds allowed for that resume, and for the transcript replay, above 0.
        "resume_timeout": 1800, "replay_timeout": 1800,
        # Seconds one threat-model call may take (binds via: cli and via: deepagents), above 0.
        # Keep it above deadline, or the deadline cannot be reached there.
        "timeout": 2400,
        # max_model_calls, deadline, timeout and max_turns grow by min(1 + files / per_files,
        # max_factor); a base of 0 stays 0. resume_timeout and replay_timeout do not scale.
        "size_scale": {"per_files": 100, "max_factor": 5},
        # "llm" runs the agentic session; "deterministic" builds the threat model from graph rows.
        "mode": "llm",
        # Graph tool calls the session may make; after that the graph tools answer that the budget is spent.
        "graph_tool_budget": 48,
        # One bounded re-invocation of the threat-model call when the sole
        # reply is degenerate or parses to zero threats on a non-empty repo,
        # or is rejected by the structured-output validator, or clips at the
        # 64000 cap while `effort` is set on a route that drops the tier (that
        # resend sends no tier) — a one-call stage can never trip the
        # 3-consecutive degenerate gate, so without this a single bad reply
        # silently hollows the whole scan.
        "empty_retry": True,
        "baseline": "auto",
        # Grants the `execute` native plus an executing backend, for targeted shell
        # reads. Shell commands are NOT path-jailed — the backend's virtual root
        # confines file operations only. Off by default.
        "bash": False,
        # Threat modelling is agentic unconditionally (step2.agentic was
        # deregistered — s2 always calls agentic() now). allowed_tools is this
        # read-only allowlist (validated in the stage against {Read, Glob,
        # Grep}; Bash/Edit are rejected). As the note above says, a profile
        # value replaces this list outright.
        # A tuple, not a list: _deep_merge assigns this default OBJECT into
        # every load()'d config, so a mutable default is shared process-wide and
        # one in-place mutation would poison every later load() in a batch run.
        # Immutable removes the aliasing hazard outright; consumers already
        # normalise with list(...).
        "allowed_tools": ("Read", "Grep"),
        # 5 read-only graph-query tools (TraceReach/InspectCode/TraceImpact/
        # FindSinks/FindSources) plus ReadFiles, live on both the one-shot and agentic legs
        # whenever ctx.graph_handle is present. ReadFiles is offered but counts as no graph evidence.
        "graph_tools": True, "require_graph": True,
        # true requires a write_todos plan first (deepagents only); costs a turn.
        "planning": False, "skills": True, "effort": "high",
        # Off by default: holds the ThreatModel, in the same session, until every graph-relevant and
        # graph-blind file of ctx.all_files is credited as having reached the model, re-listing the
        # files left at each submit. No round bound; 3 holds in a row with no new file fail S2.
        # See FileCoverageGate.
        "file_coverage": False,
        # Off by default: holds the ThreatModel the same way until every ctx.unsafe_sinks entry is
        # credited (via FindSinks, a file read, RecordThreat or RecordThreats). See SinkCoverageGate.
        "sink_coverage": False,
        # Rejections of an empty-threats verdict that never called RecordThreat or RecordThreats once.
        "record_threat_max_rejections": 2,
    },
    # S3 makes no model call and its sizing thresholds (_size_for's SMALL/MEDIUM/LARGE) are
    # module constants. `pack_by`/`chunk_token_budget`/`chunk_overhead_tokens`/`risk_chunk_loc`/
    # `max_files_per_chunk` served the old per-(threat x community) packer and are deregistered.
    "step3": {
        # Enriched sites per sweep unit. A sweep unit holds the sites of one weakness class that
        # no threat in the model owns, so every enriched site is reviewed by a unit.
        "sweep_max_sites": 12,
        # Most sweep units one scan queues, injection sinks first; the sites beyond them are listed
        # by no unit and reported. 0 queues none. Bounds the spend on a repository with many
        # enriched sites that no threat names.
        "sweep_max_units": 40,
    },
    "step4": {
        "parallel": 12,
        # Session turn limit, as step2.max_turns.
        "max_turns": 100,
        # Model calls per session on deepagents, plus one per extra unit in a batch; the last is
        # reserved for the outcome. The prompt states the number on every route. 0 is unbounded
        # (opt-in), as step2.max_model_calls.
        "max_model_calls": 50,
        # Wall-clock seconds per session (a batch is one session), above 0, as step2.deadline.
        "deadline": 1800,
        # Seconds allowed for that resume, and for the transcript replay, above 0.
        "resume_timeout": 1800, "replay_timeout": 1800,
        # Graph tool calls and CweGuidance calls one session may make; a batch adds 4 and 2 per extra unit.
        "graph_tool_budget": 32, "cwe_tool_budget": 8,
        # Distinct weakness classes one batched session may carry. A session that asks about many
        # classes is refused far more often than one that asks about few, so a batch holds units of
        # at most this many classes. 0 lifts the cap and batches on file overlap alone.
        "max_classes_per_session": 3,
        # A batch whose shared session errors, omits a member, or fails to parse is retried as
        # one singleton session per lost member instead of leaving every member
        # uninvestigated -- the same findings, smaller sessions (a failed singleton has nothing
        # left to split). A refused batch is retried once in halves (4 units become two groups
        # of 2) on every route while refusal_retries is above 0. A refused half is final; a
        # half that errors or omits a member is retried one unit at a time. Default ON.
        "split_retry": True,
        # Read-only jail, a tuple as in step2.allowed_tools. On via: cli a shell needs Bash
        # listed here plus step4.bash (the plain cli leg does not forward step4.bash).
        "allowed_tools": ("Read", "Glob", "Grep"),
        # See step2.bash: same grant, same unjailed-shell caveat. Off by default.
        "bash": False,
        "line_bucket": 5,
        # Deep-dive is agentic unconditionally (step4.agentic was deregistered
        # — one tool-using session per threat is the only leg left). Its tools (CweGuidance, the graph tools) reach
        # the model on ALL FOUR routes — natively on deepagents, through the
        # in-process tool adapter on sdk/openai, over the in-process MCP bridge
        # on cli when `cli.mcp_tools` is on. The preflight assertion in
        # orchestrator/preflight.py still fails loudly rather than degrade
        # silently, but now only for the one case that really drops them: a route
        # whose tool seam is switched off or unavailable (`cli.mcp_tools: false`,
        # or a missing Claude Agent SDK). Off the deepagents route write_todos/subagents
        # are unavailable, so only the graph half of the evidence gate applies. That half
        # holds an outcome until a required graph tool ran, then relents after its refusal
        # limit, on every route. Tool-call budgets meter on every route; the model-call
        # budget meters only on deepagents, and elsewhere max_turns bounds the session.
        "cwe_tools": True,
        # planning: a write_todos plan first (deepagents only), a turn per session.
        # inline_source pre-renders the unit's source (LARGE units never are).
        "planning": False, "inline_source": True,
        "evidence_gate": True,
        "skills": True, "effort": "high", "require_graph": True,
        # `frontier_fallback_head_lines` (default 80) and
        # `frontier_max_funcs_per_file` (default 24) were registered here but
        # read nowhere: s4's span fallback deliberately ships fallback files
        # WHOLE (see s4_deepdive) rather than truncated, so neither knob ever
        # had an effect. Deregistered rather than wired — a configured value
        # in an existing profile remains harmless (Config is non-strict) and
        # simply keeps doing nothing.
    },
    # line_tolerance is retired: s5 groups findings by anchor, not by line distance. The old gate
    # knobs (min_pre_confidence / require_evidence / ast_backfill_evidence) were
    # deregistered: no confidence signal exists (every s4 finding is 0.5) and the
    # evidence gate cost more true positives than the verifier false positives it
    # avoided.
    "step5_prefilter": {
        # Deterministic AST re-anchor: a finding whose anchor sits on a
        # function/class HEADER moves to the nearest matching sink call in the
        # same scope, so the primary location names the dangerous statement
        # rather than the decorator line. max_move_lines bounds the move to
        # roughly one handler body.
        "sink_reanchor": True, "sink_reanchor_max_move_lines": 40,
    },
    "step6_verify": {
        "parallel": 7,
        # Session turn limit, as step2.max_turns.
        "max_turns": 100,
        # Model calls per batch session on deepagents, plus one per extra finding, as step4.
        "max_model_calls": 50,
        # Wall-clock seconds per verification batch, above 0, as step2.deadline. The
        # batch_wall_clock_ceiling below fires first when it is lower.
        "batch_deadline": 1800,
        # Seconds allowed for that resume, and for the transcript replay, above 0.
        "resume_timeout": 1800, "replay_timeout": 1800,
        # Graph tool calls allowed per finding in a batch; the batch gets the sum.
        "graph_tool_budget": 32,
        # Glob is left out: it costs a model turn per call, and the prompt already lists the files.
        "allowed_tools": ("Read", "Grep"),
        # None = vendor default (deepagents' hardcoded 5s glob / 15s grep); see docs/errors.md.
        "tool_timeout_s": None,
        # inline_source hands the batch its files whole so the session needs no
        # Read turn; graph_tools composes the 5 read-only graph tools plus ReadFiles; their
        # TraceReach answers the reachability question this stage's decision rule
        # turns on. Batch size and the confidence floor are hardcoded in s6_verify.
        "inline_source": True,
        "graph_tools": True,
        # OFF by default: the verifier has no evidence requirement on any route,
        # and the earlier evidence gate in step5_prefilter (see the block comment
        # above step5_prefilter) cost more true positives than it saved. The same
        # risk applies here, so measure before this flips on. When true, mirrors
        # step4's require_graph: a healthy graph demands GRAPH_TOOL_NAMES before a
        # verdict; a degenerate one (graph_is_degenerate) stands that requirement
        # down instead of demanding tools that cannot exist (the same predicate
        # s2 and s4 use, reused verbatim -- see s6/session.py).
        "require_graph": False,
        # Wall-clock ceiling per verification batch, seconds, above 0. Keep it above
        # batch_deadline. A multi-finding batch past the ceiling is split-retried as
        # singletons when split_retry is on; a singleton (or split_retry off) resolves to the
        # existing VERIFY_ERROR (excluded — undetermined) path. Either way the
        # late result is discarded; on via:cli (plain or MCP-bridged) and
        # via:deepagents the in-flight call is cancelled at the ceiling, on
        # via:sdk/openai it is not (bounded only by max_turns), so this bounds
        # silent stalls without killing healthy long batches on those routes.
        # NOT named "timeout": that key is in the backend's accepted-unused
        # set and would be silently swallowed on the default route. The sweep
        # that enforces this ceiling is itself scaled by step6_verify.effort
        # (or the global cli.effort on via:cli) plus a stop grace, so it
        # never fires before the backend clock it backs up -- a session
        # clock, sized for high: ×1.1 at xhigh, ×1.5 at max.
        # Stays config, unlike this stage's other numeric knobs: a real-time
        # polling sweep thread enforces it, and tests shrink it to a few
        # seconds to exercise the overrun path (see s6/batching.py).
        "batch_wall_clock_ceiling": 2400,
        # Trait stamps in the verifier's existing structured reply
        # (control_absence / posture channel). No extra model call; a missing
        # stamp defaults to today's behavior.
        "trait_stamps": True,
        # Reframe-not-drop: lets a verifier that refutes only the FRAMING of a
        # claim downgrade+relabel via the existing corrected_cwe path instead
        # of returning FALSE_POSITIVE. OFF until a follow-up verification
        # round tunes the prompt (LLM-behavioral).
        # A batch that raises VVAH-E005 -- the primary call,
        # or the json-repair re-ask after it -- or that is schema-rejected or
        # times out (raised by the call, or the ceiling above expiring), is
        # re-submitted as N
        # one-finding batches instead of dropping every member as
        # VERIFY_ERROR -- the same findings, smaller sessions, one retry
        # level deep (a truncated singleton has nothing left to split and
        # fails normally). Default ON: grouped findings still each get a
        # verdict, at the cost of up to one extra session per member on the
        # rare truncated batch. Fires on sdk/openai/deepagents/plain-cli;
        # cli.mcp_tools's bridge has no truncation detection today, so a
        # truncated bridged session neither retries nor splits.
        "split_retry": True,
        # Reasoning tier for the PRIMARY verification session only
        # (low|medium|high|xhigh|max); the json-repair re-ask never sends it.
        # high, matching every other stage. Thinking can leave the tool
        # unforced (route-dependent) and shares the output budget, so a schema rejection, or
        # a reply clipped at a budget the route could not grow, retries once
        # without it (s6/session.verify_batch, dispatch_or_retry_unforced);
        # via: cli would still send its global tier and never resends.
        "effort": "high",
        # Rewrites one small progress file (totals and outcome counts) after
        # each verification session (see s6_verify's progress recorder)
        # instead of only reporting at the end. OFF by default; `--s6-progress-file` (orchestrator CLI)
        # flips it on for a long-running scan.
        "progress_file": False,
    },
    # Exploit verification (S6-EV). Flat for everything that means ONE thing, with a
    # sub-block only where a name would otherwise collide: `parallel` is
    # findings-at-once here but chunk-sessions-in-flight under classify/mapper,
    # `max_turns` is the attacker's loop budget but a mapping session's elsewhere, and
    # the only `max_tokens` is the judge's output cap. Which classify verdicts are
    # tested live is NOT a knob here or in a profile — it is `classify.LIVE_CLASSES`, a code
    # constant, because the set has no meaningful alternative value.
    "step6_exploit_verification": {
        # the pass as a whole
        "enabled": "auto", "on_unreachable": "drop", "ev_overrides_static": False,
        "parallel": 5, "store_probes": False,
        # every sender: transport, safety, budgets
        "safe_mode": True, "allow_state_changing_methods": False,
        "rate_limit_rps": 0,
        # Capped, not unlimited: every shipped profile chose 8/4, so 0 was a default no
        # profile used — and the one profile that inherited it ran uncapped against the
        # target. 0 still means "no cap" if an operator asks for it explicitly.
        "max_concurrency_target": 8, "max_concurrency_endpoint": 4,
        # Per-finding budgets, the request timeout and the re-auth limits are settings, so an
        # operator can size them to the target; 0 is refused for the budgets and the timeout.
        "max_requests_per_finding": 200, "max_payloads_per_finding": 25, "timeout_s": 15,
        "oob": "auto",
        # auth; max_reauth counts successful mid-run re-logins only
        "on_auth_failure": "degrade", "auth_expiry_skew_s": 60, "max_reauth": 10,
        # `vvaharness ev-replay`; flat because the name does not collide. Whether the
        # remediation judge runs is NOT a knob: it is the only thing that can turn "the tell
        # stopped firing" into a REMEDIATED verdict, so disabling it left the command able
        # to report still-vulnerable and nothing else. A run with no
        # `models.exploit_verification.judge` node already degrades to inconclusive, with a
        # reason that names the missing model.
        "ev_replay_variants": True,
        # per module
        # `effort` on every role below: the reasoning tier that role's calls send
        # (low|medium|high|xhigh|max); None sends none, the backend default.
        # Read through exploit_verification.settings.ev_effort. The judge's also
        # drives the ev-replay remediation judge; the mapper's covers both
        # endpoint_index and finding_map. A classify reply clipped at a budget
        # the route could not grow (a via: deepagents one-shot runs at the 64k
        # ceiling) is resent once without the tier (classify/llm._call).
        "classify": {"parallel": 5, "effort": "high"},
        # Chunk and token caps, the mapper turn cap and the attacker tool-result cap live as
        # module constants in classify/llm.py, mapping/{endpoint_index,finding_map}.py,
        # verify/agent.py and verify/judge.py.
        "mapper": {"parallel": 4, "effort": "high"},
        "attacker": {"enabled": True, "max_turns": 15, "effort": "high"},
        "judge": {"effort": "high"},
    },
    # Same-site retention: distinct sink lines in one collapse group are kept as
    # locations instead of silently discarded.
    "step7_dedup": {"per_sink_keep": True, "merge_same_control": True},
    "step8": {
              # Chain-quality controls over the deterministic chains (annotate,
              # never drop): chain_quality_checks emits the per-chain
              # annotations; chain_dedup annotates near-duplicates.
              "chain_quality_checks": True, "chain_dedup": True,
              # The chain review splits related findings into windows of at most this many.
              "window_findings": 40,
              # Widths of a finding's title and of each free-text field in a window's prompt.
              "title_chars": 120, "detail_chars": 400,
              # One read-only agent session per window judges its rule chains and proposes
              # others; off ships the rule chains alone.
              "agent_chains": True,
              # Rounds per window session: the route turn limit and the model-call budget.
              "max_turns": 10,
              # Seconds per window session, then for the resume of a session the deadline
              # stopped and for its transcript replay, each above 0.
              "deadline": 1800, "resume_timeout": 1800, "replay_timeout": 1800,
              "max_tokens": 32000, "max_budget_usd": 10.0,
              # Window sessions in flight, and windows reviewed per scan (the rest keep their
              # rule chains).
              "parallel": 4, "max_windows": 8,
              # Graph tool calls per session (S6's value), and the replies the evidence gate
              # sends back when require_graph is on (as step6_verify.require_graph: off, and
              # stood down on a degenerate graph).
              "graph_tool_budget": 20, "evidence_gate_refusals": 3, "require_graph": False,
              # Read-only file tools; load() refuses any other name.
              "allowed_tools": ("Read", "Grep"),
              "effort": "high",
              # Width of each hop sentence and blocking control the review writes into a chain.
              "hop_chars": 300,
              # Chain band by impact (rows: critical, high, medium, low) and the chain's least
              # likely step (columns: high, medium, low); never info.
              "severity_matrix": (("critical", "high", "medium"), ("high", "medium", "low"),
                                  ("medium", "low", "low"), ("low", "low", "low"))},
    # S9 emission hygiene: skip results byte-identical on the same dedup key
    # typed_sarif.py uses for its severity-ranked survivor (channel/origin
    # included) — not first-in-report-order. Emit-only; findings.json and the
    # audit trail are untouched.
    "step9": {"duplicate_result_guard": True},
    # max_budget_usd/max_turns/timeout/top_n_findings are hardcoded now
    # (remediation_agent/plugin_runner and select/topspec.py); --top still overrides the cap.
    "step_remediate": {
                       # Optional overrides for the remediation policy gate /
                       # playbook (remediation_agent/policy/context.py). Each
                       # resolves relative to the active config; unset, empty,
                       # or unresolved falls back to the installed default.
                       "policy_file": None, "playbook_file": None,
                       "enabled": False, "enforce_policy": True},
    # max_turns/max_budget_usd/max_findings fall back to validation/constants/artifacts.py.
    # effort: each persona session's reasoning tier; None runs the personas with none.
    "step_validate": {"enabled": False, "effort": None},
    "output": {"emit_unreachable_appendix": False,
               # Render posture-channel findings (Finding.channel ==
               # "posture", stamped by the s6 verifier) in their own report
               # subsection instead of interleaved with application defects.
               # They keep their severity and stay in findings.json/SARIF
               # either way.
               "posture_channel": True},
    # The `cli:` gateway block. Its TLS/effort keys are read straight off the
    # profile node by preflight (`cli.configure`) and are deliberately NOT
    # registered here — a missing `cli:` block must stay "no CLI settings", not
    # a synthesized one. `mcp_tools` IS registered, because it gates a
    # capability a stage asks about before dispatching, so it needs a value
    # even when a hand-written config omits the whole block.
    #
    # mcp_tools: on `via: cli`, publish a stage's own tools (S2/S6's five graph
    # tools, S4's CweGuidance) to the `claude` session through an in-process
    # MCP server, so they work on this route instead of silently vanishing.
    # ON by default: the alternative is an agentic session whose system prompt
    # advertises tools it cannot call. Set it false only to run those stages
    # tool-less on purpose (they still work — S2 falls back to reading files,
    # and the prompt then makes no tool claim), or to rule out the extra
    # `claude-agent-sdk` transport while debugging. It has no effect on any
    # other via: `deepagents` composes the same tools natively, and
    # `sdk`/`openai` never had them.
    # restricted: pass `--restricted` on via:cli agentic calls — the only read jail this
    # route has. WITHOUT it a detection session can read any file the operator
    # can; WITH it such a read is refused. That is the cwd-jail the
    # sdk/openai localtools have always had. ON by default, because "detection reads the
    # repository" should mean the repository. Set false only when your gateway auth is an
    # apiKeyHelper in USER settings, which `--restricted` ignores along with project and
    # local settings — that is the one thing it breaks, and it breaks auth outright, so
    # the escape hatch is real. Probe-gated: a build without the flag omits it and WARNs.
    "cli": {"mcp_tools": True, "restricted": True},
    # Top-level rather than per-step, because all three are properties of the
    # model route rather than of any one stage. `cache_min_block_tokens` is an
    # optional GLOBAL override of the per-model minimum cacheable block size
    # the sdk backend looks up for the model in use: providers publish a
    # minimum that varies (non-monotonically) by model, and a marker below it
    # is ignored silently while still consuming one of the few available
    # marker slots. Leave it null to use the published per-model minimums;
    # set it only for a gateway that enforces its own floor.
    # `cache_markers: off` suppresses every marker this tool places on the
    # `cli`, `sdk` and `openai` routes — the escape hatch for an endpoint that
    # rejects the field outright.
    #
    # It does NOT reach `via: deepagents`: that route gates ALL its markers
    # (the middleware's system/tools/tail breakpoints and the `cache_prefix`
    # one) on the `cache_markers` key of the `sdk:` transport block instead —
    # a deliberate reuse of the existing key rather than a third switch. An
    # operator silencing a strict gateway sets both. Documented in
    # docs/USER_GUIDE.md; do not restore the "every route" claim without
    # making it true.
    "cache_min_block_tokens": None,
    "cache_markers": "on",
    # How the sdk backend decides which cache-marker regime the endpoint
    # honours. "auto" (default) detects it from the base_url host and fails
    # closed to no markers on anything unrecognised: a rejected field fails a
    # scan, an ignored one only costs an optimisation. The shipped profiles
    # declare "anthropic", which always sends the markers. "vertex" / "bedrock"
    # declare the regime for a gateway detection cannot classify. "none" forces
    # no markers. Quote the value: an unquoted `no`/`off` is a YAML boolean
    # (tolerated, but quoting is clearer).
    "cache_route": "auto",
    # deepagents route only. True moves reasoning into the system prompt (REASON_IN_PROMPT) instead
    # of native reasoning, the only lever on thinking volume (effort tier does not lower it).
    # No-op on models matching model_building._NO_REASON_IN_PROMPT_RX, which reject it.
    "think_in_prompt": True,
    # One identical resend of a refused call, Anthropic routes only: an OpenAI-compatible gateway's
    # cyber filter can revoke the org. 0 also disables the S4 and S6 refused-batch splits; load() caps at 1.
    "refusal_retries": 1,
    # Operator-supplied model price table (US dollars per million tokens) used
    # to cost the run manifest's per-stage token counts. No table is bundled —
    # rates are account/gateway-specific. VVAHARNESS_PRICING_FILE overrides
    # this key; with neither set every cost_usd is reported as null.
    "pricing": {"file": None},
    # Per-file progress lines on stderr (util/scan_progress.py)
    "scan_progress": {"enabled": False},
    # Diff scan (scope narrowing + carry-forward classification). Deliberately its
    # OWN top-level key, not step1.* — step1 is the channel the model-proposed
    # auto-exclude overlay writes to (s1_autoexclude.py), and scope knobs here
    # must never be model-writable.
    "diff_scan": {
        # Code-graph closure depth (callers/callees/imports) widening the
        # changed-file scope. 0 disables closure outright; CodeGraph.impact()'s
        # own bound is 1-10, so this never asks for more than the graph supports.
        "closure_depth": 2,
        # Above this fraction of the walked inventory changed, assume the diff
        # itself is no longer a meaningful scope cut and apply threshold_action.
        "max_changed_ratio": 0.07,
        # "full": run the whole repo instead. "fail": exit 2 rather than silently
        # paying for a full scan the operator didn't ask for.
        "threshold_action": "full",
        # With no --diff-reference resolved, false scopes the diff with nothing to compare
        # against; true runs a full scan instead (force_full_reason "no_reference"). A
        # --diff-reference that resolves, named or the default file, but cannot be read is
        # refused either way, unless --force-full is set.
        "require_reference": False,
        # Link a finding whose only change is its weakness family (the same file, function,
        # code line and ordinal) to its prior finding, as tier 3 with link_tier "relabel".
        "relabel_link": True,
        # None: no staleness check. An int caps how old a --diff-reference's
        # scan may be before it's treated as force_full_reason: "reference_stale".
        "max_reference_age_days": None,
    },
}

#: Keys earlier releases read and this one ignores; their values are fixed in code now
#: (for example the evidence caps in `evidence/gather.py` and the EV limits in
#: `exploit_verification/settings.py`). `load()` names any of them an operator still sets.
_RETIRED: dict[str, tuple[str, ...]] = {
    "dedup": ("recall", "recall_max", "semantic_match"),
    "step0": ("callgraph_detection", "languages", "min_graph_nodes_for_gate"),
    "step1": ("allowed_tools", "auto_exclude_max_tokens", "auto_exclude_protect_client_sinks",
              "follow_symlinks"),
    "step2": ("file_coverage_max_inject_chars", "file_coverage_max_inject_total_chars",
              "sink_coverage_max_rejections",
              "max_api_artefacts", "max_assets",
              "max_config_rep_bodies", "max_config_rep_chars", "max_config_reps", "max_doc_chars",
              "max_entry_points", "max_graph_edges", "max_graph_files", "max_graph_sinks",
              "max_inventory_files", "max_manifest_chars", "max_manifest_depth",
              "max_manifest_total_chars", "max_manifests", "max_manifests_per_kind",
              "max_modules", "max_prompt_entry_points", "max_prompt_modules",
              "max_threats", "max_tokens", "max_trust_boundaries", "replay_max_tokens",
              "require_graph_rejections"),
    "step4": ("batch_size", "evidence_gate_refusals",
              "max_extra_cwes", "max_findings_per_run", "max_tokens",
              "replay_max_tokens"),
    "step5_detectors": ("enabled", "max_rows"),
    "step5_prefilter": ("line_tolerance",),
    "step6_exploit_verification": ("attacker.max_tool_result_chars", "classify.batch",
                                   "judge.max_records", "judge.max_tokens",
                                   "mapper.endpoint_index.chunk", "mapper.finding_map.chunk",
                                   "mapper.finding_map.max_endpoints", "mapper.max_turns"),
    "step6_verify": ("batch_size", "cross_scan_dedup", "evidence_gate_refusals",
                     "max_budget_usd", "max_discoveries", "max_tokens",
                     "min_confidence", "reframe_enabled", "replay_max_tokens"),
    "step7_dedup": ("effort", "line_tolerance", "max_tokens", "semantic"),
    "step8": ("hop_text", "max_model_calls", "prompt_fact_blocks", "prompt_token_budget",
              "replay_max_tokens", "severity_lift_gate", "timeout"),
    "step_remediate": ("max_budget_usd", "max_model_calls", "max_turns", "timeout",
                       "top_n_findings"),
    "step_validate": ("max_budget_usd", "max_findings", "max_model_calls", "max_turns",
                      "orchestrator_max_model_calls", "timeout"),
}
_RETIRED_KEYS = frozenset(f"{section}.{key}" for section, keys in _RETIRED.items() for key in keys)
_WARNED_RETIRED: set[str] = set()


def _local_overlay_trusted(path: Path) -> bool:
    """POSIX trust gate for the overlay: EUID- or root-owned, no group/world write."""
    try:
        st = path.stat()
    except OSError:
        return False
    get_euid = getattr(os, "geteuid", None)
    # File-only, unlike cli._dotenv_path_is_trusted: a file swapped in through a
    # writable parent is attacker-owned and already fails the UID check here.
    if get_euid is not None and st.st_uid not in (get_euid(), 0):
        return False
    return get_euid is None or not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def _require_overlay_trust(local: Path, log_overlay: bool) -> None:
    """Raise unless the overlay passes the POSIX trust gate; non-POSIX logs once instead."""
    if getattr(os, "geteuid", None) is None:
        if log_overlay:
            console.write(f"  config overlay: {local} ownership unverified "
                          f"(non-POSIX platform)")
        return
    if not _local_overlay_trusted(local):
        raise ConfigPolicyError(
            f"config overlay {local} is not trusted: it must be owned "
            f"by the invoking user (or root) and not group/world-"
            f"writable. Fix with `chmod go-w {local}` (and `chown` it "
            f"to yourself if needed), or set {NO_LOCAL_CONFIG_ENV} in the "
            f"process environment to skip the overlay.")


def _local_overlay(local: Path) -> tuple[dict | None, bool]:
    """Trust-check and read config.local.yaml; (mapping, or None when absent/skipped)."""
    if not local.exists():
        return None, False
    key = str(local.resolve())
    log_overlay = key not in _logged_overlays
    _logged_overlays.add(key)
    if os.environ.get(NO_LOCAL_CONFIG_ENV):
        if log_overlay:
            console.write(f"  config overlay: {local} present but SKIPPED "
                          f"({NO_LOCAL_CONFIG_ENV} set)")
        return None, log_overlay
    _require_overlay_trust(local, log_overlay)
    over = yaml.safe_load(local.read_text(encoding="utf-8")) or {}
    if not isinstance(over, dict):
        # ValueError, not TypeError: the loader's YAML-shape refusal contract.
        raise ValueError(  # noqa: TRY004
            f"config {local} must be a YAML mapping, got {type(over).__name__}")
    return over, log_overlay


def _leaf_paths(tree: dict, prefix: tuple[str, ...] = ()) -> list[str]:
    """Dotted key paths of every leaf (non-dict) value in a nested mapping."""
    out: list[str] = []
    for k, v in tree.items():
        path = (*prefix, str(k))
        if isinstance(v, dict) and v:
            out.extend(_leaf_paths(v, path))
        else:
            out.append(".".join(path))
    return out


def _resolved_leaf(data: dict, path: str) -> object:
    node: object = data
    for seg in path.split("."):
        if not isinstance(node, dict):
            return None
        node = node.get(seg)
    return node


def _endpoint_display(value: object) -> str:
    """``host`` or ``host:port`` of an endpoint, never its userinfo or path, so the banner cannot echo an embedded credential."""
    raw = str(value or "").strip()
    if not raw:
        return "(unset)"
    try:
        parts = urlsplit(raw if "//" in raw else f"//{raw}")
        host, port = parts.hostname, parts.port
    except ValueError:                       # malformed authority / bad port
        return "(unparseable)"
    if not host:
        return "(unparseable)"
    return f"{host}:{port}" if port else host


def _override_entry(path: str, resolved: dict) -> str:
    """Render one overlay override with the visibility its value class allows."""
    value = _resolved_leaf(resolved, path)
    if path in CREDENTIAL_DESTINATIONS:
        entry = f"{path} ({'set' if value else 'unset'})"
    elif path in ENDPOINT_KEYS:
        # urlsplit locally, not preflight's _scheme_host: config must not import orchestrator.
        entry = f"{path} -> {_endpoint_display(value)}"
    elif path in TLS_ROUTING_KEYS or path.rsplit(".", 1)[-1] in TLS_ROUTING_KEYS:
        entry = f"{path}={value}"
    else:
        entry = path
    return entry


def _overlay_override_entries(leaves: list[str], resolved: dict) -> list[str]:
    """Per-class banner entries for the overlay's leaf key paths, sorted."""
    return [_override_entry(path, resolved) for path in sorted(leaves)]


def _path_context(p: Path) -> str:
    """Extra text naming the directory a relative *p* resolved against; empty for an absolute path."""
    if p.is_absolute():
        return ""
    return f" (resolved: {p.resolve()}, cwd: {Path.cwd()})"


def read_primary(path: str | Path) -> dict:
    """Read the primary configuration without overlays or environment expansion."""
    p = Path(path)
    # Validate the path itself before ever touching its contents, so a bad
    # --config reports clearly here instead of raising FileNotFoundError /
    # IsADirectoryError / a raw yaml.YAMLError from three frames down.
    if not p.exists():
        raise ConfigPathError(f"config not found: {p}{_path_context(p)}")
    if not p.is_file():
        raise ConfigPathError(f"config path is not a file: {p}{_path_context(p)}")
    if not os.access(p, os.R_OK):
        raise ConfigPathError(f"config is not readable: {p}{_path_context(p)}")
    # safe_load returns None for an empty/all-comments/whitespace file; treat
    # that as an empty mapping rather than crashing on later attribute access.
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        # The reported symptom: --config pointed at an unintended file
        # (right type, wrong content) surfaces the raw parser traceback
        # instead of a message that says WHICH file is the problem.
        raise ConfigPathError(f"config at {p} is not valid YAML: {e}{_path_context(p)}") from e
    except UnicodeDecodeError as e:
        # Same symptom for a binary / non-UTF-8 file: name it, no traceback.
        raise ConfigPathError(f"config at {p} is not valid UTF-8: {e}{_path_context(p)}") from e
    if not isinstance(raw, dict):
        raise ConfigPathError(f"config {p} must be a YAML mapping, got {type(raw).__name__}")
    return raw


def _warn_retired(source: Path, tree: dict) -> None:
    """Name the retired keys *tree*, read from *source*, still sets; once per file and process."""
    retired = sorted(k for k in _leaf_paths(tree) if k in _RETIRED_KEYS)
    if retired:
        warn_once(_WARNED_RETIRED, str(source.resolve()),
                  f"WARN [config]: {source} sets {len(retired)} key(s) this release ignores: "
                  f"{', '.join(retired)}. Their values are fixed in code; delete the keys.")


def load(path: str | Path = "config.yaml") -> Config:
    p = Path(path)
    own = read_primary(p)
    # Fill any missing scalar step-knobs from the built-in defaults so partial
    # configs never crash a stage. User-supplied values take precedence.
    raw = _deep_merge(_STEP_DEFAULTS, own)
    # config.local.yaml (git-ignored, never bundled) deep-merges OVER the chosen
    # config. It can override security-relevant keys (model routing, sdk/openai
    # base_url, TLS ca_cert, tool permissions), so it is honoured only when the
    # file is trusted (see _local_overlay_trusted) and the merge is made VISIBLE
    # rather than silent: log the overlay file and the leaf keys it overrides,
    # with resolved endpoint hosts, on every command (not just scan). Set
    # VVAHARNESS_NO_LOCAL_CONFIG (to any value) to skip the overlay entirely —
    # for a reproducible run that honours only the operator-selected config.
    # The overlay resolves next to the --config path (operator-controlled),
    # never the scanned target.
    local = p.with_name(LOCAL_OVERLAY_NAME)
    over, log_overlay = _local_overlay(local)
    _warn_retired(p, raw)
    if over is not None:
        _warn_retired(local, over)
        raw = _deep_merge(raw, over)
    data = _expand_tree(raw)
    _check_refusal_retries(data.get("refusal_retries"), p)
    _check_diff_scan(data.get("diff_scan"), p)
    _check_int_floors(data, p)
    _check_stage_clocks(data, p)
    _check_warn_keep_ratio(data, p)
    _check_step8(data, p)
    sources = _key_sources(p, own, local, over)
    _check_ev_switches(data, sources)
    _check_booleans(data, p, local, over)
    _warn_state_changing(data, sources)
    _warn_short_s8_review(data, p, local, over)
    # Banner emitted AFTER expansion so endpoint/TLS entries show resolved values.
    if over is not None and log_overlay:
        overrides = ", ".join(_overlay_override_entries(_leaf_paths(over), data)) or "(empty)"
        console.write(f"  config overlay: {local} applied "
                      f"(overrides: {overrides})")
    cfg = Config(data)
    # Record the directory the config was loaded from so input-style paths
    # (e.g. step_remediate.policy_file, TLS cert paths) can be resolved
    # against it, the same anchor scan.py uses for cfg.inject.*.
    cfg._data["_config_dir"] = str(p.resolve().parent)
    cfg._data["_key_sources"] = sources
    return cfg


#: refusal_retries ceiling: each send past one resend repeats content the classifier flagged.
_REFUSAL_RETRIES_MAX: Final = 1


def _check_refusal_retries(value: object, p: Path) -> None:
    """Refuse a ``refusal_retries`` that is not an int in 0..1 (null keeps the default)."""
    # bool is an int subclass: `true` must not read as 1
    if value is None or (isinstance(value, int) and not isinstance(value, bool)
                         and 0 <= value <= _REFUSAL_RETRIES_MAX):
        return
    raise ConfigPolicyError(
        f"config {p}: refusal_retries must be an integer from 0 to {_REFUSAL_RETRIES_MAX} "
        f"(got {value!r}); each extra resend repeats a prompt the model already refused")


#: CodeGraph.impact()'s own bound: 0 is this codebase's "closure disabled" sentinel.
_DIFF_CLOSURE_DEPTH_MAX: Final = 10
_DIFF_THRESHOLD_ACTIONS: Final = ("full", "fail")


def _check_diff_scan(value: object, p: Path) -> None:
    """Hard-fail at load on a malformed ``diff_scan.*`` knob."""
    # Scope is load-bearing for the coverage invariant: a typo'd ``closure_depth`` that silently
    # reverts to its built-in default would still produce a correct accounting of the WRONG scope
    # (config is non-strict by default, so a typo would otherwise pass through silently). Modeled
    # directly on ``_check_refusal_retries``.
    if value is None:
        return
    if not isinstance(value, dict):
        raise ConfigPolicyError(f"config {p}: diff_scan must be a mapping (got {value!r})")

    depth = value.get("closure_depth")
    # bool is an int subclass: `closure_depth: true` must not read as the integer 1
    if depth is not None and (isinstance(depth, bool) or not isinstance(depth, int)
                              or not 0 <= depth <= _DIFF_CLOSURE_DEPTH_MAX):
        raise ConfigPolicyError(
            f"config {p}: diff_scan.closure_depth must be an integer from 0 to "
            f"{_DIFF_CLOSURE_DEPTH_MAX} (got {depth!r}); 0 disables closure, "
            f"CodeGraph.impact()'s own bound is 1-10")

    ratio = value.get("max_changed_ratio")
    if ratio is not None and (isinstance(ratio, bool) or not isinstance(ratio, (int, float))
                              or not 0.0 <= float(ratio) <= 1.0):
        raise ConfigPolicyError(
            f"config {p}: diff_scan.max_changed_ratio must be a number from 0.0 to 1.0 "
            f"(got {ratio!r}); a bare `7` meaning \"7%\" instead of `0.07` is a 100x "
            f"scope error")

    action = value.get("threshold_action")
    if action is not None and action not in _DIFF_THRESHOLD_ACTIONS:
        raise ConfigPolicyError(
            f"config {p}: diff_scan.threshold_action must be one of "
            f"{_DIFF_THRESHOLD_ACTIONS} (got {action!r})")

    max_age = value.get("max_reference_age_days")
    if max_age is not None and (isinstance(max_age, bool) or not isinstance(max_age, int)
                                or max_age < 0):
        raise ConfigPolicyError(
            f"config {p}: diff_scan.max_reference_age_days must be a non-negative integer "
            f"or null (got {max_age!r})")
#: (section, key, smallest value) for counts and widths; a chain window needs two findings
_INT_FLOORS: Final = (("step2", "max_turns", 1), ("step4", "max_turns", 1),
                      ("step3", "sweep_max_sites", 1), ("step3", "sweep_max_units", 0),
                      ("step6_verify", "max_turns", 1),
                      # Floor 0, not 1: 0 means unbounded for the model-call caps. Stage clocks are _STAGE_CLOCKS.
                      *((section, "max_model_calls", 0) for section in ("step2", "step4", "step6_verify")),
                      ("step2", "size_scale.per_files", 1), ("step2", "size_scale.max_factor", 1),
                      ("step2", "graph_tool_budget", 1),
                      ("step2", "record_threat_max_rejections", 0),
                      *(("step4", key, 1) for key in ("graph_tool_budget", "cwe_tool_budget")),
                      ("step4", "max_classes_per_session", 0),
                      ("step6_verify", "graph_tool_budget", 1),
                      ("step8", "window_findings", 2),
                      ("step8", "title_chars", 1), ("step8", "detail_chars", 1),
                      *(("step8", key, 1) for key in (
                          "max_turns", "max_tokens", "parallel", "max_windows", "graph_tool_budget",
                          "evidence_gate_refusals", "hop_chars")))


def _check_int_floors(data: dict, p: Path) -> None:
    """Refuse a count or width that is not an int at or above its floor (null keeps the default); routes read a 0 turn limit differently."""
    for section, key, floor in _INT_FLOORS:
        value = _resolved_leaf(data, f"{section}.{key}")
        if value is None or (isinstance(value, int) and not isinstance(value, bool)
                             and value >= floor):
            continue
        raise ConfigPolicyError(
            f"config {p}: {section}.{key} must be an integer of at least {floor} (got {value!r})")


#: (section, key) of each stage wall clock, in seconds. No clock may be off: a session that
#: hangs must still end, or an unattended scan never does
_STAGE_CLOCKS: Final = (*(("step2", key) for key in (
                            "deadline", "resume_timeout", "replay_timeout", "timeout")),
                        *(("step4", key) for key in ("deadline", "resume_timeout", "replay_timeout")),
                        *(("step6_verify", key) for key in (
                            "batch_deadline", "resume_timeout", "replay_timeout",
                            "batch_wall_clock_ceiling")),
                        *(("step8", key) for key in ("deadline", "resume_timeout", "replay_timeout")))


def _check_stage_clocks(data: dict, p: Path) -> None:
    """Refuse a stage clock that is not a whole number of seconds above 0 (null keeps the default)."""
    for section, key in _STAGE_CLOCKS:
        value = _resolved_leaf(data, f"{section}.{key}")
        if value is None or (isinstance(value, int) and not isinstance(value, bool) and value > 0):
            continue
        raise ConfigPolicyError(
            f"config {p}: {section}.{key} must be a whole number of seconds above 0 (got "
            f"{value!r}). A stage clock cannot be turned off, so a session that hangs still ends: "
            f"raise it for a long run, or set it to null for the default")


def _check_warn_keep_ratio(data: dict, p: Path) -> None:
    """Refuse a step1.auto_exclude_warn_keep_ratio that is not a fraction from 0.0 to 1.0 (null keeps the default)."""
    ratio = _resolved_leaf(data, "step1.auto_exclude_warn_keep_ratio")
    if ratio is None or (isinstance(ratio, (int, float)) and not isinstance(ratio, bool)
                         and 0.0 <= float(ratio) <= 1.0):
        return
    raise ConfigPolicyError(
        f"config {p}: step1.auto_exclude_warn_keep_ratio must be a number from 0.0 to 1.0 "
        f"(got {ratio!r}); a share of files, so `0.1` rather than `10%`")


#: Keys whose source file load() records, so exploit verification can name the file that opened
#: state-changing methods. 1.5.1 profiles set allow_state_changing_methods: true.
_SOURCED_KEYS: Final = ("step6_exploit_verification.allow_state_changing_methods",
                        "step6_exploit_verification.safe_mode")
_WARNED_STATE_CHANGING: set[str] = set()


def _key_sources(primary: Path, own: dict, local: Path, over: dict | None) -> dict[str, str]:
    """The file that set each sourced key: the overlay when it sets one, else the main config."""
    out: dict[str, str] = {}
    for key in _SOURCED_KEYS:
        if over is not None and _resolved_leaf(over, key) is not None:
            out[key] = str(local)
        elif _resolved_leaf(own, key) is not None:
            out[key] = str(primary)
    return out


def _check_ev_switches(data: dict, sources: dict[str, str]) -> None:
    """Refuse a non-boolean PUT/PATCH or safe-mode switch: the readers take bool(), so "false" reads as true."""
    node = data.get("step6_exploit_verification")
    node = node if isinstance(node, dict) else {}
    for key in _SOURCED_KEYS:
        value = node.get(key.rpartition(".")[2])
        if value is not None and not isinstance(value, bool):
            raise ConfigPolicyError(
                f"config {sources.get(key, 'the config')}: {key} must be true or false, unquoted (got {value!r}); "
                f"exploit verification reads any other value as true")


def _bool_keys() -> tuple[str, ...]:
    """Every yes/no setting of the built-in defaults, except the switches _check_ev_switches checks."""
    defaults = _deep_merge(_STEP_DEFAULTS, {"step1": {"config_dedup": CONFIG_DEDUP_DEFAULTS}})
    return tuple(key for key in _leaf_paths(defaults)
                 if isinstance(_resolved_leaf(defaults, key), bool) and key not in _SOURCED_KEYS)


#: Taken from the defaults, so a new yes/no setting is checked with no new code
_BOOL_KEYS: Final = _bool_keys()


def _refused_booleans(data: dict) -> list[tuple[str, object]]:
    """``(key, value)`` for each yes/no setting that holds anything but a boolean or null."""
    return [(key, value) for key in _BOOL_KEYS
            if (value := _resolved_leaf(data, key)) is not None and not isinstance(value, bool)]


def _raise_refused_booleans(refused: list[tuple[object, str, object]]) -> None:
    """Refuse every ``(file, key, value)`` in one error: the readers take a setting's truth value."""
    if refused:
        listed = "; ".join(f"{source}: {key} (got {value!r})" for source, key, value in refused)
        raise ConfigPolicyError(
            f"config: yes/no settings must be true or false, unquoted: {listed}. Each one is "
            f"read by its truth value, so the text \"false\" reads as on: write true or false, "
            f"not a quoted word, a number or an environment variable")


def _check_booleans(data: dict, p: Path, local: Path, over: dict | None) -> None:
    """Refuse a yes/no setting that holds anything but a boolean or null (null keeps the default)."""
    _raise_refused_booleans([
        (local if over is not None and _resolved_leaf(over, key) is not None else p, key, value)
        for key, value in _refused_booleans(data)])


def _warn_state_changing(data: dict, sources: dict[str, str]) -> None:
    """Name the file that opens PUT and PATCH for exploit verification; once per file and process."""
    node = data.get("step6_exploit_verification")
    if not isinstance(node, dict) or node.get("allow_state_changing_methods") is not True:
        return
    source = sources.get(_SOURCED_KEYS[0], "the config")
    delete = " and DELETE" if node.get("safe_mode") is False else ""
    warn_once(_WARNED_STATE_CHANGING, str(Path(source).resolve()),
              f"WARN [config]: an armed exploit verification may send PUT and PATCH{delete} to "
              f"the target: {source} sets {_SOURCED_KEYS[0]}: true. 1.5.1 profiles set it; if "
              f"this file is a copy of one, delete the key.")


#: Fewest step8.max_turns rounds advised per chain review window: the last round is the reply,
#: so fewer leave at most one round to look anything up. 1.5.1 profiles set 2.
_S8_ADVISED_TURNS: Final = 3
_WARNED_S8_TURNS: set[str] = set()


def _warn_short_s8_review(data: dict, primary: Path, local: Path, over: dict | None) -> None:
    """Name the file whose ``step8.max_turns`` is below the advised rounds; once per file and process."""
    turns = _resolved_leaf(data, "step8.max_turns")
    if turns is None or turns >= _S8_ADVISED_TURNS:
        return
    in_overlay = over is not None and _resolved_leaf(over, "step8.max_turns") is not None
    source = local if in_overlay else primary
    warn_once(_WARNED_S8_TURNS, str(source.resolve()),
              f"WARN [config]: step8.max_turns is {turns}: each chain review window gets "
              f"{turns} model round(s), which leaves it little or no room to look anything up "
              f"before it replies (default {_STEP_DEFAULTS['step8']['max_turns']}). Set in "
              f"{source}; 1.5.1 profiles set 2. Delete the key to take the default.")


_S8_TOOLS: Final = frozenset({"Read", "Grep"})
_S8_BANDS: Final = ("critical", "high", "medium", "low")


def _strings(value: object, n: int, allowed) -> bool:
    """Whether *value* is a list of *n* strings, each in *allowed*."""
    return (isinstance(value, (list, tuple)) and len(value) == n
            and all(isinstance(v, str) and v in allowed for v in value))


def _check_step8(data: dict, p: Path) -> None:
    """Refuse S8 tools beyond Read and Grep (on via: cli the stage validator lets any through) and a malformed severity matrix."""
    node = data.get("step8") if isinstance(data.get("step8"), dict) else {}
    tools = node.get("allowed_tools")
    if tools is not None and not (isinstance(tools, (list, tuple)) and tools and all(
            isinstance(t, str) and t in _S8_TOOLS for t in tools)):
        raise ConfigPolicyError(f"config {p}: step8.allowed_tools must be a non-empty list of "
                                f"{sorted(_S8_TOOLS)} (got {tools!r}); S8 never executes or edits")
    matrix = node.get("severity_matrix")
    if matrix is not None and not (isinstance(matrix, (list, tuple)) and len(matrix) == 4
                                   and all(_strings(row, 3, _S8_BANDS) for row in matrix)):
        raise ConfigPolicyError(
            f"config {p}: step8.severity_matrix must be 4 rows (impact critical, high, medium, "
            f"low) of 3 bands (likelihood high, medium, low), each one of {list(_S8_BANDS)} "
            f"(got {matrix!r})")


def _replace_merge(base: dict, over: dict) -> dict:
    """Deep-merge where dicts recurse and everything else, lists included, is replaced, so the latest overlay's values win."""
    out = dict(base)
    for k, v in over.items():
        cur = out.get(k)
        if isinstance(v, dict) and isinstance(cur, dict):
            out[k] = _replace_merge(cur, v)
        else:
            out[k] = v
    return out


def _append_merge(base: dict, over: dict) -> dict:
    """step1 overlay merge: top-level lists append to the baseline, nested dicts replace-merge."""
    out = dict(base)
    for k, v in over.items():
        cur = out.get(k)
        if isinstance(v, dict) and isinstance(cur, dict):
            out[k] = _replace_merge(cur, v)
        elif isinstance(v, list) and isinstance(cur, list):
            out[k] = list(cur) + [x for x in v if x not in cur]
        else:
            out[k] = v
    return out


def is_network_path(path: str | Path) -> bool:
    """True for a UNC or network path (//host/share), which callers refuse because reading one on Windows leaks an NTLMv2 hash."""
    s = str(path).strip()
    if s.startswith("\\\\") or s.startswith("//"):
        return True
    # The NT-namespace spelling '\??\UNC\host\share': Win32 passes it through unconverted
    if s.upper().startswith("\\??\\UNC\\"):
        return True
    # UNC drives render as '\\host\share'; local drives render as 'C:'.
    return PureWindowsPath(s).drive.startswith("\\\\")


# An operator-specified overlay path is one typo away from pointing at the wrong
# file (a report, a binary, a checked-out repo's own multi-MB YAML); cap the read
# so that mistake is a clear message, not a multi-second hang decoding garbage.
_MAX_STEP1_OVERLAY_BYTES: Final = 1 * 1024 * 1024


def apply_step1_overlay(cfg: Config, path: str | Path, *,
                        expand: bool = True) -> tuple[Config, bool]:
    """Layer a per-scan step1 file (bare or under `step1:`) onto cfg.step1, returning (cfg, applied); expand=False keeps ${...} literal."""
    p = Path(path)
    # Refuse network/UNC paths before the first filesystem touch (is_file
    # below) — on Windows that touch would leak the user's NTLM hash via SMB.
    if is_network_path(p):
        raise ValueError(
            f"step1 overlay must be a local path; refusing network/UNC path {p!r} "
            f"(reading it could leak credentials over SMB)")
    if not p.is_file():
        return cfg, False
    size = p.stat().st_size
    if size > _MAX_STEP1_OVERLAY_BYTES:
        raise ValueError(
            f"step1 overlay {p} is {size} bytes, exceeding the "
            f"{_MAX_STEP1_OVERLAY_BYTES}-byte limit; check this is the "
            f"intended overlay file, not a wrong path")
    try:
        text = p.read_text(encoding="utf-8")
    except UnicodeDecodeError as e:
        raise ValueError(
            f"step1 overlay {p} is not valid UTF-8 text ({e}); check this is "
            f"the intended overlay file, not a wrong or binary path") from e
    try:
        over = yaml.safe_load(text) or {}
    except yaml.YAMLError as e:
        raise ValueError(f"step1 overlay {p} is not valid YAML: {e}") from e
    if not isinstance(over, dict):
        raise ValueError(f"step1 overlay {p} must be a YAML mapping")
    if set(over) == {"step1"} and isinstance(over["step1"], dict):
        over = over["step1"]
    over = _expand_tree(over, ("step1",)) if expand else over
    base1 = cfg._data.get("step1") or {}
    merged = _append_merge(base1, over)
    _raise_refused_booleans([(p, key, value) for key, value in _refused_booleans({"step1": merged})])
    cfg._data["step1"] = merged
    return cfg, True
