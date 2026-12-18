<!--
Copyright 2026 Visa, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-->

# Errors and exit codes

Find the error you saw, and fix it.

> [!NOTE]
> An exit code describes the whole command. A named error describes one failed call, unit or session, and most do not change the exit code. Check both, **Scan Health** and `*_errors.jsonl`.

## Find your error

Named errors: [E001](#vvah-e001-authentication-failed) authentication, [E002](#vvah-e002-proxynetwork-error) proxy or network, [E003](#vvah-e003-degenerate-llm-response) degenerate reply (also the `degenerate response accepted and used` warning), [E004](#vvah-e004-prompt-too-large-for-the-deepagents-route) prompt too large, [E005](#vvah-e005-truncated-llm-response) truncated reply, [E006](#vvah-e006-tool-call-state-not-round-tripped) tool-call state, [E007](#vvah-e007-model-call-budget-exhausted) model-call budget, [E008](#vvah-e008-call-timed-out) timeout, [E009](#vvah-e009-repeated-identical-tool-call) repeated tool call, [E010](#vvah-e010-coverage-unmet) coverage.

No code: [`model refused the request (route=...)`](#model-refusals-no-e-code), [`glob timed out after 5s` or `grep timed out after 15s`](#globgrep-tool-call-timeouts-via-deepagents), [a command that exited `1`, `2` or `3`](#process-exit-codes).

## Process exit codes

[Exit codes](architecture.md#exit-codes) owns the table. This section covers the refusals of single commands.

> [!IMPORTANT]
> Exit `0` does not prove full coverage. Failed S4 units, `VERIFY_ERROR` batches in S6 and stages that finished with errors keep exit `0`. Read **Scan Health** and `*_errors.jsonl`.

Exit `2` does not promise that nothing was spent: S1 refuses an empty scope after the credential preflight, and an in-scan S11 can refuse after detection billed.

### Batch exit codes

A batch run (`--repo-file`) returns one exit code. It never runs exploit verification: it ignores `EV_API_COLLECTION` (and a checkpointed collection on `--resume`) and warns once.

| Situation | Result | What to do |
|---|---|---|
| A refusal that exits `2` in a single scan (empty scope, validation gate) | The row fails; the batch exits `1`. | Read `<workspace>/batch_summary.md` and the terminal output to tell a refusal from a break. |
| Bad input before any scan: a missing list file, an invalid row, every row skipped by `batch.skip_repo_patterns`, a diff flag, `--stop-after ev` with no `EV_API_COLLECTION` and no `--resume`, or an exploit-verification conflict (`enabled: true`, `enabled: false` with `EV_API_COLLECTION` set, a collection on a network path) | The batch exits `2`. | Fix the input. For exploit verification set `enabled: auto`, or scan each repository with `--repo`. |
| No remediated fix validated, and no row failed | The batch exits `3`. | Review the validation results. |
| [E001](#vvah-e001-authentication-failed) or [E002](#vvah-e002-proxynetwork-error) in S4 or S6 | The row is `DEGRADED` or carries `VERIFY_ERROR` findings; the batch goes on. | Fix the credential or proxy, then rescan that repository. |
| The same failure in any other stage | The batch stops there and writes no `batch_summary.md`. | Fix the cause, run `vvaharness doctor`, then run the batch again without `--resume`. |

### Scan refusals before any model call (exit 2)

| Cause | What to do |
|---|---|
| A diff flag (`--diff-base`, `--diff-file`, `--diff-reference`, `--force-full`) with `--repo-file`, with `--semgrep-report`, or with a `--resume` of a scan that started from injected findings. | Run the diff scan alone: [Scan only what changed](features.md#scan-only-what-changed). |
| A diff input that cannot be used: `--diff-base` with `--diff-file`, a ref that does not resolve, a target that is not a git repository with a commit (or whose git config cannot be read), a `--diff-file` or baseline that cannot be read, or `diff_scan.threshold_action: fail` with more files changed than `max_changed_ratio` allows. A failed credential check exits `1` first. | Correct the input, or set `threshold_action: full`, or pass `--force-full`. |
| A diff scan that would read its own report as the reference: the default reference holds the report of a diff scan of the same base and head, or a `--resume` finds the resumed scan's report there. | Name the reference with `--diff-reference`. For a resume, run again without `--resume`. |
| `--semgrep-report` with `--repo-file` or `--resume`, a path that is not a local file, or a report with no result that has a file and a line. | Fix the argument. |
| A contained run whose command calls a model role on `via: cli` (or with no `via:`), or S11 on `via: sdk`: the image has no `claude` CLI. | Re-route the role ([Not supported](SBX.md#not-supported)), or pass `--no-sandbox`. |

### `validate` refusals before a session starts

`validate` exits `1` in these cases. It exits `2` when the `--config` trust gate refuses the configuration, or when a `models.validate.<persona>` entry routes to a different provider family than `models.validate.orchestrator`.

| Condition | What to do |
|---|---|
| `--repo` or `--workspace` is a network (UNC) path | Use a local path. |
| `--workspace` is not empty, or is inside `--repo` (the session would load the target's own agent-instruction file as trusted instructions), or the default temporary workspace resolves inside `--repo` | Pass a new or empty `--workspace` outside the repository, or point `TMPDIR` outside it. |
| `security-remediation/` is a symbolic link, is not a directory, or resolves outside the repository | Replace it with a real directory inside the repository. |
| No case is in a validatable state, a `--finding` id is not found or not validatable, or no case has an S10 record in this machine's state store | Run `remediate` first, on this machine, or pass an id that `validate` lists. |

### Exploit-verification refusals (exit 2)

Exploit verification (Beta — API only) checks its input before any traffic or model spend. Most refusals exit `2`.

| Cause | What to do |
|---|---|
| The collection is missing or cannot be parsed, or `EV_API_COLLECTION` is on a network (UNC) path. | Fix the path, or copy the collection to a local disk. |
| `enabled: true` with no collection (no `EV_API_COLLECTION`, and no checkpoint on a `--resume`), or with `--repo-file`. | Set `EV_API_COLLECTION`, set `enabled: auto`, or scan with `--repo`. |
| `enabled: false` while `EV_API_COLLECTION` is set. | Unset the variable, or set `enabled: auto`. |
| `--stop-after ev` with no `EV_API_COLLECTION` and no `--resume`. | Set the variable or resume a run that has a collection. In a batch, use `--repo`: a batch never runs exploit verification. |
| The collection gate fails: `cannot run as configured — fix and re-run:` and one line per failed check (zero endpoints, an endpoint without a method or a route-only path, a missing credential for the auth strategy, an unusable `EV_AUTH_API_KEY_LOCATION`, a non-local login or token URL or `EV_OOB_URL`, mTLS material that does not load). | Fix each listed check. |
| `on_unreachable` or `on_auth_failure` is not a recognized value, or `EV_TARGET_URL` is unset, malformed or out of range. | Use a value the message lists, or set the URL. |
| A role under `models.exploit_verification` is missing (`judge` and `classify` are required), unusable, or lacks its credential. | Fix the role: [Roles and their default route](models.md#roles-and-their-default-route). |
| No endpoint is reachable at the probe, or `EV_TARGET_URL` is not local (only localhost is allowed). | Use a loopback URL and fix the collection paths and `EV_AUTH_*` credentials, or unset `EV_API_COLLECTION` to run SAST only. |
| Every endpoint has an unusable request body. | Fix the collection, or unset `EV_API_COLLECTION`. |

A role gap that the startup credential probe sees exits `1`; the preflight exits `2` for gaps the probe cannot see, such as a `--resume` run's checkpointed collection. Procedure: [Exploit verification](features.md#exploit-verification-add-live-api-evidence).

### `ev-replay` outcomes

`ev-replay` re-sends stored requests to a redeployed target and sends live traffic: read [Re-check a fix with ev-replay](features.md#re-check-a-fix-with-ev-replay) first.

| Exit | What happened | What to do |
|---|---|---|
| `0` | No finding is still vulnerable, or the repository has no stored replay bundles. | Read the report. With no bundles, run a scan with `EV_API_COLLECTION` set first. |
| `1` | A finding is still vulnerable, or the replay stopped on an error. | Read the report if the final `done: … → <path>_ev-replay.md` line is present. If it is absent, the replay stopped on an error. Older reports stay, so do not judge by the file. |
| `2` | The replay refused to start: an invalid knob, no `EV_TARGET_URL`, a non-loopback `EV_TARGET_URL` or `EV_OOB_URL`, or an unsafe output directory. | Fix the setting the message names. A `replaying <n> confirmed finding(s)` line means that requests were sent: the output directory is checked again after the replay, and a failure there also exits `2`. |

## Named errors

Ten named errors exist: `VVAH-E001` to `VVAH-E010`. Each appears in the terminal as `[VVAH-E0NN] <title>` and in `*_errors.jsonl` as `error_code`. Model refusals have no code.

### Shared recovery

**Credential or network fault (E001, E002).** A retry cannot clear it.

1. Fix the credential ([Credentials and `.env`](USER_GUIDE.md#credentials-and-env)) or the network setting.
2. Run `vvaharness doctor`.
3. Run the scan again. A `--resume` re-runs S4 when any unit halted. If the report lists `VERIFY_ERROR` drops from the outage, run **without** `--resume`, because a resume reuses a finished S6 as it ended.

**Shrink the call (E004, E005, E007, E008).** Lower the stage's `effort`, narrow the scope with `step1` exclusions, or set `inline_source: false` under `step4` or `step6_verify`. Budget keys: [Configuration](USER_GUIDE.md#5-configuration).

### Model refusals (no E-code)

**What you see.** `model refused the request (route=<route>, category=<category>, stage=<stage>): <detail>`

**What it means.** A model provider refused a request, on any route. `category` is the provider's own label (for example `cyber`), `content_filter`, or `unspecified`; `<detail>` is redacted and capped at 200 characters. Each refusal increments `llm_model_refusals`. The effect depends on the stage:

| Where | Result |
|---|---|
| S4 unit | The unit ends with outcome `guardrail`. |
| S6 batch | Members end in the `GUARDRAIL_BLOCKED` drop bucket (excluded, undetermined). |
| S8 chain review | Only that window loses its review (`s8_agent_refused`). |
| S1 auto-exclude survey | The survey adds no overlay, and the scan goes on with the configured `step1` scope. |
| S2 | S2 keeps the threats that the session recorded as a partial threat model. With none recorded, the scan goes on without a threat model. |
| S10, or the exploit-verification attacker, on `via: deepagents` | S10 reports the finding as failed and names the refusal. The attacker raises the typed refusal. |

**What to do.** The provider decided; VVAH did not fail. If it repeats, change the model or route: [Change a role's model or route](models.md#change-a-roles-model-or-route).

VVAH never falls back to another model or transport on a refusal. `refusal_retries` (top level; `1` by default, or `0`) controls one resend of the identical request, and a refusal during a deadline resume is never resent:

- It applies only when the role's `resolved_route` in the run manifest is `anthropic`. A second refusal is final. An OpenAI-compatible route never resends, because repeated flagged requests can restrict the account.
- With `split_retry` on, a refused S4 batch (any route) or S6 batch (the `anthropic` route) is halved once; a refused half is final (`s4_batch_refusal_split`, `s6_batch_refusal_split`). `refusal_retries: 0` also turns the splits off.

Refusals do not count toward the S4 and S6 guardrail abort gate.

### VVAH-E001: Authentication failed

**What you see.** `[VVAH-E001] Authentication failed (HTTP <status>) [<route>]: <message>`, then the credential options for each route.

**What it means.** The provider rejected the credential. VVAH retries three times (2, 4 and 8 seconds), then halts:

| Stage | Effect | Exit |
|---|---|---|
| S4 | Stops starting units; units not analyzed are `halted`. The report is degraded. | `1` |
| S6 | Each affected batch is `VERIFY_ERROR` (excluded, undetermined). Other batches continue. | Unchanged |
| S1 (auto-exclude), S2, S8 | The scan stops. | `1` |

**What to do.** Follow [Shared recovery](#shared-recovery).

### VVAH-E002: Proxy/network error

**What you see.** `[VVAH-E002] Proxy/network error (HTTP <status>) [<route>]: <message>`, then a checklist of proxy and certificate variables.

**What it means.** A proxy, TLS, certificate or gateway problem blocked the request (an HTTP `407`, a failed `CONNECT`, or a failed certificate check). VVAH raises it without a retry. The effect per stage matches [E001](#vvah-e001-authentication-failed).

**What to do.** Check the endpoint, `HTTPS_PROXY` and the CA bundle (`SSL_CERT_FILE` for the Python routes, `NODE_EXTRA_CA_CERTS` for `via: cli`): [Connect through a gateway or private CA](models.md#connect-through-a-gateway-or-private-ca). Then follow [Shared recovery](#shared-recovery).

### VVAH-E003: Degenerate LLM response

**What you see.** For the first and second degenerate reply of a stage, a warning, and the reply is still used: `degenerate response accepted and used; it raises only after more repeats` (`consecutive=1/3` or `2/3`). The third in a row raises `[VVAH-E003] Degenerate LLM response | stage=<stage> | len=<n> (threshold=<n>) | consecutive=3: <reason>`, and the call fails.

**What it means.** A reply fell below the quality floor: under 150 characters, under 30 output tokens, or missing a marker the caller expects. A good reply resets the count.

**What to do.** For a raise, read the reply head and the reason in `*_errors.jsonl`, check the model, and raise the output budget or shrink the prompt.

### VVAH-E004: Prompt too large for the deepagents route

**What you see.** `[VVAH-E004] Prompt too large for the deepagents route | stage=<stage> | estimated_tokens=<n> (limit=150000)`. Pipeline Diagnostics counts it as `Calls refused as over-ceiling on the deepagents route` (`deepagents_oversize_prompts`).

**What it means.** `via: deepagents` only. VVAH refuses a prompt estimated above 150,000 tokens before it sends anything, so the call costs nothing. No setting changes the ceiling. The unit fails.

**What to do.** Set `inline_source: false` under `step4` or `step6_verify`, so the session reads files with tools, or [shrink the call](#shared-recovery). Batch sizes are fixed.

### VVAH-E005: Truncated LLM response

**What you see.** `[VVAH-E005] Truncated LLM response | stage=<stage> | requested=<n> | retried_at=<n> | produced=<n>`. If the provider stopped below half the budget, the message adds a hint that names a `models.<role>.max_tokens` value.

**What it means.** The reply hit its output-token limit, and the one retry was also cut off or could not be made. The unit fails; a clipped reply is never used. The budget is shared with the model's thinking, so a high `effort` can consume it. It occurs on every route.

**What to do.**

1. [Shrink the call](#shared-recovery), or lower the stage's `effort`.
2. If the message carries the hint, set `models.<role>.max_tokens` to the value it names.
3. For S8, raise `step8.max_tokens`. The S2, S4 and S6 output budgets are fixed.

The route first resends a clipped request once at double the budget, up to its ceiling (`llm_truncated_retry_attempted`, `llm_truncated_retry_recovered`). A call at the ceiling that sends an `effort` tier is then resent once without the tier (`reply clipped at an output budget the route could not grow; retrying once without the effort tier…`; `<stage>_truncated_retry_attempted` in `metrics`), except on `via: cli`, for one-shot calls on a `via: sdk` node with `thinking_budget`, and with `effort: null`. On `via: cli`, the warning `the CLI split this reply across turns…` means nothing is lost, but the stage is near its ceiling: lower `effort`, or for S8 raise `step8.max_tokens`.

### VVAH-E006: Tool-call state not round-tripped

**What you see.** `[VVAH-E006] Tool-call state not round-tripped | model=<id> | stage=<stage>`, with a fix block that points here. Pipeline Diagnostics counts it (`deepagents_tool_state_not_roundtripped`).

**What it means.** `via: deepagents` only. Some models return opaque per-call state on a tool call and need it sent back on every replay, or the endpoint answers HTTP 400; E006 means the endpoint rejected a replay as missing that state. It is **not role-specific:** any session that makes one tool call and continues can fail on its second tool-using turn, including graph-tool use. The failure is deterministic and a retry does not help: fix it before you scan.

`vvaharness doctor` and the scan's startup credential probe round-trip one real tool call for the `threatmodel`, `verify` and `chain` roles; the startup probe stops the run with exit `1` before any stage runs. Other tool-using roles show E006 only when the scan reaches them.

**What to do.**

1. Run `vvaharness doctor --config <profile>` and read the tool round-trip probe line for the role.
2. If it reports E006 and shows no `retrying on Chat Completions` warning for the model, pin `use_responses_api: false` on the role's model and probe again. A model that pins `use_responses_api` never moves to Chat Completions by itself.
3. If the probe still reports E006, route the role `via: openai`, which replays every field of a tool call and keeps the same graph and tool set. This does not work for `remediate` (S10 fix mode needs edit tools, and `via: openai` has none) or `validate` (S11 runs a `via: openai` role on `via: deepagents`): choose a model that needs no echoed state.

Neither check covers `remediate` or `validate`: test each on a sample target first.

> [!WARNING]
> Turning off the role's tools also avoids the failure, but the role then loses all code-graph evidence, and a verdict rests on that evidence. Use it only as a last resort, and treat the result as reduced coverage.

### VVAH-E007: Model-call budget exhausted

**What you see.** `[VVAH-E007] Model-call budget exhausted | stage=<stage> | limit=<n>`, for one S4 unit.

**What it means.** `via: deepagents` only; `step4.max_turns` stops the other routes. S4 caps a unit at `step4.max_model_calls` (50 by default, plus one per extra unit in a batch) and reserves the last call for the verdict. E007 means that final turn still did not end on the outcome tool. The unit fails; the exit code is unchanged.

**What to do.** If it repeats, [shrink the call](#shared-recovery). Raise the cap only after you measure the need: it also bounds spend.

### VVAH-E008: Call timed out

**What you see.** `[VVAH-E008] Call timed out | stage=<stage> | route=<route> | budget=<n>s | effort=<tier>`. Each timeout increments `llm_call_timeouts`.

**What it means.** A call or agentic session exceeded its wall-clock budget. Raise the matching key: `step2.deadline` (keep `step2.timeout` above it), `step4.deadline`, `step6_verify.batch_deadline` or `batch_wall_clock_ceiling`, `step8.deadline`. The S10 session, each S11 persona session (3600 s) and the 1800 s per-request fallback are fixed. Defaults and `effort` scaling: [Timeouts and retries](architecture.md#timeouts-and-retries). A stage deadline names route `stage`; an S11 session also has a backstop 40 s after its clock, which names route `backstop`.

**What to do.** Raise the stage's deadline together with the clock that fires first (`step2.timeout` for S2, `step6_verify.batch_wall_clock_ceiling` for S6), or [shrink the call](#shared-recovery).

E008 never halts the run. A timeout in S4, S6 or S10 leaves the exit code unchanged; one that fails S2 degrades the report, so the scan exits `1`. In S11 the persona that times out loses its report, and the case is scored from the other personas. Only when no persona reports is the case `INCONCLUSIVE` with no score, and then `validate` and a scan that runs S11 exit `1`. Each persona session prints an `[s11] heartbeat: <case> [<persona>]` line every 60 s, which also exposes a loop ([E009](#vvah-e009-repeated-identical-tool-call)).

#### A stage clock cannot be `0`

Every stage clock (`step2.deadline`, `step2.timeout`, `step4.deadline`, `step6_verify.batch_deadline`, `step6_verify.batch_wall_clock_ceiling`, `step8.deadline`, and each `resume_timeout` and `replay_timeout`) must be a whole number of seconds above `0`. A config that sets one to `0`, a negative number or a fraction fails to load, and the error names the key. `null` keeps the default. *Why:* a hung session must still end, or an unattended scan may never finish. Raise it for a long run. `max_model_calls: 0` is different: it removes the model-call cap (an opt-in, `via: deepagents` only).

### VVAH-E009: Repeated identical tool call

**What you see.** `[VVAH-E009] Repeated identical tool call | stage=<stage> | route=<route> | tool=<tool> | repeats=20`.

**What it means.** An S10 or S11 session called one tool with one input 20 times in a row, and VVAH stopped it instead of waiting for the timeout. The guard watches each session on its own (each S11 persona too): S10 on `via: deepagents`, S11 on every route. It never halts the run. S10 records the finding as not fixed. In S11 that persona loses its report, and the case follows the rule in [E008](#vvah-e008-call-timed-out).

**What to do.** The limit has no profile knob. Report it as [SUPPORT.md](../SUPPORT.md) describes, with the session log (`security-remediation/<case>/validation_session_*.jsonl` for S11) and the run manifest, after you remove credentials and source you cannot share.

### VVAH-E010: Coverage unmet

**What you see.** `[VVAH-E010] Coverage unmet | stage=s2: <n> of <total> <files or sinks> cannot reach the model: <why>`, then one line per uncovered file, and a `[s2-…] UNMET` line.

**What it means.** An S2 coverage gate (`step2.file_coverage` or `step2.sink_coverage`, both off by default) could not get every tracked file or sink to the model. A gate has no round limit: it holds each submitted threat model in the same session and lists what is left, with the tool calls that read it. It fails with E010 when:

- 3 holds in a row cover nothing new, or the session offers no tool that can read what is left;
- the session reaches its turn or model-call limit with something left;
- on `via: sdk` and `via: openai`, the last turn's submit is still malformed after the schema re-asks, or the session ends on plain text (on earlier turns both are held);
- on `via: cli`, the session ends without the structured submit (an ended session cannot be held).

On every route the error reaches you as E010, not as a structured-output failure. The end-of-S2 console summary lists what each file or sink was covered by, and what is left. E010 never halts the run: the report shows the stage as failed. `s2_file_coverage_gate_rejected_unmet` (or `s2_sink_…`) counts E010, and `s2_file_coverage_gate_rejected` counts the holds. With `step2.file_coverage` on, S2 keeps the threats it recorded (`WARN [s2]: the threat-model session failed (<ErrorType>); continuing with the <n> threat(s) it had recorded…`) and the report shows `Threat model: **partial**`. With `sink_coverage` alone, S2 fails.

**What to do.** Raise `step2.max_turns` (on `deepagents`, `step2.max_model_calls`) when a session limit ended it. Fix the unreadable files, exclude them with `step1.exclude_dirs`, `exclude_exts` or `exclude_globs`, or turn the gate off. Then scan again.

If the model-call cap ends the session (`WARN [s2]: the model-call cap (step2.max_model_calls) ended the RecordThreat session…`), unrecorded threats are lost: raise the cap, or set it to `0`.

## Glob/Grep tool-call timeouts (`via: deepagents`)

**What you see.** In an S6 verify transcript, a tool message such as `glob timed out after 5s` or `grep timed out after 15s`. It is not a `VVAH-E0NN` code.

**What it means.** `Glob` is not in the default `step6_verify.allowed_tools`, so a glob timeout appears only when you add it. An unscoped call such as `Grep("/")` can time out on a large repository. The `deepagents` library sets the budgets (5 s glob, 15 s grep). The call returns partial or empty results: the effect is a missed file, not a stage failure.

**What to do.** Set `step6_verify.tool_timeout_s` (seconds; the default `null` keeps the library budgets) to raise both budgets for S6 verify; the exploit-verification attacker keeps them. Or lower `step6_verify.parallel`, so fewer calls compete for disk I/O.

## The error log (`*_errors.jsonl`)

One JSON object per line, written whenever a stage logs a failure or a recovered attempt. Fields: `ts` (UTC), `stage`, `unit`, `error` (redacted), `error_code` (a named code, when one applies), `category` (a [model refusal](#model-refusals-no-e-code)'s label), `traceback` (redacted; model refusals carry none) and redacted context such as `stderr`, `raw_head` and `reason`. `recovered: true` marks an attempt that did not lose the unit (a retry or repair that started, a warning whose reply was still used, or a policy note); a retry that then fails gets its own record without the flag.

| Command | File |
|---|---|
| `scan`, including each repository of a batch | `<repo>/security-scan/<name>_<timestamp>_errors.jsonl` (the state artifacts directory under a `sandbox:` profile) |
| `doctor`, `remediate`, `validate`, `ev-replay`, and a scan's own preflight | `pipeline-errors.jsonl` in the current working directory |

The run manifest's `errors_by_stage` counts every logged record of a stage, recovered transients included, so a non-zero count beside a clean console does not mean coverage was lost: cross-check **Scan Health**. In batch mode it reflects only the last repository.

## Where to look

`run_manifest_*.json` holds stage health and error counts. **Scan Health** and **Pipeline Diagnostics** in the report hold actual coverage and the counters named here ([Diagnostics and counters](architecture.md#diagnostics-and-counters)). `vvaharness doctor` checks readiness ([Check readiness](USER_GUIDE.md#check-readiness-with-setup-and-doctor)). [Logs and debug output](USER_GUIDE.md#logs-and-debug-output) covers `VVAHARNESS_DEBUG` and the full traceback.
