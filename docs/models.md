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

# Models: routes, roles and gateways

Any model that one of the four routes can reach, and that meets the [four requirements](#choose-a-model), is supported. The tool ranks no model and has no allowlist. This page shows how to choose the route and model of each role, change them in YAML, and connect through a gateway or a private certificate authority (CA). It is for operators who run `vvaharness` against their own endpoints.

> [!IMPORTANT]
> **Before you start:** a route needs its credential. See [Credentials and `.env`](USER_GUIDE.md#credentials-and-env).

## Routes at a glance

A role picks its route with `via:` in `models:`. The route decides which client talks to the model, which tools the model gets, and which limits apply. An entry without `via` uses `via: cli`.

| `via` | What it calls | Config block | Tools the model gets |
|---|---|---|---|
| `cli` | The `claude` executable, as a subprocess. | `cli:` | Read, Glob, Grep. Graph tools only while `cli.mcp_tools` is `true`. `Bash` only if a stage's `allowed_tools` names it. |
| `sdk` | The Anthropic Messages API, through the Python client. | `sdk:` | Read, Glob, Grep, read-only. Edit and Write go to the `claude-agent-sdk` package. `Bash` is refused. |
| `openai` | An OpenAI-compatible API (Chat Completions). | `openai:` | Read, Glob, Grep, read-only. No Edit or Write tool. |
| `deepagents` | The DeepAgents runtime, over the Anthropic API or an OpenAI-compatible API. | `sdk:` for `provider: anthropic`, `openai:` for `provider: openai` | Tools scoped per stage. Single-shot roles get none. |

- **`cli` needs the bridge for graph tools.** With `cli.mcp_tools: false`, or without an importable `claude-agent-sdk` package, a `cli` role gets file reads and searches only, and a `deepdive` role on this route stops the scan at preflight.
- **Tool confinement and egress:** [Execution boundary](security.md#execution-boundary).

## Choose a model

A model needs the four capabilities below. Test a model on your own code before you rely on it.

| Requirement | Why it matters |
|---|---|
| The endpoint implements the API you select with `via` and `provider`. | A mismatch fails at preflight or at the first call. |
| Reliable multi-turn tool use. | Agentic stages keep working after a tool call. |
| Reliable structured output. | Stage replies stay valid and machine-readable. |
| A context window and output limit that fit the stage. | Prompts, tool results and the answer must fit together. Set `max_tokens` on the node when the endpoint caps lower. |

Put your most capable model on the roles that decide outcomes: `verify`, `exploit_verification.judge`, `remediate` and `validate`. To check a model first, run `vvaharness doctor --config <profile>` (endpoint, credential and tool round trip), then scan one representative repository with `--stop-after s9` and compare the report with what you expect.

> [!NOTE]
> **Refusals come from the model, not from `vvaharness`.** Some models decline security-analysis requests under their own safety policy. See [Model refusals](errors.md#model-refusals-no-e-code).

## Roles and their default route

All four shipped profiles (`default.yaml`, `semgrep.yaml`, `advanced.yaml`, `sandbox.yaml`) put every role on `via: deepagents` with `provider: anthropic`. They differ in other blocks, not in `models:` ([profile comparison](USER_GUIDE.md#shipped-profiles-and-switching-routes)).

| Role | Stage | Runs when | Routes it accepts |
|---|---|---|---|
| `autoexclude` | S1 survey | `step1.auto_exclude: true` or `--auto-step1` (off in shipped profiles). | all four |
| `threatmodel` | S2 | Always. | all four |
| `deepdive` | S4 | Always. | all four |
| `verify` | S6 | Always. | all four |
| `chain` | S8 | `step8.agent_chains` is on (default). Falls back to `verify` when unset. | all four |
| `remediate` | S10 | `--remediate`, `step_remediate.enabled` or the `remediate` command. | `cli`, `sdk`, `deepagents`. `openai` works in report-only mode only. |
| `validate` | S11 | `step_validate.enabled: true` or the `validate` command. | `cli`, `sdk`, `deepagents`. `openai` runs as `deepagents` with `provider: openai`. |
| `exploit_verification.judge`, `.classify` | EV | Exploit verification is on. Both are required. | all four |
| `exploit_verification.mapper` | EV | Exploit verification is on. | all four |
| `exploit_verification.attacker` | EV | Optional. | `sdk`, `openai`, `deepagents` (never `cli`) |

S0, S1 (inventory), S3, S5, S7 and S9 make no model call and have no role. A role that the run never calls needs no credential: the scan preflight and `doctor` skip the EV roles unless exploit verification can run, and `chain` when `step8.agent_chains` is off. Stage behavior: [Stage contracts](architecture.md#stage-contracts).

> [!WARNING]
> **S10 can edit the target's source and EV sends live traffic.** Choosing a route for `remediate` or `exploit_verification.*` does not arm either one. To arm them, follow [Remediate](features.md#remediate-propose-or-apply-fixes) and [Exploit verification](features.md#exploit-verification-add-live-api-evidence).

### S11 validation personas

`models.validate` holds an `orchestrator` node and three persona nodes: `security_architect`, `penetration_tester` and `cross_repo_analyzer`. No orchestrator model runs: the `orchestrator` node sets only the panel's route and default model, and a persona node sets only `id`. Each persona is its own read-only session. `<model-id>` stands for an id that your endpoint serves; each shipped profile's `models:` block holds its defaults.

- **A persona `via` or `provider` is ignored**, with one warning.
- **One API family for the whole panel.** A persona id that routes to another API family than the orchestrator stops `validate` with exit code 2.
- **`via: openai` on the orchestrator is rewritten** to `via: deepagents` with `provider: openai`.
- **Reasoning tier.** `step_validate.effort` is unset in every shipped profile: the personas run with no reasoning tier until you set it.

For the panel workflow, see [Validate](features.md#validate-review-fixes-independently).

## Change a role's model or route

You change a role in YAML. No code change is needed.

1. Do not edit a shipped profile in place. Use a `config.local.yaml` overlay or a copy of the profile ([Override a profile safely](USER_GUIDE.md#override-a-profile-safely)).
2. Write the role under `models:`. The overlay deep-merges over the selected config, so you write only the keys you change.
3. Check it with `vvaharness doctor --config <profile>`, then scan with `--stop-after s9`.

```yaml
models:
  threatmodel: {id: <model-id>, via: deepagents, provider: anthropic}
  deepdive:    {id: <model-id>, via: openai}
  verify:      {id: <model-id>, via: cli}
```

> [!WARNING]
> **An overlay keeps the keys you do not write.** If the profile sets `provider: anthropic` on a role and your overlay changes that role's `id` to an OpenAI-compatible model, the role stays on `provider: anthropic`. Always write `provider` together with `id` on a `via: deepagents` role.

What `doctor` checks:

- One short live request per route and model, for the roles the run can reach. A failed probe for `remediate` or `validate` is a warning, and the scan skips that stage. A failed detection probe stops the scan.
- A tool round trip for `threatmodel`, `verify` and `chain` only. Try `deepdive`, S10 and S11 on a test target first.
- A model-node key that no route reads, so a typo does not pass silently.

## Run a role on an OpenAI-compatible endpoint

Use `via: openai` for a direct client. Use `via: deepagents` with `provider: openai` when the role needs the DeepAgents tools, an S10 fix, S11 or mutual TLS.

```yaml
models:
  threatmodel: {id: <model-id>, via: deepagents, provider: openai}
```

Set `OPENAI_API_KEY` and `OPENAI_BASE_URL` in `.env`, never in YAML.

| Constraint | What to do |
|---|---|
| One endpoint per scan | Every OpenAI-compatible role reads the same `OPENAI_BASE_URL`. To reach several vendors, put an aggregating proxy in front. |
| Empty base URL | Leave `OPENAI_BASE_URL` unset for the default endpoint. Do not set it to an empty value. |
| Id with a namespace | Without `provider`, a `via: deepagents` role guesses the API from the id: an id that contains `claude` goes to the Anthropic API, any other id to the OpenAI-compatible API. Set `provider` for any gateway-namespaced id. |
| Tool-call transport | `via: deepagents` with `provider: openai` uses the Responses API by default. Set `use_responses_api: false` on the role for Chat Completions. A direct `via: openai` role starts on Chat Completions. |

## Connect through a gateway or private CA

Use this section when a gateway, a TLS-intercepting proxy or a private CA sits in front of the model API. Public endpoints need none of it: with only an API key set, the scan uses the operating system's trust store.

### Set the gateway endpoint

Put the endpoint in your shell or `.env`, never in a committed profile, then run `vvaharness doctor --config <profile>` and fix every failed row.

```bash
export ANTHROPIC_BASE_URL=https://<your-gateway>/
export SSL_CERT_FILE=/absolute/path/to/ca-bundle.pem   # only for a private CA
```

> [!IMPORTANT]
> **A gateway token fails against the public API.** An `ANTHROPIC_API_KEY` that starts with `eyJ`, with `ANTHROPIC_BASE_URL` unset, is a blocking endpoint failure in `doctor` and in the scan preflight. Set `ANTHROPIC_BASE_URL` first.

If a role still fails authentication, unset a stale `ANTHROPIC_SDK_BASE_URL`: it wins over `ANTHROPIC_BASE_URL` on the routes that read the `sdk:` block.

### Endpoint and CA settings by route

Set the setting in the row that matches the role's route. The shipped profiles read each variable below into the profile key beside it.

| Route | Endpoint | CA bundle | Mutual TLS |
|---|---|---|---|
| `sdk` | `sdk.base_url` (`ANTHROPIC_SDK_BASE_URL`) | `sdk.ca_cert` (`ANTHROPIC_SDK_CA_CERT`), else `SSL_CERT_FILE` or `SSL_CERT_DIR` | `sdk.client_cert` (`ANTHROPIC_SDK_CLIENT_CERT`) |
| `openai` | `openai.base_url` (`OPENAI_BASE_URL`) | `openai.ca_cert` (`OPENAI_CA_CERT`) | Not supported |
| `cli` | `ANTHROPIC_BASE_URL`, read by `claude` | `cli.ca_cert` (`CLAUDE_CLI_CA_CERT`), exported to `claude` as `NODE_EXTRA_CA_CERTS`; or set `NODE_EXTRA_CA_CERTS` yourself | Not supported |
| `deepagents`, `provider: anthropic`, detection roles | `sdk.base_url`, else `ANTHROPIC_BASE_URL` | `sdk.ca_cert`, else `SSL_CERT_FILE` or `SSL_CERT_DIR` | `sdk.client_cert`, or `VVAHARNESS_TLS_CLIENT_CERT` |
| `deepagents`, `provider: openai`, detection roles | `openai.base_url`, else `OPENAI_BASE_URL` | `openai.ca_cert`, else `SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE` or `NODE_EXTRA_CA_CERTS` | `openai.client_cert`, or the environment variable |
| `deepagents`, S10 and S11 | S10: the `base_url` of the `sdk:` or `openai:` block, else the matching `*_BASE_URL`. S11: the `*_BASE_URL` variable only. | Process environment only, as the detection row for the same `provider` | Process environment only: `VVAHARNESS_TLS_CLIENT_CERT` |

- **Two CA variables on mixed profiles.** `SSL_CERT_FILE` serves the Python clients. `NODE_EXTRA_CA_CERTS` serves only `claude` and OpenAI-compatible `deepagents` roles. If a profile uses both families, set both.
- **S10 and S11 ignore the profile's TLS keys.** Export the variables in the shell. Mutual TLS from the environment takes `VVAHARNESS_TLS_CLIENT_CERT`, plus `VVAHARNESS_TLS_CLIENT_KEY` when the key sits in a separate file.
- **`claude` cannot present a client certificate**, nor can the direct `openai` route. A `client_cert` there warns and has no effect.

### Write TLS keys in a profile

The `sdk:`, `openai:` and `cli:` blocks take optional TLS keys:

| Key | Value | Effect |
|---|---|---|
| `verify_ssl` | `true`, `false` or an absolute CA-bundle path | `false` turns verification off and logs a warning. |
| `ca_cert` | Absolute path | CA bundle for a private CA. |
| `client_cert` | A path, or a list of `[cert, key]` paths | Client certificate for mutual TLS. |
| `no_proxy` | Comma-separated hosts | Hosts that bypass the proxy. Config only; a contained run behind the sandbox relay ignores it. |

- **Use absolute paths.** A relative path in these blocks resolves against the directory of the selected config file. A network (UNC) path is refused.
- **A missing CA file** on the direct routes falls back to verification without that bundle, with a warning. On `via: deepagents` it stops the call. A missing client certificate warns and continues without mutual TLS: read stderr to confirm it is active.

> [!WARNING]
> **`verify_ssl: false` exposes the model traffic to interception.** The traffic carries your repository source and the credential. Use it only on a disposable test endpoint, and prefer a CA bundle.

### Fix common gateway failures

| Symptom | Cause and action |
|---|---|
| `doctor` reports a certificate the system does not trust | A private CA signs the endpoint. Set `SSL_CERT_FILE` (and `NODE_EXTRA_CA_CERTS` for `cli`) to your CA bundle. |
| HTTP 400 that names an invalid beta flag | The gateway refuses beta headers. For `cli` roles, set `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1`. |
| Prompt cache never hits | See [Prompt caching](USER_GUIDE.md#prompt-caching). |

In the sandbox, model endpoints are the only hosts that mediated egress allows ([Egress modes](SBX.md#egress-modes)). The sandbox image has no `claude` CLI, so `via: cli` roles, and S11 on `via: sdk`, cannot run there.

### Pin the `claude` executable

On a shared or CI host, set `VVAHARNESS_CLAUDE_BINARY` to the absolute path of `claude`, so a planted binary on `PATH` cannot run with your credentials. It applies to `cli` roles and to S11 on `cli` or `sdk`. A path that is not a file logs a warning and falls back to `PATH`. S10 fix mode on `via: sdk` runs the `claude` that the Agent SDK bundles, which this variable does not pin.

## Route-specific behavior

A model node accepts `id`, `via`, `provider`, `temperature`, `thinking_budget`, `betas`, `use_responses_api` and `max_tokens`. Any other key warns and is ignored.

- **Sampling keys.** `temperature`, `thinking_budget` and `betas` take effect on single-turn calls on `sdk` and `openai` only. `cli` and `deepagents` ignore them with one warning. Agentic sessions (S4, S8, S10) drop them without a warning.
- **`max_turns`** is a hard cap on `cli`, `sdk` and `openai`. On `deepagents` it sets a recursion limit above `max_turns` and does not cap model turns. The per-stage `max_model_calls` caps, the output-token cap and the stage deadline bound each `deepagents` session instead.
- **`max_budget_usd`** is enforced on `cli` (when the installed `claude` accepts it), and on `sdk` in S10 fix mode and in S11. Elsewhere it has no effect and warns, except in S10 and S11 on `deepagents`, which print no warning.
- **`think_in_prompt` defaults to `true`** on `deepagents`. It moves reasoning from the model's native thinking into the prompt, for faster sessions. Set it to `false` at the top level of the config for native reasoning.
- **Tool state on an OpenAI-compatible endpoint.** Some models attach opaque state to each tool call and refuse a replay that lacks it. `deepagents` sends that state back on Chat Completions, but not over the Responses API or when the endpoint puts it outside the top-level fields of the tool call. If a `doctor` probe line reports `VVAH-E006`, follow [VVAH-E006](errors.md#vvah-e006-tool-call-state-not-round-tripped). Other errors: [Named errors](errors.md#named-errors).

Stage limits and budgets: [Configuration](USER_GUIDE.md#5-configuration).
