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

# Features and Capabilities

vvaharness helps teams find security weaknesses, propose or apply fixes, and
review those fixes without building a separate workflow for each model provider.
Discovery produces traceable findings; remediation turns selected findings into
candidate patches; validation adds three reviewer perspectives. Optional
exploit verification adds live HTTP evidence against an authorized local API.

This guide is for developers and operators running locally or in CI. It covers
the product CLI, Python SDK, four model routes, and four phases in one place.

> **Decide before running:** findings and fixes require human review. Enabled
> remediation can change source. Exploit verification sends live attack traffic.
> Use `--stop-after s9` to exclude remediation and validation. For discovery
> without live HTTP traffic, also remove `EV_API_COLLECTION` from the shell and
> from any `.env` the CLI loads, and start a fresh run without `--resume`.

## Choose a Capability

Jump to [CLI](#cli-run-and-manage-scans), [Python SDK](#sdk-integrate-discovery-in-python),
[backends](#models-choose-a-backend), [discovery](#discover-find-and-prioritize-weaknesses),
[remediation](#remediate-propose-or-apply-fixes),
[validation](#validate-review-fixes-independently), or
[live API verification](#exploit-verification-add-live-api-evidence).

| Capability | Outcome | Starting point | Operational effect |
| --- | --- | --- | --- |
| Product CLI | Run repeatable scans and manage results from a terminal or CI job | `vvaharness scan --repo /path/to/target --stop-after s9` | Writes reports and checkpoints; model calls spend tokens |
| Python SDK | Embed discovery in your Python application | `scan(ScanOptions(repo=repo, profile="default", stop_after="s9"))` | Returns execution status; report files contain findings |
| Discovery | Prioritize weaknesses using threat modeling and adversarial review | `scan` | Reads source; emits Markdown, JSON, and SARIF |
| Remediation | Propose or apply fixes for selected findings | `remediate --mode report-only` or `--mode fix` | Fix mode can edit source; both modes write artifacts |
| Validation | Review fixes through three perspectives sharing a provider | `validate` | Reads a staged checkout; updates case metadata, not source |
| Exploit verification (EV) | Add HTTP-observable evidence to eligible API findings | Set collection and local target, then `scan` | Live requests; Beta, API-only, single-repository |

The product CLI and Python SDK are entry points. `cli`, `sdk`, `openai`, and
`deepagents` are **model routes**, selected per role using `models.<role>.via`.
Calling the product from Python does not select the `sdk` model route.

## Install and Prepare

Use Python 3.11 or newer and a platform supported by the code-graph dependency:
macOS arm64, supported Linux x86_64/aarch64, or Windows amd64. Linux binary
wheels require glibc 2.34 or newer. The code-graph engine is part of the
`vvaharness` package (`vvaharness.context_graph_sdk`).

From the harness checkout, outside the repository being scanned:

```sh
uv sync
PROFILE="$PWD/vvaharness/config/profiles/default.yaml"
TARGET=/absolute/path/to/target

uv run vvaharness setup --config "$PROFILE"
uv run vvaharness doctor --config "$PROFILE"
```

Alternatively, use `pipx install .` or `pip install .` inside a virtual
environment. Examples below assume an installed `vvaharness` command, an
existing authorized `TARGET`, and an absolute `PROFILE` outside that target.
For a uv-managed checkout, prefix those commands with `uv run`.

Supply credentials through your shell, CI secret store, or a protected `.env`
outside the target, never source or YAML literals. `setup` checks environment
readiness; `doctor` performs live, billable probes. Resolve failures before
scanning rather than bypassing preflight.

### Shipped Profiles

| Profile | Discovery route | Automatic remediation / validation | Use |
| --- | --- | --- | --- |
| `default` | DeepAgents with Anthropic | Off / off | Detection-first starting point |
| `sdk` | Anthropic SDK | On / on | Direct SDK discovery with Claude Agent SDK post-scan sessions |
| `full` | DeepAgents | On / on | Broader investigation and post-scan stages; EV judge uses OpenAI |
| `taint` | DeepAgents with Anthropic | Off / off | Alternate investigation tuning; its name does not imply a taint engine |
| `semgrep` | DeepAgents with Semgrep integration | Off / off | Add configured deterministic rule evidence |
| `sandbox` | DeepAgents with Anthropic | Off / off | Run the whole invocation inside a Docker container (Beta); see [docs/SBX.md](SBX.md) |

All six profiles enable AI auto-exclusion. `--no-auto-step1` disables that
additional model call. Without `--config`, a `./config.yaml` in the working
directory replaces the packaged default. A `config.local.yaml` next to the
selected profile overrides its settings. For a reproducible run, pass
`--config` and set `VVAHARNESS_NO_LOCAL_CONFIG=1` in the process environment,
so the run uses only the profile you name.

## CLI: Run and Manage Scans

The CLI provides one operational workflow regardless of provider, so teams can
reuse commands when changing models or running in CI.

| Command | Purpose | Example |
| --- | --- | --- |
| `setup` | Check prerequisites and credential presence | `vvaharness setup --config "$PROFILE"` |
| `doctor` | Probe configured providers; calls spend tokens | `vvaharness doctor --config "$PROFILE"` |
| `estimate` | Offline scope and heuristic token-budget preview | `vvaharness estimate --repo "$TARGET" --config "$PROFILE"` |
| `scan` | Discovery and any explicitly enabled later phases | `vvaharness scan --repo "$TARGET" --config "$PROFILE" --stop-after s9` |
| `remediate` | Work from prior findings | `vvaharness remediate --repo "$TARGET" --config "$PROFILE" --mode report-only` |
| `validate` | Review remediation cases | `vvaharness validate --repo "$TARGET" --config "$PROFILE"` |
| `ev-replay` | Replay prior confirmed API probes after deployment | `vvaharness ev-replay --repo "$TARGET" --config "$PROFILE"` |
| `gc` | Prune old runs' checkpoints, graphs, and EV replay records; reports stay. A run older than `--max-age-days` (default 5) or outside the newest `--keep-runs` (default 100) is pruned | `vvaharness gc --keep-runs 20 --max-age-days 30 --dry-run` |

`estimate` uses S1 scope rules, including generated-output exclusions. Its scope
is measured before configuration dedup and auto-exclusion, and its budget covers
S1-S9 only; remediation, validation, and EV add spend. Its source bytes/4 figure
is not pipeline usage; the budget range is an uncalibrated planning heuristic,
not a price quote or spend cap.

For multiple repositories, use `scan --repo-file`, not a batch subcommand:

```sh
vvaharness scan --repo-file /path/to/repos.csv --workspace ./scans \
  --config "$PROFILE" --keep-clones --stop-after s9
```

CSV columns are `AppId,RepoName,Path`. Add `--group-by-app` to investigate
repositories sharing an application ID together. A completed batch is not a
clean-security verdict: inspect its findings, coverage, and failed repositories.

## SDK: Integrate Discovery in Python

The Python SDK lets automation invoke the scan orchestrator with typed options
instead of shell commands. `ScanResult.ok` and `exit_code` describe execution;
read `findings.json` for findings.

Before running Python, export the credentials required by your profile. The
wrapper does not perform the CLI's dotenv bootstrap or write its run manifest.

```python
from pathlib import Path

from vvaharness.sdk import FinalReport, ScanOptions, scan

repo = Path("/absolute/path/to/target").resolve()
result = scan(ScanOptions(repo=repo, profile="default", stop_after="s9"))
if not result.ok:
    raise SystemExit(result.exit_code)

report = FinalReport.model_validate_json(
    (repo / "security-scan" / "findings.json").read_text(encoding="utf-8")
)
print(report.summary)
print(f"{len(report.findings)} findings, {len(report.chains)} chains")
```

`profile` accepts a shipped
name or config path; `resume=True` reuses completed checkpoints under the same
caveats as CLI resume.

### SDK Integration Choices

| Choice | Outcome | Contract |
| --- | --- | --- |
| Ordinary scan | Run discovery with typed options | Calls the orchestrator in-process and inherits ambient state |
| Graph enrichment | Add deterministic evidence | Bundled plugins that a profile names under `sdk.plugins` contribute graph enrichers/tools; investigators may not use all evidence |
| External-finding handoff | Review findings from another scanner | `inject_findings` seeds S4; use fresh state so downstream cached results cannot supersede it |
| Post-scan API | Propose a fix or review a supplied remediation | `remediate` / `validate` accept typed findings and remediations |

Reuse an existing Semgrep report without repeating model discovery:

```python
import os
import tempfile

from vvaharness.plugins.semgrep import findings_from_semgrep
from vvaharness.sdk import ScanOptions, inject_findings, scan

os.environ["VVAHARNESS_STATE_DIR"] = tempfile.mkdtemp(prefix="vvah-handoff-")
repo = "/absolute/path/to/target"
findings = findings_from_semgrep("/absolute/path/to/semgrep.json", repo=repo)
handoff = inject_findings(repo, findings)
print(handoff.skipped)
result = scan(ScanOptions(repo=repo, profile="default", resume=True, stop_after="s9"))
if not result.ok:
    raise SystemExit(result.exit_code)
```

The handoff seeds the S4 checkpoint, so the resumed scan reviews the injected
findings instead of running model discovery. Follow these rules so the
injection reaches the report:

- **Use a dedicated, initially empty `VVAHARNESS_STATE_DIR` before injection.**
  Injection does not invalidate downstream checkpoints, so existing S5-S8
  results in reused state can supersede the injected findings.
- **Keep that state path if you need a later resume or EV replay.** vvaharness
  does not remove it.
- **Pass `repo` to the conversion.** It resolves source paths, and injected
  locations must survive inventory and exclusion rules.
- **Choose `skip_discovery` deliberately.** By default, handoff seeds empty
  S2/S3 checkpoints, so the scan skips threat modeling and decomposition. With
  `skip_discovery=False`, those checkpoints stay untouched. The injected S4 is
  then reused only when both S2 and S3 checkpoints are reusable; otherwise
  discovery recomputes S4 and replaces the injection.
- **Expect S0, S1, and auto-exclusion to run when not cached.** The code graph
  is rebuilt on every scan. Auto-exclusion is a model call; add
  `extra_argv=("--no-auto-step1",)` to the scan options to skip it.
- **Always resume after injection.** A scan without `resume=True` clears the
  injected checkpoints.

Use resume only for trusted targets and controlled state, because a resumed
run reuses stored stage results without recomputing them. Invalid options raise
`ScanOptionsError`.

For one finding, use the post-scan API (this example assumes a typed `finding`
loaded from a prior report):

> **Source-editing default:** programmatic `remediate` defaults to fix mode and
> edits `repo`. Copy the target first, and review the diff before you merge it.
> The [remediation policy](#remediation-policy) gates `vvaharness remediate`
> and in-scan S10 runs. `mode="report-only"` returns a proposal without
> editing files on `via: sdk`, `via: openai` and `via: deepagents`. On
> `via: cli`, list only `Read` and `Grep` in `step_remediate.allowed_tools`
> before you call it with `mode="report-only"`, because that route keeps
> every listed tool.

```python
from pathlib import Path
from vvaharness.sdk import remediate

repo = Path("/absolute/path/to/target")
proposal = remediate(finding, repo=repo, mode="report-only")
print(proposal.summary)
for change in proposal.changes:
    print(change.file, change.summary)
```

A report-only proposal describes the fix in `summary`, `changes`, and
`recommendations`. Its `diff` is empty, because no file changed on
`via: sdk`, `via: openai` and `via: deepagents`; see the `via: cli` note
above.

Programmatic validation needs a recorded diff, because the reviewers judge that
diff against the current checkout. Validate a fix-mode result, which records the diff of the
edits it applied:

```python
from vvaharness.sdk import remediate, validate

# Fix mode edits `repo` and records the diff; run it on a copy of the target.
fixed = remediate(finding, repo=repo)
verdict = validate(finding, fixed, repo=repo)
print(verdict)
```

`remediate()` also records its case in this machine's state store, as the CLI
does, so a later `vvaharness validate` on the same checkout trusts that case.
Like the `remediate` command, `remediate()` refuses a profile read from inside
`repo`, because the target's own files are untrusted. An explicit `config` inside
`repo` raises `ConfigPolicyError`, a `ValueError` subclass. A `./config.yaml`
inside `repo` is ignored with a warning, and the packaged default runs.
It refuses a symlinked `security-remediation/` or case directory with
`UnsafeArtifactDir`, a `RuntimeError` subclass. It runs no policy gate, so
the path gates and the patch content check do not apply; run fix mode on a
copy of the target.

To validate a patch that you applied yourself, attach its unified diff first:
`validate(finding, proposal.model_copy(update={"diff": patch_text}), repo=repo)`.
A remediation with an empty diff raises `ValidationCaseError`.

Both CLI and programmatic
validation stage the current checkout and supply the recorded diff for review;
neither applies that diff. Programmatic validation does not write back to the
target. Its `config` argument sets paths only. It runs with the default
DeepAgents/Anthropic validation settings, not the profile's `models.validate`,
so it needs Anthropic credentials. Use the lower-level validation API for other
validation settings. Both operations can spend model tokens.

Plugins implement `VvahPlugin` with `PluginInfo` and
`contribute() -> Contribution`. A scan loads only the bundled plugins that a
profile names under `sdk.plugins` (the shipped set is `semgrep`), because a
profile that could name any module would make configuration a code-execution
surface; see [Integrations](integrations.md#run-semgrep-inside-a-scan-mode-a).
Supported contributions are enrichers, graph tools, and subagent definitions;
no shipped stage uses contributed subagents. Ordering is priority then name;
duplicate names are rejected. Limits are 16 plugins and 8 plugin graph tools.
Extensions are trusted Python code, not sandboxed data. Stage DTOs progress from seed/context to threat
model, investigation manifest, findings, and `FinalReport`; checkpoint envelopes
are storage records, not replacement public DTOs.

## Models: Choose a Backend

Per-role routing lets discovery and later phases use different transports
without changing target code. Choose for provider compatibility, credential
handling, and operational controls, not just a model name.

| `via` | Discovery mechanism | Credential/setup | Important distinction |
| --- | --- | --- | --- |
| `cli` | Claude Code subprocess; stage tools can use an Agent SDK MCP bridge | Working Claude login, OAuth, or standard Anthropic authentication; installed `claude` | Supported confinement/budget flags depend on CLI version |
| `sdk` | Anthropic Python SDK read-tool loop | `ANTHROPIC_SDK_API_KEY`; `sdk` transport block | S10 fix and S11 use Claude Agent SDK instead of the raw detection client |
| `openai` | OpenAI-compatible API read-tool loop | `OPENAI_API_KEY`; `openai` transport block | Direct fix editing is unsupported; validation routes to DeepAgents/OpenAI |
| `deepagents` | DeepAgents/LangGraph with stage-specific tools/subagents | Anthropic or OpenAI credential; set `provider` to avoid misrouting (inferred from the model ID when omitted) | Native fixer/reviewer workflows; no Claude executable needed |

YAML examples below are **fragments**, not complete profiles. Apply one to an
operator-owned copy of a shipped profile outside the target, preserving other
settings. They change only `deepdive`; unchanged roles still need their own
credentials. Choose model IDs available from your provider.

To run an edited profile rather than a shipped default:

```sh
cp /path/to/harness/vvaharness/config/profiles/default.yaml /path/to/operator/profile.yaml
PROFILE=/path/to/operator/profile.yaml
# Edit the desired role in this trusted copy, then use --config "$PROFILE".
vvaharness doctor --config "$PROFILE"
```

A copied profile resolves relative `inject.*` paths against its new location;
update them as described in [Optional scan inputs](USER_GUIDE.md#optional-scan-inputs).

| Phase | Role to change | Route consideration |
| --- | --- | --- |
| Discovery | `models.autoexclude`, `threatmodel`, `deepdive`, `verify`, `dedup`, `chain` | Independently routed; preflight also checks credentials for `preprocess` and `decompose` ([models](models.md)) |
| Remediation | `models.remediate` | Direct OpenAI is report-only |
| Validation | `models.validate.orchestrator` | Persona overrides change IDs, not transports |
| EV | `models.exploit_verification.classify`, `mapper`, `attacker`, `judge` | Adaptive attacker cannot use CLI |

### CLI Route

Use Claude's installed runtime and login for Claude-native tooling. Check
`doctor` warnings before scanning untrusted content: permission flags alone
are not an operating-system sandbox. See
[security.md](security.md#repo-isolation--sandboxing) for how `restricted` and
the tool bridge confine file access.

```yaml
models:
  deepdive: {id: <cli-model-id>, via: cli}
cli:
  mcp_tools: true
  restricted: true
  verify_ssl: true
```

Run `claude` and complete `/login`, or securely provision unattended auth:

```sh
vvaharness doctor --config "$PROFILE"
vvaharness scan --repo "$TARGET" --config "$PROFILE" --stop-after s9
```

Pin the `claude` executable on shared or CI hosts, so a planted binary on
`PATH` cannot run with your credentials. `VVAHARNESS_CLAUDE_BINARY` pins it for
`via: cli` roles and Claude-backed validation. Set it to the absolute path of an
installed executable; see the
[User Guide](USER_GUIDE.md#environment-variables).

### Anthropic SDK Route

Use `via: sdk` for direct Anthropic discovery without a Claude executable.
Read tools are repository-scoped and read-only. This is different from the
product's Python SDK entry point.

```yaml
models:
  deepdive: {id: <sdk-model-id>, via: sdk}
sdk:
  api_key: ${ANTHROPIC_SDK_API_KEY}
  verify_ssl: true
```

```sh
vvaharness scan --repo "$TARGET" \
  --config /path/to/harness/vvaharness/config/profiles/sdk.yaml --stop-after s9
```

The `sdk` profile enables S10/S11, so keep `--stop-after s9` for detection-only.
Detection falls back to `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` when
`ANTHROPIC_SDK_API_KEY` is unset, but only when every model role in the
profile, including remediation, validation, and EV roles, uses `sdk` or
`deepagents`. This rule keeps an ambient key from billing a run whose `cli`
roles authenticate as another account.

S10 fix sessions read credentials from the environment only, in this order:
`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, then `ANTHROPIC_SDK_API_KEY`.
`ANTHROPIC_BASE_URL` takes precedence over `ANTHROPIC_SDK_BASE_URL`. Set only
the credential and endpoint that you intend S10 to use. S11 does not read the
SDK-named variables. An SDK-named credential that works for discovery does not prove S11 can
authenticate: Claude-backed S11 needs working Claude login, OAuth, or standard
`ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN` credentials.

### OpenAI Route

Use `via: openai` to connect discovery to an OpenAI-compatible service while
keeping read tools inside the repository boundary. Provision `OPENAI_API_KEY`;
set `openai.base_url` for an approved compatible endpoint.

```yaml
models:
  deepdive: {id: <openai-compatible-model-id>, via: openai}
openai:
  api_key: ${OPENAI_API_KEY}
  verify_ssl: true
```

```sh
vvaharness doctor --config "$PROFILE"
vvaharness scan --repo "$TARGET" --config "$PROFILE" --stop-after s9
```

The route uses Chat Completions and moves a model's tool turns to the Responses
API when the endpoint requires it; set `use_responses_api` on the role to pin
the choice. Use report-only remediation with this direct route; choose DeepAgents/OpenAI
when source-editing remediation is required.

### Deep Agents Route

Use `via: deepagents` for native workflows: scoped investigation tools, a
separate write-capable fixer in remediation, and a read-only validation panel.
Explicit `provider` avoids misrouting custom or namespaced model IDs.

```yaml
models:
  deepdive: {id: <messages-api-model-id>, via: deepagents, provider: anthropic}
sdk:
  api_key: ${ANTHROPIC_SDK_API_KEY}
  verify_ssl: true
```

```sh
vvaharness scan --repo "$TARGET" \
  --config /path/to/harness/vvaharness/config/profiles/default.yaml --stop-after s9
```

For DeepAgents/OpenAI, set the role to
`{id: <openai-compatible-model-id>, via: deepagents, provider: openai}` and
use the `openai` block with `OPENAI_API_KEY`. Responses is normally used, with
model-specific exceptions; `use_responses_api: false` on the role explicitly
selects Chat. On Chat, the route sends back the per-call state that some
models put on a tool call. If the doctor probe reports `VVAH-E006` and shows
no "retrying on Chat Completions" warning for the model, pin
`use_responses_api: false` on the role and run the doctor probe again; see
[errors.md](errors.md#vvah-e006-tool-call-state-not-round-tripped).
Post-scan validation uses standard provider environment credentials, so check
that phase's authentication separately from detection.

### Gateway and Budget Decisions

| Decision | Guidance | Why it matters |
| --- | --- | --- |
| Gateway | Anthropic SDK and DeepAgents detection use `sdk.base_url` (shipped profiles read `ANTHROPIC_SDK_BASE_URL`), falling back to `ANTHROPIC_BASE_URL`; Claude-backed validation uses the standard environment endpoint; OpenAI uses its matching transport block | With a JWT-shaped `ANTHROPIC_API_KEY`, also set `ANTHROPIC_BASE_URL` for readiness checks; approve credential destinations |
| Private CA | Direct transports support profile `ca_cert`; Python paths use `SSL_CERT_FILE`, Claude/Node paths use `NODE_EXTRA_CA_CERTS` | Keep verification enabled using the mechanism for the actual runtime |
| Mutual TLS | Direct SDK detection supports `sdk.client_cert`; DeepAgents detection forwards matching transport TLS settings | DeepAgents S10/S11 and Claude-backed post-scan launchers do not inherit all detection TLS carriers; verify each phase separately |
| Spend | No global cap. Claude Agent SDK sessions, and `claude` CLI builds that support the flag, enforce `max_budget_usd`; raw SDK/OpenAI and DeepAgents do not | Limit scope, turns, deadlines, and concurrency, because dollar settings are not universal controls |
| Agent limits | Raw SDK/OpenAI count turns; the CLI uses `--max-turns` when the build supports it, else a turn watchdog; DeepAgents streaming uses `max_turns + 900` supersteps, not a model-turn ceiling | `max_model_calls` applies to supported DeepAgents sessions, not raw SDK/OpenAI. For raw routes use turn/deadline bounds; stage deadlines include `step2.deadline`, `step4.deadline`, and `step6_verify.batch_deadline`. None is a global spend cap |
| S10/S11 session clock | `step_remediate.timeout` and `step_validate.timeout` (3600 s in every shipped profile) are whole-session wall clocks on every route. S11 on `cli` and `sdk`, and S10 fix mode on `sdk`, interrupt the Agent SDK session and allow a short grace period. S10 on `cli` stops the `claude` process, then resumes it once for its answer and, failing that, runs it once more. S10 report-only on `sdk`, and S10 on `openai`, start no turn after the budget. `deepagents` cancels its stream at once. A backstop stops an S11 session 40 s after its clock if its route did not | `max_turns` is not an S10/S11 ceiling on `deepagents`; `timeout` is. S10 on `cli` scales the clock by the `cli.effort` tier and can run one more full session after a timeout, so one finding can take more than twice its clock. `0` or an unset value uses 3600 s |
| Caching | SDK/OpenAI detection reads top-level `cache_markers`; DeepAgents detection reads `sdk.cache_markers`; Claude manages its own caching | Controls and cached billing differ by route/phase |

## Discover: Find and Prioritize Weaknesses

Discovery combines static context, threat-driven investigation, and adversarial
review into findings with source locations, evidence, severity, and possible
exploit chains. Graph tools and specialist guidance reduce manual navigation;
model verification is still review, not execution proof.

```sh
vvaharness estimate --repo "$TARGET" --config "$PROFILE"
vvaharness scan --repo "$TARGET" --config "$PROFILE" \
  --application-id example-app --stop-after s9
```

| Stage | Contribution | Model call? |
| --- | --- | --- |
| Optional auto-exclusion | Propose target-specific scope overlay; runs before S0 | Yes |
| S0 | Built-in text/pattern source and sink seed | No |
| S1 | Inventory, exclusions, configuration dedup, graph/context preparation | No |
| S2 | Assets, trust boundaries, ranked threats | Yes |
| S3 | Turn threats into investigation units | No |
| S4 | Investigate units using source/graph evidence | Yes |
| S5 | Enrich/filter candidates; deterministic evidence/detector processing | No |
| S6 | Adversarial review; optional EV adds live evidence | Yes for review |
| S7 | Deterministic and optional semantic deduplication | Optional semantic call |
| S8 | Rank findings and examine chains | Yes when findings exist |
| S9 | Write SARIF directly from the typed report | No |

There is no interprocedural taint-propagation engine here. The separate code
graph supplies context; declared `preprocess` and `decompose` models do not
make S1 and S3 model-driven. Inspect coverage and errors: files not named by
investigation units can remain unreviewed. Findings/chains are triage candidates,
even when a model verifier labels them `TRUE_POSITIVE`.

```sh
vvaharness scan --repo "$TARGET" --config "$PROFILE" --resume --stop-after s9
```

Resume avoids rerunning completed stages. It still rebuilds the code graph, and
an interrupted S4 is rerun. Changed
Git HEAD invalidates prior state; uncommitted changes can leave stale
checkpoints. Run fresh after source changes rather than assuming resume
recomputes everything.

### Analysis Skills

S2 and S4 can load packaged security-family guidance to reduce missed weakness
classes and false positives. Guidance is stage/backend-dependent, not a promise
that every file receives every lens. No shipped profile grants shell execution;
having a probe script does not mean it runs automatically.

| Lens | Focus | Packaged probe |
| --- | --- | --- |
| `code-exploration` | Inventory, entry points, coverage gaps | Yes |
| `access-control` | Authorization and object access | No |
| `batch-etl` | Batch/data-flow security | No |
| `client-side` | DOM XSS, browser-side controls | Yes |
| `crypto` | Cryptographic choices and key handling | No |
| `csrf` | State-changing requests and session protection | No |
| `deserialization` | Unsafe object decoding | No |
| `hardcoded-creds` | Literal credentials | No |
| `iac` | Infrastructure/deployment configuration | Yes |
| `injection` | SQL, command, path, and interpreter injection | Yes |
| `log-injection` | Untrusted logs and missing audit events | No |
| `logic-bug` | Business logic and concurrency | No |
| `missing-controls` | Missing limits, guards, and transport controls | Yes |
| `sensitive-data` | Information exposure | Yes |
| `sibling-instances` | Other instances of the same weakness | No |
| `ssrf` | Untrusted outbound destinations | Yes |
| `templates` | Server-rendered XSS/SSTI | Yes |

Use `step2.skills` and `step4.skills` to control guidance loading. S2 baselines
cover web APIs, native, mobile, infrastructure, libraries, and web templates;
language classification helps scope investigations rather than supplying a
separate per-language model prompt. Temporary skill copies and their cleanup
are described in the outputs table below.

## Remediate: Propose or Apply Fixes

Remediation turns prior findings into candidate fixes with case-level evidence
and diffs, reducing manual patch preparation. Start report-only when you want
proposals without source changes, preferably using SDK/OpenAI/DeepAgents.

Complete discovery through reporting first: standalone remediation requires a
`security-scan/*_report.md` file. It prefers typed `security-scan/findings.json`
for findings, falling back to Markdown if absent.

> **Before applying fixes:** fix mode can edit source without a mandatory
> approval pause. Review the generated diff and run independent tests before
> merging. For `via: cli` report-only runs, list only read tools (`Read`,
> `Grep`) in `step_remediate.allowed_tools`, so the session has no tool that
> can edit files.

```sh
vvaharness remediate --repo "$TARGET" --config "$PROFILE" \
  --top 5 --mode report-only

# Applies source changes; review and test before merging.
vvaharness remediate --repo "$TARGET" --config "$PROFILE" \
  --top 5 --mode fix
```

`--top N` selects highest-CVSS findings; `--top all` removes the cap, `-i`
enables interactive selection. Without `--top`, the profile's
`step_remediate.top_n_findings` applies (5 in most shipped profiles, 20 in
`full`); `-i` without `--top` lists every finding. `--resume` can reuse unsuccessful processed
attempts too; inspect case outcomes rather than expecting a new fix.

| Route | Report-only | Fix mode | Consideration |
| --- | --- | --- | --- |
| `cli` | Supported with read-only `allowed_tools` | Supported | Permission scope, not a resolved-path jail |
| `sdk` | Direct SDK read-only loop | Claude Agent SDK | Fixing needs Claude executable/authentication |
| `openai` | Supported | Unsupported | Use DeepAgents/OpenAI for editing; exit zero does not prove a fix |
| `deepagents` | Supported | Native fixer subagent | Read-only orchestrator delegates edits |

On every route, S10 refuses writes into `.git`. On `via: cli` that refusal
needs a `claude` build that supports `--disallowedTools`; an older build only
prints a warning, and the post-gate never reverts `.git`, so upgrade the CLI
before you run fix mode. S10 also runs report-only, and prints
`[remediate] REFUSING fix mode`, while the target contains a symlink that
resolves outside it, dangles or loops. Remove those links, or remediate a
clean copy, to get edits.

Policy gates can deny edits, roll back forbidden-path changes, and reject a
patch whose added lines introduce an unsafe construct; they
do not prove patch correctness or prevent all prompt-injection outcomes.
Verbose diagnostics and patches can contain sensitive source material.

```sh
# Enables S10 fix mode; S11 still requires separate configuration.
vvaharness scan --repo "$TARGET" --config "$PROFILE" --remediate --top 5
```

### Remediation Policy

With `step_remediate.enforce_policy: true`, `vvaharness remediate` and in-scan
S10 apply the policy. It governs allow/deny decisions and forbidden paths; the
playbook supplies strategy after permission is granted. Run programmatic
`remediate` on a copy of the target, and review its diff before merging.
The bundled policy routes edits to
version-control metadata, hooks, and CI/build automation to human review.
Forbidden-path changes are subject to rollback. Unloadable policy denies edits;
a missing configured policy path can fall back to the bundled policy.

The post-gate also reads every code line a patch adds to a Python, Java,
Kotlin, Scala, Groovy, JavaScript, TypeScript, C#, Go, Ruby, PHP, C, C++ or
Rust file, or to a shell or PowerShell script. A line that adds an
authentication bypass, disabled TLS verification, dynamic code execution,
network egress, a credential read or a reverse shell rejects the patch: S10
reverts each file that has such a line and records the finding as
`Not Fixed`, with `policy_reason: unsafe_patch_content` in
`evidence/triage.json`. The other files of that patch stay edited, so review
them too. The check
exists because the fixer reads untrusted source, and a prompt-injected fixer
can stay inside the allowed paths. The case summary names each rejected
construct; read it before you act on the finding. The check does not read
other file types, such as Swift, Dart, YAML and Markdown.

The post-gate checks the changes `git status` reports and the files the
fixer names, in both modes, so it is not limited to the files the fixer
reports. It can revert an uncommitted change or delete a new file you did not
commit. Commit your own changes, or stash them with
`git stash --include-untracked`, before you run `remediate`, so the post-gate
judges only the fixer's edits.
See [fix-mode controls](security.md#remediation-s10-fix-mode-trust-model).

The bundled emergency switch `VVAHARNESS_REMEDIATE_DISABLE=1` or a
`.vvaharness-remediate-off` sentinel in the invocation directory forces guidance
only. These policy-defined switches apply to the same commands, and only with
policy enforcement enabled; keep enforcement on if you depend on its protections.

## Validate: Review Fixes Independently

Validation adds security-architecture, penetration-testing, and cross-repository
regression perspectives. Reviewer evidence is synthesized into gates; supported
structured-report runtimes let the host synthesize those gates directly. The
host scores the gates, checks required gates, and updates the case verdict.
This remains model-based review, not execution proof.

Run remediation first to create a case with a recorded attempt and an existing
touched path. Apply report-only proposals before validating.

> **Validate the checkout you intend to ship:** validation neither applies the
> recorded diff nor proves it was applied. Review each case verdict; exit zero
> can include inconclusive or failed cases in a mixed run.

```sh
vvaharness validate --repo "$TARGET" --config "$PROFILE" --max-findings 10

# CASE_ID is the `case_id` value in security-remediation/<NN_slug>/finding_case.json.
vvaharness validate --repo "$TARGET" --config "$PROFILE" --finding CASE_ID
```

CLI validation discovers eligible DTOs under `security-remediation/` that this
machine's S10 recorded in the state store, because a committed DTO is
untrusted input. It stages the current checkout in a new directory under the
OS temp directory (or under `--workspace`), outside the repository, and runs
a read-only panel. The staged copy leaves out `CLAUDE.md`, `CLAUDE.local.md`,
`AGENTS.md`, `GEMINI.md`, `.cursorrules` and `.mcp.json` in every directory,
and links that dangle, leave the repository or point into a left-out path.
Instruction files can give a model instructions. Such links would expose files
outside the target or content the copy leaves out.

It does not apply patches, build the application, run tests, or reproduce
attacks. `--all` bypasses the
cap; repeat `--finding` for exact cases. Automatic selection skips
already-validated cases. A named case that is missing, not validatable, or
without an S10 record on this machine stops the run with exit `1`. Staging is
removed afterward; verdict metadata and optional redacted transcripts persist.

| Route | Runtime | Prerequisite |
| --- | --- | --- |
| `cli` or `sdk` | Claude Agent SDK | Installed Claude and Claude/standard Anthropic authentication |
| `deepagents` | Read-only DeepAgents panel | Matching standard provider environment credential |
| Legacy `openai` | Normalized to DeepAgents/OpenAI | OpenAI-compatible provider configuration |

Personas share the orchestrator's backend/provider; overrides change model IDs,
not independent transports. Cross-vendor panels are refused. All-inconclusive
runs and mixed runs with at least one validated case can exit zero despite
unresolved or failed cases: inspect every verdict. Exit `3` means no case
validated and at least one verdict derived `failed`; execution and
pre-validation failures return nonzero, and a session that reaches
`step_validate.timeout` counts as an execution failure.

In-scan validation needs `step_validate.enabled: true`. `--remediate` enables
S10 only; there is no scan `--validate` flag. Standalone commands work with
automatic stages disabled. Post-scan preflight can skip a phase; confirm it ran
rather than relying only on detection success.

### Validation Outcomes

Validation selects cases in `open`, `remediated`, or `failed` state. It also
selects declined cases whose latest remediation outcome is `not_applicable`,
because a review can overturn that outcome. Pending and validated cases are
excluded. A selected case is refused when none of its recorded touched files
exists, and the run then exits `1`; pass `--finding` to choose cases with
applied changes.

| Gate | Weight | Purpose |
| --- | --- | --- |
| `root_cause` | 0.43 | Fix the underlying cause |
| `instance_coverage` | 0.2467 | Cover relevant sibling instances |
| `no_new_vulnerabilities` | 0.1867 | Avoid introducing another weakness |
| `security_best_practices` | 0.1366 | Follow applicable defensive practices |

Scores at least 0.80 map to Fixed, at least 0.50 to Partially Fixed, and lower
scores to Not Fixed. A failed/partial root-cause or no-new-vulnerabilities gate
caps the result at Partially Fixed. Missing/duplicate required gates, skipped
critical gates, or flagged persona consensus produce Inconclusive rather than
an invented score. Host consensus needs a two-persona majority; abstentions do
not establish agreement. Fixed maps to `validated`, partial/not fixed to
`failed`, and inconclusive to `open` for future review.

| Exit | Meaning | Next action |
| --- | --- | --- |
| `0` | No execution failure or aggregate shortfall; may include unresolved cases | Inspect every case |
| `1` | Session or pre-validation failure | Repair and rerun |
| `2` | Configuration/model selection refusal | Correct configuration |
| `3` | No validated case and at least one failed verdict | Review failed fixes |

## Exploit Verification: Add Live API Evidence

EV adds HTTP-observable evidence to eligible findings against a disposable local
deployment. This distinguishes model-only judgments from cases with live
reproductions while retaining SAST findings that cannot map to an endpoint.

> **Beta, API-only, single-repository, loopback-only.** Run EV only against an
> authorized, disposable local target, because it sends live attack traffic,
> including state-changing requests. `EV_API_COLLECTION` arms it, including a
> stale value in a `.env` that the CLI loads, and `--resume` re-arms a run that
> had it. Before any finding is selected, the reachability pass sends one
> request per collection path, using the path's declared method and example
> body. POST is always permitted; shipped profiles also permit PUT/PATCH, and
> DELETE also needs `safe_mode: false`. Safe mode does not guarantee
> non-mutation. To send no traffic, remove `EV_API_COLLECTION` from the shell
> and `.env`, and start a fresh run without `--resume`. See
> [security.md](security.md) for the full traffic model.

> **Replay is also live traffic:** a checkpoint can preserve EV enablement on
> resume. Standalone replay can generate new probes and spend judge tokens; it
> does not honor S6 rate/concurrency limiters or a strictly lowered request cap.
> Keep callback listeners on loopback and protect stored request payloads.

Provide a Postman v2, OpenAPI 3.0, or Swagger 2.0 collection matching the target.
For example, save this outside the checkout and implement the route in the app:

```yaml
openapi: 3.0.3
info: {title: Local Test API, version: "1"}
paths:
  /items:
    get:
      parameters:
        - name: q
          in: query
          schema: {type: string}
          example: sample
      responses:
        "200": {description: OK}
```

```sh
export EV_API_COLLECTION=/absolute/path/to/collection.yaml
export EV_TARGET_URL=http://127.0.0.1:5000

# Parse the collection and send one live request per path, before S0.
# No model spend, but EV model-role credentials must be set.
vvaharness scan --repo "$TARGET" --config "$PROFILE" --stop-after ev

# Discovery plus S6 live verification; excludes S10/S11.
vvaharness scan --repo "$TARGET" --config "$PROFILE" --stop-after s9

# After redeploying a fix, reuse stored confirmed probes.
vvaharness ev-replay --repo "$TARGET" --config "$PROFILE"
```

Target auth is separate from model credentials: bearer/cookie (`EV_AUTH_TOKEN`),
basic (`EV_AUTH_USERNAME`, `EV_AUTH_PASSWORD`), API key (`EV_AUTH_API_KEY`),
login/OAuth, and mTLS. Keep values in a secret store; use `EV_TARGET_CA_CERT`
for a private CA. EV-armed `full` also needs `OPENAI_API_KEY` for its judge.

Unless the collection declares a supported auth scheme, explicitly select
`EV_AUTH_STRATEGY`, such as `bearer`, alongside `EV_AUTH_TOKEN`. Cookie auth
needs a complete cookie value or `EV_AUTH_COOKIE_NAME`; API-key auth must match
the API's expected name and location. Credential variables alone do not select
an authentication strategy. An OpenAPI `oauth2` scheme selects `bearer`; set
`EV_AUTH_STRATEGY=oauth2_client_credentials` for the client-credentials flow.

`classify` and `judge` are required and support all four routes. `mapper` also
supports all four routes and falls back to `classify` when omitted. The adaptive
`attacker` supports SDK, OpenAI, and DeepAgents, not CLI; omit it to keep
deterministic probes and judging without an adaptive loop.

EV senders enforce loopback destinations, ignore ambient proxies, and never
follow redirects. Budgets/concurrency limit work, but authentication/probe
traffic is separate and shipped profiles have no rate limit. Tune for the
target's capacity. Resume can reuse a checkpointed collection; unset collection
variables and avoid resuming an EV-armed run when live traffic is not intended.

EV outcomes/repro detail appear in Markdown and findings JSON; SARIF output
does not include EV fields. Replay needs stored confirmed probes for the same
repo and current target auth, not a new collection. `NOT PROVEN FIXED` is
inconclusive; replay exit zero is not a blanket pass.

Replay does not infer auth from a collection or acquire/refresh login/OAuth
tokens. Set `EV_AUTH_STRATEGY` explicitly and supply fresh credentials with
equivalent privileges; strategy-name equality does not prove unchanged identity.
Replay can make billable judge calls and, by default (`ev_replay_variants`),
generate fresh same-subtype probes. `REMEDIATED` needs an affirmative judge
ruling, not merely disappearance of a tell. `enabled: false` is not a standalone
replay kill switch. Replay may raise its request cap to fit stored specifications,
so lowering the configured cap does not establish a strict replay ceiling.

### EV Settings and Troubleshooting

Configure traffic controls in `step6_exploit_verification`, separately from the
`EV_*` destination/authentication environment variables. Start with small limits
on a disposable target to avoid unintended mutation or resource exhaustion.

| Setting | Shipped `default` / `semgrep` | Other shipped profiles | Purpose |
| --- | --- | --- | --- |
| `enabled` | `auto` | `auto` | Arm when a collection is supplied |
| `max_requests_per_finding` | 200 | 300 | Bound HTTP work per finding |
| `max_payloads_per_finding` | 25 | 50 | Bound deterministic payload generation |
| `timeout_s` | 15 | 15 | Bound each request |
| `parallel` | 5 | 5 | Finding workers |
| `max_concurrency_target` / `max_concurrency_endpoint` | 8 / 4 | 8 / 4 | Bound concurrent load |
| `rate_limit_rps` | 0 | 0 | Zero means no rate limit; configure a positive value for throttling |
| `safe_mode` / `allow_state_changing_methods` | true / true | true / true | Safe mode skips payloads marked destructive; DELETE needs state-changing methods enabled and safe mode disabled |
| `store_probes` | false | false | Opt in to attempted-probe transcripts; confirmed replay bundles persist separately |
| `ev_replay_variants` | true | true | Replay sends fresh same-subtype probes when a stored tell stops firing; set `false` to replay stored probes only |
| `ev_overrides_static` | false | false | Keep static and live verdicts additive |
| `on_unreachable` | `drop` | `drop` | Policy for collection paths that return 404. An unset `EV_TARGET_URL` or a target with no reachable path stops the scan with exit `2` under every policy |
| `on_auth_failure` | `degrade` | `degrade` | Authz/IDOR candidates lose live verification when auth degrades |
| `auth_expiry_skew_s` / `max_reauth` | 60 / 3 | 60 / 3 | Refresh lead time and auth-recovery limit |

`enabled: true` requires collection input (resume can supply a checkpoint);
`auto` arms when a collection is available. Failure-policy alternatives include
`warn` and `abort`; inspect whether the target or individual routes failed.

| Target auth strategy | Environment inputs |
| --- | --- |
| `bearer` | `EV_AUTH_TOKEN`; optional `EV_AUTH_BEARER_PREFIX` (default `Bearer`; an empty value sends the raw token) |
| `session_cookie` | `EV_AUTH_TOKEN`, optionally `EV_AUTH_COOKIE_NAME` |
| `bearer` or `session_cookie` with a login flow | `EV_AUTH_LOGIN_URL`, `EV_AUTH_USERNAME`, `EV_AUTH_PASSWORD`, and no `EV_AUTH_TOKEN`; optional `EV_AUTH_LOGIN_METHOD`, `EV_AUTH_LOGIN_CONTENT_TYPE`, `EV_AUTH_LOGIN_USER_FIELD`, `EV_AUTH_LOGIN_PASS_FIELD`, `EV_AUTH_LOGIN_TOKEN_PATH`, `EV_AUTH_LOGIN_EXTRA` |
| `basic` | `EV_AUTH_USERNAME`, `EV_AUTH_PASSWORD` |
| `api_key_header` | `EV_AUTH_API_KEY`; optional `EV_AUTH_HEADER_NAME` (default `X-API-Key`) and `EV_AUTH_API_KEY_LOCATION` (`header` default, `query`, or `cookie`) |
| `oauth2_client_credentials` | `EV_AUTH_TOKEN_URL`, `EV_AUTH_CLIENT_ID`; optional `EV_AUTH_CLIENT_SECRET`, `EV_AUTH_SCOPE`, and `EV_AUTH_OAUTH_CLIENT_AUTH` (`basic` default or `body`) |

Target TLS uses `EV_TARGET_VERIFY_SSL` / `EV_TARGET_CA_CERT`; mTLS uses
`EV_TARGET_CLIENT_CERT`, optional `EV_TARGET_CLIENT_KEY` and
`EV_TARGET_CLIENT_KEY_PASSPHRASE`. Keep secrets outside the repository.

Out-of-band checks can start an inbound callback listener with `oob: auto`,
normally on loopback port 9090. `EV_OOB_URL`, `EV_OOB_BIND`, and `EV_OOB_PORT`
configure it; widening its bind creates an inbound surface even though outbound
EV remains loopback-only. Keep the listener on loopback or set `oob: off` when
callbacks are unnecessary.

Authentication, reachability, and OOB traffic are separate from finding budgets.
A request rejected for an expired credential is retried once without using a
budget slot, so live requests can exceed `max_requests_per_finding` by those
retries. `max_reauth` caps credential re-mints per run, and reported request
counts include every retry. Replay runs
sequentially without S6's concurrency/rate limiters. Response evidence and
replay bundles can be sensitive; injected authentication is reapplied at replay,
while stored request payloads remain reproducible rather than fully redacted.

| Symptom | Action |
| --- | --- |
| Target is unreachable; the scan stops with exit `2` before discovery | Start the authorized app and check the collection/port, or remove `EV_API_COLLECTION` for SAST-only use; use `--stop-after ev` before the full scan |
| Host fails loopback checks | Set `EV_TARGET_URL` to `localhost` or a loopback IP such as `127.0.0.1`; `localhost` must resolve only to loopback addresses |
| Target auth fails | Check `EV_AUTH_STRATEGY` and the matching credentials; provider auth is separate |
| Scan stops with exit `2`: collection set but `enabled: false` | Remove `EV_API_COLLECTION` from the shell and `.env` for SAST-only use, or use a profile with `enabled: auto` |
| Finding has no matching HTTP endpoint | Retain SAST evidence; do not treat lack of EV confirmation as safety |
| Replay says `NOT PROVEN FIXED` | Investigate target state/auth and review manually; it is not proof of remediation |

## Architecture, Integrations, and Outputs

The orchestrator owns stage ordering, checkpoints, and artifacts. Per-role
configuration selects transport; deterministic scope/evidence checks constrain
source and tool access. Discovery and post-scan phases have different runtimes,
so verify authentication and controls per phase.

### Integrations

| Integration | Outcome | Example or decision |
| --- | --- | --- |
| SARIF 2.1.0 | Import typed findings into a compatible code-scanning service | Consume `security-scan/*_report.sarif` under the service's access policy |
| Python automation | Embed scans in existing workflows | Use `vvaharness.sdk.scan(ScanOptions(...))` above |
| Semgrep | Add configured deterministic rule evidence | Use the shipped `semgrep` profile with `--stop-after s9`; install Semgrep on PATH. Registry rules need network access; use trusted local rules for offline runs and inspect coverage |
| API collections | Map static findings to local endpoints | Set `EV_API_COLLECTION` and `EV_TARGET_URL` above |
| CVE/design-control/context inputs | Give reviewers application context | Configure operator-owned `inject` inputs; use `--application-id example-app` |
| Optional report ingestion | Publish reports to an approved review workflow | Leave ingest URL/token unset until destination and TLS/proxy policy are trusted |

Report ingestion is not the loopback-only EV client. Destination/transport
approval remains an operational requirement; do not assume EV's egress controls
protect report uploads.

| Location | Contents | Handling |
| --- | --- | --- |
| `<target>/security-scan/` | Typed findings JSON, timestamped Markdown/SARIF, errors JSONL when logged, optional replay reports | Review coverage/errors; protect source-derived evidence |
| `<target>/security-remediation/` | Case DTOs, triage evidence, summaries, diffs when produced, enriched report copies | Review patches and case verdicts before merging |
| `~/.vvaharness/state/` or `VVAHARNESS_STATE_DIR` | SQLite checkpoints, graph snapshots, EV replay state | Keep private; prune with `gc` |
| Invocation working directory | CLI `run_manifest_*.json` with config/models/timing | Preserve reproducibility; Python SDK wrapper does not write it |
| `<target>/.vvaharness/skills/` | Temporary packaged analysis guidance | The scan removes its own copy on return, failure, or interruption; forced termination can leave it. If the directory already exists, the scan runs without skills: remove or rename it ([SKILLS.md](SKILLS.md#how-a-skill-reaches-a-session)) |

Persistence redacts recognized secret/PII shapes, not every sensitive value.
Replay bundles retain request payloads. Protect reports, logs, transcripts, and
state with the same access controls as source.

## Operating Limits

| Limit or risk | Action |
| --- | --- |
| Model-generated findings/fixes can be wrong | Triage evidence, review diffs, run independent tests |
| Threat-driven coverage is incomplete | Inspect unreviewed-file/failed-unit diagnostics; no findings does not prove safety |
| No global spend cap; loops vary by route | Preview scope, use smaller targets, set phase-appropriate limits |
| CLI flags/tool scopes are not a host sandbox | Use trusted targets or a disposable environment; review readiness warnings |
| Shipped profiles disable discovery shell execution; validation does not build/test | Enabling DeepAgents `step2.bash` or `step4.bash` permits shell execution without an OS sandbox. Use a disposable environment; EV needs an already-running target |
| HTTP 401 or environment-wide proxy failures | Repair the credential or network path, run `doctor`, then rerun without `--resume`. A resume re-runs S4 after a halted unit, but it can keep S6 `VERIFY_ERROR` results from the failed run |
| S8 may fall back to deterministic reporting | Read diagnostics; a report does not prove every enrichment call succeeded |
| Profiles/overlays change defaults | Use explicit trusted config; inspect stage enablement |
| Bundled Java runtime/native wheels | Check platform support and third-party terms before distribution |

## References

Use these detailed references for their specific settings and procedures:

- [Architecture](architecture.md): component relationships and stage ownership.
- [User Guide](USER_GUIDE.md#5-configuration): config selection, transports, and common profile tuning.
- [Python SDK](../vvaharness/sdk/README.md): public API and extension patterns.
- [Outputs](architecture.md#out) and [security guidance](security.md): formats and trust boundaries.