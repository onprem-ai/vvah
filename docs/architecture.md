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

# vvaharness architecture

This page explains how vvaharness 1.7.0 turns a source repository into a ranked list of findings, and what each output file promises: the stage contracts, the rules that keep or drop a finding, the output formats, the diagnostic counters and the exit codes. It is for architects and integrators who consume the output, and for contributors who change a stage. To install vvaharness and run a scan, read the [User Guide](USER_GUIDE.md).

> [!NOTE]
> The verifier (S6) is a model. A verdict is a judgment, not proof. Confirm each finding yourself before you act on it.

| You want to | Read |
|---|---|
| Act on a report | [Markdown report](#markdown-report), [How a finding is kept or dropped](#how-a-finding-is-kept-or-dropped) |
| Gate CI on a scan | [Exit codes](#exit-codes), [SARIF 2.1.0 mapping](#sarif-210-mapping), [Diagnostics and counters](#diagnostics-and-counters) |
| Judge what a scan did not cover | [Diagnostics and counters](#diagnostics-and-counters), [Limitations](limitations.md#detection-and-coverage) |
| Change a stage | [How a stage runs](#how-a-stage-runs), [Stage contracts](#stage-contracts), [Codemap](#codemap) |
| See the whole system | [System overview](#system-overview), [Stages at a glance](#stages-at-a-glance) |
| Feed context into a scan | [Context inputs](#context-inputs), [MITRE CWE and CAPEC reference data](#mitre-cwe-and-capec-reference-data) |
| Judge what a scan needs | [What a scan needs](#what-a-scan-needs) |
| Understand a diff scan | [Diff scan](#diff-scan), [Scan only what changed](features.md#scan-only-what-changed) |

## System overview

A scan starts at the `vvaharness` command line or the Python SDK. The orchestrator reads the target repository, the config and any optional context files, saves checkpoints in the state store and writes the outputs. The pipeline does the work: its stages query a code graph that the scan builds once, and call the model endpoint through the model routes. The model endpoint is the one part that runs off your host, unless you set up report upload or tracing.

<p align="center">
<img src="images/system-architecture.svg" alt="The orchestrator runs the pipeline, which queries the code graph and calls the model endpoint off the host through the model routes." width="820">
</p>

Related: [Data sent to the model provider](security.md#data-sent-to-the-model-provider) and the [Docker sandbox](SBX.md).

## Stages at a glance

| Phase | Stages | What you get |
|---|---|---|
| Prepare | Pre-scan steps, `S0`, `S1` | Checked inputs, a code graph and an inventory of files, entry points and sinks. |
| Model the threats | `S2`, `S3` | A threat model and a plan of investigation units. |
| Find | `S4`, `S5` | Findings with code evidence, each anchored to its statement. |
| Verify | `S6`, `S7`, optional `EV` | A verdict on each finding and one survivor per duplicated place. `EV` adds live evidence. |
| Rank and report | `S8`, `S9` | Ranked findings and chains in `findings.json`, the Markdown report and SARIF. |
| Fix (opt-in) | `S10`, `S11` | Proposed or applied fixes, and an independent decision on each. |

## Key concepts

| Term | Meaning |
|---|---|
| Scan, checkpoint | A scan is one `vvaharness scan` invocation over one repository. Each stage saves its typed output as a checkpoint in the state store, in the state directory (`VVAHARNESS_STATE_DIR`, default `~/.vvaharness/state`). `--resume` reads the checkpoints that the new scan lacks from the scan it resumes. |
| Role, route | A role is a named model slot, for example `models.deepdive`. A route is the transport that a role uses: `cli`, `sdk`, `openai` or `deepagents` ([models](models.md#roles-and-their-default-route)). |
| Site | A place that the security rules mark: an input (source), a dangerous call or missing control (sink), or an entry point. |
| Threat, unit | S2 writes threats. S3 turns each threat that cites real files into an investigation unit, the work item of one S4 session. A sweep unit covers sites that no threat owns. |
| Finding, verdict | A finding is one weakness with code evidence. S6 gives it the verdict `TRUE_POSITIVE` or `FALSE_POSITIVE` and a confidence from 0 to 10. A finding that leaves the funnel stays in the report as a dropped finding, with its reason. |
| Case ID, content ID | The case ID (`vvaf1_` plus 32 hex characters, minted after S8) joins `findings.json`, SARIF and `finding_case.json`. The content ID (`vvac1_` plus 32 hex characters) names a finding's statement, so it usually survives edits elsewhere in the file. It is empty when the line cannot be read. Without a code graph its function part is empty, so it differs from the id a scan with a graph gives, and a rename or an edit of the statement changes it. |

## What a scan needs

### Runtime dependencies

| Need | Used by | Note |
|---|---|---|
| The embedded JVM in the `arcadedb-embedded` wheel | The code graph | A platform without the wheel cannot build a graph, and there is no source build. A failed build stops the scan with exit `1`. |
| The `claude` CLI | Roles on `via: cli`, and S11 on `via: cli` or `via: sdk` | `vvaharness doctor` reports a missing CLI. |
| Docker and the `sandbox` extra | The opt-in `sandbox:` profile block | See [Requirements](SBX.md#requirements). |
| The MITRE CWE and CAPEC reference database | Several stages | `vvaharness setup` builds it: [MITRE CWE and CAPEC reference data](#mitre-cwe-and-capec-reference-data). |

Install and readiness: [Install and check readiness](USER_GUIDE.md#1-install-and-check-readiness). The target is untrusted input: [Protections against a hostile target](security.md#protections-against-a-hostile-target).

### MITRE CWE and CAPEC reference data

The scan uses MITRE's CWE and CAPEC catalogs as a read-only lookup. They tell the stages how weaknesses relate, so a CWE that no rule names still gets a category, a skill and a chain role. `vvaharness setup` downloads MITRE's pinned releases (CWE 4.20 and CAPEC 3.9 in this release) once and builds a local SQLite file, by default `~/.vvaharness/reference/mitre.db`. A scan only reads it. For `--refresh-mitre`, the offline variables and the path variable, read [Check readiness with `setup` and `doctor`](USER_GUIDE.md#check-readiness-with-setup-and-doctor).

| Reader | What it takes from the data | Sent to the model |
|---|---|---|
| Site categories (S2, S3, S4, S6, S8) | The category of a CWE that no rule covers, from its nearest ancestor that has one, then its pillar. S3 also uses parent and child links to decide which threat owns a site. | The category question only |
| Skills (S4) | The skill of the nearest ancestor when no skill names the CWE itself | The skill text only |
| S4 tool `CweGuidance` (`step4.cwe_tools`, on by default) | MITRE's description, mitigations, related weaknesses and attack patterns | Yes, when the model asks |
| S6 | The CAPEC attack pattern that MITRE relates to the finding's CWE, only when a declared design control covers the file | The pattern name and its preconditions |
| S8 chain rules | The capability classes of a weakness, and whether MITRE says one weakness can precede another | No |
| Run manifest, `doctor` | The catalog versions (`reference_data`). `doctor` warns when the file is missing or trails the pinned release | No |

Report and SARIF CWE names come from a table bundled with the package, not from the file. Without the file, `doctor` warns, and a scan logs one warning and runs without this guidance: a CWE that no rule covers falls back to `other-weakness`, skills match the exact CWE only, `CweGuidance` finds nothing, and S6 and S8 lose the CAPEC and precedence input. Finding identity does not change.

### Target repository

vvaharness reads the folder that you pass with `--repo` and nothing above it. A subfolder scans only that subtree. Every later stage shares one inventory, so these rules apply once, at the walk.

- **File walk.** One deterministic walk applies the built-in exclusions plus `step1.exclude_dirs`, `exclude_exts` and `exclude_globs`, and skips a file over `step1.max_file_kb`. In a git repository the candidates are the files that git tracks or would add, so every git ignore source applies. Where git is missing or cannot list a folder, the scan walks that folder from disk with a notice, and `.gitignore` rules do not apply there.
- **Symlinks.** A symlink that resolves outside the repository is always dropped, so a planted link cannot disclose a host file.
- **Output folders.** `security-scan/` and `security-remediation/` must be real folders inside the repository. A symlinked `security-scan/` refuses the scan with exit `1`. A refused `security-remediation/` disables S10 with `[s10] DISABLED` and the scan continues.
- **Empty scope.** S1 refuses a scan with no file left in scope (exit `2`), after the credential preflight has made its live calls.

## <a id="stages-data-flow"></a>How a scan starts

A scan checks its inputs, tests the models and builds the code graph before S1. Each step can refuse the scan before the next one spends tokens.

| Step | What runs | When it fails |
|---|---|---|
| 1. Config check | Picks the config, applies the trust rules and the overlay. | Exit `2` |
| 2. Semgrep report check | Turns a `--semgrep-report` file into findings that replace S2 to S4. | Exit `2` |
| 3. EV readiness gate | Parses the API collection offline. Runs only when `EV_API_COLLECTION` is set, and not in a batch. | Exit `2` |
| 4. Credential preflight | Tests each model role that the run can reach with a short live call. `--skip-preflight`, `--stop-after clone` and `--stop-after ev` skip it. | Exit `1` |
| 5. Scan opens | Records the scan, picks the output folder and refuses a symlinked `security-scan/`. | Exit `1` |
| 6. EV probe | Sends live requests to the local target to check each path. Runs only with EV. `--stop-after ev` ends here. | Exit `2` |
| 7. Code graph build | Indexes the files that `step1` keeps. | Exit `1` |
| 8. Auto-exclusion survey | Writes a `step1` overlay with one model call. Runs only with `--auto-step1` or `step1.auto_exclude: true`, unless `--no-auto-step1` or `--step1-config` is given. | The scan goes on without an overlay |
| 9. S0 and S1 | Loads the [context inputs](#context-inputs), reads sites from the graph, then builds the context package. | Exit `2` on an empty scope |

<p align="center">
<img src="images/pre-scan-sequence.svg" alt="Seven of nine steps before S1 (not the Semgrep report check or scan opens): two call a model; --stop-after ev stops after the EV probe." width="820">
</p>

Only steps 4 and 8 call a model. The diagram leaves out steps 2 and 5.

> [!WARNING]
> The EV probe sends live requests to the target before any stage runs. A stale `EV_API_COLLECTION` in `.env` arms it, and `--resume` re-arms a run that had it. See [Arm and disarm exploit verification](features.md#arm-and-disarm-exploit-verification).

`--stop-after ev` ends the scan after step 6, before the code graph build and S0. It makes no model call. It exits `0` when the gate and the probe pass, and `2` when `EV_API_COLLECTION` is unset (without `--resume`), the gate refuses the collection, or no endpoint answers.

Other flags change which stages run. `--stop-after` takes `clone` (batch only), `ev` or `s0` to `s11`. `--resume` reuses checkpoints. `--remediate` turns S10 on for this scan. All flags: [Scan flags](USER_GUIDE.md#scan-flags).

## Stage internals

### How a stage runs

Every model stage has the same three-part shape, so one set of guardrails covers all.

1. **Deterministic preparation.** Plain code selects and packs the input: units, batches, windows and evidence blocks.
2. **One agentic session per unit, batch or window.** The session gets read-only file tools, the stage's graph tools and per-session budgets (`max_turns`, `max_model_calls` on `deepagents` only, `graph_tool_budget`). Tool confinement: [Execution boundary](security.md#execution-boundary).
3. **Structured output, then deterministic gates.** The session returns a typed object; a reply that fails the schema gets a re-ask or a JSON repair. Plain code then checks paths, lines, CWEs, duplicates and citations before the result moves on.

**Evidence gate.** A gate holds a final answer until a graph tool ran on the target code. `step2.require_graph` and `step4.require_graph` are on, and `step6_verify.require_graph` and `step8.require_graph` are off. With `step4.planning` on, `step4.evidence_gate` also requires a finished plan. The gate stands down on a degenerate graph (see [Code graph](#code-graph)). After a fixed number of refusals it relents, and a counter records the shortfall ([Diagnostics and counters](#diagnostics-and-counters)). S2 can also hold its threat model until it has seen every file or every sink (`step2.file_coverage`, `step2.sink_coverage`, both off by default): [Turn on extra coverage](USER_GUIDE.md#turn-on-extra-coverage).

**Sub-agents.** S2, S4 and S6 do not delegate. S10 can hand an edit to one `fixer` sub-agent. S11 has no orchestrator model and no sub-agents: the host runs `security-architect` and `penetration-tester` as two read-only sessions, and `cross-repo-analyzer` as a third only when those two do not agree on every gate.

### Stage contracts

Typed contracts catch a wrong field where it is written, not stages later as wrong output. Every stage hands the next one a typed model, not a raw dict.

| Stage | Reads | Writes | Model call (role) |
|---|---|---|---|
| S0 | Code graph | `SeedPackage`: entry points, sinks, languages, file inventory | No |
| S1 | `SeedPackage`, CVE and control inputs | `ContextPackage` | No |
| S2 | `ContextPackage` | `ThreatModel` | Agentic session (`threatmodel`) |
| S3 | `ContextPackage` with its threat model | `TaskManifest` of `InvestigationUnit` | No |
| S4 | Units | `Finding` list, one outcome per unit, `DroppedFinding` rows | Agentic sessions (`deepdive`) |
| S5 | `Finding` list | Anchored `Finding` list, `DroppedFinding` rows | No |
| S6 | `Finding` list | Verified `Finding` list, `DroppedFinding` rows | Agentic sessions (`verify`) |
| S7 | Verified findings | Canonical findings, `DUPLICATE` rows | No |
| S8 | Canonical findings | `FinalReport` | Read-only chain review (`chain`, else `verify`) |
| S9 | `FinalReport` | The SARIF file | No |
| S10 (opt-in: `--remediate` or `step_remediate.enabled`) | `FinalReport` | `FindingCase` files under `security-remediation/` | Agentic session per finding (`remediate`) |
| S11 (opt-in: `step_validate.enabled`) | `FindingCase` files | `Verdict` per case | Read-only persona sessions (`validate`) |
| EV (needs `EV_API_COLLECTION`) | Findings, API collection | `ev_*` fields on findings | Four roles `exploit_verification.*` |

S0 to S9 have no enable switch: they run up to the `--stop-after` stage. With `--semgrep-report`, the report's findings replace S2, S3 and S4 output, and S5 onward runs as usual. S8 writes the `FinalReport`, then the scan writes `findings.json` and the Markdown report. S9 writes the SARIF file, so `--stop-after s8` writes none.

> [!WARNING]
> In-scan S10 runs in fix mode and edits the target's source. The shipped profiles disable S10 and S11. For detection only, use `--stop-after s9`, which skips both on any profile. See [Remediate: propose or apply fixes](features.md#remediate-propose-or-apply-fixes).

Each checkpoint is validated against its stage's type on load: a value that fails validation is discarded with a warning and the stage runs again, so a corrupt checkpoint, or one in another release's shape, cannot reach a later stage. One `FinalReport` renders `findings.json` (`schema_version` `"2.0"`), the Markdown report and the SARIF file with no model call, so the three cannot disagree. `remediate` reads `findings.json`, and a corrupt file stops it instead of falling back to the Markdown report, because a fallback parse could fix a different set of findings than the scan reported. Import every type from `vvaharness.models`.

### Context inputs

Optional inputs give the scan facts that the code cannot find. Each loads once per scan, after the code graph build and before S0. A missing or malformed file is handled per input ([State of the file](USER_GUIDE.md#where-the-files-live)). Formats, keys and effects: [Add context: CMDB, design controls and known CVEs](USER_GUIDE.md#add-context-cmdb-design-controls-and-known-cves). The MITRE catalogs are a further input that `setup` supplies ([above](#mitre-cwe-and-capec-reference-data)).

| Input | Turned on by | Read by |
|---|---|---|
| Known CVEs | `inject.cve_file` | S1, S2, S3, S4, S8 |
| Design controls | `inject.controls_file` | S1, S2, S4, S6, S8 |
| Application inventory (CMDB) | `inject.cmdb_file` and `--application-id` | S2, S4, enrichment after S7, S9 (SARIF run properties) |

### Stage failure modes

A scan that analyzed nothing must not look clean: S1 refuses an empty scope (exit `2`). S2 that stays hollow after its one retry exits `1` with no report. Any other error in S2, S4 or S6, and a failed S8 chain builder (which ships the deterministic, severity-sorted report), lets the scan continue with a degraded report and exit `1`. An authentication or proxy failure in S4 stops the remaining units. A failed S9 SARIF write exits `1`, with `findings.json` and the Markdown report already on disk.

### Timeouts and retries

Clocks keep one slow call from stalling a scan, and retries keep one flaky call from losing a unit. A call that exceeds its clock raises `VVAH-E008` and counts in `llm_call_timeouts` ([Named errors](errors.md#named-errors)). Every stage clock must be a whole number of seconds above 0: a config that sets one to `0`, a negative number or text is refused at load, and `null` keeps the default. A clock cannot be turned off, so a session that hangs still ends. `xhigh` and `max` effort lengthen a call's clock.

| Clock | Default | On expiry |
|---|---|---|
| S2, S4 and S8 session or window: `step2.deadline`, `step4.deadline`, `step8.deadline`. S6 batch: `step6_verify.batch_deadline`. Each has `resume_timeout` and `replay_timeout`. | 1800 s | The stage resumes the live session once for a final answer, else replays the transcript with no tools. A replayed `TRUE_POSITIVE` reason starts with `[replayed]`. |
| One S2 model call: `step2.timeout` | 2400 s | `VVAH-E008`. Keep it above `step2.deadline`. |
| S6 batch ceiling: `step6_verify.batch_wall_clock_ceiling` | 2400 s | The batch is split, or its findings drop as `VERIFY_ERROR`. |
| S10 and S11 session | 3600 s, fixed in code | `VVAH-E008`. |
| Batch `git clone`; one EV request (`step6_exploit_verification.timeout_s`) | 600 s; 15 s | The repository row is `FAILED` and the batch goes on; the request returns an error result. |

`step2.size_scale` grows the S2 call cap, deadline, call timeout and `max_turns` with the file count, up to 5 times.

Retries are bounded. An authentication failure gets a few quick retries, then halts the scan (`VVAH-E001`). A proxy or TLS fault halts it at once (`VVAH-E002`), because no retry can clear a configuration fault. A reply cut off by the output budget is resent once at a doubled budget, then the unit fails (`VVAH-E005`). A rejected structured reply gets one re-ask or re-dispatch, then the unit fails.

### Code graph

The code graph lets a session answer "who calls this?" and "what does this reach?" from structure, not from a guess over a snippet. Building it makes no model call and runs no target code.

- **Build.** The scan builds the graph on every run, before the auto-exclusion survey and S0, from the files that the `step1` exclusions keep. It lives in the state directory, is deleted on exit and is never checkpointed, so `--resume` rebuilds it. An auto-exclusion overlay narrows only S0 and S1 afterward.
- **Coverage.** The graph extracts symbols for 17 language labels: Go, Python, JavaScript, TypeScript, TSX, Java, Kotlin, C#, Scala, C, C++, Rust, Ruby, PHP, Swift, Dart and Solidity. Other file types get a file node only.
- **Tools.** S2, S4 and S6 can call `TraceReach`, `InspectCode`, `TraceImpact`, `FindSinks` and `FindSources`. The S8 chain review can call `InspectCode` and `TraceImpact`. Each tool also returns the security facts that the rules store in the graph. S2, S4 and S6 also get `ReadFiles`, which is not graph evidence: it satisfies no evidence gate and spends no graph tool budget.
- **Lookups.** A miss returns the names that the graph does hold. A bad argument, a tool crash or a query over its bounds returns an error object, and the session continues. Calls count as `graph_tool_result_hit`, `graph_tool_result_empty` or `graph_tool_result_error`.

A degenerate graph has no edges, very few nodes, or an unreadable security index. Then no prompt names a graph tool, graph-evidence requirements stand down with one warning per stage, and the scan continues. Each tool then answers `security index unavailable` (counted as `graph_tool_index_unavailable`), so a model does not read an empty result as evidence about the code.

> [!NOTE]
> A failed code-graph build stops the scan with exit `1` before any stage call except the credential preflight. Run `vvaharness doctor`, fix what it names, then run the scan again. The engine: [Context Graph SDK guide](graph-sdk/README.md).

### Diff scan

A diff scan narrows what S4 investigates, not what the scan knows. S0 to S3 still see the whole repository, so the threat model and the units come from all of it. The diff-scan code makes no model call: git, the code graph and plain code decide the scope and classify each finding.

| Step | When | What happens |
|---|---|---|
| Plan, first part | Before the code-graph build and S0 | Reads the change set from git or from `--diff-file`, loads the baseline `findings.json`, and matches the changed, deleted and renamed files against the policy globs. |
| Plan, second part | After S0, when the code graph and the walked file inventory exist | Compares the changed files with the walked inventory (`diff_scan.max_changed_ratio`), then widens the changed set over the code graph by `diff_scan.closure_depth` hops. The changed set and this closure are the scope. |
| Unit filter | Between S3 and S4 | Keeps a unit when one of its files, sinks or entry points is in scope. A skipped unit is recorded as `out_of_diff_scope` and is not investigated. |
| Reconcile | Before the reports are written | Links each finding to the baseline by three tiers in code (`exact`, `content`, `relabel`), sets its state (`new`, `existing`, `regressed`, `resolved`), and carries forward each unmatched baseline finding with a reason. |

- **The fallback is fail-closed.** Any condition that makes the scope unreliable turns the run into a full scan with one `force_full_reason`; with `threshold_action: fail`, a too-large change exits `2` instead. A closure query that fails, hits a limit or still times out after a retry counts as truncated. A full-scan plan is a recorded outcome, not an error.
- **The matcher prefers a new finding to a hidden one.** A borderline match or a tie stays `new`.
- **The base never skips history.** The effective base is the older of `--diff-base` and the baseline's own commit, so a change made between the two is still in scope.
- **Line regions come from the diff's hunk headers.** They decide whether a baseline finding's own lines changed.
- **The plan is checkpointed.** A `--resume` with the same diff inputs runs the same scope and does not compute a new one.
- **Coverage accounting is checked.** Every walked file is either in scope or out of scope, and every S3 unit has exactly one outcome. A mismatch stops the scan before `findings.json` is written.

Flags, the fallback conditions and the classification rules: [Scan only what changed](features.md#scan-only-what-changed). The code is in `vvaharness/diffscan/`.

### Site categories

Every site that the security rules find belongs to a category. A site is not always a dangerous call, so each category asks its own question, and that question decides the site. A missing control is never refuted for lacking a taint path.

| Category | Question | Report at |
|---|---|---|
| `source` | What can untrusted input reach? | Not a finding |
| `injection-sink` | Does untrusted input reach it without a working defence? | The sink line |
| `missing-control` | Is the control truly absent on this route? | The handler or route line |
| `insecure-setting` | Is the setting effective in the deployed configuration? | The setting line |
| `secret` | Is it a real credential, and what does it unlock? | The literal |
| `weak-crypto` | Is it used for a security purpose? | The call |
| `data-exposure` | Does sensitive internal data reach the caller, a log or the page? | The output line |

The rule families: [Sink families](../vvaharness/codegraph/security/rules/README.md#sink-families). A reported CWE that no rule covers takes the category of its nearest MITRE ancestor that has one, then of its pillar, else `other-weakness` ([MITRE data](#mitre-cwe-and-capec-reference-data)). Each sink carries its category from S0, S3 gives each unit one category through its threat's CWE, S4 groups a unit's sites by category with each question, and S6 judges each finding on its category's criterion.

### Skills and hard gates

Skills give S2 and S4 a specialist method per weakness family, so a session checks the evidence that an expert would demand before it reports. Which skill reaches which stage, and the catalog: [How a skill reaches a session](SKILLS.md#how-a-skill-reaches-a-session), [Skill catalog](SKILLS.md#skill-catalog). Most lenses state a **hard gate**, the conditions a finding must meet before a session reports it. Injection, for example, needs a sink that interprets its input, a source that an external actor can reach, and no defence between them. A hard gate is an instruction that the model applies, not a code check; the code gates that follow are the S5 coordinate checks, the S6 confidence floor and the S8 citation checks.

## How a finding is kept or dropped

A finding from this scan reaches the report only through the S6 step: a verdict from the verifier, or a live EV confirmation. Every finding that leaves earlier or later keeps a row with its reason, so you can see where findings went without reading logs. The Markdown report shows the rows under `## Dropped Findings`, and `findings.json` carries them in `dropped[]`.

<p align="center">
<img src="images/finding-lifecycle.svg" alt="Findings can be dropped at S4, S5, S6 or S7 with a named reason; injected findings join at S5; S8 and exploit verification drop nothing." width="820">
</p>

| Where | What happens | Drop reason |
|---|---|---|
| S4 | Findings that repeat one site in one unit merge into one. A unit keeps at most 50 findings, each first site before any repeat-site copy. | `DUPLICATE`, `EXCLUDED` |
| S5 | A finding whose file is not in the inventory, cannot be read, or has a line outside the file is dropped. A kept finding moves onto the statement it is about. Findings of one weakness at one anchor collapse. | `EXCLUDED`, `DUPLICATE` |
| S6 | The verifier gives each finding a verdict and a confidence. | `FALSE_POSITIVE`, `UNCONFIRMED`, `VERIFY_ERROR`, `GUARDRAIL_BLOCKED` |
| S7 | Findings of one place that S6 judged one control merge into one survivor. | `DUPLICATE` |
| S8 | Ranks findings and builds chains. It drops nothing. | None |

A `--semgrep-report` finding enters at S5, so the S4 reasons do not apply to it. S4 and S5 drops happen before verification, and only the "Removed in investigation" line counts S4 removals.

**S5 anchoring.** S5 moves each finding onto the statement it is about (the route of its entry point, the graph sink of its weakness family or the call that holds its line), else keeps the reported line. Two weakness families never collapse into one finding.

Each `DUPLICATE` row records the rule that merged it in `merge_rule`:

| `merge_rule` | Stage | Merged because |
|---|---|---|
| `investigation_same_site` | S4 | Same site key, CWE and line bucket in one investigation session. |
| `same_key` | S5 | Same site key, same weakness class. |
| `same_line` | S5 | Same line, same weakness. |
| `alias_tag` | S7 | An alias CWE of the same control at the same place, as S6 judged. |
| `same_control` | S7 | The same control at the same place, as S6 judged. |

### What S6 decides

S6 judges findings of one statement or route, then of one file, together. The verifier only judges what it receives and never adds findings.

| Verifier answer | Result |
|---|---|
| `TRUE_POSITIVE` at confidence 5 or higher | Verified, and moves to S7. |
| `FALSE_POSITIVE` at confidence 5 or higher | Dropped as `FALSE_POSITIVE`. |
| Any verdict below confidence 5, a verdict that is neither answer (read as `TRUE_POSITIVE` at confidence 0), or a refutation whose reason calls a module unimported when the file imports it | Dropped as `UNCONFIRMED`: neither confirmed nor refuted. |
| No verdict for a finding, or a failed, truncated or timed-out batch | Dropped as `VERIFY_ERROR`. |
| A content guardrail or a model refusal blocks a batch | Dropped as `GUARDRAIL_BLOCKED`, after the batch is split where the route allows. |

The confidence floor is fixed in code and is not a config key. A verified finding carries a CVSS 3.1 vector when the verifier gave one, else its severity comes from the detection label.

"Dropped", not "refuted": the dropped bucket holds FALSE_POSITIVE, UNCONFIRMED, VERIFY_ERROR and GUARDRAIL_BLOCKED outcomes alike. Only `FALSE_POSITIVE` means that the verifier read the code and judged the finding wrong. The other three leave the finding undetermined. Do not read them as clean. Scan Health counts them under `s6_undetermined` ([The hollow signal](#the-hollow-signal)). A scan also checks that every finding that entered S6 lands in exactly one of verified or dropped. An imbalance logs `LEDGER_IMBALANCE` and records a recovered error.

**Same-control merge (S6 and S7).** Two weaknesses at one place can be one missing or broken control. After the verdicts, the verifier names which of its confirmed findings at one statement or route are the same control (`same_control_as`), and the name never changes a verdict. S7 then merges them into one survivor. The survivor takes the CVSS fields and label of the most severe member, each removed CWE becomes a tag on it, and each removed finding becomes a `DUPLICATE` row that names it. A finding that exploit verification tested is never removed, and a short list of weakness pairs that are separate defects never merges. `step7_dedup.merge_same_control: false` turns the merge off.

### <a id="exploit-verification-beta"></a>Exploit verification in the S6 slot

> [!WARNING]
> Exploit verification (Beta, API only) sends live attack traffic to a loopback target, including `POST` requests that can create records. `PUT` and `PATCH` need an explicit opt-in. Arm it only against a disposable instance that you may attack. Pre-scan arming rules: [How a scan starts](#how-a-scan-starts). Trust model: [Exploit verification trust model](security.md#exploit-verification-trust-model).

Setting `EV_API_COLLECTION` arms it. In the S6 slot, EV classifies each finding, maps the live-testable ones to an endpoint in the collection, tests them and stamps `ev_*` fields on the finding. A finding that maps to no endpoint goes straight to the static verifier. EV does not run in a batch.

With the shipped `ev_overrides_static: false`, every finding still goes to the static verifier, and EV never removes a finding. A finding that EV confirmed and the static verifier dropped stays in the report with the static outcome next to the EV stamp, counted under "Kept without a true-positive verdict". With `ev_overrides_static: true`, a hard deterministic proof sets the verdict and skips the static verifier.

**How a live verdict is formed.** A judge model decides each tested finding from the recorded requests and responses. A deterministic check on the same exchange can back a confirmation or hold a result for review, but it does not replace the judge. Two callbacks are the exception, because only the claimed defect produces them: a blind SSRF callback, and a blind command-injection callback that carries the number its payload computed. With one of them, a confirmation stands when the judge saw the behavior but not its effect, and a refutation becomes `REQUIRES REVIEW`. Other blind callbacks are hints, and a time-based signal counts only when every repeated send is delayed. To read the labels, see [Read the result](features.md#read-the-result).

EV results are `ev_*` fields in `findings.json` and an Exploit Verification block in the Markdown report, never in SARIF. Usage, settings and `ev-replay`: [Exploit verification](features.md#exploit-verification-add-live-api-evidence).

### The hollow signal

A clean target and a broken threat model can both end with no findings. A scan is hollow when files were in scope, S2 returned no usable threat model, and no finding came out. The report then opens Scan Health with **Hollow scan**: run the scan again before you believe the empty result.

| How S2 ended | Exit code | Report |
|---|---|---|
| Empty after its one retry | `1` | None is written. |
| Empty, with `step2.empty_retry: false` or with a retry call that failed | `0` | Written, and marked hollow. |
| Failed with an error | `1` | Written, marked degraded, and hollow when no finding came out. |

A second signal, `coverage_degraded`, asks whether files or findings went without a genuine look. Either signal can be true without the other. Nothing in vvaharness gates on them, but a CI job can.

| Code | Fires when |
|---|---|
| `s6_undetermined` | The verifier left a finding undetermined: a `VERIFY_ERROR`, `GUARDRAIL_BLOCKED` or `UNCONFIRMED` drop. |
| `zero_analysis` | Files were in scope but S4 analyzed none. A diff scan that investigated no unit does not fire it. |
| `llm_turn_cap_exhausted` | A session reached its turn budget and answered from partial evidence. |
| `s4_units_failed` | An S4 unit ended with no result (refused, blocked, errored, halted or timed out). Its findings are absent. |

## Outputs

A scan writes a Markdown report, a SARIF file and a typed `findings.json`, and records the invocation in a run manifest. Every artifact is redacted.

### <a id="on-disk-layout"></a>Artifact catalog

A scan writes into the target's `security-scan/` and `security-remediation/` folders, the working directory and the state directory. Only S10 fix mode edits target source. `<module>` is the repository name made filesystem-safe and `<ts>` is `YYYYMMDDTHHMMSSZ`.

| Path | Written when | Contents |
|---|---|---|
| `<repo>/security-scan/findings.json` | The scan reaches S8 | Typed `FinalReport`, written atomically. The next scan replaces it. |
| `<repo>/security-scan/<module>_<ts>_report.md` | The scan reaches S8 | The Markdown report. One new file per scan. |
| `<repo>/security-scan/<module>_<ts>_report.sarif` | The scan reaches S9 | SARIF 2.1.0. One new file per scan. |
| `<repo>/security-scan/<module>_<ts>_errors.jsonl` | A non-fatal error was logged | One redacted JSON object per line ([error log](errors.md#the-error-log-_errorsjsonl)). |
| `<repo>/security-remediation/<NN_slug>/` | S10 or S11 ran | `finding_case.json`, an `evidence/` folder (`triage.json`, `summary.md`, `diff.patch`, and `rejected.patch` when the post-gate reverted a patch) and a copy of the report with remediation and validation results. Cases are kept and attempts accumulate. |
| `<repo>/security-scan/dedup.sarif`, `*_ev-replay.md` and `.json` | `vvaharness dedup` or `ev-replay` ran | The comparison SARIF ([Compare scans with `dedup`](features.md#compare-scans-with-dedup)), and the replay report. |
| `./run_manifest_<ts>.json` | A `scan` invocation returned an exit code | The [run manifest](#run-manifest). A new file per invocation. |
| `$VVAHARNESS_STATE_DIR/vvaharness.db`, `graphs/` | Every scan | State store (SQLite) and the code-graph workspace. Kept until `gc`; the graph is deleted at scan exit. |
| Upload to `output.ingest_url` | The URL and token are set | Multipart `POST` of the Markdown report and the SARIF file, once per scan. |

A contained run writes these to the state directory instead ([Output locations](SBX.md#output-locations)). S2 and S4 copy the packaged skills to `<repo>/.vvaharness/skills/` and delete them when the scan ends. S11 stages each case in a temporary `vvah-validate-` folder and deletes it after the run.

> [!IMPORTANT]
> Keep `VVAHARNESS_STATE_DIR` outside the target. It holds checkpoints that a repository must not read or plant. A scan refuses `--resume` when its checkpoint folder resolves inside the target: it runs no stage, writes no report and exits `0`.

**One join key.** The case ID is the SARIF `partialFingerprints["vvaFindingId/v1"]` value that joins `findings.json`, SARIF and `finding_case.json`. The Markdown report does not print it. A case ID names a 10-line bucket, so after an edit it can name another finding: track a finding across scans by its content ID ([Track a finding across scans](USER_GUIDE.md#track-a-finding-across-scans)). The state store keeps every scan's findings and checkpoints for `--resume`, `dedup` and `gc` ([Resume and clean up](USER_GUIDE.md#resume-and-clean-up)).

<a id="cmdb-enrichment"></a>**Application inventory enrichment.** With `inject.cmdb_file` and `--application-id`, the scan scores each finding after S7 ([Context inputs](#context-inputs)). Without the file, OffensivePriority stays at P3 or P4, because exposure is unverified, and the report says so.

### Markdown report

The Markdown report is the human view of one scan. It renders deterministically from the typed report, and models wrote only the field values.

| Section | Appears |
|---|---|
| `## Summary`, `## Scan Metrics` (scope, coverage, tokens, [Pipeline Diagnostics](#diagnostics-and-counters)), `## Verification`, `## Findings (N)`, `## Dropped Findings`, a scan-scope appendix | Always |
| `## Threat Model`, with `### Ranked threats` | S2 produced a model |
| `## Posture Findings (N)` | A posture finding exists |
| `## Exploit Chains` | S8 built its chain section |
| `## Scan Health` | The scan lost coverage: failed or timed-out units, a degraded or hollow report, a coverage-degraded reason, a relented gate, an unranked finding, skipped deep-dive work or a non-fatal error |
| `## Diff scan`, `## Carried forward` | `## Diff scan`: the scan ran with a diff flag (a fallback to a full scan prints its reason). `## Carried forward`: the scan carried a prior finding forward. See [Scan only what changed](features.md#scan-only-what-changed) |

Finding no chains is a normal outcome, not degradation. `output.emit_unreachable_appendix` adds an appendix of files that no unit names.

**Finding block.** Each finding opens with `### N. [SEVERITY] Title`, then lines for its class, CWEs, file, CVSS, `**VulContextSeverity:**` and `**OffensivePriority:**`. `**Also confirmed at:**` lists sites that S6 verified on their own and S7 merged as one control: each needs the fix. `**Also at:**` lists sites merged before verification: check each. Description, impact, exploit scenario, preconditions, a snippet and the fix follow. An EV-tested finding ends with `**Exploit Verification:** <VERDICT> (beta)`. `SAST-ONLY` means not live-tested, never safe.

**Trait stamps.** The S6 verifier fills two traits in the reply it already returns, with no effect on a verdict or a score. `channel` is `main` or `posture`: a posture finding describes how the artifact is built or deployed (container, CI, dependency hygiene), renders under `## Posture Findings (N)`, and S10 skips it. `control_absence` marks a missing control. `step6_verify.trait_stamps: false` turns stamping off, and `output.posture_channel: false` renders one interleaved list.

#### The `## Verification` block

The block reconciles the raw finding count with the reported count: raw findings (after S5, before S6); verified true positives, `A → B` (S6 `TRUE_POSITIVE` count before S7, reported count after S7); drop counts by reason, with undetermined outcomes kept apart from false positives; duplicates collapsed in S5 and S7; findings removed in investigation (S4's own merges and over-cap cuts); and the verifier confirmation rate. The harness grades its own findings, so that rate is not a precision figure.

#### Exploit chains

S8 builds chains from fixed link rules. A read-only review then judges each window of related findings: it rates every rule chain and proposes chains that the rules missed. Code checks every judgment before it can change the report. Chains never appear in SARIF.

- **Links.** A link needs a real capability on its source and evidence, such as a shared graph flow. Missing controls, insecure settings and posture findings are context only and never become a step.
- **Shape.** A chain has two to four steps, and each hop cites a resolvable `file:line`.
- **Severity.** A reviewed chain takes `step8.severity_matrix` at its impact and its least likely step. An unreviewed chain takes the rating of its strongest step.
- **Judgment.** A chain with a hop that only the model claims is `unproven`, and a rule chain judged infeasible is `infeasible`. They render under `### Lower-confidence chains` and `### Rejected paths`.

A window that the review did not judge (a refusal, a failed session, an unparseable reply, or a window past `step8.max_windows`) keeps its rule chains. In `findings.json`, a chain's `steps` are zero-based indices into `findings[]`; the Markdown report prints `#N`, the index plus 1.

### SARIF 2.1.0 mapping

S9 builds SARIF directly from the typed report, so `findings.json` and SARIF cannot disagree. The file has one run with `tool.driver.name` `"Agentic SAST"`, one `rules[]` entry per `ruleId`, and a CWE taxonomy that each result's `taxa[]` resolves against.

| Result field | Meaning |
|---|---|
| `ruleId` | The class label: `CWE-NNN: <name>`, a bare `CWE-NNN`, or the vulnerability class. |
| `level`, `rank` | `error` for critical and high, `warning` for medium, `note` otherwise. `rank` is the CVSS base score times 10, recomputed from the vector, and omitted without a valid vector. |
| `message.text`, `locations`, `codeFlows`, `relatedLocations` | The title (plus `[CVSS score: vector]`), the file and start line, the source-to-sink flow, and collapsed duplicate sites. |
| `properties` | `severity`, `security-severity` (the CVSS score as a string, or a fixed value by severity without a vector), the `cvss*` fields, `cwe`, `cweId`, `cweName`, `description` (at most 4000 characters), `category`, `channel`, `origin`, and the `vulContextSeverity*` and `offensivePriority*` fields when computed ([enrichment](#cmdb-enrichment)). |
| `taxa`, `properties.aliasFindingIds` | The main CWE first, then one entry per tag. The ids of alias copies that S7 merged and of twins that the duplicate guard folded. |
| `partialFingerprints["vvaFindingId/v1"]`, `["vvaContentId/v1"]` | The case ID ([one join key](#on-disk-layout)), and the content ID when the finding has one. Track a finding across scans with the content ID, which usually stays with the finding and is no proof of a fix. |
| `baselineState`, `properties.vvaDiff`, `properties.diffScan` | Only on a diff scan: `new`, `unchanged` or `updated`, and the per-finding `properties.vvaDiff` (`state`, `detectedThisScan`, `examinedScope`, `matchTier`, `priorCwe`, `priorSeverity`, `regionChanged`, `priorRegionModified`, `carryReason`, `priorFindingId`, `linkTier`). The run-level `properties.diffScan` holds `mode`, `scanId`, the four state counts, `forceFullReason`, `baseRef`, `baseSha` and `baseWidened`. A resolved finding is never a SARIF result: read it from `diff_scan.resolved[]` in `findings.json`. See [Scan only what changed](features.md#scan-only-what-changed). |

Run-level `properties` always carry `applicationId`, `enrichmentUnavailable`, `deepdiveSkipped`, `hollow`, `coverageDegraded`, `coverageDegradedReasons` and the `threats*` counts. Treat an absent key as unknown, not as a healthy `false`. `invocations[0].executionSuccessful` is `true`, because a scan refuses an empty scope before it writes any artifact; non-fatal errors, failed units, a degraded report and truncated threats add `toolExecutionNotifications`. S10 and S11 add `properties.remediation` and `properties.validation` to the copied report, not to the original.

**Duplicate-result guard (`step9.duplicate_result_guard`).** SARIF folds identical results, so it can have fewer results than findings. The case ID of a folded twin moves to the survivor's `properties.aliasFindingIds`: resolve a case ID against both the fingerprint and that list. `false` emits one result per finding.

### Run manifest

The run manifest is the audit record of one invocation. It lands in the working directory, not under `security-scan/`.

| Field | Meaning |
|---|---|
| `tool`, `version`, `started`, `ended`, `duration_sec`, `exit_code`, `exit_cause` | The tool, its version, the time window and the exit code. `exit_cause` is `SIGINT` or `SIGTERM` when a signal ended the scan. |
| `argv`, `config_profile`, `config_sha256`, `config_local_sha256`, `target_git_sha` | The command line with secret-shaped values scrubbed. The profile and the hashes of it and the overlay (`null` when absent). The target `HEAD`. |
| `models` | Per role: `id`, `via`, `provider`, `declared_via`, `resolved_route`, `resolved_transport`, `effective_effort`, `use_responses_api`. |
| `stages.<id>` | `outcome` (`completed`, `completed_with_errors`, `error`, `not_run`, `cached`, `skipped` or `disabled`), `duration_sec`, `tokens`, `model`, `cost_usd`. `graph` is an extra id. |
| `totals`, `pricing`, `pricing_status` | Run-wide tokens and cost. Stage rows plus `unattributed` equal the totals. `cost_usd` is `null`, not `0`, when no price table (`VVAHARNESS_PRICING_FILE` or `pricing.file`) covers the model. |
| `counters`, `errors_by_stage` | Every counter that the scan bumped (not the `s3_*` ones), and non-fatal error counts per stage. When EV was armed, `ev_collection_source`, `ev_collection_endpoints` and `ev_collection_parsed_sha256` name the collection that ran, so a resumed run is pinned too. |
| `effective_scan_controls`, `reference_data`, `ev_api_collection`, `ev_api_collection_sha256` | The non-secret configuration that changes scan output, the MITRE catalog versions, and the configured exploit-verification collection with its hash. They show what was configured, not whether EV ran. |
| `diff`, `diff_policy_sha256`, `remediation`, `sandbox` | A diff scan's summary (mode, base and head, state and coverage counts, resolved findings, fallback reason), also for a fallback to a full scan. Omitted without a diff flag. Case counts by state and decision (omitted when S11 did not run: absent means unknown, not clean). Whether the run was contained ([Record a run for audit](SBX.md#record-a-run-for-audit)). |

On `--resume`, the manifest and the report can differ: the report keeps the totals of the reused S8 checkpoint plus this invocation's S10 and S11 spend, and the manifest counts this invocation's spend plus the spend carried over from cached stages. In batch mode one manifest covers the invocation: `counters` and `remediation` sum every repository, while `stages`, `totals` and `errors_by_stage` hold the last one. Read each repository's tokens from its report.

### <a id="pipeline-diagnostics-markdown"></a>Diagnostics and counters

Diagnostics tell you what the pipeline did to its own inputs: decisions that change results but leave no trace in the findings. Read it when a report is empty, thin or marked degraded.

Every stage emits structured records. A record renders as one line with a UTC clock, the level, a module path, a fixed sentence, `k=v` fields and a stable `(CODE)` that you can search for. Log levels and destinations: [Logs and debug output](USER_GUIDE.md#logs-and-debug-output). Stage markers: [Progress](USER_GUIDE.md#progress).

A counter reaches you in up to four places:

- **Diagnostics.** A line in `### Pipeline Diagnostics` inside `## Scan Metrics`, only when its counter is non-zero, because a zero cannot tell "never ran" from "ran clean".
- **Scan Health.** A bullet in `## Scan Health`, when the counter shows lost coverage.
- **Metrics.** `findings.json` `metrics`, with no report line.
- **Manifest.** The run manifest's `counters`. A counter that never ran is absent.

A counter that prints in a report is also in `findings.json` `metrics` and in manifest `counters`, except the `s3_*` counters, which S3 derives and never bumps.

| Counter | What bumps it | Where it shows | What to do |
|---|---|---|---|
| `s2_partial_threat_model`, `s2_degraded` | S2 failed after it recorded threats (the scan kept them), or returned no usable threats. | Diagnostics. `s2_degraded` drives [the hollow signal](#the-hollow-signal). | Run the scan again. |
| `s3_unreachable_files`, `s3_threats_without_unit` | In-scope files that no unit names, and ranked threats that no unit covers. | Diagnostics | Do not read a missing finding as an all-clear. |
| `s3_sites_unclaimed`, `s4_site_unanswered` (with `s3_sites_enriched`, `s3_sites_swept`, `s4_site_answered`, `s4_site_cleared`, `s4_site_check_rejected_stood_down`) | Sites that no unit lists, and listed sites that the deep dive left open. | Diagnostics, only when a site is unclaimed or unanswered. | Coverage you did not get. Raise `step3.sweep_max_units`. |
| `s4_findings_truncated` | Findings cut by the 50-per-unit cap. | Diagnostics | Narrow the unit's scope. |
| `deepagents_oversize_prompts` (`VVAH-E004`), `llm_truncated_replies` (`VVAH-E005`), `llm_call_timeouts` (`VVAH-E008`) | A prompt over the route ceiling that failed its unit, a reply that hit its output cap after the doubled retry, and calls that timed out. | Diagnostics, and Metrics for timeouts | Narrow the unit's scope, lower `effort` or pack less. For a timeout, raise the clock that fired. |
| `llm_turn_cap_exhausted`, `cli_turn_watchdog_stops` | Sessions that used their turn budget and answered from partial evidence. | Scan Health (a "Turn budget exhausted" bullet), and a `coverageDegradedReasons` entry. | Raise that stage's `max_turns`. |
| `llm_adapter_evidence_gate_unenforced`, `cli_mcp_evidence_gate_unenforced` | A `via: sdk`, `via: openai` or `via: cli` session shipped a verdict without a required graph-tool call. | Diagnostics | Route the stage `via: deepagents` if the gate must hold. |
| `s2_evidence_gate_rejected_relented`, `s4_evidence_gate_rejected_relented`, `s6_evidence_gate_rejected_relented`, `s8_evidence_gate_rejected_relented` | A gate let a verdict through after its refusals. | Scan Health (one bullet per stage) | Review that unit and check the graph build. |
| `s2_model_call_budget_final_turn`, `s4_model_call_budget_final_turn`, `s6_model_call_budget_final_turn`, `s8_model_call_budget_final_turn` | Sessions that reached their model-call final turn. | Metrics | Raise `max_model_calls` (S2, S4, S6) or `step8.max_turns` (S8). |
| `s6_confidence_clamped` | Verifier confidences off the 0 to 10 scale were saturated or truncated (95 became 10), per clamp event on every route. | Diagnostics | A count near the verdict count means the scores carry no ranking information. |
| `s6_confidence_uniform` | Every judged verdict carried one confidence, so the floor admitted or dropped them all together. It fires only when a scan has enough verdicts to compare. | Diagnostics | Read with `s6_confidence_clamped`: non-zero points at a scale mismatch, zero at a rubber stamp. |
| `s8_agent_refused`, `s8_agent_failed`, `s8_agent_reply_unparseable`, `s8_agent_windows_skipped` | Windows that the chain review did not judge. They keep their rule chains. | Diagnostics, only when a window went unjudged. | Read the stage `s8` error-log records, or raise `step8.max_windows`. |
| `s4_structured_retry_attempted`, `s2_structured_retry_attempted`, `s6_structured_retry_attempted`, `s1_truncated_retry_attempted`, `s2_truncated_retry_attempted`, `s4_truncated_retry_attempted`, `s6_truncated_retry_attempted`, `ev_classify_truncated_retry_attempted`, `s2_empty_retry_attempted`, `llm_structured_retry_truncated` | A whole call ran again after a rejected structured reply, a reply clipped at a budget that could not grow, or a hollow S2 reply. Each `_attempted` has a `_recovered` pair. | Diagnostics, one "re-dispatched" line | Each is a second full call. Reduce what the call packs. |
| `s2_parse_repair_attempted`, `s4_outcome_repaired_attempt`, `s4_batch_repaired_attempt`, `s6_outcome_repaired_attempt`, `llm_structured_prose_reask`, `llm_structured_submit_rejected` | A cheaper re-ask: a JSON repair, a prose re-ask, or a rejected submit. | Diagnostics, one "re-asked" line | None. |
| `llm_model_refusals`, `llm_refusal_retry_attempted` | Provider refusals and their one resend. | Metrics | Set `refusal_retries: 0` if resends never recover, and review those findings by hand. |
| `security_enrich_dropped` | The security graph reached its size caps and left out sinks, sources, entry points and edges. | Metrics | Point `--repo` at a subfolder, or add `step1` exclusions. |
| `store_findings_rejected`, `store_scan_not_baseline` | The state store refused this scan's findings rows (the outputs are still written), or a partial scan is not a baseline for `dedup`. | Manifest | See [Compare scans with `dedup`](features.md#compare-scans-with-dedup). |

### Exit codes

The exit code is the one-line verdict that a CI gate branches on. The run manifest records it too. Each named error and its recovery steps: [Named errors](errors.md#named-errors). Command-specific refusals: [Process exit codes](errors.md#process-exit-codes).

| Code | Meaning | What to do |
|---|---|---|
| `0` | The scan completed and nothing failed. A run of only `inconclusive` validation cases also exits `0`. Other commands return `0` on success. | Read the report. An empty result can still be [hollow](#the-hollow-signal). |
| `1` | The pipeline failed: a stage error that degrades the report, an S2 that stayed hollow (no report), an authentication or proxy halt, a failed credential preflight or code-graph build, a symlinked `security-scan/`, or a failed S10 finding or S11 run. | Read `## Scan Health` and the error log. Fix the cause, then run the scan again. |
| `2` | Refused: bad arguments, a missing input, a config or trust-policy conflict, an untrusted overlay, a symlinked state directory (POSIX), an empty scope, a refused `--semgrep-report`, a diff-scan input error or flag conflict, an exploit-verification gate failure, or an S11 run that refused. | Fix the input the message names. Earlier steps may already have run, for example the credential preflight. |
| `3` | S11 ran, no remediated case validated as `fixed`, and at least one case is `partially_fixed` or `not_fixed`. | Read the case files. Also read `## Scan Health`, because the detection result can be degraded. |
| `130` | Interrupted by `SIGINT` (Ctrl-C). | Run the scan again, or add `--resume`. |
| `143` | A scan ended on `SIGTERM`. The manifest records `exit_cause`. | Run the scan again, or add `--resume`. |

Other commands also use `1` and `2`: `setup` and `doctor` return `1` for a blocking item (`doctor` also for a failed live check), `estimate` for a path that is not a directory, and `ev-replay` when a finding is still vulnerable ([ev-replay outcomes](errors.md#ev-replay-outcomes)).

For a scan, `1` means the harness broke and `3` means the fixes did not pass validation: treat them differently. Within one scan, the first non-zero code wins in this order: S10, then S11, then a degraded report. Non-fatal stage errors do not change the code. An in-scan S11 refusal (exit `2`) comes after S0 to S9 spent their tokens, so check the validation config before a long scan: [Validate: review fixes independently](features.md#validate-review-fixes-independently).

In batch mode the exit code summarizes every row: `0` when all rows are OK, `1` when any row failed, `3` when rows only failed to validate their fixes, and `2` for a list that fails validation. <a id="batch-input--reposcsv"></a>Batch input and flags: [Scan many repositories](USER_GUIDE.md#scan-many-repositories).

## Architecture invariants

Each invariant holds in every release. A change that breaks one is a design change, not a fix.

| Invariant | Why |
|---|---|
| Deterministic gates wrap the model stages: coordinate checks in S5, the confidence floor in S6, citation checks in S8. | A model reply must not invent a file, line, chain or severity that code cannot check. |
| A finding from this scan's detection reaches the report only after an S6 verdict, or a live EV confirmation. A diff scan may also carry forward a prior finding, which is marked and rendered apart. | Generative stages favor recall. S6 is the precision gate. |
| With `ev_overrides_static: false`, EV never rewrites a static verdict, and a finding that EV confirmed stays in the report even when S6 dropped it. | A failed live test is not proof of safety, and a live proof outranks a model's refutation. |
| A duplicate case ID stops the scan before any artifact is written. | A clash would give one finding another's fix or verdict. |
| Checkpoints and the code-graph workspace live in the state directory, never in the target. | A scanned repository must not read or plant scan state. |
| A tool call is refused unless its session permits it ([Execution boundary](security.md#execution-boundary)). A secret expands only into the credential keys that [Config interpolation](security.md#config-interpolation) lists. | A forged tool call must fail, and a secret must never reach a URL or a log. |

## Codemap

| Package | Responsibility |
|---|---|
| `vvaharness/cli/`, `vvaharness/orchestrator/` | Command dispatch; scan driver, batch, checkpoints, case IDs, state store |
| `vvaharness/pipeline/` | The S0 to S11 stage implementations, deadline and replay helpers |
| `vvaharness/codegraph/`, `vvaharness/context_graph_sdk/` | Graph build, queries, graph tools and security rules; the code-graph engine |
| `vvaharness/backends/` | Route transports, retries and clocks, the S10 and S11 harness, opt-in Docker containment |
| `vvaharness/models/`, `vvaharness/config/` | Typed data contracts; config loader, overlay and profiles |
| `vvaharness/scope/`, `vvaharness/lang/`, `vvaharness/evidence/`, `vvaharness/rules/`, `vvaharness/skills/` | File walk, language detection, S2 evidence, CWE knowledge, packaged skills |
| `vvaharness/report/`, `vvaharness/exploit_verification/` | Redaction, CVSS, CWE names; beta live verification and `ev-replay` |
| `vvaharness/remediation_agent/`, `vvaharness/validation/` | S10 engine and policy gate, S11 panel and scoring |
| `vvaharness/dedup/`, `vvaharness/diffscan/` | Cross-scan comparison, diff scans |
| `vvaharness/sdk/`, `vvaharness/plugins/`, `vvaharness/injectors/`, `vvaharness/util/` | The Python embedding API and the Semgrep plugin; CVE and design-control inputs, logging, counters, error log |
