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

# Limitations

Know where vvaharness stops before you rely on a result. Each row names one design limit, what it does to your result and what to do about it. A limit is a boundary of the design, not a defect.

## Read first

> [!IMPORTANT]
> **Findings and fixes are model-generated triage candidates.** They are not confirmed vulnerabilities or production-ready patches. Output is not deterministic, so two runs can differ. An empty report does not prove the code is safe. A human must review every finding and every fix.
>
> **Scan only code you are authorized to scan.** Prompts send source to the configured model provider, and each scan spends tokens. Run `vvaharness estimate --repo <path>` first (no spend). See [Data sent to the model provider](security.md#data-sent-to-the-model-provider).

> [!WARNING]
> **Exploit verification (Beta — API only) sends live attack traffic** to a target you run on a loopback address. **S10 remediation edits your source** when it runs in fix mode. Both are off by default, but a value left behind can start them. A stale `EV_API_COLLECTION` in a `.env`, or a `--resume` of a run that had it, arms exploit verification. `vvaharness remediate` runs fix mode unless you pass `--mode report-only`. See [Security considerations](../SECURITY.md#security-considerations).

## Detection and coverage

| Limit | Effect | What to do |
|---|---|---|
| vvaharness reads the target. It never builds, runs or tests it, and no shipped profile gives a model a shell. | No finding is confirmed by execution. | Treat each finding as unproven until you confirm it. [Security model](security.md#security-model-at-a-glance) |
| Accuracy varies with repository, language, vulnerability class and model configuration. | Results on one codebase do not predict another. The report's `Verifier confirmation rate` grades the pipeline's own findings; it is not a precision figure. | Measure on labelled applications that resemble yours. [Output](USER_GUIDE.md#6-output) |
| No stage votes across runs, and no scan reads another scan, so each verdict is one model's judgment. | The same code can give different findings in two runs. | Compare runs with [`vvaharness dedup`](features.md#compare-scans-with-dedup), and read `missed` as scan variation on unchanged code. |
| Coverage is bounded. S4 deep-dives only files a threat names and sites the built-in rules flag, and no later stage scans the rest. | Some code is never reviewed. | Read Scan Health and `Files named by no investigation unit`. [Pipeline stages](USER_GUIDE.md#3-pipeline-stages) |
| A per-call cap limits S4 findings, S2's caps and clocks limit how much it reads, and failed or timed-out units are skipped. | Large or failing units give partial results. | Read the same report lines, and scope a large repository. |
| Built-in exclusions always apply: test, fixture, vendored and build-output folders, binary and lock files, generated code, and files above `step1.max_file_kb`. `step1.exclude_*` only adds. | Those files are never in scope, and their findings are not reported. | Review them separately. [Turn on extra coverage](USER_GUIDE.md#turn-on-extra-coverage) |
| With `step2.file_coverage` on and `via: deepagents`, `step2.max_model_calls` (plus one call per file in scope and one per hold) limits the threats S2 records. | A large repository can reach it: S2 warns and loses unrecorded threats. | Raise the cap, or set `0`. [Configuration](USER_GUIDE.md#5-configuration) |
| The analysis is not path-sensitive taint tracking. Built-in rules mark sinks, sources and entry points for Python, JavaScript, TypeScript, TSX, Java and Go. | Other languages get symbols and call edges only. | Review other languages with extra care, or add findings with the `semgrep` plugin. [Code graph](architecture.md#code-graph) |
| Text rules add some sinks in templates and configuration. You cannot add rules to the built-in set. | Rule-based seeding is fixed. | Use the `semgrep` plugin for your own rules. |
| Severity comes from a model-assigned CVSS 3.1 vector. A finding without a vector keeps the model's own label. | Severity is a model judgment. | Re-score high-impact findings before you set priority. |
| Business prioritization needs application context that you supply. | Without it, priority does not reflect exposure, data sensitivity or business criticality. | Supply approved context, or triage business risk downstream. [Add context](USER_GUIDE.md#add-context-cmdb-design-controls-and-known-cves) |
| S8 chains are model claims, checked against the window's findings and graph evidence. | A chain count does not show how many chains are correct, and the quality of the chain review is not measured. | Read each chain's step links before you rely on it. [Exploit chains](architecture.md#exploit-chains) |
| When the review calls a rule chain infeasible and names a step, that chain moves to the rejected paths and stops ranking its findings. Code checks only that the step belongs to the chain. | A wrong call can demote real findings. | Read the rejected paths. |

### Finding identity, deduplication and scan comparison

No id and no merge is exact. Tools that track, close or merge findings (a tracker, a diff scan, `vvaharness dedup`) get wrong results when an id changes or a merge errs, so treat each link as a hint and check it against the code.

| Limit | Effect | What to do |
|---|---|---|
| The finding id `vvaFindingId/v1` (`case_id`) names the file, a 10-line bucket and the weakness label. | A finding that crosses a bucket border, changes label or changes file gets a new id. | Key a tracker on `vvaContentId/v1`, and check each issue it opens or closes. [Track a finding](USER_GUIDE.md#track-a-finding-across-scans) |
| Findings of one label in one bucket get ids in line order. | A neighbour that appears or vanishes can move an id from one finding to another. | Check the code before you trust an id link. |
| The content id `vvaContentId/v1` hashes the path, weakness family, function, statement text and its place among identical statements. | It changes when the statement is edited, its function or file is renamed, or the family changes. | A diff scan can still link a finding across a rename. |
| The content id differs between a scan with a code graph and one without (`s5_content_id_no_function`), and it is empty when the line cannot be read (`s5_content_id_no_line`). | Ids from the two kinds of scan do not match. | Build a graph in every scan you compare. |
| The content id is an unsalted hash of the redacted statement. | A short plain-text secret, a multi-line secret or a line over 8,000 characters enters it unmasked, so a guesser can confirm a short literal. | Keep secrets out of source code. |
| S5 merges findings of one weakness family at one anchored statement or line, in code, with no title check. | A mislabelled weakness at one statement can merge, and S6 verifies only the survivor. | Review each merged site (`Also at`) before you fix. [Same-control merge](architecture.md#how-a-finding-is-kept-or-dropped) |
| S7 merges findings that S6's model judged one control. One defect labelled under two families, or placed at two anchors, stays two findings. | Duplicates can remain. | Read the `DUPLICATE` rows in `dropped`. |
| `step7_dedup.merge_same_control: false` turns the S7 merge off. | Same-control findings then stay apart. | Set it if you prefer separate findings. |
| A fixed list of weakness pairs never merges, and you cannot change it. | Such a pair stays two findings even when one fix covers both. A pair not on the list can still merge wrongly. | Read the survivor's CWE tags to see what merged. |
| A diff scan investigates only changed files and code within `diff_scan.closure_depth` hops. It carries earlier findings forward unchecked and resolves a Semgrep or injected finding only when the diff deletes its file. | A weakness in untouched code is not found. | Run a full scan on a schedule. [Scan only what changed](features.md#scan-only-what-changed) |
| A diff scan falls back to a full scan when more than `diff_scan.max_changed_ratio` of the files changed (with `threshold_action: fail`, it exits `2`), a dependency or security-posture file changed, or the code graph is missing, has no edges or has fewer than 10 nodes, or its closure query failed. | The change costs a full scan. | Read `force_full_reason` in the report. |
| A diff scan also falls back when `require_reference: true` finds no baseline, the baseline is stale, the policy file fails to load, or you pass `--force-full`. | The same full-scan cost. | Keep a recent baseline. |
| A diff scan marks a finding `resolved` only when its file is deleted or the diff changed its own lines in an examined file. Comment and blank-line edits do not count. A degraded scan resolves only deleted files. | A fix can stay carried forward. | `resolved` is not proof: confirm the fix in the code before you close an issue, and read `diff.carry_reason`. |
| The diff matcher links by identity, content, then place and title, and a borderline match stays `new`. | A known finding can read `new` when a model reports it under another title or weakness. | Check a `new` finding against the earlier report before you act on it. |
| Two findings on one statement can link to the same earlier finding. | `diff.prior_finding_id` is not a unique key, and only one of the two keeps the earlier `case_id`. | Treat `diff.prior_finding_id` as a link, not a key. |
| `vvaharness dedup` settles part of a match in code and judges the rest with one model session. It only reports. | The session can vary between runs. `missed` is scan variation, not a fix. An item with no verifiable proof is `unproven`. | Read each `resolved`, `missed` and `unproven` item with its proof. Treat a `new` threat at a known site as a question. [Compare scans](features.md#compare-scans-with-dedup) |
| `vvaharness dedup` compares only complete scans in this machine's state store. A scan that ran in diff mode is never complete, and `vvaharness gc` deletes scans older than 5 days by default. | A scan that was pruned or incomplete cannot be compared. | Raise `--max-age-days` and `--keep-runs` if you rescan seldom. |

## Exploit verification (Beta — API only)

| Limit | Effect | What to do |
|---|---|---|
| It tests only findings that map to an endpoint in the Postman or OpenAPI collection you supply. | All other findings keep only the static verdict. | Add the missing routes to the collection. [Exploit verification](features.md#exploit-verification-add-live-api-evidence) |
| It sends only to loopback addresses (under the sandbox, also the Docker host gateway). No setting allows a remote host. | You cannot test a remote or staging host. | Run the target locally, or forward its port to `127.0.0.1`. [Trust model](security.md#exploit-verification-trust-model) |
| It sends `GET`, `HEAD`, `OPTIONS` and `POST`. `PUT` and `PATCH` need `allow_state_changing_methods: true`, and `DELETE` also needs `safe_mode: false`. No shipped profile sets either. | Findings on other methods keep only the static verdict. | Open them only on a disposable instance you own, in a `config.local.yaml` overlay. |
| Any `EV_API_COLLECTION` arms it, including one left in a `.env` file, and `--resume` of a run that had a collection arms it again with the variable unset. | A run you meant as static-only can send live attack traffic. | Unset `EV_API_COLLECTION` in the shell, remove it from `./.env` and `~/.env`, and start a fresh run without `--resume`. [Arm and disarm](features.md#arm-and-disarm-exploit-verification) |
| Once armed, every scan first sends one request per collection path, with its declared method and example body, before any finding is tested. A method your config has not opened goes out as `OPTIONS`. | A `POST` can create records on the target even when no finding maps to it. | Point it only at a disposable instance. `--stop-after ev` runs this pass alone. |
| It is positive-only, and some classes (for example authorization across two accounts) need manual review. | A finding it does not confirm is not proven safe. | Keep reviewing unconfirmed findings. |
| A defect that leaves no effect in a response, such as one that shows only in a blind callback or a time delay, is hard to confirm: only some callbacks count as proof, and one slow reply is not a signal. | A real defect of these kinds can end `REQUIRES REVIEW` or `NOT CONFIRMED`. | Retest it by hand. [How a live verdict is formed](architecture.md#exploit-verification-beta) |
| A static token is never re-issued. A login or OAuth2 credential is re-issued at most `max_reauth` times (default 10). | After that, requests go out with the rejected credential, and findings can end inconclusive. | Use a credential that outlasts the run. |
| Its results appear in the Markdown report and `findings.json`, never in SARIF. | A SARIF-based gate does not see live evidence. | Read `findings.json` when CI must act on it. [SARIF mapping](architecture.md#sarif-210-mapping) |
| A batch run (`--repo-file`) never runs it: it ignores `EV_API_COLLECTION` and, on `--resume`, any checkpointed collection, with a warning. `enabled: true` is refused for a batch. | Batch findings keep only the static verdict. | Run exploit verification as a single-repo scan of each target. [Batch exit codes](errors.md#batch-exit-codes) |
| `ev-replay` sends the stored requests without a collection, and ignores the scan's rate and concurrency limits. `enabled: false` does not stop it. | It can reach the target where you disabled verification. | Do not run it there, and protect the stored requests. [Re-check a fix](features.md#re-check-a-fix-with-ev-replay) |
| The attacker role cannot run `via: cli`. | A profile that routes it there is refused. | Use `via: sdk`, `via: openai` or `via: deepagents`. [Models](models.md#roles-and-their-default-route) |

## Remediation and validation

| Limit | Effect | What to do |
|---|---|---|
| S10 does not build, run or test the patched code. | A fix can break the build or the behavior. | Build, test and review every diff on a clean branch. [Remediation](features.md#remediate-propose-or-apply-fixes) |
| S11 reviews code. It does not run tests. | A positive S11 verdict is a model review, not a test result. | Run your own tests on every accepted fix. [Validation](features.md#validate-review-fixes-independently) |
| On `via: cli`, S10 keeps every tool in `step_remediate.allowed_tools` in report-only mode too, and the shipped list has `Edit` and `Write`. The post-gate reverts only an edit that breaks a policy rule. | Report-only mode can edit your files. | List only `Read` and `Grep` there. |
| Fix mode on `via: cli` and `via: deepagents` sends the files its editor reads to the provider unredacted. | Secrets in those files reach the provider. | Run fix mode only on code that may reach the provider. [Data sent](security.md#data-sent-to-the-model-provider) |
| S10 fix mode needs edit tools, and `via: openai` has none. In-scan S10 always runs fix mode. | A `via: openai` remediate role cannot apply fixes, in-scan or standalone. | Run `remediate --mode report-only` on that route, or move `models.remediate` to `via: cli`, `via: sdk` or `via: deepagents`. |
| S10 switches to report-only when it cannot undo an edit: a symlink leaves the target, dangles or loops, the symlink check cannot finish (more than 20,000 files or directories, an unreadable directory or a failed walk), or the target is outside git and over 20,000 files or 64 MiB. | S10 prints `[remediate] REFUSING fix mode`. | Remove the links, or remediate a clean git checkout or a smaller `--repo`. [Guards](features.md#guards-that-run-before-and-after-an-edit) |
| The S10 content check reads only lines a patch adds to source files (Python, Java, Kotlin, Scala, Groovy, JavaScript, TypeScript, C#, Go, Ruby, PHP, C, C++, Rust) and shell scripts. | Other file types are not checked for unsafe constructs. | Review every diff. |
| The post-gate reverts a patch that edits another non-code file, and keeps an edit to the finding's own non-code file for review, unchecked. | A kept edit is on disk. | Review it before you commit. |
| S10 cannot fix a file that is not UTF-8. No diff shows such an edit, so no content check can judge it. | With a before-snapshot, the post-gate reverts the patch and records `Needs Review`. | Fix such a file yourself, or save it as UTF-8 first. |
| S10 and S11 do not read `.git`, `.hg`, `.svn`, `security-scan`, `security-remediation` or `checkpoints` directories, at any depth. | A fix that needs context from such a place is made without it. | Rename the directory before you remediate, or fix that code yourself. |
| `validate` and in-scan S11 judge only cases that S10 recorded in this machine's state store for the same checkout path. | Other cases are skipped, and with none `validate` exits `1`. | Use one machine, one path and one `VVAHARNESS_STATE_DIR`. [Resume and clean up](USER_GUIDE.md#resume-and-clean-up) |
| The S11 staged copy leaves out `CLAUDE.md`, `AGENTS.md` and the other agent-instruction files, `.mcp.json`, and every `.git`, `.vvaharness`, `venv`, `node_modules`, `checkpoints`, `security-scan` and `security-remediation` directory. | The panel cannot review a fix to a file in one of those places. | Review such a fix yourself. |

## Docker sandbox (Beta)

| Limit | Effect | What to do |
|---|---|---|
| A contained run needs a local Docker Engine on Linux or macOS, or Windows inside WSL2. Windows itself is refused, and so is a remote `DOCKER_HOST` unless `sandbox.allow_remote_daemon` is `true` for a daemon that shares this filesystem. | No contained run without local Docker. | Install Docker locally. [Requirements](SBX.md#requirements) |
| `--repo-file` batch mode cannot be combined with a `sandbox:` profile. | A batch cannot run contained. | Run one contained `--repo` scan per repository. |
| A contained run does not mount `--diff-file` or `--diff-reference`, and it writes `findings.json` to the state directory, not to `<repo>/security-scan/`. | A host path given to either flag is not found in the container, and the scan exits `2`. The default baseline is never the last contained scan's report. | Run diff scans with a profile that has no `sandbox:` block, or use `--diff-base` alone. |
| The image has no `claude` CLI, and the host login is never mounted. | A command that calls a role on `via: cli` (or with no `via:`), or S11 on `via: sdk`, is refused before any container starts. | Use `via: deepagents`, `via: sdk` or `via: openai` (S11: `deepagents` or `openai`), or `--no-sandbox`. [Not supported](SBX.md#not-supported) |
| Under `egress: mediated` and `scoped`, a company proxy works only through `sandbox.upstream_proxy`, as `http://` without credentials. `docker-desktop` is refused on a daemon that is not Docker Desktop's. | A proxy that needs a login, speaks `https://` or bypasses by IP is not supported. | Use `docker-desktop`, or a local proxy that signs in for you. [Company proxy](SBX.md#behind-a-company-proxy) |
| Containment limits where a run connects, not what it sends. `egress: open` does not limit where it connects. | Source still reaches your model provider and any granted destination, such as `semgrep.dev`. | Prefer `mediated` or `scoped`. [Egress modes](SBX.md#egress-modes) |
| Under `fs: workspace-write`, only the top-level `.git` is protected. | A run can write a new `.git` in a subdirectory, and the gate does not move it aside. | Review `git status` before you run git in a subdirectory. [Git metadata](SBX.md#if-the-run-created-git-metadata) |
| Memory and CPU are uncapped unless you set `docker.mem_limit` and `docker.nano_cpus`, and the container uses Docker's own seccomp profile. | A runaway run can use the host's resources. | Set the limits for your host. |
| `sdk.remediate` refuses a profile that asks for a sandbox, and `sdk.validate` runs in the calling process. | A call from Python is never contained. | Use `vvaharness remediate` or `validate` for a contained run. [SDK](sdk.md#remediate-and-validate-from-code) |

The sandbox page lists more boundaries, such as a secret file in a mounted directory and a target inside the state directory: [What it does not stop](SBX.md#what-it-does-not-stop).

## Models and routes

| Limit | Effect | What to do |
|---|---|---|
| The `claude` CLI and the direct `via: openai` route cannot present a client certificate. | A `client_cert` there warns and has no effect, so an mTLS gateway fails. | Use `via: sdk` or `via: deepagents` for mTLS gateways. [Gateways](models.md#connect-through-a-gateway-or-private-ca) |
| Some models need tool-call state echoed on `via: deepagents`. | Such a role fails on its second tool-using turn, with a typed error. | See [E006](errors.md#vvah-e006-tool-call-state-not-round-tripped). |

## Operation and platform

| Limit | Effect | What to do |
|---|---|---|
| A profile is not checked against a schema. A misspelled key is not rejected. | A typo can silently do nothing. | Copy key names from a shipped profile. [Override a profile safely](USER_GUIDE.md#override-a-profile-safely) |
| `vvaharness setup` downloads the MITRE CWE and CAPEC reference data. | Without it a scan has less context: [MITRE CWE and CAPEC reference data](architecture.md#mitre-cwe-and-capec-reference-data). A contained run copies the host's database, or has none. | Run `setup` where MITRE is reachable, or set `VVAH_MITRE_CWE_ZIP` and `VVAH_MITRE_CAPEC_ZIP`. |
| Tool limits are checks inside the process. They are not an operating-system sandbox. | A hostile repository can try to steer the model through its content. | Scan repositories you trust. For others, use a disposable environment. [Hardening](security.md#hardening-for-less-trusted-or-sensitive-targets) |
| Scans of one checkout share its `security-scan/` directory and one `findings.json` path. No lock stops a second scan. | Two concurrent scans of one checkout overwrite each other's `findings.json`. | Run one scan per checkout at a time, or use a separate clone for each parallel scan. [Output](USER_GUIDE.md#6-output) |
| Redaction is heuristic: it depends on recognized names and value shapes. | An unusually named secret or short restated value can stay visible. A quoted label after a secret keyword can be masked. | Treat reports, SARIF, logs, state and transcripts as sensitive. [Redaction](security.md#redaction) |
| A truncated or annotated private-key fragment is recognized only after a known header and base64 lines of 32 or more characters. A key in a JSON string with escaped line breaks is not. | Partial key evidence can stay visible. | Inspect it before you share a report. |
| The console count of masked values counts only the last pass over the report. | Masks applied earlier to report prose are not counted. | Do not use the count as a redaction audit. |
| New log, error-log and transcript files request owner-only modes on POSIX (`0600`; `0700` for the transcript directory), subject to umask. | Existing files and parent directories keep their modes, and Windows has no equivalent. | Check access controls before you capture diagnostics. |
| `VVAHARNESS_TRANSCRIPT_DIR` writes raw session JSONL, with no redaction pass. | Transcripts can hold credentials and source. | Leave it unset unless you need it, protect the files like the repository, and sanitize them before you share. [Session transcripts](security.md#session-transcripts) |
| The report upload sends the report and bearer token to the configured destination. | Console lines show only its scheme and host, which is no egress control. | Use an approved destination, and review ingest logs before you share them. [Send results](integrations.md#send-results-to-other-systems) |
| Code-graph queries run in one worker with 5 GiB of memory, 30 s, and 1,000 rows or 1 MiB per query. A diff scan's closure queries have their own limits: 1 GiB, 30 s, and 20,000 rows or 1 MiB. | On a very large repository a query can fail, and a diff scan then runs in full. | Scope the scan with `--repo <subdir>`. [Code graph](architecture.md#code-graph) |
| `--resume` reuses each saved stage result, except an S4 result with a unit that ended `error`, `halted`, `failed` or `uninvestigated`. | A resume after an S4 failure costs a full S4 run. | To stop repeated S4 runs, fix the cause that `*_errors.jsonl` names. |
| A resume that reuses S4 also reuses S6 results, `VERIFY_ERROR` batches included. Its cost and output can differ from the interrupted attempt. | Failed S6 batches are not retried. | To retry S6, run without `--resume`. |
