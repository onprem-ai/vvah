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


# Security

This document states what `vvaharness` reads, sends, changes and runs, which protections the code enforces, and how to harden a scan. It is for security teams and operators.

[`SECURITY.md`](../SECURITY.md) owns vulnerability reporting, scope, disclosure, the exploit-verification risks, data handling, credential handling, deployment recommendations and operator responsibility. This document links to it for those topics and adds operational depth.

## Security model at a glance

`vvaharness` is a static analyzer. It reads source and asks a model about it. It does not build, import or run the code it scans. Two features go further: S10 fix mode edits source, and exploit verification sends live requests. The shipped profiles leave both off. The `vvaharness remediate` command runs fix mode by default.

| Action | What `vvaharness` does |
|---|---|
| Reads | Files in the scan scope: in a git repository, the files git tracks or would add, minus your `step1` exclusions ([Execution boundary](#execution-boundary)). |
| Sends | Source excerpts, tool results and finding context to the model provider of each role. No other destination receives data unless you configure one ([Data sent](#data-sent-to-the-model-provider)). |
| Changes | Source files, in S10 fix mode; on `via: cli`, report-only mode can also edit them. It also writes reports, case files and its state directory ([S10](#remediation-s10-trust-model)). |
| Runs | No target code. It runs `git`, Tree-sitter parser workers, the `claude` CLI (on `via: cli`, and for S10 fix mode and S11 on `via: sdk`), `semgrep` (`semgrep` profile) and Docker (`sandbox:` profile). A model gets a shell only if you grant one. |

For code you do not trust, add the [hardening](#hardening-for-less-trusted-or-sensitive-targets) steps.

## Known dependency advisory

> [!WARNING]
> **CVE-2026-91403 affects the Java runtime bundled in `arcadedb-embedded`.** `vvaharness` pins `arcadedb-embedded==26.10.1` for its code graph. That package includes a Java runtime with a TLS certificate validation flaw. The flaw may affect outbound TLS connections that accept the intermediate CA certificates that the advisory names.
>
> **What to do:** review the bundled Java runtime and apply the vendor-recommended remediation, including the certificate blocklist (`blocked.certs`). Updating the system Java alone can leave the bundled runtime affected. Review any custom Java trust store too. See the [advisory for CVE-2026-91403](https://www.oracle.com/security-alerts/alert-cve-2026-91403.html).

## Execution boundary

Each route grants the model a different tool surface, and on `deepagents` so does each kind of stage. Detection stages are read-only on every route.

| Route and stage | Shell | File tools | Reach |
|---|---|---|---|
| `cli`, detection | Only if the stage's `allowed_tools` names `Bash` (on the MCP bridge, `step2.bash` or `step4.bash` must also be `true`). No shipped profile does either. | The `claude` CLI's own tools. | The working directory, when `cli.restricted` is `true` (default) and the CLI supports `--restricted`. |
| `sdk`, `openai`, and `deepagents` agentic detection (S2, S4, static S6 verifier) | None. On `deepagents`, `step2.bash` or `step4.bash` set to `true` adds `execute`, which is not path-jailed. No shipped profile sets either. | `Read`, `Glob`, `Grep` (read-only equivalents on `deepagents`) | The scan's file inventory ([Read jail](#read-jail)). |
| `deepagents`: single-shot detection | None | None | None. The packed prompt is the only egress. |
| S8 chain review, `sdk`, `openai` and `deepagents` | None | `Read`, `Grep`, plus the read-only graph tools `InspectCode` and `TraceImpact`. | The file inventory ([Read jail](#read-jail)) and the code graph. |
| S8 chain review, `cli` | None | `Read`, `Grep`, plus `InspectCode` and `TraceImpact` while `cli.mcp_tools` is `true` (default). | The CLI's own confinement, as in the `cli` detection row, not the file inventory. The code graph. |
| S10 fix mode, all routes | None. `Bash` is denied. | `Read`, `Grep`, `Edit`, `Write`. | Edits: the repository root, never `.git`. Reads: the repository except VCS, scan-output, `security-remediation` and `checkpoints` directories. On `cli`, a write-time hook enforces the edit limit ([Controls during and after the session](#controls-during-and-after-the-session)), and the read limit is the CLI's permission scope, not a path jail: a symlink can escape it. |
| S11 validation, all routes | None | `Read`, `Grep`, `Glob` and five read-only fact tools, in one session per persona. | A staged copy in a temporary directory ([S11 trust model](#validation-s11-trust-model)). |

> [!IMPORTANT]
> On `via: cli`, the jail rules do not bind a `Bash` grant: a shell in the target directory can run any command that your account can run. To scan untrusted code with no shell, use `sdk`, `openai` or `deepagents` for the agentic roles, and keep `Bash` out of every `allowed_tools`.

### Local code graph

Every scan that reaches analysis builds a structural code graph before S0 and S1, with bundled Tree-sitter parsers in bounded worker processes. The build never compiles, imports or executes target code, and makes no model request.

- **Scope.** It indexes exactly the files in the scan scope, never follows symlinks and skips files over 10 MiB. Run alone, `scripts/context_graph.py` also honors the root `.gitignore` and `.contextgraphignore`, which the target controls: review both before you scan less-trusted code.
- **Query.** S2, S4, the static S6 verifier and S8 query it through read-only tools, so paths, symbol names and relationships can reach the model provider. `ReadFiles` masks credential-shaped values.
- **Storage.** Workspaces sit under `$VVAHARNESS_STATE_DIR/graphs/` and can hold source definitions. The scan removes its workspace on exit; `vvaharness gc --repo <path>` removes one an interrupted run left.

> [!NOTE]
> When the graph has no edges or too few nodes, the S2, S4 and S6 graph-evidence requirements stand down and the scan continues with less reachability evidence.

### Agentic allowlist validation

On every route except `via: cli`, an `allowed_tools` list for S2, S4, the S6 verifier or S8 that names a tool outside `Read`, `Glob`, `Grep` is refused before a session starts, because a mutating tool on `via: sdk` would delegate the whole call to the Agent SDK backend. A `via: cli` role is exempt, because the `claude` subprocess takes its allowlist as given. The config loader refuses any `step8.allowed_tools` entry other than `Read` and `Grep` on every route. On `deepagents`, a fail-closed gate also refuses a forged `write_file`, `edit_file`, `delete` or `execute` call at run time.

### Config interpolation

A secret-named environment variable interpolates only into `sdk.api_key`, `openai.api_key`, `batch.git_token` and `output.ingest_token`. [Credential handling](../SECURITY.md#credential-handling) gives the reason. Two details complete the rule:

- A name is secret-named if it contains `API_KEY`, `APIKEY`, `TOKEN`, `SECRET`, `PASSWORD`, `PASSWD`, `CREDENTIAL` or `PRIVATE_KEY`, or a segment that ends in `AUTH`.
- A violation raises `ConfigPolicyError` and the command exits with code 2, even when the variable is unset.

## Protections against a hostile target

A scanned repository is untrusted input. It can plant a config file, a `.env`, a symlink, a git config or an instruction file, or text that steers the model. The protections below stop those routes. They run inside the `vvaharness` process, so they assume a sound operating system around it. For operating-system isolation, run under a `sandbox:` profile: a Docker container with a read-only root filesystem and no Linux capabilities, for `scan`, `remediate`, `validate` and `ev-replay`. The host treats what a contained run writes to the state directory as untrusted. See [What the sandbox protects against](SBX.md#what-the-sandbox-protects-against).

| Protection | What it does |
|---|---|
| Config trust | A config inside the scan target (or reached through a symlink inside it) is not used unless you set `VVAHARNESS_ALLOW_CWD_CONFIG` in the process environment. A config above the target is refused when auto-discovered, and used with a warning when you name it. `config.local.yaml` must belong to you or to root and be writable by no one else. See [How a config is selected](USER_GUIDE.md#how-a-config-is-selected). |
| `.env` trust | A `.env` loads only from the current or home directory. One inside the target, tracked by git (current directory only), or reached through a symlink to another directory is skipped. A `.env` cannot set `VVAHARNESS_ALLOW_CWD_CONFIG` or `VVAHARNESS_NO_LOCAL_CONFIG`. See [Which `.env` file is loaded](USER_GUIDE.md#which-env-file-is-loaded). |
| Worker path and git | Graph workers start with `python -P` and drop working-directory and relative `PYTHONPATH` entries, so a planted `vvaharness` package cannot run as you. Host-side `git` calls on the target (the scope walk, a diff scan's change set, hunks and ancestry checks, and S10's status, diff and rollback) disable `core.fsmonitor` and hooks and, for S10 and a diff scan, every filter, textconv and external-diff command, and drop your `GIT_*` variables (S10 keeps only `GIT_CONFIG_*` pins). A hook or filter in the target's own git config cannot run a command. If git cannot read that config, S10 runs no git there, and a diff scan exits `2`. S10's status check does not enter a submodule's worktree, and rollback leaves a symlink or submodule entry alone. |
| Batch clone and cleanup | `git clone` accepts only `http`, `https` and `ssh`, whatever your git config enables, with `--depth 1` and a 600 s timeout. The token goes into the URL of every `http` or `https` row that carries no credentials, on any host, and an `http` URL sends it in clear text: list only `https` rows on hosts you trust. Git stores the token in the `.git/config` of each clone, so a clone that stays on disk (`--keep-clones`, `--stop-after clone`) keeps it. The purge never follows a link, but other users who can write the workspace can still swap an entry, so give a batch a workspace that only the scanning account can write. A sandbox refuses batch cloning. |

### Read jail

The read jail confines the model's file tools on the agentic roles of `sdk`, `openai` and `deepagents`.

1. **Root containment.** Every path is resolved through symlinks and `..`, and refused outside the repository root. A symlink that points inside is followed.
2. **File inventory.** Once S1 registers its exclusion-filtered inventory, `Read`, `Glob` and `Grep` refuse any path outside it, so a model cannot read `.git/config`, the `security-scan/` output or a directory that you excluded. `ReadFiles` follows the same inventory.
3. **Always-excluded directories.** `.git`, `.hg`, `.svn`, `checkpoints` and `security-scan` are refused with or without an inventory, in any letter case. A path under `.vvaharness/`, where the scan places its skill files, is exempt from this check and from the inventory.

The post-scan stages keep a wider root (S10 the whole repository, S11 a staged copy) but still refuse VCS metadata, scan output, earlier remediation cases and `checkpoints`.

On `via: cli`, the jail is the installed CLI's own. The plain subprocess route passes `--restricted` when `cli.restricted` is `true`, and adds deny rules for the VCS and scan-output directories and for writes into `.git`. The MCP bridge cannot use `--restricted`: a `PreToolUse` hook denies by default and checks path arguments against the repository root. When the installed CLI lacks a flag, the run prints a warning that names the missing protection, and the protection is absent.

> [!WARNING]
> Set `cli.restricted: false` only when your gateway authentication is an `apiKeyHelper` in your user settings, which `--restricted` ignores. It removes the plain `cli` route's only read jail: that session can then read any file your account can read. Keep the installed `claude` CLI current and read each startup warning.

### State directory and checkpoints

The state directory (`VVAHARNESS_STATE_DIR`, by default `~/.vvaharness/state`) holds the checkpoint database, graph workspaces and the stored exploit-verification replay data. It can contain source excerpts and model output, with no redaction pass on checkpoints. Protect it like the repository.

- **Owner-only modes (POSIX).** Directories the tool creates have mode `0700`, and the database `0600`. The tool repairs a loose mode on the default root. For a root you set with `VVAHARNESS_STATE_DIR`, it only warns, because a shared state directory can be deliberate. New log files, `pipeline-errors.jsonl` and transcripts get `0600`, and a new transcript directory `0700`. Existing modes stay.
- **No symlinked root (POSIX).** A state root or database path that is a symlink stops the command with exit code 2. Windows has no such check.
- **JSON, never pickle.** Checkpoints are JSON that pydantic validates, so a checkpoint cannot execute code (CWE-502). A tampered payload fails validation and the stage runs again.
- **Size cap.** A payload over 100 MiB is not stored, and the cap is not configurable. The stage completes and logs `checkpoint payload exceeds the cap; not persisted`. No exit code or run-manifest entry marks it, and the stage never resumes: on a very large repository, every `--resume` re-runs S1. Stay under the cap with `step1.exclude_dirs`, a `--step1-config` overlay or a narrower `--repo` subtree ([Resume and clean up](USER_GUIDE.md#resume-and-clean-up)).

## Data sent to the model provider

Choose an endpoint that your organization permits for the code you scan; for sensitive code, prefer a no-retention policy and a private gateway ([Connect through a gateway or private CA](models.md#connect-through-a-gateway-or-private-ca)).
[How the tool handles your data](../SECURITY.md#how-the-tool-handles-your-data) holds the per-route table of masked tool results, the report upload and the filesystem fence. This section adds the destinations, what a prompt carries and the local copies.

<p align="center">
<img src="images/data-egress-boundaries.svg" alt="Source and tool results go to the model endpoint; tracing, report upload and exploit-verification loopback traffic are opt-in; masking is best effort." width="820">
</p>

Each route sends data to the endpoint of its own client: for `via: cli`, the service that the installed `claude` CLI is logged into, and for `via: deepagents`, the provider that the role names ([Routes at a glance](models.md#routes-at-a-glance); [Endpoint and CA settings by route](models.md#endpoint-and-ca-settings-by-route) covers gateways). Every shipped profile routes every role, including S10, S11 and the exploit-verification roles, through `via: deepagents` with `provider: anthropic` ([Roles and their default route](models.md#roles-and-their-default-route)).

### Destinations that receive data

| Destination | What it receives | What arms it |
|---|---|---|
| Model endpoint | Source excerpts, tool results and finding context. | Every scan stage that calls a model. |
| Exploit verification target | Live attack requests. The responses come back and reach the model. | `EV_API_COLLECTION` is set, a `--resume` re-arms a run that had it, or `ev-replay` re-sends stored requests. A batch (`--repo-file`) run never arms it. The target must be loopback ([arm and disarm](features.md#arm-and-disarm-exploit-verification)). |
| Report ingest endpoint | The finished Markdown report and SARIF file, with a bearer token. | Both `VVAHARNESS_INGEST_URL` and `VVAHARNESS_INGEST_TOKEN` are set. Every shipped profile leaves both empty. The `[ingest]` console lines show scheme and host only. |
| MITRE reference hosts | A download request for CWE and CAPEC data. No scan data. | `vvaharness setup` when the local reference database does not exist, and `setup --refresh-mitre` also when it exists. The hosts are `cwe.mitre.org` and `capec.mitre.org`. |
| Semgrep rule registry | A request for the shipped rulesets. | The `semgrep` profile. The plugin passes `--metrics=off` and `--disable-version-check`. |
| Tracing service | Every prompt and completion. | A tracing variable in your environment ([below](#ambient-tracing-variables-are-a-third-party-egress-channel)). |

### What a prompt carries

- **Git ignore rules shape what is sent.** In a git repository, the scan scope holds only files that git tracks or would add, so a git-ignored file such as a local `.env` is never in scope. S10 and S11 do not use that scope: they read the repository, S11 through a staged copy that keeps git-ignored files, so a session can read a local `.env`. Where git cannot list the repository, the tool walks the disk and ignore rules do not apply.
- **Optional context files go into prompts as written, unredacted:** the CMDB file, the design-controls file, the known-CVE feed and the S11 validator hints. Keep sensitive detail out of them, or leave their keys unset ([Add context](USER_GUIDE.md#add-context-cmdb-design-controls-and-known-cves)).
- **Paths can reach the provider.** Sessions through the `claude` CLI or the Agent SDK use the repository path as the working directory, and S11 its staged copy under the temporary directory. To keep a path private, scan a checkout whose path names no account, and point `TMPDIR` or `validate --workspace` at one too.
- **S10 fix-mode prompts carry unmasked source on `via: cli` and `via: deepagents`.** Each route prints a one-time `[remediate] NOTE`. To mask S11 reads, route `models.validate.orchestrator` through `deepagents`.

> [!WARNING]
> **Packed prompt text is not redacted, except source and config bodies.** The documents and manifests that S2 packs go out as written. S2 redacts the representative config-file bodies that it packs (2,000 characters per file, 12 files, hardcoded), and those include any `.env` file in scope. S4 and S6 redact the source that they pack.
>
> Redaction masks known credential key names and value shapes. A high-entropy secret under another name, for example `SALT=`, `PEPPER=`, `COOKIE_KEY=` or an opaque `DB_CONN_STRING=`, goes out **unmasked**.
>
> **What to do:** keep a file out of the prompt with `step1.exclude_dirs`, `exclude_exts` or `exclude_globs`. S2 packs config bodies only from files in the scan scope. It reads the fixed-name documents, such as `README.md` and `SECURITY.md`, and the build manifests whatever `step1` excludes, so keep secrets out of them.

When exploit verification runs, the target's responses reach the model too ([filtered responses](../SECURITY.md#the-targets-responses-come-back-into-the-run-filtered)). They are masked by value shape and known value only, so an opaque secret in a response body under an unrecognized key name can reach the model.

### Prompts are written to stderr under `llm_debug`

`scan_progress.style: llm_debug` prints the system and user prompt of each single-turn model call to stderr. It is opt-in; every shipped profile uses `compact`. Credential-shaped and PII-shaped strings are masked as in the report, but the source is not. **What to do:** keep `style: compact`, or treat captured stderr (CI job logs too) like the repository.

### Session transcripts

When `VVAHARNESS_TRANSCRIPT_DIR` is set (it is unset by default), each agentic `via: deepagents` detection or exploit-verification session writes a JSONL transcript there. It holds model replies, tool calls and tool results, which can include target source. **A transcript gets no redaction pass and can hold raw credentials.** **What to do:** protect that directory like the repository, never share its files as sanitized logs, and unset the variable when you do not need transcripts.

### Ambient tracing variables are a third-party egress channel

**Operator action: keep `LANGSMITH_TRACING_V2`, `LANGCHAIN_TRACING_V2`, `LANGSMITH_TRACING` and `LANGCHAIN_TRACING` unset on scanning hosts.** If one is `true`, every prompt and completion of every `via: deepagents` call (every detection and exploit-verification role, plus S10 and S11) leaves the machine for an external tracing service ([Data handling](../SECURITY.md#how-the-tool-handles-your-data)). The details:

- **Cause.** `vvaharness` never enables tracing, but a host can inherit the switch from a CI image or shell profile. The first non-empty variable in the order listed wins, and only the exact string `true` enables tracing.
- **Warning.** `setup`, `doctor` and the scan preflight warn when tracing is on and the `langsmith` package is installed. The warning never blocks the run, because you may trace on purpose; then use an approved, isolated instance.
- **Sandbox.** A contained run receives no `LANGSMITH_*` or `LANGCHAIN_*` variable unless you name one in `sandbox.env_allowlist`.

## Redaction

Redaction masks card data, PII and credential material. It is defense in depth, **not** a guarantee that no sensitive value reaches the model. It always runs at the write boundary, and on tool results on the routes that [SECURITY.md](../SECURITY.md#how-the-tool-handles-your-data) lists.

| Boundary | What is masked |
|---|---|
| Write | The Markdown report, the SARIF file, `findings.json`, S10 case files, `evidence/diff.patch` and `evidence/rejected.patch`, before they land on disk. A persisted diff with redaction markers may not apply with `git apply`. Report prose is masked before it is folded and escaped, so credential syntax cannot hide behind a line break. |
| Exploit verification | Response bodies: the shared detectors and every credential value that EV itself sent, but no masking by key name. Headers and parameters: the same, plus `set-cookie` values and credential-named keys. The model sees a fixed set of response headers (values capped at 512 characters) and only the names of up to 30 others. |

| Detector | What it masks |
|---|---|
| Card and SSN | Digit runs that pass the Luhn checksum and an issuer-prefix check for the major card networks, plus `CVV`, `CVC` and `TRACK` data. Separated (`NNN-NN-NNNN`) and keyword-gated bare 9-digit SSN and ITIN values that pass area, group and serial rules. |
| Keys and tokens | The shapes of cloud-provider, code-host, chat, payment and model-provider keys, and the `GOOGLE-API-KEY` and `AZURE-SAS` shapes. The `VENDOR-TOKEN` label covers other fixed-prefix tokens: source-host and package-registry tokens, a mail-service key, project-scoped API keys, chat webhook URLs and storage account keys. JWTs, `Bearer` and `Basic` credentials, and PEM and PGP private-key blocks, including a truncated block (a header, then long base64 lines, no end line). A mask reads `[REDACTED-<LABEL>]`. |
| URL and generic secrets | The password in `scheme://user:secret@host`. A value after a keyword such as `password`, `passphrase`, `api_key`, `access_key`, `private_key`, `client_secret`, `auth_token`, `secret_key`, `token` or `credential`, in `key=value`, `key: value`, JSON, `cfg['key'] = value` and `<password>value</password>` forms. A quoted value can hold spaces, and a comparison such as `==` masks only a quoted value. The `jwt.encode` and `jwt.decode` signing secret is masked too. |

A value masked once is also masked wherever it reappears in the same repository run, if it is at least 10 characters long and distinctive. A restated value under 20 characters, or with one character class, is masked only when it is not part of a longer word. Obvious placeholders (`${VAR}`, `changeme`, `<redacted>`) are never masked.

> [!WARNING]
> **Redaction has deliberate limits. These values go out in the clear:**

- A value shorter than 6 characters after a keyword, or the part of a value past 256 characters.
- A value that begins with `<`: it reads as markup, such as a placeholder or an exploit payload.
- A weak or dictionary-shaped value under `secret`, `token` or `credential`, for example `secret: letmein`. The same value under `password` is masked.
- A .NET `PublicKeyToken=` value of `null` or 16 hex digits, and a digit-only value under a snake-case `*_tokens` key such as `max_tokens=128000`.
- A truncated private-key body line shorter than 32 base64 characters.
- A truncated private-key block (no end line) in the numbered output of `ReadFiles`.
- A `Bearer` or `Basic` value shorter than 8 characters or made only of letters.
- An opaque secret under a key name that is not a credential keyword.

## Remediation (S10) trust model

[Input handling](../SECURITY.md#input-handling) states when S10 edits source. The controls below, which are narrow, limit what a prompt-injected fixer can change: review every applied fix as a diff.
Every shipped profile leaves S10 off. `--remediate` or `step_remediate.enabled: true` turns it on, and `--stop-after s9` skips it with any profile. **The `vvaharness remediate` command runs fix mode by default**: pass `--mode report-only` to propose fixes. **On `via: cli`, report-only mode can still edit source**: list only `Read` and `Grep` in `step_remediate.allowed_tools`, or run on a copy ([Remediate](features.md#remediate-propose-or-apply-fixes)).

> [!WARNING]
> Run S10 on a copy of the target or on a clean working tree that no other process writes to. Before each case, the harness snapshots every file that `git status` reports as modified or untracked, and restores those snapshots on rollback. **Git-ignored files get no snapshot** (a local `.env` is one), unless a finding names the file, so a rejected fix that edits another ignored file deletes it. Copy such files out first. The harness never runs your build or tests, so only your diff review shows whether a patched tree works.

### Policy gate

The pre-gate decides, per finding and before any model call, whether the CWE may be patched (for a merged finding, every CWE it carries must pass). `step_remediate.enforce_policy` is `true` in every shipped profile; `false` stops the pre-gate, the content check and the path gates.

The shipped `remediation_policy.yaml` has `default_action: allow` and empty `deny` and `deny_paths` lists. Outside `forbid_patch_paths` (`.git`, CI, hook and build files), **every CWE and every path is eligible**, and each run prints `⚠ effective policy is PERMISSIVE`. To restrict fix mode, add entries to `deny` or `deny_paths`, or point `step_remediate.policy_file` at your own policy. A finding with no CWE mapping gets guidance only ([Remediation policy](features.md#remediation-policy)).

### Controls during and after the session

| Control | What it does | What you do |
|---|---|---|
| No writes into `.git` | A write into any path with a `.git` component is refused, because a hook there runs commands on the host. On `via: cli`, deny rules do this when the `claude` build supports `--disallowedTools`; an older build only warns. | Update an older `claude` CLI before fix mode on `via: cli`. |
| Report-only fallback | A symlink that points outside the target, dangles or loops, or a non-git target above the snapshot limits, makes S10 print `[remediate] REFUSING fix mode` and run report-only, because an edit there could be neither detected nor reverted. **On `via: cli`, report-only keeps every edit tool that the profile lists.** The symlink check reads at most 20,000 files and 20,000 directories, and a check that it cannot finish also makes S10 run report-only. See [Guards](features.md#guards-that-run-before-and-after-an-edit). | Remove the link, or scan a git checkout or a smaller `--repo` subdirectory. |
| Write-time path jail | In fix mode, every route resolves each write target and refuses one outside the repository, a symlink or `.git` metadata, also through a link inside a directory that the symlink check skips. On `via: cli`, a PreToolUse hook passed with `--settings` does this. It runs under `python -I`, so a `vvaharness` package in the target cannot replace it, and S10 checks once that it blocks before it grants `Edit` and `Write`. A `claude` build without `--settings` gets no fix-mode session. | Keep the CLI current, and do not set `disableAllHooks` in user or managed settings on a host that runs fix mode. |
| Patch content check | It reads only the lines that a patch adds, in source files and in shell and PowerShell scripts. A hostile construct (authentication bypass, disabled TLS verification, dynamic code execution, network egress, credential read, reverse shell) reverts every file of the patch and records `Not Fixed`. A construct that only a person can judge, such as a removed security control, reverts the patch and records `Needs Review`. | Review constructs in other file types yourself. For `Needs Review`, read the case summary and `evidence/rejected.patch`. |
| Edit scope | A case may change only the finding's own file. An edit to another source file is kept and the finding goes to `Needs Review`. An edit to any other file type, or a change that no diff can show (a file that is not UTF-8), is reverted whole. | Review the kept edits before you commit them. |
| Workflow, marker, size and path checks | A patch is reverted if it adds a reusable-workflow reference under `.github/workflows/` that is not a full commit SHA already in the repository, writes a redaction marker into source, or exceeds the playbook size caps. An edit to a path that the policy forbids is reverted, but never a change inside `.git`. | A secret that the editor saw only as a marker needs a person to move it to configuration and rotate it. |
| No repository settings | On `via: sdk`, the session loads only your user-level settings and starts no MCP server from the target. On `via: cli`, S10 passes `--setting-sources user` and `--strict-mcp-config` when the build supports them. | Do not run S10 on a working tree whose `.git` came from someone you do not trust. Use the `sandbox` profile. |

The content check, the edit-scope check and the path gates form the post-gate. It runs on `scan` and `remediate` while `enforce_policy` is `true`, and it fails closed: if it fails, S10 reverts every file the case changed and records `Not Fixed`. The post-gate and S11 are automated checks, so a person must still review every S10 diff. The Python `remediate()` function runs no post-gate, so run it on a copy of the target ([Remediate and validate from code](sdk.md#remediate-and-validate-from-code)).

## Validation (S11) trust model

`vvaharness validate` and in-scan S11 run a read-only adversarial panel over the cases that S10 produced. It never modifies the target source and writes only under `security-remediation/` ([Validate](features.md#validate-review-fixes-independently)).

| Control | What it does | Why |
|---|---|---|
| Read-only sessions | Each persona runs in its own session with `Read`, `Grep`, `Glob` and five read-only fact tools, and no `Write`, `Edit`, `Bash` or sub-agent dispatch. On `cli` and `sdk`, `step_validate.allowed_tools` can narrow `Read`, `Grep` and `Glob`, but cannot remove the fact tools or add a tool. | A panel that reads untrusted code must not change it. |
| Only cases this machine remediated | A case qualifies only when the state store, outside the repository, holds its S10 record for the same case id and directory. | `security-remediation/` sits inside the repository, so a committed case file is untrusted input. |
| Staged copy without agent instruction files | The copy sits in a temporary directory outside the repository (`validate` refuses a `--workspace` inside it). It leaves out agent instruction files in every directory, VCS metadata and scan output, and skips links that leave the repository. | On `cli` and `sdk`, the session reads `CLAUDE.md` from its working directory and every parent directory. |
| Hints from the trusted profile only | Per-CWE bypass hints come from `validator_hints.yaml` in the profile's directory (`<config dir>/inputs/`, then `<config dir>/`), else the shipped file, never the working directory. | The target must not supply hints that steer the panel. |
| Bounded sessions | Each persona session has a 3600 s clock by default, on every route ([VVAH-E008](errors.md#vvah-e008-call-timed-out)). | A hung session must not hold the run. |

> [!IMPORTANT]
> **Know which endpoint receives finding data.** Every persona sends finding data to the API that `models.validate.orchestrator` resolves to through `provider`, or through its id when `provider` is unset. A role that you point at an OpenAI-compatible provider changes the egress target.

## Exploit verification trust model

Exploit verification (EV) is Beta and API only. When armed, it sends live HTTP requests, including real attack payloads, to a running service you point it at. It needs a Postman, OpenAPI or Swagger collection, checks only findings that map to an HTTP endpoint, and never compiles or runs the target's source.
[SECURITY.md](../SECURITY.md#exploit-verification-s6--a-second-egress-path) states the risks: the loopback limit, [live traffic on arming](../SECURITY.md#arming-it-is-already-live-traffic), the [stale `EV_API_COLLECTION` hazard](../SECURITY.md#a-stale-ev_api_collection-re-arms-it-silently), [filtered responses](../SECURITY.md#the-targets-responses-come-back-into-the-run-filtered) and [which credentials can reach the target](../SECURITY.md#which-credentials-can-reach-the-target). Usage: [Exploit Verification: Add Live API Evidence](features.md#exploit-verification-add-live-api-evidence).

This section adds the loopback check, credential paths and stored data. `PUT`, `PATCH` and `DELETE` stay closed in every shipped profile until you open them in a config file ([Arm and disarm](features.md#arm-and-disarm-exploit-verification)). A request whose path, query, body or headers hold a destructive token such as `drop table` or `rm -rf` is refused whatever the method. The reachability pass sends your collection's example bodies as written, with no token check, so keep destructive bodies out of the collection.

### How the loopback check works

The check runs before every request, for `EV_TARGET_URL`, the login and OAuth2 token URLs and `EV_OOB_URL`. A request is sent only after it passes.

- **Hosts.** The host must be `localhost` or a loopback IP literal such as `127.0.0.1` or `::1`. A name must resolve only to loopback addresses, and an unresolvable name is refused. Prefer an IP literal. When no collection endpoint passes, the run stops with exit code 2.
- **No redirects, no proxy.** One hardened HTTP client sends every request. It never follows a redirect (a `30x` to a remote host would pass a check that already ran) and ignores `HTTP_PROXY`, `HTTPS_PROXY` and similar variables (a proxy would take payloads off the machine while the URL still read as loopback).
- **Out-of-band listener.** The listener that confirms blind findings binds loopback. `EV_OOB_BIND` can widen that **inbound**, unauthenticated listener to other interfaces, which exposes the callback endpoint to your network. It does not change where EV sends.

### Credentials in the collection and on the wire

[Which credentials can reach the target](../SECURITY.md#which-credentials-can-reach-the-target) lists the channels. Four details complete it:

- The collection parser drops `Authorization` and `Cookie` headers and any header or query parameter with a credential-like name. It keeps request-body content, so a credential in an example body is sent.
- With mTLS, the client certificate goes to the target in the TLS handshake. The key and its passphrase stay on your host.
- A collection may name the auth scheme, never a value. A misspelled `EV_AUTH_STRATEGY` stops the run.
- A run logs in again when the target rejects its credential or it nears expiry. Each login sends your `EV_AUTH_*` credentials to the login URL. `max_reauth` (default 10) caps the successful re-logins.

### What exploit verification stores

The stored replay bundle behind `ev-replay` keeps the request side of each confirming exchange (payload-side headers, query parameters and body) **unredacted by design**, because a replay must re-send the request byte for byte. The response side is redacted and cut at 512 bytes. Your `EV_AUTH_*` credentials are not stored: they are applied at send time.
Whatever the attack request carried (a hardcoded secret found in the repository, or a secret that the collection supplied under an unrecognized header name) persists in the state database until a later run replaces it or you delete the run. `gc` prunes a scan's bundles, and `ev-replay` re-sends the newest scan's set.

## Report rendering: Markdown injection

A report field can carry attacker-controlled text: model output or a file name from the scanned repository. The renderer neutralizes that text, so it cannot forge a table row, heading or list item, hide or reverse text with zero-width or bidirectional characters, or close a code span to inject structure. S9 builds SARIF from the typed `FinalReport`, not from the Markdown, so report text cannot alter SARIF structure or locations.

## Hardening for less-trusted or sensitive targets

The in-process controls assume an authorized operator and a repository they trust. The further a target is from that, the more these steps matter. Layer them on the [deployment recommendations](../SECURITY.md#deployment-recommendations).

| Control | Why | What you do |
|---|---|---|
| Add host-level isolation | The jail runs in the tool's own process, not in the operating system, and bounds no CPU, memory or disk. It matters most for plain `via: cli` sessions. | Run in a disposable container or VM that exposes only the workspace, with quotas. The `sandbox:` profile does this per invocation. Its image has no `claude` CLI, so a contained run refuses a role on `via: cli` and S11 on `via: sdk` ([Container security posture](SBX.md#container-security-posture)). |
| Enforce the endpoint and git-host choice at the perimeter | A crafted repository reference or batch manifest can redirect a credentialed clone, or finding data, to an attacker-chosen host. | Restrict the scanner host at a proxy or firewall to the model endpoint and your git hosts, and use short-lived clone tokens. Under a sandbox, `sandbox.egress: mediated` applies a host allowlist ([Egress modes](SBX.md#egress-modes)). |
| Account for the one-time MITRE download | `setup` fetches reference data from two MITRE hosts unless the local database exists; `setup --refresh-mitre` fetches it again. | Allow those hosts, build the database offline (`VVAH_MITRE_CWE_ZIP`, `VVAH_MITRE_CAPEC_ZIP`), or set `VVAHARNESS_MITRE_DB` to one built elsewhere. A scan still runs without it, with less CWE and CAPEC guidance. |
| Treat manifests and injected context as trusted configuration | The `--repo-file` manifest and `batch.git_base_url` decide what is cloned, and injected files (`inject.cmdb_file`, `inject.cve_file`, `inject.controls_file`) steer threat-model and severity context. | Never run ones from an untrusted party. |
| Verify scan coverage | A model-proposed exclusion can narrow what is scanned, although a deterministic veto rejects one that would erase a whole source language. | Keep AI auto-exclusion off (every shipped profile does; `--no-auto-step1` forces it), set the scope explicitly, and review the excluded paths in the report. |
| Remember that findings can be steered both ways | Prompt injection in the repository can suppress real issues or fabricate false ones. The S2, S4, S6, S8 and `vvaharness dedup` prompts say that repository text is data, never an instruction, but a planted comment can still sway a verdict. | Confirm that the expected high-risk components were covered. Never feed raw output into gating, ticketing or merge decisions without human review. |
| Do not rely on a dollar cap | `max_budget_usd` is not enforced on every route. | Bound work with `max_turns`, model-call limits and stage deadlines. [Models](models.md#route-specific-behavior) lists which routes enforce the cap. |

## What not to scan

[What not to scan](../SECURITY.md#what-not-to-scan) lists the repositories to avoid. Two more cases:

- **Code you may not share with your model provider.** Redaction reduces exposure and does not remove it.
- **Realistic test fixtures.** Sample card numbers, keys and tokens can still reach the model, because the detectors favor precision over masking clearly fake values. Replace them with synthetic values before you scan.

> [!IMPORTANT]
> Findings are model-generated triage candidates, not confirmed vulnerabilities. Human review is required. See [Operator responsibility and authorized use](../SECURITY.md#operator-responsibility-and-authorized-use).
