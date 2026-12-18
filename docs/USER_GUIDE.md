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

# vvaharness user guide

Install vvaharness, run a first scan, tune it and read what it writes. This guide is for operators who run scans on a workstation or in CI.

> [!IMPORTANT]
> **Findings and fixes are model-generated triage candidates**, not confirmed vulnerabilities or production-ready patches. Two scans of the same repository can differ. A person must review every finding and every fix. Read [limitations.md](limitations.md) before you rely on a result.

**Start here**

1. [Install and check readiness](#1-install-and-check-readiness).
2. [Run a detection-only scan](#run-a-detection-only-scan). It never edits your source.
3. [Read Scan Health first](#read-scan-health-first), then the findings.

---

## <a id="install-and-readiness"></a>1. Install and check readiness

**You get** a working install and a green readiness check. **Do this once** per machine.

### Install

| Requirement | Detail |
|---|---|
| Python | 3.11 or newer. The CLI exits with an error on an older interpreter. |
| Platform | macOS arm64, Linux x86_64 or aarch64 with glibc 2.34 or newer, or Windows amd64. The bundled code-graph engine ships wheels for these platforms only. Other platforms are unsupported. |
| Tools | `uv` for the `uv sync` path below (else `pipx` or `pip`). `git` for remote repositories in a `--repo-file` sheet, for every diff flag except a lone `--force-full`, and for the commit that `--resume` compares; a local, non-git directory needs none of these. Docker only for the Beta sandbox ([SBX.md](SBX.md#requirements)). |

Install from a checkout of the repository. The code-graph engine is part of the package, so no extra package index is needed.

```bash
git clone https://github.com/visa/visa-vulnerability-agentic-harness
cd visa-vulnerability-agentic-harness
uv sync
uv run vvaharness setup
```

Other paths, from the repository root: `pipx install .` (isolated global command), `pip install .` (active virtual environment), `pip install -e .` (editable) and `pip install '.[sandbox]'` (sandbox support). Create and activate a virtual environment before `pip install` (`python3 -m venv .venv`, then `source .venv/bin/activate`; on Windows PowerShell, `.\.venv\Scripts\Activate.ps1`). If a TLS-intercepting proxy stops `uv` from verifying its package index, run `uv sync --system-certs` (or `UV_SYSTEM_CERTS=1`) so uv uses the operating system's certificate store; an older uv without that flag takes `uv sync --native-tls` (`UV_NATIVE_TLS=1`). If the shell does not find `vvaharness`, run `python3 -m vvaharness ...`.

### Credentials and `.env`

**Put credentials in environment variables or in a local `.env`. Never put them in a profile.** A config load fails when a secret-named variable expands into any key other than `sdk.api_key`, `openai.api_key`, `batch.git_token` or `output.ingest_token`. See [Config interpolation](security.md#config-interpolation).

Copy the template, fill in the keys you need, and keep the file out of version control and readable by you only. The loader refuses a group- or world-writable file.

```bash
cp .env.example .env
chmod 600 .env
$EDITOR .env
```

`.env.example` ships in the repository, not in a `pip` or `pipx` install. `vvaharness setup --write-env` creates `.env` from `./.env.example` when none exists in the current directory, or with only the gateway and CA lines that `setup` detected.

**Which credential a role uses.** Each route (`via`) reads its own variables. A shell-exported variable wins over the same variable in `.env`.

| Route or stage | Read first | Fallback |
|---|---|---|
| `via: deepagents` with `provider: anthropic`: S2, S4, S6, S8 and the exploit-verification roles (every role of the shipped profiles) | `sdk.api_key` and `sdk.base_url`. The shipped profiles fill them from `ANTHROPIC_SDK_API_KEY` and `ANTHROPIC_SDK_BASE_URL`. | `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` (one, not both), and `ANTHROPIC_BASE_URL`, when the `sdk:` value is empty |
| `via: sdk` | `sdk.api_key` | `ANTHROPIC_API_KEY`, then `ANTHROPIC_AUTH_TOKEN`, only when every configured role is on `via: sdk` or `via: deepagents` |
| `via: cli` | A login of the `claude` CLI (run `claude`, then `/login`), or `CLAUDE_CODE_OAUTH_TOKEN` | None. An `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` in the environment passes through to the CLI, which applies its own precedence. |
| `via: openai`, and `via: deepagents` with `provider: openai` | `openai.api_key` (shipped profiles: `OPENAI_API_KEY`) and `OPENAI_BASE_URL`. A third-party endpoint needs `OPENAI_BASE_URL`, and one value serves every OpenAI-compatible role. | None |
| S10 `remediate` and S11 `validate` on `via: deepagents` with `provider: anthropic` | `ANTHROPIC_API_KEY` from the environment | `ANTHROPIC_AUTH_TOKEN` |

A role on `via: cli` or `via: openai` withholds the `via: sdk` fallback, and the scan then stops with exit `1` until `sdk.api_key` is set. The start gate of S10 and S11 reads the environment only: without a key, a scan skips the stage with a warning. Once started, S10 reads the `sdk:` block first, and S11 never does. On another route, S10 and S11 follow that route's row.

> [!IMPORTANT]
> **Leave `ANTHROPIC_SDK_API_KEY` and `ANTHROPIC_SDK_BASE_URL` commented out unless a `via: sdk` role needs them.** A filled value wins for detection on the shipped profiles. Detection then bills that key and sends its requests to that endpoint, whatever `ANTHROPIC_API_KEY` says. For S10 and S11 on `via: deepagents` with `provider: anthropic`, only `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` from the environment starts the stage, whatever `ANTHROPIC_SDK_API_KEY` holds.

#### Which `.env` file is loaded

The CLI loads one `.env` and prints `[env] loaded <path>`. No `source` step is needed.

- **First trusted file wins.** It checks the current directory, then your home directory, and uses the first file that passes. It never searches parent directories, which can belong to someone else. A variable that you exported in the shell wins over `.env`, because the shell is the more deliberate choice.
- **Ownership.** On POSIX, the file and its directory must belong to you and must not be group- or world-writable, and a symlink to a file in another directory is skipped, because the link can point at content that you did not write. Another user could otherwise plant credentials or a gateway URL.
- **Scan targets.** A `.env` inside a scan target (the `--repo` path, each local `--repo-file` entry, each directory staged under `--workspace`) is ignored, because a scanned repository is untrusted input.
- **Tracked files.** A `.env` in the current directory is ignored when the enclosing git repository tracks it, or when that repository's index is missing or unreadable, because a cloned repository can commit a `.env`. `~/.env` is not checked for this.
- **Override.** `VVAHARNESS_ALLOW_CWD_CONFIG` (any non-empty value) lifts the target and tracked-file rules, not the ownership check. It lifts both refusals at once, so prefer `~/.env` or an explicit `--config`.

> [!WARNING]
> **Run every command from a directory you trust.** The tracked-file check reads only the files that the git index lists. A directory without `.git` (an extracted archive or a plain copy), and a file that a script writes after the clone, have no index entry to check. Keep `.env` outside every repository you scan.

Leave an optional variable commented out in `.env` instead of blank: a trailing `# note` on a line with no value becomes the value. Gateways, private CAs and mTLS: [models.md](models.md#connect-through-a-gateway-or-private-ca).

### Check readiness with `setup` and `doctor`

**You get** a list of what is ready and what blocks a scan. **Run** `setup` once, and `doctor` after every change to credentials or routes.

| Command | What it does | Spends tokens |
|---|---|---|
| `vvaharness setup` | Runs the readiness checks, builds the MITRE reference database if it is missing, and prints a recommended profile when it can match one to your credentials. Exits `1` on a blocking issue. `setup help`, `-h` and `--help` print usage only. | No |
| `vvaharness doctor --config <path>` | Runs the same checks, then sends one short live request per model and route that the run would call. Exits non-zero on a blocking issue or a failed request. | Yes |
| `vvaharness doctor --cache-probe --config <path>` | After a passing check, tests prompt-cache behavior per route. It prints a token estimate first (about 65,000 to 70,000 tokens per model). It never runs during a scan. | Yes |

- **Idle models.** `doctor` skips a model that the run never calls: the exploit-verification models unless exploit verification is armed (`EV_API_COLLECTION` set, or `enabled: true`), and `models.chain` when `step8.agent_chains` is off. A missing credential for one is a warning, not a blocking issue.
- **Exploit-verification target.** When exploit verification is armed, `setup` and `doctor` block unless `EV_TARGET_URL` is an `http://` or `https://` URL on loopback (an unreachable port warns). They do not read the collection or send the target an HTTP request. See [Arm and disarm exploit verification](features.md#arm-and-disarm-exploit-verification).
- **Sandbox.** With a `sandbox:` profile, `doctor` adds these rows (see [SBX.md](SBX.md#check-readiness)):
  - `sandbox (docker)` and `sandbox daemon`: the `[sandbox]` extra and a Docker daemon must be present (blocks); a remote daemon warns.
  - `sandbox image`: the image must exist locally, because `doctor` never pulls (blocks); a version that differs from the installed vvaharness warns.
  - `sandbox egress proxy` (`mediated` or `scoped`): the proxy image must exist locally, and a malformed endpoint variable blocks. The row lists the allowed hosts.
  - `sandbox upstream proxy` (only with `sandbox.upstream_proxy`): a refused proxy setting blocks.
  - `sandbox model routes`: blocks when a role that `scan` calls is on `via: cli` (or has no `via`), or S11 is on `via: sdk`, because the image has no `claude` CLI.
  - `state dir filesystem`: warns when the state directory is on a network filesystem.
  - `sandbox EV egress` and `sandbox EV reachability` (exploit verification armed): `egress` must be `open`, or `scoped` with the `ev` grant, and the target port must answer.
- **Profile choice.** If `setup` names no profile, start with `default`: a plain `ANTHROPIC_API_KEY` with no `claude` CLI is enough, and `setup` prints no recommendation for it. An `OPENAI_API_KEY` alone fits no shipped profile; see [Run a role on an OpenAI-compatible endpoint](models.md#run-a-role-on-an-openai-compatible-endpoint).

`setup` flags: `--config <path>` checks this profile instead of the auto-selected one.

- **`--write-env`** creates `.env` from `./.env.example`. It never overwrites an existing `.env`.
- **`--refresh-mitre`** rebuilds the MITRE CWE and CAPEC reference database at `~/.vvaharness/reference/mitre.db`. A scan only reads it. See [MITRE CWE and CAPEC reference data](architecture.md#mitre-cwe-and-capec-reference-data).
- **`--install-agents`** writes operating instructions for AI coding assistants, and never overwrites a file. It always writes `AGENTS.md` and `.github/copilot-instructions.md` in the current directory. For each CLI on `PATH` it adds: `claude`: `CLAUDE.md` and `~/.claude/skills/vvaharness/SKILL.md`; `gemini`: `GEMINI.md`; `bob`: `~/.bob/skills/vvaharness/SKILL.md`.

`init` is an alias of `setup`. The first `setup` downloads the MITRE CWE and CAPEC catalogs once. To stay offline, set `VVAH_MITRE_CWE_ZIP` and `VVAH_MITRE_CAPEC_ZIP` to local zip files.

### Estimate before you scan

```bash
vvaharness estimate --repo <path> [--config <file>]
```

**You get** a scope preview with no model call and no spend. It prints:

- The in-scope file count and the bytes, with about `bytes / 4` source tokens.
- A heuristic S1 to S9 input budget: 250,000 to 1,000,000 tokens plus 5 to 20 times the source tokens.
- The per-session caps of S2, S4 and S6 under the config: turns, model calls (`unmetered` when `0`) and graph calls (S6 per finding). S2 caps grow with repository size, and the S2 coverage gates raise them. Model calls bind only on `via: deepagents`. See [Session limits](#session-limits).

The budget is not a forecast or a spend cap, and S10, S11 and exploit verification cost extra. The scope is counted before config deduplication and the optional survey. For the final inventory, run `scan --stop-after s3`, which spends tokens.

---

## 2. Run a scan

**You get** a Markdown report, SARIF and `findings.json` in `<repo>/security-scan/`. **Use** the detection-only scan below for a first run.

### Run a detection-only scan

> [!WARNING]
> **A scan sends target source to the model provider and spends real tokens.** Scan only code that you are authorized to scan. Read [Data sent to the model provider](security.md#data-sent-to-the-model-provider) and [What not to scan](security.md#what-not-to-scan) first.

1. Preview the scope: `vvaharness estimate --repo <path>`
2. Run detection only:

   ```bash
   vvaharness scan --repo <path> --stop-after s9
   ```

3. Open `<path>/security-scan/` and read the report. See [6. Output](#6-output).

Add `--application-id <id>` when you have an application inventory (CMDB) file. See [Add context: CMDB, design controls and known CVEs](#add-context-cmdb-design-controls-and-known-cves).

> [!NOTE]
> `--stop-after s9` is the safe first run on any profile. It skips S10 and S11, which a local overlay can enable and which can edit target files in fix mode. It does not turn off exploit verification or the report upload, because both run before the stop point. To send no report upload, leave `VVAHARNESS_INGEST_URL` unset. To send no exploit traffic, follow [Arm and disarm exploit verification](features.md#arm-and-disarm-exploit-verification).

Before any stage runs, the scan checks that each role it can reach has a credential, then sends one short live request per model and route, which spends tokens. A missing credential for a detection role stops the scan with exit `1`. A credential that only S10 or S11 needs prints a warning, and that stage later prints `[s10] DISABLED` or `[s11] DISABLED` and skips. Scripts branch on the exit code, not on log text: see [Exit codes](architecture.md#exit-codes).

### Commands

`vvaharness` with no command prints help. `vvaharness --repo <path>` is the same as `vvaharness scan --repo <path>`.

| Command | What it does | Changes your source? |
|---|---|---|
| `scan` | Runs the pipeline on one repository or a batch. | Only with `--remediate` or an enabled `step_remediate`. |
| `remediate --repo <path>` | Fixes the findings of a prior scan: `--mode fix` (default) applies minimal diffs, `--mode report-only` proposes them, but on `via: cli` it can edit too. See [Remediate](features.md#remediate-propose-or-apply-fixes). | Yes in `fix` mode. On `via: cli`, also in `report-only`. |
| `validate --repo <path>` (alias `s11`) | Reviews remediated fixes with a panel of personas. See [Validate](features.md#validate-review-fixes-independently). | No. It writes decisions into the case files under `<repo>/security-remediation/`. |
| `dedup --repo <path>` | Compares one recorded scan with older scans of the same repository. See [Compare scans with dedup](features.md#compare-scans-with-dedup). | No. It writes one SARIF file and records nothing in the state store. |
| `ev-replay --repo <path>` | Re-sends the stored exploit-verification requests to a redeployed target. **It sends live traffic.** See [Re-check a fix](features.md#re-check-a-fix-with-ev-replay). | No. |
| `setup`, `doctor`, `estimate` | Readiness and scope. See [section 1](#1-install-and-check-readiness). | No. |
| `gc` | Prunes old scans from the state store. See [Resume and clean up](#resume-and-clean-up). | No. |
| `--version` | Prints the installed version. | No. |

> [!WARNING]
> **`remediate` edits files in the target by default.** Run it only on a checkout you can revert, on the commit the scan reported on. `--remediate` enables S10 only, never S11.

Flags of the other commands:

| Command | Flags |
|---|---|
| `remediate` | `--config <file>` (else `./config.yaml`, else the packaged `default.yaml`), `--top <N\|all\|*>`, `-i`/`--interactive` (pick findings from a menu), `--resume`, `-v`/`--verbose` (prints the prompt and the raw model reply per finding, so it prints scanned source to the terminal). |
| `validate` | `--config <file>`, `--finding <case_id>` (repeatable), `--all`, `--max-findings <n>`, `--workspace <path>`, `--resume`, `--scan-report <file.md>` (the combined report to enrich; else the newest one in `security-remediation/`). |
| `ev-replay` | `--config <file>`. |

Two global flags work with any command: `--log-level <level>` (`debug`, `info`, `warning`, `error` or `critical`; default `warning`; also `VVAHARNESS_LOG_LEVEL`) and `--log-file <path>` (append the log as JSON lines; stderr then shows only `WARNING` and above; also `VVAHARNESS_LOG_FILE`). `error` or `critical` hides warnings in both places. Progress and stage lines ignore `--log-level`.

### `scan` flags

Exactly one of `--repo` and `--repo-file` is required.

| Flag | Effect |
|---|---|
| `--repo <path>` | Scan one local checkout. |
| `--repo-file <file>` | Batch mode. See [Scan many repositories](#scan-many-repositories). |
| `--config <file>` | Use this config. See [How a config is selected](#how-a-config-is-selected). |
| `--repo-name <slug>` | Module name for report file names and the SARIF `repositoryName`. Single repository only. Default: the directory name. |
| `--application-id <id>` | Application id for CMDB lookup, environmental severity and the SARIF `applicationId`. |
| `--workspace <dir>` | Where batch mode clones remote repositories. Default `./batch-workspace`. |
| `--keep-clones`, `--group-by-app` | Batch only. See [Scan many repositories](#scan-many-repositories). |
| `--resume` | Reuse the checkpoints of this path's last scan. See [Resume and clean up](#resume-and-clean-up). |
| `--stop-after <stage>` | Stop after `clone`, `ev`, or `s0` to `s11`. See the note below the table for `clone` and `ev`. |
| `--remediate` | Run S10 in fix mode after detection. It can edit target source. It ORs with `step_remediate.enabled` and never enables S11. |
| `--top <N>` | With S10 enabled: remediate only the `N` highest-CVSS findings. Default 5. `all` or `*` selects every finding. |
| `--force` | Let in-scan S10 run when git `HEAD` moved since the report. Without it, S10 refuses, because line numbers may no longer match. |
| `--skip-preflight` | Skip the credential check and the live requests at start. It does not bypass authentication. Under a `sandbox:` profile it does not skip the check of model routes that the image cannot run ([SBX.md](SBX.md#credentials-in-the-container)). |
| `--step1-config <file>` | Apply an explicit scope overlay (`exclude_dirs`, `exclude_exts`, `exclude_globs`, `max_file_kb`, `config_dedup`). Lists append to the config's `step1`. A missing, malformed, non-UTF-8 or over-1 MiB overlay exits `2`. |
| `--auto-step1` | Survey each target with a model to derive a scope overlay, and apply it before S1. Ignored when `--step1-config` is given. Off in every shipped profile: the overlay can differ between runs on the same code. |
| `--no-auto-step1` | Force the survey off, whatever the config says. Cannot be combined with `--auto-step1` (exit `2`). |
| `--semgrep-report <file>` | Verify an existing `semgrep --json` report instead of discovering findings. Single repository, fresh full scan only: it refuses `--resume` and the diff flags. A missing, malformed or empty report exits `2` before any model spend. See [Verify Semgrep findings you already have](integrations.md#verify-semgrep-findings-you-already-have). |
| `--s6-progress-file` | Write an S6 progress file after each verification, to `$VVAHARNESS_STATE_DIR/s6_progress/<repo_id>/s6_progress.json`. |
| `--diff-base <ref>`, `--diff-file <path>` | Diff scan: investigate only what changed, from a git ref or a patch file. Mutually exclusive. Single repository only. |
| `--diff-reference <path>` | Diff scan: a prior `findings.json` used as the baseline for `new`, `existing`, `resolved` and `regressed`. |
| `--force-full` | Run a full scan whatever the diff inputs say. |
| `--no-sandbox` | Run on the host although the profile has a `sandbox:` block. It removes the container boundary, so use it only for a target you trust. `remediate`, `validate` and `ev-replay` accept it too. See [SBX.md](SBX.md#how-it-works). |

<a id="diff-scans"></a>`--stop-after clone` stops after batch cloning and implies `--keep-clones`. A single `--repo` scan has nothing to clone: it runs every stage and skips the startup preflight. `--stop-after ev` runs the exploit-verification collection check, then stops before the code graph build and S0. It sends live requests and needs `EV_API_COLLECTION` (or `--resume`). The diff flags are explained in [Scan only what changed](features.md#scan-only-what-changed). A batch run with any diff flag exits `2`.

### Scan many repositories

**You get** one scan per sheet row and a `batch_summary.md`.

```bash
vvaharness scan --repo-file repos.csv --workspace ./scans --group-by-app --keep-clones
```

A `.csv` sheet has a header with `AppID`, `RepoName` and optionally `Path` (case-insensitive; `application_id` and `repository_name` also work). A `.txt` sheet has one `application_id,repository_name,path` per line, and a line that starts with `#` is a comment.

```csv
AppID,RepoName,Path
1001,payments-api,https://git.example.com/org/payments-api.git
1002,billing-ui,/srv/checkouts/billing-ui
```

A `Path` is a git URL or a local directory. A blank `Path` is built from `batch.git_base_url`; without that key, it is an error. A sheet is capped at 200,000 rows and 64 MiB, and a bad row stops the batch with exit `2` before any scan starts. See `inputs/repos.example.csv`.

- **`GITHUB_TOKEN` and `GIT_BASE_URL`:** the shipped profiles expand them into `batch.git_token` and `batch.git_base_url`. Put them in `.env`. Read the warning below first.
- **`batch.skip_repo_patterns`:** case-insensitive globs on `RepoName`. A match is never cloned or scanned.
- **`--group-by-app`:** clone every repository of one `AppID` under `<workspace>/<AppID>/` and run one scan over that folder.
- **`--keep-clones`:** without it, a remote clone is deleted after its scan, except `output.preserve_on_cleanup` folders (default `security-scan` and `security-remediation`). Local entries stay.

> [!WARNING]
> **`batch.git_token` goes into the clone URL of every `http://` or `https://` row, on any host.** Only a URL that already carries credentials is left alone. An `http://` row sends the token in clear text, and a row on a host you do not control hands the token to that host. List only `https://` rows on hosts you trust with the token, and make `GIT_BASE_URL` an `https://` URL too. Use a short-lived, read-only token. Git stores the token in plain text in the `.git/config` of each clone, so a clone that stays on disk (`--keep-clones`, `--stop-after clone`, or a cleanup that leaves files behind) keeps it. Rows that start with `ssh://` or `git@` never receive it. See [Hardening](security.md#hardening-for-less-trusted-or-sensitive-targets).

A failed repository does not stop the batch. An authentication or proxy error, or an unusable state store, does: every remaining repository would fail the same way. Exploit verification is single-repository only: under `--repo-file` it is off, with a warning on stderr (also for a batch `--resume`), and `step6_exploit_verification.enabled: true` is refused with exit `2`.

### Resume and clean up

**You get** a way to continue a scan without repeating finished stages, and to prune old state. **Use `--resume`** only on unchanged source.

#### Resume a scan

Each scan has its own `scan_id` and checkpoints in the state store, `$VVAHARNESS_STATE_DIR/vvaharness.db` (default `~/.vvaharness/state`). The `repo_id` derives from the resolved absolute path and groups the scans of one checkout. `--resume` starts a new scan that reads the stages it has not run from the newest scan of that path with a checkpoint. A scan without `--resume` inherits nothing. Every `--resume` rebuilds the code graph.

> [!WARNING]
> **`--resume` trusts that the source is unchanged.** It compares only the git `HEAD` commit. When `HEAD` moved, it warns and re-runs every stage. It does not detect uncommitted edits or changes in a non-git target. After editing the source, omit `--resume`. A diff scan's `--resume` also reuses nothing when its scope inputs changed: [Resume a diff scan](features.md#resume-a-diff-scan).

Checkpoints are per stage, not per unit, so a resume can repeat a whole stage. S4 saves one checkpoint when all its units finish, so a scan cut off in S4 re-runs S4 in full. So does an S4 checkpoint with an unresolved unit failure (a transport or authentication halt, a parse failure or a missing outcome record). A stage that re-runs invalidates every later stage through S8 for the rest of that resume. A threat model that came back empty, or an S2 failure, re-runs S2. The tokens and time of a repeated stage are real, because the model-side cache is short-lived.

#### State store upgrades

The first time a newer release opens an older store, it upgrades the schema in one transaction and writes a copy, `vvaharness.db.pre-v<N>.bak`, beside it. Keep that copy as private as the store: it holds source snippets of every earlier scan. A failed upgrade leaves the store unchanged. A store written by a newer release is refused with `has schema v<N>, newer than this release reads`: install the release that wrote it, or move `vvaharness.db` aside to start a new history.

#### Prune state with `gc`

```bash
vvaharness gc --dry-run
vvaharness gc
vvaharness gc --repo <path>
```

`--max-age-days <N>` (default 5) deletes scans older than `N` days, and `--keep-runs <N>` (default 100) keeps only the `N` newest. `--repo <path>` evicts this path and every scan of it, whatever its age, and ends its findings history; it exits `2` while a contained command uses the path (`--run` is a deprecated alias). `--dry-run` shows what would be deleted.

Each repository's newest recorded scan always stays, so `dedup` has a scan to compare, and so does a scan that a kept scan resumed from. Deleting a scan removes its checkpoints, findings, threats and replay data, and the S10 records that `validate` trusts. Run `--dry-run` first. An uncontained scan takes no lock, so use `--repo` only when no scan of that path runs. `gc` never deletes a `.pre-v<N>.bak` copy; each run names the copy and its removal command.

---

## 3. Pipeline stages

**You get** the map from a stage id to its job and model role, to read progress lines and pick `--stop-after`. Stage contracts are in [architecture.md](architecture.md#stage-contracts).

For scans that proceed past the EV readiness gate, S0 runs on every shipped profile, after the code graph build and the optional S1 survey (`--auto-step1`), and before S1. S0 makes no model call. The package's built-in security rules find its entry points and sinks while the graph is built, and no config key or environment variable adds rules to it. There is no supported
`step0.enabled` switch.

| Stage | Model role | What it does |
|---|---|---|
| S0 seed | None | Reads entry points and sinks from the code graph. |
| S1 preprocess | None | Injects CVE and control data, merges the S0 seed, and derives modules and notes. The optional S1 survey (`autoexclude`) is a separate model call that runs before S0. |
| S2 threat model | `threatmodel` | Builds assets, trust boundaries and ranked threats. No threat is cut, so S3 and S4 work grows with the threat count. |
| S3 decompose | None | Makes one unit per ranked threat, and sweep units for the enriched sites (see [Site categories](architecture.md#site-categories)) that no threat names. |
| S4 deep dive | `deepdive` | Finds weaknesses per unit; one session processes up to 4 units. |
| S5 prefilter | None | Drops findings whose file or line does not exist or that a gate rejects, moves each finding onto its sink, call or line, and collapses findings of one weakness at one anchor into one finding and keeps each collapsed site as an "Also at" location (a duplicate it cannot match stays). It adds no findings. |
| S6 verify | `verify` | Issues a `TRUE_POSITIVE` or `FALSE_POSITIVE` verdict and a CVSS score per finding. Only `TRUE_POSITIVE` findings continue. Optional exploit verification (Beta, API only) runs alongside. |
| S7 dedup | None | Merges the verified findings of one place that S6 judged to be one control into one finding with tags. Every other finding passes through, so some duplicates remain. |
| S8 chain | `chain` (unset: `verify`) | Ranks findings, builds attack chains, and reviews each window of related findings in a read-only session. Produces the `FinalReport`. |
| S9 SARIF | None | Writes SARIF 2.1.0 from the typed report, and uploads the report if an ingest endpoint is configured. |
| S10 remediate (off in every shipped profile) | `remediate` | Proposes a fix per finding and, in fix mode, edits source. Writes a case per finding. |
| S11 validate (off in every shipped profile) | `validate.*` (`orchestrator` sets the panel route) | Reviews each fix in read-only persona sessions and records a decision in the case. The third persona starts only when the first two disagree on a gate. |

A finding is dropped for a stated reason (`FALSE_POSITIVE`, `UNCONFIRMED`, `VERIFY_ERROR`, `GUARDRAIL_BLOCKED`, `DUPLICATE` or `EXCLUDED`) and listed in the report's dropped-findings appendix. See [How a finding is kept or dropped](architecture.md#how-a-finding-is-kept-or-dropped).

---

## 4. Models and profiles

**You get** a working route per role from a shipped profile. **Do** pick a profile first, then change a role only if you must. Each role has its own `{id, via}` node, plus `provider` on a `via: deepagents` role. `via` names the route: `cli`, `sdk`, `openai` or `deepagents`. See [Routes at a glance](models.md#routes-at-a-glance), [Roles and their default route](models.md#roles-and-their-default-route) and [Choose a model](models.md#choose-a-model).

### Shipped profiles and switching routes

Three ready profiles live in `vvaharness/config/profiles/`: `default.yaml`, `semgrep.yaml` and `advanced.yaml`. Run `vvaharness setup`: its recommendation is a starting point based on your credentials. Then check the profile you chose and resolve its warnings:

```bash
vvaharness setup --config vvaharness/config/profiles/<profile>.yaml
```

Select a profile per run with `--config`. Without it, [the first match wins](#how-a-config-is-selected).

| Profile | What it sets | Use when |
|---|---|---|
| `default` | Deterministic S0. Every model role on `via: deepagents` with one model id. Every stage with an `effort` setting runs at `high`, except S11, which sets none. S10, S11 and exploit verification are off. | You have `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`. This is the built-in default; pass no flag. |
| `semgrep` | `default` plus the Semgrep plugin, which adds read-only Semgrep graph tools to S2, S4 and S6. | You want Semgrep results available during investigation. Install `semgrep` on `PATH`, and use the credential of `default`. Run it with `--config vvaharness/config/profiles/semgrep.yaml` from the repository root. See [Run Semgrep inside a scan](integrations.md#run-semgrep-inside-a-scan). |
| `advanced` | Behaves exactly like `default`, with every knob listed and described. | You want to see and edit every setting in one file. Copy it to `./config.yaml` (read the warning below first), or put only your changes in `config.local.yaml`. |

A fourth profile, `sandbox.yaml` (Beta), runs the command inside a Docker container that reaches only its model endpoints (`egress: mediated`). It needs Docker, the `[sandbox]` extra and locally built images. S10 and S11 are off, and it sets no stop point, so pass `--stop-after s9` for a detection-only first run. Exploit verification needs a copy set to `egress: scoped` with the `ev` grant. See [SBX.md](SBX.md#quick-start).

> [!WARNING]
> **A copied profile loses the CVE, controls and CMDB inputs until you fix its `inject.*` paths.** The shipped profiles point `inject.*` at `../../../inputs/`, relative to their own folder. That reaches your checkout's `inputs/` only when vvaharness runs from the checkout (`uv sync` or `pip install -e .`). A copy in another folder, or a shipped profile in a `pip install .` or `pipx install .` install, resolves those paths to nothing, and the scan skips the enrichment. Only a missing CMDB file prints a warning; the other two show as `injected: 0 CVEs, 0 controls`. After you copy a profile, change the paths to `./inputs/` or to absolute paths.

To pin your choice, copy a profile (`cp vvaharness/config/profiles/default.yaml ./config.yaml`) and run `vvaharness doctor --config ./config.yaml`. To change a role's model or route, edit the `models:` block of your copy, or of a `config.local.yaml` beside it, then run `doctor` again. See [Change a role's model or route](models.md#change-a-roles-model-or-route).

---

## 5. Configuration

**You get** control over scope, limits and behavior without editing the package. **Start** from a shipped profile and change only the settings you need.

### How a config is selected

The first match wins: `--config <path>`, then `./config.yaml` in the current directory, then the packaged `default.yaml`. If the enclosing git repository tracks `./config.yaml` or its `config.local.yaml`, or that repository's index is missing or unreadable, the packaged default applies and a warning names the file. Pass `--config ./config.yaml` to use a tracked profile on purpose.

<p align="center">
<img src="images/config-resolution.svg" alt="The scan selects one config file, first match wins; then the local overlay, variable fill and step1 overlay layer on to give the effective config." width="820">
</p>

The config is built in layers: the built-in step defaults, the selected file, a `config.local.yaml` beside it (deep-merged), and `${NAME}` placeholders filled from the environment. A scan then adds one scope overlay (`--step1-config`, or the one that `--auto-step1` derives), whose lists append to the config's `step1` lists. With no `--config` and no usable `./config.yaml`, the overlay file is inside the package; to keep it in a folder you own, copy the profile there and pass `--config`.

- **Overlay trust.** The overlay must belong to you (or root) and must not be group- or world-writable on POSIX, or the load fails, because it can change model routes, endpoints, TLS and tool permissions. The command prints `config overlay: <path> applied (overrides: ...)`; credential keys show only `set` or `unset`.
- **`VVAHARNESS_NO_LOCAL_CONFIG`** (any value) skips the overlay for a reproducible run. Only the process environment sets it: a value in `.env` is ignored with a warning.
- **Scan targets.** A scanned repository is untrusted. An explicit `--config` inside a scan target is a hard refusal (exit `2`). An auto-detected config inside a target falls back to the packaged default with a warning, and one whose directory contains the target is refused.
- **`VVAHARNESS_ALLOW_CWD_CONFIG`** (any non-empty value) lifts the target rules and the tracked-file rule for `./config.yaml`, not the overlay check. Set it only for a target you trust.

Every command that loads `.env` or a config applies these rules, and checks the targets listed in [Which `.env` file is loaded](#which-env-file-is-loaded).

### Override a profile safely

Copy a shipped profile instead of writing a config. Keep your overrides in a `config.local.yaml` beside the copy, then run `vvaharness doctor --config ./config.yaml`.

- **Placeholders:** `${NAME}` reads an environment variable. `${NAME:-default}` uses `default` when the variable is unset or empty.
- **Relative paths:** paths for `inject:` files and `step_remediate.policy_file` resolve against the selected config file's directory, not against `.env` or the scanned repository.
- **Retired keys:** a key that this release no longer reads prints one `WARN [config]` line naming the file and keys. Delete them.
- **Yes/no settings:** every yes/no key (for example `step2.file_coverage`, `safe_mode`) takes an unquoted `true` or `false`. Any other value, including a `${VAR:-false}` default, stops the load with an error that names each bad key.

> [!WARNING]
> **Copy a profile from this release, not from an older one.** A config copied from a 1.6.0 or older profile can keep keys that do harm. `step8.max_turns` below 3 leaves each chain-review window no room to look anything up. `step6_exploit_verification.allow_state_changing_methods: true` lets an armed exploit verification send `PUT` and `PATCH`. Each command that loads such a config prints a `WARN [config]` line naming the file. Delete the keys for the defaults, and compare your [Session limits](#session-limits).

### Session limits

**Keep the defaults unless a measured run hits them.** Every S2, S4, S6 and S8 session has a cap on model calls, a cap on turns and a clock on wall time. The bounds stop a stuck session and cap spend.

| Stage | Model-call cap | Turn cap (`max_turns`) | Session clock (s) |
|---|---|---|---|
| S2 `step2` | `max_model_calls` 64 | 128 | `deadline` 1800. Call clock `timeout` 2400. |
| S4 `step4` | `max_model_calls` 50, plus one per extra unit in a batch | 100 | `deadline` 1800 |
| S6 `step6_verify` | `max_model_calls` 50, plus one per extra finding in a batch | 100 | `batch_deadline` 1800. `batch_wall_clock_ceiling` 2400 splits a stuck batch. |
| S8 `step8` | `max_turns` 10, which is also the model-call budget | 10 | `deadline` 1800 |

- **Every clock must be a whole number of seconds above `0`.** A config that sets one to `0` fails to load, because a hung session must still end. Raise a clock for a long run; `null` keeps the default. Each `resume_timeout` and `replay_timeout` defaults to 1800.
- **A `max_model_calls` of `0` is unbounded** (an explicit opt-in); `max_turns` cannot be `0`. The model-call cap meters only on `deepagents`: on `sdk`, `openai` and `cli`, `max_turns` and the clocks bound a session.
- **S2 limits grow with the repository** (`step2.size_scale`). A scaled session prints `[s2] bounds scaled ×<factor> for <n> files`. See [Timeouts and retries](architecture.md#timeouts-and-retries).
- **S10 and S11 limits are fixed**, not config keys. `advanced.yaml` lists every other limit. [Named errors](errors.md#named-errors) says what an exhausted budget or clock reports.

### Turn on extra coverage

**You get** a scan that reads more files, queues more review units and looks longer at each one. **Use it** when a clean result must show that the scan examined all it could, for example before a release gate, or when Scan Health reports lost coverage. **Do** raise one knob at a time, on a small repository first. Each knob costs tokens and time. Defaults below are the built-in values that every profile starts from.

- **`step1.max_file_kb`** (`1024`): files above this size stay out of scope. Raise it to bring in larger source files, not data blobs. S5 and S6 read files up to the same size. The `[s1] file inventory` line counts the `oversize` files. Cost: more bytes in prompts.
- **`step1.config_dedup.enabled`** (`true`): five or more config files of the same shape collapse into one per top-level directory (`min_cluster_size`, default `5`). A file with a secret match or an insecure value, or over `config_dedup.max_file_kb` (`512`), stays in scope. `false` keeps every config file. The `config-dedup` count in the `[s1]` line shows what collapsed. Cost: more config bodies for S2, and more files for later stages.
- **`step2.file_coverage`** (`false`): every graph-relevant file (sinks, entry points and the sources that reach a sink) and every file the security rules do not analyze must reach the model before S2 finishes. Cost: extra holds and tool calls that grow with the files in scope.
- **`step2.sink_coverage`** (`false`): every unsafe sink of the graph must appear in a `FindSinks` row, in a read of its file, or in a recorded threat. Cost: extra holds that grow with the sinks left.
- **`max_model_calls`** of S2, S4 and S6 (`64`, `50`, `50`): more rounds to read, query the graph or trace before a session must answer. A coverage hold adds rounds to the S2 cap, and `step2.size_scale` already scales it. A finding that S6 cannot judge is dropped as `VERIFY_ERROR`: undetermined, not clean. Cost: tokens and time grow with the calls.
- **`graph_tool_budget`** of S2, S4 and S6 (`48`; `32` plus 4 per extra unit in a batch; `32` per finding): more graph tool calls before the tools answer that the budget is spent. The counters `s2_graph_tool_budget_exhausted` and `s4_graph_tool_budget_exhausted` show when it ran out. Raise the S6 budget together with `step6_verify.max_model_calls`. Cost: one tool result per call.
- **`step2.baseline`** (`auto`): `owasp` makes S2 dispose of the web-API baseline checklist for every repository, `auto` picks it by repository kind, and `none` turns it off. On a repository that is not a web API, `owasp` adds items that do not apply. The report lists the items that no threat or open question disposed of. Cost: a longer S2 prompt, and more threats for S3 and S4.
- **`step3.sweep_max_units`** and **`sweep_max_sites`** (`40`, `12`): more sweep units, each holding more sites. A sweep unit reviews the enriched sites of one weakness class that no threat names. Sites beyond the unit cap are listed by no unit and reported as never reviewed, so raise `sweep_max_units` first. `0` queues none. Cost: each unit adds S4 work.
- **`step8.max_windows`** (`8`): the chain review judges more windows of related findings, and the other windows keep their rule chains. The report line `Chain review not applied` counts windows over the limit. Cost: one read-only session per window.
- **`effort`** of S2, S4, S6 and S8 (`high`): `xhigh` or `max` asks the model to reason longer and lengthens that stage's clocks. A route that drops the tier gets no change. On `via: cli` roles, `cli.effort` applies. Cost: more tokens and time per session.

**How the coverage gates work**

- **A gate holds the threat model in the same session until everything it tracks is covered.** Each time the model submits with something left, the gate replies with what is left and the tool calls that read it. Coverage counts what a tool returned, not what the call asked for: a failed read credits nothing, while a partial read, a search hit or a graph call on a function in the file covers it.
- **A passed gate records input, not judgment.** It shows that each file or sink reached the model in S2. It does not show that the model judged each one correctly, and it is not test or line coverage.
- **No progress fails S2.** If 3 holds in a row cover nothing new, or no tool can read what is left, S2 fails with [`VVAH-E010`](errors.md#vvah-e010-coverage-unmet) and names every file left.
- **`step2.file_coverage` turns on RecordThreat mode.** The model saves each threat as it finds it, with `RecordThreat` or `RecordThreats` (up to 5), and a failed session keeps them. The report then shows `Threat model: **partial**`, with no assets and no trust boundaries. On `deepagents`, the model-call cap can end the session: S2 prints `WARN [s2]: the model-call cap (step2.max_model_calls) ended the RecordThreat session`, and threats not yet recorded are lost. Raise `step2.max_model_calls`, or set `0`, for a large repository.
- **The gates need the stage's tools to reach the model.** `deepagents`, `sdk` and `openai` always have that path. `cli` has it when `cli.mcp_tools` is on. Without it, S2 prints one warning, runs without the gates and reads its threats from the final reply.
- **Progress.** S2 prints `[coverage] scope: <n> file(s)`, a `[coverage]` line per newly covered result, and a `PASSED` or `UNMET` summary, and writes `<module>_<ts>_coverage.jsonl` beside the report.

**What no knob adds.** The built-in exclusions always apply: tests, vendored and generated code, build output and binary files. A `step1` list only adds to them. Some caps have no key: the S2 prompt caps, and the limit of 50 findings that S4 keeps per unit (a session holds up to 4 units). The report names each cut in its pipeline diagnostics. To cover a larger tree, point `--repo` at a subfolder.

An overlay that turns on both gates and raises the limits goes in `config.local.yaml`, next to the profile that you pass with `--config`:

```yaml
step1:
  max_file_kb: 2048
  config_dedup:
    enabled: false
step2:
  file_coverage: true
  sink_coverage: true
  max_model_calls: 128
step3:
  sweep_max_units: 120
step4:
  max_model_calls: 100
  graph_tool_budget: 48
step8:
  max_windows: 20
```

**Confirm the gain.** Compare the same scan before and after:

- `## Scan Metrics`, `### Pipeline Diagnostics` shows `Files named by no investigation unit` and the `Enriched sites` line with its `listed by no unit (never reviewed)` count. Both should fall. Set `output.emit_unreachable_appendix: true` to list the files.
- The `[s1] file inventory` line shows the `oversize` and `config-dedup` counts.
- With `step2.file_coverage` on, S2 prints `[coverage] scope: <n> file(s)` and later a `PASSED` or `UNMET` line.
- `Chain review not applied` should no longer count windows over `step8.max_windows`.
- `## Scan Health` should list no `Degraded coverage` and no `Verification coverage loss`. See [Read Scan Health first](#read-scan-health-first).

### Tune for the result you need

| Goal | Do this | Trade-off |
|---|---|---|
| Detection only, no source edits | Use `--stop-after s9`. | Skips S10 and S11 on any profile. |
| Spend less | Narrow the scope with `step1` exclusions. Lower `step2.max_model_calls`, `step4.max_model_calls` or `step6_verify.max_model_calls` on `deepagents`. Lower `step3.sweep_max_units` (`0` queues none). | A narrower scope reviews fewer files. Fewer sweep units leave more enriched sites in no unit, and the report counts them. `step4.parallel` changes concurrency, not spend. |
| Exclude generated or irrelevant files | Set `step1.exclude_dirs`, `exclude_exts`, `exclude_globs` or `max_file_kb`, or pass `--step1-config`. | Excluded files are not analyzed. Your lists add to the built-in exclusions. Review the report's scope appendix. |
| Cover more of the repository | See [Turn on extra coverage](#turn-on-extra-coverage). | Each knob costs tokens and time. |
| Skip the chain review | Set `step8.agent_chains: false`. | The report keeps rule chains only. |
| Change a role's route | Edit `models:`. See [section 4](#4-models-and-profiles). | Each route has its own credentials and tool support. |
| Enable in-scan remediation or validation | Set `step_remediate.enabled` or `step_validate.enabled`. | S10 fix mode edits source. There is no scan `--validate` flag. |

The top-level sections of a profile:

| Section | Use it to change |
|---|---|
| `models`, `sdk`, `openai`, `cli` | Roles, routes and providers ([Routes at a glance](models.md#routes-at-a-glance)); endpoints and TLS per route ([Endpoint and CA settings by route](models.md#endpoint-and-ca-settings-by-route)); credentials ([Credentials and `.env`](#credentials-and-env)). |
| `step1` | File exclusions and size limit, the optional survey, config deduplication and the protection switches (`auto_exclude_protect_*`) that stop a model-proposed exclusion from hiding templates, key material, secrets or graph sinks. `auto_exclude_warn_keep_ratio` (default `0.10`) sets the share of files below which an applied overlay prints a warning. |
| `step2`, `step3`, `step4` | Threat model, decomposition and deep dive: tools, graph requirements, effort, limits, parallelism. |
| `step5_prefilter`, `step7_dedup`, `step9` | Re-anchoring of header-level findings, same-site and same-control deduplication, SARIF duplicate suppression. |
| `step6_verify`, `step8` | Verification and chain review: parallelism, retries, limits. |
| `step6_exploit_verification` | Exploit verification. See [features.md](features.md#exploit-verification-add-live-api-evidence). |
| `step_remediate`, `step_validate` | In-scan S10 and S11: enablement, policy files, tool lists. |
| `inject`, `batch`, `pricing` | Optional inputs, clone settings and a price table. |
| `cache_route`, `cache_markers`, `cache_min_block_tokens` | Prompt caching. See [Prompt caching](#prompt-caching). |
| `scan_progress`, `output` | Progress style, report options, clone cleanup and report upload. |
| `diff_scan` | Closure depth, change-ratio gate and its action, reference policy and relabel linking. See [Scan only what changed](features.md#scan-only-what-changed). |
| `sandbox` | Docker containment. See [SBX.md](SBX.md#sandbox-settings). |

S3, S5 and S7 make no model call and have almost no knobs. `step1.auto_exclude` is a model call that proposes exclusions. Set it in `config.local.yaml` or pass `--auto-step1`, review the scope, and pass `--no-auto-step1` to force it off again.

### Prompt caching

Caching can cut the cost of repeated input when your provider and gateway support it. Every shipped profile sets `cache_route: anthropic`, so `via: sdk` roles always send cache markers. A config that omits the key gets `auto`, which classifies the endpoint by host and sends no markers to a host it cannot classify. If your gateway rejects the markers, set `cache_route: auto` in `config.local.yaml`. `cache_route` applies to `via: sdk` only. `cache_markers: off` turns markers off on the `cli`, `sdk` and `openai` routes. `sdk.cache_markers: off` is the only switch for `via: deepagents`, so set both when a strict gateway rejects markers. Test provider accounting with `vvaharness doctor --cache-probe --config <profile>`, which spends tokens.

### Add context: CMDB, design controls and known CVEs

**You get** findings that fit your environment. An application inventory (CMDB) file sets the threat actor and scores severity for the application's exposure. A design-controls file lists mitigations, so the verifier must show a bypass before it confirms a finding behind one. A known-CVE file points the review at files with a known weakness. Every input is optional.

| Input | Turned on by | Format | Read by |
|---|---|---|---|
| Application inventory (CMDB) | `inject.cmdb_file`, and `--application-id <id>` (in batch mode, the `AppID` of the sheet row) | CSV | S2 and S4 prompts; the scoring step after S7; S9 |
| Design controls | `inject.controls_file` | YAML | S2, S6 and S8 prompts |
| Known CVEs | `inject.cve_file` | JSON | S2, S3, S4 and S8 prompts |
| Validator hints | A `validator_hints.yaml` file, not an `inject:` key | YAML | S11 |

- **CMDB.** The S2 prompt tells the model to use `remote_unauth` as the default actor only for an externally facing application, and to rate the asset critical when the application is PCI-scoped, processes PAN or handles PII. After S7, each finding with a CVSS vector gets `VulContextSeverity`, an environmental score from the same flags, and `OffensivePriority` uses the exposure. SARIF run properties carry `applicationId`, `applicationName` and `cmdbSource`.
- **Design controls.** S2 sees every control. S6 sees each control whose `protects` globs cover the finding's file, and must show how the finding bypasses it to return `TRUE_POSITIVE`. S8 sees the controls that cover a window's files, and the report shows controls that would block a chain as `Blocked if present`.
- **Known CVEs.** S2 lists every CVE with its CVSS and patch state. S3 links a CVE to each unit whose files include one of its `affected_files`. S4 lists those CVE ids and asks for variants. S8 lists the CVEs that match a window's files.
- **Validator hints.** Each S11 persona gets per-CWE bypass ideas to try. S11 looks in `<profile folder>/inputs/`, then in the profile folder, then in the shipped `inputs/`, never in the current directory.

#### Where the files live

The `inject:` paths resolve against the folder of the selected config file, not against the current directory, `.env` or the scanned repository. Absolute paths work. The shipped profiles use `../../../inputs/`, which is your checkout's `inputs/` only for `uv sync` or `pip install -e .`. A copy of a profile in another folder, or a `pip install .` or `pipx install .` install, needs `./inputs/` or absolute paths. A network (UNC) path is refused. Under a `sandbox:` profile, the folder of each file is mounted read-only; see [SBX.md](SBX.md#mounts).

- **Absent CVE or controls file:** the scan continues with none, and the line `injected: 0 CVEs, 0 controls, ...` shows it. An absent CMDB file prints `no CMDB file` and skips environmental scoring. Base CVSS and `OffensivePriority` still run.
- **Malformed file:** an unreadable CVE file, or one with a wrong top-level shape, gives zero CVEs (a bad record skips only itself). One bad controls entry drops the whole controls file. A malformed hints file is ignored. The scan logs each and continues.
- **No usable CMDB row:** with `--application-id`, a file with no `id` column prints `[cmdb] lookup failed for <id>`, and an unknown id prints `[cmdb] application_id <id> not found`. The scan continues without context.

#### Create the files

Real input files are git-ignored, so your internal data stays out of the repository. Do not force-add it.

```bash
cp inputs/cmdb.example.csv inputs/cmdb.csv
cp inputs/known_cves.example.json inputs/known_cves.json
cp inputs/design_controls.example.yaml inputs/design_controls.yaml
```

- **CMDB:** one row per application or component, with a header row. Header names are case-insensitive, and a leading `#` comment block is skipped. `id` is required: `--application-id 1001` and `0001001` match the same row, and the last row with the same id wins (the scan warns when the flags of the two rows differ). `name` is the display name (`--group-by-app` names the module from it). `externally_facing`, `pci`, `pan` and `pii` are true for `yes` in any case, and false otherwise. A blank cell takes the value of the `parent_id` row, the application that a component belongs to.
- **Design controls:** a `controls:` list, or a bare list. Each entry needs `name` (the chain review matches the names it cites against it) and `kind` (`auth`, `sandbox`, `input-validation`, `aslr`, `cfi` or `other`; aliases such as `waf` or `seccomp` map to one of these, and any other value becomes `other`). `protects` lists file globs matched against repository-relative paths; no list means every file, and module names do not match. `notes` is free text for the model.
- **Known CVEs:** a `{"cves": [...]}` object, or a bare list. `id` and `summary` are required. `affected_files` lists repository-relative paths, matched exactly with no globs; S3 links a CVE to a unit only through it. `cvss` and `patched` (default `false`) are optional, and S2 shows both.
- **Validator hints:** a YAML mapping from a CWE id to bypass ideas. `inputs/validator_hints.yaml` is the example.

```csv
id,name,externally_facing,pci,pan,pii,parent_id
1001,payments-api,yes,yes,yes,no,
1002,payments-worker,,,,,1001
```

```yaml
controls:
  - name: api-gateway-auth
    kind: auth
    protects: ["src/handlers/**"]
    notes: All handlers sit behind JWT validation in the gateway.
```

```json
{"cves": [{"id": "CVE-2024-0001", "summary": "Heap overflow in parse_header()",
           "affected_files": ["src/http/parser.c"], "cvss": 8.1, "patched": false}]}
```

#### What leaves your machine

Each input reaches the model provider as prompt text: control names, kinds, globs and notes; CVE ids, summaries, scores and patch state; validator hints; and, from the CMDB, only the matched application's id, name and sensitivity flags. Keep internal-only detail out of `notes` and `summary`. See [Data sent to the model provider](security.md#data-sent-to-the-model-provider). The run manifest records the path and SHA-256 of each file but not its content.

---

## 6. Output

**You get** three artifacts per scan, each for a different reader, plus a manifest of what the scan did. **Do** read Scan Health first, then triage, then wire the machine-readable files into your tools.

### What a scan writes

Per target, under `<target>/security-scan/`:

| File | What it holds | Who uses it, and what to do next |
|---|---|---|
| `<module>_<ts>_report.md` | Findings, attack chains, Scan Health, scan scope, and an appendix of dropped findings. | People. Triage here first. See [Markdown report](architecture.md#markdown-report). |
| `<module>_<ts>_report.sarif` | SARIF 2.1.0. | Code-scanning dashboards and IDEs. See [SARIF 2.1.0 mapping](architecture.md#sarif-210-mapping). |
| `findings.json` | Typed `FinalReport`, with `schema_version` `"2.0"`. | Scripts, trackers and `remediate`. Read [`findings.json` schema 2.0](#findingsjson-schema-20). |
| `<module>_<ts>_errors.jsonl` | Per-scan diagnostics, including recovered and some fatal errors. Absent when nothing is logged. | You, when Scan Health reports errors. See [The error log](errors.md#the-error-log-_errorsjsonl). |

Other files: `run_manifest_<UTC time>.json` in the current directory (stage timings, token counts and costs; `_NN` is appended when the name exists; a diff scan adds a `diff` block; see [Run manifest](architecture.md#run-manifest)); `<module>_<ts>_coverage.jsonl` beside the report (the S2 coverage trace, only when a coverage gate is on); `batch_summary.md` in the `--workspace` folder; `dedup.sarif` (the output of `dedup`); and `security-remediation/<NN_slug>/` in the target (one case folder per remediated finding).

Token counts are usage telemetry, not a spend limit. A cost is an estimate where `stages.<stage>.cost_estimated` is `true`, and `null` without a price table (`VVAHARNESS_PRICING_FILE`). A run under a `sandbox:` profile writes the report files and the run manifest under `$VVAHARNESS_STATE_DIR/contained/<repo_id>/artifacts/<repo_id>/<scan_id>/`, because the repository mount can be read-only. The scan prints `[out] artifacts dir <path>`. See [Output locations](SBX.md#output-locations).

To upload the report to an ingest endpoint, feed the files to other tools or run a scan in CI, see [Send results to other systems](integrations.md#send-results-to-other-systems) and [Integration options](integrations.md#integration-options).

> [!NOTE]
> A result's `ruleId` is its CWE label, `CWE-<n>: <name>`. A finding with no CWE uses its vulnerability class. Names come from the bundled MITRE CWE catalog. A tool that tracks alerts by `ruleId` sees a new rule when an update renames a CWE, and reopens the open alerts of that CWE once.

### Read Scan Health first

A `DEGRADED` marker, a hollow-scan warning, failed deep-dive units, or a degraded or partial threat model means the investigation was incomplete. Findings can still be written. **Do not treat an empty or small result as proof that the target is clean.** Check the exit status and the stage errors, fix the cause and rerun. A failed or hollow threat model ends in one of three ways (see [The hollow signal](architecture.md#the-hollow-signal)):

| S2 ended | Exit | Report | What to do |
|---|---|---|---|
| Hollow after the tool-free retry | `1` | None. The scan stops after S2. | Run again, or route `models.threatmodel` elsewhere. |
| An S2 error | `1` | Written, marked degraded. | Fix the cause in the error log, then run again. |
| Hollow with no error (`step2.empty_retry` is `false`, or the retry call failed) | `0` | Opens with **Hollow scan**. | Never gate on the exit code alone. |

The report has a `## Scan Health` section only when something needs attention. Its lines:

- **Hollow scan:** the threat-model pass produced no usable threat on a non-empty repository.
- **Verification coverage loss:** some verdicts were undetermined, neither confirmed nor cleared.
- **No file reached deep-dive analysis:** files were in scope but none was analyzed.
- **Turn budget exhausted:** sessions answered from partial evidence. Their units still count as completed.
- **DEGRADED:** the whole report is unsafe to treat as complete. The line states the reason.
- **Degraded coverage:** some deep-dive units failed or timed out, and their findings are absent.
- **Non-fatal errors logged by stage:** counts per stage, with the name of the error log.

File coverage reports how much of the in-scope inventory was processed. It does not measure execution-path coverage or prove that every weakness was found.

### Interpret findings

Treat every finding as a triage candidate. The S6 verifier is part of the same LLM-driven pipeline, so `Verifier confirmation rate` is no independent precision score.

- **Severity** is the environmental band (`VulContextSeverity`) when application context is supplied. Otherwise it is the CVSS 3.1 base-score band: Critical 9.0 to 10.0, High 7.0 to 8.9, Medium 4.0 to 6.9, Low 0.1 to 3.9. A finding with no CVSS vector keeps the model's own label.
- **`OffensivePriority`** is a separate ranking. It never changes the severity label.
- **The dropped-findings appendix** lists excluded findings and duplicates. An unconfirmed or failed verification is not proof of safety.

### Track a finding across scans

> [!IMPORTANT]
> **Key a tracker on `vvaContentId/v1`, not on `vvaFindingId/v1`.** The finding id names a 10-line bucket of one file, so after an edit it can name another finding. The content id names the statement, so it usually stays with the finding when lines move. A tracker keyed on the finding id can close one issue and open another for the same code.

> [!WARNING]
> **A content id that is missing from a rescan is no proof of a fix.** The id changes when the statement's line is edited, its function is renamed, its weakness family changes, or one scan has a code graph and the other has not. Close an issue only after a person confirms the fix; a diff scan's `resolved` state is the best signal, not proof. Never key on an empty content id: findings without one share no identity.

Each finding carries two ids, in SARIF `partialFingerprints` and in `findings.json`:

- **Finding id** (`vvaFindingId/v1`, `case_id`): stays the same while the finding stays in its 10-line bucket with its weakness label. It changes when lines move across a bucket border, or the label changes.
- **Content id** (`vvaContentId/v1`, `content_id`): stays the same when lines are added or removed elsewhere in the file, the title or description changes, or the repository moves to another path. It changes when the statement's own text changes, its function is renamed, the weakness family changes, an identical statement is added above it in the same function, or a rescan reports the issue on another line. It is empty, and its SARIF key is absent, when the scan could not read the finding's line (counter `s5_content_id_no_line`).

A diff scan names the prior finding of each linked finding in `vvaDiff.priorFindingId` (SARIF) and `diff.prior_finding_id` (`findings.json`). Use `case_id` to join a SARIF result, a `findings.json` entry and a remediation case of one scan.

No id is exact, and neither is deduplication. Two reports of one defect can carry two ids and stay two findings (a rewritten statement, a renamed function, another weakness label, a scan without a graph), and two defects can share a finding id. S5 and S7 merge only the findings they can match. After each scan, check the issues your tracker closed or opened against the code, and compare scans with a diff scan or [`dedup`](features.md#compare-scans-with-dedup). See [limitations.md](limitations.md#detection-and-coverage).

Limits of the content id:

- **No function in the digest.** A scan without a code graph, or whose graph lookups fail, warns with a count in `s5_content_id_no_function`; `s5_content_id_no_function_graph_failed` counts the failed lookups alone. Its ids differ from those of a scan with a graph, so compare scans that both built a graph.
- **The path is part of the id.** A renamed file gets new content ids, though a diff scan can still link the finding.
- **The redactor masks only what it recognizes on one line.** A short plain-text secret, a secret that spans lines, and any line longer than 8,000 characters can enter the unsalted digest, so someone who can guess a short literal can confirm it offline against the published id. Keep secrets out of source code.

### `findings.json` schema 2.0

`findings.json` has `schema_version` `"2.0"`. A reader that checks `schema_version` must accept `"2.0"`. The fields to read first when you track, merge or diff findings (the SARIF counterparts are in the [SARIF 2.1.0 mapping](architecture.md#sarif-210-mapping)):

- **Identity:** `case_id`, `content_id` and `place_id` (the content id without the weakness family).
- **Repeats:** for one defect at several lines, `repeat_site_lines` lists the other lines, and each becomes its own finding with `is_repeat_clone` true.
- **Same statement, same place:** `alias_of` holds the main CWE of a finding that S4 added for an extra CWE of the same statement. `same_control_as` holds the CWE of the verified finding at that place that S6 judged the same control. `tags` and `alias_finding_ids` hold the CWEs and the unsalted finding ids of the verified findings that S7 merged into a finding.
- **Dropped findings:** on a `DUPLICATE` row, `merge_rule` and `survivor_*` name the rule and the finding it merged into. `content_id` and `place_id` are its own ids, empty when S4 dropped it or S5 rejected it first. The `merge_rule` values: [How a finding is kept or dropped](architecture.md#how-a-finding-is-kept-or-dropped).
- **Diff scan:** `prior_finding_id`, `link_tier`, `prior_cwe` and `carry_reason`. See [Scan only what changed](features.md#scan-only-what-changed).
- **Metrics:** `merged_before_verification_count` (merged by S5) and `investigation_dropped_count` (merged or cut by S4 at its cap).

### Progress

On an interactive terminal, each stage shows a spinner with elapsed time, then a result line. Without a terminal (CI), the CLI prints plain lines. Each line carries its stage number out of 11, from `[0/11]` for S0 to `[11/11]` for S11.

| Mark | Meaning |
|---|---|
| `▶` | The stage started (plain lines only). |
| `✓` | The stage completed. |
| `⚠` | The stage finished but recorded unrecovered errors: it lost coverage and did not fail. |
| `✗` | The stage failed. |
| `○` | An S10 finding finished without a fix: the line says why. |

A `⚠` line names the error count and points to `errors.jsonl`. The manifest records the outcome `completed_with_errors`. The exit code does not change.

For machine-readable output, set `VVAHARNESS_JSON_LOGS=1`. Each stage then emits a JSON event (`stage_start`, `stage_ok`, `stage_fail` or `stage_incomplete`, with timing; the last carries the reason) instead of the marked lines. `stage_ok` carries an `errors` count when the stage recorded unrecovered errors.

`scan_progress` is the unit-level stream. Every shipped profile enables it in `compact` style.

```yaml
scan_progress:
  enabled: true
  style: verbose   # compact | verbose | summary_only | stage_only | live | llm_debug
```

| Style | Output |
|---|---|
| `compact` | Stage milestones, and units that found something or did not complete. |
| `verbose` | Every unit: `discovered`, `queued`, `scanning` and `scanned` lines, plus stage milestones. |
| `summary_only`, `stage_only` | A summary only, or stage start and done lines only. |
| `live` | A stage table that repaints on a terminal. Without a terminal it falls back to `compact`. |
| `llm_debug` | `verbose` plus the prompts of every single-turn model call. |

> [!WARNING]
> **`llm_debug` prints prompts that contain scanned source code.** Treat its stderr like the repository. No shipped profile enables it.

To enable progress for one run, set `VVAHARNESS_SCAN_PROGRESS_ENABLED=1`. A unit line looks like `[progress] scanned <unit-id>  outcome=completed  14.2s  findings=2`, and `queued` lines add `(rank=1, lens=..., 3 files)`. Stage lines read `[progress] stage-start s0` and `[progress] stage-done  s0  outcome=completed  0.9s`. The `lens` field lists the languages of the unit's files (up to three), or `generic`. S10 and S11 report `outcome=disabled` when remediation or validation is off or cannot run. `--s6-progress-file` also writes a queryable counter file after each S6 verification.

### Logs and debug output

- **More detail on the terminal:** `--log-level debug`.
- **A log file for support or CI:** `--log-file <path>`, in JSON lines. A new log, error-log or transcript file is created readable by you only.
- **A copy of the stage and progress lines:** they print on stderr, so redirect it, for example `2>&1 | tee scan.log`.
- **A Python traceback for an unhandled fatal error:** set `VVAHARNESS_DEBUG=1`. Authentication, proxy and empty-scope failures keep their dedicated messages.
- **The turns and tool calls of each agentic session:** set `VVAHARNESS_TRANSCRIPT_DIR=<dir>`. The files hold target source and tool results, so protect them like the repository.

---

## 7. Troubleshooting

**Run** `vvaharness doctor --config <file>` first. It names most blocking issues. For an error code, a refusal or an exit code, go to [Named errors](errors.md#named-errors), [Process exit codes](errors.md#process-exit-codes) and [Exit codes](architecture.md#exit-codes). 

| Symptom | What to do |
|---|---|
| `command not found: vvaharness` | Use `uv run vvaharness ...`, install with `pipx install .`, or run `python3 -m vvaharness ...`. |
| `ANTHROPIC_SDK_API_KEY not set (required by via:sdk roles)` | Put the key in `.env` or export it, then run `doctor`. When every configured role is on `via: sdk` or `via: deepagents`, `ANTHROPIC_API_KEY` also satisfies it. See [Credentials and `.env`](#credentials-and-env). |
| `` `claude` CLI not found on PATH `` | Install the `claude` CLI, run `claude`, then `/login`. Or set `CLAUDE_CODE_OAUTH_TOKEN`. |
| `[env]` line is missing, or `.env` is ignored | Check the owner and mode of the file and its directory, that git does not track it, and that it is outside every scan target. Run `doctor`: it reports `ignored untrusted file(s)`. |
| A gateway key (`eyJ...`) fails with 401, and `doctor` blocks on the endpoint | Set `ANTHROPIC_BASE_URL` to your gateway. See [models.md](models.md#connect-through-a-gateway-or-private-ca). |
| The gateway rejects beta flags with HTTP 400 | Export `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1`, as `setup` suggests. |
| The gateway rejects cache markers | Set `cache_route: auto` and, for `deepagents`, `sdk.cache_markers: off`. See [Prompt caching](#prompt-caching). |
| `config overlay ... is not trusted` | Run `chmod go-w` on `config.local.yaml` and make sure you own it. Or set `VVAHARNESS_NO_LOCAL_CONFIG=1` to skip it. |
| `--config ... resolves inside the scan target` (exit `2`) | Move the config outside the target. |
| `must be a whole number of seconds above 0` at config load | A stage clock is `0`, negative or not a number. Raise it, or set `null` for the default. See [Session limits](#session-limits). |
| The scan stops with an authentication or proxy error (exit `1`) | Fix the credential or the proxy setting (`ANTHROPIC_PROXY` or `OPENAI_PROXY` for the `sdk`, `openai` and `deepagents` routes), run `doctor`, then run the scan again. A `--resume` re-runs S4 when any unit halted. If the report lists `VERIFY_ERROR` drops from the outage, run without `--resume`, because a resume reuses a finished S6 as it ended. |
| The scan is slow or costly on a large repository | Add `step1` exclusions or a `--step1-config` overlay, lower the session limits, or scan a smaller path. See [Tune for the result you need](#tune-for-the-result-you-need). |
| An empty or tiny report | Read [Scan Health](#read-scan-health-first). A hollow scan is not a clean scan, and its exit code depends on the case. |
| The scan exits `2` in S1 because no file is in scope | The credential preflight has already sent its live requests (unless `--skip-preflight`), and the code graph build, S0 and the optional S1 survey have run. Check `--repo`, the `step1` exclusions and `max_file_kb`. Run `estimate` first next time. |
| `the state database at <path> has schema v<N>, newer than this release reads` | An older release opened a store that a newer release wrote. See [State store upgrades](#state-store-upgrades). |
| `validate` skips a case: `no S10 record` | Validate on the machine, state directory and checkout path that remediation used, before the next fresh scan. See [Validate](features.md#validate-review-fixes-independently). |


---

## Appendix: environment variables

**You get** every environment variable that an operator can set. **Set** them in the shell or in a trusted `.env`. A profile never holds a secret.

**Model credentials and endpoints.** Which route reads which variable first, and when a fallback applies, is in [Credentials and `.env`](#credentials-and-env).

- `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` (set one, not both): fallback credential for `deepagents` roles with `provider: anthropic` and for `via: sdk` roles. S10 and S11 start on it. `ANTHROPIC_BASE_URL` is the endpoint of a private gateway that serves the Anthropic Messages API.
- `ANTHROPIC_SDK_API_KEY`, `ANTHROPIC_SDK_BASE_URL`: the credential and endpoint that the profiles expand into the `sdk:` block. A filled value wins over `ANTHROPIC_API_KEY` for detection.
- `CLAUDE_CODE_OAUTH_TOKEN`: unattended login for `via: cli` roles. `OPENAI_API_KEY`, `OPENAI_BASE_URL`: credential and endpoint for `via: openai` and `provider: openai`.
- `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, `CLAUDE_CLI_CA_CERT`, `ANTHROPIC_SDK_CA_CERT`, `OPENAI_CA_CERT` (CA bundles, as absolute paths) and `ANTHROPIC_SDK_CLIENT_CERT`, `VVAHARNESS_TLS_CLIENT_CERT`, `VVAHARNESS_TLS_CLIENT_KEY` (mTLS client certificate): which route reads which is in [models.md](models.md#connect-through-a-gateway-or-private-ca).
- `ANTHROPIC_PROXY`, `OPENAI_PROXY`: HTTP proxy for the model client of that route. `ANTHROPIC_PROXY` serves `via: sdk` and `deepagents` roles with `provider: anthropic`. `OPENAI_PROXY` serves `via: openai` and `deepagents` roles with `provider: openai`.
- `VVAHARNESS_CLAUDE_BINARY`: absolute path of the `claude` executable that `via: cli` roles and S11 launch, bypassing `PATH`. Set it on a shared or CI host where another user can write a `PATH` directory. A path that is not a file falls back to `PATH` with a warning, so check for the `[cli] using VVAHARNESS_CLAUDE_BINARY=` line.

Skipping TLS verification and bypassing a proxy are config keys (`verify_ssl`, `no_proxy`), not environment variables. `VVAHARNESS_TLS_VERIFY` and `VVAHARNESS_NO_PROXY` in the environment are ignored with a warning.

`VVAHARNESS_*` settings:

| Variable | Default | Effect |
|---|---|---|
| `VVAHARNESS_STATE_DIR` | `~/.vvaharness/state` | Root of the state store, checkpoints, the S10 records that `validate` trusts and the batch staging area. Run `remediate` and `validate` under the same value as the scan. A run under a `sandbox:` profile also writes its reports here. |
| `VVAHARNESS_DEBUG` | unset | Print a Python traceback to stderr for an otherwise unhandled fatal scan error. Also adds diagnostic lines in S11. Any value. |
| `VVAHARNESS_DEBUG_LOG` | unset (off) | Append remediation debug lines to this path. |
| `VVAHARNESS_ALLOW_CWD_CONFIG`, `VVAHARNESS_NO_LOCAL_CONFIG` | unset | Process environment only; a value in `.env` is ignored. See [Which `.env` file is loaded](#which-env-file-is-loaded) and [How a config is selected](#how-a-config-is-selected). |
| `VVAHARNESS_JSON_LOGS` | unset | Emit JSON stage events instead of the marked lines. Accepts `1`, `true` or `yes`. |
| `VVAHARNESS_LOG_LEVEL` | `warning` | Lowest level recorded. An unknown value prints one warning and falls back. Same as `--log-level`. |
| `VVAHARNESS_LOG_FILE` | unset | JSON-lines log file. Same as `--log-file`. |
| `VVAHARNESS_SCAN_PROGRESS_ENABLED` | unset | Force `scan_progress` on. Accepts `1`, `true` or `yes`. |
| `VVAHARNESS_SCAN_PROGRESS_LLM_MAX_CHARS` | `12000` | Character cap for each prompt that `llm_debug` prints. |
| `VVAHARNESS_TRANSCRIPT_DIR` | unset (off) | Write each agentic detection session's turns and tool calls as JSONL files in this folder. |
| `VVAHARNESS_REMEDIATE_DISABLE` | unset | The kill switch that the shipped remediation policy (`inputs/remediation_policy.yaml`) names. When truthy (`1`, `true`, `yes` or `on`) and `step_remediate.enforce_policy` is on, every finding gets guidance only. See [Remediation policy](features.md#remediation-policy). |
| `VVAHARNESS_INGEST_URL`, `VVAHARNESS_INGEST_TOKEN` | unset | Destination and bearer token for the report upload after S9. The upload needs both and is skipped otherwise. See [Send results to other systems](integrations.md#send-results-to-other-systems). |
| `VVAHARNESS_INGEST_VERIFY` | `true` | TLS check for the upload: `true`, `false` or a CA-bundle path. A relative path resolves against the config file's folder. A path that does not exist skips the upload. |
| `VVAHARNESS_PRICING_FILE` | unset | Price table (US dollars per million tokens). Without one, every `cost_usd` is `null`. Overrides `pricing.file`. |
| `VVAHARNESS_SETTINGS_FILE` | `$XDG_CONFIG_HOME/vvaharness/settings.json` (`~/.config/vvaharness/settings.json` when that is unset) | The remediation settings file. Its `inputs_dir` is the last folder searched for the policy, playbook and validator-hints files, so it applies only when no bundled copy exists. For your own policy, set `step_remediate.policy_file`. |
| `VVAHARNESS_MITRE_DB` | `~/.vvaharness/reference/mitre.db` | Path of the MITRE reference database. |
| `VVAH_MITRE_CWE_ZIP`, `VVAH_MITRE_CAPEC_ZIP` | unset | Local zip files for `setup`, to stay offline. |
| `VVAHARNESS_GHE_TOKEN`, `VVAHARNESS_GHE_ARCHIVED_TOKEN` | unset | Passed to the S11 session as `GH_ENTERPRISE_TOKEN` and `GH_ARCHIVED_TOKEN`. |
| `VVAHARNESS_NO_BANNER`, `NO_COLOR` | unset | Hide the startup wordmark, or turn off color. Export them in the shell: top-level help prints before the CLI reads `.env`. |

`GITHUB_TOKEN` and `GIT_BASE_URL` feed batch cloning ([Scan many repositories](#scan-many-repositories)). Sandbox variables are in [SBX.md](SBX.md#environment). Model, effort, turn and budget settings come from the profile, never from the environment.

Exploit verification (Beta, API only) turns on when `EV_API_COLLECTION` is set, and it also needs `EV_TARGET_URL`. It is single-repository only. There is no CLI flag. The template for these variables is `.env.exploit.example`. Full reference: [Exploit Verification: Add Live API Evidence](features.md#exploit-verification-add-live-api-evidence).

> [!WARNING]
> **Setting `EV_API_COLLECTION` sends live attack traffic to `EV_TARGET_URL`, including state-changing requests.** A value left in `.env` arms it, and so does `--resume` of a run that had it. To send none: `unset EV_API_COLLECTION`, remove it from `./.env` and `~/.env`, and start a fresh run without `--resume`. `--stop-after ev` and `ev-replay` also send traffic.

| Variables | Effect |
|---|---|
| `EV_API_COLLECTION`, `EV_TARGET_URL` | The collection that turns exploit verification on, and the local target that receives its live attack traffic. |
| `EV_AUTH_STRATEGY`, `EV_AUTH_TOKEN`, `EV_AUTH_USERNAME`, `EV_AUTH_PASSWORD`, `EV_AUTH_API_KEY`, `EV_AUTH_API_KEY_LOCATION`, `EV_AUTH_BEARER_PREFIX`, `EV_AUTH_HEADER_NAME`, `EV_AUTH_COOKIE_NAME` | Credentials and placement for the target. `EV_AUTH_API_KEY_LOCATION` is `header` (default), `query` or `cookie`; `EV_AUTH_HEADER_NAME` defaults to `X-API-Key`; `EV_AUTH_BEARER_PREFIX` defaults to `Bearer`, and an empty value sends the raw token. |
| `EV_AUTH_LOGIN_URL`, `EV_AUTH_LOGIN_METHOD`, `EV_AUTH_LOGIN_CONTENT_TYPE`, `EV_AUTH_LOGIN_USER_FIELD`, `EV_AUTH_LOGIN_PASS_FIELD`, `EV_AUTH_LOGIN_TOKEN_PATH`, `EV_AUTH_LOGIN_EXTRA` | A login flow that obtains a token. `EV_AUTH_LOGIN_METHOD` defaults to `POST`; `EV_AUTH_LOGIN_CONTENT_TYPE` to `json` (or `form`); `EV_AUTH_LOGIN_USER_FIELD` and `EV_AUTH_LOGIN_PASS_FIELD` to `username` and `password`; `EV_AUTH_LOGIN_TOKEN_PATH` to `access_token` (a dotted JSON path, or `cookie`). `EV_AUTH_LOGIN_EXTRA` is a JSON object added to the login body. |
| `EV_AUTH_CLIENT_ID`, `EV_AUTH_CLIENT_SECRET`, `EV_AUTH_TOKEN_URL`, `EV_AUTH_SCOPE`, `EV_AUTH_OAUTH_CLIENT_AUTH` | An OAuth client flow. `EV_AUTH_OAUTH_CLIENT_AUTH` is `basic` (default) or `body`: how the client credentials reach `EV_AUTH_TOKEN_URL`. |
| `EV_TARGET_CA_CERT`, `EV_TARGET_CLIENT_CERT`, `EV_TARGET_CLIENT_KEY`, `EV_TARGET_CLIENT_KEY_PASSPHRASE`, `EV_TARGET_VERIFY_SSL` | TLS and mTLS toward the target. `EV_TARGET_CLIENT_KEY_PASSPHRASE` unlocks an encrypted client key. |
| `EV_OOB_BIND`, `EV_OOB_PORT`, `EV_OOB_URL` | Out-of-band callback listener. |

Keep `LANGSMITH_TRACING_V2`, `LANGCHAIN_TRACING_V2`, `LANGSMITH_TRACING` and `LANGCHAIN_TRACING` unset on scanning hosts: `true` sends every prompt, which contains scanned source, to a third-party service. See [Ambient tracing variables](security.md#ambient-tracing-variables-are-a-third-party-egress-channel).

