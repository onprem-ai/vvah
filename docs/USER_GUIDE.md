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

# vvaharness — User Guide

vvaharness uses AI agents to find vulnerabilities in a code repo, fix them, and
grade the fixes.

- **Discover:** threat-models the repo, analyses it in chunks, adversarially
  verifies and deduplicates findings, analyses exploit chains, and emits a
  Markdown report + SARIF 2.1.0.
- **Remediate:** the `remediate` command applies fixes by default;
  `--mode report-only` proposes them instead.
- **Validate:** the `validate` command scores fixes with an agentic adversarial
  panel that never modifies the repo.

> [!IMPORTANT]
> **Findings and fixes are LLM-generated triage candidates**, not confirmed
> vulnerabilities or production-ready patches. Runs are non-deterministic, so
> two scans of the same repo can differ. A human must review every finding and
> every fix. Read [limitations.md](limitations.md) before you rely on a result.

This guide covers installation, configuration, scanning, remediation and how to
read the results.

## Read by role

| You are | You want to | Start with | Then |
|---|---|---|---|
| New to VVAH | Install and run a first detection-only scan | [Install and readiness](#install-and-readiness), [Examples](#examples) | [Commands](#1-commands), [Output](#6-output), [Interpret results](#interpret-results), [Troubleshooting](#8-troubleshooting) |
| Developer | Read and act on a report | [Interpret results](#interpret-results), [Output](#6-output) | [`remediate`](#2b-remediate--apply-or-propose-fixes), [limitations.md](limitations.md) |
| Security Engineer | Judge findings, trust and egress | [Interpret results](#interpret-results), [limitations.md](limitations.md) | [Exploit verification readiness](#exploit-verification-readiness), [`validate`](#2a-validate--verify-remediations), [security.md](security.md) |
| DevOps | Run scans and gate CI | [Shipped profiles](#shipped-profiles-and-switching-routes), [`scan` flags](#2-scan--flags), [Environment variables](#environment-variables) | [Setting / changing the models](#setting--changing-the-models), [TLS and private gateways](#tls-and-private-gateways), [Tune for the result you need](#tune-for-the-result-you-need), [Checkpoints and resume](#checkpoints-and-resume), [Save verbose output to a log file](#save-verbose-output-to-a-log-file), [Exit codes](architecture.md#exit-codes) |
| Contributor | Change a stage | [architecture.md](architecture.md), [Pipeline stages](#3-pipeline-stages) | [Configuration](#5-configuration), [CONTRIBUTING.md](../CONTRIBUTING.md) |

---

## Install and readiness

Get the source before installing: vvaharness is **not published on PyPI** and
must be installed from its repository checkout. Clone the repository, then run
the install commands from its root:

```bash
git clone https://github.com/visa/visa-vulnerability-agentic-harness
cd visa-vulnerability-agentic-harness
```

Use Python 3.11 or newer. The package rejects older interpreters. Scans also
require a supported platform for the bundled code-graph engine: macOS arm64,
Linux x86_64/aarch64 with glibc 2.34+, or Windows amd64. This dependency
supports graph-backed investigation; on an unsupported platform installation
or a scan that cannot build the graph will fail.

```bash
uv sync
uv run vvaharness setup
```

If a TLS-intercepting proxy stops uv from verifying the package index's
certificate, run `uv sync --native-tls` (also settable as `UV_NATIVE_TLS=1`),
or `uv sync --system-certs` on uv versions that offer it, so uv uses the
operating system's certificate store.

`uv sync` creates the project environment and installs the CLI. Alternatively,
from the project root, use `pipx install .` for an isolated global command, or
activate a virtual environment and run `pip install .`. For development use
`pip install -e .`. Python 3.11+ is required for every option. The code-graph
dependency is part of the distribution; no extra package index or separate
requirements file is needed. The project is installed from its source checkout,
not by package name from PyPI.

Install `git` when you use remote repositories in `--repo-file` batch scans.
Local single-repository scans do not require it; Git is also used when available
to produce real diffs during remediation.

For a virtual environment, use the commands for your shell:

**macOS / Linux**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

**Windows PowerShell**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install .
```

### Credentials and `.env`

Put credentials in environment variables or a local `.env`, never in a
committed profile. The CLI loads the first trusted `.env` it finds in the
current directory, then your home directory, and prints the path as an
`[env] loaded …` line; no manual `source` step is needed. It does not search
parent directories. Exported shell variables take precedence. On POSIX, `.env`
and its parent must be owned by you and not group/world-writable. Keep `.env`
outside every repository you scan. A `.env` inside a scan target (the `--repo`
path, a local `--repo-file` entry, or a directory staged under `--workspace`)
is ignored by default, because the target is untrusted input.
To change the output of top-level help (`vvaharness`, `help`, `-h`,
`--help`), export `VVAHARNESS_NO_BANNER` or `NO_COLOR` in the shell.
Top-level help prints before the CLI reads any `.env`, so a value in
`.env` has no effect there. `<command> --help` loads `.env` like any other
command.

```bash
cp .env.example .env
$EDITOR .env
```

**Keep `.env` git-ignored.** A `.env` in the current directory that the
enclosing git repository tracks is ignored (`~/.env` is not checked), because a
cloned repository can commit one; so is a `.env` whose repository index is
missing or cannot be read. The check reads the index in process, never through
`git`. To load a file you own, untrack it and add it to `.gitignore`, or move
it to `~/.env`. A new repository has no index until its first `git add`.

> **Precondition.** The check covers only files that the index lists. A
> directory without `.git` (an extracted archive, a plain copy, a
> `--group-by-app` copy, or a container that mounts a subdirectory of a
> clone) has no index to check, and a file that a script writes after the
> clone is not in the index. Run every command from a directory you trust.

The setup wizard is read-only by default. `--write-env` creates `.env` only
when that file does not already exist, using `./.env.example` from the current
working directory (an absent example yields an empty starter file).
`--install-agents` installs agent operating instructions without overwriting
existing files. An interactive setup may also ask to persist missing
remediation inputs. For live backend connectivity, run `doctor`; its probe
makes model requests and spends tokens. `doctor --config <path>` checks the
same selected profile you intend to use.

| Profile route | Credential to start with |
|---|---|
| `default`, `full`, `taint`, `semgrep` using shipped settings | `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` covers every stage. `ANTHROPIC_SDK_API_KEY` covers static detection; exploit verification and S10/S11 need one of the other two |
| `sdk` using shipped settings | Prefer `ANTHROPIC_SDK_API_KEY`; a standard Anthropic credential can cover the profile through the SDK fallback, but S11 also needs Claude login/OAuth or standard Anthropic auth |
| A role switched to `via: cli` | Claude Code CLI login or `CLAUDE_CODE_OAUTH_TOKEN` |
| A role switched to OpenAI | `OPENAI_API_KEY` |

`full.yaml` also needs `OPENAI_API_KEY` when exploit verification is armed,
because its shipped EV judge uses the OpenAI provider. A shipped detection scan
does not require the external Claude Code CLI.

> **First scan: explicitly stop after S9.** A plain `scan` can continue into
> S10/S11 when using `sdk.yaml` or `full.yaml`; those profiles enable
> remediation by default, and S10 fix mode can edit files in the target.
> Start with `--stop-after s9` to run detection and reporting only, regardless
> of the selected profile. Read the report and decide separately whether to
> enable remediation. `--stop-after s9` does not turn off exploit verification
> (S6) or the report upload (S9), because both run before the stop point. To
> send neither, keep `EV_API_COLLECTION` and `VVAHARNESS_INGEST_URL` unset, and
> do not resume a run that had exploit verification.

Before any stage runs, the scan preflight checks that every role the run can
reach has a credential, then sends one small probe request per unique model and
route. The probe spends tokens, and it is the only check of a `via: cli` login.
A missing detection credential stops the scan with exit `1` before the probe. A
credential that only S10 or S11 needs gives a `WARN`, and the scan skips that
stage; detection still runs. `--skip-preflight` skips this check: a missing
detection credential then fails at the first model call with exit `1`, while
S10 and S11 still check their own credentials and print `[s10] DISABLED` or
`[s11] DISABLED` when one is missing.

### Exploit verification readiness

Exploit verification is an opt-in beta for API findings. Set
`EV_API_COLLECTION` to arm it; set `EV_TARGET_URL` to identify the local API to
probe. The target URL does not itself enable verification. The collection must
be Postman, OpenAPI, or Swagger format, and the target must resolve to
localhost/loopback. Verification sends live traffic, including state-changing
requests, so use only an authorized disposable local instance.

The readiness check also sends live traffic.
`vvaharness scan --repo <path> --stop-after ev` parses the collection, runs any
configured `EV_AUTH_*` login or OAuth flow, and sends one request per collection path with
its declared method and example body (POST, PUT and PATCH on shipped profiles;
DELETE goes as OPTIONS). It then stops before S0, with no model spend. See
[security.md](security.md) for what each method can change on the target.
`setup` and `doctor` do not check the EV collection or the target. EV is
single-repository only; batch scans skip it.

`--resume` turns exploit verification back on for a run that had it, from the
stored collection, even when `EV_API_COLLECTION` is unset. To send no traffic,
unset `EV_API_COLLECTION` and start a fresh scan without `--resume`, or set
`step6_exploit_verification.enabled: false`.

---

## 1. Commands

`vvaharness` exposes these subcommands (a bare invocation prints help):

| Command | Purpose |
|---|---|
| `vvaharness scan …` | Run the full pipeline against one repo or a batch. |
| `vvaharness remediate --repo <path>` | Walk a prior scan's findings and, in the default `fix` mode, apply a minimal fix per finding; `--mode report-only` only proposes. Writes DTOs under `<repo>/security-remediation/`. See [§2b](#2b-remediate--apply-or-propose-fixes). |
| `vvaharness validate --repo <path>` | Run S11: deterministically discover validatable remediation DTOs, then verify them with an agentic adversarial panel through the configured Harness backend. CLI/SDK routes use Claude Agent SDK; the default uses DeepAgents/Anthropic. (Alias: `s11`.) |
| `vvaharness ev-replay --repo <path> [--config <file>]` | Check that a fix holds: re-send the confirming requests a prior exploit-verified scan stored for this repo to a **redeployed** target, and report each finding as `REMEDIATED`, `STILL VULNERABLE`, or `NOT PROVEN FIXED`. This is live traffic. Needs `EV_TARGET_URL` and, for an authenticated API, fresh `EV_AUTH_*` credentials; it does not use `EV_API_COLLECTION`. Takes only `--repo` and `--config`, and edits no source. Writes a timestamped `*_ev-replay.md` plus a `.json` sidecar under `<repo>/security-scan/`. Under a `sandbox:` profile it runs in the container and writes them into the state artifacts directory instead ([SBX.md](SBX.md#output-locations)); that profile needs `egress: scoped` with the `ev` grant, so the shipped `sandbox.yaml` (`egress: mediated`) refuses it. Exit `0` means no finding is still vulnerable, also when the repo has no stored replay records; for `1` and `2`, see [errors.md](errors.md#process-exit-codes). See [features.md](features.md#exploit-verification-add-live-api-evidence). |
| `vvaharness setup [--install-agents] [--write-env]` | Readiness wizard; `--install-agents` writes AGENTS.md and .github/copilot-instructions.md unconditionally, plus CLAUDE.md + a Claude skill when the `claude` CLI is detected, GEMINI.md when `gemini` is detected, and a Bob skill in `~/.bob/skills/` when the `bob` CLI is detected; never overwriting an existing file; `--write-env` scaffolds `.env`. (Alias: `init`.) |
| `vvaharness doctor [--config <file>]` | Report credential/backend readiness and send one short live request per model and route. The probe spends model tokens. For `via: sdk` S10/S11 roles it probes the model API only; it does not start the Claude Agent SDK session those stages use. `doctor` and `setup` do not check the EV collection or the target — run `vvaharness scan --stop-after ev` before an armed run; it sends live requests (see [Exploit verification readiness](#exploit-verification-readiness)). With a `sandbox:` profile, `doctor` also checks containment readiness ([SBX.md](SBX.md#check-readiness)). |
| `vvaharness doctor --cache-probe` | Report, per model route, what happens to prompt caching as far as that route's usage accounting can show. Prints a cost estimate first, then a verdict per route. Opt-in and never run during a scan. `vvaharness setup` points you here when a `via: sdk` profile sets `cache_route: auto` and setup cannot classify the gateway host. See [Prompt caching](#prompt-caching) for the setting and probe limits. |
| `vvaharness estimate --repo <path>` | Print a rough scope/cost preview (file count, bytes, ~input tokens). Spends nothing. |
| `vvaharness gc [--keep-runs N] [--max-age-days N] [--run <path>] [--dry-run]` | Prune old runs from the SQLite state DB, with their code-graph workspaces under `graphs/`. It deletes every run older than `--max-age-days` (default 5) and every run beyond the `--keep-runs` most recent (default 100); run `--dry-run` first to see what it deletes. `--run <path>` instead fully evicts the single run for that repo path (its `run_id` derives from the resolved path). It removes a code-graph workspace only for a run id of the shape the tool mints (32 lowercase hex characters). For any other stored id, it still deletes the database row, prints the id in quotes, and removes no directory. |

Two flags are **global** and may precede any subcommand.
`--log-level <level>` (`debug`/`info`/`warning`/`error`/`critical`, default
`warning`) sets the lowest level recorded. Without a log file, stderr shows
every record at that level and above. `--log-file PATH` writes those records to
a JSON-lines file, and stderr then shows only the `WARNING` and above part of
them, so a debug run stays readable on the terminal. `error` or `critical`
hides warnings in both places; keep the default when you need to see them.
Progress and stage lines ignore `--log-level`. Both flags are also settable
through `VVAHARNESS_LOG_LEVEL` / `VVAHARNESS_LOG_FILE`. See [architecture.md](architecture.md#diagnostic-records-levels-the-console-line-and-the---log-file-tee)
for the record layout, the JSON fields, and the embedder note.

---

## 2. `scan` — flags

| Flag | Effect |
|---|---|
| `--repo <path>` | Scan a single local checkout. **Mutually exclusive** with `--repo-file`; one of the two is required. |
| `--repo-file <file>` | Batch mode. A `.csv` with header `AppId,RepoName[,Path]` (see [architecture.md](architecture.md#batch-input--reposcsv)) or a `.txt` with one `application_id,repository_name,path` per line. Each entry is cloned/scanned in sequence with a fresh context. |
| `--config <file>` | Use a specific config YAML. Default: `./config.yaml` if present, else the packaged `default.yaml` profile. |
| `--repo-name <slug>` | Module / `repositoryName` tag for report filenames and SARIF `run.properties` (single-repo mode; defaults to the directory name). |
| `--application-id <id>` | Application / asset identifier — drives CMDB AppProfile lookup, VulContextSeverity environmental scoring, and SARIF `run.properties.applicationId`. |
| `--workspace <dir>` | Where remote repos are cloned in batch mode. Default `./batch-workspace`. Each existing directory staged under `--workspace` counts as a scan target. |
| `--group-by-app` | Batch mode: clone every repo sharing an AppId under `<workspace>/<AppId>/` and run **one** scan over that directory (one report per application instead of one per repo). |
| `--keep-clones` | Don't delete cloned repos after scanning (batch mode). |
| `--resume` | Reuse the checkpoints of this path's last run instead of re-running completed stages. **Assumes the source is unchanged:** a moved git `HEAD` clears the checkpoints and re-runs every stage, but uncommitted edits and changes in a non-git target are not detected. After you edit the source, omit `--resume`. See [Checkpoints and resume](#checkpoints-and-resume). |
| `--stop-after <step>` | Stop after `clone`/`ev`/`s0`/`s1`/…/`s11` (debugging). `clone` stops right after acquiring repos in batch mode and implies `--keep-clones`. `ev` runs the exploit-verification readiness check — it parses the collection and sends one live request per collection path (see [Exploit verification readiness](#exploit-verification-readiness)), then stops **before S0** — no call graph and no model spend. `s0` stops after the static seed / callgraph stage. |
| `--remediate` | Run the Remediation Agent (s10) in fix mode after detection; successful sessions can edit target source and write DTOs under `<repo>/security-remediation/`. ORs with `step_remediate.enabled` (`false` in default/taint/semgrep/sandbox; `true` in sdk/full). Enables S10 only, not S11; `--stop-after s9` skips both. See [§2b](#2b-remediate--apply-or-propose-fixes). |
| `--top <N\|all\|*>` | With remediation: select only the N highest-CVSS findings (overrides `step_remediate.top_n_findings`; `all`/`*` selects every finding). |
| `--force` | Let in-scan S10 remediate when git `HEAD` moved since the scan report. Without it, S10 refuses, because the findings' line numbers may no longer match the code. |
| `--skip-preflight` | Skip the startup credential/backend readiness probe. Does **not** bypass model/API authentication. |
| `--step1-config <file>` | Apply an explicit Step-1 overlay YAML (exclude_dirs/exts/globs, max_file_kb, config_dedup). Lists **append** to the config's `step1`. Overrides `--auto-step1` when both are given: the auto-derivation is skipped with a notice (no error). A missing, malformed, non-UTF-8 or over-1 MiB overlay exits 2 with one `ERROR` line. |
| `--auto-step1` | After clone, AI-survey each target to derive its Step-1 overlay; writes `$VVAHARNESS_STATE_DIR/checkpoints/<run_id>/step1.yaml` and applies it before s1. Ignored when `--step1-config` is given. Reused on `--resume`. **Also enabled via `step1.auto_exclude` in config** (flag and config OR together, like `--remediate`/`step_remediate.enabled`). All six shipped profiles set it to `true`, so it runs by default; pass `--no-auto-step1` to opt out. |
| `--semgrep-report <file>` | Verify an existing `semgrep --json` report instead of discovering findings: its findings stand in for S2–S4, and S5 onward verifies, dedupes and reports them. Single-repo only, and a fresh scan, so it refuses `--resume`. A missing, malformed or empty report exits 2 with one `ERROR` line before any model spend. Works in a contained run too. See [integrations.md](integrations.md#verify-findings-you-already-have-mode-b). |
| `--no-auto-step1` | Hard-disable AI auto-exclude for this run, **irrespective of `step1.auto_exclude` in whichever profile is active**. Wins over `--auto-step1` and any config default (mutually exclusive with `--auto-step1`). Use this to say "no" from the command line without editing a profile. |
| `--s6-progress-file` | Write `$VVAHARNESS_STATE_DIR/s6_progress/<run_id>/s6_progress.json` after each S6 verification. The file contains total, completed, remaining, status, outcome counts, and an update timestamp. The file lives under the run's own `<run_id>`, also when exploit verification is armed, so concurrent scans of different repositories write separate files. With exploit verification armed, `total` and `remaining` still count only the findings handled by the static verifier, not S6's whole finding set — read `run_manifest_*.json` for the whole-scan finding count. |
| `--no-sandbox` | Run this invocation on the host even when the profile has a `sandbox:` block. `remediate`, `validate` and `ev-replay` accept it too. See [SBX.md](SBX.md). |

### Examples

> **The packaged default skips S10/S11.** Both stages have `enabled: false`.
> Other configs or a local overlay can enable them; `sdk` and `full` enable both.
> **Source-edit warning:** enabled S10 runs in fix mode and can edit target
> source when findings, credentials, and a successful remediation session are
> available. Use `--stop-after s9` to explicitly skip S10/S11 with any profile.

```bash
# Preview scope/cost (spends nothing)
vvaharness estimate --repo /path/to/target

# Detection-only scan of a local checkout
vvaharness scan --repo /path/to/target --application-id 12345 --stop-after s9

# Batch — clone + scan many repos, one report per AppId
vvaharness scan --repo-file repos.csv --workspace ./scans --group-by-app --keep-clones
```

---

## 2a. `validate` — verify remediations

`vvaharness validate` scores the fixes that `remediate` or in-scan S10
produced. With the shipped `default` profile, **in-scan S11 is disabled**
(`step_validate.enabled: false`); the standalone command remains available.
Set `step_validate.enabled: true` in the effective config to enable in-scan S11.
There is no scan `--validate` flag, and `--remediate` does not enable S11.

Validation runs in two phases. Discovery is deterministic and spends nothing:
it locates each finding's DTO under
`<repo>/security-remediation/<NN_slug>/finding_case.json` and keeps only the
DTOs that S10 recorded in this machine's state store for this checkout path,
because a DTO committed to the repository is untrusted input. Then the S11
agentic adversarial panel writes its verdict into the most recent attempt's
`verdict` in that file. The case `state` follows the verdict. `open`,
`remediated` and `failed` cases are validatable; `validated` and `pending`
cases are not; a `declined` case is validatable only when it was declined as
not applicable (see
[features.md](features.md#validate-review-fixes-independently)). In-scan and
standalone, validation covers the top `step_validate.max_findings`
validatable cases by CVSS; `--finding` and `--all` lift that cap. Re-runs are
idempotent, so the next run re-validates a corrected patch with no manual DTO
edit.

> [!IMPORTANT]
> **Validate with the state store and checkout path that remediation used,
> before the next fresh scan.** The state store is `$VVAHARNESS_STATE_DIR` on
> this machine. `validate` skips a DTO that has no S10 record and prints a
> `skipping <dir>: no S10 record …` line. With `--finding`, such a DTO fails
> as `requested finding ids not found`. When no DTO has a record, `validate`
> exits `1`. These events delete the S10 records:
>
> - a scan without `--resume`;
> - a `--resume` after `HEAD` moved;
> - `vvaharness gc`, which by default removes runs older than 5 days or beyond
>   the 100 most recent;
> - a later `remediate` run, which keeps only the records of the current
>   vvaharness version, model and route for the findings in its report.
>
> In-scan S11 applies the same rule, so a scan that runs S11 without S10, and
> without `--resume`, exits `1` when DTOs exist. To validate such a DTO, run
> `remediate` for it again on this machine.

```bash
# vvaharness requires Python >=3.11 — no extra install needed
vvaharness validate --repo /path/to/target
```

| Flag | Effect |
|---|---|
| `--repo <path>` | Target repo whose `security-remediation/` DTOs are validated. **Required.** |
| `--config <file>` | Config profile path; else `./config.yaml` if present, else the packaged `default.yaml`. |
| `--finding <id>` | Validate this finding id (repeatable); these exact ids only, no cap. |
| `--all` | Validate every finding in a validatable state, bypassing the `max_findings` cap. `validated` and `pending` cases remain excluded. |
| `--max-findings <n>` | Cap to the top-N validatable findings by CVSS (overrides `step_validate.max_findings`). |
| `--workspace <path>` | Staging root for per-finding copies. **Ephemeral** — removed on completion. Pass a new or empty path outside `--repo`. A non-empty path exits `1`. A path inside `--repo` exits `1`, because on `cli` and `sdk` the session reads `CLAUDE.md` from its working directory and every parent directory. Default: a new `vvah-validate-*` directory under the OS temp directory (`TMPDIR`, `TEMP` or `TMP`); `validate` exits `1` when that resolves inside `--repo`. |
| `--resume` | Reuse a matching cached validation checkpoint for each selected validatable finding. Terminal `validated` DTOs are excluded by status whether or not this flag is present. |
| `--scan-report <file>` | Combined report (`.md`) to enrich with validation results; defaults to the newest report under `<repo>/security-remediation/`. |

The panel uses `security-architect`, `penetration-tester`, and
`cross-repo-analyzer` personas, and scores each fix against weighted gates →
a Fixed / Partially Fixed / Not Fixed / Inconclusive verdict. It supports
`via: cli`, `via: sdk`, and `via: deepagents`; legacy `via: openai` is normalized
to DeepAgents with the OpenAI provider. Every validation route is read-only
against the repository, applies no patch, and runs no Docker.

**See [features.md](features.md#validate-review-fixes-independently)** for the full reference — gate weights,
verdict bands, per-persona model overrides, `step_validate` knobs, and the
trust model.

---

## 2b. `remediate` — apply or propose fixes

`vvaharness remediate` reads a prior scan's findings from
`<repo>/security-scan/` — the typed `findings.json` when present (case ids,
taint refs and duplicate sites included, and checkpoint identity shared with
in-scan S10), falling back to parsing the Markdown report when `findings.json`
is absent — and walks them with the Remediation Agent
(step 10), running the configured `models.remediate` role per finding. For
each finding it writes a DTO under
`<repo>/security-remediation/<NN_slug>/finding_case.json` (consumed later by
`validate`); that DTO is also where completed/pending state lives — the scan
report itself is never modified. In-scan remediation is **off in the default
profile** (`step_remediate.enabled: false`). Pass `--remediate` or set
`step_remediate.enabled: true` to enable S10; neither enables S11.
The standalone command remains available with `enabled: false`.

When `<repo>/security-scan/` has no report, `remediate` uses the newest one a
run under a `sandbox:` profile wrote to the state artifacts directory, and says
so ([SBX.md](SBX.md#output-locations)).

Run `remediate` on the same commit the scan reported on. If the source changed
since the scan, scan again first, because the findings' line numbers may no
longer match the code.

```bash
# Standalone: remediate the findings of a completed scan
vvaharness remediate --repo /path/to/target

# Only the 10 highest-CVSS findings, interactive picker, report-only (proposals only)
vvaharness remediate --repo /path/to/target --top 10 -i --mode report-only
```

| Flag | Effect |
|---|---|
| `--repo <path>` | Target repo whose `security-scan/` findings are remediated. **Required.** |
| `--config <file>` | Config profile path; else `./config.yaml`, else packaged `default.yaml`. |
| `--mode fix\|report-only` | `fix` (default) applies minimal diffs through `via: cli`, `via: sdk`, or the repo-confined `via: deepagents` filesystem backend. `report-only` proposes fixes. It edits nothing on `via: sdk`, `via: openai` and `via: deepagents`. On `via: cli`, list only read tools in `step_remediate.allowed_tools` before you use it, because that route grants every listed tool and the shipped list includes `Edit` and `Write`. A `via: openai` remediate role has no edit tools, so use it only with `--mode report-only`. |
| `--top <N\|all\|*>` | Remediate only the N highest-CVSS findings (overrides `step_remediate.top_n_findings`; `all`/`*` does every finding). |
| `-i`, `--interactive` | Pick which findings to remediate from a menu. |
| `--resume` | Skip findings already remediated in a prior run. |
| `-v`, `--verbose` | Print the prompt + raw LLM response per finding. |

In fix mode the shipped tool set is `Read`, `Grep`, `Edit` and `Write`
(`step_remediate.allowed_tools`, cwd-confined). **Bash is always removed**, so a
prompt-injected agent cannot reach a host shell. Writes into `.git` are
refused on every route; on `via: cli` this needs a `claude` build that
supports `--disallowedTools`, and an older build prints a `[cli] WARN` line
and does not refuse them. If the target has a symlink that resolves outside
it, dangles or loops, S10 runs report-only and prints
`[remediate] REFUSING fix mode`; remove the links to get edits.

**See [features.md](features.md#remediate-propose-or-apply-fixes)** for the full reference — modes, the
`step_remediate` knobs, the policy gate, and the kill-switch.

---

## 3. Pipeline stages

For scans that proceed past the EV readiness gate, S0 runs before S1 on every
shipped profile. It matches a fixed built-in set of source/sink text patterns,
makes no model call, and reports entry points and unsafe
sinks. It builds no structured taint paths, so `taint_paths` stays empty.
S0 loads no operator rule files, such as Semgrep or CodeQL rule packs; no
configuration key or environment variable adds external source/sink rules to
S0. There is no supported
`step0.enabled` switch, and `step0.callgraph_detection` does not select an
LLM-based seed engine; `llm` is a legacy value that only affects preflight for
legacy model roles.

| Step | Role | Output |
|---|---|---|
| s0 static seed | — (deterministic; no model call) | source/sink seed from the built-in pattern corpus |
| s1 preprocess | — (deterministic; `autoexclude` covers the separate `--auto-step1` survey) | CVE/control injection, S0 seed merge, modules/notes/language → `ContextPackage`. No model call |
| s2 threatmodel | `threatmodel` | assets, trust boundaries, ranked threats (up to `step2.max_threats`) |
| s3 decompose | — (deterministic) | one investigation unit per ranked threat → `TaskManifest` |
| s4 deepdive | `deepdive` | per-unit findings; one session can process multiple units according to `step4.batch_size` |
| s5 prefilter | — (deterministic, no model call) | enriches findings, re-anchors header-anchored ones onto their sink line (Python only), drops findings whose coordinates do not exist or that a gate rejects, collapses trivial duplicates within `line_tolerance`, then adds the zero-LLM detector pass's rows. Optional semantic dedup (off in shipped profiles) runs in s7 |
| s6 verify | `verify` | adversarial TRUE/FALSE_POSITIVE verdict + CVSS per finding; optional live exploit verification runs alongside it (**Beta — API only**, off unless `EV_API_COLLECTION` is set or a resumed run had it). By default the static verifier still sets the verdict and the ranking CVSS; EV adds an `Exploit Verification` stamp, and a finding EV confirmed but the static verifier rejected stays in the report, with the static verdict beside the stamp ([details](architecture.md#exploit-verification-beta)) |
| s7 dedup | — (deterministic; `dedup` runs only with `step7_dedup.semantic: true`, off in every shipped profile) | same-site and line-tolerance dedup → canonical findings |
| s8 chain | `chain` | exploit-chain analysis + re-ranking → `FinalReport` |
| s9 SARIF | — (deterministic) | emits SARIF 2.1.0 from the typed report (findings.json's `FinalReport`) |
| s10 remediate *(off in default/taint/semgrep/sandbox; on in sdk/full)* | `remediate` | candidate fix, source edits in fix mode, remediation DTO |
| s11 validate *(off in default/taint/semgrep/sandbox; on in sdk/full)* | `validate.orchestrator` + personas | read-only adversarial verdict written into the DTO |

### Checkpoints and resume

Each stage checkpoints to the SQLite state DB at
`$VVAHARNESS_STATE_DIR/vvaharness.db` (default `~/.vvaharness/state/…`). The
`run_id` derives from the resolved absolute target path, so one checkout has one set of
checkpoints. `--resume` skips stages whose checkpoints are still valid. A scan
**without** `--resume` clears that run's checkpoints first, so a fresh scan
never inherits stale state. These rows also hold the S10 records that
`validate` uses to trust a DTO. When a fresh scan, a `--resume` after `HEAD`
moved, or `gc` deletes them, `validate` skips the existing DTOs until
remediation runs again.

> [!WARNING]
> `--resume` **trusts that the source is unchanged.** It compares only the git
> `HEAD` commit: when `HEAD` moved, it warns, clears that run's checkpoints and
> re-runs every stage, still reusing the stored `--auto-step1` overlay. It does
> not detect uncommitted edits or changes in a non-git target. After you edit
> the source, omit `--resume` or run `vvaharness gc --run <path>` to evict the
> run. Run `vvaharness gc` to prune old runs.

Checkpoint granularity is **per stage, not per chunk**. S4 deep-dive runs
every chunk and saves one checkpoint only after all of them finish, so a scan
interrupted mid-S4 resumes S0–S3 from checkpoints but re-runs S4 **in full**,
however many of its chunks had already completed. An S4 checkpoint is not
reused either when any unit in it ended `error`, `halted`, `failed` or
`uninvestigated`: the scan prints `[ckpt] s4 checkpoint has unresolved unit
failure(s)` and runs S4 again in full, so a unit that fails the same way each
time makes every resume repeat S4. S0 and S1 each reload their own
checkpoint. **From S2 on, a re-run stage invalidates every later stage
through S8, for the rest of that resume**: S3, S4, S5, S6, S7 and S8 are each
only ever reusable when the stage they depend on was itself
restored rather than re-run, so a fresh S2 or S3 cascades through to S8 in the
same invocation instead of leaving later stages pinned to a stale threat model
or manifest. Coverage is unaffected — the re-run reviews the same code — but
budget the repeated time and tokens: prompt caching does not soften the cost,
because cache entries are short-lived (5 minutes on Anthropic routes;
provider-defined where an OpenAI-compatible endpoint's implicit cache applies)
and a resume usually comes later than that. (S2 also re-runs on resume when
its threat model came back empty or S2 itself fails — neither is
checkpointed — and that re-run cascades downstream exactly like any other.)
See [architecture.md](architecture.md) for the data flow and
[models.md](models.md) for how roles map to backends.

---

## 4. Backends

Each model role picks its own `{id, via}` (plus `provider` on a
`via: deepagents` role) in `config.yaml: models`:

| `via:` | Transport | Auth | Tools |
|---|---|---|---|
| `cli` *(opt-in per role)* | `claude` CLI subprocess | run `claude` then `/login` (or `CLAUDE_CODE_OAUTH_TOKEN` via `claude setup-token`) | Read/Glob/Grep. S2/S4 can also run **Bash** when you set `step2.bash`/`step4.bash: true` and add `Bash` to `step2.allowed_tools`/`step4.allowed_tools`. No shipped profile does, because a shell lets a prompt-injected agent run host commands |
| `sdk` | Anthropic Python SDK | `ANTHROPIC_SDK_API_KEY` | Read/Glob/Grep (sandboxed) — honours `temperature`, `max_turns` |
| `openai` | OpenAI-compatible API | `OPENAI_API_KEY` | Read/Glob/Grep (sandboxed) |
| `deepagents` | DeepAgents/LangGraph harness: agent graph on S10/S11; a one-shot completion on the single-shot detection roles (`autoexclude`, `graph_annotate`, `dedup`); a tool-less agentic call on `chain`; a read-only agentic loop on `verify`, `threatmodel` (S2) and `deepdive` (S4) | Anthropic: `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`; OpenAI: `OPENAI_API_KEY` | repo-confined writes in S10 fix mode, read-only in S11; the single-shot detection roles and `chain` offer the model **no tools at all** (no filesystem, no shell, no sub-agent dispatch); the other agentic detection roles get read-only Read/Glob/Grep. S2/S4 get a shell (`execute`) only when `step2.bash`/`step4.bash` is `true`; no shipped profile sets it |

The `cli`/`sdk` rows describe the detection dispatcher. In S11, both selectors
use the read-only Claude Agent SDK Harness. In S10, `via: cli` remains the
direct CLI route, while `via: sdk` fix mode delegates Edit/Write to the Claude
Agent SDK.

### Shipped profiles and switching routes

Six ready profiles live in `vvaharness/config/profiles/`. Run
`vvaharness setup`—its recommendation is a starting point based on detected
credentials, not a guarantee that every post-scan role is ready. Re-run setup
with the selected profile and resolve its warnings. Select a profile per run
with `--config`; with no flag, a `./config.yaml`
in the working dir wins, else the packaged `default.yaml`.

| Profile | Backend(s) | Use when… | Run |
|---|---|---|---|
| `default.yaml` | Deterministic S0; configured model roles use `via: deepagents` (Anthropic; detection on `claude-opus-5-5`, `preprocess` on `claude-sonnet-5-5`, S10 remediate on `claude-opus-5-5`, S11 validate on `claude-opus-5` with `claude-opus-5-5` personas; S10/S11 disabled by default) | You have `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` (covers every stage), or `ANTHROPIC_SDK_API_KEY` (covers static detection only). The built-in default. | *(no flag)* |
| `sdk.yaml` | All model roles use `via: sdk`: Anthropic Python SDK for detection; Claude Agent SDK paths for S10 fix/S11; no Bash. S10 (fix mode, edits source) and S11 are on by default; add `--stop-after s9` for detection only | You want every model role on the SDK route with no Bash. `ANTHROPIC_SDK_API_KEY` covers S1–S10; S11 pins external `claude` and uses Claude login/OAuth or standard Anthropic auth. One standard credential can cover all stages via the sole-SDK fallback. | `--config vvaharness/config/profiles/sdk.yaml` |
| `full.yaml` | Detection roles use `via: deepagents` with Anthropic; its EV `judge` uses the OpenAI provider. Commented `cli`/`sdk`/`openai` alternatives are available to copy and edit. The **max-recall** profile: `max_findings_per_run: 100`, `step2.max_threats: 80`, `step6_verify.min_confidence: 1`, `line_tolerance: 0` in s5/s7. S10 (fix mode, edits source) and S11 are on by default; add `--stop-after s9` for detection only | You want the widest net and accept more spend and more false positives — or you want a multi-backend template. For *fewer* false positives, raise `step6_verify.min_confidence`. One Anthropic credential covers a detection-only run. An EV-armed run also needs `OPENAI_API_KEY` for the shipped judge. Uncommenting a `via: cli` role adds a Claude-auth requirement; a `via: openai` role needs `OPENAI_API_KEY`. | `--config vvaharness/config/profiles/full.yaml` |
| `taint.yaml` | Same routes and S0 seed as `default.yaml`, with different tuning: S2/S4 planning on, one unit per S4 session, unmetered S4/S6 model calls (deadlines still apply), unreachable-file appendix on, verbose progress; S10/S11 disabled | You want narrower, planned deep-dive sessions and the unreachable-file appendix. The profile adds no taint engine. One Anthropic credential covers it. | `--config vvaharness/config/profiles/taint.yaml` |
| `semgrep.yaml` | Deterministic S0; same DeepAgents/Anthropic routes and S10/S11 defaults as `default.yaml`, plus Semgrep graph tools | You want Semgrep results available to investigation. Use an Anthropic credential and install `semgrep` on `PATH`; without it, the scan continues but Semgrep results are absent or incomplete. The shipped rulesets (`p/security-audit`, `p/python`, `p/secrets`) download from the Semgrep registry, so the scan needs network access to it; for an offline run, list local rule files in `sdk.plugins[].configs` and clear `rulesets`. | `--config vvaharness/config/profiles/semgrep.yaml` |
| `sandbox.yaml` (Beta) | Same routes, S0 seed and S10/S11 defaults as `default.yaml`; the whole command runs inside a Docker container that reaches only its model endpoints (`egress: mediated`) | You want the scan contained by the operating system, not only by VVAH's own checks. It needs Docker, the `[sandbox]` extra and locally built images. Exploit verification needs a copy set to `egress: scoped` with the `ev` grant. See [SBX.md](SBX.md). | `--config vvaharness/config/profiles/sandbox.yaml` |

To pin your own choice, copy a profile to `./config.yaml` and edit it:
```bash
cp vvaharness/config/profiles/sdk.yaml ./config.yaml   # then `vvaharness scan` uses it automatically
```

See [Configuration](#5-configuration) for config selection, trusted overrides,
common tuning decisions, TLS, caching, and optional inputs.

### Setting / changing the models

Edit the `models:` block of your config. Detection roles and `remediate` use a
flat `{id, via, provider}` node — `provider: anthropic | openai` picks the
vendor on a `via: deepagents` role; when absent it is inferred from whether the
model id contains "claude". Validation is nested under `models.validate`, with an
`orchestrator` node and optional persona model overrides. **Note:** detection
roles run on `via: cli`, `via: sdk`, `via: openai`, or `via: deepagents`. On
the deepagents route the single-shot roles (`autoexclude`, `graph_annotate`,
`dedup`, `chain`) run one completion offering the model no tools, while
`threatmodel` (S2), `deepdive` (S4) and `verify` run a read-only agentic loop.
S1 and S3 make no model call: `preprocess` and `decompose` are only preflight
probe targets, and `preprocess` is also the fallback model for `autoexclude`.
Validation
runs on `via: cli`, `via: sdk`, or `via: deepagents`; a
legacy `via: openai` validate role is routed to `via: deepagents` with the OpenAI
provider, so it runs and needs `OPENAI_API_KEY`. Remediation fix mode supports
`via: cli`, `via: sdk`, and repo-confined `via: deepagents`; legacy direct
`via: openai` is limited to `--mode report-only`.
```yaml
models:
  deepdive:    {id: <sdk-model-id>, via: sdk}                   # SDK route
  verify:      {id: <cli-model-id>, via: cli}                   # ← flip one role to the CLI
  threatmodel: {id: <openai-compatible-model-id>, via: openai}  # ← or to the openai route
  # …autoexclude, preprocess, decompose, dedup, chain…
  validate:
    orchestrator: {id: <openai-compatible-model-id>, via: deepagents, provider: openai}
```
- `id` is whatever your endpoint accepts (a public id, a dated id, or a CLI
  model alias).
- After editing, run `vvaharness doctor --config <file>`. It sends one short
  request per model and route. For `via: sdk` S10/S11 roles it probes the model
  API only and does not start the external `claude` that S11 uses. Before you
  enable S11 on `via: sdk`, check that `claude` runs and is signed in, or that
  `ANTHROPIC_API_KEY`/`ANTHROPIC_AUTH_TOKEN` is set.

### Private gateway (if your key is a gateway/JWT token)
Set the endpoint in your shell or `.env`, not in a profile or source, so the
gateway URL stays out of committed files. When `ANTHROPIC_API_KEY` is a gateway
token (`eyJ…`) and `ANTHROPIC_BASE_URL` is unset, `setup`, `doctor` and the scan
preflight report a blocking endpoint issue, because that token fails against
the public API. Set these variables when your gateway requires them:
```bash
export ANTHROPIC_BASE_URL=https://<your-gateway>/
export SSL_CERT_FILE=/path/to/ca-bundle.pem    # only if a private CA
export CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1 # if the gateway rejects beta flags (HTTP 400)
```
The `SSL_CERT_FILE` line covers only some routes; see
[TLS and private gateways](#tls-and-private-gateways) for which route reads
which CA variable, certificate paths and mTLS.

**Pinning the `claude` executable (shared/CI hosts).** Direct `via: cli` roles
and S11 validation configured as either `via: cli` or `via: sdk` launch the
external `claude` CLI;
by default it is resolved to an
absolute path via `PATH`. On a shared or CI host where `PATH` may include a
directory another user can write, set **`VVAHARNESS_CLAUDE_BINARY=/abs/path/to/claude`**
to pin the exact executable and bypass `PATH` resolution entirely (prevents a
planted `claude` from running under the harness with your credentials).

### Environment variables

Backend **credentials and endpoints** (`ANTHROPIC_SDK_API_KEY`,
`ANTHROPIC_SDK_BASE_URL`, `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`,
`OPENAI_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`,
`ANTHROPIC_BASE_URL`, and the route-scoped CA variables `SSL_CERT_FILE` /
`NODE_EXTRA_CA_CERTS`, …) go in `.env`; never commit them in YAML or source.
Exploit verification (Beta — API only, localhost-only, off by default) is
switched on by `EV_API_COLLECTION` and additionally requires `EV_TARGET_URL`.
Set these and any `EV_AUTH_*` credentials in the process environment or the
trusted `.env`; there is no CLI flag. **Exploit verification is single-repo
only** — it runs under `--repo` and
nowhere else. Under `--repo-file` (batch mode) it is disabled, the only notice
is a `WARN` on stderr, and no finding is exploit-verified even with
`EV_API_COLLECTION` set.
See [features.md](features.md#exploit-verification-add-live-api-evidence).
The harness-specific `VVAHARNESS_*` knobs are:

| Variable | Default | Effect |
|---|---|---|
| `VVAHARNESS_STATE_DIR` | `~/.vvaharness/state` | Root for the SQLite state DB (`vvaharness.db`), checkpoints, the S10 records that `validate` trusts, and the batch staging area. Reports under `<repo>/security-scan/` are unaffected; only a run under a `sandbox:` profile writes its reports here, under `contained/<run_id>/artifacts/<run_id>/<instance_id>/` ([SBX.md](SBX.md#output-locations)). Run `remediate` and `validate` under the same value, and with the same `sandbox:` profile as the scan. |
| `VVAHARNESS_DEBUG` | unset | For otherwise-unhandled fatal scan errors, print the Python traceback to stderr. Authentication, proxy, and empty-scope failures use dedicated messages instead; exception records in `*_errors.jsonl` include a redacted traceback. Set to any value. |
| `VVAHARNESS_JSON_LOGS` | unset | Emit structured JSON stage events (`stage_start`/`stage_ok`/`stage_fail`) instead of the `▶`/`✓`/`⚠`/`✗` lines. Accepts `1`/`true`/`yes`. |
| `VVAHARNESS_SCAN_PROGRESS_ENABLED` | unset | Force-enable scan observability (`scan_progress.enabled=true`) even if the active profile disables it. Accepts `1`/`true`/`yes`. |
| `VVAHARNESS_CLAUDE_BINARY` | `claude` (on `PATH`) | Absolute path to the `claude` executable, bypassing `PATH` (see *Pinning the `claude` executable* above). |
| `VVAHARNESS_ALLOW_CWD_CONFIG` | unset (gate active) | Opt out of the trust gate that refuses a `--config` / `.env` located **inside the scan target** (an explicitly-supplied `--config` there is a hard `ConfigPolicyError`/exit 2; an auto-detected `./config.yaml` or an in-target `.env` falls back / is ignored with a `WARN`). Covers `scan` (`--repo`, every local `--repo-file` entry, and every directory staged under `--workspace`), `remediate`, `ev-replay`, `estimate`, and `validate`/`s11`. The containment gate applies the same check to the profile it reads, and this variable never crosses into a contained run. Any non-empty value, including `0`, turns the gate off. Does not bypass `.env` ownership or mode checks. Set only for a target you trust. Read from the process environment only; a value set in a `.env` is ignored with a warning, so a `.env` cannot switch the gate off. Also lifts the refusal of a `.env` or `config.yaml` that the enclosing git repository tracks or whose index is missing or cannot be read (every command). Because one switch lifts every refusal, prefer `~/.env` or an explicit `--config`. |
| `VVAHARNESS_NO_LOCAL_CONFIG` | unset (overlay applied) | Skip the `config.local.yaml` overlay for a reproducible run that honours **only** the selected config. Read from the process environment only; a value set in a `.env` is ignored with a warning, so a `.env` cannot skip your overlay or its ownership check. |
| `VVAHARNESS_REMEDIATE_DISABLE` | unset | Kill-switch for autonomous remediation: when truthy (`1`/`true`/`yes`/`on`), the remediation gate returns guidance-only for **every** finding (active when `step_remediate.enforce_policy: true`). A `.vvaharness-remediate-off` file in the policy file's directory or in `$VVAHARNESS_STATE_DIR` is an equivalent sentinel (for a contained run, in that target's state subtree, `$VVAHARNESS_STATE_DIR/contained/<run_id>`); a relative sentinel name is never resolved against the working directory. Both names come from the policy file's `kill_switch` block, so a custom `policy_file` must keep that block for either switch to work. See [`features.md`](features.md#remediation-policy). |
| `VVAHARNESS_INGEST_URL` | unset (upload skipped) | Step 9 ingest-hub upload destination for `report.md` + `report.sarif`. All six shipped profiles expand it into `output.ingest_url`. |
| `VVAHARNESS_INGEST_TOKEN` | unset (upload skipped) | Bearer token for the ingest upload (`output.ingest_token`). With no URL or token, the upload is skipped. |
| `VVAHARNESS_INGEST_VERIFY` | `true` (all six shipped profiles) | TLS verification for the ingest upload (`output.ingest_verify`): `true` (system trust store), `false` (no verification), or a CA-bundle path for a private CA (relative paths resolve against the config file's directory). A configured path that does not exist **skips the upload** with an error — a missing bundle is never treated as consent to send the bearer token unverified. |
| `VVAHARNESS_PRICING_FILE` | unset (`cost_usd` reported as `null`) | Path to an operator-supplied model price table (US$ per million tokens) used to cost the run manifest's per-stage token counts. Overrides the `pricing.file` config key; with neither set every `cost_usd` is `null`. |
| `VVAHARNESS_LOG_LEVEL` | unset = `warning` | Set the lowest diagnostic level recorded (`debug`/`info`/`warning`/`error`/`critical`); an unrecognised value prints one `WARN` line and falls back to `warning`. Also settable with the global `--log-level` flag. |
| `VVAHARNESS_LOG_FILE` | unset (stderr only) | Destination for a JSON-lines tee of every record at `VVAHARNESS_LOG_LEVEL` and above; with a file set, stderr shows only `WARNING` and above. Also settable with the global `--log-file` flag. |
| `VVAHARNESS_DEBUG_LOG` | unset (no-op) | Append remediation plugin-runner debug lines to this path; unset disables the trace. |
| `VVAHARNESS_SETTINGS_FILE` | `$XDG_CONFIG_HOME/vvaharness/settings.json` | Override the path to the remediation `settings.json` (whose `inputs_dir` can point at custom policy/playbook rule files). |
| `VVAHARNESS_SCAN_PROGRESS_LLM_MAX_CHARS` | `12000` | Character cap applied to each prompt/response body printed by the `scan_progress` `llm_debug` style. |
| `VVAHARNESS_TLS_CLIENT_CERT` | unset | mTLS client certificate (PEM) that every `via: deepagents` role presents, including the default S10/S11. |
| `VVAHARNESS_TLS_CLIENT_KEY` | unset | Private-key path for when the mTLS client certificate named by `VVAHARNESS_TLS_CLIENT_CERT` is a split key/cert pair rather than a combined PEM. |
| `VVAHARNESS_TRANSCRIPT_DIR` | unset (off) | Write each `via: deepagents` agentic detection session's turns and tool calls as a JSONL file in this directory, for debugging. The files hold the model's turns, tool calls and tool results, which include target source, so protect them like the repository. |
| `VVAHARNESS_NO_BANNER` | unset | Suppress the startup wordmark on a terminal. Set to any value. |

> The `validate`/`s11` subsystem reads a small credential/host-local
> environment surface, including `VVAHARNESS_CLAUDE_BINARY` (see the table
> above), `VVAHARNESS_GHE_TOKEN` and `VVAHARNESS_GHE_ARCHIVED_TOKEN` (set as
> `GH_ENTERPRISE_TOKEN` and `GH_ARCHIVED_TOKEN` in the S11 session
> environment); a `via: deepagents` validate role also honours
> `VVAHARNESS_TLS_CLIENT_CERT`/`_KEY`, like every deepagents role. **Every
> tunable — model, `via`, effort, turns, budget, findings cap, tool
> allowlist, persona models — comes from the profile's `models.validate` /
> `step_validate` block and is passed in-process, never through the
> environment.** Environment variables
> like `VVAHARNESS_MODEL`, `VVAHARNESS_EFFORT`, `VVAHARNESS_VIA`,
> `VVAHARNESS_MAX_RETRIES`, or a per-persona `*_MODEL` are **not read by any
> code**; setting them has no effect. Tune the profile, not the environment.

---

## 5. Configuration

Profiles let you change scan behavior without editing the package. Start from a
shipped profile, then change only the settings needed for your target; this
keeps defaults and model-role wiring intact.

### Select and safely override a profile

The effective configuration is selected in this order:

1. `--config <path>`
2. `./config.yaml` in the current directory, unless the enclosing git
   repository tracks it or its `config.local.yaml`, or that repository's
   index is missing or cannot be read; then the packaged default applies and
   a warning names the file. Pass `--config ./config.yaml` to use a tracked
   profile on purpose; a `config.local.yaml` beside it is merged as well.
3. The packaged `default.yaml`

A `config.local.yaml` beside the selected YAML file is deep-merged on top for
machine-specific settings. Keep it operator-owned and not group/world-writable;
it can change model routes, endpoints, TLS, and tool permissions. Set
`VVAHARNESS_NO_LOCAL_CONFIG=1` in the process environment to ignore it for a
reproducible run. The CLI refuses an explicitly selected config inside a scan
target and ignores an auto-detected target config by default, because scanned
repositories are untrusted input. In a batch, every local manifest entry and
every directory staged under `--workspace` is a target. Keep your config,
overlay, and `.env` outside every target.

The tracked rule refuses a `.env` or an auto-detected `config.yaml` in the
current directory when the enclosing git repository tracks it (or the
`config.local.yaml` beside it), or when that repository's index is missing
or cannot be read. It needs no named target, so it also covers commands that
name none. Each command checks these files:

| Command | What is checked |
|---|---|
| `scan --repo` | The `--repo` path, and the tracked rule for `.env` and `config.yaml` |
| `scan --repo-file` | Every local entry and every staged directory, then the tracked rule for `.env` and `config.yaml` |
| `doctor`, `setup`, `estimate`, `remediate`, `ev-replay`, `validate` | The tracked rule for `.env` and `config.yaml`, plus the `--repo` path where the command takes one |
| `gc` | The tracked rule for `.env` only |
| `scan --help` | The tracked rule for `.env`, plus the `--repo` path when `--repo` is also given |
| `vvaharness`, `help`, `-h`, `--help` | Nothing is read |

Copy a shipped profile instead of writing a new config from scratch:

```bash
cp vvaharness/config/profiles/default.yaml ./config.yaml
# edit ./config.yaml, then validate it before scanning
vvaharness doctor --config ./config.yaml
```

Use `--config` to select another shipped profile. Without `--config`, a local
`config.yaml` takes precedence over the packaged default, with the exceptions
in the selection order above. Relative paths in the YAML, including
certificate and input paths, resolve from the selected config file's
directory, not from `.env` or the scanned repository.

### Tune for the result you need

| Goal | Starting point | Tradeoff |
|---|---|---|
| Detection only, no source edits | `default` profile, or `--stop-after s9` | The packaged default disables in-scan S10/S11; `--stop-after s9` explicitly skips them with any profile. |
| Reduce model spend | Reduce `step2.max_threats` (fewer deep-dive units), `step4.max_model_calls` and `step4.max_findings_per_run`. `step4.parallel` changes concurrency, not spend | Fewer deep-dive units, model calls or findings may reduce coverage. Check diagnostics and the report's excluded/unreached-file information. |
| Prefer precision | Raise `step6_verify.min_confidence` | More candidate findings are excluded; review the resulting report and its verification rationale. |
| Prefer recall | Use `full.yaml` | Higher threat/finding caps and a lower confidence floor usually mean more spend and more false positives. `full.yaml` also turns on S10 fix mode, which edits source; add `--stop-after s9` for detection only. |
| Exclude generated or irrelevant files | `step1.exclude_dirs`, `exclude_exts`, `exclude_globs`, or `--step1-config` | Excluded files are not analyzed. Review the report's exclusions; the automatic exclusion survey is enabled in shipped profiles and can be disabled with `--no-auto-step1`. |
| Change model/provider per stage | Edit `models:` in a copied profile | Each route has different credentials and capabilities; check [Backends](#4-backends), then run `doctor --config`. |
| Enable in-scan remediation/validation | `step_remediate.enabled` / `step_validate.enabled` | S10 fix mode can edit scanned source. S11 is read-only. No scan `--validate` flag exists. |

Top-level sections are organized by responsibility:

| Section | Use it to change |
|---|---|
| `models` | Model IDs, transport (`via`), and provider per role |
| `step0` | Built-in deterministic source/sink seed; `languages`; legacy `callgraph_detection` preflight behavior |
| `step1` | File exclusions/size limits, automatic exclusions, config deduplication, and protection vetoes |
| `step2` | Threat count, evidence/prompt caps, tools, graph requirements, and deadlines |
| `step3` | No live tuning keys; decomposition is deterministic |
| `step4` | Deep-dive parallelism, batching, finding/token caps, evidence/graph tools, and deadlines |
| `step5_prefilter`, `step5_detectors` | Deterministic re-anchoring, line-distance deduplication, detector enablement, and detector row cap |
| `step6_verify` | Verification confidence, batching/retries, graph/evidence gates, and time limits |
| `step6_exploit_verification` | EV activation/safety/traffic settings; see [features.md](features.md#exploit-verification-add-live-api-evidence) for the complete EV option table |
| `step7_dedup`, `step8` | Semantic and same-site deduplication, chain context, ranking, and deadlines |
| `step9` | SARIF duplicate-result suppression |
| `step_remediate`, `step_validate` | In-scan S10/S11 enablement, per-finding limits, and tool policy |
| `inject` | Optional CVE, controls, CMDB, and remediation-policy inputs |
| `batch`, `pricing` | Repository-clone behavior and operator-supplied token prices |
| `cache_markers`, `cache_route`, `cache_min_block_tokens` | Prompt-cache behavior by route; see [Prompt caching](#prompt-caching) |
| `scan_progress`, `output` | Progress output, report options, and cleanup behavior |

Common per-stage controls:

| Block | Settings to start with | Main effect |
|---|---|---|
| `step0` | `languages`, `callgraph_detection` | `languages` filters the seed's reported language labels. The scan always uses built-in deterministic patterns; `callgraph_detection: llm` does not run an LLM seed and only enables legacy-role preflight checks. |
| `step1` | `exclude_dirs`, `exclude_exts`, `exclude_globs`, `max_file_kb`, `auto_exclude`, `config_dedup`, `auto_exclude_protect_*` | Control scan scope and deduplicate repeated config files. Protection switches prevent model-proposed exclusions from hiding templates, secrets, key material, or client-side sinks. |
| `step2` | `max_threats`, prompt/evidence caps, `empty_retry`, `allowed_tools`, `require_graph`, `deadline`, `replay_timeout`, `resume_timeout` | Trade threat coverage and model effort against cost; keep tools read-only and use deadlines to bound sessions. |
| `step4` | `parallel`, `batch_size`, `split_retry`, `max_findings_per_run`, `max_turns`, `max_model_calls`, `require_graph`, `deadline` | Control the deepest analysis stage. Lower caps can reduce spend and recall; batching shares sessions across units. |
| `step5_prefilter` | `sink_reanchor`, `sink_reanchor_max_move_lines`, `line_tolerance` | Re-anchor header-level findings to dangerous statements and tune same-site collapsing. |
| `step6_verify` | `min_confidence`, `parallel`, `batch_size`, `split_retry`, `graph_tools`, `require_graph`, `batch_wall_clock_ceiling`, `progress_file` | Adjust verification strictness, throughput, graph evidence, retries, and time limits. Raising confidence excludes more candidates. |
| `step5_detectors` | `enabled`, `max_rows` | Toggle deterministic candidates and cap how many enter verification. |
| `step6_exploit_verification` | `enabled`, `on_unreachable`, `safe_mode`, `allow_state_changing_methods`, `parallel`, `rate_limit_rps`, `max_requests_per_finding`, `oob` | Configure optional live API testing; keep it off unless explicitly authorized and pointed at a disposable local target. See the EV settings table in [features.md](features.md#exploit-verification-add-live-api-evidence). |
| `step7_dedup` | `semantic`, `line_tolerance`, `per_sink_keep` | Tune semantic and deterministic duplicate handling without losing distinct sink locations. |
| `step8` | `prompt_token_budget`, `severity_lift_gate`, `chain_quality_checks`, `chain_dedup`, `prompt_fact_blocks`, `deadline`, `hop_text` | Control chain-analysis context, rank promotion, and quality disclosures. |
| `step9` | `duplicate_result_guard` | Suppress duplicate SARIF results without removing findings from Markdown or `findings.json`. |
| `step_remediate` | `enabled`, `top_n_findings`, `max_budget_usd`, `max_turns`, `max_model_calls`, `timeout`, `enforce_policy`, `policy_file`, `playbook_file` | Enable and bound S10. Fix mode can edit target source; the policy gate constrains changes. |
| `step_validate` | `enabled`, `effort`, `max_findings`, `max_turns`, `max_model_calls`, `orchestrator_max_model_calls`, `max_budget_usd`, `timeout`, `allowed_tools` | Enable and bound read-only S11 validation. On `cli` and `sdk`, `allowed_tools` narrows each persona's Read, Grep and Glob; the five fact tools (`DiffTouched`, `ChangedLines`, `DiffImpactMap`, `PatternScan`, `TestInventory`) always stay, and the list cannot add a tool. |
| `inject` | `cve_file`, `controls_file`, `cmdb_file` | Add known-CVE, design-control, and application-context evidence. Missing files skip only their corresponding enrichment. |
| `batch` / `pricing` | `git_token`, `git_base_url`, `skip_repo_patterns` / `file` | Set private-repository clone behavior and an optional operator pricing table. |
| Prompt caching | `cache_markers`, `cache_route`, `cache_min_block_tokens` | Trade cache-marker compatibility against repeat-input cost; `doctor --cache-probe` spends tokens to test observed provider accounting. |
| `scan_progress` | `enabled`, `style` | Choose stage-only, compact, verbose, summary, or live output (`live` repaints a stage table on a terminal). Avoid `llm_debug` unless prompt payload logging is appropriate for your data. |
| `output` | `posture_channel`, `emit_unreachable_appendix`, `preserve_on_cleanup`, `ingest_url`, `ingest_verify` | Control report presentation, retained batch-clone folders, and optional report upload. |

S3 is deterministic and has no live configuration keys. `max_turns` is a hard
turn ceiling on `cli`, `sdk`, and `openai`, but on `deepagents` it maps to a
LangGraph recursion budget and is not a hard turn cap; use `max_model_calls`,
`max_tokens`, and deadlines to bound DeepAgents work. For S11,
`step_validate.max_turns` is a hard cap on `cli` and `sdk`. It is not a cap on
`deepagents`, and a `via: openai` validate role also runs on `deepagents`.
`step_validate.timeout` (3600 seconds by default) bounds each S11 session
on every route, and `step_validate.effort` does not scale it. On expiry the
case is reported `INCONCLUSIVE` with `VVAH-E008`, S11 goes on to the next
case, and the run exits `1`. An inconclusive verdict from a completed session
still exits `0`. `0` or an unset value uses the default, so S11
always has a clock. On `deepagents`, `step_remediate.max_model_calls` (20 by
default), `step_validate.max_model_calls` (60 by default, for each reviewer
persona) and `step_validate.orchestrator_max_model_calls` (40 by default, for
the orchestrator) are the call caps that `max_turns` is not. The S10 cap also
applies to the `fixer` subagent, shared across its dispatches in one session.
On the last permitted call every tool except the outcome report is withdrawn,
so a session that is not converging reports instead of running out its
timeout. A session that ends on its own, without reporting, gets one more call
that asks for the report, so it can use one call more than its cap. `0` leaves
the session unmetered. The EV-specific matrix and backend/model compatibility
tables remain in [features.md](features.md) and [models.md](models.md);
error codes and recovery actions are in [errors.md](errors.md).

S1 itself is deterministic and makes no model call. The shipped `step1.auto_exclude`
survey is a separate model call that proposes per-repository file exclusions;
review the resulting scope and disable it with `--no-auto-step1` when you need
only manually configured exclusions. The tool protects template, key-material,
secret-bearing, and detected client-sink files from model-proposed exclusions,
but manually configured exclusions still take effect.

### TLS and private gateways

Every TLS setting is optional. Public Anthropic and OpenAI endpoints use the
operating system's normal trust store, so with only an API key set no custom
URL or certificate is needed. For a private gateway, use its base URL, and add
a CA bundle only when its certificate chain, or that of a TLS-intercepting
proxy, is not trusted by the OS. Do not disable certificate verification except
in a disposable test environment.

| Route | Endpoint and CA settings | mTLS |
|---|---|---|
| `sdk` | `ANTHROPIC_SDK_BASE_URL` (overrides `ANTHROPIC_BASE_URL` when set), `ANTHROPIC_SDK_CA_CERT` (or `SSL_CERT_FILE`) | `ANTHROPIC_SDK_CLIENT_CERT` for detection |
| `openai` | `OPENAI_BASE_URL`, `OPENAI_CA_CERT` | Not supported on the direct route |
| `cli` | `ANTHROPIC_BASE_URL`, `CLAUDE_CLI_CA_CERT` (passed as `NODE_EXTRA_CA_CERTS`) | Not supported |
| `deepagents` | Set the matching `sdk:`/`openai:` `base_url` and `ca_cert`, or use `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL`. For Anthropic detection and S10 roles, `ANTHROPIC_SDK_BASE_URL` (the shipped `sdk.base_url`) overrides `ANTHROPIC_BASE_URL` when set; S11 uses `ANTHROPIC_BASE_URL`. Anthropic roles use `SSL_CERT_FILE` or `SSL_CERT_DIR` for ambient CA trust | `client_cert` for detection; `VVAHARNESS_TLS_CLIENT_CERT` for deepagents roles |

- **Which profile block a role reads.** The `sdk:`, `openai:` and `cli:`
  blocks each take optional `verify_ssl` and `ca_cert` keys; the `cli:` CA
  bundle (`${CLAUDE_CLI_CA_CERT}`) is passed to the direct adapter's `claude`
  subprocess. A `via: deepagents` detection role reads `verify_ssl`, `ca_cert`
  and `client_cert` from the `sdk:` (Anthropic) or `openai:` (OpenAI-compatible)
  block that matches its resolved vendor, never from `cli:`. The default
  S10/S11 read `SSL_CERT_FILE` and `VVAHARNESS_TLS_CLIENT_CERT` from the process
  environment instead.
- **Which CA variable a route reads.** `SSL_CERT_FILE`, or the profile's
  `ca_cert` (`ANTHROPIC_SDK_CA_CERT` in the shipped profiles), serves the Python
  Anthropic clients: `via: sdk` detection and Anthropic-routed `via: deepagents`.
  The Anthropic DeepAgents route ignores `NODE_EXTRA_CA_CERTS` and
  `REQUESTS_CA_BUNDLE`. `NODE_EXTRA_CA_CERTS` serves the Node-based paths (the
  `claude` subprocess of `via: cli` roles and the Agent-SDK S11 launcher) and
  OpenAI-routed DeepAgents roles; set it in addition when your profile uses
  those routes.
- **Certificate paths.** Use absolute paths. A relative path in an `sdk:`,
  `openai:` or `cli:` block resolves against the selected config file's
  directory, not `.env` or the working directory, and network/UNC paths there
  are refused. CA paths from the environment (`SSL_CERT_FILE`,
  `NODE_EXTRA_CA_CERTS`) are used as given.
- **CA bundle hint.** In their TLS advice, `setup` and `doctor` name a CA
  bundle: the file that `NODE_EXTRA_CA_CERTS` names, else `~/cacerts.pem`,
  whichever exists first. `setup --write-env` also writes that path to
  `SSL_CERT_FILE` and `NODE_EXTRA_CA_CERTS` in the new `.env`. A scan never
  reads `~/cacerts.pem`; it reads only the CA settings above.
- **mTLS.** Client certificates work on the direct Anthropic SDK detection
  route and on every `via: deepagents` role, including the default S10/S11
  (`VVAHARNESS_TLS_CLIENT_CERT`). `via: cli` cannot present one, because Node
  reads no client certificate from the environment; the direct `via: openai`
  route cannot either.
- **Beta flags.** If a gateway returns `400 invalid beta flag`, set
  `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1`.

### Prompt caching

Caching can reduce repeat-input cost when the selected provider and gateway
support it. Every shipped profile sets `cache_route: anthropic`, so `via: sdk`
roles always send Anthropic cache markers. If your gateway rejects them, set
`cache_route: auto` in `config.local.yaml`: it classifies the endpoint by host
and sends no markers to a host it cannot classify. `cache_markers: off`
disables markers on SDK/OpenAI routes; for DeepAgents, set
`sdk.cache_markers: off` as well. `cache_route` does not control DeepAgents
caching. Use `vvaharness doctor --cache-probe --config <profile>` to
test provider accounting; it makes live model requests and spends tokens.

### Optional scan inputs

The `inject` section accepts known-CVE data, design controls, and a CMDB export.
Missing files do not stop a scan; the corresponding enrichment is skipped. The
repository includes example templates under `inputs/`. Copy them to local
working filenames and point the active config at those paths:

```bash
cp inputs/cmdb.example.csv inputs/cmdb.csv
cp inputs/known_cves.example.json inputs/known_cves.json
cp inputs/design_controls.example.yaml inputs/design_controls.yaml
```

Real input files are git-ignored; do not force-add internal data. Without a
CMDB export, base CVSS and OffensivePriority are still computed, but
VulContextSeverity environmental scoring is skipped.

Relative `inject.*` paths are resolved against the selected profile's directory.
If you copy a shipped profile to the repository root, update its `../../../inputs/`
paths to `./inputs/` or absolute paths; otherwise the optional enrichment is
skipped with a diagnostic.

---

## 6. Output

Per target, under `<target>/security-scan/`:

| File | Contents |
|---|---|
| `<module>_<ts>_report.md` | findings + dropped-findings appendix |
| `<module>_<ts>_report.sarif` | SARIF 2.1.0 for tooling ingestion |
| `findings.json` | Typed `FinalReport` used by remediation and other machine consumers |
| `<module>_<ts>_errors.jsonl` | Per-run diagnostics, including recovered/non-fatal and some fatal errors; absent when no records were logged |

A run under a `sandbox:` profile writes these files, and its run manifest,
under `$VVAHARNESS_STATE_DIR/contained/<run_id>/artifacts/<run_id>/<instance_id>/` instead, because
the repository mount can be read-only. The scan prints that directory as
`[out] artifacts dir <path>`. See [SBX.md](SBX.md#output-locations).

The `validate` command writes per-DTO under
`<repo>/security-remediation/<NN_slug>/`: the verdict goes into the latest
attempt's `verdict` in `finding_case.json`, and the case `state` derives to
`validated`, `failed`, `open`, `pending` or `declined`. When a source
session log is available and redaction/persistence succeeds, a redacted
`validation_session_<finding>.jsonl` transcript is also retained; this audit
artifact is best-effort. The agent's `validation_report.json` and
`synthesized_gates.json` are written into the ephemeral staging workspace
(`--workspace`, else a directory under the OS temp directory), consumed for
host-side scoring, and removed on
completion — they are **not** persisted under the DTO folder.

Batch scans also write `<workspace>/batch_summary.md`. Every **scan** writes
`run_manifest_YYYYMMDDTHHMMSSZ.json` in the current working directory (tool version, detection
model roles — each with `id`, `via`, `provider`, and its resolved route —
config/overlay hashes, target git SHA, arguments, outcome, timing, and — when
Step 11 ran — a `remediation` rollup of validation outcomes; that key is
omitted rather than zeroed when validation did not run; if a same-second name
already exists, `_NN` is appended)
so each scan is auditable. See [architecture.md](architecture.md#out) for the
full report/SARIF anatomy and the manifest field reference.

Manifest costs are estimates where `stages.<stage>.cost_estimated` is `true`:
S11 is estimated, and EV model calls are grouped under a representative role
for pricing. Token counts are usage telemetry, not a spend limit; some API
routes do not expose provider-billed costs.

### Interpret results

Read **Scan Health** before treating a report as complete. A `DEGRADED` marker,
a hollow-scan warning, failed deep-dive units, or degraded threat-model
coverage means investigation was incomplete; findings can still be written, so
do not treat an empty or small result as evidence that the target is clean.
Check the command exit status and the named stage errors, then correct the cause
and rerun. File coverage reports how much of the in-scope inventory was
processed; it does not measure execution-path coverage or prove every weakness
was found.

Treat every finding as a triage candidate. The S6 verifier is part of the same
LLM-driven pipeline, so its `Verifier confirmation rate` is not an independently
measured precision score. The severity label is the VulContextSeverity band
when application context is supplied, else the CVSS 3.1 base-score band
(Critical 9.0–10.0, High 7.0–8.9, Medium 4.0–6.9, Low 0.1–3.9). A finding that
ships without a CVSS vector keeps the model's own severity label.
OffensivePriority is a separate ranking and never changes the label; the report
notes when missing CMDB/application context limits that scoring.
The dropped-findings appendix distinguishes excluded candidates and duplicates;
an inconclusive or failed verification is not proof of safety.

### Progress & logs
On an interactive terminal each executed stage shows a **live spinner** with
elapsed time, replaced by a green `✓` + duration when it finishes (`✗` on
failure). A stage that finished but recorded unrecovered (non-fatal) errors while
it ran is marked with a yellow **`⚠`** rather than `✓`: it did not fail, but it lost
coverage, and that must not read as a clean stage at a glance. That line also
carries the error count and a pointer to the per-run `errors.jsonl`, and the stage
is recorded in `run_manifest_*.json` with the outcome `completed_with_errors` instead
of `completed`. The `⚠` does not change the exit code — a stage that ran to
completion is still a completed stage. Records the pipeline recovered from, or
that are purely informational, still appear in `errors.jsonl` but do not
count toward that line. Each stage line shows its stage number out of 11, from
`[0/11]` for S0 to `[11/11]` for S11. On CI / non-TTY
the tool prints plain `▶`/`✓`/`⚠`/`✗` lines (the `⚠` carries no colour
there, which is why the glyph itself changes and not merely its colour). For
machine-readable output set **`VVAHARNESS_JSON_LOGS=1`** — each stage then emits
a structured JSON event (`stage_start` / `stage_ok` / `stage_fail` with timing;
`stage_ok` also carries an `errors` count when the stage recorded unrecovered
errors) instead, alongside the existing JSON artifacts (`run_manifest_*.json`,
`*_errors.jsonl`, SARIF).

### Observability
`scan_progress` is the file/chunk-level observability stream. It is enabled in
`compact` mode by `default.yaml`, `full.yaml`, `semgrep.yaml` and `sandbox.yaml`, `verbose` by
`taint.yaml`, and disabled by `sdk.yaml` unless overridden. No shipped profile
enables `llm_debug` — it is opt-in. It prints the full prompt, including scanned
source code, of every single-turn model call (agentic sessions are not
printed), so treat its stderr with the same care as the repository.

Enable it in either way:

1. Config profile:
```yaml
scan_progress:
  enabled: true
  style: verbose   # compact | verbose | summary_only | stage_only | llm_debug | live
```

  Use `stage_only` for only stage start/done lines, each prefixed with a stage
  counter. Use `live` for a stage table that repaints on a terminal; without a
  terminal it falls back to `compact`. Add
  `--s6-progress-file` to publish a queryable S6 verification counter after each
  finding.

2. Environment override:
```bash
VVAHARNESS_SCAN_PROGRESS_ENABLED=1 vvaharness scan --repo /path/to/target
```

When observability is enabled, progress starts at the first detection stage and
prints stage events for all scan stages (`s0`–`s11`):

- All six shipped profiles run the deterministic S0 seed; a resumed S0 can
  report `cached`. S10/S11 report `outcome=disabled` when remediation or
  validation is disabled or cannot run.

You will see lines such as:

```text
[progress] stage-start s0   rules
[progress] stage-done  s0   outcome=completed  0.9s
[progress] discovered    247 files  (repo: my-service)
[progress] queued      chunk-01 ...
[progress] scanning    chunk-01 ...
[progress] scanned     chunk-01 ... outcome=completed findings=2
[progress] stage-done  s10  outcome=completed  12.3s  attempted=5 fixed=4 not_fixed=1
[progress] stage-done  s11  outcome=completed  18.7s  validated=5 passed=4 failed=1
```

`style: verbose` prints file-by-file lines (`discovered`, `queued`, `scanning`,
`scanned`) plus stage milestones (`stage-start`, `stage-note`, `stage-done`).
`style: llm_debug` adds backend payload traces (phase/model/backend +
`system_prompt` and `user_prompt` content) for each single-turn model call.

### Save verbose output to a log file

#### Linux / macOS (`bash` / `zsh`)

To save terminal output while still seeing it live, pipe both stdout and stderr
to `tee`:

```bash
mkdir -p logs
set -o pipefail
VVAHARNESS_SCAN_PROGRESS_ENABLED=1 vvaharness scan --repo /path/to/target 2>&1 \
  | tee logs/scan-$(date +%Y%m%d-%H%M%S).log
```

- `2>&1` captures stderr (where progress/stage lines are printed).
- `set -o pipefail` preserves scan failure as the shell exit code when piping.

With `set -o pipefail`, the pipeline preserves the scan command's exit status.
The CLI exit codes are `0` clean, `1` pipeline failure, `2` refused before the
work the refusal guards, `3` completed but nothing remediated validated as
fixed, `130` interrupted (SIGINT, Ctrl-C), and `143` terminated (SIGTERM). Scripts
should branch on the code, not grep the log — see
[architecture.md → Exit codes](architecture.md#exit-codes) for the full table, the
`1`-vs-`3` distinction, and what `2` does and does not promise.

Append to an existing log instead of creating a new one:

```bash
VVAHARNESS_SCAN_PROGRESS_ENABLED=1 vvaharness scan --repo /path/to/target 2>&1 \
  | tee -a logs/scan-latest.log
```

If you want a full terminal transcript (including TTY spinner rendering), use
`script`:

```bash
mkdir -p logs
script -q logs/scan-terminal-$(date +%Y%m%d-%H%M%S).log \
  vvaharness scan --repo /path/to/target
```

#### Windows (PowerShell)

Create a timestamped log while streaming output live:

```powershell
New-Item -ItemType Directory -Force -Path logs | Out-Null
$ts = Get-Date -Format "yyyyMMdd-HHmmss"
vvaharness scan --repo C:\path\to\target 2>&1 |
  Tee-Object -FilePath "logs/scan-$ts.log"
exit $LASTEXITCODE
```

Append to a rolling log:

```powershell
vvaharness scan --repo C:\path\to\target 2>&1 |
  Tee-Object -FilePath "logs/scan-latest.log" -Append
exit $LASTEXITCODE
```

Full terminal transcript (Windows equivalent of `script`):

```powershell
New-Item -ItemType Directory -Force -Path logs | Out-Null
Start-Transcript -Path "logs/scan-terminal-$((Get-Date).ToString('yyyyMMdd-HHmmss')).log"
vvaharness scan --repo C:\path\to\target
Stop-Transcript
exit $LASTEXITCODE
```

---

## 7. Limitations

[limitations.md](limitations.md) lists the known limits, their impact and what
to do about them. Read it before you rely on a result, before you enable S10
remediation or exploit verification, and before you scan a repository you do not
fully trust.

---

## 8. Troubleshooting

| Symptom | Fix |
|---|---|
| `command not found: vvaharness` | use `uv run vvaharness …` or `pipx install .`, or run `python3 -m vvaharness …` |
| `ANTHROPIC_SDK_API_KEY not set` | put it in `.env` (auto-loaded) or export it; re-run `vvaharness doctor` |
| `claude` CLI not found / not logged in | install the Claude Code CLI, then run `claude` and use `/login` (or `claude setup-token`) |
| Scan stops with an authentication or proxy error | fix the credential or proxy setting, run `vvaharness doctor`, then run the scan again **without** `--resume`. A resumed run re-runs S4 when any deep-dive unit halted; when S4 is reused, it keeps the verification batches that the error stopped, so those findings stay unverified |
| Scan too slow / costly on a huge repo | add exclusions in the config `step1` section, or a `--step1-config` overlay; AI auto-exclude (`--auto-step1`) already runs by default in all shipped profiles |
| Re-run only later stages | `--resume` (reuses checkpoints in `$VVAHARNESS_STATE_DIR/vvaharness.db`) |

See [models](models.md), [outputs](architecture.md#out), and
[batch-CSV](architecture.md#batch-input--reposcsv) details in the specialist
references.
