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
# AGENTS.md: operate vvaharness (for AI coding agents)

**vvaharness** is a *released* command-line security scanner. It finds vulnerability candidates and writes a Markdown report, SARIF 2.1.0 and `findings.json`. **Operate it. Do not develop or repair it.** Read this file fully before you run any command.

## The four rules

1. **Do not modify the product's source (`vvaharness/`) to make a scan run.** *Why:* a hand-edited tool gives unsupported, non-reproducible results.
2. **Do not hand-write config files.** Pick a shipped profile with `--config`. The one exception is a git-ignored `config.local.yaml` beside the chosen config. For a shipped profile that folder is `vvaharness/config/profiles/`, where the overlay is the only file you may add under `vvaharness/`. It applies to every profile, is deep-merged, and prints `config overlay: <path> applied`. *Why:* shipped profiles are tested combinations of models and stages.
3. **On any failure, run `vvaharness setup` (or `doctor`) with the same `--config`, fix the environment it points to, and re-run the same command.** *Why:* the checks name the exact missing credential, endpoint or dependency, but only for the profile you pass.
4. **Scan only code the user is authorized to scan. Never arm exploit verification or fix mode unless the user asks.** *Why:* exploit verification sends live attack traffic, and fix mode edits the user's source.

If the tool misbehaves after `setup` and `doctor` are green, report a bug and do not patch around it. Attach the traceback from `<target>/security-scan/*_errors.jsonl`, after you check it for secrets: bug reports are public.

## Before you scan

- Confirm that the user may scan the code. Prompts send target source to the model provider, and scans spend tokens. Run `vvaharness estimate --repo <path>` first: it spends none.
- Keep `VVAHARNESS_INGEST_URL` and `VVAHARNESS_INGEST_TOKEN` unset unless the user wants a report upload. When both are set (a stale `.env` value counts), every scan uploads its report and SARIF after S9, also with `--stop-after s9`.
- Keep `EV_API_COLLECTION` unset unless the user asks for [exploit verification](#exploit-verification-beta--api-only).

## First run

```bash
uv sync
uv run vvaharness setup
```

Other install paths: [Install](docs/USER_GUIDE.md#install). Re-run `setup` until it is green, and again with `--config <profile>` after you pick one: each profile needs other credentials. `setup` spends no tokens. `doctor` sends one short request per model, so it spends a few. See [Credentials and `.env`](docs/USER_GUIDE.md#credentials-and-env).

`setup` downloads the MITRE CWE and CAPEC reference data once ([how scans use it](docs/architecture.md#mitre-cwe-and-capec-reference-data)). `--refresh-mitre` forces a fresh download. Offline, set `VVAH_MITRE_CWE_ZIP` and `VVAH_MITRE_CAPEC_ZIP` to local archives, or `VVAHARNESS_MITRE_DB` to a database built elsewhere. If the download fails, `setup` still finishes and scans run without MITRE data.

Run `vvaharness setup --install-agents` only when the user asks, and never inside the scan target. It writes a shorter version of this file into the current directory (and, for installed agents, your home folder), never over a file ([details](docs/USER_GUIDE.md#check-readiness-with-setup-and-doctor)).

## Choose a profile

Pass `--config vvaharness/config/profiles/<name>.yaml` (relative to the checkout root, or absolute from another folder). Do not rely on an auto-detected `./config.yaml`. The scan prints the effective path as `config: ...` ([selection rules](docs/USER_GUIDE.md#how-a-config-is-selected)).

| Profile | Use it when | Extra needs |
|---|---|---|
| `default` | A plain detection scan. | None. |
| `semgrep` | You want Semgrep evidence. | A `semgrep` binary, and network access to the Semgrep registry. |
| `advanced` | You want every setting listed. It behaves like `default`. | None. |
| `sandbox` (Beta) | The user wants the scan contained. | Docker, the `[sandbox]` extra and two locally built images ([Build the images](docs/SBX.md#build-the-images)). Roles on `via: cli` are refused. |

S10, S11 and exploit verification stay off or `auto` in every profile, and `sandbox` contains a run without widening it. `vvaharness doctor --config <profile>` lists a profile's needs. Gateways and private CAs: [Models](docs/models.md#connect-through-a-gateway-or-private-ca). A 401 behind a gateway usually means `ANTHROPIC_BASE_URL` is unset.

## Run a scan

```bash
vvaharness estimate --repo <path>
vvaharness scan --repo <path> --stop-after s9 --config <profile>
```

- `--stop-after s9` ends the scan after the report and SARIF, and skips S10 and S11 on any profile. It does **not** turn off exploit verification or the report upload.
- Scripts branch on the exit code, not on log text: [Exit codes](docs/architecture.md#exit-codes). Flags: [Scan flags](docs/USER_GUIDE.md#scan-flags). Log markers: [Progress](docs/USER_GUIDE.md#progress).
- A failure prints one line, `✗ scan failed: ...`: look it up in [Errors and exit codes](docs/errors.md), and re-run with `VVAHARNESS_DEBUG=1` for a full trace.

## Remediation (S10) and validation (S11)

> [!WARNING]
> **S10 fix mode edits files in the target repository.** It applies patches and writes `<repo>/security-remediation/`. Three things arm it: `vvaharness scan --remediate`, `step_remediate.enabled: true` in a config, and `vvaharness remediate` without `--mode report-only`. No approval pause precedes an edit. Run it only when the user asks, on a clean tree they can review.
>
> To be sure that nothing edits source, pass `--stop-after s9` to every scan and `--mode report-only` to every `remediate`. On `via: cli`, also list only `Read` and `Grep` in `step_remediate.allowed_tools`: that route keeps every tool you list except `Bash`, even in report-only mode, and the shipped list has `Edit` and `Write`.

S10 falls back to report-only and prints `[remediate] REFUSING fix mode` when the target has a symlink that resolves outside it, dangles or loops, when S10 cannot finish checking for such links (more than 20,000 files or directories, an unreadable directory or a failed walk), or when the target is not a git repository and holds more than 20,000 files or 64 MiB (it cannot snapshot the tree to roll back an edit). Then it edits no source on `via: sdk`, `via: openai` and `via: deepagents`. Tell the user the cause, and never delete a link without asking: it is part of their checkout. Offer a copy without the link, a git checkout or a smaller `--repo` subfolder.

- `--remediate` turns on S10 only. In-scan S11 needs `step_validate.enabled: true`. No scan `--validate` flag exists.
- `vvaharness remediate --repo <path>` works on a prior scan's findings. Its default is fix mode. `--mode report-only` proposes fixes without edits, except on `via: cli` (see above).
- `vvaharness validate --repo <path>` runs a review panel over recorded fixes. It never edits source and writes its decisions under `<repo>/security-remediation/`. It judges the checkout as it is, so apply the fix first, with the user's approval.
- `validate` judges only cases that `remediate` or in-scan S10 recorded in this machine's state store. *Why:* a case file committed to the repository is untrusted input.
- Leave `validate --workspace` unset, or pass a new or empty folder outside the repository. *Why:* a workspace inside it would load the target's own `CLAUDE.md` as instructions for the panel.

See [Remediate](docs/features.md#remediate-propose-or-apply-fixes) and [Validate](docs/features.md#validate-review-fixes-independently).

## Exploit verification (Beta — API only)

> [!WARNING]
> **Exploit verification sends live attack traffic, including `POST` requests that create records, to a local target.** It needs a Postman, OpenAPI or Swagger collection and checks only findings that map to an HTTP endpoint.
>
> - `PUT` and `PATCH` are off in the code and in every shipped profile. They need `step6_exploit_verification: {allow_state_changing_methods: true}` in a config file, preferably `config.local.yaml` next to the profile. `DELETE` also needs `safe_mode: false`. Never opt in unless the user asks.
> - **`EV_API_COLLECTION` arms it.** A stale value in the loaded `.env` counts: `./.env`, else `~/.env`.
> - `--resume` arms it again for a run that had it, even with the variable unset.
> - `scan --stop-after ev` is not a dry run. It sends one request per collection path, then stops before the code graph build. It spends no model tokens.
> - `vvaharness ev-replay --repo <path>` sends the stored confirming requests to the target in `EV_TARGET_URL`. It needs no collection. It can spend model tokens, and `step6_exploit_verification.enabled: false` does not stop it.
> - **To send no traffic, unset `EV_API_COLLECTION` in the shell, remove it from `./.env` and `~/.env`, and start a fresh run without `--resume`.**
> - To keep a resumed run off, set `step6_exploit_verification: {enabled: false}` in `config.local.yaml`, and unset the variable too: with both set, the scan exits `2`.

- Arm it only against a disposable local deployment. An armed run prints `[ev] methods open to the target: ...` before its first request: if you did not expect that line, stop the run.
- The shipped `sandbox` profile uses `sandbox.egress: mediated`, which refuses an armed run. A contained run needs a profile the user provides, with `sandbox.egress: scoped` and `egress_grants: [ev]`. Never edit the shipped profile, and never use `egress: open` (unrestricted network access). See [Exploit verification in the sandbox](docs/SBX.md#run-exploit-verification-in-the-sandbox).
- See [Exploit verification](docs/features.md#exploit-verification-add-live-api-evidence) and its [trust model](docs/security.md#exploit-verification-trust-model).

## Outputs

A scan writes `<module>_<ts>_report.md` and `.sarif`, the typed `findings.json` and `*_errors.jsonl` (only when a stage logged an error) under `<target>/security-scan/`. The run manifest `run_manifest_<ts>.json` lands in the current directory. A `sandbox` run writes all of them under `contained/` in the state directory: the scan prints `[out] artifacts dir ...`. Full list: [Output](docs/USER_GUIDE.md#6-output). Findings are **triage candidates, not confirmed vulnerabilities**: say so in every summary.

## Trust and safety

- **Invoke from outside the target with an explicit `--config`.** *Why:* the tool refuses a `--config` inside a scan target and ignores an auto-detected `config.yaml` or `.env` there, so a hostile repository cannot configure its own scan.
- **Never add `Bash` to a role's `allowed_tools`.** *Why:* a shell lets prompt injection in the target run commands on your machine. No shipped profile grants one.
- **Own the overlay.** The tool refuses a `config.local.yaml` that you (or root) do not own or that others can write. `VVAHARNESS_NO_LOCAL_CONFIG=1` skips it.
- **Use `--resume` only on unchanged code.** *Why:* it reuses the saved stage results of the repository's latest scan with checkpoints.
- **Treat output as sensitive as the repository.** *Why:* redaction masks credential-shaped values by name and shape, not by meaning. That covers stderr (above all `scan_progress.style: llm_debug`, which prints whole prompts) and exploit-verification artifacts.
- **Never add `--no-sandbox` to get past a containment error, even when the error message offers it.** Fix what `doctor` reports, or ask the user. *Why:* the flag runs the scan on the host.
- **Expect a one-time state-store upgrade after an update.** It leaves a `.pre-v<N>.bak` copy with old source snippets: keep it as private as the store ([Upgrade from 1.6.0](README.md#upgrade-from-160)).

## Further reading

[Documentation index](docs/README.md). Report a vulnerability in vvaharness: [SECURITY.md](SECURITY.md).
