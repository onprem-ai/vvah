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
# AGENTS.md — How to operate vvaharness (for AI coding agents)

**vvaharness** is a *released* command-line security-scanning product. It finds
vulnerability candidates in a codebase and writes a Markdown report and SARIF
2.1.0. Your job is to **operate it, not to develop or repair it**.

This is the operating manual for AI agents (Claude Code, GitHub Copilot, Cursor,
Codex and others). Read it fully before you run any command.

## The four rules

1. **Do not modify the product's source to make a scan run.** Files under
   `vvaharness/` are the shipped tool. *Why:* a hand-edited tool gives
   unsupported, non-reproducible results.
2. **Do not hand-write config files.** Pick a shipped profile with `--config`.
   The one sanctioned exception is a git-ignored `config.local.yaml` in the same
   directory as the chosen config. For a shipped profile, that directory is
   `vvaharness/config/profiles/`: the overlay is the only file you may add under
   `vvaharness/`, and it applies to every profile there. The tool deep-merges it
   and logs `config overlay: … applied`. *Why:* shipped profiles are tested
   combinations of models and stages.
3. **On any failure, run `vvaharness setup` (or `doctor`) with the same
   `--config`, fix the environment it points to, and re-run the same command.**
   *Why:* the checks name the exact missing credential, endpoint or dependency,
   but only for the profile you pass.
4. **Scan only code the user is authorized to scan. Never arm exploit
   verification or fix mode unless the user asks.** *Why:* exploit verification
   sends live attack traffic, and fix mode edits the user's source.

If the tool misbehaves after `setup` is green, report a bug. Do not patch around
it. Attach the traceback from `<target>/security-scan/*_errors.jsonl`. Check any
trace for secrets before you share it, because bug reports are public.

## Before you scan

Confirm the user may scan the code. Prompts send target source to the
configured model provider. Scans spend real tokens, so run
`vvaharness estimate --repo <path>` first (no spend).

Keep `VVAHARNESS_INGEST_URL` and `VVAHARNESS_INGEST_TOKEN` unset unless the user
wants a report upload. When both are set (a stale `.env` value counts), each
scan uploads its report and SARIF to that URL after S9, also with
`--stop-after s9`.

## First run

```bash
uv sync                     # this is a uv project
uv run vvaharness setup     # or: pipx install . / pip install . then `vvaharness setup`
```

Do what `setup` reports and re-run it until green. Re-run it with
`--config <profile>` after you choose a profile; each profile needs different
credentials.

Run `vvaharness setup --install-agents` only when the user asks, and never
inside the scan target, because it adds files to the current directory. It
writes a short packaged version of these rules and never overwrites a file:

- `AGENTS.md` and `.github/copilot-instructions.md` in the current directory.
- `CLAUDE.md` in the current directory and `~/.claude/skills/vvaharness/SKILL.md`
  in your home directory, when `claude` is on `PATH`.
- `GEMINI.md` in the current directory, when `gemini` is on `PATH`.
- `~/.bob/skills/vvaharness/SKILL.md` in your home directory, when `bob` is on
  `PATH`.

## Choose a profile

Pass a profile as `--config vvaharness/config/profiles/<name>.yaml`. The path is
relative to the checkout root; from another directory, pass the absolute path.
With no `--config`, a `config.yaml` in the current directory wins, unless the
enclosing git repository tracks it or `config.local.yaml`, or its index is
missing or cannot be read; otherwise the packaged `default` runs. The
effective path prints as `config: …`.

| Profile | Detection route | S10 remediation / S11 validation | Credentials | Extra needs |
|---|---|---|---|---|
| `default` | DeepAgents, Anthropic | Off / off | One Anthropic credential: `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` or `ANTHROPIC_SDK_API_KEY` | None |
| `sdk` | Anthropic SDK | On / on | `ANTHROPIC_SDK_API_KEY` (or a standard Anthropic credential) | S11 needs a `claude` CLI on `PATH` (or an absolute path in `VVAHARNESS_CLAUDE_BINARY`) and `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN` or a `claude` login |
| `full` | DeepAgents, Anthropic | On / on | One Anthropic credential | `OPENAI_API_KEY` only when exploit verification is armed (its `judge` uses OpenAI) |
| `taint` | DeepAgents, Anthropic | Off / off | One Anthropic credential | None; alternate tuning, not a separate taint engine |
| `semgrep` | DeepAgents, Anthropic | Off / off | One Anthropic credential | A `semgrep` binary on `PATH`; the shipped registry rulesets need network access |
| `sandbox` (Beta) | DeepAgents, Anthropic | Off / off | One Anthropic credential: `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` or `ANTHROPIC_SDK_API_KEY`; S11, when on, needs one of the first two | Docker, the `[sandbox]` extra and two locally built images, the sandbox and its egress proxy ([docs/SBX.md](docs/SBX.md)) |

The credentials are the shipped profiles' needs and follow the provider each
role uses: an overlay that routes roles to another provider changes them.
`doctor` lists what your configuration needs.

The `sandbox` profile (Beta) runs `scan`, `remediate`, `validate` and `ev-replay`
inside a Docker container. Use it when the user wants the scan contained and
Docker is available. Build both images first, from the checkout root:
`docker build -f docker/sandbox/Dockerfile -t vvaharness-sandbox:local --build-arg VVAHARNESS_IMAGE_VERSION="$(uv run python -c 'import vvaharness; print(vvaharness.__version__)')" --build-arg VVAHARNESS_IMAGE_GIT_SHA="$(git rev-parse --short HEAD)" .`
and `docker build -t vvaharness-egress:local - < docker/sandbox/egress.Dockerfile`;
neither is pulled. The two build arguments label the image, so `doctor` can
check that it matches the installed harness. Then run
`vvaharness doctor --config vvaharness/config/profiles/sandbox.yaml` and fix
every ✗.

## Use an Anthropic-compatible gateway (common cause of 401)

A JWT-shaped key (`eyJ…`) is a gateway token. It returns 401 against the public
API until you point the tool at the gateway. Set these in your shell or `.env`:

```bash
export ANTHROPIC_BASE_URL=https://<your-gateway>/
export SSL_CERT_FILE=/path/to/ca-bundle.pem        # only if the gateway uses a private CA
export CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1    # only on "400 invalid beta flag"
```

| Route | Endpoint variable | CA variable |
|---|---|---|
| DeepAgents roles on Anthropic, `via: sdk` roles | `ANTHROPIC_BASE_URL` (`ANTHROPIC_SDK_BASE_URL` overrides it when set) | `SSL_CERT_FILE` or `ANTHROPIC_SDK_CA_CERT` |
| `via: cli` roles, S11 launcher | `ANTHROPIC_BASE_URL` | `NODE_EXTRA_CA_CERTS` |

- If a `setup` endpoint row fails, set `ANTHROPIC_BASE_URL` to your gateway, as
  the row says.

## Run a scan

```bash
vvaharness estimate --repo /path/to/target                    # scope/cost preview, no spend
vvaharness scan --repo /path/to/target --stop-after s9 [--config <profile>]
```

- `--stop-after s9` ends the scan after the report and SARIF (S0–S9) and skips
  S10 and S11 with any profile. It does not turn off exploit verification (S6)
  or the report upload.
- Optional `--application-id <id>` tags the SARIF and drives severity context.
- Scope a large repo with `--repo <subdir>` or stop early with `--stop-after s3`.
- Each stage prints `▶` (a spinner on a terminal), then `✓`, `⚠` (finished,
  logged errors) or `✗` (failed). `scan_progress.enabled` (off in `sdk`) adds
  `[progress]` lines.
- S0 seeds the scan at no token cost: built-in patterns match Python input
  sources and common sink call names in every file. S1–S9 run for every language.

## Remediation (S10) and validation (S11)

> [!WARNING]
> **S10 remediation edits files in the target repo.** Fix mode applies patches
> and writes `<repo>/security-remediation/`. `sdk` and `full` enable it, and
> `--remediate` enables it on any profile. Run it only when the user asks, on a
> clean working tree they can review. `--stop-after s9` skips S10 and S11 with
> any profile, even with `--remediate`.
>
> If the target has a symlink that points outside it, dangles or loops, S10
> prints `[remediate] REFUSING fix mode` and runs report-only: it proposes
> fixes and edits no source file on `via: sdk`, `via: openai` and
> `via: deepagents`. On `via: cli`, list only `Read` and `Grep` in
> `step_remediate.allowed_tools` before you run S10 on that route, because
> report-only there keeps every listed tool. Report that to the user, and
> offer to scan a copy without the link. Do not delete the link without
> asking. *Why:* the link is part of the user's checkout.

- `--remediate` enables S10 only. In-scan S11 needs `step_validate.enabled: true`;
  there is no scan `--validate` flag.
- `vvaharness remediate --repo <path>` remediates a prior scan's findings. Its
  default is fix mode, which edits source; `--mode report-only` proposes fixes
  without edits on `via: sdk`, `via: openai` and `via: deepagents`. On
  `via: cli`, list only `Read` and `Grep` in `step_remediate.allowed_tools`
  first, because that route keeps every listed tool in report-only too.
- `vvaharness validate --repo <path>` runs an adversarial review panel over
  applied fixes. It never edits source; it writes its verdicts under
  `<repo>/security-remediation/`. Re-runs skip validated findings.
- `validate` judges only cases that `remediate` or in-scan S10 recorded on
  this machine for the same path. It skips other cases with `no S10 record
  for this case`. A new scan without `--resume` clears those records, so run
  `validate` before the next scan. *Why:* a case file committed to the
  repository is untrusted input.
- Leave `validate --workspace` unset, or pass a new or empty directory outside
  the repository; otherwise `validate` exits `1`. *Why:* a workspace inside
  the repository loads the target's own `CLAUDE.md` as instructions for the
  review panel.

## Exploit verification (Beta — API only)

> [!WARNING]
> **Exploit verification sends live attack traffic, including state-changing
> requests, to a localhost target.** It needs a Postman/OpenAPI/Swagger
> collection and checks only findings that map to an HTTP endpoint; all others
> stay static-analysis only.
>
> - It turns on when `EV_API_COLLECTION` is set. A stale value in the loaded
>   `.env` counts: `./.env` unless the enclosing git repository tracks it or
>   its index is missing or cannot be read, else `~/.env`. The `[env] loaded
>   …` line names the file.
> - `--resume` turns it back on for a run that had it, even with the variable
>   unset.
> - **To send no traffic, unset `EV_API_COLLECTION` and start a fresh run
>   without `--resume`.**

- Arm it only when the user asks, against a disposable local deployment.
- `scan --stop-after ev` parses the collection, probes reachability and stops
  before S0: no code graph, no model spend.
- `vvaharness ev-replay --repo <path>` re-checks exploit-verified findings
  against a redeployed target; it needs a prior armed scan and `EV_TARGET_URL`.
- The shipped `sandbox` profile uses `sandbox.egress: mediated`, which refuses
  an armed EV run. A contained EV run needs a profile the user provides with
  `sandbox.egress: scoped` and `egress_grants: [ev]`; ask for one rather than
  editing the shipped profile. Never switch to `egress: open` for it; `open`
  gives the run unrestricted network access. EV still targets only this machine;
  see [docs/SBX.md](docs/SBX.md#exploit-verification-under-containment).

## Outputs

| Artifact | Location |
|---|---|
| Markdown report and SARIF | `<target>/security-scan/*_report.md`, `*_report.sarif` |
| Typed findings for tools and `remediate` | `<target>/security-scan/findings.json` |
| Non-fatal stage errors | `<target>/security-scan/*_errors.jsonl` (only when a stage logged one) |
| Run manifest (models, config, timing) | `run_manifest_*.json` in the current directory |
| The files above, for a run under the `sandbox` profile | `$VVAHARNESS_STATE_DIR/contained/<run_id>/artifacts/<run_id>/<instance_id>/` (default `~/.vvaharness/state/…`); the scan prints it as `[out] artifacts dir …` |

Full list: [USER_GUIDE.md, Output](docs/USER_GUIDE.md#6-output).

Findings are **triage candidates, not confirmed vulnerabilities**; say so in summaries.

## When a scan fails

1. Read the one-line `✗ scan failed: …` message.
2. Run `vvaharness doctor --config <profile>` and fix every ✗ it reports
   (usually a credential or `ANTHROPIC_BASE_URL`).
3. Re-run the same scan command. Add `VVAHARNESS_DEBUG=1` for a full trace.
4. Still failing with a green `doctor`? Report a bug. Do not edit source.

## Trust and safety

- **Invoke from outside the target with an explicit `--config`.** *Why:* the
  tool refuses a `--config` inside a scan target, ignores an auto-detected
  `config.yaml` there, and does not load a `.env` there, so a hostile repo cannot
  configure its own scan. In a batch, each local manifest entry and each
  directory staged under `--workspace` is a target.
- **Keep shipped profiles as they are; never add `Bash` to a role's
  `allowed_tools`.** *Why:* no shipped profile grants a shell, and a shell lets
  prompt injection in the target run commands on your machine.
- **Own the overlay.** The tool refuses a `config.local.yaml` you (or root) do
  not own, or one that is group- or world-writable. Set
  `VVAHARNESS_NO_LOCAL_CONFIG=1` in the process environment to ignore it for a
  reproducible run.
- **Use `--resume` only to continue an interrupted run on unchanged code.**
  *Why:* resume reuses cached stage results.
- **Treat output as sensitive as the repository.** *Why:* redaction masks
  credential-shaped values by name and shape, not by meaning. Take the same care
  with stderr (above all `scan_progress.style: llm_debug`, which prints whole
  prompts) and EV artifacts. Never widen what is printed.

## Do / Don't

| Do | Don't |
|---|---|
| Run `setup` / `doctor` on any error | Edit files under `vvaharness/` |
| Pick a shipped `--config` profile | Hand-write a `config-*.yaml` |
| Put credentials and gateway settings in env vars or `.env` | Paste keys into config or source |
| Run from outside the target with explicit `--config` | `cd` into the scanned repo and run there |
| Keep `--stop-after s9` unless the user asks for fixes | Arm exploit verification or fix mode unasked |
| Fix what `doctor` reports when containment cannot start | Add `--no-sandbox` to get past a containment error |

## Further reading

Commands and flags: [docs/USER_GUIDE.md](docs/USER_GUIDE.md). Profiles and
capabilities: [docs/features.md](docs/features.md),
[docs/SKILLS.md](docs/SKILLS.md). Models: [docs/models.md](docs/models.md).
Trust model, redaction and data egress: [docs/security.md](docs/security.md).
Docker containment (Beta): [docs/SBX.md](docs/SBX.md).
Design: [docs/architecture.md](docs/architecture.md). Overview:
[README.md](README.md). Report a vulnerability in vvaharness:
[SECURITY.md](SECURITY.md). Contribute: [CONTRIBUTING.md](CONTRIBUTING.md).
