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

# Visa Vulnerability Agentic Harness (VVAH)

> An application security pipeline that discovers, verifies and fixes vulnerabilities in source code, and validates the fixes.

<div align="center">

![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)
![Python](https://img.shields.io/badge/python-3.11%E2%80%933.14-blue.svg)
![Version](https://img.shields.io/badge/version-1.7.0-informational.svg)
![Output](https://img.shields.io/badge/output-Markdown%20%2B%20SARIF%202.1.0-green.svg)

</div>

VVAH (`vvaharness`) is Visa's open-source command-line scanner for source code, built on [learnings from Project Glasswing](https://corporate.visa.com/content/dam/VCOM/corporate/visa-perspectives/security-and-trust/documents/project-glasswing.pdf). It builds a code graph of your repository, runs deterministic and model-driven stages over it, and writes a Markdown report, a SARIF 2.1.0 file and a typed `findings.json`. Optional stages propose fixes, review them, and confirm findings with live requests to a local API.

It is for security engineers and developers who scan on a workstation or in CI.

<p align="center">
<img src="docs/images/pipeline.png" alt="VVAH pipeline" width="900">
</p>

> [!IMPORTANT]
> **Findings and fixes are model-generated triage candidates**, not confirmed vulnerabilities or production-ready patches. Two scans of one repository can differ. A person must review every result. See [Limitations](docs/limitations.md).

## Why VVAH

| You need | What VVAH does |
|---|---|
| Findings you can act on | Each finding carries its location, description, CVSS 3.1 severity, and the verdict of the verification stage (S6) with its reason. A finding that S6 drops stays in the report with the reason. |
| One result per problem | Repeats of one defect merge into one finding, best effort. [How a finding is kept or dropped](docs/architecture.md#how-a-finding-is-kept-or-dropped) |
| Your own model setup | Each role picks a route: `cli`, `sdk`, `openai` (any OpenAI-compatible endpoint) or `deepagents`. |

## Quick start

> [!WARNING]
> **A scan sends target source to your model provider and spends tokens.** Scan only code you are authorized to scan. See [how the tool handles your data](SECURITY.md#how-the-tool-handles-your-data).

You need Python 3.11 to 3.14 on macOS arm64, Linux (x86_64 or aarch64, glibc 2.34 or newer) or Windows amd64, and a model credential. The default profile reads `ANTHROPIC_SDK_API_KEY`, else `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`. Other routes need other credentials: see [Credentials and `.env`](docs/USER_GUIDE.md#credentials-and-env).

1. Install from a clone with uv, and prefix each `vvaharness` command below with `uv run`. For pipx, pip or a virtual environment, see [Install](docs/USER_GUIDE.md#install).

   ```bash
   git clone https://github.com/visa/visa-vulnerability-agentic-harness
   cd visa-vulnerability-agentic-harness
   uv sync
   ```

2. Create `.env` and set your credential in it. The CLI loads `./.env`, else `~/.env`, so you need no `source` step. Make the file readable by you only: the loader refuses a `.env`, or a folder holding it, that another user owns or that its group or other users can write, but accepts a readable one. It also refuses a `.env` inside the scanned repository or tracked by git.

   ```bash
   cp .env.example .env
   chmod 600 .env
   ```

3. Check readiness. `setup` spends no tokens. Fix what it reports, and re-run it until it passes. It also downloads the MITRE CWE and CAPEC reference data once ([how a scan uses it](docs/architecture.md#mitre-cwe-and-capec-reference-data)).

   ```bash
   vvaharness setup
   ```

4. Preview the scope. This spends no tokens.

   ```bash
   vvaharness estimate --repo <path>
   ```

5. Scan with detection only. `--stop-after s9` skips S10 and S11, so the scan never edits source.

   ```bash
   vvaharness scan --repo <path> --stop-after s9
   ```

The report, SARIF and `findings.json` land in `<path>/security-scan/`. Open the Markdown report and [read Scan Health first](docs/USER_GUIDE.md#read-scan-health-first).

> [!NOTE]
> `--stop-after s9` does not switch off exploit verification or the report upload. To be sure that exploit verification is off, follow [Arm and disarm exploit verification](docs/features.md#arm-and-disarm-exploit-verification): unset `EV_API_COLLECTION` in the shell, remove it from `./.env` and `~/.env`, and start a fresh run without `--resume`. `--stop-after ev` and `ev-replay` also send traffic. To send no report, leave `VVAHARNESS_INGEST_URL` unset.

To run a scan from Python (`scan()` does not read `.env`, so export the credential first):

```python
from vvaharness.sdk import ScanOptions, scan

result = scan(ScanOptions(repo="/path/to/app", stop_after="s9"))
print(result.exit_code)
```

To contain a scan in Docker (Beta), follow the [sandbox quick start](docs/SBX.md#quick-start).

## How it works

A scan runs in three phases. Only the first is on in the shipped profiles.

| Phase | Stages | What the code does | Edits your source |
|---|---|---|---|
| Discover | S0 to S9 | Builds a code graph, seeds entry points and sinks from it, models threats, splits them into units, deep-dives each unit, verifies each finding, merges and ranks findings, links attack chains, and writes the three outputs. | No |
| Remediate | S10 | Proposes a fix per finding. In fix mode it applies the fix. | Fix mode: yes |
| Validate | S11 | Two personas judge each fix from the code, and a third joins when they disagree. It runs no tests. | No |

Exploit verification (Beta, API only) is optional and runs beside S6. It adds live HTTP evidence for findings that map to an endpoint of your API, and **it sends attack traffic**, including `POST` requests, to a local target.

Findings from another tool can replace detection: pass a `semgrep --json` report with `--semgrep-report`, or send findings with the Python SDK's `inject_findings`. They skip S2 to S4, and S5 onward verifies, merges and reports them.

For each stage, read [Pipeline stages](docs/USER_GUIDE.md#3-pipeline-stages). For the contracts and the keep-or-drop rules, read [Architecture](docs/architecture.md).

## What's new in 1.7.0

1.7.0 lets you scan only what a change touched, track findings from scan to scan, and, with coverage gates on, record what a scan read. Automated remediation and exploit verification are also safer.

### Finding accuracy and tracking

- **Fewer duplicate findings to triage.** Findings that one fix covers merge into one, which keeps the highest severity and lists the other CWEs as tags. Each `dropped[]` row names the merge rule and the surviving finding. Best effort: duplicates can remain. [How a finding is kept or dropped](docs/architecture.md#how-a-finding-is-kept-or-dropped)
- **Track findings from scan to scan.** Key your tracker on SARIF `vvaContentId/v1`: it identifies the statement, not the line, so it usually survives edits elsewhere in the file. `vvaharness dedup` separates real fixes from scan-to-scan variation, with one model session. [Track a finding across scans](docs/USER_GUIDE.md#track-a-finding-across-scans), [Compare scans](docs/features.md#compare-scans-with-dedup)
- **Detection grounded in the code graph and MITRE data.** Syntax-tree rules mark sinks, sources and entry points on the code graph before any model call. Local MITRE CWE and CAPEC data, built by `setup`, guides the deep dive and the verifier. [Code graph](docs/architecture.md#code-graph), [MITRE data](docs/architecture.md#mitre-cwe-and-capec-reference-data)
- **With coverage gates on, see what a scan read and what it missed.** Optional coverage gates keep the threat model (S2) open until every file or sink in scope has reached the model, write a coverage trace, and report a remaining gap as `VVAH-E010`. They are off by default and add model calls. [Turn on extra coverage](docs/USER_GUIDE.md#turn-on-extra-coverage)

### Developer feedback and velocity

- **Check a change at a lower cost than a full scan.** A diff scan (`--diff-base` or `--diff-file`) deep-dives only the changed code and the code connected to it. Against an earlier 1.7.0 scan, each finding reads `new`, `existing`, `resolved` or `regressed`. A change that cannot be scoped safely runs as a full scan. [Scan only what changed](docs/features.md#scan-only-what-changed)

### Safer automation and verdicts

- **A fix rejected for its content is rolled back whole (S10).** When the policy check after the edit rejects a patch for its content, S10 reverts the whole patch, keeps it as `evidence/rejected.patch`, and leaves your uncommitted work alone. Each generated fix still needs human review. [Remediation policy](docs/features.md#remediation-policy)
- **Fix validation uses fewer model sessions, and code scores the result (S11).** Two reviewer personas run in parallel, a third joins only when they disagree, and code scores the result, with no orchestrator model. The verdicts are still model judgments. [Validate](docs/features.md#validate-review-fixes-independently)
- **A live verdict needs stronger proof (exploit verification, Beta, API only).** Among blind callbacks, only one that the claimed defect alone produces counts as proof, and a timing signal must repeat on every send. A finding whose every request got 401, 403 or 404 reads `REQUIRES REVIEW`, except for missing authentication. The shipped profiles no longer send `PUT` or `PATCH`. [How a live verdict is formed](docs/architecture.md#exploit-verification-beta), [Read the result](docs/features.md#read-the-result)

### Scale and operations

- **Long sessions on large repositories can finish.** In the default profile, the S2, S4, S6 and S8 clocks are 30 minutes or more and session budgets are larger, at a higher token cost. [Session limits](docs/USER_GUIDE.md#session-limits)
- **Contained scans can use your corporate proxy (sandbox, Beta).** Under `mediated` or `scoped` egress, `sandbox.upstream_proxy` routes a contained scan's model traffic through your HTTP proxy. The proxy must not require a password. [Sandbox](docs/SBX.md)

## Upgrade from 1.6.0

> [!IMPORTANT]
> - **Pipelines:** before a pipeline reads 1.7.0 output, apply the breaking changes in [CHANGELOG.md](CHANGELOG.md). `findings.json` has `schema_version` `"2.0"`, some SARIF `ruleId` and `vvaFindingId/v1` values change once, and the `full`, `sdk` and `taint` profiles are gone.
> - **Setup:** run `vvaharness setup` once to build the MITRE data. Without it, a scan runs without MITRE guidance.
> - **Cost:** run `vvaharness estimate` before the first scan. A 1.7.0 scan reads more files and allows longer sessions, so it can cost more, and `estimate` now prints the per-session caps.
> - **State store:** the first command that opens it upgrades it and keeps the old database beside it as `vvaharness.db.pre-v7.bak`. The copy holds source snippets, so keep it private.
> - **Scans:** start a fresh scan instead of resuming a 1.6.0 run, because a resumed run keeps the 1.6.0 results of its finished stages. Use a 1.7.0 scan as the diff-scan reference.

## Documentation

Find your question, then open the doc. Full index: [docs/](docs/README.md) · [Visa Perspectives announcement](https://corporate.visa.com/en/sites/visa-perspectives/newsroom/visa-vulnerability-agentic-harness-expanded.html) · [Project Glasswing white paper](https://corporate.visa.com/content/dam/VCOM/corporate/visa-perspectives/security-and-trust/documents/project-glasswing.pdf)

| You want to | Read |
|---|---|
| Understand how a scan turns a repository into findings | [Architecture](docs/architecture.md) |
| Install, set up and run a scan | [Install and check readiness](docs/USER_GUIDE.md#1-install-and-check-readiness), [Run a scan](docs/USER_GUIDE.md#2-run-a-scan) |
| Configure profiles, models and limits | [Models and profiles](docs/USER_GUIDE.md#4-models-and-profiles), [Configuration](docs/USER_GUIDE.md#5-configuration) |
| Read the Markdown report, SARIF and `findings.json` | [Output](docs/USER_GUIDE.md#6-output), [Outputs in the architecture](docs/architecture.md#outputs) |
| Scan only a change, or turn on coverage gates | [Diff scans](docs/features.md#scan-only-what-changed), [Coverage gates](docs/USER_GUIDE.md#turn-on-extra-coverage) |
| See all features, and go from a finding to a fix | [Features](docs/features.md), [Skills](docs/SKILLS.md), [Remediate](docs/features.md#remediate-propose-or-apply-fixes), [Validate](docs/features.md#validate-review-fixes-independently) |
| Use exploit verification: scope, enable, disable, risks | [Exploit verification](docs/features.md#exploit-verification-add-live-api-evidence), [its limits](docs/limitations.md#exploit-verification-beta--api-only), [its trust model](docs/security.md#exploit-verification-trust-model) |
| Know what the tool does not do | [Limitations](docs/limitations.md) |
| Judge the security properties and risks, or report a vulnerability | [SECURITY.md](SECURITY.md), [Operational security](docs/security.md) |
| Choose models, routes and gateways | [Models](docs/models.md) |
| Contain a scan in Docker | [Sandbox](docs/SBX.md) |
| Fix an error or exit code | [Errors and exit codes](docs/errors.md) |
| Connect to CI, SARIF consumers, Semgrep or an ingest endpoint | [Integrations](docs/integrations.md) |
| Drive scans from Python, or write a plugin | [Python SDK](docs/sdk.md), [Write a plugin](docs/sdk.md#write-a-plugin) |
| Run vvaharness from an AI coding agent | [AGENTS.md](AGENTS.md) |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). This repository is not currently accepting external code contributions. File bug, documentation, setup and feature-request reports through the GitHub issue forms. Report security vulnerabilities privately through [SECURITY.md](SECURITY.md), never through a public issue.

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 Visa, Inc. Third-party licenses: [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). Release history: [CHANGELOG.md](CHANGELOG.md).
