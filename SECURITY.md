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

# Security Policies and Procedures

This document outlines security procedures and general policies for the
Visa Vulnerability Agentic Harness (`vvaharness`) project.

- [Reporting a Vulnerability](#reporting-a-vulnerability)
- [Scope](#scope)
- [Disclosure Policy](#disclosure-policy)
- [Security considerations](#security-considerations)

---

## Reporting a Vulnerability

Thank you for improving the security of our software. We appreciate your
efforts and responsible disclosure and will make every effort to acknowledge
your report.

Please report security vulnerabilities by emailing the security team at:

- **`vvaharness@visa.com`**

For coordinated disclosure and additional reporting channels, see:

- Visa Vulnerability Disclosure Program: https://usa.visa.com/about-visa/vulnerability-disclosure.html

GitHub issues are open — and welcome — for bugs, documentation problems, and
setup questions. Please do **not** report security vulnerabilities there:
issues are public, and vulnerability reports belong on the private channels
above.

The security team will acknowledge your email and follow up with next steps
in handling your report. We will keep you informed of progress toward a fix
and full announcement, and may ask for additional information or guidance.

When reporting, please include as much of the following as you can to help us
triage quickly:

- The version (or commit) of `vvaharness` affected.
- The profile/backend in use (`via: cli`, `via: sdk`, `via: openai`, or
  `via: deepagents` plus its provider) and OS.
- A description of the issue and its security impact.
- Step-by-step instructions to reproduce.
- Proof-of-concept or exploit code, if available.
- Any known mitigations or workarounds.

Report security vulnerabilities in **third-party dependencies** to the party
that maintains the affected component.

---

## Scope

This policy covers vulnerabilities **in `vvaharness` itself**. It does **not**
cover vulnerabilities that `vvaharness` *finds in a repository it scans* —
those are delivered through the tool's own report/SARIF output to whoever ran
the scan, and are owned by the team that owns the scanned repository under
their own disclosure program. If a public issue describes a vulnerability VVAH
found in someone else's code, maintainers redirect the reporter to the correct
owner; VVAH does not process or disclose third-party findings through this
tracker.

---

## Disclosure Policy

When the security team receives a vulnerability report, it is assigned to a
primary handler. This person coordinates the fix and release process, involving
the following steps:

- Confirm the problem and determine the affected versions.
- Audit code to find any potential similar problems.
- Prepare fixes for all releases still under maintenance. These fixes are
  released as quickly as possible.

Public disclosure is coordinated with the reporter; please give us reasonable
time to remediate before any public discussion of the issue.

---

## Security considerations

**TL;DR:** `vvaharness` reads repository content and forwards excerpts to the
configured model endpoint. Tool results are scrubbed before they reach the
model on some routes, but redaction is not a universal pre-egress guarantee
for every prompt or backend — on-disk reports, by contrast, are redacted on
every backend (see the table below). Keep scan credentials and config outside
the repositories you scan, restrict tool access in CI/CD, and scope batch jobs
to repositories your team is authorized to scan.

### How the tool handles your data

Repository content can leave the host at two boundaries: tool results returned
to the model during a scan (pre-egress), and the reports written to disk
afterward. Redaction — masking of credentials, private keys, and payment card
data — is always applied at the report write boundary (Markdown and SARIF, on
every backend). Whether it is also applied *before* content reaches the model
depends on the route:

| Route | Pre-egress (tool results → model) | Report boundary |
|---|---|---|
| `cli` | **No** — the `claude` CLI's native tools return raw content | Yes |
| `sdk` | Yes — tool results scrubbed before returning to the model (best effort) | Yes |
| `openai` | Yes — tool results scrubbed before returning to the model (best effort) | Yes |
| `deepagents` — single-prompt detection | n/a — the model gets no tools; the prompt is the only egress | Yes |
| `deepagents` — agentic detection (the S1 explorer, the S6 verifier, and S2 when `step2.agentic` is on) and S11 validation | Yes — filesystem reads masked by read-only session middleware (best effort) | Yes |
| `deepagents` — S10 fix mode | **No when the agent can write** — a flat fix agent cannot redact, because `edit_file` needs the byte-exact `old_string` from that same read; an S10 orchestrator with sub-agents does redact (best effort) | Yes |

On the single-prompt `deepagents` detection path, tools are withheld from
every model request *and* a fail-closed executor gate refuses any tool call
outside the permitted set (empty on this path) — so the graph's built-in
general-purpose sub-agent and every other registered tool are unreachable
even to a forged tool_call (see
[`docs/deepagents.md`](docs/deepagents.md)).

Filesystem access is fenced independently of redaction. File reads through
vvaharness's own tool loop (`via: sdk` / `via: openai`) and the s1 inventory
are confined to the repository root — symlinks and path traversals that point
outside it are rejected — and, once s1 registers it, further restricted to the
scan's exclusion-filtered file inventory, with VCS metadata and the scanner's
own output directories refused unconditionally. DeepAgents detection sessions
apply that same inventory restriction to their built-in filesystem tools; the
frozen post-scan remediation and validation stages deliberately keep
repository-root-wide reads, which applying and validating fixes requires. On
`via: cli` the harness sets the `claude` subprocess's working directory and
forwards the role's allowed-tool and permission-mode flags, but adds no path
jail of its own for that subprocess. For full detail see
[`docs/security.md`](docs/security.md).

One ambient-environment hazard deserves its own callout: if a
`LANGSMITH_TRACING*` / `LANGCHAIN_TRACING*` environment variable is set to
`true`, the DeepAgents routes' langchain-core layer uploads every prompt
(which embeds scanned repository source) and completion to an external tracing
service — even without an API key set, because the request is still sent and
merely rejected. `vvaharness` never sets these variables, and `setup` /
`doctor` / scan preflight warn when one is enabled. Keep them unset on scanning
hosts; the full variable-precedence and behavior detail is in
[`docs/security.md` → ambient tracing variables](docs/security.md#ambient-tracing-variables-are-a-third-party-egress-channel).

Batch mode clones each repository into an isolated workspace directory and
scans it. Unless you pass `--keep-clones`, the clone is removed when the scan
completes, preserving only folders listed in `output.preserve_on_cleanup`.
All shipped profiles currently preserve both `security-scan` and
`security-remediation`. See
[`docs/security.md`](docs/security.md) for details.

### Credential handling

API keys and git tokens are kept in environment variables and sent as request
credentials; they should not appear in prompts. The config loader backs this
with a hard rule: an environment variable whose name matches a secret pattern
may interpolate only into the four credential keys (`sdk.api_key`,
`openai.api_key`, `batch.git_token`, `output.ingest_token`) — any other
placement fails the load with a `ConfigPolicyError`. Two properties of that
gate are easy to miss. It keys on the variable **name**, not its value, so a
secret written literally into another key still loads. And it fails closed
even when the variable is unset, so a profile fails the same way on every
machine instead of only where the secret is present.

For a full description of redaction patterns and credential handling, see
[`docs/security.md`](docs/security.md); backend TLS settings (CA bundles,
mTLS, `verify_ssl`) are covered in
[`docs/SETUP_GUIDE.md`](docs/SETUP_GUIDE.md#endpoints--tls--base-urls-and-certificates)
and [`docs/configuration.md`](docs/configuration.md#backend-transport-sdk--openai--cli).

### Deployment recommendations

- **Only scan repositories you trust.** The scanned repository is an input to
  the pipeline; treat it with the same caution as any other untrusted input
  to a privileged process.
- **Keep scan infrastructure separate from scan targets.** Store config and
  credentials in directories outside the repositories you scan. Run scans from
  a working directory that is **not** inside the target repository.
- **Restrict tool access in CI/CD.** Review and restrict tool access, and
  ensure sandboxing to reduce risk.
- **Keep batch manifests under security-team control** and restrict the git
  host to your internal domain.
- **Pin model versions in config.** All four shipped profiles already pin
  explicit model ids; keep it that way rather than floating to a provider's
  newest, so model upgrades are tested before they roll out to CI.
- **Rotate provider credentials on a regular cadence.** Treat the scanner's
  API keys and git tokens like any other service credential.

### Input handling

As with any analysis tool, `vvaharness` processes repository content as part
of its normal operation. Findings and artifacts are produced for human review.
With remediation enabled, a plain default-profile scan can also edit target
source when S10 has findings, credentials, and a successful fix-mode session;
use `--stop-after s9` for detection-only operation. Apply the same judgement to
SARIF and generated patches that you would to any automated tool result.

### What not to scan

- Repositories your team is not authorized to scan.
- **Repositories whose committers you do not fully trust.**
- Large monorepos without first scoping the scan using `vvaharness estimate`,
  `--stop-after`, or `--auto-step1`.
- Directories containing only binaries, generated code, or vendored
  dependencies — exclude these via `exclude_dirs` in your config to keep
  results focused.

### Operator responsibility and authorized use

- **Scan only code you own or are explicitly authorized to scan.** This is an
  advisory requirement — nothing in the tool verifies or enforces it. The
  operator is responsible for having that authorization.
- **Run targets under container or VM isolation**,
  with scan credentials and config stored outside the scanned tree; see
  [`docs/security.md` → Hardening](docs/security.md#hardening-for-less-trusted-or-sensitive-targets).
- **Review all findings and fixes before acting on them.** Output is
  LLM-generated and can be influenced by the scanned repository; the operator
  is responsible for that review and for any edits a fix-mode scan applies.

Security is a collaboration. Responsible reports — a vulnerability emailed to
`vvaharness@visa.com`, or a bug or documentation gap filed in the issue
tracker — make the tool safer for everyone who runs it. Thank you for working
with us to keep `vvaharness` and the code it scans secure.
