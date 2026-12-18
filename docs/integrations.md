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

# Integrations

Connect vvaharness to your pipeline, tools and code. This page lists every way in and out and how to
turn each on. It is for operators and developers.

## Integration options

| Integration | Direction | What you get | How to enable | Detail |
|---|---|---|---|---|
| SARIF 2.1.0 file | Out | Findings in a code-scanning service or gate | Every scan that reaches S9 | [SARIF](#feed-sarif-and-findingsjson-to-your-tools) |
| `findings.json` and Markdown report | Out | The typed result for scripts; a report people read | Every scan that reaches S8 | [findings.json](#feed-sarif-and-findingsjson-to-your-tools), [report](architecture.md#markdown-report) |
| Exit codes | Out | A pass or fail verdict for CI | Read `$?` after `vvaharness scan` | [CI job](#use-vvaharness-in-a-ci-job) |
| Report upload | Out | Report and SARIF posted to your endpoint | `VVAHARNESS_INGEST_URL`, `VVAHARNESS_INGEST_TOKEN` | [Upload](#upload-the-report-to-an-ingest-endpoint) |
| Model endpoints and gateways | Environment | Scans through your gateway, proxy or CA | `sdk:`, `openai:`, `cli:` blocks, `.env` | [Gateways](models.md#connect-through-a-gateway-or-private-ca) |
| Docker sandbox | Environment | A scan in a container with controlled egress | A profile with a `sandbox:` block | [Sandbox](SBX.md#cicd-integration) |
| AI coding agents | Environment | Operating instructions in the files agents read | `vvaharness setup --install-agents` | [Agents](#install-agent-instructions) |
| Findings from another tool | In | Verification, dedup and a report for your findings | `--semgrep-report <path>`, or `inject_findings` | [Verify](#verify-semgrep-findings-you-already-have) |
| Semgrep inside a scan | In | Semgrep results as evidence for the models | `--config` with the `semgrep` profile | [Semgrep](#run-semgrep-inside-a-scan) |
| Context files | In | CVEs, design controls, application facts | The `inject:` keys | [Context](#add-context-files) |
| API collection | In | Live evidence for findings on an HTTP endpoint | `EV_API_COLLECTION` | [EV](features.md#exploit-verification-add-live-api-evidence) |
| Git host repositories | In | One scan over many repositories | `--repo-file`, `batch:` keys | [Batch](USER_GUIDE.md#scan-many-repositories) |
| Diff scan input | In | A scan of only what a change touches | `--diff-base`, `--diff-file`, `--diff-reference`, `--force-full` | [Diff scan](features.md#scan-only-what-changed) |
| Python SDK | Extension | Scans, handoffs, fixes and validation from code | `from vvaharness.sdk import ...` | [SDK](sdk.md) |
| SDK plugin | Extension | Your graph tools and graph data in a scan | Register it in your own build, then `sdk.plugins` | [Plugins](sdk.md#install-a-plugin) |
| Engine plugin | Extension | An extension of the code-graph engine | An SDK plugin's `enrichers` | [Engine plugins](graph-sdk/plugins.md#local-enrichers) |

## Send results to other systems

The Markdown report, `findings.json` and SARIF are redacted before they are written. For the output
contract, see [Architecture: Outputs](architecture.md#outputs).

### Feed SARIF and `findings.json` to your tools

Upload `<module>_<timestamp>_report.sarif` from `<repo>/security-scan/` to any service that accepts
SARIF 2.1.0. Each result carries a CWE-labelled rule id, a level and a CVSS-based `security-severity`
score; a fingerprint usually tracks an alert across scans ([Track a finding across
scans](USER_GUIDE.md#track-a-finding-across-scans), [SARIF mapping](architecture.md#sarif-210-mapping)).

`findings.json` in the same folder holds the whole typed result, so a script need not parse the Markdown. Check its `schema_version` (`"2.0"`) first. Each entry of `findings` holds the `finding` and
its `severity`. The next scan replaces it.

### Use vvaharness in a CI job

The exit code is the verdict. A scan that completes exits 0 whether or not it found anything, so gate on
the exit code first and on the findings second. Run the job outside the checkout with `--config`: vvaharness refuses a `--config` inside the scan target and ignores a `config.yaml` or
`.env` there, so a hostile repository cannot configure its own scan.

```bash
REPO=<path-to-checkout>
code=0
vvaharness scan --repo "$REPO" --config <profile> --stop-after s9 || code=$?
[ "$code" -eq 0 ] || { echo "scan did not complete: exit $code"; exit "$code"; }
blocking=$(jq '[.findings[] | select(.severity == "critical" or .severity == "high")] | length' \
  "$REPO/security-scan/findings.json")
[ "$blocking" -eq 0 ] || { echo "$blocking blocking findings"; exit 1; }
```

Exit `1` means the pipeline failed or the report is degraded, so do not trust a clean result. Exit `2`
means the scan refused an input; earlier steps may have run. For every code, see
[Exit codes](architecture.md#exit-codes). The `jq` line reads an uncontained scan; to contain a CI scan
and to collect its `findings.json`, see [SBX: CI/CD integration](SBX.md#cicd-integration).

### Upload the report to an ingest endpoint

After S9, a scan can post its Markdown report and SARIF file to an HTTP endpoint that you run.

> [!WARNING]
> **The upload sends the bearer token and the full finding set to a destination the scan does not
> limit.** Use an `https://` URL: an `http://` URL sends them in clear text, and
> `VVAHARNESS_INGEST_VERIFY` has no effect on it. Keep verification at `true` or a CA bundle; use
> `false` only for a disposable test endpoint. A CA-bundle path that does not exist skips the upload instead of falling back to no verification.
>
> **A value left in `.env` uploads on every scan that reaches S9**, `--stop-after s9` included; a stop
> before S9 sends nothing. To turn the upload off, unset `VVAHARNESS_INGEST_URL` in the environment and
> remove it from `./.env` and `~/.env`.

Set the URL and the token in your environment or `.env`; with either unset the scan skips the upload.
Set `VVAHARNESS_INGEST_VERIFY` only if the endpoint's certificate needs it: the default is `true`, a
CA-bundle path verifies against that bundle (a relative path resolves against the config file's
directory), and `false` turns verification off.

```bash
VVAHARNESS_INGEST_URL=<your-https-ingest-url>
VVAHARNESS_INGEST_TOKEN=<your-bearer-token>
```

The request is a multipart `POST` with an `Authorization: Bearer` header: the report as `file`, the SARIF
file as `sarifFile`, the field `repositoryName`, and `applicationId` when you pass `--application-id`.

| Case | Result |
|---|---|
| Timeout | 60 seconds. |
| Failure | Never fails the scan. The console prints `upload failed (non-fatal)` with the HTTP status and the start of the server response, or the connection error, and names only the scheme and host of your URL. |
| `--resume` | Skips the upload after a success; tries again after a failure. |
| Contained scan | Uploads only with the `ingest` egress grant or `egress: open`. A CA-bundle path does not reach the container. See [SBX: scoped grants](SBX.md#scoped-grants). |

## Install agent instructions

`vvaharness setup --install-agents` runs the whole setup, then writes the operating manual that makes
an AI coding agent run vvaharness instead of editing it. Run it outside the scanned repository; it never
overwrites a file. See
[Check readiness with `setup` and `doctor`](USER_GUIDE.md#check-readiness-with-setup-and-doctor).

## Add context files

You get known CVEs, design controls and application facts into the threat model and the severity of
each finding. Set the optional `inject:` keys `cve_file`, `controls_file` and `cmdb_file`. For formats
and effects, see
[Add context: CMDB, design controls and known CVEs](USER_GUIDE.md#add-context-cmdb-design-controls-and-known-cves).

## Run Semgrep inside a scan

You get Semgrep results as a code-graph subgraph that the models in S2, S4 and S6 query with four
read-only tools.

> [!IMPORTANT]
> **Install `semgrep` on `PATH` first.** Without it the scan still runs, but Semgrep adds no evidence
> and the scan logs a warning.

1. Install the version the sandbox image uses, in its own environment: Semgrep's pinned
   dependencies cannot resolve next to vvaharness's. `pipx install semgrep==1.183.0` also works.

   ```bash
   uv tool install semgrep==1.183.0
   ```

2. Run the shipped `semgrep` profile. It is `default.yaml` plus the plugin with the `p/security-audit`, `p/python` and
   `p/secrets` registry rulesets, which Semgrep fetches over the network. It runs on the host; for the
   sandbox, see [Run Semgrep in the sandbox](SBX.md#run-semgrep-in-the-sandbox).

   ```bash
   vvaharness scan --repo <path> --config vvaharness/config/profiles/semgrep.yaml
   ```

The plugin runs Semgrep once, during the graph build and before S0, with `--metrics=off` and no shell,
for at most 120 seconds (less when the plugin deadline is nearer; under 15 seconds left, it does not
start). A missing binary or a timeout never fails the scan: a `SemgrepScan` node records why in `note`,
and `GraphSemgrepCoverage` reports it to the model. An empty tool answer is not proof the code is safe. Registry rulesets fail to download behind a private CA or proxy: set `SSL_CERT_FILE` or `REQUESTS_CA_BUNDLE` for Semgrep. For the graph elements and caps, see [Semgrep graph](graph-sdk/schema.md#semgrep-graph).

### Use your own rule files

Never edit the shipped profile. Put a git-ignored `config.local.yaml` next to it
([Override a profile safely](USER_GUIDE.md#override-a-profile-safely)). Mappings deep-merge;
lists replace, so `plugins` must restate every entry. Write one `sdk:` key: YAML
keeps only the last of two.

```yaml
sdk:
  plugins:
    - name: semgrep
      configs: ["/absolute/path/to/local-rules.yml"]   # local rule files only
      rulesets: []                                     # no registry fetch
```

`configs` takes at most 32 local rule files. A registry name or URL there is refused when the scan
builds its code graph, before S0: exit `1`, after the credential check. `rulesets` (default `[]`) takes
registry rulesets such as `p/python`, fetched over the network. The other keys are `executable`
(`semgrep`), `timeout_seconds` (`120.0`) and `priority` (`100`; lower runs first). With both lists empty,
the plugin logs a warning and adds nothing. A profile can name only plugins that the package
registers. To check an entry before a scan spends anything, and for why, see
[Install a plugin](sdk.md#install-a-plugin).

## <a id="verify-findings-you-already-have-mode-b"></a>Verify Semgrep findings you already have

You get verification, dedup and reporting of your own Semgrep report, without paying for discovery.

1. Produce the report from the repository root with a relative target, so paths are repo-relative.

   ```bash
   cd <path>
   semgrep --json --output semgrep.json --config <rules> .
   ```

2. Pass it to a fresh scan. The scan converts the report before any model call.

   ```bash
   vvaharness scan --repo <path> --semgrep-report semgrep.json --stop-after s9
   ```

The scan exits `2` when the path is not a local file, `--resume`, `--repo-file` or
a diff-scan option is set, the file is not valid JSON or exceeds 64 MiB, it has no `results` list or
over 2,000 results, or no result has a file and a start line.

Code graph, S0, S1, S5, S7 and S9 run with no model call. S2, S3 and S4 do not run; your findings
replace them. S6 verifies your findings with a model and never adds new ones. S8 makes a model call
only for the chain review, when `step8.agent_chains` is true. The auto-exclude survey is the other model
call, and runs only with `step1.auto_exclude` or `--auto-step1`; no shipped profile enables it.

S5 drops a finding it cannot place (`file not in repo inventory`, an unreadable file, or a start line
outside the file). When S6 verifies fewer findings than you passed, read the `[s5-enrich]` console line
and the report's dropped list.

> [!WARNING]
> **Exploit verification turns on when `EV_API_COLLECTION` is set in the environment**, and it sends live
> requests to the target. Unset it for a run that must send no traffic. See
> [Exploit verification](features.md#exploit-verification-add-live-api-evidence).

The sandbox image needs no `semgrep` for this mode ([SBX](SBX.md#run-semgrep-in-the-sandbox)). From Python, or to edit the findings first, see [Bring your own findings](sdk.md#bring-your-own-findings); for the conversion rules, [What the conversion does and does not do](sdk.md#what-the-conversion-does-and-does-not-do).
