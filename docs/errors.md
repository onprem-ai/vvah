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

# Errors and Exit Codes

VVAH reports a process exit code for the overall command and may also record a
named `VVAH-E00x` error in the terminal output or the per-run `*_errors.jsonl`
file; the run manifest carries per-stage error counts (`errors_by_stage`), not
named codes. A non-fatal stage error does not necessarily make the process exit
non-zero; check the scan health and error artifact as well as the exit code.

## Process exit codes

| Code | Meaning | Operator action |
|---|---|---|
| `0` | The command completed successfully. | Review findings and scan health. |
| `1` | The pipeline or command failed before completing its work. | Read the terminal error and `*_errors.jsonl`; fix the reported condition and rerun, using `--resume` where appropriate. |
| `2` | The command refused to start or continue because of an invocation, configuration, scope, or validation gate. | Correct the command, configuration, or scope, then rerun. |
| `3` | The run completed, no remediation was validated as fixed, and at least one case failed validation. A run of only inconclusive cases exits `0`; see [validation.md](validation.md). | Review the validation results and remediate or revalidate the affected cases. |
| `130` | The user interrupted the command with SIGINT or Ctrl-C. | Rerun when ready. |

Exit code `3` is a completed run with an unsuccessful remediation outcome; it
is different from exit code `1`, which means the harness itself failed. A scan
can also finish with non-fatal stage errors while retaining exit code `0`; use
`run_manifest_*.json` and `*_errors.jsonl` to inspect those errors.

## Named errors

### VVAH-E001: Authentication failure

The configured LLM provider rejected or could not use the credential. This is
a halt error and normally ends the command with exit code `1`.

Run `vvaharness doctor`, check the credential and endpoint for the selected
backend, then rerun. Use `--resume` to continue a scan after the credential
problem is corrected.

### VVAH-E002: Proxy, TLS, or network configuration failure

The request could not reach the configured provider because of a proxy, TLS,
certificate, gateway, or related network configuration problem. This is a halt
error and normally ends the command with exit code `1`.

Check the configured endpoint, proxy, and CA settings, then run
`vvaharness doctor`. See [SETUP_GUIDE.md](SETUP_GUIDE.md) for backend-specific
TLS settings. Retry only after correcting the configuration.

### VVAH-E003: Degenerate LLM response

The provider returned a response that is too short or empty, falling below
the response-quality floor for characters or output tokens. It is recorded as
a non-fatal stage error when the owning stage can continue; a stage may fail
if its error handling cannot recover.

Review `*_errors.jsonl`, check the model and stage configuration, and consider
reducing prompt size or increasing the relevant output budget.

### VVAH-E004: Prompt exceeds the context ceiling

The prompt was rejected before dispatch because it exceeded the DeepAgents
context ceiling. The affected unit, such as a chunk or model pass, can fail
while the pipeline continues.

Reduce the scope or prompt payload, lower the relevant context limits, or split
the work into smaller units. See [configuration.md](configuration.md).

### VVAH-E005: Truncated LLM response

The provider response reached its output-token limit and the retry also failed
to produce a complete response. The affected unit can fail while the pipeline
continues.

Increase the relevant stage `max_tokens`, reduce the prompt payload, or choose
a model with lower reasoning overhead. See [configuration.md](configuration.md).

## Where to look

- Terminal output gives the immediate error and recovery hint.
- `*_errors.jsonl` contains per-stage non-fatal errors when they are recorded.
- `run_manifest_*.json` contains stage health, timing, and error summaries for
  scans that write a manifest.
- `vvaharness doctor` checks configured backend readiness; it does not replace
  reviewing scan artifacts.
