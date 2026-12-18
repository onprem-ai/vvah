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
# GitHub Copilot instructions

**vvaharness** is a released product: operate it, never develop or repair it (`AGENTS.md`).

1. Never edit the `vvaharness/` package to make a scan run.
2. Never hand-write config. Use a shipped profile with `--config`. Exception: a git-ignored `config.local.yaml` overlay.
3. On failure, run `vvaharness setup` or `doctor` with the same `--config`, fix what it names, and re-run. Report bugs; do not patch around them.
4. Scan only code the user is authorized to scan. Never arm exploit verification or fix mode unless the user asks.

A scan sends source to the model provider and spends tokens. Run `vvaharness estimate --repo <path>` first. Detection-only: `uv sync`, `uv run vvaharness setup`, `uv run vvaharness scan --repo <path> --stop-after s9`.

> [!WARNING]
> **S10 remediation can edit the target's source.** Shipped profiles disable S10 and S11; a `config.local.yaml` overlay can enable them. `--remediate` runs S10 in fix mode, and `vvaharness remediate` defaults to fix mode: `--mode report-only` proposes fixes. On `via: cli`, report-only keeps the edit tools in `step_remediate.allowed_tools`: list only `Read` and `Grep`. `--stop-after s9` skips S10 and S11 with any profile.

> [!WARNING]
> **Exploit verification (Beta, API only) sends live attack traffic**, including `POST` requests that can create records, to a localhost target. It checks only findings that map to an HTTP endpoint. `PUT`/`PATCH` need `step6_exploit_verification.allow_state_changing_methods: true`, `DELETE` also `safe_mode: false`. `EV_API_COLLECTION` arms it, even from a stale `.env`. `--resume` re-arms a run that had it. `--stop-after ev` and `ev-replay` send traffic. To disarm: unset `EV_API_COLLECTION` in the shell, remove it from `./.env` and `~/.env`, and start a fresh run without `--resume`.
