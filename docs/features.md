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

# Features and capabilities

This guide shows what each vvaharness capability gives you, what it can change, and how to run it. It is for operators who run scans locally or in CI.

Install, credentials and the first scan are in the [User Guide](USER_GUIDE.md#1-install-and-check-readiness). Route and model choice are in [Models](models.md#routes-at-a-glance).

## Choose a capability

| Capability | Can change |
| --- | --- |
| [Discovery](#discover-find-and-prioritize-weaknesses): findings with evidence and severity | Writes reports. |
| [Coverage gates](USER_GUIDE.md#turn-on-extra-coverage): a threat model that waits until the files or sinks in scope reached the model | Writes reports and a coverage log. Off by default. |
| [In-scan deduplication](#merge-duplicates-within-a-scan): one finding for one defect at one place | Writes reports. |
| [Diff scan](#scan-only-what-changed): a cheaper scan of a change | Writes reports. |
| [Scan comparison](#compare-scans-with-dedup): what a rescan matched, fixed, missed or added | Writes one SARIF file. |
| [Remediation](#remediate-propose-or-apply-fixes): a proposed or applied fix per finding | **Fix mode edits your source.** |
| [Validation](#validate-review-fixes-independently): an independent review of each fix | Edits no source. |
| [Exploit verification](#exploit-verification-add-live-api-evidence): live HTTP evidence for API findings | **Sends live attack traffic.** |
| [Python SDK](#use-the-python-sdk): the same from your code | `sdk.remediate` edits `repo` by default. |

Every capability that calls a model sends source to it: see [Data sent to the model provider](security.md#data-sent-to-the-model-provider).

> [!WARNING]
> Two capabilities act on your machine, not only on your data. Fix mode edits source files. Exploit verification sends live requests, including `POST`, to a local target.
> `--stop-after s9` skips remediation and validation but does not disarm exploit verification: see [Arm and disarm](#arm-and-disarm-exploit-verification).

## Discover: find and prioritize weaknesses

Discovery is the default scan. It builds a code graph of the target, models threats, investigates each threat with model sessions, and reviews every finding adversarially. Every other capability starts from its output.

```bash
vvaharness estimate --repo <path>
vvaharness scan --repo <path> --stop-after s9
```

`estimate` previews scope and token use without spending anything. `--stop-after s9` skips remediation and validation. The stages and flags are in the [User Guide](USER_GUIDE.md#3-pipeline-stages), the lenses in [Skills](SKILLS.md#skill-catalog). Treat each finding as a triage candidate, and read [Limitations](limitations.md#detection-and-coverage) before you rely on an empty result.

## Merge duplicates within a scan

A scan aims to report one finding for one defect at one place. Code merges repeats at S4, S5 and S7. Each merge leaves a `DUPLICATE` row in `## Dropped Findings` and in `dropped[]`, with its `merge_rule` and the finding it merged into. A CWE that S7 merged becomes a tag on the survivor, shown as `Also CWE`.

Deduplication is best effort, and duplicates can remain: read the [limits](limitations.md#finding-identity-deduplication-and-scan-comparison). The rules and the `merge_rule` values are in [How a finding is kept or dropped](architecture.md#how-a-finding-is-kept-or-dropped). To compare one scan with another, use a [diff scan](#scan-only-what-changed) or [`dedup`](#compare-scans-with-dedup).

## Scan only what changed

A diff scan investigates the code a change touched, plus the code connected to it, and classifies each finding as `new`, `existing`, `regressed` or `resolved`. Use it on pull requests after one full scan, to spend fewer tokens on each change.

<p align="center">
<img src="images/diff-scan-baseline.svg" alt="Flowchart: a diff scan picks a baseline and a changed-file set, then runs as a diff scan or falls back to a full scan." width="820">
</p>

> [!NOTE]
> A carried-forward finding was not re-checked. Run a full scan on a schedule: only a full scan finds a weakness in code that no change has touched.

### Run a diff scan

The target must be a git repository with at least one commit, for every diff flag except a lone `--force-full`.

1. Run a full scan. It writes the baseline, `<path>/security-scan/findings.json`.
   ```bash
   vvaharness scan --repo <path> --stop-after s9
   ```
2. Scan the change. `<ref>` is a commit, tag or branch, compared with your working tree, untracked files included (git-ignored files are not).
   ```bash
   vvaharness scan --repo <path> --diff-base <ref> --stop-after s9
   ```
3. Read the `## Diff scan` and `## Carried forward` sections of the report, and the `diff_scan` block of `findings.json`.

- `--diff-file <path>` takes the changed files from a unified-diff file instead of git (exclusive with `--diff-base`).
- `--diff-reference <path>` names the baseline `findings.json`. Without it, the scan uses `<repo>/security-scan/findings.json`, unless git tracks that file (a hostile repository could commit a crafted one). Alone, it equals `--diff-base <the reference's own commit>`.
- `--force-full` runs a full scan whatever the other diff flags say. An unreadable `--diff-reference` then only warns.
- `vvaharness estimate` ignores the diff flags and reports the whole repository.

A diff scan exits `2` when:

- the diff flags come with `--repo-file`, `--semgrep-report`, or a `--resume` of a scan seeded by injected findings;
- `--diff-base` and `--diff-file` are both given, `--diff-base` names no commit, the target is not a git repository with a commit (or git cannot read its config), or `--diff-file` holds no parseable change;
- a baseline (named, or the default file) cannot be read, or a lone `--diff-reference` has no recorded commit;
- the baseline is the scan's own report: the default baseline holds a diff scan of the same base and head, or a `--resume` finds the resumed scan's report as its baseline. Name an older baseline with `--diff-reference`.

A failed credential check exits `1`, before the ref, the patch and the baseline are read.

### What a diff scan examines

S1 to S3, including the S2 threat model, cover the whole repository. S4 investigates only the units with a file, sink or entry point in the changed set or within `diff_scan.closure_depth` code-graph hops of it, and S5 to S7 work on what S4 found. The console prints `[diff] scope=<n> files`.

A diff scan falls back to a full scan, and records the reason as `force_full_reason` in the report, run manifest and console, when:

- more than `max_changed_ratio` of the walked files changed (with `threshold_action: fail` the scan exits `2` instead);
- a changed, deleted or renamed file matches the policy globs for dependency, build, certificate, server, security or `.env` files;
- the code graph is missing, unreadable, has no edges or has fewer than 10 nodes, or its closure query hit a limit or failed;
- `require_reference` is `true` and no baseline resolved, or the baseline is not an ancestor of `HEAD` or is older than `max_reference_age_days`;
- the policy file failed to load, or you passed `--force-full`.

When several apply, the scan records the first of: `--force-full`, a stale baseline, a missing required baseline, the policy file or a policy match, a too-small graph, the change ratio, the closure limit. `threshold_action: fail` exits `2` only if none of the earlier ones applied. The last three are decided after S0.

Set the `diff_scan` keys in a `config.local.yaml` ([overlays](USER_GUIDE.md#override-a-profile-safely)). Defaults: `closure_depth: 2` (0 to 10; 0 turns the closure off), `max_changed_ratio: 0.07` (a fraction from 0.0 to 1.0), `threshold_action: full` (`fail` exits `2`), `require_reference: false` (`true` runs a full scan without a baseline), `max_reference_age_days: null` (no check), and `relabel_link: true` (links a finding that a rescan reports on the same statement under another weakness family; `false` turns it off).

### How each finding is classified

| State | Meaning |
| --- | --- |
| `new` | No earlier finding matches it. `diff.region_changed` says whether this change touched its lines. |
| `existing` | It matches an earlier finding, or the scan carried it forward. |
| `regressed` | It matches an earlier finding, and either its severity rose in lines this diff touched, or its weakness family changed. Through the loosest match (same file, within 3 lines, similar title, or the relabel link), a family change counts only when this diff touched its lines. A relabel inside one weakness family stays `existing`. |
| `resolved` | An earlier finding has no match, and its file is deleted or this diff changed its own lines in an examined file. A comment or blank-line edit does not count. It is counted in `diff_scan.resolved_count` and named in `diff_scan.resolved`. |

`resolved` is the best signal, not proof: a model can fail to report a finding that is still there, so an unmatched earlier finding is never read as fixed unless the diff changed its lines. Confirm the fix in the code before you close an issue. A degraded scan resolves only findings in deleted files.

A carried-forward finding has `diff.detected_this_scan: false` and a `diff.carry_reason` that says why the scan did not recheck it: its file was not examined (out of scope, outside the scan's inventory, or no investigated unit covered it), the diff did not touch its lines (or they could not be computed), an engine a diff scan does not rerun produced it (such as an imported Semgrep report), the scan is degraded, or its code changed but the only match named another issue. `diff_scan.carried_forward_findings_count` counts them. Remediation and validation skip them. Run a full scan to settle any of them.

The matcher links a current finding to an earlier one by identity, content, then place and title. It is deterministic and cautious: a borderline match or a tie stays `new`, so a link can be missed, and a model can report one issue under a different title or weakness. A carried-forward finding keeps its `case_id` and its lines follow the diff, also across a rename. A rescanned finding keeps an earlier id only when the matcher links it to an earlier finding detected in its own scan, in the same file, 10-line bucket and weakness label; otherwise it gets a new id. See [Limitations](limitations.md#detection-and-coverage). A rescan that only relabels untouched code stays `existing`, with the earlier label in `diff.prior_cwe` or `diff.prior_severity`. To track a finding over time, read [Track a finding across scans](USER_GUIDE.md#track-a-finding-across-scans).

### Resume a diff scan

A diff scan prints a `--resume` command that carries its diff flags and works from any directory. The resume reuses nothing if `HEAD`, the base commit, the baseline (path or contents), the `--diff-file` contents, `--force-full`, the set of changed, deleted or renamed files, `closure_depth`, `max_changed_ratio`, `threshold_action` or the policy file changed ([Resume and clean up](USER_GUIDE.md#resume-and-clean-up)).

## Compare scans with `dedup`

`vvaharness dedup` compares one recorded scan with the older scans of the same repository: which older findings the rescan matched, which the code fixed, which the rescan missed and which it added. Use it after a rescan to separate real change from scan-to-scan variation. It is read-only: it writes one SARIF file and records nothing in the state store. A scan never reads another scan on its own.

<p align="center">
<img src="images/dedup-matching.svg" alt="Flowchart: code rules settle each older-scan item first, a model session judges the rest, and the items land in five buckets." width="820">
</p>

```bash
vvaharness dedup --repo <path>
```

`--scan-id <id>` picks the scan to review (default: the newest complete scan). `--against prev|all|<scan_id>` picks what to compare it with (default `prev`). `--out <path>` moves the SARIF from `<repo>/security-scan/dedup.sarif`; a symlinked file or directory there is refused. `--config <file>` names the profile whose `models.verify` role judges.

### What it compares

dedup compares only complete scans from the state store on this machine. A scan is complete when S2 produced a threat model, files were in scope, no S4 unit failed, halted or went uninvestigated, and the scan recorded its findings. A scan that ran in diff mode is never complete; one that fell back to a full scan can be. `vvaharness gc` deletes scans older than 5 days by default: raise `--max-age-days` and `--keep-runs` if you rescan less often ([Resume and clean up](USER_GUIDE.md#resume-and-clean-up)).

Code settles what it can, then a read-only session judges the rest. No match is guaranteed: scans vary, and one model session judges part of the result ([Limitations](limitations.md#detection-and-coverage)). Each older item lands in one bucket:

| Bucket | Meaning | SARIF rule |
| --- | --- | --- |
| `matched` | The target scan reported the same issue, by identity, content or a nearby line of a related weakness. | None |
| `missed` | The code still has it, but the target scan did not report it: scan variation, not a fix. | `dedup-missed` |
| `resolved` | The code no longer has it: the session quoted the fix verbatim, or the file is gone. A file that git shows unchanged is never `resolved`. | `dedup-resolved` |
| `unproven` | The session gave no proof the tool could verify. | `dedup-unproven` |
| `new` | The target scan reported it and no older item matches. | `dedup-new` |

A `resolved`, `missed` or `unproven` SARIF result carries the session's `proof` when the session gave one. A `missed` result also carries `basis` (the rule that filed it) when the target scan dropped the item or the code is unchanged. A `new` result carries neither. The command prints the count per bucket, then each `resolved`, `missed` and `unproven` item with its reason. It exits `1` on a state-integrity error or a failed write, and `2` when no complete scan matches, a path is refused, or the profile is untrusted.

## Remediate: propose or apply fixes

Remediation turns findings into candidate fixes. Each selected finding gets a case folder with a summary, a diff and the evidence. Use it after a scan, and start in report-only mode.

> [!WARNING]
> **Fix mode edits your source files, and no approval pause exists.** Three things start it:
> - `vvaharness remediate`, unless you pass `--mode report-only`.
> - `vvaharness scan --remediate`, which always runs fix mode.
> - `step_remediate.enabled: true` in a config, which arms it inside a scan.
>
> To make sure no source is edited, pass `--mode report-only`, pass `--stop-after s9` to every scan, and keep `step_remediate.enabled: false`, which every shipped profile sets.
>
> **On `via: cli`, report-only mode does not make the run read-only.**
> - That route keeps every tool in `step_remediate.allowed_tools`, and the shipped list includes `Edit` and `Write`. A guard that downgrades fix mode keeps them too.
> - Before you propose fixes on `via: cli`, list only `Read` and `Grep` in an overlay, or run on a copy of the repository.

<p align="center">
<img src="images/remediate-validate-flow.svg" alt="Remediate edits source in fix mode, and can in report-only mode on the cli route; validate judges a staged copy and records the decision." width="820">
</p>

### Run remediation

1. Scan the repository on this machine at the commit you want to fix. Remediation reads `security-scan/findings.json`, or the Markdown report without it.
2. Commit your own changes or stash them with `git stash --include-untracked`: the post-gate (the check after each edit, see [Remediation policy](#remediation-policy)) can revert an uncommitted change that is not yours.
3. Propose fixes first. This edits nothing on `via: sdk`, `via: openai` and `via: deepagents`.
   ```bash
   vvaharness remediate --repo <path> --mode report-only --top 5
   ```
4. Read the cases under `<path>/security-remediation/`, then apply fixes:
   ```bash
   vvaharness remediate --repo <path> --top 5
   ```
5. Review each case's diff, run your tests, then merge.

`--top <N|all|*>` picks the N highest-CVSS findings (default 5). `-i` picks findings from a menu. `--resume` skips every finding with a stored attempt for this release, model and route, a failed one too.

Fix mode refuses a findings file that this machine did not produce: it needs a scan of this path at the current `HEAD` in the local state store. If it refuses, scan again here or use `--mode report-only`. Both modes print a source line first:

- `source: findings.json (typed scan result)`: the trust check ran.
- `source: legacy Markdown parse`: no check ran, because a repository can commit a Markdown report under `security-scan/`. **Do not run fix mode.** Delete that folder and scan again, or stay in report-only mode.

In a scan, `--remediate` runs S10 in fix mode on the verified findings. S10 refuses, and the scan continues, if `HEAD` moved since the report: `--force` overrides that. A failed readiness check also turns S10 off without stopping the scan.

### What each route can do

Report-only works on every route, but `via: cli` keeps every tool in `allowed_tools`, so `Edit` and `Write` can edit: that is a permission scope, not a path jail. Fix mode works on `cli`, `sdk` and `deepagents` (a separate fixer edits; the orchestrator is read-only). On `openai`, each finding fails with an error.

Fix mode on `via: cli` and `via: deepagents` sends the files its editor reads to the model provider unredacted, secrets too. Run it only on code that may reach the provider. On `via: cli`, a `claude` build that lacks a safety flag prints a `[cli] WARN` line and loses that confinement: upgrade it before any S10 session.

### Guards that run before and after an edit

- **Shell and `.git`:** S10 removes `Bash` from every session and refuses writes into `.git` on every route. On `via: cli` the `.git` guard needs a `claude` build that accepts `--disallowedTools`.
- **Symlinks:** a symlink that resolves outside the target, dangles or loops makes S10 print `[remediate] REFUSING fix mode` and run report-only. So does a check that cannot finish: more than 20,000 files or directories outside `.git`, `node_modules`, virtual environments and tool caches, an unreadable directory or a failed walk. Pass a smaller `--repo` to get edits.
- **Write targets:** in fix mode, every route resolves each write target and refuses one outside the repository, also through a link inside a directory that the symlink check skips. On `via: cli`, a PreToolUse hook does this, and a `claude` build without `--settings` gets no fix-mode session.
- **Rollback:** S10 snapshots files before each case to revert. Off git, a tree over 20,000 files or 64 MiB runs report-only.
- **Time:** each finding has a 3,600-second wall clock. It is not a config key.

The guards limit damage: they do not prove a patch is correct or that a prompt injection failed.

### Remediation policy

The policy keeps the fixer from changing what you did not authorize. It is on by default (`step_remediate.enforce_policy: true`). With `false`, the gate, the playbook and the post-gate stop, and only the guards above remain.

- **Before the edit:** the gate decides, per finding, whether the fixer may patch. The bundled policy forbids edits to version-control metadata, hooks, CI and build automation. A denied finding gets guidance only and costs no model call.
- **After the edit:** the post-gate reverts forbidden-path changes, and the whole patch when:
  - an added line introduces an auth bypass, disabled TLS verification, dynamic code execution, network egress, a credential read or a shell (the check reads only source and shell files, not YAML or Markdown), or a file gets a redaction marker such as `[REDACTED-SECRET]`: the case is `Not Fixed`;
  - a `subprocess` call runs a program outside a short read-only list, a Python file cannot be judged, or the patch removes a security control (an authentication decorator, a permission check, CSRF protection, TLS verification) and does not restore it;
  - the patch changes a file no diff can show, or edits a non-source file other than the finding's own, such as a Dockerfile or YAML;
  - the patch exceeds `policy.max_diff_lines` (40) or `policy.max_files_touched` (2).

  Every other revert is `Needs Review`. The case records the result and its `policy_reason` in `evidence/triage.json`. An edit to another source file is kept, and the finding goes to `Needs Review`. A non-source edit to the finding's own file is kept.

A reverted patch is saved, redacted, in `evidence/rejected.patch`. If the post-gate itself fails, S10 reverts every file the case changed and records `Not Fixed`, `post_gate_error`. The case summary names each rejected construct: read it before you act. Neither the post-gate nor S11 replaces a human review of each S10 diff.

A hardcoded secret that the fixer sees only as a marker cannot be fixed: move it to configuration and rotate it. To use your own policy, set `step_remediate.policy_file`: it replaces the bundled policy. A missing file falls back to the bundled one, and a file that cannot be loaded blocks patching, so every finding gets guidance only. To raise a size cap, set it in the `policy:` block of the playbook file that `step_remediate.playbook_file` names. The shipped policy names a kill switch: set `VVAHARNESS_REMEDIATE_DISABLE` to `1`, `true`, `yes` or `on`, or create a `.vvaharness-remediate-off` file next to the policy file or in the state directory, to force guidance only. For the trust model, read [Remediation (S10) trust model](security.md#remediation-s10-trust-model).

## Validate: review fixes independently

A panel reviews each fix: `security-architect` and `penetration-tester` run as two read-only sessions, and `cross-repo-analyzer` joins as a tiebreaker only when those two do not agree on every gate. The host scores the fix against four weighted gates and writes a decision into the case. Use it after remediation, before you merge. It is model-based review, not proof: it builds, tests and reproduces nothing.

> [!IMPORTANT]
> Validation judges the recorded diff against the checkout you give it, and never applies the diff. Apply the fix (or a report-only proposal) to that checkout first: a case whose touched files no longer exist is refused.
> Validate on the machine and state directory that ran remediation, before the next fresh scan: a case needs an S10 record in the local state store, and a fresh scan, `vvaharness gc` or a later `remediate` run for a different report can remove it.

```bash
vvaharness validate --repo <path> --max-findings 10
vvaharness validate --repo <path> --finding <case_id>
```

`<case_id>` is the `case_id` in `security-remediation/<NN_slug>/finding_case.json`. `--finding` is repeatable and has no cap, and `--all` validates every validatable case. `--max-findings <n>` caps the run to the top n cases by CVSS (default 20). `--workspace <path>` sets the staging root: a new or empty path outside `--repo`, removed afterward. `--resume` reuses a cached verdict for this release and validation model.

Each case runs in a staged copy of the checkout under the OS temp directory. The copy leaves out agent instruction files such as `CLAUDE.md` and `AGENTS.md`, because they could steer the panel, and also version-control folders, the scan and remediation output, and symlinks that dangle or leave the repository. A workspace inside `--repo` is refused for the same reason.

The panel runs on the route of `models.validate.orchestrator`, and a persona model that routes to another provider exits `2` ([Roles and their default route](models.md#roles-and-their-default-route)). In a scan, S11 needs `step_validate.enabled: true`: `--remediate` enables S10 only, and no `--validate` flag exists.

### Validation outcomes

Validation selects cases in the `open`, `remediated` or `failed` state, and a case S10 declined as not applicable. It skips `validated` and `pending` cases and a case S10 closed as already resolved.

The four gates are `root_cause` (does the fix remove the underlying cause?), `instance_coverage` (does it cover the sibling instances?), `no_new_vulnerabilities` and `security_best_practices`. They are weighted, and `root_cause` weighs most.

A score of at least 0.80 is `fixed` (case state `validated`), at least 0.50 is `partially_fixed`, and lower is `not_fixed` (both `failed`). A partial or failed `root_cause` or `no_new_vulnerabilities` gate caps `fixed` at `partially_fixed`. A skipped or invalid critical gate, a missing gate, or a gate without two matching votes, even after the tiebreaker, gives `inconclusive`, and the case stays `open` for a later review. If one persona fails to report, the others still score the case.

| Exit | Meaning |
| --- | --- |
| `0` | No execution failure, and a case validated or none failed. Read every case: inconclusive and failed cases can remain. |
| `1` | A session or pre-validation failure, such as a refused workspace, a missing S10 record or a named case that is not validatable. |
| `2` | A refused profile or a persona model on another provider. |
| `3` | No case validated and at least one failed. Review the failed fixes. |

## Exploit Verification: Add Live API Evidence

Exploit verification (EV) sends real requests to a running local copy of your API and records what comes back. A finding it confirms carries live evidence that a model alone cannot give. A finding with no matching endpoint stays static.

### Arm and disarm exploit verification

> [!WARNING]
> **EV sends live attack traffic, including `POST` requests that can create records.** It is Beta, for APIs only, for one repository, and loopback only. Run it only against a disposable local instance that you are authorized to attack.
> **`EV_API_COLLECTION` arms it**, including a stale value in `./.env` or `~/.env`. Four commands send traffic:
> - `scan` with `EV_API_COLLECTION` set: one request per collection path before discovery, then live requests during S6.
> - `scan --resume` of a run that had EV: the same, from the saved collection, even with the variable unset.
> - `scan --stop-after ev`: the request pass only, not a dry run. It stops before the code graph build and spends no model tokens.
> - `ev-replay`: the stored confirming requests, with no collection.
>
> To send no traffic, follow the disarm steps below.

<p align="center">
<img src="images/ev-arming.svg" alt="A scan sends live traffic only if a collection is set or a resumed run had it, and only to a local target. A batch scan never sends it, and a set collection with the switch off is refused." width="820">
</p>

A fresh `scan` with no collection sends no traffic. An armed run prints `[ev] methods open to the target: ...` before its first request: if you do not expect that line, stop the run.

`GET`, `HEAD`, `OPTIONS` and `POST` always go out; `PUT` and `PATCH` need `step6_exploit_verification.allow_state_changing_methods: true`. `DELETE` also needs `step6_exploit_verification.safe_mode: false` (default `true`). Set them in a `config.local.yaml` next to your profile, so the opt-in stays on one machine ([overlays](USER_GUIDE.md#override-a-profile-safely)). Every shipped profile sets `allow_state_changing_methods: false`, and a config that sets it to `true` makes each command print a `WARN [config]` line naming the file. Both keys take an unquoted `true` or `false`, and a profile copied from an older release can carry `true`. `safe_mode` skips payloads marked destructive: it does not guarantee that EV mutates nothing.

To disarm:

1. Run `unset EV_API_COLLECTION` in your shell.
2. Remove the line from `./.env` and from `~/.env`: clearing one file can leave the other armed. The `[env] loaded <path>` line of the next run names the file in use.
3. Start a fresh scan without `--resume`. To also turn a resumed run off, set `step6_exploit_verification.enabled: false`, never together with a set `EV_API_COLLECTION` (exit `2`).

A batch scan (`--repo-file`) never verifies: it ignores `EV_API_COLLECTION` and, on `--resume`, a saved collection, and prints a warning. `enabled: true`, a network-path collection, or a collection with `enabled: false` still exits `2`.

### Requirements

- **A collection:** a Postman v2, OpenAPI 3.x or Swagger 2.0 file, in YAML or JSON, on a local path. A network path is refused.
- **A running local target:** set `EV_TARGET_URL` to its base URL, for example `http://127.0.0.1:5000`. Any host but `localhost` or a loopback address stops the scan with exit `2` before it sends a request.
- **Model roles:** `models.exploit_verification.classify` and `judge` are required. `mapper` falls back to `classify`. `attacker` is optional.
- **Target credentials:** only if the API needs them, and separate from model credentials.

The `attacker` role runs an adaptive attack loop. It must use `via: sdk`, `via: openai` or `via: deepagents`, never `via: cli`. Leave it out to skip the loop ([Models](models.md#roles-and-their-default-route)).

EV checks only findings that map to an endpoint in your collection, so add the routes you want checked: the console lists each live-testable finding with no matching endpoint. It covers injection, XSS, SSRF, XXE, path traversal, open redirect, deserialization, IDOR, broken and missing authorization, and passive CORS, header and cookie checks. Any other class reads `SAST-ONLY`.

### Run a verified scan

1. Save a collection outside the checkout, and implement its routes in the app. A minimal OpenAPI file with one `GET` path and an example parameter works.
2. Export the two required variables, or put them in a protected `.env` ([Credentials and `.env`](USER_GUIDE.md#credentials-and-env)). The shell wins over `.env`.
   ```bash
   export EV_API_COLLECTION=/absolute/path/to/collection.yaml
   export EV_TARGET_URL=http://127.0.0.1:5000
   ```
3. Check the collection and the target before you spend tokens. This sends the live request pass and stops before discovery, with no model call:
   ```bash
   vvaharness scan --repo <path> --stop-after ev
   ```
4. Run discovery with live verification, without S10 and S11:
   ```bash
   vvaharness scan --repo <path> --stop-after s9
   ```

The request pass sends one request per collection path with its declared method and example body (a method your config has not opened goes out as `OPTIONS`) and runs any configured login. When EV is armed, `setup` and `doctor` block unless `EV_TARGET_URL` is an `http://` or `https://` URL on loopback, and warn when its port does not answer. They do not read the collection or send the target an HTTP request.

### Read the result

- The Markdown report and `findings.json` carry the EV result, and SARIF does not. Each live-tested finding is `CONFIRMED (beta)`, `NOT CONFIRMED (beta)` or `REQUIRES REVIEW (beta)`. A finding that is not live-testable reads `SAST-ONLY`.
- A deterministic check comes first, then a judge model. [How a live verdict is formed](architecture.md#exploit-verification-beta)
- A finding whose requests all ended in 401, 403 or 404 never reached the code, and reads `REQUIRES REVIEW`: retry by hand. For a missing-authorization finding, an unauthenticated refusal is the answer.
- With the shipped `ev_overrides_static: false`, a `CONFIRMED` finding stays in the report even when the static verifier drops it, and the report shows both verdicts. A finding EV did not confirm is not a false positive: the static verdict decides it.

### Re-check a fix with `ev-replay`

`ev-replay` re-sends the confirming requests that a scan stored, to a target you redeployed after a fix. Use it to check that a fix holds. It edits no source.

> [!WARNING]
> `ev-replay` sends live traffic under the same method gates as a scan, and it can call the judge model and spend tokens. Keep callback listeners on loopback, and protect the stored request payloads. It ignores the scan's rate and concurrency limits, it can raise the request cap to fit the stored requests, and `enabled: false` does not stop it.

```bash
vvaharness ev-replay --repo <path> --config <profile>
```

Before you run it:

1. Redeploy the fixed target and point `EV_TARGET_URL` at it.
2. Set `EV_AUTH_STRATEGY` and fresh `EV_AUTH_*` values: replay reads no collection and does not log in or refresh a token. Use a credential with the same privileges, or an authorization result can mislead you.
3. Be on the machine and state directory that ran the verified scan: replay uses its newest scan that stored confirming requests.

| Outcome | Meaning |
| --- | --- |
| `REMEDIATED` | The confirming payload and every variant no longer fire, and the judge affirmed the fix. |
| `STILL VULNERABLE` | The confirming payload, a callback or a variant fires again, or the response is unchanged. |
| `NOT PROVEN FIXED` | The result is unclear: the endpoint is gone (`404` or `410`), the target is down, or the judge gave no ruling. It is not proof of a fix. |

By default (`ev_replay_variants: true`), replay also sends fresh variants when the stored tell goes quiet. It writes `<repo>_<timestamp>_ev-replay.md` and a `.json` file in `<path>/security-scan/`. Exit codes: [`ev-replay` outcomes](errors.md#ev-replay-outcomes). Under a `sandbox:` profile, see [Run exploit verification in the sandbox](SBX.md#run-exploit-verification-in-the-sandbox).

### EV Settings and Troubleshooting

Behavior knobs live in the `step6_exploit_verification` block of a config. Destination and credentials live in `EV_*` environment variables: keep them out of the profile and repository ([Which credentials can reach the target](../SECURITY.md#which-credentials-can-reach-the-target)). Start with small limits on a disposable target.

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `auto` | `auto` arms when a collection exists. `true` requires one, `false` forbids one. |
| `parallel`, `timeout_s` | `5`, `15` | Findings tested at once, and seconds per request. |
| `max_concurrency_target`, `max_concurrency_endpoint` | `8`, `4` | Requests in flight against the target and one endpoint. `0` means no cap. |
| `rate_limit_rps` | `0` | Requests per second, `0` for no limit. Set it to protect a fragile target. |
| `max_requests_per_finding`, `max_payloads_per_finding` | `200`, `25` | HTTP budget and first-set payload count per finding. |
| `attacker.enabled`, `attacker.max_turns` | `true`, `15` | The adaptive loop and its turn cap. |
| `ev_overrides_static` | `false` | `true` lets a live verdict replace the static one. `false` adds to it. |
| `on_unreachable` | `drop` | For a path that returns `404`: `drop` prunes it, `warn` keeps it, `abort` turns EV off. If no path is reachable, the scan stops with exit `2` under every policy. |
| `on_auth_failure` | `degrade` | When the credential cannot be minted: `degrade` sends authz and IDOR findings to the static verifier, `warn` goes on, `abort` sends every finding there. |
| `auth_expiry_skew_s`, `max_reauth` | `60`, `10` | Refresh lead time, and the cap on successful mid-run re-logins. |
| `oob` | `auto` | The callback listener for blind findings. `off` turns it off. |

`parallel`, `max_requests_per_finding`, `max_payloads_per_finding`, `timeout_s` and `attacker.max_turns` must be above `0`: a zero or negative value stops the scan with exit `2` before any request.

Only a login flow and OAuth2 client credentials can re-login: a static `EV_AUTH_TOKEN` is used as given. A credential with a known expiry is refreshed `auth_expiry_skew_s` seconds before it expires (halfway through its life when that is shorter), free of `max_reauth`. A `401` or `403` gets one re-login and one retry, and repeated failed logins stop re-login for the run. `max_reauth: 0` turns every mid-run login off.

#### Target credentials

`EV_AUTH_STRATEGY` is one of the names below or `none`. Blank takes the scheme your collection declares, else `none`: credential variables alone do not pick a strategy. A misspelled value is refused, because a silent `none` would send the run unauthenticated.

| Strategy | Variables |
| --- | --- |
| `bearer` | `EV_AUTH_TOKEN`; optional `EV_AUTH_BEARER_PREFIX` (default `Bearer`) |
| `session_cookie` | `EV_AUTH_TOKEN`, with `EV_AUTH_COOKIE_NAME` for a bare value |
| `bearer` or `session_cookie` by login | `EV_AUTH_LOGIN_URL`, `EV_AUTH_USERNAME`, `EV_AUTH_PASSWORD`, and no `EV_AUTH_TOKEN`; optional `EV_AUTH_LOGIN_*` fields for the request and the token path |
| `basic` | `EV_AUTH_USERNAME`, `EV_AUTH_PASSWORD` |
| `api_key_header` | `EV_AUTH_API_KEY`; optional `EV_AUTH_HEADER_NAME` (default `X-API-Key`), `EV_AUTH_API_KEY_LOCATION` |
| `oauth2_client_credentials` | `EV_AUTH_TOKEN_URL`, `EV_AUTH_CLIENT_ID`; optional `EV_AUTH_CLIENT_SECRET`, `EV_AUTH_SCOPE` |

The login and token hosts must be loopback. Target TLS uses `EV_TARGET_VERIFY_SSL` and `EV_TARGET_CA_CERT`; mTLS adds `EV_TARGET_CLIENT_CERT` and `EV_TARGET_CLIENT_KEY`. The callback listener binds `127.0.0.1:9090`. `EV_OOB_URL` and `EV_OOB_PORT` set its base (loopback only) and port. Only `EV_OOB_BIND` widens the bind, which exposes an unauthenticated endpoint to your network.

Authentication, reachability and callback traffic do not count against the finding budget, and a request rejected for an expired credential is retried once, so live requests can exceed `max_requests_per_finding`.

#### Troubleshooting

EV refusals exit `2` before any model spend. [Exploit-verification refusals](errors.md#exploit-verification-refusals-exit-2) lists every family.

| Symptom | Action |
| --- | --- |
| `no EV_TARGET_URL set`, no reachable collection endpoint, `host ... is not local`, or `cannot run as configured` | Start the target on `localhost` or a loopback address. Check `EV_TARGET_URL`, the collection paths and the `EV_AUTH_*` values. The itemized lines name each failed check. Test with `--stop-after ev`. |
| `EV_API_COLLECTION is set, but the profile sets ... enabled: false`, or `enabled: true requires a collection` | The variable and `enabled` disagree. Unset the variable ([Arm and disarm](#arm-and-disarm-exploit-verification)), set `EV_API_COLLECTION`, or set `enabled: auto`. |
| `--stop-after ev requires EV_API_COLLECTION` | Set it, or add `--resume` to re-check the saved collection. |
| A finding has no live result | No collection endpoint matches it: add the route. |
| The console prints `[s6-ev] endpoint-index: <method> <path> not located: <reason>` | The mapper did not locate a handler for that collection route, so findings do not map to it and keep the static verdict. When the reason is `the agent reported no handler`, check the route against the code. For any other reason, run the scan again. |

## Use the Python SDK

`vvaharness.sdk` runs scans, injects findings from another scanner, and calls remediation and validation from your code. Start at [Run a scan from Python](sdk.md#run-a-scan-from-python).

> [!WARNING]
> `sdk.remediate` runs in fix mode by default and edits `repo`. Pass `mode="report-only"` (on `via: cli` it still keeps the edit tools that `step_remediate.allowed_tools` lists), or run it on a copy of the target. It does not run the policy gate. See [Remediate and validate from code](sdk.md#remediate-and-validate-from-code).
