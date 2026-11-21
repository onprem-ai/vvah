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

# Operational Security

> The operational security reference for VVAH operators: what the agent can
> and cannot do, how cloned repos are isolated, what gets redacted, and what
> not to scan with this tool.

> **Reporting a vulnerability in the harness itself?** See
> [`SECURITY.md`](../SECURITY.md) at the repo root.

## Security notice — CVE-2026-91403

VVAH uses `arcadedb-embedded`, which includes a bundled Java runtime affected
by CVE-2026-91403. This vulnerability concerns Java TLS certificate validation
and may affect outbound TLS connections that accept the affected eMudhra
intermediate CA certificates.

A verified fixed dependency update is not yet available for VVAH. We will
update the dependency once a remediated version is available and validated.

Deployments should review the bundled Java runtime and apply the
vendor-recommended remediation, including the certificate blocklist
(`blocked.certs`). Updating system Java alone may leave the bundled runtime
affected. Custom Java trust stores should also be reviewed.
[Oracle advisory](https://www.oracle.com/security-alerts/alert-cve-2026-91403.html)

## Hostile-target protections in 1.6.0

Each row names what a hostile repository under scan could do in 1.5.1 and what
1.6.0 does instead. The `sandbox` profile was not affected by the first three.

| Protection | Attack | Fix |
|---|---|---|
| Code-graph worker path | Started from inside the target, a graph worker could import a planted `vvaharness/__init__.py` from the working directory and run it as you. | Workers start with `-P` and drop working-directory, empty and relative `PYTHONPATH` entries. See [Local code graph](#local-code-graph). |
| Batch cleanup symlinks | A symlink in the workspace or the clone could make the post-batch purge delete or change the permissions of files outside the workspace. | The purge never follows a link and refuses a root that is a link. See [Repo isolation / sandboxing](#repo-isolation--sandboxing). |
| S10 git hardening | The host-side git that S10 runs on the target could run `core.fsmonitor`, a hook or a filter named in the target's own git config. | S10's git calls disable all of them. See the "No target git callbacks" row in [Remediation (S10 fix mode) trust model](#remediation-s10-fix-mode-trust-model). |
| S10 post-gate | A prompt-injected fixer could write a shell, a command execution or a secret read into a patch in a form the content check did not match. | The check now also rejects aliased `subprocess` imports, `os.exec*`/`os.spawn*`, `asyncio` subprocesses, `ctypes` and secret paths reached through the home directory. It accepts a `subprocess` call only in the narrow CWE-78 argv form. See [Remediation (S10 fix mode) trust model](#remediation-s10-fix-mode-trust-model). |
| Permissive-policy warning | Not an attack: "policy gate ENABLED" could be read as a CWE- or path-restrictive policy. | Every S10 run under the bundled allow-all policy prints `⚠ effective policy is PERMISSIVE`. |

## Execution boundary

Outside optional exploit verification, VVAH is a **static** analyzer: it reads
source but does not build, compile, or run the target's code. Analysis stages
reason over file contents and a local structural code graph.

Each backend route — and, on DeepAgents, each stage posture — grants a
different tool surface:

| Route / posture | Shell access | Filesystem tools | Scope |
|---|---|---|---|
| `cli` | Only when a stage's `allowed_tools` names `Bash`; a stage that runs over the MCP bridge also needs `step2.bash`/`step4.bash: true`. No shipped profile does either | Native `claude` tools. Plain subprocess sessions return results **raw** (no redaction hook); sessions that carry a stage's own tools run over the MCP bridge, whose hook masks native tool results (best effort) | Target directory when the installed CLI supports the configured confinement flags; see below |
| `sdk` — detection | None | Read/Glob/Grep; Read and Grep results redacted (Glob returns paths only) | Scanned file inventory (jail, below) |
| `sdk` — S10 fix mode | None (Bash denied) | Agent SDK Read/Grep plus Edit/Write; Read/Grep results redacted (best effort) | Edits: repository root, never `.git`. Reads: the repository root and the session's own saved tool output; a hook refuses `.git`, `.hg`, `.svn`, `security-scan`, `security-remediation` and `checkpoints`, and their entries are removed from Grep and Glob results |
| `sdk` / `cli` — S11 validation | None | Agent SDK Read/Grep/Glob, the five read-only fact tools and persona dispatch; results returned **raw** (no redaction hook) | Staged copy in a temporary directory outside the repository, as working directory; never modified. Reads: the staged copy and the session's own saved tool output, enforced by a hook |
| `openai` | None | Read/Glob/Grep; Read and Grep results redacted (Glob returns paths only) | Scanned file inventory (jail, below) |
| `deepagents` — single-shot detection | None | **Zero tools** — every filesystem tool and the `task` sub-agent dispatch tool withheld from every model request | n/a — the packed prompt is the only egress |
| `deepagents` — agentic detection (S2, S4, and the static S6 verifier) | None by default; S2/S4 add `execute` (not path-jailed) only when `step2.bash`/`step4.bash` is `true` — no shipped profile sets it | Read-only `read_file`/`grep`/`glob`; `read_file` and `grep` results redacted | Scanned file inventory (jail, below) |
| `deepagents` — S10 fix mode | None | Read plus repo-confined writes (`write_file`/`edit_file`); orchestrator reads redacted, the `fixer` sub-agent's reads **not** — see below | Whole repo except `.git`, `.hg`, `.svn`, `security-scan`, `security-remediation` and `checkpoints` directories, which it does not read. Edits: never `.git` |
| `deepagents` — S11 validation | None | Read-only Read/Grep/Glob plus the five read-only fact tools; Read and Grep results redacted | Staged copy in a temporary directory outside the repository; never modified |

### Local code graph

Every scan that reaches analysis builds a structural code graph after S0 and
before S1. This graph is separate from S0's source/sink seed. It is created
locally and deterministically with bundled Tree-sitter parsers running in
bounded worker processes. It does not compile, import, or execute target code,
and building it makes no model request. S2, S4, and the static S6 verifier can
query it through fixed, read-only tools; the bounded structural results —
repository-relative paths, symbol names, and relationships — may then be sent
to the configured model endpoint as tool output.

In a scan, the graph indexes exactly the files in the scan's scope (S0's walk, with every
`step1` exclusion and git ignore rule), so graph-tool results never name a file outside it. It
still rejects symlinks and skips oversized files. Run on its own (`scripts/context_graph.py`),
the engine walks the repository itself, applying built-in exclusions plus the root
`.gitignore` and `.contextgraphignore`; review these repository-controlled ignore files when
scanning less-trusted code.

Review graph-related warnings as coverage signals. When a graph is too small or
has no edges, the S2, S4, and S6 graph-evidence requirements stand down and the
scan continues with reduced reachability evidence.

Graph workspaces live temporarily under `$VVAHARNESS_STATE_DIR/graphs/` and can
contain source definitions and documentation excerpts. They are normally
removed when the scan exits; an interrupted process can leave one behind until
the run is pruned with `vvaharness gc`. Protect the state directory like the
repository itself.

Optional analysis integrations can enrich the graph and add read-only evidence
tools. Before enabling one, review its executable and data sources, network
requirements, and coverage/error signals. If an integration is unavailable or
incomplete, its evidence is absent; that does not establish that the repository
is clean.

On the DeepAgents route the tool surface is enforced at the tool-execution
seam, not just at advertisement: a fail-closed `PermitTools` middleware
refuses any tool call whose name is outside the session's permitted set —
empty on single-shot detection, the read natives on agentic detection — so
even a forged or hallucinated `write_file`/`edit_file`/`delete`/`execute`
call is answered with an error ToolMessage instead of executing. `task` is
deliberately not permitted on the detection paths. Tool objects (including a
`general-purpose` sub-agent) are still constructed inside the graph, but they
are unreachable — un-advertised *and* refused at the executor. See
[Deep Agents route](features.md#deep-agents-route) for an overview.

Where the `cli` row's shell applies, the `claude` subprocess runs shell
commands inside the target directory for repo inventory and evidence
retrieval. If you are scanning untrusted code and want to avoid any shell
execution against it, use a profile whose agentic roles are `via: sdk` /
`via: openai` / `via: deepagents`, or keep `Bash` out of `allowed_tools`.

A second execution-adjacent path is **exploit verification (S6)**. **Beta — API only.** Exploit
verification needs a Postman/OpenAPI/Swagger collection and can only verify findings that map to an
HTTP endpoint; everything else stays the same. It is localhost-only, sends live attack traffic,
and is off unless `EV_API_COLLECTION` is set. When armed it does not compile or run the target's
*source*, but it is **not read-only**:
it sends **live HTTP requests, including real attack payloads**, to a running target you point it
at. `POST` is always permitted, so EV can create records and trigger jobs. `PUT`/`PATCH` need
`allow_state_changing_methods`, and while that is off in the built-in default, **every shipped
profile turns it on** — so on any supported configuration EV may also modify existing resources.
`DELETE` needs `safe_mode: false` on top of that, and no shipped profile sets it, so irreversible
deletes stay closed unless you open them yourself.

**Arming EV is itself live traffic, before any finding is chosen.** A reachability pass runs at
preflight — before S0 and before any model spend — and sends one request per distinct path in your
collection, using the collection's own example body and the real method. The method policy above
applies to this pass too: a method the run has not opted into is downgraded to `OPTIONS`, so with
`safe_mode: true` (every shipped profile) a `DELETE` route is never exercised here. On the shipped
profiles, which all enable
`allow_state_changing_methods`, that means a collection with `POST` and `PATCH` endpoints has those
exercised even if no finding maps to any of them. Endpoints whose example body could not be parsed
are dropped before anything is sent. Budget for that when deciding what to point EV at:
the relevant question is not "which findings will it test" but "am I willing for every endpoint in
this collection to be called".

> **Note.** `vvaharness setup` and `vvaharness doctor` check the credentials of the
> exploit-verification model roles, but they do not check the EV collection or target, so a clean
> `doctor` does not show EV readiness. The
> readiness check is a scan stopped at the EV preflight: `--stop-after ev` parses the collection
> and probes the target's reachability, then stops **before S0** — no call graph and no model
> spend.

Destinations are pinned in code to a loopback host — enforced in code rather than left to
convention — which establishes **where EV sends, not what is listening there**, so confirming that
the port `EV_TARGET_URL` names is the service you mean to test, and that you are authorized to test
it, is the operator's responsibility. Under a `sandbox:` profile the container's loopback is not the
host's, so a contained run also accepts the host-gateway address the Docker daemon reports, and
nothing else ([SBX.md](SBX.md#exploit-verification-under-containment)). Two client-level
controls back the URL check up, enforced by
the one hardened HTTP client factory the EV package sends its requests through: **redirects are
never followed** (a `30x` to a non-local host would otherwise carry a request past a check that
already passed) and **the process's proxy
environment is ignored** (`HTTP_PROXY`/`HTTPS_PROXY` and friends, which would otherwise take live
payloads off the machine while the URL still read as loopback). EV reads its own auth credentials
from the `EV_AUTH_*` environment variables only — never from a profile or a CLI flag — and a
collection may name the auth *scheme* but never a value. Other secrets can still reach the target on
the wire, so inventory all four channels: those `EV_AUTH_*` variables, the client-key passphrase
`EV_TARGET_CLIENT_KEY_PASSPHRASE`, any token saved inside the collection's own requests, and any
hardcoded credential the attacker agent finds in the repository and replays. EV's
out-of-band listener (used to confirm blind findings)
binds loopback by default; `EV_OOB_BIND` can widen that **inbound** listener to other interfaces,
but it does not change the addresses EV sends to. Point EV only at a disposable local instance you
are authorized to attack. See
[exploit-verification safety overview](features.md#exploit-verification-add-live-api-evidence).

One EV storage property is a deliberate design decision with a data-handling consequence. The
stored replay bundle behind the `ev-replay` command keeps the request side of each confirming
exchange — the payload-side headers, query parameters, and body — **unredacted by design**: a
replay must be able to re-send the request byte-for-byte. A rescan of the same target keeps these
bundles unless exploit verification runs again, which replaces them with that run's set. Your own
`EV_AUTH_*` credentials are not in that store, because they are applied at send time and never
recorded. The consequence is that whatever the attack request itself carried — including a
hardcoded secret found in the repo and replayed, or a secret the collection supplied under a header
name not recognised as a credential — persists in the state database until a later
exploit-verification run replaces it or the run is deleted. Treat the state directory with the same
care as the repository itself.

The detection roles that run agentically are `verify` (the static S6 verifier),
`threatmodel` (S2, read-only `step2.allowed_tools`, default
`[Read, Grep]`, bounded by `step2.max_turns`, `20` in `default.yaml`), and
`deepdive` (S4). S1 itself is deterministic; its optional `auto-step1` pass is a
separate model call.

The redaction noted in the table's *Filesystem tools* column is mechanical, not
aspirational — but it is not uniform, so read it per row. On detection,
`via: sdk` / `via: openai` run Read/Grep results through `redact_counts()`
(`backends/llm/tools.py`) before they return to the model; Glob returns paths
only. S10 fix mode on `via: sdk` and `via: cli` sessions over the MCP bridge
mask native tool results with a `PostToolUse` hook (best effort). The
**read-only** DeepAgents postures — agentic detection and S11 validation — apply
the harness's read-redaction middleware. The same middleware replaces a non-text
`read_file` block (image, audio, video, file) with a text elision marker naming
the path, instead of letting binary content past unmasked.

Two rows return raw content: `via: cli`'s plain subprocess sessions and S11 on
`via: sdk` / `via: cli`, because their native tools run outside the harness.
Route `models.validate.orchestrator` via `deepagents` when S11 reads must be
masked. One row is split, deliberately: **DeepAgents S10 fix mode always runs
as an orchestrator plus a `fixer`
sub-agent** — the orchestrator's reads **are** redacted, but the `fixer`'s are
**not**, because an agent permitted to write cannot mask what it reads:
`edit_file` needs byte-exact text from that same read to apply a patch. Treat
S10 fix-mode prompts as carrying unmasked repository content.

> **Warning:** S2's packed doc/manifest evidence is **not** redacted. S2
> redacts only the representative *config-file* bodies it packs (capped by
> `step2.max_config_rep_chars` / `max_config_rep_bodies`); the rest of the
> packed evidence is raw repository content. Those packed config bodies
> include any **`.env` files in scope** (in a git repository, those git tracks or does not
> ignore) — `.env` is one of S2's config
> extensions — and the packing is on by default in all six shipped profiles
> (`max_config_rep_chars: 2000`, `max_config_rep_bodies: 12`). Know what the
> redaction does **not** catch: it masks known credential key names and value
> shapes, so a high-entropy secret stored under a non-matching name — e.g.
> `SALT=`, `PEPPER=`, `COOKIE_KEY=`, or an opaque non-URL
> `DB_CONN_STRING=` — egresses **unmasked** to the operator's configured
> model endpoint. Set `max_config_rep_chars: 0` to disable config bodies
> entirely (representatives are then listed by path only).

> **Warning:** `max_budget_usd` is a **no-op** on the raw `sdk` loop and on
> `openai` (and forwarded but not enforced on `deepagents`). It is enforced on
> Agent SDK sessions (S10 fix mode on `sdk`, S11 on `sdk`/`cli`, the
> `cli` MCP bridge) and on `cli` builds that advertise the flag. On the raw
> `sdk` loop and `openai`, use the hard `max_turns` cap and stage deadlines. On
> `deepagents`, `max_turns` is a recursion-budget floor; bound work with
> model-call and token limits plus stage deadlines. Do not rely on a dollar cap
> outside those sessions and builds.

### Agentic allowlist validation

Detection stages also validate their agentic allowlist: `step1.allowed_tools`,
`step2.allowed_tools`, `step4.allowed_tools`, and `step6_verify.allowed_tools`
are checked against `{Read, Glob, Grep}` on every route except `via: cli`, and
a profile naming `Bash`, `Edit`, or any other tool is refused before an agentic
session can offer that tool. The startup preflight checks `step1`, `step2`, and
`step6_verify`; S2, S4, and S6 each check their own key again before their
first agentic session. A `via: cli` role is exempt — its allowlist is forwarded
verbatim to the `claude` subprocess, so `Bash` there is the shell capability
described in the table above. The guard exists because on `via: sdk` an
unsupported or mutating tool silently delegates the whole agentic call to the
Agent SDK backend, which could modify the scanned repository.

### Config interpolation

Config interpolation is itself gated against secret egress: an environment
variable whose *name* matches a secret pattern (`API_KEY`, `APIKEY`, `TOKEN`,
`SECRET`, `PASSWORD`, `PASSWD`, `CREDENTIAL`, `PRIVATE_KEY`, or a name segment
ending in `AUTH`) may be interpolated only into the credential keys
`sdk.api_key`, `openai.api_key`, `batch.git_token`, and `output.ingest_token`.
Referencing one anywhere else — for example inside `sdk.base_url` — makes
`load()` refuse the whole profile (`ConfigPolicyError`, CLI exit code 2), even
when the variable is unset, so a secret-named variable cannot be spliced into a
URL or path that egresses to a model endpoint. The gate reads the variable name
only.

## Repo isolation / sandboxing

The controls in this section are checks inside vvaharness's own process. For
operating-system isolation, an opt-in `sandbox:` profile block (Beta) runs `scan`,
`remediate`, `validate` and `ev-replay` inside a Docker container that sees only
the directories the run needs, with a read-only root filesystem and no Linux
capabilities; `doctor`, `setup`, `estimate` and `gc` stay on the host. The
in-process jail then becomes defence in depth. A contained run can write the
state directory, so the host treats what it reads back from there as untrusted.
Setup, egress modes and limits: [SBX.md](SBX.md).

For detection on the `sdk` and `openai` backends, the agentic Read/Glob/Grep tools are
implemented in `vvaharness/backends/llm/tools.py` and **confined to the
scanned file inventory, not just the repo root**. `_jail()` resolves every
requested path against the root and rejects
anything that escapes it — `..` traversal, absolute paths that resolve outside
the root, and symlinks pointing outside all return an error string instead of
file content. On top of that, S1 registers its exclusion-filtered file
inventory with the tool loop when it runs, and from then on Read/Glob/Grep
refuse any path outside that inventory — so a model cannot read `.git/config`,
the pipeline's own `security-scan/` output, or directories an operator excluded
from the scan. The VCS/scan-output directory names are refused unconditionally,
with or without a registered inventory. This matters because
the static s6 verifier reads attacker-influenced finding text; a prompt-injected path
must not be able to exfiltrate files outside the repo. The tools also cap output
so a single call can't dump an unbounded amount of data: every tool result
returned to the model is cut at 48,000 characters, Grep stops after roughly 200
output lines (context lines count), and Glob lists at most 500 paths. Read/Grep
results also elide binary content and neutralise base64 `data:` URIs (the marker
as well as any payload) instead of returning the raw bytes.

On the single-shot roles the `deepagents` detection route offers the model no
tools at all, so nothing is read back — the only egress is the prompt the
stage packs. Its agentic detection roles read through the harness's
filesystem layer, rooted at the repo and redacted on the way back to the
model — and that layer applies the same file-inventory restriction as the
`sdk`/`openai` loop above: once s1 registers its inventory, the built-in
`read_file`/`grep`/`glob` tools (the only tools these roles are granted)
refuse anything outside it, and the VCS/scan-output directory names are
refused unconditionally, with or without a registered inventory. The post-scan stages
deliberately keep a wider filesystem root: S10 works on the whole
repository in both modes, and S11 validation works on a staged copy of it. Applying and
validating remediations legitimately needs reach beyond the detection
inventory. Both stages still refuse version-control metadata, the scanner's output, earlier
remediation cases and `checkpoints` directories, at any depth and in any letter case, because
neither stage reads them and they hold credentials or earlier verdicts.

On `via: cli`, the plain subprocess route passes `--restricted` by default
(`cli.restricted: true`) to confine file tools to the working directory, adds
`Read` deny rules for the VCS and scan-output directories at any depth (for S10, also for
earlier `security-remediation/` cases, and the non-ASCII folds its own rule matcher
misses), and adds `Edit` and
`Write` deny rules for `.git` in every letter case, because a write into
`.git` can run commands on the host. These rules do not bind `Bash`, so keep
`Bash` out of `allowed_tools`. The MCP bridge
cannot use that flag; it applies case-insensitive deny rules plus a `PreToolUse`
hook that resolves the path arguments of Read, Glob, and Grep against the
repository root.
These controls are probe-gated against capabilities in the installed CLI; keep
it current and review any startup warning that names a missing protection.

Batch mode clones each repo under the `--workspace` directory and (unless
`--keep-clones`) deletes the clone after scanning, preserving only the folders in
`output.preserve_on_cleanup` (the shipped profiles and the built-in fallback
when the key is omitted both keep `[security-scan, security-remediation]`).
The cleanup never follows a link: a symlink inside a clone is removed itself, and a
workspace entry that is a link where a clone or application directory belongs is refused
(a `--group-by-app` group fails) rather than emptied. It does not make a workspace that
other users can write to safe, because they can still replace an entry between steps;
give the batch a workspace that only the scanning account can write.
Pipeline checkpoints
are stored outside the clone in the SQLite state DB at
`$VVAHARNESS_STATE_DIR/vvaharness.db` (default `~/.vvaharness/state/…`). A run
under a `sandbox:` profile also writes its reports in that root, under
`contained/<run_id>/artifacts/<run_id>/<instance_id>/` ([SBX.md](SBX.md#output-locations)).
Every directory the tool creates under that root is created owner-only (`0700`)
through one helper, so the per-run checkpoint directory and batch mode's
stage-marker directory carry the same mode as the DB's own — the latter matters
beyond confidentiality, because a stage marker is what proves a staged tree came
from the ref it claims. A loose mode on the default root is repaired rather than
only reported; a root you supplied via `VVAHARNESS_STATE_DIR` is left as you set
it, with a warning, since a shared state directory can be deliberate. A state
root or DB path that is a symlink is refused (exit 2) rather than followed, so a
planted link cannot redirect checkpoint writes.
Payloads are **JSON bytes, never pickle** — loaded via pydantic
`validate_json` so there is no constructor/REDUCE opcode and therefore no
code-execution path (CWE-502). A hostile target repo cannot plant a
checkpoint that `--resume` would execute; at worst a tampered payload fails
schema validation and the stage is re-run. Checkpoint payloads get no redaction
pass of their own and can hold source excerpts and model output, so protect the
state directory like the repository itself.

A single checkpoint payload is capped at **100 MiB** (104,857,600 bytes),
enforced both before the write and by a `CHECK` constraint on the
`checkpoints.size` column, so a direct `INSERT` cannot bypass it. The cap
bounds a corrupt or deliberately inflated payload, and it is **not
configurable**. Know its failure mode, because it is quiet: an oversized
payload is **not persisted**, the stage still completes normally, and the only
signal is the diagnostic `checkpoint payload exceeds the cap; not persisted`
(code `CKPT_TOO_LARGE`) on stderr — there is no error, no non-zero exit,
and no entry in the run manifest. In a long-running scan log that line is easy
to miss. The practical consequence is a stage that never resumes: on a very
large repository S1's context package can exceed the cap, and every subsequent
`--resume` then re-runs S1 from scratch. Since the limit cannot be raised, the
remedy is to reduce what the stage packs — exclude directories with a
`--step1-config` overlay (or `step1.exclude_dirs` in `config.local.yaml`), or
scan a narrower `--repo` subtree. See
[`USER_GUIDE.md` → Checkpoints and resume](USER_GUIDE.md#checkpoints-and-resume) for the resume-cost detail and
for S4's separate, per-stage checkpoint granularity.

## Remediation (S10 fix mode) trust model

S10 fix mode is the only stage that edits target source, and it reads
untrusted source while it edits. These controls limit what a
prompt-injected fixer can change. They are narrow, so review every applied
fix as a diff.

The pre-gate (`step_remediate.enforce_policy`, true in every shipped
profile) decides per finding, before any model call, whether a CWE is
patch-eligible at all. The shipped `remediation_policy.yaml` ships
`default_action: allow` with empty `deny` and `deny_paths` lists: outside of
`forbid_patch_paths` (CI, VCS and build files, which are always blocked),
**every CWE and every path is patch-eligible**. "Policy gate ENABLED" on its
own does not mean CWE- or path-restrictive; every S10 run also prints an
explicit `⚠ effective policy is PERMISSIVE` line whenever this bundled,
wide-open default is in effect. Add entries to `deny`/`deny_paths`, or point
`step_remediate.policy_file` at your own policy, to restrict what fix mode
may touch.

| Control | What it does | What you do |
|---|---|---|
| No writes into `.git` | On `sdk` and `deepagents`, refuses a write into any path with a `.git` component, in every letter case, including a worktree or submodule `.git` file, because a hook there runs commands on the host. On `via: cli`, deny rules do the same when the `claude` build supports `--disallowedTools`; an older build only warns. | Update an older `claude` CLI before you run fix mode on `via: cli`. |
| Report-only on escaping symlinks | A symlink that points outside the target, dangles or loops makes S10 print `[remediate] REFUSING fix mode` and run report-only, because the post-gate cannot see a write through such a link. The check skips `.git`, `node_modules`, virtual-environment and Python cache directories, and reads at most 20,000 files. | On `via: cli`, list only `Read` and `Grep` in `step_remediate.allowed_tools`: report-only there keeps the listed tools. |
| Patch content check | Reverts each file where a patch adds an authentication bypass, disabled TLS verification, dynamic code execution, network egress, a credential read or a reverse shell, and records the finding as `Not Fixed`. It reads only Python, Java, Kotlin, Scala, Groovy, JavaScript, TypeScript, C#, Go, Ruby, PHP, C, C++ and Rust files, and shell and PowerShell scripts. | Review the other files of that patch: they stay edited. |
| Path gates | Revert each edit to a path that the remediation policy forbids. They check the changes that `git status` reports and the files that the fixer names, and they never revert a change inside `.git`. | None. |
| No target git callbacks | The host-side git that S10 runs on the target (the pre-fix `git status`, the diff capture, and rollback) takes `core.fsmonitor`, hooks and every filter, textconv and external-diff command out of the target's own git config, and drops ambient `GIT_*` variables except `GIT_CONFIG_*` pins. It does not enter a submodule's worktree. If it cannot read the config, it does not run git there. Rollback of a tracked file writes the index's stored bytes through `git cat-file`, so no smudge filter or `post-checkout` hook runs; that content is raw, with no end-of-line or filter conversion. A symlink or submodule entry is left alone. | Nothing for a fresh clone, which carries no such config. Do not run S10 on a working tree whose `.git` came from someone you do not trust; use the `sandbox` profile. |
| No repository settings | On `via: sdk`, the fix session loads only the operator's user-level settings and starts no MCP server from the target. On `via: cli`, S10 passes `--setting-sources user` and `--strict-mcp-config` when the build supports them. | None. |

> [!WARNING]
> **Start S10 on a clean tree.** The post-gate treats your own uncommitted
> changes as fixer edits, in fix mode and in report-only mode. It can revert
> a change of yours or delete a new file that you did not commit. Commit
> your changes, or run `git stash --include-untracked`, before you run S10.

The content check and the path gates form the post-gate. It runs on the
`scan` and `remediate` commands when `step_remediate.enforce_policy` is
`true`, the default in every shipped profile. The Python `remediate()` API
runs no post-gate; the `.git` refusal and the symlink check still apply.
Run the Python API on a copy of the target.

## Validation (`validate` command) trust model

`vvaharness validate` and in-scan S11 run a read-only adversarial panel
over the cases that S10 produced. The panel never modifies the target's
source: it writes only under `security-remediation/`, and nothing it
produces is applied. For the panel and its verdicts, see
[validation](features.md#validate-review-fixes-independently).

| Control | What it does | Why |
|---|---|---|
| Read-only sessions | Agents get Read, Grep and Glob, the five read-only fact tools and persona dispatch, but no Write, Edit or Bash. On `cli` and `sdk`, `step_validate.allowed_tools` narrows Read, Grep and Glob; it cannot remove the fact tools or add a tool. Host code alone writes the reports and updates the case, and no target build or test runs. | A panel that reads untrusted code must not change it. |
| Only cases this machine remediated | A case qualifies only when the state store, outside the repository, holds its S10 record for the same case id and case directory. Other cases are skipped before the `max_findings` cap and before `--finding` selection. | `security-remediation/` is inside the repository, so a committed case file is untrusted input and must not take a real case's slot. |
| Staged copy without agent instruction files | The copy sits in a temporary directory outside the repository. It leaves out `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules` and `.mcp.json` in every directory, and skips links that dangle, resolve outside the repository or point into a left-out path. `validate` refuses a `--workspace` inside the repository. | On `cli` and `sdk`, the session reads `CLAUDE.md` from its working directory and every parent directory. |
| Bounded sessions | `step_validate.timeout` ends each session on every route; see [VVAH-E008](errors.md#vvah-e008-call-timed-out). | A hung session must not hold the run. |
| Closed cases stay closed | A `FIXED` verdict makes the case `validated`, and later runs skip it. A `failed` or `open` case stays re-validatable, and `--resume` reuses a checkpoint only for such a case. | A corrected patch is judged again without a manual edit. |

> [!IMPORTANT]
> **Know which endpoint receives finding data.** The panel sends finding
> data to the provider of `models.validate.orchestrator`, not to the
> `via:` value. A `via: openai` role runs on `via: deepagents` with
> `provider: openai`. Every shipped profile runs validation on
> `provider: anthropic` or `via: sdk`; a role that you point at an
> OpenAI-compatible provider changes the egress target. `vvaharness doctor`
> prints the resolved backend.

The panel's prompt also lists known bypasses for each finding's CWE, read
from `validator_hints.yaml` in the active profile's directory
(`<config dir>/inputs/`, then `<config dir>/`), else from the shipped
`inputs/` file. The working directory is never searched, so the target
cannot supply these hints.

## Redaction (`vvaharness/report/redact.py`)

Card data, PII, and credential material are masked at two boundaries:

- **Write boundary** — the Markdown report and the SARIF JSON are passed through
  `redact()` / `redact_tree()` before they land on disk, so every rendered field
  (description, code snippet, exploit scenario, verifier reasoning, …) is covered.
  Step-10 remediation DTOs and `evidence/diff.patch` also redact secret-bearing
  diff content at persistence while retaining the raw diff only in memory for
  policy checks. A persisted diff containing redaction markers is evidence for
  Step 11 and may not be accepted by `git apply`.
- **Outbound tool content** — on `via: sdk` / `via: openai` detection, the tool
  loop (`backends/llm/tools.py`) runs `Read`/`Grep` results through
  `redact_counts()` before handing them back to the model, so quoted source that
  the agent retrieves is scrubbed before it leaves the process. The same module
  also guards prompt-bound text at the packing choke point: binary file content
  collapses to a visible elision marker (never mojibake) and every `data:image/`
  token — base64, percent-encoded, or bare — is neutralised in place, because
  some model endpoints reject a request that contains that literal text, with
  or without a payload — applied to tool reads, to grep output, and to the
  source text s4 packs into deep-dive prompts. On DeepAgents, an invalid-request
  400 from the model endpoint that still gets through is logged with the request's
  shape (message count, content-block types, char counts) but no content, so
  the cause is diagnosable without replaying the prompt.

Detectors are tuned for **high precision** (few false positives):

- **Card / PAN** — 13–19 digit runs gated by both the Luhn checksum *and* an
  IIN/BIN network check (Visa, Mastercard, Amex, Discover, JCB, UnionPay, Diners,
  Maestro, RuPay), so random Luhn-passing ids aren't masked. Also `CVV`/`CVC` and
  magnetic `TRACK` data.
- **PII** — SSN/ITIN, both separated (`NNN-NN-NNNN`) and keyword-gated bare
  9-digit, validated by area/group/serial rules.
- **Cloud / SaaS keys** — AWS (`AKIA…`), GitHub (`ghp_…`, `github_pat_…`), Slack,
  Stripe, Google API, Azure SAS, Twilio, and provider API keys (`sk-ant-…`).
- **Tokens & keys** — JWTs, `Bearer`/`Basic` credentials, and PEM private-key
  blocks.
- **URL credentials** — the password component of a `scheme://user:secret@host`
  URL (the scheme and username are preserved, only the secret is masked).
- **Generic secrets** — values assigned after a credential keyword
  (`password`, `passphrase`, `pwd`, `api_key`, `access_key`, `private_key`,
  `client_secret`, `auth_token`, `secret_key`, `signing_key`, `encryption_key`,
  `hmac_key`, `master_key`, `credential`, …). `private_key` here catches the
  raw-material form (`private_key = 8f3a…`); armored PEM blocks are handled by the
  rule above. Strong keywords always mask; values after prose-ambiguous keywords
  (`secret`, `token`, `credential`) are left alone when they look like ordinary words or code
  expressions, and obvious placeholders (`${VAR}`, `changeme`, `xxxx`,
  `<redacted>`, …) are never masked. Up to two closing delimiters may sit between
  the keyword and the separator, so `"token":`, `cfg['password'] =` and
  `get("api_key") =` all mask. The separator itself is not limited to a bare
  `:`/`=` either — `==`, `!=`, and `:=` mask too, so a comparison written as
  `if password == "hunter2xyz":` is caught like the assignment
  `password = "hunter2xyz"`. Through one of those comparison-shaped
  separators, though, the value must be **quoted** to mask: an unquoted RHS
  there (`if password == stored_password:`, `password := getenv("PW")`) is
  another identifier being compared or looked up, not a credential, and is
  left completely untouched — bare `:`/`=` keep masking an unquoted value too
  (`private_key = 8f3a…`), since that is a real assignment either way. For an
  unquoted value, trailing markdown/table punctuation (`) . } ] ! ? > * |`) is
  stripped off the mask so `**password=x**` and a value in a table cell do
  not bleed formatting into the report. Credential-keyword XML elements
  (`<password>…</password>`) also mask, and so does the signing secret passed
  positionally to `jwt.encode` / `jwt.decode`.

Three limits are deliberate and worth knowing:

- A value longer than **256 characters** is masked only up to that length; the
  tail ships in the clear.
- A value that literally **begins with `<`** is treated as markup — a
  documentation placeholder (`token: <payload>`) or an exploit payload — and left
  alone. A real secret starting with `<` is therefore not masked; the alternative
  (masking interior-`<` values too) would destroy the payloads readers need and
  would fail open in worse ways.
- A **weak or dictionary-shaped credential named under a prose-ambiguous
  keyword still ships in the clear.** `secret: letmein` and `token: letmein`
  are not masked, for the same reason `secret: management` isn't: the value
  is an ordinary lowercase word, and the heuristic that protects real report
  prose from being mangled can't distinguish "a weak password" from "an
  English word" by shape alone. The same value under a strong keyword —
  `password: letmein` — masks regardless, because that keyword never occurs
  in prose.

Redaction is a defense-in-depth measure for the written artifacts and outbound
tool reads — it is **not** a guarantee that no sensitive token ever reaches the
model (see below).

## Report rendering — Markdown injection

Untrusted text reaching the generated Markdown reports — model output, DTO
fields, file names from the scanned repository — is neutralised consistently
at the render boundary:

- **Line separators are folded to spaces** — every separator
  `str.splitlines()` honours (not just `\r\n`: VT, FF, FS/GS/RS, NEL,
  U+2028/U+2029), so a single field cannot forge a table row, heading, or
  list item.
- **Zero-width and bidirectional format characters are stripped**
  (Trojan-Source style), so a value cannot hide rendered text or visually
  reverse it — e.g. make a failed status read as something else.
- **Backticks in paths rendered as code spans are folded to a lookalike**
  (U+02CB), because a backslash escape is inert inside a code span — a hostile
  filename cannot close the span and inject structure.

The backtick fold also protects the legacy Markdown fallback used to read scan
artifacts from older releases. Current S9 builds SARIF directly from the typed
`FinalReport`, so report text cannot alter SARIF structure or locations.
`findings.json` is the corresponding typed contract for downstream consumers.

## Data sent to the LLM provider

To analyze a repo, the pipeline necessarily sends the **source code under scan**
to whichever provider each role is routed to: the Anthropic API (`via: sdk`),
an OpenAI-compatible endpoint (`via: openai`), or the Anthropic backend the
`claude` CLI is logged into (`via: cli`). A `via: deepagents` role — S10/S11,
any detection role that names it, and (on every shipped profile except
`sdk.yaml`, which keeps them on `via: sdk`) the four exploit-verification
roles — sends that role's context to the provider selected on the role
(`anthropic` or `openai`); among the shipped profiles, only `full.yaml`
selects `openai`, on its exploit-verification judge. Use a backend/endpoint your
organization permits for the code in question — e.g. a private Anthropic gateway
(`ANTHROPIC_SDK_BASE_URL` / `ANTHROPIC_BASE_URL`) rather than the public API —
and for sensitive code prefer one with a no-/zero-retention data policy.

In a git repository, the scan scope holds only files git tracks or would add, so a
git-ignored file (a local `.env`, generated output) is never in scope and never sent. The
scope walk runs git on the target with `core.fsmonitor` and hooks disabled and without the
caller's `GIT_*` environment, so the repository's own git config cannot run a command on
this machine. Where git is not installed or cannot list a repository, that repository is
walked from disk and its ignore rules do not apply.

The tool never prints credential *values* in `setup`/`doctor` output (only
set/unset presence), and the redaction pass scrubs quoted source before it is
written to disk or returned through the sandboxed tools. Packed source text is
additionally sanitised before it is sent: binary content is replaced by a
one-line elision marker and base64 `data:` URIs are neutralised in place
(line structure preserved), so raw binary blobs are neither egressed nor
billed as prompt tokens.

When **exploit verification (S6)** is enabled it adds one more class of data to what reaches the
provider: **the target's own responses** — real bytes off the running service you point EV at. These
reach a model on more than one path, and every one of those paths is filtered before egress — though
not to the standard the on-disk report gets. The request/response
transcript the judge model adjudicates is redacted field by field before it leaves the process — but
at **value level only** (known-secret shapes and known values), deliberately *not* the key-name layer
the storage sinks apply. The shape layer still masks values under the common credential key names, so
the residual gap is narrow: an opaque secret under a credential-ish key that the shape layer does not
recognise can be masked in the on-disk report and still reach the judge model (see
[exploit-verification overview](features.md#exploit-verification-add-live-api-evidence)). The
separate `ev-replay` command redacts on the same value-level basis before its judge sees a response.
The adaptive attacker model is filtered on the same value-level basis, on both of its sub-paths: the
short excerpts of already-sent probe responses its opening prompt embeds, and each response it reads
back afterwards as a tool result, are masked **before** they are size-capped — that order is the
point, since capping first would leave a credential straddling the cut as a fragment no layer can
then recognise. Redaction reduces exposure and does not eliminate it: every one of these paths masks
known secret shapes and known values, so the same residual gap applies to all of them. Treat any
live target EV touches as a source whose response bodies are egressed, and point EV only at data you
are willing to send to your model provider.

Prompts carry no credential and no `base_url`. On `via: deepagents` and the
`sdk`/`openai` detection loops, file references are repository-relative, because
an absolute path names your filesystem layout and account without telling the
model anything it can use. Sessions that run through the `claude` CLI or the
Agent SDK work from an absolute path, so that path can reach the model
endpoint: `via: cli` and S10 fix mode on `sdk` use the repository path, and
S11 on `sdk`/`cli` uses its staged copy, by default under the OS temp
directory. On `sdk` and `openai`, the S10 prompt also contains the repository
path that you gave with `--repo`. If a path
must stay private, scan a checkout whose path does not name an account, and
point `TMPDIR` (or `validate --workspace`) at a directory whose path does not
name one either.

### Prompts are written to stderr under `llm_debug`

`scan_progress.style: llm_debug` — an opt-in style; no shipped profile enables
it (`default.yaml`, `full.yaml`, `semgrep.yaml`, and `sandbox.yaml` ship `compact`, `taint.yaml`
ships `verbose`, and `sdk.yaml` ships progress off) —
prints the system and user prompt of each single-turn model call to stderr, up
to `VVAHARNESS_SCAN_PROGRESS_LLM_MAX_CHARS` characters per prompt (default
12,000). Many of these prompts carry target source (finding snippets, packed
evidence, the transcript a deadline replay re-sends), so the local log becomes a
second copy of the code under scan.

Payloads pass through `redact()` first, so credential- and PII-shaped strings are
masked to the same standard as the written report. The source code itself is not
masked, and cannot be — it is the analysis subject. Treat any captured stderr,
including CI job logs and shell scratch files, with the same care as the
repository. Set `style: compact` to keep stage and chunk lines without the
payloads.

**Session transcripts are a second local copy too.** When
`VVAHARNESS_TRANSCRIPT_DIR` is set, each agentic `via: deepagents` detection or
exploit-verification session writes a JSONL transcript there: model replies, tool calls, and tool results, which can
include target source. The variable is unset by default. Protect that directory
like the repository, and unset the variable when you do not need transcripts.

### Ambient tracing variables are a third-party egress channel

**Operator action: keep `LANGSMITH_TRACING_V2`, `LANGCHAIN_TRACING_V2`,
`LANGSMITH_TRACING` and `LANGCHAIN_TRACING` unset on scanning hosts.** If one
of them is set to `true`, scanned repository source leaves the machine to an
external tracing service.

The mechanism: the DeepAgents routes are built on langchain-core, whose model
layer ships an optional tracing hook. vvaharness never enables it and it is
**off by default**, but the switch lives in the *process environment*, not in
any config this tool reads — so a scanning host can inherit it from a CI image
or a shell profile without anyone choosing it. The four variables above are
checked in that precedence order, first non-empty value wins, and only the
exact string `true` enables. Once enabled, every model prompt — which embeds
the scanned repository's source — and every completion is uploaded, on every
call a `via: deepagents` role makes. On every shipped profile except
`sdk.yaml`, that is every detection and exploit-verification role, plus S10
and S11 when they run.

Two properties make this worth auditing for rather than assuming: a missing
API key does **not** prevent transmission (the client still POSTs the run
payload and the service merely rejects it with a 401 — the bytes leave either
way; the key only makes the upload *accepted*), and the `setup` / `doctor` /
scan-preflight warning never mutates the environment or blocks the run, since
an operator may be tracing deliberately. If you do trace on purpose, point it
at an approved, isolated instance.

## Hardening for less-trusted or sensitive targets

The boundaries above (tool jail, redaction, approved endpoint) assume the
implicit threat model: an **authorized operator**, running with **elevated
privilege**, against a repository they **trust**. The further a target is from
that — third-party code, an unreviewed fork, a dependency, anything an outside
party can influence — the more these compensating controls matter. They build on,
rather than repeat, the sections above; layer them.

- **Add host-level isolation around the in-process jail — for a less-trusted
  target, this is the control that actually bounds reads.** The *Repo
  isolation* jail above is enforced by the tool's own process, not by the
  operating system, and it does not bound host CPU, memory, or disk. Run scans
  in a disposable container or VM that exposes only the workspace, so that
  what the process can read is bounded by the OS even if an in-process check
  is bypassed; add resource and file-count/inode quotas, and run as a
  least-privileged user whose write access is confined to the workspace — so a
  pathological repository (e.g. a huge file inventory) can't exhaust the host,
  and any unexpected write or deletion lands on throwaway storage rather than
  a sensitive host path. Host isolation matters most for plain `via: cli` sessions, whose
  file confinement is the installed CLI's own.
  The opt-in `sandbox:` profile block provides a container for one invocation,
  with process, memory and CPU limits under `sandbox.docker:`; see
  [SBX.md](SBX.md).
- **Scan a copy, not a live working tree.** Point the tool at a fresh checkout or
  snapshot, and don't run a fix-mode scan while other processes are modifying the
  same files. Review applied fixes as a diff before merging — vvaharness does not
  build or test the patched tree. Remove symlinks that point outside the
  checkout, dangle or loop, because S10 runs report-only while it finds one.
- **Enforce the endpoint and git-host choice at the perimeter.** *Data sent to the
  LLM provider* covers picking an approved endpoint in config; for a less-trusted
  target also restrict the scanner host at an egress proxy or firewall to only
  that endpoint and the git host(s) you intend to clone from, and use short-lived,
  minimally-scoped clone tokens — so a crafted repository reference or batch
  manifest can't redirect a credentialed clone, or finding data, to an
  attacker-chosen host. Under a `sandbox:` profile, `sandbox.egress: mediated`
  applies a host allowlist to the run itself; see
  [SBX.md](SBX.md#what-the-proxy-allows) for what it always allows.
- **Treat manifests and injected context as trusted configuration.** The
  `--repo-file` manifest and `batch.git_base_url` decide what gets cloned, and
  `batch.git_token` is added to the HTTP(S) clone URLs they produce, so they also
  decide where that token is sent. Injected files (`inject.cmdb_file`,
  `inject.cve_file`, `inject.controls_file`) feed threat-model and severity
  context, so they can steer what the scan reports. Never run ones supplied by an
  untrusted party; review them before a batch run.
- **Verify scan coverage.** Confirm the run analyzed the trees you care about by
  reviewing the excluded/skipped paths it reports. A deterministic veto already
  rejects model-proposed exclusions that would erase an entire source language
  (see [User Guide → file-scope tuning](USER_GUIDE.md#tune-for-the-result-you-need)),
  but for sensitive or less-trusted repositories, disable AI auto-exclusion
  (`--no-auto-step1`) and set scope explicitly, so repository content can't
  quietly narrow what gets scanned and drop a vulnerable tree.
- **Remember findings can be steered both ways.** Beyond being triage candidates
  to verify (see below), results can be influenced by prompt injection in the
  repo — to *suppress* real issues or *fabricate* false ones. Independently
  confirm expected high-risk components were covered, and don't feed raw output
  into automated gating, ticketing, or merge decisions without human review.

## What not to scan

- Code you are **not authorized** to test, or that you may not share with the
  configured LLM provider/endpoint.
- Data you must not egress — secrets, customer data, PII/PHI, financial data, or
  trade secrets. Redaction reduces but does not eliminate exposure, so do not
  point the tool at a repository whose contents may not leave your environment
  under the backend you've configured. This applies to **realistic test
  fixtures** too: synthetic or sample card numbers, keys, and tokens can still
  reach the model, because the detectors deliberately favour precision over
  masking clearly-fake values — scrub or synthesize them out before scanning.

> Findings are LLM-generated **triage candidates, not confirmed vulnerabilities**
> — human review is required.
