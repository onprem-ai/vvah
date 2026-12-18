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

# Changelog

## [1.7.0] — 2026-12-17

1.7.0 adds diff scans, improved identity and deduplication, and the
`vvaharness dedup` command. Optional S2 coverage gates, longer stage clocks and
larger session budgets let a scan cover more before it stops. S11 validates
fixes without an orchestrator model, S10 rolls back rejected fixes more safely,
and the sandbox works behind a company proxy. Breaking changes are listed first.

### Breaking changes

- **A yes/no setting must be `true` or `false`, unquoted.** Any other value,
  such as `"false"`, `1` or a `${VAR}` value, exits 2 before any model call and
  names the key and file; in 1.6.0, `step_remediate.enabled: "false"` turned fix
  mode on. Write a literal `true` or `false`.
- **Stage clocks and session limits must be unquoted whole numbers.** A clock of
  `0` (off in 1.6.0), a fraction, a quoted or `${VAR}` number, or a turn or tool
  limit below its minimum exits 2 before any model call; `null` means the
  default. Raise a clock for a long run instead of turning it off.
- **`full.yaml`, `sdk.yaml` and `taint.yaml` are gone.** A `--config` that names
  one exits 2. Use `default.yaml`, or a copy of the new `advanced.yaml`, which
  lists every setting with a one-line description.
- **A `--repo-file` batch under `step6_exploit_verification.enabled: true`
  exits 2.** In 1.6.0 it could run, without exploit verification. Set
  `enabled: auto`, or scan each repo with `--repo`.
- **Some Python SDK arguments no longer work.** The taint-path arguments and
  `Handoff(run_id=...)` are gone, and positional arguments to `ScanOptions`,
  `SeedPackage` and `Handoff` shift. Pass arguments by keyword; `docs/sdk.md`
  lists each replacement.
- **`findings.json` has `schema_version` `"2.0"`.** Accept `"2.0"`. S6 adds no
  findings of its own, a low-confidence verdict either way drops as
  `UNCONFIRMED`, and no drop has the reason `INCONCLUSIVE`. Fifteen `metrics`
  counters are gone, among them `discovered_true_positive_count` and the S7 and
  S8 retry counters. `metrics.scan_id` is the state store's scan id, not
  `<timestamp>__<repo>`, and a chain's `severity_decision` is `unproven` or
  `infeasible`, not `lift_withheld` or `self_raise_capped`.
- **SARIF `ruleId` values change once.** 1.6.0 named 118 CWEs; 1.7.0 names
  every current CWE from MITRE's catalog. A CWE that 1.6.0 showed bare or under
  an older name gets a new `ruleId`, so a tracker that keys alerts on `ruleId`
  opens new alerts. Key alerts on `properties.cweId` or the new
  `vvaContentId/v1` fingerprint. `properties.cwe` reads `CWE-<n>: <name>`, not
  `CWE-<n> - <name>`.
- **Some `vvaFindingId/v1` values change once.** The id is formed as in 1.6.0,
  but S6 no longer corrects a finding's CWE or line, and S5 anchors each finding
  on its statement, so a finding can get a new id on its first 1.7.0 scan. Key
  trackers on `vvaContentId/v1`.
- **The S5 detectors no longer run, and every finding names its origin.** The
  findings of the 1.6.0 deterministic detectors (`step5_detectors`) no longer
  appear. `origin` (SARIF `properties.origin`) is `investigation` for a
  deep-dive finding and `external` for a handed-in finding that names none;
  `detector` and `s6_discovered` no longer occur.
- **`coverage_degraded` (SARIF `coverageDegraded`) is true more often.** It now
  counts each `UNCONFIRMED` drop and each failed S4 unit, so a CI gate on it can
  fail where 1.6.0 passed.
- **The state store moves to a new schema when 1.7.0 first opens it.** It keeps
  the old database as `vvaharness.db.pre-v7.bak` beside it; to go back to
  1.6.0, restore that copy.
- **Start a fresh scan instead of `--resume` for a run begun on 1.6.0.** The
  stages that run finished keep their 1.6.0 results, so the report would mix
  1.6.0 and 1.7.0 rules.
- **Run `vvaharness setup` once after the upgrade.** It downloads the MITRE CWE
  and CAPEC data that CWE guidance and attack-chain classes now read; without
  it a scan warns and runs without that data. Offline, point
  `VVAH_MITRE_CWE_ZIP` and `VVAH_MITRE_CAPEC_ZIP` at local zips.
- **Finding counts change on the first scan after the upgrade.** Findings merge
  when they share one weakness at one statement or route, or when S6 judges
  findings at one place to need one fix (the other CWEs become tags). 1.6.0
  also merged findings of one weakness up to 5 lines apart, and S6 added
  findings it noticed while it checked another.
- **S1 auto-exclude is off in every shipped profile.** It was on in 1.6.0, so a
  scan covers more files and can cost more. To keep the 1.6.0 scope, pass
  `--auto-step1` or set `step1.auto_exclude: true` in `config.local.yaml`.
- **S10 fix mode needs a repository that it can fully check for escaping
  symlinks.** When the check cannot finish (more than 20,000 files or 20,000
  directories outside `.git`, `node_modules`, virtual environments and tool
  caches, an unreadable directory or a failed walk), S10 prints
  `[remediate] REFUSING fix mode` and runs report-only. 1.6.0 stopped the check
  at those limits and allowed fix mode. Pass a smaller `--repo` to get edits.
- **Exploit verification no longer sends `PUT` or `PATCH` with a shipped
  profile.** Every 1.6.0 profile allowed them. To test those methods, set
  `step6_exploit_verification.allow_state_changing_methods: true` in
  `config.local.yaml`; a copy of a 1.6.0 profile still allows them and warns.
- **77 settings from 1.6.0 no longer take effect.** A config that sets one still
  loads and names them in a warning; delete them. For example, only `--top N`
  changes how many findings S10 fixes (default 5).
- **A sandbox image built for 1.6.0 scans with 1.6.0 code.** Rebuild the scanner
  image from `docker/sandbox/Dockerfile` as `docs/SBX.md` shows; `doctor` warns
  when the image and host versions differ.

### Added

- **Diff scans: scan only what changed.** `--diff-base <ref>` or `--diff-file
  <patch>` scope S4 to the changed files and their code-graph neighbours, and
  each finding is classified against a prior `findings.json`
  (`--diff-reference`) as `new`, `existing`, `resolved` or `regressed`. A risky
  change, such as a dependency file, runs a full scan instead. A 1.6.0
  reference has no content ids, so a moved finding can read as new: use a full
  1.7.0 scan as the reference. In SARIF, each result of a diff scan carries
  `baselineState` (`new`, `unchanged` or `updated`) and `properties.vvaDiff`,
  and the run carries `properties.diffScan`. See `docs/features.md`.
- **Finding identity: a finding can keep its id when other code in its file
  moves.** Each finding gets a `content_id` (SARIF `vvaContentId/v1`) from its
  file, weakness family, enclosing function and statement. It survives lines
  added or removed elsewhere in the file and whitespace changes, and changes
  when one of those parts changes. Diff scans and `vvaharness dedup` use it to
  link findings, and a link can be missed; the finding id (`vvaFindingId/v1`)
  is formed as in 1.6.0.
- **Deduplication: findings that one fix covers can merge, with the other CWEs
  as tags.** Best effort: when S6 judges findings at one place to need one fix,
  S7 merges them and lists the other CWEs as `tags` (an "Also CWE" line in the
  report); duplicates can remain. A fixed list of pairs that need separate
  fixes, such as CWE-798 and CWE-256, stays apart.
  `step7_dedup.merge_same_control: false` turns it off, and each merge leaves a
  `dropped[]` row.
- **`vvaharness dedup` compares a scan with older scans of the same repo.** It
  files each older threat or finding as `matched`, `resolved`, `missed` or
  `unproven`, writes `security-scan/dedup.sarif` (or `--out`) and records nothing
  in the state database. Best effort: it compares only complete scans in this
  machine's state store, and one model session judges what code cannot settle,
  so results can vary and it spends tokens. See `docs/limitations.md`.
- **Coverage: S2 coverage gates, off by default.** `step2.file_coverage` and
  `step2.sink_coverage` keep the S2 session going until every file or every
  sink in scope has reached the model, and report `VVAH-E010` when that does
  not happen. With a gate on, the scan writes
  `security-scan/<module>_<timestamp>_coverage.jsonl`.
- **`vvaharness estimate` prints the per-session caps** that a config sets.
- **The sandbox can reach models through a company proxy.** Set
  `sandbox.upstream_proxy` to `true` (an `http://<host>:<port>` proxy named by
  `HTTPS_PROXY`, with no username or password) or `docker-desktop`, under
  `egress: mediated` or `scoped`. It is off in `sandbox.yaml`. See `docs/SBX.md`.
- **S1 auto-exclude reports the files it removes**, and
  `step1.auto_exclude_warn_keep_ratio` (default `0.10`) sets when it warns.

### Changed

- **Longer sessions can finish.** In the `default` profile, the S2, S4, S6 and
  S8 clocks are 30 to 40 minutes (1 to 15 minutes in 1.6.0), so fewer long
  sessions are cut.
- **A scan can spend more.** The `default` profile allows S2, S4 and S6
  sessions four to seven times more turns and model calls (S2: 20 to 128
  turns), and S8 10 turns instead of 2. S2's limits and clocks also grow with
  the number of files in scope, up to five times. To keep the 1.6.0 spend, copy
  the 1.6.0 limits into `config.local.yaml` and set
  `step2.size_scale.max_factor: 1`.
- **S11 runs no orchestrator model.** The host runs two persona sessions in
  parallel, adds a third only when they disagree, and scores the reports itself.
  `step_validate.effort` is now `null` (1.6.0 profiles set `high`), so personas
  run with no reasoning tier unless you set one.
- **Exploit verification keeps its login alive on long runs.** A credential
  with a known expiry is refreshed early, and `max_reauth` (default 10, was 3)
  counts only re-logins that helped.
- **Exploit-verification verdicts are more careful.** A finding whose every
  request got 401, 403 or 404 is `REQUIRES REVIEW`, not `NOT CONFIRMED`, except
  for missing authentication. Only a blind SSRF callback, or a command-injection
  callback that carries the number its payload computed, counts as proof, and a
  time-based signal must repeat on every send. The judge sees more response
  headers, so more response data reaches the model provider.
- **S10 rejects more unsafe patches.** The post-gate reverts the whole patch for
  an unsafe construct, a redaction marker, a patch over the playbook's
  `max_diff_lines` or `max_files_touched`, a removed security control, or an edit
  to another non-code file. It records the reason in `evidence/triage.json`.
- **S10 and `--top` skip findings the policy never lets S10 fix**, so they no
  longer take a slot.
- **A merge keeps the highest severity** of the findings it joins.
- **SARIF results list every CWE and say how each extra location merged.**
  `taxa` holds one entry per CWE, the main CWE first and then its tags. A
  related location says whether S6 verified it on its own or it merged before
  verification. `properties.aliasFindingIds` also lists the ids of the findings
  that S7 merged into the result.
- **S8 no longer writes its raw chain reply.** The `_s8_raw.txt` and
  `_s8_raw_repaired.txt` debug files in `security-scan/` are gone.

### Deprecated

- **`gc --run` and the SDK's `Handoff.run_id` still work but warn.** Use
  `gc --repo` and `Handoff.repo_id`.

### Fixed

- **`remediate` no longer erases S10 records** of findings it does not re-run
  after a release or model change, so `validate` no longer skips them.
- **S10 applies and records more fixes correctly.** It reads a model's
  `/app.py` as repo-relative, matches policy path rules in a `--repo-file`
  batch, records report-only mode when it refuses fix mode, and stores a fixer
  that leaves no diff as declined.
- **S10 no longer rejects a fix only for reading a secret from the
  environment.** Missing-authentication and hard-coded-secret fixes pass.
- **A finished scan no longer exits 1** when its temporary skills copy cannot be
  deleted.
- **Exploit verification tests routes written with a Postman `:name` path
  variable.** It filled none of them in and sent `:name` literally, so those
  routes answered 404 and their findings went untested. It now uses the
  request's `url.variable`, or `1` when there is no value.
- **`doctor` checks `EV_TARGET_URL`** on every profile that arms exploit
  verification, and no longer blocks on a model the run never calls.
- **Sandbox runs no longer stop at preflight** when `no_proxy` covers the model
  endpoint, and the egress sidecar starts on hosts with a very large open-files
  limit.

### Security

- **S10 fix mode on `via: cli` no longer writes through a symlink out of the
  repository.** A PreToolUse hook refuses each `Edit` or `Write` whose target
  resolves outside the repository, is a symlink or is under `.git`, as
  `via: sdk` and `via: deepagents` already did. S10 checks once that the hook
  blocks before it grants a writer, and a `claude` build without `--settings`
  gets no fix-mode session.
- **A rejected S10 edit is rolled back completely.** Before, it could lose
  uncommitted work or stay on disk. A non-git target too large to snapshot runs
  report-only.
- **S10 fix mode on `via: cli` and `via: deepagents` says it sends the source it
  reads unredacted.** The `via: cli` notice claimed everything was redacted.
- **Credentials stay out of output.** Docker client proxy settings are no longer
  passed into containers under `egress: none`, `mediated` or `scoped`. Sandbox
  messages, `doctor` and `setup` no longer print an endpoint password.
- **A network (UNC) `EV_API_COLLECTION` path is no longer opened**, which
  contacted that host on Windows.
- **Exploit-verification evidence in `report.md` is escaped**, so target text
  cannot render as HTML.
- **Log files and transcripts are owner-only**, log lines strip control
  characters, and prompts treat the scanned repository's text as data.

## [1.6.0] — 2026-11-20

1.6.0 adds an opt-in Docker sandbox (Beta) that runs a whole invocation inside
a container, so the operating system, and not only vvaharness's own checks,
bounds what a scan can read, write and reach ([docs/SBX.md](docs/SBX.md)).

Further S10 hardening on top of 1.5.1. Standalone `remediate` now binds fix
mode to a scan this host actually ran, and the shipped policy's permissive
default is reported explicitly. The post-gate's content scan accepts the
real CWE-78, CWE-95 and CWE-321 fixes without admitting a shell, egress or
secret read. `via: deepagents` no longer corrupts CRLF line endings. S11
no longer drops declined findings, and the remediation report now shows
S10 and S11 token usage.

### Upgrade notes

- **The sandbox needs two locally built images, rebuilt on every upgrade.**
  This applies only to a profile with a `sandbox:` block, such as the new
  `sandbox.yaml`. Build `vvaharness-sandbox:local` from
  `docker/sandbox/Dockerfile` and the egress proxy `vvaharness-egress:local`
  from `docker/sandbox/egress.Dockerfile`; neither is pulled for you. A stale
  image scans with the code it was built from, and `doctor` warns when the
  image's version does not match the installed harness. See
  [Build the images](docs/SBX.md#build-the-images).
- **`sandbox.yaml` reaches its model endpoints and nothing else.** It ships
  `egress: mediated` with no `egress_grants`, so a contained run refuses
  exploit verification and skips a configured report upload with a `WARN`.
  To allow either, copy the profile and set `egress: scoped` with the `ev`
  or `ingest` grant. Like `default.yaml`, it stops after S9, with S10 and
  S11 off. `--remediate` turns on S10 fix mode, which edits the mounted
  repository.

- **Standalone `remediate` fix mode requires a scan this host actually
  ran.** *(breaking)* `vvaharness remediate --repo <path>` (and `-i`) in fix
  mode now refuses unless `findings.json`'s `git_sha` matches the checkout's
  current HEAD *and* the state store holds a matching `repo_identity` record
  for this resolved path — proof this host's own `scan` produced it, not
  merely that a committed file claims to agree with HEAD. A committed
  `findings.json` no longer drives an edit on its own. A symlinked
  `security-scan/` is refused on read. `--mode report-only` and the in-scan
  path are unaffected. Run `vvaharness scan --repo <path>` here first, or
  pass `--mode report-only`.
- **Batch clones accept only `http`, `https` and `ssh` refs.** *(breaking)*
  An `ext::` ref, a `file://…` ref and a local bare `*.git` repository are
  refused. Point `Path` at a working-tree checkout instead. See Security.
- **The code-graph package is now `vvaharness.context_graph_sdk`.**
  *(breaking)* The top-level `context_graph_sdk` package is gone. Code that
  imports `context_graph_sdk` must import `vvaharness.context_graph_sdk`
  instead; a graph enricher can import `GraphEnricher` from `vvaharness.sdk`,
  which 1.5.1 already exported. See Changed.
- **A tracked `.env` or `config.yaml` in the working directory is no longer
  loaded.** If you keep either one committed in the repository you run
  vvaharness from, it is now ignored with a warning: the packaged default
  profile replaces the `config.yaml`, and the `.env` values are not set. Pass
  `--config` to use that config file on purpose, or move the `.env` to
  `~/.env`. See Security.

### Security

**Hardening against hostile scan targets.** A repository under scan can no
longer run its own code as you, have S10 run programs named in its git config,
or turn batch cleanup against files outside the workspace.

- **Code-graph workers no longer search the working directory for
  `vvaharness`.** A worker is a fresh interpreter, so the parent's `sys.path`
  scrub did not reach it. When the caller's working directory was a scan
  target, a top-level `vvaharness/__init__.py` in that target ran as the
  operator before the genuine package could scrub anything.
  Workers now start with `-P`, and working-directory, empty and relative
  `PYTHONPATH` entries are dropped from their environment. Invoking from
  outside the target, as before, and the `sandbox` profile were not affected.
- **Batch cleanup no longer follows symlinks out of the workspace.** The purge that
  empties a clone after a batch scan treated a link as what it points at. With `--group-by-app`, a symlink planted at `<workspace>/<AppId>` made the
  purge delete the files of whatever directory it pointed at. In the non-grouped route, a
  top-level symlink committed to a scanned repository had its target set to mode `0200`.
  The purge now refuses a root that is a link or not a directory, unlinks links inside
  the clone without touching their targets, and on POSIX works through a directory
  descriptor opened without following links, so a link swapped in after the check cannot
  redirect it. `--group-by-app` fails a group whose application directory is a link, and
  a link planted where a repository is staged is replaced instead of reused. Where it
  has to make a read-only entry removable, it adds permission bits instead of setting
  `0200`. A workspace that other users can write to is still not safe to share.
- **S10 no longer runs programs named by the target's own git config.** The
  host-side git that S10 runs on the target (the pre-fix `git status`, the diff
  capture, and rollback of a rejected edit) used to run whatever the target's
  `.git/config`, `.git/hooks` and `.gitattributes` named: `core.fsmonitor`, a
  clean, smudge or process filter, a textconv, a `post-checkout` hook. Only a working tree whose `.git` came from elsewhere carries
  that config; a fresh clone does not. These calls now disable each of them,
  drop ambient `GIT_*` variables (keeping the sandbox image's `GIT_CONFIG_*`
  pins), pass `--no-textconv`, and skip a submodule's worktree. Rollback of a
  tracked file now writes the index's stored bytes instead of running
  `git checkout`, so it applies no smudge or end-of-line conversion; staged
  content is kept, a symlink or submodule entry is left alone. If git cannot
  read the config, S10 does not run git there. The `sandbox` profile was not
  affected.
- **Batch clones accept only `http`, `https` and `ssh` refs.** *(breaking)*
  A manifest ref ending in `.git` no longer counts as a clone URL by itself,
  so `ext::<cmd> x.git` is rejected at parse time. `git clone` also
  runs with `GIT_ALLOW_PROTOCOL=http:https:ssh`, which overrides any host
  `protocol.*` config. A `file://…` ref or a local bare `*.git` repository is
  no longer cloned; point `Path` at a working-tree checkout instead. See
  [Batch input — repos.csv](docs/architecture.md#batch-input--reposcsv).
- **A config file that the enclosing git repository tracks is no longer
  loaded.** A `.env` in the working directory (not `~/.env`) that the
  repository tracks is ignored, and so is a `config.yaml` when the
  repository tracks it or its `config.local.yaml`; the packaged default
  profile applies instead. A warning names the file. If git's index cannot
  be read, the file is ignored too. Pass `--config` to use a config file on
  purpose, or set `VVAHARNESS_ALLOW_CWD_CONFIG=1` in the process environment
  to load both as before.
- The shipped `remediation_policy.yaml` ships `default_action: allow` with
  empty `deny` and `deny_paths` — every CWE and path is patch-eligible
  except `forbid_patch_paths` (CI/VCS/build files). With
  `step_remediate.enforce_policy: true` (the default), every S10 run — a
  scan and standalone `remediate`/`-i` alike — now prints an explicit
  `⚠ effective policy is PERMISSIVE` line alongside "policy gate ENABLED"
  so this is never mistaken for a CWE- or path-restrictive policy. Add
  entries to `deny`/`deny_paths`, or point `step_remediate.policy_file` at
  your own, to restrict it.
- **The S10 post-gate accepts the CWE-78 argv fix, and only that fix.**
  The post-gate's content scan is the only check on what a prompt-injected
  S10 fixer writes. 1.5.1 rejected every `subprocess` call, including the
  correct fix for a command-injection finding,
  `subprocess.run(["cmd", "--", arg], shell=False)`. An argv
  call is now exempt from the `code_execution` rule only if every
  `subprocess` call on the line meets all of these:
  - `argv[0]` is a plain string literal that names no shell, interpreter,
    exec wrapper, argument-driven executor, package runner or network
    client: `sh`, `bash`, `python*`, `sed`, `env`, `sudo`, `nice`,
    `setsid`, `stdbuf`, `timeout`, `chroot`, `find`, `tar`, `zip`,
    `sqlite3`, `make`, `pip*`, `uv`/`uvx`, `npm`/`npx`, `cargo`, `go`,
    `docker`, `openssl`, `curl`, `wget`, `nc`, `ssh`, .... DNS lookup tools
    (`dig`, `nslookup`, `host`) are deliberately exempt from this, including
    with a dynamic, caller-supplied hostname: the canonical fix for a
    vulnerable DNS lookup is itself a DNS lookup of a caller-supplied name
    (the shipped playbook's `["nslookup", "--", address]`), so banning that
    data path would also ban its own replacement. Exfiltration via a DNS
    query name is an accepted residual risk of that trade-off, pinned by
    `test_dns_lookup_tools_are_accepted_by_design`.
  - No later literal element names one of those programs either, even
    inside `exec=sh` or `core.sshCommand=sh -c id`, and none is an exec
    option such as `-exec`, `--checkpoint-action`, `--to-command`,
    `--upload-pack` or `core.*command`. This catches a wrapper missing
    from the list by the program it runs, such as `ionice bash -c`.
  - `git` names a literal subcommand that does not reach the network,
    change config or run a command: no `push`, `fetch`, `clone`, `config`,
    `rebase`, `bisect`, `submodule`, .... It takes no `-c`, `-C`,
    `--exec-path`, `--git-dir` or `--work-tree`, and no `--output`,
    `--ext-diff` or `--textconv`.
  - `shell` is absent or the literal `False`.
  - Only known-benign keywords are passed: no `executable=`, no
    `preexec_fn=`, no `env=`, no extra positionals, no `**`.
  - No argument names a secret path.
  - The call closes within the same block of added lines. A call written
    one argument per line is judged on its whole span, comments ignored, so
    a `shell=True` on any of its lines still rejects it.

  The same conditions apply to the `subprocess` functions reached through
  an alias (`sp.run`) or a `from subprocess import`. An added `import
  subprocess as ...`, a `from subprocess import` of anything but its
  exceptions and constants, a `from os import` of an exec or spawn
  function, and any use of `ctypes` are rejected. An added `shell=True`
  line is rejected on its own, even inside an existing call. The scan now
  also rejects `subprocess.getoutput`/
  `getstatusoutput`, `asyncio.create_subprocess_shell`/`_exec`,
  `os.exec*`/`os.spawn*`/`posix_spawn`, and secret paths reached through
  `expanduser`/`Path.home()`. Its reverse-shell rule now matches a quoted
  `"/bin/sh"`. Its environment-secret rule now catches `_os.environ`,
  `environ.get` and `getenv` as well as `os.environ`.

### Added

- **Opt-in Docker sandbox (Beta).** A profile with a `sandbox:` block runs `scan`,
  `remediate`, `validate` (and its `s11` alias) and `ev-replay` inside a Docker
  container that sees only the directories the run needs, with a read-only
  root filesystem, no Linux capabilities, and your uid and gid. `doctor`,
  `setup`, `estimate` and `gc` stay on the host. A profile that asks for
  containment never falls back to an uncontained run: when the container
  cannot start, the command prints one `ERROR:` line and exits `2`. It runs
  on Linux and macOS, and on Windows inside WSL2. See
  [docs/SBX.md](docs/SBX.md).
  - New `vvaharness/config/profiles/sandbox.yaml` profile, the
    `docker/sandbox/Dockerfile` and `docker/sandbox/egress.Dockerfile` images,
    and a `[sandbox]` extra for the Docker client library
    (`uv sync --extra sandbox` or `pip install '.[sandbox]'`).
  - `--no-sandbox` runs one `scan`, `remediate`, `validate` or `ev-replay` on
    the host.
  - `sandbox.fs` (`read-only` or `workspace-write`) decides whether the
    repository mount is writable.
  - `sandbox.egress` decides the network: `mediated` (loopback only, with
    model calls through a proxy sidecar allowlisted to the profile's model
    endpoints), `scoped` (`mediated` plus the destinations named in
    `sandbox.egress_grants`: `ingest`, `ev`, `semgrep`), `open` (Docker's
    default bridge, unrestricted, with a `WARN` on every run) or `none`.
  - Exploit verification runs contained under `scoped` with the `ev` grant,
    and still sends only to this machine's loopback.
  - The Semgrep plugin runs contained in an image built with
    `--build-arg INSTALL_SEMGREP=1`; registry rulesets need the `semgrep`
    grant.
  - A contained run writes its reports under
    `$VVAHARNESS_STATE_DIR/contained/<run_id>/artifacts/<run_id>/<instance_id>/`
    instead of `<repo>/security-scan/`. Run `--resume`, `remediate`,
    `validate` and `ev-replay` with the same profile.
  - `doctor` reports sandbox readiness for a profile with a `sandbox:` block.
  - Not on native Windows; use WSL2. `--repo-file` batch mode is refused;
    run one contained `--repo` scan per repository.
- **`scan --semgrep-report <file>`** verifies, dedupes and reports the findings
  in an existing Semgrep report (mode B) from the command line, with no S2–S4
  discovery spend. It is a fresh scan, so it refuses `--resume`. It also works
  in a contained run, where the report is mounted read-only and the image needs
  no `semgrep`. `ScanOptions(semgrep_report=...)` passes the same flag from
  Python. See
  [Verify findings you already have](docs/integrations.md#verify-findings-you-already-have-mode-b).
- **`setup --install-agents` installs a skill for IBM Bob.** When the `bob` CLI
  is on `PATH`, it writes `~/.bob/skills/vvaharness/SKILL.md`, the packaged
  operating rules, so Bob picks up vvaharness without extra setup. An existing
  file is left as-is.

### Changed

- The shipped profiles now default to `claude-opus-5-5` and
  `claude-sonnet-5-5` (were `claude-opus-4-7`, `claude-opus-4-8` and
  `claude-sonnet-4-6`). The S11 orchestrator stays on `claude-opus-5`, and
  `full`'s exploit-verification judge on `gpt-5.6-sol`. S2
  `max_model_calls` went from 4 to 12 in every shipped profile, so S2 can
  make up to three times as many model calls. `vvaharness estimate` measures
  scope size only and reflects neither change.
- The scan scope now follows git: in a git repository it holds only files git
  tracks or would add, so nested `.gitignore` files, `.git/info/exclude` and
  global excludes apply, and a git-ignored file (a local `.env`, generated
  output) is no longer scanned. A folder holding several
  repositories gets each repository's own rules. Where git is missing or
  cannot list a repository, that repository is walked from disk as before,
  with a notice.
- The code graph indexes exactly the scan's scope: the files S0's walk keeps,
  with every `step1` exclusion and git ignore rule, instead of its own walk. Graph
  tools no longer return files the scan excludes, and generated code and test
  files no longer enter the graph.
- A `build/` folder is excluded only when a build file sits beside it
  (`build.gradle`, `CMakeLists.txt`, `setup.py`, `pyproject.toml`,
  `package.json`, `pubspec.yaml`), as `target/` already was. Committed build
  and deployment tooling in a folder named `build` is now scanned.
- The built-in scope exclusions now cover every supported language alike:
  co-located test files for Kotlin, Scala, Ruby, PHP, Swift, Dart, C/C++ and
  Solidity (as for Python, Go, JS/TS, Java and C# before), generated code
  (protobuf stubs, `*.Designer.cs`, `*.g.cs`, `*.generated.*`), Storybook
  stories, test snapshots, translations, tool caches (`.gradle`,
  `.dart_tool`, `.build`, `.tox`, ...), `third_party/` copies and more binary
  formats (`.nupkg`, `.pdb`, `.wasm`, `.whl`, mobile packages). `bin/`,
  `obj/`, `out/`, `Pods/`, `artifacts/` and `cache/` are excluded only beside
  their ecosystem's build file.
- On `via: deepagents`, S10's `Edit`/`Write` tools on a CRLF source file no
  longer rewrite the whole file as LF. `FilesystemBackend` reads with
  universal newlines and writes back untranslated, so a one-line fix used to
  flip every line ending, burying the real change in diff noise and mixing
  CRLF and LF in the repository. A file that was uniformly CRLF before the
  write has its line endings restored after; an LF-only or already-mixed
  file is unaffected.
- *(breaking)* The code-graph engine now lives in the `vvaharness` package as
  `vvaharness.context_graph_sdk`, not as a separate top-level `context_graph_sdk`
  package. Graph enrichers that import `context_graph_sdk.plugins.GraphEnricher`
  must import it from `vvaharness.sdk` (or `vvaharness.context_graph_sdk.plugins`).
  `vvaharness doctor` no longer reports `dep: context-graph-sdk`: a separate
  install can no longer shadow the engine. Graph nodes now record the
  vvaharness version as `analysisVersion` instead of `0`.

### Fixed

- A fix that rewrites the reported sink in place now passes the S10
  post-gate. Examples: an `eval` constrained to an AST-checked expression,
  or a hard-coded secret moved to
  `os.environ["FLASK_SECRET_KEY"]` (CWE-321/798). The gate now receives the
  finding's file and lines. Inside the hunk that overlaps them, an added
  match is netted one for one against a removed line that hits the same
  rule. An environment-secret read also nets against a removed assignment
  to the same name. Nothing is netted outside the finding's hunk, and
  `subprocess` calls and `shell=True` are never netted, so rewriting a sink
  into a shell is still rejected.
- The S10 post-gate accepts the CWE-78 argv fix written one argument per
  line (`completed = subprocess.run(` / `["nslookup", "--", address],` /
  `shell=False,` / `)`), the shape the fixer usually writes, under the same
  conditions as the single-line form (see Security).
- S10's CWE-78 Python strategy now tells the fixer to write the argv list
  inline at the sink, with a literal program name. It also says to replace
  a call to a wrapper such as `run(cmd)` at the sink, instead of rewriting
  the wrapper to `subprocess.run(args)`. The post-gate cannot see what a
  variable argv runs, so it reverted that shape, and the shape is common
  when the vulnerable code already has such a helper. A new test checks that
  every playbook fix pattern passes the post-gate.
- On `via: deepagents`, a model whose outcome tool cannot be forced — it
  rejects a forced `tool_choice` with a 400 on some gateways — is now
  re-asked up to twice, not once, when it ends its outcome-only turn on
  prose. The final re-ask says it is the last chance. This covers S10
  remediation and S11 validation verdicts as well as the detection stages.
  Every regular tool is withdrawn on each re-ask, so a model that keeps
  declining still ends the session instead of looping. A session that uses
  up every re-ask bumps the new `deepagents_verdict_declined_after_reasks`
  counter in the run manifest.
- S10 remediation attempts and S11 validation verdicts now report
  `prompt_tokens`/`completion_tokens`/`total_tokens` in their `Provenance`
  record, matching the fields S0–S8's `ScanMetrics` already had. `None`
  when the backend reported no usage; a real `0` only when that is known
  (e.g. a policy-denied S10 attempt). The remediation report's
  `## Remediation Summary` shows them too: one S10 and one S11
  prompt / completion / total line, summed over each finding's latest
  attempt. A line reads `unavailable` when no attempt reported usage, and
  `not run` when the stage never ran. A partial sum says how many findings
  reported no usage. S11 refreshes the summary after writing its verdicts,
  so a standalone `validate` updates it. SARIF and `findings.json` carry no
  S10/S11 tokens, as they carry none for S0–S8.
- S11 no longer silently drops a declined (`no_action`/`NOT_APPLICABLE`)
  finding. Selection previously admitted it for review while execution's
  evidence gate unconditionally required a touched file — which a
  no-change claim never has — so the case vanished from the attempted-work
  count with no verdict ever written. It now gets an explicit, persisted
  `INCONCLUSIVE` verdict instead, with no model call. `already_resolved`
  findings are excluded from S11 entirely: S10 already counts them as
  done, and no S11 verdict maps back to that state, so reviewing one would
  have silently un-completed it and cost tokens re-remediating it on the
  next scan.
- The remediation report records why S11 skips an `already_resolved`
  finding. Its `### Remediation` block and SARIF `remediationReason` now
  state that S10 closed it with no patch and that S11 does not review it.
  They used to claim a fix was "written as a unified diff; awaiting
  validation", and the reason reached only stderr.
- A scan of a very large repository no longer fails while it builds or reads
  its code graph. A monorepo with millions of graph edges now reaches S1
  instead of running out of JVM heap at publication.
  - The graph is published in bulk, in bounded memory.
  - The 500,000-edge resolution limit is gone.
  - Derivation no longer counts against the 300-second plugin deadline, which
    a post-derivation enricher such as Semgrep's used to exceed on a large
    graph.
  - S1's graph queries run under a 5 GiB memory ceiling instead of 1 GiB, and
    S1's module map reads every community/file pair instead of stopping at
    1,000 rows.
- A code-graph query no longer times out because the query worker was slow to
  start. The worker starts its JVM under a separate startup budget (60 s), so
  a query's deadline covers the request, not startup; a startup that fails or
  runs over is reported as a worker startup error. The engine's default query
  timeout is 5 s again; a scan keeps its own 30 s limit.
- Exploit verification now refreshes a login token that expires mid-run. A
  request rejected for an expired credential is retried without using a
  request-budget slot, and counted as two requests.
- `max_reauth: 0` and `auth_expiry_skew_s: 0` are now honoured. A zero or
  negative value for an exploit-verification limit that needs a positive
  number is refused at startup.

## [1.5.1] — 2026-10-22

This release hardens S10 fix mode and S11 validation against a hostile
target. It also adds a wall clock to S11 sessions, makes `--resume` rerun a
failed S4, and fixes two `via: deepagents` failures.

### Upgrade notes

Read these before you upgrade. Items marked *(breaking)* can change a working
setup. SARIF, `findings.json` (`schema_version` `"1.0"`) and the dependency
pins do not change.

- **S11 validates only cases that S10 recorded on this machine.**
  *(breaking)* A case qualifies only when the state store
  (`$VVAHARNESS_STATE_DIR`, default `~/.vvaharness/state`) holds its S10
  record for the same checkout path. A committed case file no longer
  qualifies on its own. S11 skips other cases, and exits `1` when none
  qualifies or `--finding` names a skipped case. A scan without `--resume`
  (or a resume after `HEAD` moved), `vvaharness gc` and a standalone
  `remediate` can remove records, and cases that 1.5.0 `remediate -i` or the
  Python `remediate()` made have none. Run `validate` before you rescan or
  rerun `remediate`. For a case without a record, run `remediate` again on
  this machine.
- **`validate` and in-scan S11 stage outside the repository.** *(breaking)*
  The default workspace is a temporary `vvah-validate-*` directory under the
  OS temp directory (`TMPDIR`). On `cli` and `sdk` this keeps the session
  from loading the target's own `CLAUDE.md`. S11 refuses a workspace inside
  `--repo` and exits `1` before it calls a model. Keep `TMPDIR` outside the
  repository, or pass a `--workspace` outside it.
- **Symlinked case directories are refused.** *(breaking)* In 1.5.0 this
  check covered `security-scan/` only. A symlinked `security-remediation/`
  disables S10 in a scan and makes `remediate` and `validate` exit `1`. A
  symlinked per-finding directory ends a scan or `remediate` with
  `UnsafeArtifactDir` and exit `1` (`remediate -i` fails only that finding),
  and S11 skips the case. Replace the links with real directories.
- **S11 sessions stop after one hour.** The new `step_validate.timeout`
  (default 3600 seconds) applies on every route. A session that runs out
  raises `VVAH-E008`, its case is reported `INCONCLUSIVE`, and the run exits
  `1`.
- **`step_validate.allowed_tools` narrows persona tools instead of replacing
  them.** On `cli` and `sdk`, every persona keeps its five fact tools, and a
  listed tool that a persona does not declare is ignored. The shipped
  profiles now list `Glob`.
- **`--resume` reruns more work.** It reruns S4 to S8 when an S4 unit ended
  `error`, `halted`, `failed` or `uninvestigated`. It does not reuse S10 or
  S11 results from 1.5.0.

### Security

- With `step_remediate.enforce_policy: true` (the default), S10 reverts each
  file where a patch adds an authentication bypass, disabled TLS
  verification, dynamic code execution, network egress, a credential read or
  a reverse shell to a Python, Java, Kotlin, Scala, Groovy, JavaScript,
  TypeScript, C#, Go, Ruby, PHP, C, C++ or Rust file, or to a shell or
  PowerShell script, and marks the finding `Not Fixed`. Other files in that
  patch stay edited. The check covers the changes `git status` reports and
  the files the fixer names, so commit your own changes, or stash them with
  `git stash --include-untracked`, before S10 runs. The Python `remediate()`
  does not run it.
- S10 runs report-only when a symlink in the target resolves outside it,
  dangles or loops.
- S10 refuses writes into `.git` on every route, in any letter case. On
  `cli` this needs a `claude` build that supports `--disallowedTools`; an
  older build only warns.
- The S10 post-gate no longer deletes or rewrites files in `.git`. After a
  fix session crashes or times out, it no longer reverts CI and other
  protected files that the session did not change.
- The S10 fix session on `via: sdk` loads only user-level settings and
  starts no MCP server from the target, as on `via: cli`.
- The S11 staged copy leaves out agent instruction files at any depth
  (`CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`),
  `.mcp.json`, and symlinks that dangle or leave the repository.

### Added

- An S11 backstop clock stops a session 40 seconds after
  `step_validate.timeout` when its route did not. While a session runs,
  an `[s11] heartbeat:` line reports elapsed time and tool-call counts
  every 60 seconds.
- `step_remediate.max_model_calls` (default 20),
  `step_validate.max_model_calls` (default 60, per persona) and
  `step_validate.orchestrator_max_model_calls` (default 40) cap the model
  calls of a `via: deepagents` S10 or S11 session; the S10 cap also covers
  the `fixer` subagent. The last permitted call must hand in the verdict or
  report; `0` turns a cap off. They do not apply on `via: sdk` or
  `via: cli`.
- Run manifest fields `effective_scan_controls.step_validate.timeout` and
  `counters.deepagents_tool_state_captured`.

### Changed

- On Chat Completions, `via: deepagents` sends back the extra fields an
  endpoint adds to a tool call, so models that keep their per-call tool
  state there no longer fail with `VVAH-E006`. Run
  `vvaharness doctor --config <profile>` and try one S10 and one S11 case
  before you rely on such a model.
- S10 and S11 on `via: deepagents` with an OpenAI-compatible model, and an
  S11 role on `via: openai`, no longer fail after the first finding or case
  with `RuntimeError: Event loop is closed`.
- The `VVAH-E006` message points to `vvaharness doctor --config <profile>`
  and the errors guide.
- S10 and S11 on `via: deepagents` with an Anthropic model no longer loop
  until the LangGraph recursion limit. The model now picks its own tool
  calls and is made to hand in its verdict or report only on the call that
  ends the session, so the shipped `claude-opus-4-8` remediate and persona
  sessions converge.
- An S10 session on `via: deepagents`, or an S11 session on any route, that
  repeats one identical tool call 20 times in a row stops with `VVAH-E009`
  instead of running until the stage timeout.
- A model that rejects a forced tool choice, such as `claude-opus-5-5`,
  gets its submit instruction in the prompt instead of failing, including
  when it is an S11 persona model.
- S11 on `via: cli` and `via: sdk` waits for all three personas and uses
  every report they hand in, so a correct fix gets a verdict instead of
  `INCONCLUSIVE`. An `[s11] no report from` line names a persona that hands
  in none.

## [1.5.0] — 2026-10-09

This release rebuilds detection around a **code graph**. The graph replaces the
legacy call graph. S1, S3 and S5 no longer call a model, and S8 ranking is
deterministic. S2, S4 and S6 stay agentic and query the graph through read-only
tools. A **plugin SDK** opens the same graph to outside graph enrichers and agent
tools, with Semgrep as the reference integration. SARIF is now built from the
typed report, and `findings.json` is a versioned contract.

### Upgrade notes

Read these before you upgrade. Items marked *(breaking)* can change a working
setup.

- **Supported platforms are fewer.** *(breaking)* The graph backend ships wheels
  only for macOS arm64, Linux x86_64 and aarch64 (glibc 2.34 or newer) and
  Windows amd64. Intel macOS and older Linux distributions cannot install
  1.5.0. See [Install and readiness](docs/USER_GUIDE.md#install-and-readiness).
- **Reinstall into a fresh environment.** *(breaking)* `anthropic` moves to
  `>=1.11,<2`. New dependencies include `arcadedb-embedded`, `typer`,
  `structlog` and `rich`, and the tree-sitter grammars are pinned exactly.
  Python stays at 3.11 or newer.
- **Start new scans fresh.** A 1.4.x checkpoint fails the new typed schema. The
  stage discards it with a `schema mismatch` warning and runs again, so
  `--resume` does not carry 1.4.x work forward. Run
  `vvaharness gc --run <repo-path>` to clear old state.
- **A code-graph build failure aborts the scan.** *(breaking)* The failure is
  logged and the command exits with code `1`; it does not continue to produce a
  degraded report without the graph. S2, S4 and S6 ground their verdicts in it.
  This occurs before detection-stage model work, although the optional S1
  auto-exclusion survey may already have run and spent tokens because it
  precedes graph construction.
- **`findings.json` and SARIF consumers** *(breaking)*:
  - `Finding.confidence`, `Finding.votes` and `Finding.verifier_reasoning` are
    removed. The SARIF result properties `confidence` and `votes` are removed.
    `Finding` gains `origin`, `channel`, `control_absence`, `is_repeat_clone`,
    `pre_anchor_line` and `severity_prose_mismatch`.
  - SARIF run properties replace `scanDegraded` and `unrankedFallback` with
    `enrichmentUnavailable`, `deepdiveSkipped`, `hollow`, `coverageDegraded`,
    `coverageDegradedReasons` and the `threats*` counts. The health block is
    present on every run.
  - S10/S11 data moved from top-level result keys into `result.properties`
    (`remediation`, `remediationAliases`, `validation`, `validationAliases`).
  - `ruleId` now derives from the normalised CWE label, else the vulnerability
    class. A finding can get a new `ruleId`, so reset any baseline keyed on it.
  - Duplicate results at one site collapse into one result. The collapsed ids
    go to `properties.aliasFindingIds`, so the result count can be lower than
    the finding count.
  - `&`, `<` and `>` in model-written text are entity-escaped in the Markdown
    report and in SARIF messages.
  - `cwe` is stored normalised, and `cvss_score`/`cvss_rating` are recomputed
    from the vector. Values can differ from 1.4.x.
  - The CWE taxonomy GUID is now a valid UUID
    (`ec480a2c-8267-5d90-affc-401687cd64b0`).
- **Config keys removed.** Config is not strict, so a copy that still sets these
  keys loads, and the keys do nothing:
  - `step0`: `enabled`, `sources_yaml`, `sinks_yaml`, `call_graph_max_targets`
    and the `callgraph` block. Source and sink packs set through
    `VVA_STEP0_SOURCES_YAML` / `VVA_STEP0_SINKS_YAML` are ignored.
  - `step1`: `mode`, `call_graph`, `call_graph_validate`,
    `call_graph_supplement`, `call_graph_rounds`, `call_graph_max_targets`,
    `max_turns`, `max_budget_usd`.
  - `step2`: `enabled`, `agentic`, `max_function_sites`, `max_notes_chars`.
    S2 always runs.
  - `step3`: every key. S3 has no live keys.
  - `step4`: `runs`, `vote_threshold`, `specialist_runs`, `taint_runs`,
    `taint_model`, `taint_prompt_mode`, `taint_chunk_slice`,
    `neighbor_context_lines`, `neighbor_context_max`,
    `frontier_max_funcs_per_file`, `timeout`.
  - `step5_prefilter`: `min_pre_confidence`, `require_evidence`,
    `ast_backfill_evidence`, `pre_verify_semantic`, `pre_verify_threshold`.
  - `rules`: `kb_overlays`.
- **Timeouts.** A flat per-stage `timeout` no longer bounds S4. Use the stage
  `deadline`, `replay_timeout` and `resume_timeout` keys. Timeouts now scale
  with reasoning effort, so a value you raised by hand for `xhigh` or `max` is
  scaled again. Check such overrides before you upgrade.
- **`--config` inside the target is refused.** *(breaking)* An explicit
  `--config` under `--repo` exits 2 with `ConfigPolicyError` on `scan`,
  `estimate`, `remediate`, `ev-replay` and `validate`. An auto-detected
  `./config.yaml` there still falls back with a warning.
  `VVAHARNESS_ALLOW_CWD_CONFIG=1` overrides the check.
- **A bad config path exits 2.** *(breaking)* A missing, unreadable, non-UTF-8
  or non-YAML config raises `ConfigPathError` and names the file.
- **S4 on plain `via: cli` is read-only by default.** *(breaking)* It runs
  under `--tools Read,Glob,Grep`, which needs a `claude` CLI that supports
  `--tools`. For a shell, list `Bash` in
  `step4.allowed_tools` and set `step4.bash: true`.
- **More duplicates by default.** `step7_dedup.semantic` is `false` in every
  shipped profile.
- **Remediation policy keys.** The shipped profiles now set `policy_file` and
  `playbook_file` under `step_remediate`, where the policy gate reads them.
  The old `inject.policy_file` and `inject.playbook_file` were never read.

### Security

- Remediation write confinement on `via: sdk`, and the read jail of the
  `cli.mcp_tools` detection bridge, now run as `PreToolUse` hooks on every tool
  call. In 1.4.x an SDK allow rule could skip both gates, so a fix-mode session
  could write outside the target repository.
- The `cli.mcp_tools` read jail confines file, glob and `Grep` `glob` arguments
  to the repository root, and excludes `.git`, `.hg`, `.svn`, `checkpoints` and
  `security-scan` with a case-insensitive check.
- An in-root symlink can no longer bypass the scope exclusions. The repository
  walk checks each link's target, and Glob and Grep check the resolved path.
- A symlinked state directory or database is refused. The database is created
  with `O_EXCL|O_NOFOLLOW`.
- Redaction covers nested tool results and every log field type (`Path`,
  list, tuple, set, exception), and every console line.
- Markdown report hardening: model prose is entity-escaped, fences are tracked
  by marker type, and setext heading forgery is neutralised.
- A symlinked or escaping `security-scan/` or `security-remediation/` output
  directory now fails with `UnsafeArtifactDir`.
- A corrupt `findings.json` now stops remediation, instead of a fallback that
  could remediate a different finding set.

### Added

- **Code graph** (vendored `context-graph-sdk`, embedded ArcadeDB). One graph
  per scan, built before S1.
- **Graph tools** for S2, S4 and S6: `GraphContext`, `GraphNeighbors`,
  `GraphImpact`, `GraphImporters`, `GraphCommunityOf` and
  `GraphSinksInCommunity`, each with node, edge and path caps.
- **17 detection skills** (`vvaharness/skills`), injected into each scan. The S4
  prompt points the model to the skill for the weakness family.
- **Plugin SDK** (`vvaharness/sdk`): contribute graph enrichers and agent tools
  through the `VvahPlugin` protocol. Only built-in plugins load; config cannot
  name an import path. Programmatic scans use `ScanOptions` and `scan`, and
  `inject_findings` verifies a report you already have. See
  [Integrations](docs/integrations.md) and the
  [SDK guide](vvaharness/sdk/README.md).
- **Semgrep integration**: a reference plugin with four graph tools, and a
  `semgrep` profile.
- **S5 deterministic detectors** (`step5_detectors`), which add findings with
  no model call.
- **Per-stage reasoning effort**, and timeouts that scale with the effort tier.
- **Native Responses transport** on the `openai` route for tool-carrying calls.
- **`VVAH-E007`** (S4 model-call budget exhausted) and **`VVAH-E008`** (call
  timed out).
- **`schema_version`** in `findings.json` (currently `"1.0"`).
- `pip install .` and `pipx install .` work without `uv`.
- `VVAHARNESS_NO_BANNER` hides the start banner, and
  `VVAHARNESS_TRANSCRIPT_DIR` turns on session transcripts and sets where they
  are written. When it is unset, no transcripts are written.

### Changed

- **S0** is a deterministic text matcher. Every shipped profile runs it in
  `step0.callgraph_detection: rules` mode, and none sets
  `models.graph_annotate`.
- **S1** makes no model call. It merges the S0 seed, CVEs and controls, and
  derives modules, notes and language from the graph. S1 auto-exclude still
  uses a model, and deterministic vetoes now check its proposal.
- **S2** is always agentic, with graph tools, an evidence gate and a tool-call
  budget.
- **S3** makes no model call. It mints one investigation unit per S2 threat.
- **S4** runs one session per unit batch. Voting is removed.
- **S5** is a deterministic enricher, not a confidence gate.
- **S6** verifies findings in batches.
- **S7** dedup is a typed pass after verification.
- **S8** ranking is deterministic. A model failure still ships the ranked
  report.
- **S9** builds SARIF from the typed report instead of re-parsing Markdown.
- **Remediation and validation** read `findings.json`.
- **Logging** sends warnings and above to stderr by default. `--log-file`
  writes structured lines and still shows warnings on stderr.

### Removed

- Voting (`step4.runs`, `vote_threshold`, `specialist_runs`, `taint_runs`).
- The Markdown re-parse SARIF producer (`md_to_sarif`, `generate_sarif`).
- The in-house call-graph engine.
- The taint rule-pack builder (`vvaharness/rules/build_kb.py`) and its README.
- `Glob` from the `allowed_tools` lists in every shipped profile (S1, S2, S6,
  S10, S11). The registered code defaults still include it.
- `scripts/backfill_cwe.py`. `scripts/inspect_chunks.py` is now
  `scripts/inspect_units.py`.

### Details by area

The entries below give the per-change record behind the summary.

#### Scope, code graph and S0–S3

- **Changed:** S0 and S9 report no model in run telemetry and checkpoint
  provenance. S0 calls no model, so keep `step0.callgraph_detection: rules`, as
  every shipped profile does.
- **Changed:** S1 auto-exclude has five containment vetoes. The fifth,
  `step1.auto_exclude_protect_client_sinks` (default `true`), keeps a
  first-party JavaScript or TypeScript file with a DOM sink in scope. Vendored
  and build-output copies are exempt. Counters:
  `s1_autoexclude_client_sink_veto`,
  `s1_autoexclude_client_sink_files_protected`,
  `s1_autoexclude_client_sink_veto_vendor_exempt`.
- **Fixed:** a directory named `target/` is excluded only when it is build
  output, that is, when `pom.xml`, `build.gradle`, `build.gradle.kts`,
  `Cargo.toml`, `build.sbt` or `project.clj` sits next to it. The same check
  applies to the scope walk, the validation scope and the manifest walk.
- **Fixed:** model-written file paths resolve against the repository inventory
  through one helper (`scope.resolve_inventory_path`) before every inventory
  gate. A virtual-root, `./`, backslash, absolute or repo-name-prefixed spelling
  of a real in-scope file is kept. Bare basenames, invented paths and
  out-of-repo paths still fail closed. S2 prints how many paths resolved and
  counts rejections in `s2_surface_files_dropped`. S2 and S4 checkpoints from
  earlier builds are not repaired by `--resume`; run the scan again.
- **Changed:** `Threat.surface_files` accepts a null or bare-string value, like
  its sibling fields.
- **Added:** S2's deepagents evidence gate also requires a tool call other than
  `write_todos` or the submit itself, when the surface evidence names a file.
  It holds a premature threat model up to `step2.require_graph_rejections`
  (`2`) times before it relents.
- **Changed:** S2's retry on an empty threat model is a one-shot re-ask with no
  tools, built from the structural snapshot. The retry prompt states that the
  previous attempt read no file.
- **Changed:** baseline matching stems suffixed terms and reads a declared
  alias. A related category counts only after it is itself disposed, and at
  least one matched term must come from the category's own text. The
  undisposed line is the coded diagnostic `S2_BASELINE_UNDISPOSED`.
- **Fixed:** `s2_evidence_gate_rejected` and
  `s2_evidence_gate_rejected_relented` are registered in `ScanMetrics` and
  reach `findings.json`.
- **Fixed:** S2's agentic prompt names only tools the configuration grants.
- **Added:** threat coverage is shown per threat in every artifact. It derives
  from the executed manifest (`TaskManifest.threats_without_unit_for`). It
  reaches SARIF as `threatsTotal` and `threatsWithoutUnit` (`[]` on full
  coverage, `null` on a report resumed from an older checkpoint), the Ranked
  threats table as an `Investigation unit` column, and Pipeline Diagnostics. S3
  prints its coverage summary even at zero units.
- **Changed:** the code-graph handle closes on every exit from the scan,
  including when a stage raises.

#### S4 deep dive

- **Changed:** S4 investigates units in batches (`step4.batch_size`). When a
  batch member is lost to an error, an omission or an unparsable entry, that
  member is resubmitted alone, once (`step4.split_retry`, default `true`).
  Counters: `s4_batch_member_resubmitted`, `s4_batch_member_recovered`.
- **Changed:** batch members get the same `line_bucket` dedup and
  `max_findings_per_run` cap as a single unit.
- **Changed:** S4 no longer collapses findings across units. S5 does that
  collapse right after S4, and records every drop as a `DroppedFinding`
  (`reason="DUPLICATE"`). `step4.line_bucket` still governs the merge inside
  one unit.
- **Changed:** `step4.allowed_tools` (default `[Read, Glob, Grep]`) reaches
  every deep-dive session. The plain `via: cli` leg runs under the read-only
  `--tools Read,Glob,Grep` jail, like S2 and S6, on a `claude` CLI that
  supports `--tools`. An S4 that needs a shell must
  list `Bash` and set `step4.bash: true`.
- **Changed:** S4 rebuilds its tool middleware for each dispatch attempt, so a
  retry starts with a fresh tool budget and evidence gate.
- **Changed:** S6's verify prompt shows each finding's `preconditions`.
- **Added:** `s4_finding_extra_cwes_capped` counts the extra CWE ids that
  `step4.max_extra_cwes` (`2`) cuts.
- **Added:** `VVAH-E007` when a unit exhausts `step4.max_model_calls` and the
  forced final turn still does not end on the outcome tool. Non-halt; the exit
  code does not change. See
  [`docs/errors.md`](docs/errors.md#vvah-e007-model-call-budget-exhausted).
- **Added:** `s4_cwe_guidance_unknown_ids` records CWE ids that `CweGuidance`
  does not know.
- **Changed:** shipped S4 and S6 values. `default.yaml` and `semgrep.yaml`:
  `step4.batch_size: 4`, `deadline: 600`, `replay_timeout: 90`,
  `resume_timeout: 90`, `cwe_tool_budget: 8`, `graph_tool_budget: 16`,
  `max_model_calls: 8`, `max_turns: 15`; `step6_verify.batch_size: 4`,
  `batch_deadline: 530`, `max_model_calls: 12`, `graph_tool_budget: 20`,
  `resume_timeout: 90`. `full.yaml`: `step4.batch_size: 2`, `deadline: 500`,
  `graph_tool_budget: 20`, `max_turns: 20`; `step6_verify.batch_size: 8`,
  `batch_deadline: 420`, `graph_tool_budget: 20`. The registered
  `step4.parallel` default is `12`.
- **Changed:** `sdk.yaml` sets `step2.max_turns` and `step4.max_turns` to `60`.
  On `via: sdk`, `max_turns` is a hard per-session cap. Preflight warns about
  any stage whose `max_turns` hard-caps its route with a value tuned for
  deepagents.
- **Changed:** `semgrep.yaml` matches `default.yaml` in every value except the
  plugin block.

#### S5 enrich, S6 verify and S7 dedup

- **Changed:** S5 fills each finding's coordinates, snippet, `source_ref` and
  `sink_ref`. It can re-anchor a header-anchored finding onto its sink call
  (`step5_prefilter.sink_reanchor`, `sink_reanchor_max_move_lines`). It drops
  rows whose coordinates do not exist, collapses trivial duplicates within
  `line_tolerance`, and appends `step5_detectors` rows. The `[s5-enrich]` line
  shows `+N detector`.
- **Added:** the `detector-form-get-password` detector ships
  disabled.
- **Changed:** S6 verifies up to `step6_verify.batch_size` findings in one
  session, sorted by file. The registered default is `12`; the shipped
  profiles set their own values (see the S4 entry above). Each reply is a typed
  `VerificationOutcome` that can correct the CWE or line, confirm repeat sites,
  and report new weaknesses. `step6_verify.graph_tools` is on in `default`,
  `full`, `taint` and `semgrep`, and off in `sdk`.
- **Changed:** S6 applies `graph_tool_budget` and `evidence_gate_refusals` per
  finding in the batch.
- **Changed:** a multi-finding S6 batch that times out, or whose reply omits
  members, is split into single-finding retries under `split_retry`. Counters:
  `s6_batch_timeout_split`, `s6_outcome_members_resubmitted`,
  `s6_outcome_members_recovered`.
- **Changed:** S6 reads a confidence of `9/10` as `9`, and clamps an
  out-of-range value to 0–10 instead of failing the batch.
  `s6_confidence_clamped` counts each clamp. `s6_confidence_uniform` and the
  diagnostic `S6_UNIFORM_CONFIDENCE` fire when 12 or more verdicts share one
  value.
- **Changed:** S6 holds a `FALSE_POSITIVE` as `INCONCLUSIVE` when its "not
  imported" premise is contradicted by the file itself
  (`s6_fp_premise_contradicted`). S6 then ends `completed_with_errors`.
- **Changed:** a confirmed finding whose CVSS vector scores zero impact ships
  without a vector or score (`s6_cvss_zero_impact_on_tp`).
- **Changed:** replayed S6 verdicts are marked. A replayed `FALSE_POSITIVE`
  below `min_confidence` is held `INCONCLUSIVE` (`s6_replayed_fp_held`). A
  shipped replayed `TRUE_POSITIVE` starts its `verdict_reason` with
  `[replayed] `. Findings that a replay proposes are dropped.
- **Changed:** S6 resets `pre_anchor_line` on repeat-site clones and line
  corrections, and sorts its output before the checkpoint and S7, so every
  later artifact is deterministic.
- **Changed:** the S7 semantic reply is typed. Only
  `0 <= duplicate_of < index < n` is accepted, and a malformed reply is a
  counted parse failure.
- **Changed:** S5 and S7 merge one weakness filed under sibling CWE ids
  (`rules/cwe.weakness_key`). A generic CWE-20 or CWE-74 never absorbs a
  specific id, and distinct co-located CWEs never merge. The survivor takes
  the cluster's first-listed id (`s7_dedup_cwe_inherited`). Header-anchored
  CWE-943, CWE-564, CWE-77 and CWE-80 findings re-anchor like their cluster
  head, which changes their case ids once.
- **Changed:** S7's deterministic collapse merges two findings at one site that
  share one CWE weakness, even when their class labels differ
  (`s7_trivial_collapse_cross_class_merged`).
- **Fixed:** S7's CWE-conflict guard compares against the group root, and CWE
  ids compare case-insensitively.

#### S8 chain and S9 SARIF

- **Changed:** S8 computes the severity order in code. The model call adds only
  chains, per-finding notes, the summary and the severity label for findings
  with no vector. `degraded_reason` now means "chains or narrative
  unavailable". Large reports are windowed (`step8.prompt_token_budget`,
  default `100000`).
- **Changed:** the S8 chain call carries no tools, and a refused chain call is
  not sent again.
- **Changed:** S8 addresses findings by id (`f0`, `f1`, …).
- **Changed:** a blank model severity keeps the finding's own severity. A
  blank chain severity derives from the chain's weakest hop
  (`s8_chain_severity_derived`).
- **Changed:** S8 link evidence. Links with empty ids are filled from adjacent
  steps. A link ships only when it evidences a hop of the printed path, and
  `Link coverage: N/M` counts only links that ship. Counters:
  `s8_chain_links_positionally_filled`, `s8_chain_links_unplaced`,
  `s8_link_evidence_entry_invalid`, `s8_chain_links_origin_dropped`.
- **Added:** `step8.hop_text` (default `false`) adds each finding's scenario
  and preconditions to the chain prompt.
- **Added:** each ranked entry can name the findings it `feeds`. A `feeds` link
  that no shipped chain carries is disclosed (`unpromoted_links`,
  `s8_chain_link_unpromoted`) but never promoted. An unreadable chain counts in
  `chains_invalid`.
- **Changed:** chain and impact prompts treat application features and flows
  as facts that need evidence. This is prompt guidance only; the pipeline
  checks citations, not prose.
- **Changed:** a chain call clipped at the output cap, with no larger retry
  available, halves the finding window and sends once more.
- **Changed:** a sparse but conforming ranking is a recovered event
  (`s8_sparse_ranking_recovered`), and Scan Health reports the ranked and
  omitted split.
- **Changed:** a refused chain call states that in `degraded_reason`.
- **Changed:** SARIF rules carry `properties.tags` (`security`,
  `external/cwe/cwe-<n>`) and a rule-level `properties.security-severity`.
- **Changed:** SARIF `properties.description` comes from the typed report.
  `source_ref`, `sink_ref`, per-duplicate metadata and
  `properties.backfilledRefs` are carried. Case ids are stamped inline, and
  file URIs are verbatim.
- **Changed:** `executionSuccessful` is `true` for any report that reaches
  SARIF, and `false` only for an empty scan scope. The invocation block is
  always present, so `findings.json` alone reproduces the SARIF.
- **Changed:** SARIF is validated against the official SARIF 2.1.0 schema in
  the test suite.

#### Model routes and reasoning effort

- **Added:** `effort` on every stage, defaulting to `high`:
  `step1.auto_exclude_effort`, `step6_verify.effort`, `step7_dedup.effort`,
  `step8.effort`, and `step6_exploit_verification.{classify,mapper,attacker,judge}.effort`.
  The run manifest records each role's `effective_effort`.
- **Changed:** one shared classifier sorts a reasoning-effort rejection on the
  `openai` route and the deepagents OpenAI-compatible client into three classes:
  - **Field unsupported:** the parameter is dropped for that model.
  - **Tier unsupported:** the tier steps down `max` → `high` → `low` → no
    field, or to the highest value the rejection lists.
  - **Effort conflicts with tools:** tool-carrying calls send
    `reasoning_effort: "none"`.

  Both routes share one memory, and HTTP 400 and 422 shapes are recognised.
  Counters: `llm_effort_tier_stepped_down`, `llm_effort_field_dropped`,
  `llm_effort_tools_off`, `llm_effort_tier_stepped_down_on_server_error`.
- **Changed:** on `via: cli`, a rejected tier is an error. The scan's tier is
  pinned in `CLAUDE_CODE_EFFORT_LEVEL`, and the `cli.mcp_tools` bridge inherits
  `cli.effort` when a stage sets none.
- **Changed:** a persistent server error at one tier gets one extra try at the
  next tier down. The tier is recorded only when that retry succeeds.
- **Added:** on `openai`, a model's tool-carrying calls move to the Responses
  API the first time its gateway rejects tools combined with effort. Reasoning
  replays under `store: false`. `use_responses_api: true` or `false` on a model
  node pins the choice. Counters: `openai_responses_api_calls`,
  `openai_responses_fallback`.
- **Changed:** a listed model whose Responses replies truncate before any
  function-call item is kept on Chat Completions. An explicit transport
  override still wins.
- **Changed:** for models that reject `thinking: disabled`, `think_in_prompt`
  on deepagents is a no-op, and those calls run with adaptive thinking and the
  effort tier.
- **Changed:** structured output under thinking keeps forced `tool_choice`
  wherever the API accepts it. A model that rejects it on every request gets a
  named-tool instruction instead. A forced final that is rejected on
  `via: sdk` is resent unforced.
- **Changed:** a reply clipped at an output budget that cannot grow is resent
  once without the effort tier at the same budget, on routes where that removes
  the reasoning field (`sdk`, `openai`, `deepagents`). Counters:
  `<stage>_truncated_retry_attempted` and `_recovered`.
- **Changed:** model refusals are typed and counted on every route
  (`llm_model_refusals`). On a route whose provider is `anthropic`, a refused call
  is sent once more unchanged (`refusal_retries`, default `1`, `0` disables). A refused
  S6 batch splits into single findings (`s6_batch_refusal_split`). An
  OpenAI-compatible route never re-sends refused content. S8 never re-sends a
  refusal. Refusals do not count toward the S4/S6 guardrail abort gate. See
  [`docs/errors.md`](docs/errors.md#model-refusals-no-e-code).
- **Changed:** preflight sends the configured effort tier, probes only the
  roles this run can reach, prints each row as its probe ends, and logs the
  upstream cause as `PREFLIGHT_PROBE_FAILED`. An unreachable backend logs
  `PREFLIGHT_BACKENDS_UNREACHABLE`. `doctor` still probes every role.
- **Changed:** the gateway-credential check runs only when a profile routes to
  `provider: anthropic`.
- **Changed:** the run manifest's `resolved_transport` is accurate for
  `via: openai` roles.
- **Fixed:** a credential rejection that a gateway reports as 400 or 422 is
  classified as an authentication failure. Transient and auth checks read the
  rejection text without the echoed request.
- **Changed:** a gateway's own validation failure on its upstream reply is
  treated as transient and retried on the bounded ladder.
- **Fixed:** a non-string `finish_reason` or `stop_reason` no longer raises.
  `model_context_window_exceeded` counts as truncated on every route.

#### Timeouts, retries and resumes

- **Added:** `effort_scaled_seconds` scales every armed clock by the call's
  tier. At `low`, `medium` and `high` the factor is `1.0`, so shipped profiles
  see the same values. A request clock scales ×1.1 at `xhigh` and ×1.2 at
  `max`. A session clock scales ×1.1 and ×1.5.
- **Added:** `VVAH-E008: Call timed out`, a `TimeoutError` subclass with
  `stage`, `route`, `budget_s` and `effort`. Non-halt. Counters:
  `llm_call_timeouts`, `llm_call_budget_near`. See
  [`docs/errors.md`](docs/errors.md#vvah-e008-call-timed-out).
- **Changed:** a stage deadline resumes the stopped session when the route can
  (deepagents, and `via: cli` with `claude` 2.1.286 or newer). Otherwise it
  replays from the transcript. The resume has its own clock, `resume_timeout`.
- **Changed:** `sdk` and `openai` agentic loops stop at the session clock
  before each turn, and each send is bounded by what is left of the session
  budget.
- **Changed:** `via: cli` stops a subprocess with `SIGINT`, waits up to 20 s,
  then sends `SIGKILL`. `--session-id` is passed on every agentic attempt and
  rotates on retry. On a timeout, a call with no stage session asks the stopped
  session for its final answer before it fails (`cli_timeout_finalized`).
- **Changed:** the `via: cli` MCP bridge interrupts and drains a timed-out
  session, then closes it, so no child process outlives the scan. The same
  helper bounds the S10 fix-mode loop on `via: sdk`.
- **Changed:** `step_remediate.timeout` reaches `via: sdk` fix mode and
  `via: deepagents`. `step8.timeout` reaches the deepagents one-shot leg. The
  registered `step8.timeout` is `3600`.
- **Changed:** `sdk` and `openai` raise `VVAH-E008` on a timeout instead of
  retrying it as a connection error. With no threaded timeout, they default to
  a 900 s request limit.
- **Changed:** the S6 batch sweep reads `sweep_ceiling_secs`, which is the
  `batch_wall_clock_ceiling` plus a 20 s stop grace, scaled by effort.
- **Changed:** a timed-out one-shot `via: cli` call is not resent unchanged.
- **Changed:** the deepagents route retries 429 and 5xx twice
  (`MODEL_MAX_RETRIES = 2`) inside its three-attempt outer ladder.
- **Changed:** the outer 429/5xx retry wait carries ±20% jitter
  (`jittered_delay()`). A server-sent `retry-after` is honoured exactly.
- **Fixed:** on `--resume`, S3, S4, S7 and S8 reuse a checkpoint only when the
  stage they depend on was restored, not run again. An S2 that raises on
  `--resume` also re-runs S3 onward. `inject_findings` seeds S2 and S3, so its
  resume path is unchanged.
- **Added:** `s2_orphan_settled`, `s4_orphan_settled`, `s6_orphan_settled` and
  `s8_orphan_settled` count abandoned calls that settle later. An abandoned call
  runs on a daemon worker that does not hold the process open at exit.

#### Tools and evidence gates

- **Changed:** tool-call budget usage is counted as `<budget>_calls_<Tool>`.
  The `_exhausted` key counts only real refusals.
- **Added:** one console line the first time a tool-call budget refuses, or an
  evidence gate relents, in a stage per run. Scan Health shows the relent.
- **Added:** one warning per (route, stage) when a leg drops a model-call
  budget or evidence gate. On `sdk` and `openai`, `max_turns` bounds the
  session; `ModelCallBudget` is not metered there.
- **Changed:** an ambiguous graph symbol gets a hint that says so.
  `GraphContext` and `GraphImpact` take an optional `line` argument. Counters
  `graph_tool_result_error`, `_empty` and `_hit` split each call by outcome.
- **Changed:** Grep honours `glob` together with `path`, matches globs
  recursively, caps emitted lines including context, and skips
  `.vvaharness/` skill content on a recursive search.
- **Changed:** an empty tool allowlist on the plain `cli` leg sends `--tools ""`,
  which means zero tools.
- **Changed:** `via: sdk` and `via: openai` never run a tool the session did
  not advertise. `via: openai` does not run a tool call with invalid JSON
  arguments, and rewrites that turn to `{}`. `via: deepagents` repairs invalid
  arguments to `{}`. Counters: `openai_tool_args_invalid_json`,
  `deepagents_tool_args_invalid_json`.
- **Changed:** the in-process tool adapter validates a tool's arguments
  against its schema before it charges the budget or credits the evidence
  gate (`llm_adapter_tool_error_<tool>`).
- **Changed:** media is elided from every outbound text: tool results, grep
  output and source packed into S4, S6 and S8 prompts, including
  percent-encoded and bare `data:image/` tokens.
- **Changed:** the `cli.mcp_tools` bridge treats a truncated or errored session
  as a failure. It retries once at a doubled output budget, then raises
  `VVAH-E005`. It forwards `max_tokens`, prints one line per tool call, and
  counts a structured session with no structured output
  (`cli_mcp_structured_output_missing`). The turn watchdog enforces
  `max_turns`.

#### Reports, `findings.json` and diagnostics

- **Changed:** the `## Verification` block reconciles from its own numbers. It
  splits verifier-discovered and repeat-site true positives
  (`discovered_true_positive_count`, `repeat_clone_true_positive_count`), shows
  the below-confidence bucket, and splits duplicates before and after
  verification. An exploit-verification run that kept a finding the static
  verifier dropped shows `Kept without a true-positive verdict`
  (`ev_rescued_count`).
- **Changed:** `Verification precision` is renamed `Verifier confirmation rate`.
  It is true positives as a share of the verifier's true- and false-positive
  verdicts, not precision against ground truth. With no such verdict it shows
  `n/a`.
- **Changed:** Pipeline Diagnostics shows replies resent at a doubled output
  budget, primary calls re-dispatched, and replies re-asked for their
  structured shape. The "Fallback chunks skipped" line is removed.
- **Changed:** an unscored verdict renders as `not scored`.
- **Changed:** CVSS 3.1 round-up follows the specification. A score can shift by
  0.1 in rare cases.
- **Changed:** the report parser is fence-aware, a defaulted `line_end` renders
  as `path:42`, one-line label fields fold newlines, and the CMDB profile
  renders even when S2 produced nothing.
- **Changed:** run manifest names are reserved by exclusive creation. A scan
  stopped by `SIGINT` (exit 130) or `SIGTERM` (exit 143) writes a manifest that
  names the stage it reached. The `counters` block is redacted.
- **Changed:** the output-token clamp is a per-call diagnostic,
  `OUTPUT_TOKENS_CLAMPED`.
- **Added:** a `[pricing] WARNING` line at entry when `pricing.file` is set and
  a role model has no rate.
- **Added:** the first S7 checkpoint prints the exact `vvaharness scan --resume`
  command.
- **Added:** a failed S2, S4 or S6 logs `INVESTIGATION_STAGE_FAILED` and says
  the finding count is not a complete result. The exit code does not change.
- **Changed:** token usage is counted for a rejected structured-output retry
  that also fails.
- **Changed:** prompt caching. The first turn of an agentic session on `sdk` is
  cache-marked. On `openai`, each agentic session has its own cache key, and
  sibling calls that share a prefix above the cache minimum share one key.
  `cache_min_block_tokens: 0` disables the size gate.
- **Changed:** `report/enrich.py` is now `report/appcontext.py`, and CVSS
  arithmetic is in `report/cvss.py`. Import paths change; behaviour does not.
  The standalone `python -m vvaharness.report.enrich` entry point and
  `report/rows.py` are removed.

#### CLI, config, setup and logging

- **Changed:** the CLI is built on Typer. Commands and flags are unchanged. An
  unknown command exits 2 with usage.
- **Changed:** `setup` and `doctor` add a `TLS / client trust` row. It checks
  the trust that `via: sdk` and `via: deepagents` (provider `anthropic`) build.
  When only `NODE_EXTRA_CA_CERTS` accepts the endpoint, the row blocks and
  prints the `export SSL_CERT_FILE=...` fix. When the live probe reaches the
  endpoint, `doctor` says an earlier TLS warning blocked nothing.
- **Changed:** `output.ingest_verify` defaults to `true` in all five profiles.
  Set `VVAHARNESS_INGEST_VERIFY` to a CA-bundle path, or to `false`.
- **Changed:** a dangling or non-directory `VVAHARNESS_STATE_DIR` exits 2 with
  `StoreError`.
- **Changed:** a malformed, non-UTF-8 or oversized (over 1 MiB)
  `--step1-config` overlay exits 2 with one line.
- **Changed:** a relative `--config` that fails names the directory it resolved
  against and the working directory.
- **Changed:** an invalid `VVAHARNESS_SCAN_PROGRESS_LLM_MAX_CHARS` falls back to
  `12000`.
- **Changed:** `import vvaharness` configures no process-wide logging. The CLI
  configures logging at its entry point, so an SDK embedder keeps its own
  configuration.
- **Changed:** log tracebacks render on stderr and in the log file. Every log
  record carries a stable event code.
- **Changed:** Django `request.GET`, `POST`, `META`, `FILES`, `COOKIES` and
  `body` are network sources.
- **Changed:** comments in the shipped profiles are shorter. No values changed.
- **Removed:** `VVAHARNESS_MAX_RETRIES` has no effect in validation. It is
  still accepted.

#### Remediation, validation and exploit verification

- **Changed:** standalone `remediate` takes its targets from `findings.json`
  when present, with minted case ids shared with in-scan S10. The Markdown
  parse remains for older scans only.
- **Changed:** scan reports are not modified by remediation. Completed state
  comes from each finding's `finding_case.json`. A newer scan that re-detects a
  finding offers it as pending again.
- **Changed:** S10/S11 report augmentation matches SARIF results by the
  `vvaFindingId/v1` fingerprint first. Each augmentation logs its match
  coverage. The validation join prefers the harness case id.
- **Changed:** required validation gates that no persona reported now fail
  closed as `INVALID` or `FLAGGED`. A merge of duplicate gate votes from one
  persona logs a warning.
- **Changed:** exploit-verification replays and telemetry carry the scan's
  `run_id`.
- **Changed:** exploit-verification probe choice follows the CWE that survives
  dedup. A CWE-285 or CWE-284 finding merged with a CWE-862 one is probed as
  missing authentication.
- **Changed:** S6 counts end-of-file lines through S5's `FileCache`, with its
  path-containment check and `step1.max_file_kb` cap.

## [1.4.0] — 2026-09-11

This release ships one headline addition: **exploit verification**.
**Beta — API only.** An optional live pass that sends real attack traffic at a
running API target you supply and stamps confirmation evidence on the findings
it reproduces. It needs a Postman/OpenAPI/Swagger collection, verifies only
findings that map to an HTTP endpoint, is localhost-only, and is off unless
`EV_API_COLLECTION` is set.

### Added
- **Exploit verification (Beta — API only).** A Postman, OpenAPI 3.0 or Swagger 2.0 collection named by `EV_API_COLLECTION` maps findings to endpoints; bounded requests go to `EV_TARGET_URL`. Additive and positive-only: it never drops a finding, and the static S6 verifier keeps the verdict and the ranking CVSS. See [`docs/exploit-verification.md`](docs/features.md#exploit-verification-add-live-api-evidence).
- Beta-marked verdicts on live-tested findings, and typed `ev_*` fields in `findings.json`; SARIF output is unchanged.
- **`step6_exploit_verification:`** block in all four shipped profiles, and a **`models.exploit_verification`** role set (`classify`, `mapper`, `judge`, and an optional `attacker`).
- **`vvaharness ev-replay --repo <path>`** re-sends a stored confirming exchange against a redeployed target and reports `REMEDIATED`, `STILL VULNERABLE` or `NOT PROVEN FIXED`.
- **`vvaharness scan --stop-after ev`** parses the collection and probes reachability, then stops before S0 — no call graph and no model spend.

### Changed
- **Remediation and validation are opt-in in the packaged default profile.**
  `default.yaml` now sets `step_remediate.enabled: false` and
  `step_validate.enabled: false`, so a scan using it no longer runs S10/S11
  automatically. `sdk.yaml` and `full.yaml` still enable both; `taint.yaml`
  keeps both disabled. `--remediate` enables S10 only and can edit target source;
  in-scan S11 requires `step_validate.enabled: true` in the effective config.
  Standalone `remediate` and `validate` remain available. Other configs or a
  local overlay can override these defaults; `--stop-after s9` explicitly
  skips both stages with any profile, even with `--remediate`.

### Security
- Exploit verification is confined to the local machine in code: `EV_TARGET_URL`, any token endpoint and the out-of-band callback base must be loopback. Everything it writes out or sends to a model provider is redacted, masked before size-capping. Mechanism: [`docs/security.md`](docs/security.md).
- Exploit verification is **not read-only**. `POST` is always permitted and all four shipped profiles set `allow_state_changing_methods: true` (the registered default is `false`), so an armed run can create records, trigger jobs and modify existing resources on the target. `DELETE` additionally requires `safe_mode: false`, which no shipped profile sets. Arming it is itself live traffic. Point it only at a disposable local instance you are authorised to attack.
- Its own auth credentials come only from `EV_AUTH_*`; separately, a token saved in the collection, `EV_TARGET_CLIENT_KEY_PASSPHRASE`, and any hardcoded secret the attacker agent replays can also reach the target.

## [1.3.0] — 2026-09-04

This release ships three headline improvements across the pipeline.
**DeepAgents support** — every supported model-driven role from S0 through S11
can use `via: deepagents`; Anthropic models use the Anthropic route and
OpenAI-compatible endpoints can serve supported open-weight models. **Specialist
coverage** — a surface-gated deserialization lens, pipeline diagnostics, and a
best-effort coverage backstop improve review coverage. **Threat modelling and
verification** — S2 uses fuller bounded evidence, S4 reduces fragmented
deep-dive calls, and S6 adds retry handling.

### Added
- **`via: deepagents` for supported model roles**, optional mTLS, and provider-aware role resolution in the run manifest.
- **Prompt caching** for Anthropic and OpenAI-compatible routes, including `doctor --cache-probe`.
- **Scan progress controls:** `stage_only` lifecycle output and optional
  `--s6-progress-file` S6 verification counters.
- **S2 threat-model improvements:** representative config-file content, an optional read-only agentic pass, and bounded evidence gathering.
- **Coverage improvements:** a best-effort coverage backstop, the deserialization specialist lens, and pipeline diagnostics.
- **Run manifests** now include per-stage duration, token, cost, and outcome telemetry.

### Changed
- Shipped profiles use DeepAgents for supported Anthropic detection roles; `sdk.yaml` remains SDK-only. S4 voting is disabled in `sdk.yaml` and enabled in `full.yaml`.
- `full.yaml` now enables the S0 static seed stage with the LLM-derived callgraph annotator (`step0.enabled: true`, `callgraph_detection: llm`); 1.2.0 shipped `full.yaml` without S0.
- `full.yaml` now ships `scan_progress` enabled in compact style; 1.2.0 shipped it disabled.
- `taint.yaml` changes `step3.catchall_mode` from `reachable_only` to `all`, so the catch-all sweep covers all eligible files instead of only those reachable from an entry point or sink.
- S0/S1/S2/S3/S4/S6/S7/S8/S10/S11 model dispatch supports the DeepAgents route, as does S5's optional semantic-dedup call (via the `dedup` role); deterministic stages retain their existing execution model.
- S3 packs by code volume, reducing fragmented S4 deep-dive calls while preserving the selected file set.
- S4 uses the shared transport dispatch and records FIFO/tokenization diagnostics.
- DeepAgents cache-write accounting now reflects actual billed usage.
- Remediation and validation use typed finding/case contracts, model-scoped resume state, and report/manifest rollups.

### Fixed
- Types `GateEntry.evidence` as structured file/line/snippet anchors instead of free-text strings, matching what host-side scoring parses so CLI/SDK-backend gate evidence is no longer silently dropped.
- Treats validation gates without persona consensus as `INCONCLUSIVE` instead of allowing a lone non-abstaining vote to determine the fix verdict.
- Logs every out-of-range validation `raw_score` clamp so malformed agent scoring is observable without dropping the finding.
- Bounds agent-emitted validation file lists before they reach persisted reports and logs every truncation.
- Emits `stage-done` progress records for S10 remediation and S11 validation, including current-run fix and validation outcome counts.
- Retries an unparseable S6 verdict rather than silently dropping the finding.
- Corrects stage/doctor error reporting, auto-exclude language-wide exclusions, threat coverage limits, cache telemetry, and Markdown neutralization.
- Restores resume behavior from S4, S5, and S6 checkpoints, including checkpoint and manifest consistency.
- Detects truncated model replies as `VVAH-E005`; remediation now reports unapplied fixes and incomplete/invalid fixer handoffs accurately, including a non-zero rollup when no applied fix validates.
- Sizes the backend connectivity probe budget so a valid response is not rejected
  solely because the probe output limit was too small.
- Selects the `backends/llm/` package ahead of a stale `backends/llm.py` left behind by a v1.2 install, so imports such as `llm.registry` continue to work after `pip install --force-reinstall`.

### Security
- DeepAgents detection runs without tools; unexpected tool or sub-agent dispatch is refused.
- Secret-named env vars interpolate only into credential config keys; `config.local.yaml` requires trusted ownership/permissions, and its overrides are logged per leaf key with resolved endpoint hosts.

### Upgrade notes
- S2 can send representative config-file contents to the configured model endpoint. They are redacted, but unknown secret names may not be masked. Set `step2.max_config_rep_chars: 0` for path-only behavior.

## [1.2.0] — 2026-08-04

This release ships four headline improvements across the full pipeline. **AST
callgraph** — a tree-sitter-backed static seed stage (S0) can build
source→sink call graphs before the agentic explorer runs from operator-supplied
generated rule files or optional LLM-derived specs. No source/sink rule pack is
bundled, so shipped rules mode returns an empty seed when those files are
absent. **DeepAgents backend** —
remediation (S10) and validation (S11) were refactored onto a shared harness
backend layer with first-class DeepAgents/provider routing, structured-output
strategies, and read-only enforcement. **Multi-model support** — a new
`taint.yaml` profile adds model role slots for callgraph annotation (`graph_annotate`,
`callgraph_creation`) alongside upgraded Opus-tier deepdive/verify roles;
`default.yaml` also gains S0 callgraph with `step1.call_graph: tree_sitter`.
**Observability** — `scan_progress` is enabled in compact mode by the default
profile and verbose mode by the taint profile (disabled in `sdk.yaml` and
`full.yaml`). Stage events span S0–S9; detailed file/threat/chunk events come
from S1, S2, S3, and S4.

### Added
- **Step 0 static seed stage (`s0_seed`).** Tree-sitter-backed source→sink
  callgraph seeding runs before the agentic explorer with no external binary
  required. Rules mode loads operator-supplied generated source/sink YAML; no
  generated corpus or implicit heuristic baseline is bundled. With no usable
  rule files it returns an empty seed and later stages continue. The S0 wrapper
  is enabled in both `default.yaml` and `taint.yaml`.
- **Callgraph engine package** under
  `vvaharness/pipeline/stages/callgraph_engine/` — rule translation, graph
  construction, AST scanning, and an optional LLM annotator mode
  (`callgraph_detection: llm`) that falls back to configured rule YAML.
- **Rule corpus tooling** under `vvaharness/rules/` — `generic_pack.py`
  generates the first-party `generic.kb.yaml` CWE knowledge pack, while
  `build_kb.py` can compile Semgrep, FindSecBugs, and CodeQL inputs into that KB
  format and optional external source/sink callgraph rule packs. TypeScript
  graph support was added in `vvaharness/lang/ts_graph.py`.
- **Shared harness backend** (`vvaharness/backends/harness/`) — a single
  abstraction layer for the DeepAgents provider including client, options, tool
  translation, redaction, and read-only session enforcement, consumed by both
  S10 remediation and S11 validation.
- **New taint-first profile (`taint.yaml`)** with `step0.enabled: true`,
  `step1.mode: gap_fill`, `step3.catchall_mode: reachable_only`, and dedicated
  model roles `graph_annotate` / `callgraph_creation` plus upgraded Opus-tier
  `deepdive` and `verify`. Its shipped rules mode needs operator-supplied rule
  files for an S0 seed; an empty seed follows the normal agentic S1 path.
- **Profile-controlled `scan_progress`.** `default.yaml` ships enabled/compact
  and `taint.yaml` enabled/verbose; `sdk.yaml` and `full.yaml` ship disabled.
  Stage-start/done/note events cover S0–S9, with file/threat/chunk detail in
  S1/S2/S3/S4.
- **Remediation path/rules helpers** (`remediation_agent/rule_paths.py`) and
  bundled validation scoring resources (not staged as a DeepAgents skill).
- **Expanded test suites** covering S0 seed, callgraph engine, reachable-only
  chunking, taint-path handling, KB compilation, DeepAgents backend routing,
  read-only enforcement, structured-output handling, and validation consensus.

### Changed
- **Python support floor raised to 3.11.** DeepAgents cannot install on Python
  3.10, and the shipped default routes S10/S11 through DeepAgents, so package
  metadata and tooling now require Python 3.11 or newer.
- **`default.yaml` gains S0 callgraph.** `step0.enabled: true` and
  `step1.call_graph: tree_sitter` are now set in the default profile. Because no
  source/sink pack is bundled, the rules-mode S0 wrapper returns an empty seed
  unless the operator supplies generated rule files; S1 still runs normally.
- **Pipeline wiring across S1–S8** updated to consume S0/callgraph artifacts
  directly, improving the reachability context fed into decompose, deep-dive,
  and verify.
- **Validation backend abstractions hoisted** into `vvaharness/backends/harness`;
  the previous `vvaharness/validation/backends/` subtree was refactored and moved.
- **S11 validation routing hardened** — single-vendor panel enforcement,
  rejection of invalid startup routes, normalization of legacy `via: openai`
  validation roles to DeepAgents with the OpenAI provider, and per-backend
  structured-output strategy selection.
- **S11 runtime and scoring reorganized** — session, synthesis, tooling, and
  scoring modules restructured; dead/contradictory scoring CLI paths removed.
- **S10 remediation updated for DeepAgents** — plugin-runner/policy plumbing,
  virtual-path handling, and packaged policy/rule delivery revised.
- **Checkpoint/store/config plumbing** extended for S0/callgraph artifacts and
  taint-profile runtime behavior.
- **Default/full/sdk profiles, remediation and validation docs** updated for the
  revised S10/S11 backend behavior and new credential requirements.

### Fixed
- **Callgraph and AST robustness** — parser-driven edge extraction fallback
  handling and reachability/taint-path correctness across decomposition,
  prefiltering, verification, and dedup.
- **Validation verdict integrity** — failed S11 sessions can no longer produce
  a terminal `validated` outcome; scoring paths that could inflate a failed fix
  were closed.
- **In-scan validation scope** — Step 11 now correctly honors
  `step_validate.max_findings` during `scan` execution.
- **Remediation setup and policy delivery** — missing inputs discovered earlier;
  policy/rule resources delivered correctly via the updated DeepAgents backend.
- **Stage-level progress events wired for all stages S0–S9** in the scan
  orchestrator, with completed/cached/skipped/error outcomes for both taint and
  non-taint profiles. The current stage wrapper passes S0–S11 as `n=0..11`
  with `total=11`; it does not display one-based `[1/12]..[12/12]` slots.

## [1.1.0] — 2026-06-30

This release extends vvaharness past detection into a full remediate-and-validate
workflow, hardens how scan state is stored, and reorganises the shipped profiles.
The nine-stage detection pipeline (S1–S9) is unchanged apart from default tuning
and a redaction fix; everything new is layered on top of it.

### Added
- **`remediate` — a new command that proposes per-finding fixes (pipeline stage
  S10).** It reads the
  findings a prior `scan` wrote under `<repo>/security-scan/` and walks them one at
  a time on a dedicated `models.remediate` role, writing a per-finding DTO and
  evidence (`diff.patch`, summary, triage) under
  `<repo>/security-remediation/<NN_slug>/`. `--mode fix` (default) applies a minimal
  diff to the working tree; `--mode report-only` proposes without editing. Other
  flags: `--top N` (or `all`/`*`) to cap by CVSS, `-i/--interactive` to pick
  findings from a menu, `--resume`, and `-v/--verbose` (live agent trace).
- **`validate` — a new command (pipeline stage S11, alias `s11`) that grades
  remediation fixes.** A
  Claude Agent SDK adversarial panel — a security architect and a penetration
  tester, plus a cross-repo reviewer when a fix spans more than one repository —
  scores each fix against four weighted gates (`root_cause`, `instance_coverage`,
  `no_new_vulnerabilities`, `security_best_practices`) and labels it **Fixed**,
  **Partially Fixed**, **Not Fixed**, or **UNVERIFIABLE**, writing the verdict back
  into the fix report. Per-CWE adversarial bypass hints can be supplied via
  `./inputs/validator_hints.yaml`. Re-runs are idempotent.
- **`gc` — a new command that prunes old run state** from the SQLite database
  (`--keep-runs` / `--max-age-days` / `--run <path>` / `--dry-run`). Reports and
  SARIF under `<repo>/security-scan/` are never touched.
- **Remediation and validation run by default at the end of `scan`.** The shipped
  default profile sets `step_remediate.enabled` and `step_validate.enabled`, so a
  plain `scan` continues past S9 into **S10 — Remediate** (fix mode can edit
  source files when findings, credentials, and a successful session are present)
  and **S11 — Validate**. New scan flags `--remediate`
  (force it on) and `--top N`; pass `--stop-after s9` for detection only.
- **New configuration surface.** `step_remediate` / `step_validate` profile blocks
  (enabled flags, budgets, turn caps, `allowed_tools`, finding caps), new
  `models.remediate` / `models.validate` roles with per-persona overrides, and a new
  `step1.auto_exclude` key — on by default in the shipped profiles, disable with
  `--no-auto-step1`.
- **Optional remediation policy gate with an emergency kill-switch.** With
  `enforce_policy: true`, every fix passes through a gate driven by
  `inputs/remediation_policy.yaml` and `inputs/remediation_playbook.yaml`
  (deny/allow CWE maps, forbidden-path globs, a diff post-gate that reverts edits to
  forbidden paths). A kill-switch forces guidance-only output when
  `VVAHARNESS_REMEDIATE_DISABLE` is truthy or a `./.vvaharness-remediate-off` file is
  present.
- **Claude Agent SDK backend.** A new `via: sdk` backend supports file-mutating
  roles (remediation fix mode) through a sandboxed Read/Glob/Grep/Edit/Write
  tool-loop. `claude-agent-sdk` is now a core runtime dependency and ships with
  vvaharness (Python ≥ 3.10); `pydantic-settings` and `typing_extensions` were added
  as well.
- **Remediation results enrich the scan report** — fixes are reflected back into the
  Markdown report and SARIF output.

### Changed
- **Profiles reorganised.** The all-CLI `cli.yaml` profile was renamed to
  **`sdk.yaml`** and repurposed as a true all-SDK layout (every role `via: sdk`, with
  S4 majority voting on). No shipped profile grants Bash. `vvaharness setup`/`doctor`
  now recommends `sdk` when only an SDK key is present. In the default profile, scan
  roles use a high-volume tier and the post-scan remediate/validate roles use a
  higher reasoning tier.
- **The default profile now runs single-pass.** S4 majority voting is off by
  default (matching the CLI backend, which has no temperature control); the verifier
  confidence floor and neighbour-context budget were trimmed. The `full` profile
  enables S4 voting and repoints its model roles.
- **Scan resume state moved to a single SQLite store** under `~/.vvaharness/state`,
  serialised as JSON. State is validated on load and is never read from the scanned
  repo.
- **`security-remediation/` is preserved on cleanup** alongside the existing scan
  outputs.
- **Reports derive a CWE from the vulnerability class** when a finding carries none.

### Removed
- **The all-CLI `cli.yaml` profile.** Use `sdk.yaml` (all-SDK) or the `default`
  profile instead, and update any `cp …/cli.yaml config.yaml` step.
- **Reading of legacy pickle (`.pkl`) checkpoints.** Pre-upgrade resume state is not
  migrated, so `--resume` on a run started before this release begins again from S1.

### Fixed
- **Source redaction no longer over-masks ordinary numbers.** Card-number masking is
  now gated on card-likeness (a Luhn check, or a card keyword such as `card`/`acct`
  nearby), so timestamps, database IDs, and version numbers in the code the model
  sees are left intact. Real and clearly-labelled test card numbers are still masked
  before any source leaves for the model.
- **Batch mode no longer skips repositories whose names share a common tail**, and
  ambiguous agent-emitted file paths are dropped instead of being misattributed to
  the wrong finding.
- **`--max-budget-usd` is forwarded to the Claude CLI only when the installed build
  supports it**, and CLI permission-mode capability detection no longer false-matches
  help text.

### Security
- **Eliminated a code-execution risk.** Scan state is now stored as JSON
  in a SQLite database, never as Python pickle — validated on load and never
  deserialised from the scanned repo.
- **No agentic stage gets host-shell access.** No shipped profile grants Bash, the
  CLI backend no longer force-adds it, and on `via: sdk` the agent gate denies Bash
  even if re-added; the CLI permission mode defaults to `acceptEdits` rather than a
  blanket bypass.
- **The validation panel runs strictly read-only** — it never applies a patch or
  runs Docker — and its verdicts are computed fail-closed, so missing or hedged
  gates cannot inflate a result.
- **Remediation and diff writes are confined to the repository**, with symlinks
  rejected and UNC/network input paths refused (preventing NTLM credential leakage
  over SMB; CWE-22 path containment on the remediation-applied check).
- **Agent narrative, tool output, and persisted session logs are redacted** before
  they are stored or sent upstream.
- **Operator/CMDB and batch-summary fields are escaped** in reports to block
  Markdown/table injection, and a loud warning is emitted when TLS verification is
  disabled on the SDK/OpenAI backends.

## [1.0.0] — 2026-06-09

Initial open-source release.

### What's included
- 9-stage agentic SAST pipeline: repository survey → threat model →
  decompose → deep-dive → pre-filter → adversarial verify → dedup →
  chain → SARIF 2.1.0
- Multi-model: works with the Claude CLI, Anthropic SDK, or any
  OpenAI-compatible endpoint; mix backends per role
- Precision controls: call-graph validation, taint-flow analysis,
  multi-agent voting, CVSS 3.1 scoring
- Batch mode: clone and scan multiple repositories from a CSV manifest
- Three shipped configuration profiles: CLI-first default, Bash-enabled
  CLI, and multi-backend
