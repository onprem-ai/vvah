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

# Python SDK

Run scans, hand over findings, remediate, validate and write plugins from Python. The SDK is the
public Python API of vvaharness. It ships in the CLI package (Python 3.11+).
Imports come from `vvaharness.sdk` unless an example says otherwise.

> [!WARNING]
> **`scan()`, `remediate()` and `validate()` spend model tokens and send target source to the
> configured model provider.** Scan only code you are authorized to scan. Run
> `vvaharness estimate --repo <path>` first; it spends nothing. See
> [Data sent to the model provider](security.md#data-sent-to-the-model-provider).

## Run a scan from Python

`scan()` runs one scan in your process.

```python
from vvaharness.sdk import ScanOptions, scan

result = scan(ScanOptions(repo="/path/to/app", profile="semgrep", stop_after="s9"))
print(result.exit_code, result.argv)
```

`profile` is a shipped profile name or a path; an unknown name or `extra_argv` flag raises
`ScanOptionsError`. `stop_after="s9"` keeps the scan detection-only. `scan()` enters
through `vvaharness scan`, so it keeps the config trust gate (a profile inside the scanned
repository is refused), the containment gate (a profile with a `sandbox:` block runs in its container)
and the [exit codes](architecture.md#exit-codes); `result.ok` is true for exit 0. A diff scan takes
`diff_base`, `diff_file`, `diff_reference` and `force_full`, one for each CLI flag, with the same rules
([Scan only what changed](features.md#scan-only-what-changed)).

`scan()` does not load `.env` (export your profile's credentials first; see
[Credentials and `.env`](USER_GUIDE.md#credentials-and-env)), install signal handlers, write
`run_manifest_<ts>.json` or return findings. Read `findings.json`: uncontained scans write it to
`<repo>/security-scan/`, a contained one to [SBX: Output locations](SBX.md#output-locations).

```python
from pathlib import Path

from vvaharness.sdk import FinalReport

report = FinalReport.model_validate_json(Path("/path/to/app/security-scan/findings.json").read_text())
```

`report.findings` holds ranked findings, each with a `severity` and a `finding`.

> [!WARNING]
> **Exploit verification turns on when `EV_API_COLLECTION` is set in the process environment**, and it
> sends live requests to the target. Unset it in code that must send no traffic; see
> [Exploit verification](features.md#exploit-verification-add-live-api-evidence).

## Bring your own findings

You get verification, dedup and reporting of findings another tool found, with no S2 to S4 discovery
spend. S6 only verifies; it never adds findings. For Semgrep as evidence inside a scan, see
[Run Semgrep inside a scan](integrations.md#run-semgrep-inside-a-scan).

### Verify a Semgrep report

Set `ScanOptions.semgrep_report` to the `semgrep --json` file (`--semgrep-report`): a fresh scan,
so `resume=True` or a diff option is refused. For refusals and stages, see
[Verify Semgrep findings you already have](integrations.md#verify-semgrep-findings-you-already-have).

### Hand over findings from another tool, or edit them first

Convert a report or build `Finding` objects, seed S4, then resume.

> [!IMPORTANT]
> **Use a fresh, empty state directory for each handoff, and a profile with no `sandbox:` block.**
> `--resume` continues the newest scan of the path that holds a checkpoint, so a scan of the same path
> that starts after the handoff would be resumed instead of your findings. A contained scan cannot see
> the handoff.

```python
import os
import tempfile

from vvaharness.plugins.semgrep import findings_from_semgrep
from vvaharness.sdk import ScanOptions, inject_findings, scan

os.environ["VVAHARNESS_STATE_DIR"] = tempfile.mkdtemp(prefix="vvah-handoff-")

repo = "/path/to/app"
report = "semgrep.json"
findings = findings_from_semgrep(report, repo=repo)
handoff = inject_findings(repo, findings)

result = scan(ScanOptions(repo=repo, resume=True, stop_after="s9"))
```

`inject_findings(repo, findings, *, skip_discovery=True)` returns a `Handoff`. It raises `HandoffError`
for an empty list, over 2,000 findings, an item that is not a `Finding`, or a `repo` that is not a
directory. An empty `origin` becomes `external`; S5 sets the ids itself.

- **Resume a full scan, on unchanged source.** A handoff records no git `HEAD`, so the resume cannot
  detect that the source changed ([Resume and clean up](USER_GUIDE.md#resume-and-clean-up)). With a
  diff option the resume exits `2`
  before any model spend, because a diff scan reconciles only the findings of its own deep dive.
- **What is skipped.** A stage reuses its checkpoint only when the stage before it was reused, so
  `inject_findings` also seeds empty `s2` and `s3` checkpoints, listed in `Handoff.skipped`; a fresh S2
  would replace your findings. With `skip_discovery=False` it seeds only `s4`: the resume then runs S2
  to S4 itself, and its findings replace yours. It does not seed s0 or s1: S5 needs the file inventory
  S1 builds.
- **What still calls a model.** S6, the S8 chain review (when `step8.agent_chains` is true, as in every
  shipped profile) and, only with `step1.auto_exclude` or `--auto-step1`, the auto-exclude survey (pass
  `extra_argv=("--no-auto-step1",)` to keep it off). `input_kind: external` keeps coverage figures from
  claiming a deep dive ran.

### What the conversion does and does not do

- Convert with `repo=`: Semgrep reports absolute paths for an absolute target, and vvaharness keys
  findings on repo-relative paths. S5 drops a finding whose file is not in the scan's inventory (the walk
  excludes vendored trees, earlier `security-scan/` output and profile-glob exclusions), cannot
  be read, or whose start line is outside it. The `[s5-enrich]` console line counts the drops.
- The first CWE of a rule becomes `cwe`; the class comes from the first CWE that maps onto a
  `VulnClass`, else `other` (the rule's `vulnerability_class` wording or the CWE name goes in
  `vuln_class_label`). Semgrep `ERROR`, `WARNING` and `INFO` become `high`, `medium` and `low`. `origin`
  is `semgrep:<rule-id>`.
- A result with no `path` or no `start.line` is dropped, because findings are keyed on `file:line`. A
  report with no `results` list raises `SemgrepFindingsError`; a silent empty list would read as clean.

## Remediate and validate from code

> [!WARNING]
> **`remediate()` defaults to `mode="fix"` and edits the target source.** Run it on a copy. On
> `via: cli`, list only `Read` and `Grep` in `step_remediate.allowed_tools` first: that route keeps every
> listed tool except `Bash` in report-only mode too.
>
> **Fix mode sends the files it reads to the model provider unredacted, secrets included**, on
> `via: cli` and `via: deepagents`; see
> [Data sent to the model provider](security.md#data-sent-to-the-model-provider). **`remediate()` does not
> check that the finding came from a trusted scan**, unlike the command: pass only findings you trust.

```python
from pathlib import Path

from vvaharness.models import VulnClass
from vvaharness.sdk import Finding, merge_readiness_for, remediate, validate

repo = Path("/path/to/copy-of-app")
finding = Finding(title="SQL injection in login", file="app/db.py", line_start=42,
                  vuln_class=VulnClass.INJECTION)

remediation = remediate(finding, repo=repo, config=Path("/path/outside/the/repo/profile.yaml"))
verdict = validate(finding, remediation, repo=repo)
print(verdict.decision, merge_readiness_for(verdict))
```

`remediate(finding, *, repo, mode="fix", config=None, verbose=False)` returns a `Remediation`. It runs no
policy gate (that is the `remediate` command's and S10's) and writes the case under
`<repo>/security-remediation/`. It never runs contained: a profile with a
`sandbox:` block raises `vvaharness.backends.sandbox.SandboxUnavailableError`. It refuses a profile read from inside `repo`: an
explicit `config` there raises `vvaharness.config.ConfigPolicyError`, and with `config=None` a
`./config.yaml` there is ignored with a warning. In fix mode it falls back to report-only, with a console `REFUSING fix mode` note, when it cannot undo an edit (a symlink leaves the repo, or a non-git repo holds over 20,000 files or 64 MiB). On `sdk`, `openai` and `deepagents`, `mode="report-only"` edits nothing, so there is no `diff`: read `summary` and `changes`. See
[Remediate: propose or apply fixes](features.md#remediate-propose-or-apply-fixes).

`sdk.validate(finding, remediation, *, repo, config=None)` returns a `Verdict`. It copies `repo` as it
is into a temporary workspace, writes `remediation.diff` there as `diff.patch` for the validation personas, runs
S11 and removes the workspace. It never writes back to your repository, and it never runs contained.

- **It does not apply the diff.** Pass a `repo` that already contains the fix, such as the `repo` after a fix-mode `remediate()`.
- `ValidationCaseError` means `repo` is not a directory, `finding.file` is empty or the diff is empty.
  `ValidationBusyError` means you called it inside a running event loop: use a worker thread. Import both
  from `vvaharness.validation.case_api`. A handled session failure gives `inconclusive`.
- It uses the default validation settings and needs the credentials of their default model route (see
  [Credentials and `.env`](USER_GUIDE.md#credentials-and-env)). Its `config` argument supplies only the
  parent directory, as the project root. For another route, call
  `vvaharness.validation.case_api.validate_case` with a `Config` from
  `vvaharness.validation.config.load_config(overrides=...)`.

`merge_readiness_for(verdict, policy=None)` returns `ready`, `ready_with_conditions` or `not_ready`; the
default `ScoringPolicy` sets the bars at 0.85 and 0.60. See
[Validate: review fixes independently](features.md#validate-review-fixes-independently).

## Write a plugin

A plugin adds evidence and tools to a scan. It implements the `VvahPlugin` Protocol (no base class) and
returns one `Contribution`; every field is optional. An engine plugin, which extends the Context Graph SDK,
is a different contract: [Engine plugins](graph-sdk/plugins.md#local-enrichers).

```python
from langchain_core.tools import BaseTool, tool

from vvaharness.codegraph.security.view import view_for
from vvaharness.codegraph.tools import GraphToolContext, index_unavailable
from vvaharness.sdk import Contribution, PluginInfo, PluginSet


def entry_point_count(gtx: GraphToolContext) -> BaseTool:
    @tool
    def GraphEntryPointCount() -> dict:
        """Number of entry points the code graph found. Zero means none were found, not that the code is safe."""
        view = view_for(gtx.handle)
        if view.unreadable:
            return index_unavailable()
        return {"entry_points": len(view.entry_points)}

    return GraphEntryPointCount


class MyPlugin:
    @property
    def info(self) -> PluginInfo:
        return PluginInfo(name="myscanner", version="1")

    def contribute(self) -> Contribution:
        return Contribution(graph_tools={"GraphEntryPointCount": entry_point_count})


plugins = PluginSet([MyPlugin()])
print(plugins.names, list(plugins.contribution.graph_tools))
```

### The three seams

A `Contribution` has three seams; no stage runs `subagents`.

- `enrichers` are `GraphEnricher` objects, re-exported by `vvaharness.sdk`. They write to the code graph
  during `Workspace.analyze`, so every later graph query sees the result; see
  [Engine plugins: local enrichers](graph-sdk/plugins.md#local-enrichers).
- `graph_tools` maps the model-facing tool name to a factory, `Callable[[GraphToolContext], BaseTool]`,
  which a stage calls when it opens a session. The tools reach S2, S4 and S6 under the built-in graph
  tool budget. `GraphToolContext` has the graph `handle` and the scan's `ctx` (a `ContextPackage`). Key and tool function name
  must be one string.
- A tool that reads the security view must return `index_unavailable()` when `view.unreadable` is true,
  or the model reads empty answers as evidence. Its docstring is the `description` the model reads: say
  what an empty result means.

### Install a plugin

A scan loads only the plugins that the package registers, and the registry holds `semgrep`. A profile
that names any other plugin is refused, because a profile that named any module would turn config into a
code-execution surface. `scan()` has no plugin argument. To use your own plugin in a scan, register it in
your own build of vvaharness (the repository takes no external code contributions), name it in the
profile, and confirm that it loaded. Without registration, build `PluginSet([MyPlugin()])` to check names,
order, bounds and clashes; a tool named like a built-in fails only at the scan's graph build.

1. **Register it.** In a clone of vvaharness installed from source, add one line to `BUILTIN_PLUGINS` in
   `vvaharness/sdk/loading.py`. The key is the profile name and must match `PluginInfo.name`. The value
   is `"<module>:<Class>"`, and the module must import in that environment.

   ```python
   "myscanner": "my_package.plugin:MyPlugin",
   ```

2. **Name it in the profile.** Every other key of the entry becomes a constructor keyword argument. A
   list replaces the whole list, so restate every plugin. Use `config.local.yaml`; see
   [Override a profile safely](USER_GUIDE.md#override-a-profile-safely).

   ```yaml
   sdk:
     plugins:
       - name: myscanner
   ```

3. **Check it before you spend.** The scan refuses a bad entry only when it builds its code graph, after
   the credential check and the exploit-verification probe. This check makes no model call and raises on
   an unknown name, a bad setting or a clash.

   ```python
   from vvaharness.config import load
   from vvaharness.sdk.loading import load_plugin_set

   print(load_plugin_set(load("/path/to/profile.yaml")).names)
   ```

4. **Confirm that a scan loaded it.** Run `vvaharness --log-level info scan ...`: the log shows
   `sdk plugins loaded: myscanner` before the code graph builds. An unregistered name ends the scan with
   exit `1` (`unknown sdk plugin`).

### Bounds and failure contract

Plugin code runs while the scan builds its code graph, before S0.

> [!WARNING]
> **A plugin that raises fails the scan** with exit 1: `enrich()`, a constructor, `contribute()` and a
> mutation over a bound all count. Never raise from an enricher: return a node whose property records
> what went wrong. A hung `enrich()` hangs the analysis, because the 300-second deadline is cooperative:
> bound your own I/O.

Limits: 16 plugins and 8 graph tools in a set; a plugin name of 64 characters; per enricher 10,000
nodes, 20,000 edges and 20,000 removals; per analysis 50,000 work units, 64 enrichers and 300 seconds.
A breach rejects the whole mutation. A duplicate plugin or graph-tool name, a tool named like a
built-in (`TraceReach`, `InspectCode`, `TraceImpact`, `FindSinks`, `FindSources`) and a non-conforming
object raise; a tool named `ReadFiles` is skipped with one warning. Plugins merge in `(priority, name)`
order. The engine runs their enrichers by phase, then each enricher's `metadata.priority`, then name
([Plugin capabilities](graph-sdk/plugins.md#plugin-capabilities)).

The reference plugin, `vvaharness/plugins/semgrep/`, has an enricher, four read-only tools and a triage
subagent. Its `enrich()` never raises: each failure gives a `SemgrepScan` node whose `note` says why.
A `configs` entry that is not a local file raises `SemgrepConfigError` when the scan builds its code graph (exit `1`, before S0). For its schema, see [Semgrep graph](graph-sdk/schema.md#semgrep-graph).

## Reference

A `Finding` needs `title`, `file` (repo-relative), `line_start` and `vuln_class` (a `VulnClass`). Optional: `severity` (`critical`, `high`, `medium` default, `low`, `info`), `line_end`, `cwe`, `description`,
`code_snippet`, `vuln_class_label`, `origin`. The pipeline fills the rest: `duplicates`, `content_id` and
`place_id` (S5), `verdict`, `verdict_confidence` and `verdict_reason` (S6), `alias_of`, `same_control_as`
(the CWE of the confirmed finding at the same place that is the same control), `tags` and
`alias_finding_ids` (one control under several CWEs), and `cvss_*`, `vsvs_*` and `ev_*`. For finding ids, see [Track a finding across scans](USER_GUIDE.md#track-a-finding-across-scans).

```text
VulnClass   injection, unsafe-deserialization, logic-flaw, info-leak, race-condition,
            use-after-free, heap-overflow, stack-overflow, format-string,
            integer-overflow, type-confusion, other
```

`VulnClass` imports from `vvaharness.models`; an unknown class label becomes `other`. `ScanOptions` has
`repo` (required), one field for each supported `scan` flag and `extra_argv`; an omitted field keeps the
CLI default. `STAGES` lists the stages in run order with their checkpoint payload and seams. Plugin
graph tools reach S2, S4 and S6 only, and no stage runs `subagents`.

## Upgrading from 1.6.0

Four 1.6.0 arguments are gone. Pass `SeedPackage`, `ScanOptions` and `Handoff` arguments by keyword: `SeedPackage`
lost its third field, `Handoff` has a new second field `scan_id`, and `ScanOptions` has four new fields before `semgrep_report` (`diff_base`, `diff_reference`, `diff_file` and `force_full`).

| 1.6.0 call | Now |
|---|---|
| `ContextPackage(seed_taint_paths=...)` | Ignored with no notice. Use `entry_points` and `unsafe_sinks`. |
| `SeedPackage(taint_paths=...)` | `TypeError`. Use `entry_points` and `unsafe_sinks`. |
| `Handoff(run_id=...)` | `TypeError`. Pass `repo_id=...` and `scan_id`. Reading `Handoff.run_id` still works, with a `DeprecationWarning`. |
| `ContextPackage.ast_context_view(max_edges=...)` | `TypeError`. The package has no taint paths to limit. |
