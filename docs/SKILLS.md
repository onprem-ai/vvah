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

# Skills

Skills are written security knowledge that vvaharness puts in front of a model session as prompt text. This page lists the skills, says when each reaches a session, and shows how to add or change one, for developers and operators who need to know why a session saw a given lens.

> [!NOTE]
> A skill is prompt text, not a detector. The model still reads the code and gives every verdict. A skill tells it what to look for, which defences count, and which traps look like a bug.

## Key concepts

| Term | Meaning |
|---|---|
| Skill | A folder `vvaharness/skills/<name>/` with one `SKILL.md`: YAML front matter (`name`, `description`, `metadata.kind`, and for a lens `metadata.cwes`) and a body. |
| Lens | A skill with `kind: detection` for one weakness family: what to look for, the defences that count, the false-positive traps, and usually a hard gate (the evidence a finding needs). Its `metadata.cwes` is the only CWE-to-skill map. |
| Method | A skill with `kind: procedure`, such as the S2 threat-model walk, with no CWEs. |

The folder holds 19 skills: 15 lenses and 4 methods (`vvaharness.skills.skill_names()`).

## How a skill reaches a session

Code decides which skills a session sees. *Inlined*: the body is part of the stage prompt, on every route, with no model call. *Listed natively*: the session sees each name and description and opens a body with one `read_file` call, on `via: deepagents` only (`cli`, `sdk` and `openai` get no native list).

| Stage | Inlined | Listed natively (`via: deepagents`) | Switch |
|---|---|---|---|
| S2 threat model | `threat-modeling`, in the system prompt. | All skills except `threat-modeling`, `code-exploration` and `attack-chains`. | `step2.skills` (default `true`) controls the native list only. |
| S4 deep dive | `sibling-instances` in the cached system prompt, and in each unit's first message up to 2 lenses for its CWEs, the first CWE first. A batched session inlines the union, up to 4. | All skills except `sibling-instances` and `attack-chains`. | `step4.skills` (default `true`) controls the native list only. |
| S8 chain review | `attack-chains`, in the system prompt. | None. | None. |
| Other stages | None. S6 uses fixed prompt fragments, and S11's personas get their rules in their prompts. | None. | None. |

### How S4 picks a lens

1. For each CWE of the unit, in order, S4 takes the lens that lists it in `metadata.cwes`.
2. If none does, S4 walks the MITRE Research Concepts parents, nearest first, up to 10 levels and never into a Pillar. The first level where a lens lists an id wins. See [MITRE CWE and CAPEC reference data](architecture.md#mitre-cwe-and-capec-reference-data).
3. S4 removes duplicates and keeps the first 2 lenses for a unit.

> [!IMPORTANT]
> Step 2 reads the MITRE reference database that `vvaharness setup` builds. Without it, only a CWE that a lens lists itself selects a lens ([setup and doctor](USER_GUIDE.md#check-readiness-with-setup-and-doctor)).

To see what a session got, read the console. S4 prints `[s4] <label>: skills applied: sibling-instances, <lenses>` per session, and one `[s4] lenses` line with the counts `without`, `cut by session cap` and `broad cwe` (the counters `s4_units_without_lens`, `s4_units_lens_cut_by_session_cap` and `s4_units_broad_cwe`).

### The temporary copy in the target

Native listing needs the skill files inside the target, because session tools cannot read outside it.

1. **Copy.** The first S2 or S4 session of a scan copies the packaged skills to `<target>/.vvaharness/skills/`, once per target root, on every route, when `step2.skills` or `step4.skills` is `true`.
2. **Skip.** The copy is skipped when `.vvaharness` is a symlink, when `.vvaharness/skills` exists, or when a write fails: the harness never writes through a link or over content the target owns. A skipped copy logs one WARN, bumps `skills_inject_failed`, and the sessions run without the native list.
3. **Keep out of scope.** The scope walk excludes `.vvaharness`, and the read tools exempt it from the inventory jail. On `sdk` and `openai`, a repository-wide `Grep` skips it.
4. **Delete.** When the scan returns, fails or is interrupted, the harness deletes the copy, and `.vvaharness` too if the scan created it. If a delete fails, for example because another process holds a file open, the scan warns `WARN [skills]`, bumps `skills_cleanup_failed` and keeps its result.

> [!WARNING]
> A force-killed scan (`kill -9`) or a failed delete leaves its copy, and the next scan then skips its own copy and logs the WARN above. Remove the leftover `<target>/.vvaharness/skills/` first. If the target owns that folder, rename it instead: removal deletes the owner's content.

## Skill catalog

The four methods are `threat-modeling` (S2: walk every entry point, handler, template and config file, one threat per CWE per site), `attack-chains` (S8: what each finding gives an attacker and which findings feed each other), `sibling-instances` (S4: sweep for other sites of a confirmed weakness) and `code-exploration` (an inventory that accounts for every file; listed natively in S4 only). The 15 lenses, with their `metadata.cwes`:

| Lens | Covers | CWE ids |
|---|---|---|
| `access-control` | IDOR, missing authorization, privilege escalation. | 285, 639, 862, 863, 269, 306, 807, 425, 287, 915 |
| `batch-etl` | Bulk input, generated statements, upstream trust. | 1236, 345 |
| `client-side` | DOM XSS, secrets in bundles, browser token storage, `postMessage`, prototype pollution. | 1321, 922, 353, 602, 346, 1022 |
| `crypto` | Weak hashes and ciphers, predictable randomness, bad keys or IVs, disabled certificate checks. | 327, 328, 326, 330, 916, 759, 760, 295, 329 |
| `csrf` | Missing tokens, unsafe `SameSite`, reflected-origin CORS. | 352, 1275, 942 |
| `deserialization` | `pickle`, `yaml.load`, native object streams. | 502 |
| `hardcoded-creds` | Secrets in source or config. | 798, 259, 321, 547 |
| `iac` | Over-permissive IAM, exposed services, container escape. | 250, 732, 1104, 1395, 1188 |
| `injection` | SQL, NoSQL, OS command, LDAP, XPath, XXE, CRLF, template injection, open redirect, path traversal, ReDoS. | 89, 78, 77, 94, 90, 643, 611, 93, 113, 601, 22, 943, 1333, 917, 434 |
| `log-injection` | Forged log records. | 117 |
| `logic-bug` | Unvalidated amounts, races, skippable or replayable workflow steps. | 362, 367, 841, 1284, 837, 799 |
| `missing-controls` | Absent controls (rate limit, session invalidation, cookie flags), checked at every site. | 307, 770, 613, 384, 614, 1004, 489, 319, 1021, 523, 400, 521 |
| `sensitive-data` | PII, credentials or internals in responses, logs, errors, caches or headers. | 200, 209, 532, 312, 359, 598, 215, 524, 256, 522 |
| `ssrf` | Outbound fetches whose target comes from a request. | 918 |
| `templates` | XSS in server-rendered templates, template injection, forms without a CSRF token. | 79, 1336, 80, 116 |

## Threat-model baselines (S2)

A baseline is a fixed list of threat items that S2 must answer, so two scans of the same tree ask the same minimum questions. S2 classifies the repository into one or more kinds and adds each kind's items.

| Kind | Chosen when | Items |
|---|---|---|
| `web-api` | A network or framework entry point or an API artefact exists, or a manifest names a web framework (and the tree is not templates only). | 10: eight OWASP categories, XSS, CSRF |
| `web-template` | The tree holds templates and no other source language, and `web-api` does not apply. | 4: output escaping, template injection, CSRF, secrets in markup |
| `mobile` | `AndroidManifest.xml`, `Info.plist` or `Podfile` exists, or a manifest names `com.android`. | 5 OWASP Mobile categories |
| `iac` | A Terraform, Dockerfile, compose or CI file, or Kubernetes, Helm, CloudFormation or Ansible files. | 5: IAM, exposure, secrets, privileged containers, encryption |
| `native` | C, C++, Rust or Objective-C is present. | 6: memory safety, format string, race, command injection |
| `library` | None of the above applies. | 4: injection, deserialization, path traversal, ReDoS |

Every item needs a disposition: a threat whose evidence starts with `baseline: <ID>`, or an `open_questions` entry that starts with `<ID>: `. A gap stays visible: Pipeline Diagnostics lists the undisposed ids and the detected kinds, and the error log records `baseline_items_undisposed`.

`step2.baseline` is `auto` (classify, the default), `owasp` (always the `web-api` list) or `none`. Set `owasp` in a `config.local.yaml` overlay for a web service that `auto` missed ([Configuration](USER_GUIDE.md#5-configuration)).

## CWE knowledge and prompt fragments

| Source | Stage | What it gives |
|---|---|---|
| CWE pairs | S4 | Weaknesses that occur together at one site, and the most specific CWE to report. Inline in the cached prefix. |
| `CweGuidance` tool | S4 | For one CWE id: name, description, mitigations, related CWEs and up to 2 attack patterns. `step4.cwe_tools` (default `true`) enables it, and `step4.cwe_tool_budget` (default 8, plus 2 per extra batched unit; a whole number of 1 or more) caps calls per session. |
| Attack pattern block | S6 | Only for a finding whose file a declared design control covers (`inject.controls_file`): up to 2 patterns with up to 3 preconditions each. A control that removes a precondition can ground a refutation; a precondition alone never does. |
| Exclusion rules | S6 | Out-of-scope rules A to F, such as no real attacker or no security impact. An intentionally vulnerable target is still scanned at full strength. |

## Adding or changing a skill

A skill is product source: no config key loads an extra skill folder.

1. **Create `vvaharness/skills/<name>/SKILL.md`.** Use a lowercase hyphenated name equal to the front matter `name` (the loader warns on a mismatch).
2. **Write the description as the trigger.** Name the weakness family and the code shapes that should open the skill, in under 1024 characters: the loader cuts a longer one.
3. **Write the body for a hard gate:** the evidence a finding needs, the defences that count and the traps.
4. **Declare `metadata`.** A lens sets `kind: detection` and `cwes: "CWE-…"`. A method sets `kind: procedure` and no CWEs. One CWE belongs to one lens only, and a rule family's CWEs must resolve to exactly one lens.
5. **Ship it.** The package ships `skills/*/SKILL.md` only: put no other file in the folder.
6. **Run the checks,** which read the MITRE database that `vvaharness setup` builds.

```bash
uv run python -c "from vvaharness import skills; print(skills.skill_names())"
uv run --extra dev pytest tests/test_skill_cwe_map.py tests/test_rule_families.py tests/test_skill_lifecycle.py tests/test_skill_coverage.py tests/test_packaging.py -q
```

> [!NOTE]
> The skill coverage test pins phrases in several lens bodies: keep them. A longer body costs tokens on every later turn.

## Limitations

- Lenses follow the unit's CWEs, so a unit with a wrong CWE gets the wrong lens: read its `cwes` in the task manifest and the `[s4] lenses` line.
- A family or framework outside a lens gets only the general S4 method and `CweGuidance`: add or extend a lens.
- An unusual layout can get the `library` baseline: check "Repository kind(s) detected" in Pipeline Diagnostics, and set `step2.baseline: owasp`.
