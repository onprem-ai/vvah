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

# Security rules

These built-in rules mark the sinks, sources and entry points of a repository. Every scan runs them while it builds the
code graph. This page is for a contributor who changes a shipped rule; see
[Bringing your own rules](#bringing-your-own-rules).

## What the rules give a scan

The security enricher, a graph plugin, applies the rules to the stored graph; S2, S4 and S6 read the result through graph
tools.

- `sink` marks a call or text that can carry a weakness: node `SecuritySink`, plus a label for its family's category.
  S0 seeds it, S3 puts it in a unit, and S4 and S6 judge it.
- `source` marks a user-controlled expression, such as a request parameter: node `SecuritySource`. It pairs with a sink.
- `entry` marks a function that a framework, scheduler or command line calls: node `SecurityEntryPoint`. S0 seeds it;
  it starts the walk that sets each sink's reach.

A source reaches a data-flow sink when it sits in the sink's function or a transitive caller: call-graph reachability,
not taint tracking, and not proof that a value flows. A sink carries `reachStatus`: `reached`,
`dispatch-unresolved`, `internal-only` or `import-time`. A rule never gives a verdict: a sink rule
states the call and, when the syntax tree shows it, how its argument is built.

The rules skip tests, vendored code (`node_modules/`, `vendor/`, `dist/`, `build/`), minified bundles, library builds
with a versioned license banner, files over 1 MB, and files whose mean line is over 1,000 characters (300 for
JavaScript). Text rules also read up to 200 `.env` and `.env.*` files, which the graph walk skips; the secret rules skip `.env.example`. The graph write holds
at most 4,000 sinks, 3,500 sources, 2,400 entry points and 18,000 edges; past that, the enricher logs a WARN and counts
the drops on its `SecurityScan` node.

The `entry/` rules cover web routes (Django, NestJS, Next.js, Spring, JAX-RS, servlets, Go handlers and routers, Python route decorators, and the Express, Koa, Fastify, Hapi, Restify, Hono and Polka routers), serverless handlers, Celery tasks, message listeners and `main` or command-line entry points. No other framework has an entry rule.

## Layout

Every rule file is YAML at `<folder>/<language>.yaml`: `python`, `javascript` (also TypeScript and TSX), `java`, `go`, or
`text`. `<family>/` holds the sink rules of one family and its `family.yaml`; `entry/` and `source/` hold every
`kind: entry` and `kind: source` rule. A sink rule sets `family:` to its folder name.

> [!IMPORTANT]
> A malformed `family.yaml` stops vvaharness at import. A malformed rule file empties the security subgraph of a scan,
> with a note on the `SecurityScan` node: the scan loses its sinks and entry points. Run the rule tests before you ship.

## Sink families

A family folder holds a `family.yaml` of exactly four keys: `description` (free text) and:

| Key | Meaning |
|---|---|
| `category` | `injection-sink`, `missing-control`, `insecure-setting`, `secret`, `weak-crypto` or `data-exposure`: the question later stages ask about the site. |
| `flow` | `true`: does a source reach the sink? `false`: the site itself is the question (a missing or weakened control), so S3 keeps it even when it narrows sinks by reach. |
| `cwes` | Every CWE a rule of the family may report. A CWE belongs to one family. |

Families by category (`grep -H '^- CWE' */family.yaml` in the rules folder lists their CWEs):

| Category | Families |
|---|---|
| `injection-sink` (data flow) | `sql`, `nosql`, `command`, `code-eval`, `ldap`, `xpath`, `xxe`, `path`, `ssrf`, `open-redirect`, `deserialize`, `template`, `template-injection` |
| `missing-control` | `access-control`, `object-ownership`, `auth-throttle`, `csrf`, `security-headers`, `session-fixation` |
| `insecure-setting` | `cors`, `cleartext-transport`, `debug-mode`, `insecure-cookie`, `tls-verify` |
| `weak-crypto` | `weak-crypto`, `weak-password-hash`, `weak-random`, `plaintext-password` |
| `data-exposure` | `credentials-in-url`, `error-disclosure`, `sensitive-log` |
| `secret` | `hardcoded-secret` |

## Rule schema

Model a rule on a shipped one, such as `py.sql.dbapi-execute` in `sql/python.yaml`. Unknown keys and bad regexes are load errors, so a typo cannot silently disable a guard.

- `kind` (all): `sink`, `entry` or `source`; the folder must agree.
- `id` and `cite` (all, both required): `id` is unique across all files; `cite` is the public documentation.
- `family` and `cwe` (sink, both required): `cwe` must be listed in the family's `family.yaml`. An entry or source rule
  needs no `cwe` and ignores `confirm`, `classify`, `when` and the other sink-only keys.
- `query` (all but text rules): a tree-sitter query. A sink captures `@call` and may capture `@arg` and `@recv`. An
  entry captures `@handler` and may capture `@route` and `@verb`. A source captures `@source`.
- `pattern` (text rules, in `<family>/text.yaml`): a multi-line regular expression over file text, for formats no
  grammar parses. It needs `path_requires`. A named group `site` sets the reported line. Use `query` or `pattern`, not
  both.
- `entry_point` (entry): `http-route`, `do-handler`, `urls.py`, `cli`, `task`, `serverless` or `rpc`.
- `confirm` (sink): any one of `receiver` (regex on `@recv`), `receiver_assigned` (`@recv` is assigned from matching
  text), `arg_assigned` (`@arg`, or a name it holds, is assigned from a match within 3 assignments) or `sql_text`
  (`@arg` starts like SQL) confirms a name match. Without it, a match is always confirmed.
- `classify` (sink): how `@arg` is built: `query`, `command`, `URL`, `path`, `template`, `expression`, `response`,
  `HTML`.
- `when` and `says` (sink): `when` is a list; the first matching item (keys `call`, `arg`, `symbol` as regexes, and
  `says`) sets the construction text. The rule's `says` applies when no item matches and `classify` gives no label.
- `skip_fixed` (sink): drop a match whose argument is a fixed literal. `require_built`: keep only concatenated,
  formatted or joined arguments.
- `show` (sink, entry): a sink's display name, or an entry's label (`{name}`, `{route}`, `{verb}`, `{path}`).
  `grammars` limits a `javascript` rule to some of `javascript`, `typescript` and `tsx`.
- Guards, all optional, each a regex: `unless` (call text, comments cut, vetoes the match), `call_requires` (call text
  must match), `scope_requires` and `scope_lacks` (the enclosing function must or must not contain it), `within` (must
  fully match the type of an ancestor node of `@call`), `file_requires` and `file_lacks` (file text), `path_requires`
  (file path), `repo_requires` and `repo_lacks` (some scanned code or template file must, or no such file may,
  contain it; comments are cut first). `skip_seed_data: true` drops matches in seed, fixture, factory, mock and
  migration files.

> [!NOTE]
> A tree-sitter `[...]` alternation is one pattern, so its predicates apply to every branch. Write branches with
> different constraints as separate top-level patterns.

## Adding a rule

1. Add the rule to `<family>/<language>.yaml` with `cite:` and, for a sink, `cwe:` (a MITRE weakness, not a category).
   For a new family, create the folder and its `family.yaml` first.
2. Add a positive case to `tests/test_security_rules.py` (`SINKS`, `TEXT_SINKS`, `ENTRY_POINTS` or `SOURCES`); a rule
   with no case fails the suite. Add a lookalike that must not fire to `NOT_SINKS` or `NOT_TEXT_SINKS`.
3. For a new CWE, check that exactly one lens in `vvaharness/skills/` covers it, directly or through a MITRE ancestor
   (Pillar ids are exempt).
4. Run the checks in a source checkout, with the MITRE reference database that `vvaharness setup` builds.

```bash
uv run --extra dev pytest tests/test_security_rules.py tests/test_rule_families.py tests/test_skill_cwe_map.py tests/test_site_categories.py -q
```

## Bringing your own rules

No config key, flag or environment variable loads operator rule files into these rules or adds source or sink rules
to S0. To change what they mark, edit the YAML here and ship a release.

To add rules from another scanner, use the `semgrep` plugin in a profile's `sdk.plugins` block. Its findings go onto
the graph as separate `SemgrepFinding` nodes that S2, S4 and S6 read through four `GraphSemgrep*` tools; S0 does not
seed from them. See the "Run Semgrep inside a scan" section of `docs/integrations.md` in the source repository.
