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

# Change language extraction

Use this guide to add a language, change a Tree-sitter query or resolution rule, or upgrade a parser, and to prove the change is correct and deterministic without regressing another language.

> [!IMPORTANT]
> Run every command from the repository root with the development extra installed (`uv sync --extra dev`). Engine source paths are relative to `vvaharness/context_graph_sdk/`. Run the [Verification ladder](#verification-ladder) before you submit the change.

## Core rules

- Ground every expected fact in source code; copying old output repeats old mistakes.
- Use the smallest fixture that proves the behavior and its negative cases.
- Put logic in the narrowest layer and change one behavior at a time: a shared change touches every language, and two changes hide the cause.
- Treat node and edge counts as diagnostics, not quality scores: counts rise when a query over-matches.
- Never add repository-specific logic, weaken an assertion or delete a hard case to pass: the change must hold for any repository with the same syntax.
- Compare output from one immutable source revision, each run in a fresh workspace: a second `analyze()` of a project replaces its accepted snapshot.

## Understand the extraction pipeline

One `Workspace.analyze()` call runs these packages in order: `discovery` (walks the repository and maps each file to a language), `extractors` (parses each file with its pinned grammar, routes query captures into immutable records, applies the language descriptor and derives type bindings), `resolution` (imports, calls, spawns, delegates, heritage, structural interfaces, assignments and type bindings, then method resolution order and overrides, in that fixed order), `graph` (nodes and relationships) and `analysis` (communities and processes). A change in an early step can change every later one: a new `Method` symbol changes ownership edges, call resolution, communities, processes and ranking.

A pooled worker subprocess parses each file (8 workers by default) within 30 seconds, 10 MiB of source, 200,000 query matches and 64 MiB of result. A file that fails becomes a diagnostic; the others continue. Do not enable the binding's `progress_callback`: the engine bounds each file with a worker timeout.

## Choose the correct extension layer

Use the first layer that can express the behavior.

- Recognize a syntax construct: `extractors/queries/<language>.scm`.
- Change exported detection, filter calls or add annotations: `is_exported` or a hook on the language's `LanguageDescriptor`.
- Reclassify or add records using AST context: a post-pass in `extractors/languages/`.
- Share AST behavior across languages: a shared AST or binding helper in `extractors`.
- Decide an edge from imports, symbols, owners or types: the `resolution` package.
- Add a symbol category: `SYMBOL_CATEGORY_LABELS`, the definition-label table, `CALLABLE_LABELS` and `OWNERLESS_LABELS` in `extractors`, then the type-target labels in `resolution`.
- Change graph-only analysis or ranking: the `analysis` package, not extraction.

Do not add a language-name branch to the shared routing loop when a descriptor or post-pass can own the behavior. Share a helper only after two languages need it. `SYMBOL_CATEGORY_LABELS` is the one authoritative set of symbol labels. A `LanguageDescriptor` requires `is_exported` and offers `include_call` (drop a call match), `annotation_supplement`, `interface_method_specs` (add interface methods as `Method` symbols) and `post_passes` (run after routing with `(root, source, path, language, result)`).

## Query capture contract

| Record | Required captures | Optional captures |
| --- | --- | --- |
| Symbol | `@name`, one `@definition.<kind>` | Owner, annotations, signature and docs come from the AST. |
| Import | `@import`, `@import.source` | `@import.alias` |
| Call | `@call`, `@call.name` | `@call.receiver` |
| Spawn | `@spawn`, `@spawn.target` or `@spawn.name` | `@spawn.receiver` |
| Delegate | `@delegate`, `@delegate.target` | `@delegate.receiver` |
| Assignment | `@assignment`, `@assignment.property` | `@assignment.receiver` |
| Heritage | `@heritage` or `@heritage.impl`, `@heritage.class` | `@heritage.extends`, `@heritage.implements`, `@heritage.trait` |

Constraints that decide whether a pattern works:

- A symbol needs `@name`. A nameless capture creates no symbol unless a post-pass synthesizes one. `@definition.<kind>` maps to a label in the definition-label table in `extractors`; use an existing label unless the graph needs a new public category.
- An import, spawn, delegate, call or assignment match ends routing for that match. Do not combine unrelated record families in one pattern.
- Keep one top-level pattern per line, starting with `(`. A test compares Tree-sitter's pattern count with the number of lines that start with `(`.
- Source lines are zero-based. Slice the source as UTF-8 bytes; never compute an offset from decoded character indexes.
- Duplicate definitions and overloads need distinct IDs that do not depend on order. Deduplication runs before the post-passes, so a post-pass must not add a duplicate record.
- Tree-sitter can return a partial tree with error nodes, so a successful parse does not prove the engine recognized every construct.

## When reanalysis is required

Analyze again, in a fresh workspace, after any change to language detection or file inclusion, a grammar dependency, a query file, descriptor, AST helper, post-pass, type-binding or identity rule, any resolution rule, or graph labels, properties, relationships, communities or processes.

## Workflow for an extraction change

### 1. Write the behavioral contract

Before you edit a query, write down the syntax, the expected record family, label, owner, path and line, the downstream relationships, and one negative case that must not produce a fact. Prefer an observable fact ("a method named `run` owned by `Worker`") to a count.

### 2. Establish a baseline

Run the focused tests (see the [Verification ladder](#verification-ladder)). For a real-repository check, record the baseline before you edit, from a committed revision of a repository you may analyze, with workspaces and output outside the repository:

```bash
WORKSPACE=<scratch-dir>/base
uv run python scripts/context_graph.py --workspace "$WORKSPACE" analyze <source-path> <project-id> --no-progress
uv run python scripts/context_graph.py --workspace "$WORKSPACE" schema <project-id> > <scratch-dir>/base-schema.json
```

`workspace.project(<project-id>).info().fingerprint` identifies the published graph: the same source gives the same one. `Workspace.analyze()` does not return extraction diagnostics, but logs one warning that counts the failed files by language. To list them, read `run_builtin_ingestion(walk_repository(<source-path>)).extraction.diagnostics` (from `vvaharness.context_graph_sdk.ingestion` and `vvaharness.context_graph_sdk.discovery.walker`).

### 3. Inspect the pinned grammar AST

Do not infer node and field names from another grammar version; print the pinned grammar's tree:

```bash
uv run python - <<'PY'
from tree_sitter import Parser
from vvaharness.context_graph_sdk.extractors.runtime import load_language

source = b"class Demo:\n    def run(self):\n        return 1\n"
print(Parser(load_language("python")).parse(source).root_node)
PY
```

Start with a minimal example, then inspect nesting, annotations, generics, receivers, aliases, multiline forms and noisy syntax. To see the records for one snippet without a workspace, call `extract_file(path, source, language)` from `vvaharness.context_graph_sdk.extractors.extract`.

### 4. Implement the smallest correct change

Refine a query pattern first; then add a descriptor hook; then a bounded post-pass when a query cannot express the context; change a shared AST helper only for cross-language behavior; decide in resolution when the decision needs the symbol table, imports, owners or target labels. Avoid broad fallback matching: leave an ungrounded fact unresolved.

### 5. Add focused fixtures and negative cases

- Extend the shared fixture in `tests/context_graph/extractors/fixtures.py` only when the construct belongs in it; use a separate small fixture for an edge case that would hide the main contract. Keep multibyte text at the start of each fixture, so UTF-8 offset handling stays covered.
- Add direct assertions in `test_extract.py` or `test_languages.py`, with negative assertions for operator noise, built-ins, unrelated names, wrong owners, malformed syntax and unsupported variants, and a resolution test in `tests/context_graph/resolution/` when the change creates or removes relationships.

### 6. Review and update the golden file

`tests/context_graph/extractors/all_languages.golden.json` locks the normalized records of every language fixture. It omits exact content, documentation and annotations, so focused assertions must cover them. Read the golden test failure first, and regenerate only after the focused assertions prove the intended behavior. Rebuild the file from `normalized_extraction(language)` (in `tests/context_graph/extractors/test_golden.py`) for each language in `sorted(BY_LANGUAGE)`, written with `json.dumps(..., indent=2)` and a trailing newline. Keep its `_license` entry, which the test removes before it compares. Then run `git diff` on the file.

Each changed record must match the approved behavior; never accept a broad rewrite because the output is deterministic.

### 7. Validate downstream graph behavior

Run the resolution and workspace tests. Check ownership, import, call, spawn, delegate, heritage, override, `USES` and `ACCESSES` edges for a new false edge to an unrelated symbol. Run `tests/context_graph/analysis/test_architecture_baseline.py` only when you change the `analysis` package: it ranks flows in a synthetic codebase and does not read extraction output.

### 8. Check a representative repository

Use one repository dominated by the affected language, plus two controls from other language families for a change to shared routing, AST helpers, binding inference or resolution. Analyze the same revision in a fresh workspace with the same pins, then check:

- Expected facts: each fact from step 1 is present (query it with `scripts/context_graph.py ... cypher`, for example `"MATCH (o)-[:HAS_METHOD]->(m) RETURN o.name, m.name"`), and no forbidden fact appears.
- Schema: `diff <scratch-dir>/base-schema.json <scratch-dir>/candidate-schema.json` shows only the intended changes, and every new diagnostic has an explanation.
- Determinism: two fresh workspaces from the same source give equal fingerprints.
- Ranking: when processes change, assert named top results and pairwise order in a test, not exact scores.

A language-specific change must not alter the other languages in the golden file.

### 9. Revert a change that does not generalize

Reduce or revert the change when counts rose while precision fell, you relaxed a threshold, or two iterations changed the same logic with no gain. Keep the hard grounded cases.

## Add a language configuration

A language needs all of these changes:

1. Add an exact `==` grammar pin to the dependencies in `pyproject.toml`, unless a bundled language pack already provides the grammar. The engine's tests are written against those versions.
2. Add a `LanguageRuntimeSpec(name, distribution, module, entry, query_asset, entry_arguments)` to `SUPPORTED_LANGUAGES` in the `extractors` package. `distribution` is the package whose version the engine records; `entry_arguments` passes the language name to a pack that bundles several grammars.
3. Map the file extensions in the `discovery` package.
4. Add `extractors/queries/<language>.scm`, with the license header of an existing query file (each line starts with `;`). The package-data glob in `pyproject.toml` already ships every `*.scm` there.
5. Add a `LanguageDescriptor` to `LANGUAGE_DESCRIPTORS` in the `extractors` package, and a module in `extractors/languages/` only when a hook or post-pass needs one.
6. Add an independent UTF-8 fixture and a `BY_LANGUAGE` entry in `tests/context_graph/extractors/fixtures.py` (the mixed-language resolution test builds its graph from it), focused assertions for what the language has, and resolution tests for its import, module and heritage conventions.
7. Regenerate the golden file (step 6) and review the diff.
8. Update the three tests that list languages by hand: `test_all_seventeen_configurations_have_queries_and_descriptors` (`test_extract.py`), `test_analysis_components_pin_parser_and_grammars` (`test_runtime.py`) and `ALL_CONFIGURATIONS` in `tests/context_graph/discovery/test_languages.py`.
9. Update every text that states the language count or list: find them with `git grep -n -i -e '17 language' -e '17 supported' -e '17 tree-sitter' -e '17 configurations' -e seventeen -- docs vvaharness tests`, and update the list in [Code graph](../architecture.md#code-graph).
10. Run the [Verification ladder](#verification-ladder) and the representative-repository check (step 8).

Two configurations may share one query file, and both get tests. TSX shares the TypeScript query.

## Qualify a grammar or Tree-sitter upgrade

Treat every parser or grammar upgrade as an extraction change: a new version can rename nodes. Record the old and new version of each package, inspect the changed AST shapes (step 3), and run the extractor tests (they compile every query against its grammar and check the golden file), `test_runtime.py` (determinism, per-file failure isolation, timeouts, crashes, oversized results), the resolution tests and the whole engine suite. Analyze one medium or large repository in each affected language, and confirm no native crash and no leaked worker process. Change the pins in `pyproject.toml` and the expectations in `test_analysis_components_pin_parser_and_grammars` only after every check passes.

## Verification ladder

Run the narrowest level first and stop on a failure. Run the engine suite, lint and types before you submit; the whole-suite run skips the scale tests.

| Level | Command |
| --- | --- |
| Focused extractor behavior | `uv run --extra dev pytest -q tests/context_graph/extractors/test_extract.py tests/context_graph/extractors/test_languages.py tests/context_graph/extractors/test_golden.py` |
| Workers and determinism | `uv run --extra dev pytest -q tests/context_graph/extractors/test_runtime.py` |
| Resolution and graph integration | `uv run --extra dev pytest -q tests/context_graph/resolution tests/context_graph/workspace/test_analyze.py` |
| Whole engine suite | `uv run --extra dev pytest -q tests/context_graph` |
| Scale (derivation, persistence or graph-size changes only) | `CONTEXT_GRAPH_RUN_SCALE_BENCHMARKS=1 uv run --extra dev pytest -q tests/context_graph/analysis/test_leiden.py` and `CONTEXT_GRAPH_RUN_FIXED_LOADS=1 uv run --extra dev pytest -q tests/context_graph/backends/test_production_loads.py` |
| Lint and types | `uv run ruff check vvaharness/context_graph_sdk tests/context_graph` and `uv run pyright vvaharness/context_graph_sdk` |

Run the full repository suite once, when the change is complete. In a change review, include the source examples, grammar versions, AST output for each new pattern, the golden and schema diffs, new diagnostics, the determinism result, the control repositories, and the commands you ran or skipped.
