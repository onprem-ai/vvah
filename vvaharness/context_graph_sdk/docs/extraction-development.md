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

# Extraction Development and Benchmark Guide

Use this process when adding a language, expanding a Tree-sitter query, changing extraction or resolution behavior, or qualifying a parser/grammar upgrade. The goal is not to produce more graph data; it is to produce more correct, useful, deterministic graph facts without regressing other languages.

Source paths below are relative to `vvaharness/context_graph_sdk/`; test paths are relative to the repository root. Run commands from a source checkout after `uv sync`.

## Core rules

1. Ground every expected fact in source code.
2. Start with the smallest fixture that proves the behavior and its negative cases.
3. Put logic in the narrowest existing layer that can own it.
4. Change one behavior at a time and measure before and after.
5. Treat raw node and edge counts as diagnostics, not quality scores.
6. Never improve a benchmark by adding repository-specific logic, weakening assertions, or deleting hard cases.
7. Reanalyze from the same immutable source revision in a fresh workspace when comparing graph output.
8. Keep all work bounded and deterministic.

## Understand the extraction pipeline

The production path is:

1. `discovery/languages.py` maps a file to a language name.
2. `extractors/runtime.py` loads the pinned grammar and compiled query asset.
3. `extractors/extract.py` routes query captures into immutable extraction records.
4. `extractors/descriptors.py` supplies language-specific visibility, filtering, annotation, and post-processing hooks.
5. `extractors/bindings.py` derives bounded type-binding records from the parsed tree.
6. `resolution/runner.py` resolves imports, calls, spawns, delegates, heritage, assignments, types, MRO, and overrides in a fixed order.
7. `graph/builder.py` converts the records and resolved facts into graph nodes and relationships.
8. Derived communities and processes consume the resolved graph.

A change in an earlier stage can affect every later stage. For example, adding a Method can change ownership edges, call resolution, communities, processes, and ranking.

## Choose the correct extension layer

Use the first layer that can express the behavior clearly:

| Need                                                     | Preferred location                                                      |
| -------------------------------------------------------- | ----------------------------------------------------------------------- |
| Recognize a syntax construct                             | `extractors/queries/<language>.scm`                                     |
| Change public/exported detection                         | `extractors/descriptors.py`                                             |
| Filter calls or supplement annotations                   | A `LanguageDescriptor` hook                                             |
| Reclassify or synthesize records using AST context       | `extractors/languages/<family>.py` post-pass                            |
| Add grammar-independent AST behavior shared by languages | `extractors/analysis.py` or `extractors/bindings.py`                    |
| Decide an edge using imports, symbols, owners, or types  | `resolution/`                                                           |
| Add a new canonical symbol category                      | `symbols.py`, records, graph mapping, queries, and structured selectors |
| Change graph-only analysis or ranking                    | `analysis/`, not extraction                                             |

Do not add language-name branches to the shared routing loop when a descriptor or post-pass can own the behavior. Move logic into a shared helper only after at least two languages need the same semantics.

## Query capture contract

`extractors/extract.py` recognizes these capture families:

| Record     | Required captures                                  | Optional captures                                              |
| ---------- | -------------------------------------------------- | -------------------------------------------------------------- |
| Symbol     | `@name`, one `@definition.<kind>`                  | ownership, annotations, signature, docs inferred from AST      |
| Import     | `@import`, `@import.source`                        | `@import.alias`                                                |
| Call       | `@call`, `@call.name`                              | `@call.receiver`                                               |
| Spawn      | `@spawn`, `@spawn.target` or `@spawn.name`         | `@spawn.receiver`                                              |
| Delegate   | `@delegate`, `@delegate.target`                    | `@delegate.receiver`                                           |
| Assignment | `@assignment`, `@assignment.property`              | `@assignment.receiver`                                         |
| Heritage   | `@heritage` or `@heritage.impl`, `@heritage.class` | `@heritage.extends`, `@heritage.implements`, `@heritage.trait` |

Important constraints:

- Symbol routing requires `@name`; nameless grammar captures do not create symbols unless a post-pass deliberately synthesizes one.
- Use the existing labels in `_DEFINITION_LABELS` and `SYMBOL_CATEGORY_LABELS` unless a genuinely new public graph category is required.
- Import, spawn, delegate, call, and assignment branches stop processing that query match. Do not combine unrelated record families in one pattern and assume all captures will be routed.
- Query assets conventionally keep one top-level pattern per line. The query compilation test compares Tree-sitter's pattern count with lines beginning with `(`.
- Source lines are zero-based. Preserve exact UTF-8 byte slicing and do not calculate offsets from decoded character indexes.
- A definition's `content` is its exact syntax-node text. Signatures, docs, annotations, owners, and type bindings are separate fields.
- Duplicate definitions and overloads require deterministic distinct IDs. Do not introduce ordering-dependent disambiguators.
- The shared deduplication pass runs before language post-passes. A post-pass must avoid adding duplicate semantic records; the final ID pass disambiguates identities but does not decide which duplicate fact is correct.
- Tree-sitter can return a partial tree containing error nodes. A successful parse call does not prove that every intended construct was recognized.

## When reanalysis is required

A full reanalysis is required after changing any of these:

- language detection or file inclusion;
- a grammar dependency or runtime specification;
- a query asset, descriptor, AST helper, post-pass, or type-binding rule;
- an extraction record or symbol identity rule;
- import, call, heritage, MRO, assignment, or type resolution;
- graph labels, properties, relationships, communities, or processes.

Documentation-only changes and query-time result formatting do not require reanalysis. Always use a fresh workspace when evaluating an ingestion change so stale accepted snapshots cannot affect the result.

## Workflow for an extraction change

### 1. Write the behavioral contract

Before editing a query, record:

- the language and syntax being added or corrected;
- the expected record family, label, owner, path, and line;
- expected downstream relationships;
- at least one negative case that must not produce a fact;
- whether the change is language-specific or should generalize;
- whether a full reanalysis is required;
- the focused and real-repository acceptance criteria.

Prefer observable facts such as “a method named `run` owned by `Worker`” over a target percentage increase in Method count.

### 2. Establish a baseline

Run the focused tests before changing code:

```text
uv run pytest tests/context_graph/extractors/test_extract.py tests/context_graph/extractors/test_languages.py
uv run pytest tests/context_graph/extractors/test_golden.py
```

For a real-repository comparison, record:

- exact repository revision;
- current vvaharness commit;
- Python version and operating system;
- grammar and Tree-sitter package versions;
- file, node, and unique relationship counts;
- extraction diagnostics;
- the specific expected and forbidden facts in the battery;
- the exact commands and query limits.

Use a committed source revision or `git archive`, not an unrelated dirty worktree. Store raw databases and command output under `/tmp`, not in the repository.

A reproducible SDK run uses an isolated workspace and explicit project ID:

```bash
WORKSPACE=/tmp/context-graph-sdk-benchmarks/<case>-baseline
uv run python scripts/context_graph.py --workspace "$WORKSPACE" \
  analyze /path/to/immutable/source <project-id> --json --no-progress \
  > /tmp/<case>-baseline-summary.json
uv run python scripts/context_graph.py --workspace "$WORKSPACE" \
  schema <project-id> > /tmp/<case>-baseline-schema.json
```

Repeat with a different candidate workspace after the change. Do not reuse the baseline workspace. `Workspace.analyze()` does not yet expose extraction diagnostics, so contributor benchmarks that need diagnostic counts must also run `extract_repository()` or `run_builtin_ingestion()` in a focused test or collector.

### 3. Inspect the pinned grammar AST

Do not infer node and field names from another grammar version or from syntax alone. Inspect the exact pinned grammar:

```bash
uv run python - <<'PY'
from tree_sitter import Parser
from vvaharness.context_graph_sdk.extractors.runtime import load_language

language = "python"
source = b"class Demo:\n    def run(self):\n        return 1\n"
tree = Parser(load_language(language)).parse(source)
print(tree.root_node)
PY
```

Use a minimal positive example and then inspect variants such as nesting, annotations, generics, receivers, aliases, and multiline forms. Add malformed or noise syntax when the proposed query could overmatch.

Do not enable Tree-sitter's `progress_callback`; the project deliberately uses subprocess deadlines because native callback crashes have occurred on non-trivial input.

### 4. Implement the smallest correct change

Prefer this order:

1. Add or refine a declarative query pattern.
2. Add a descriptor hook when export/filter behavior differs.
3. Add a bounded language post-pass when the query cannot express the required context.
4. Change shared AST helpers only for behavior that is demonstrably cross-language.
5. Move classification to resolution when the answer depends on the symbol table, imports, owners, or target labels.

Avoid broad fallback matching. A fact that cannot be grounded should remain unresolved rather than attach to a similarly named local symbol.

### 5. Add focused fixtures and negative cases

For an existing language:

- Extend the independently authored source in `tests/context_graph/extractors/fixtures.py` only when the construct belongs in the shared language fixture.
- Add direct assertions in `test_extract.py` or `test_languages.py` for the new behavior.
- Add negative assertions for operator noise, built-ins, unrelated names, wrong owners, malformed syntax, or unsupported variants.
- Keep multibyte text before symbols so UTF-8 offset coverage remains effective.
- Add resolution tests when the change should produce or suppress graph relationships.

Use a separate small test fixture instead of expanding the all-language fixture when the syntax is an edge case that would obscure the main contract.

### 6. Review and update the golden intentionally

`tests/context_graph/extractors/all_languages.golden.json` locks normalized records for all 17 configurations. It includes identities, labels, paths, lines, visibility, ownership, signatures, calls, imports, assignments, spawns, delegates, heritage, and type bindings. Focused tests still need to cover fields omitted by the normalizer, such as exact content, documentation, and annotations.

First run the golden test and inspect the failure. Regenerate only after focused assertions prove the intended behavior:

```bash
uv run python - <<'PY'
import json
from pathlib import Path

from tests.context_graph.extractors.fixtures import BY_LANGUAGE
from tests.context_graph.extractors.test_golden import normalized_extraction

output = {
    language: normalized_extraction(language)
    for language in sorted(BY_LANGUAGE)
}
Path("tests/context_graph/extractors/all_languages.golden.json").write_text(
    json.dumps(output, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
PY
```

Then inspect the complete golden diff. Every changed record must correspond to the approved behavior. Never accept a broad snapshot rewrite simply because the new output is deterministic.

### 7. Validate downstream graph behavior

Extraction records are not the final product. Run the relevant resolution and graph tests:

```text
uv run pytest tests/context_graph/resolution
uv run pytest tests/context_graph/analysis/test_architecture_baseline.py
uv run pytest tests/context_graph/workspace/test_analyze.py
```

Check both positive and negative behavior:

- ownership and `DEFINES`/`HAS_METHOD`/`HAS_PROPERTY` edges;
- imports and aliases;
- calls, spawns, and delegates;
- heritage, structural interfaces, MRO, and overrides;
- type properties and `USES`/`ACCESSES` edges;
- process contents and ranking when call topology changes;
- no new false-positive edges to unrelated files or symbols.

### 8. Run a real-repository battery

Use at least one repository dominated by the affected language. For changes to shared routing, AST helpers, binding inference, or resolution, add at least two unaffected languages as regression controls.

A battery should contain three to five independently grounded scenarios. Each scenario should mix:

- public entry points;
- owned methods or fields;
- internal helpers;
- cross-file or cross-package relationships;
- hard negative cases likely to trigger false matches.

Suggested committed specification format:

```markdown
# <Project> Extraction Battery

Repository: <URL or local project>
Revision: <immutable commit>
Primary language: <language>

## Scenario 1: <behavior>

Expected symbols:

- `<Label> <name>` — `<path>:<line>` — <why it matters>

Expected relationships:

- `<source>` — `<TYPE>` → `<target>` — <evidence>

Forbidden facts:

- `<source>` — `<TYPE>` → `<target>` — <why this would be false>
```

Store reusable battery specifications under `vvaharness/context_graph_sdk/docs/benchmarks/` when introduced. Keep raw workspaces and result dumps under `/tmp/context-graph-sdk-benchmarks/`. Commit only grounded specifications and concise reviewed baselines.

Score a battery with:

- **Expected fact recall:** expected facts present / expected facts total. Committed scenarios must retain 100% of their approved expected facts.
- **Forbidden-fact violations:** must remain zero.
- **Diagnostic count:** every new diagnostic must be explained; target zero for the battery corpus.
- **Determinism:** three runs from the same source revision must produce identical normalized facts and ranking order.
- **Ranking quality:** when processes are affected, assert named top-K coverage and pairwise ordering instead of exact floating-point scores.
- **Count deltas:** report label and relationship counts for diagnosis only; they do not determine pass/fail by themselves.

Compare baseline and candidate output from the same source archive, dependency pins, query limits, and fresh workspace. A language-specific improvement must not regress the all-language golden. A shared change must also pass independent repositories or fixtures from other language families.

### 9. Apply the drift and gaming guard

Before accepting a change, answer these questions:

- Does the change solve a documented missing or incorrect fact?
- Would the algorithm make sense for another repository using the same syntax?
- Did any expected fact disappear?
- Did any forbidden fact appear?
- Did the golden change outside the intended language or construct?
- Did raw counts improve while precision became worse?
- Are thresholds being relaxed merely to make the result pass?
- Have two iterations changed the same logic without measurable improvement?

If any answer indicates drift or gaming, stop and reduce or revert the change. Keep difficult grounded cases; do not remove them to improve a score.

## Adding a new language configuration

A new language requires all of the following:

1. Add an exact grammar dependency to the root `pyproject.toml`.
2. Add a `LanguageRuntimeSpec` in `extractors/runtime.py` with the distribution, import module, entry point, and query asset.
3. Add file-extension or filename detection in `discovery/languages.py`.
4. Add `extractors/queries/<language>.scm` using the shared capture contract.
5. Add a `LanguageDescriptor` in `extractors/descriptors.py`.
6. Add a small language module only if descriptor callbacks or post-processing are required.
7. Add an independently authored UTF-8 fixture and `BY_LANGUAGE` entry in `tests/context_graph/extractors/fixtures.py`.
8. Add focused assertions for symbols, visibility, owners, imports, calls, concurrency records, assignments, heritage, annotations, and types that the language supports.
9. Update the exact all-language golden after reviewing the diff.
10. Update `test_analysis_components_pin_parser_and_grammars()` with the exact package version.
11. Add resolution tests for the language's import/module and heritage conventions.
12. Add a mixed-language graph assertion if the language introduces a relationship family or symbol category.
13. Update the supported-language list in the Code graph section of `docs/architecture.md` and the language count wherever the docs state it (`docs/SKILLS.md`, `docs/limitations.md`). The `context_graph_sdk/extractors/queries/*.scm` package-data glob already ships the new query asset.
14. Run the full verification ladder and a real-repository battery.

If two grammar configurations share one query asset, keep one authoritative asset and test both configurations rather than duplicating the query.

## Qualifying a grammar or Tree-sitter upgrade

Treat every parser or grammar upgrade as an extraction change, even when no query file changes.

1. Record the old and proposed package versions.
2. Load every configured grammar and compile every query.
3. Inspect changed AST shapes for affected constructs.
4. Run the exact all-language golden and all specialized extractor tests.
5. Run sequential and concurrent extraction determinism tests.
6. Run worker timeout, crash, oversized-result, and cleanup tests.
7. Analyze at least one medium or large real repository for affected languages.
8. Confirm zero new native crash reports and no leaked worker processes.
9. Run resolution, architecture-ranking, full-suite, and build verification.
10. Update pins and analysis-component expectations only after all gates pass.

Do not rerun known unsafe native crash probes merely to reproduce a previously established failure.

## Verification ladder

Run the narrowest applicable level first and stop on failure.

### Focused extractor behavior

```text
uv run pytest tests/context_graph/extractors/test_extract.py tests/context_graph/extractors/test_languages.py
uv run pytest tests/context_graph/extractors/test_golden.py
```

### Worker and deterministic execution

```text
uv run pytest tests/context_graph/extractors/test_runtime.py
```

### Resolution and graph integration

```text
uv run pytest tests/context_graph/resolution
uv run pytest tests/context_graph/analysis/test_architecture_baseline.py
uv run pytest tests/context_graph/workspace/test_analyze.py
```

### Full project verification

```text
uv run ruff format --check vvaharness/context_graph_sdk tests/context_graph
uv run ruff check vvaharness/context_graph_sdk tests/context_graph
uv run pyright
uv run pytest
uv build
```

### Release-only scale checks

Run these only when the change affects graph scale, derivation, persistence, or release qualification:

```text
CONTEXT_GRAPH_RUN_SCALE_BENCHMARKS=1 uv run pytest tests/context_graph/analysis/test_leiden.py
CONTEXT_GRAPH_RUN_FIXED_LOADS=1 uv run pytest tests/context_graph/backends/test_production_loads.py
```

## Evidence to include in a change review

- Problem and grounded source examples.
- Exact grammar versions and the vvaharness commit.
- AST evidence for each new query pattern.
- Focused positive and negative tests.
- Reviewed golden diff.
- Baseline and candidate battery scores.
- Label and unique relationship count deltas with explanations.
- Extraction diagnostics before and after.
- Determinism result across repeated runs.
- Cross-language regression controls.
- Commands executed and anything skipped.
- Remaining unsupported syntax or known ambiguity.

A change is complete only when the expected source facts are present, forbidden facts remain absent, downstream graph behavior is correct, repeated output is deterministic, and the full verification required for its scope passes.
