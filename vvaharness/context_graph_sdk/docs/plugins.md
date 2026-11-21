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

# Trusted plugins

This page is the engine's internal plugin contract. A scan reaches it through the
vvaharness plugin seam (`vvaharness/sdk/`), which documents the reference Semgrep
enricher and the harness limits (at most 16 plugins per scan). A scan registers no
correlation providers.

All plugins are trusted, in-process Python components. Deadline checks are
cooperative: callbacks must return control before the runner can observe a
deadline or cancellation, so a hung callback can block analysis. There are no
trust or permission tiers and no package scanning: project-local enrichers are
supplied explicitly to `Workspace.analyze(..., plugins=...)`; correlation
providers are fixed when the `Workspace` is constructed.

Capability protocols live in `vvaharness.context_graph_sdk.plugins`; contexts live
in `vvaharness.context_graph_sdk.pipeline`. Every plugin exposes
`PluginMetadata(phase, priority, name, version)` and executes in
deterministic order: phase, then priority, then stable name.

| Capability            | Method                                                         | Registered through                       |
| --------------------- | -------------------------------------------------------------- | ---------------------------------------- |
| `GraphEnricher`       | `enrich(PluginContext) -> GraphMutation`                       | `analyze(plugins=...)`                   |
| `CorrelationProvider` | `correlate(CorrelationContext) -> tuple[CorrelationEdge, ...]` | `Workspace(correlation_providers=...)`   |
| `LanguageExtractor`   | `extract(RepositoryWalk) -> ExtractionResult`                  | built-in language pipeline               |
| `ProjectExtractor`    | `extract(RepositoryWalk) -> ProjectConfig`                     | built-in manifest/configuration pipeline |
| `IndexProvider`       | `build(IndexContext) -> None`                                  | post-analysis index seam (unused)        |

## Local enrichers

A `GraphEnricher` reads the candidate project graph and returns one
`GraphMutation` of project-local nodes and edges. Its phase must be
`PluginPhase.PRE_DERIVATION` or `PluginPhase.POST_DERIVATION`:

- `POST_DERIVATION` (default choice) runs after communities and processes
  are derived, so scanner findings cannot affect community or process
  rankings.
- `PRE_DERIVATION` runs before derivation for plugins whose relationships
  are intended to influence those algorithms.

`PluginContext` supplies `project` metadata, the current immutable `graph`
snapshot, a bounded `source_reader` (repository-relative paths only, 10 MiB
cap), a `reporter` for logs and diagnostics, `configuration`, and
cancellation/deadline state.

An enricher may synchronously launch a one-shot external analyzer when the
enricher owns the complete bounded execution. It must use no more than the
remaining plugin deadline, bound captured output and every other resource,
terminate and reap the complete process tree on every exit path, and finish all
external activity before `enrich()` returns. This exception does not provide a
generic process manager or executable capability through `PluginContext`.
Because plugins are trusted and callbacks are synchronous, the runner cannot
interrupt a blocked callback; the enricher must enforce its own timeout and
cleanup. Graph rollback cannot reverse filesystem, network, or other external
side effects, so an active enricher should avoid them beyond its contained
one-shot analysis and temporary artifacts.

```python
from vvaharness.context_graph_sdk import (
    GraphEdge,
    GraphMutation,
    GraphNode,
    PluginContext,
    PluginMetadata,
    PluginPhase,
    freeze_properties,
)


class ScannerPlugin:
    metadata = PluginMetadata(PluginPhase.POST_DERIVATION, 10, "scanner", "1")

    def enrich(self, context: PluginContext) -> GraphMutation:
        target = next(
            node
            for node in context.graph.nodes
            if node.properties.to_dict().get("filePath") == "src/main.go"
        )
        finding = GraphNode(
            context.project.project_id,
            "scanner:finding:1",
            ("Finding", "Security"),
            freeze_properties({"severity": "high"}),
        )
        edge = GraphEdge(context.project.project_id, target.id, "FLAGGED_BY", finding.id)
        return GraphMutation(context.project.project_id, (finding,), (edge,))
```

Custom labels, relationship types, and properties are persisted and appear
in `graph.schema()` and raw Cypher. A scanner should resolve file/line
findings to the narrowest containing symbol and leave ambiguous matches
unresolved. The reference Semgrep enricher (`vvaharness/plugins/semgrep/`)
demonstrates a bounded active analyzer, deterministic evidence, and one-call
publication.

Execution is transactional and bounded:

- At most 64 local plugins per analysis; the whole plugin run shares a
  300-second deadline. Derivation between the two phases does not count
  against it.
- Per plugin: 10,000 added nodes, 20,000 added edges, 20,000 removals;
  50,000 total mutations per run.
- Mutations are buffered and validated (identity, project locality, edge
  endpoints) before they are applied; each successfully validated plugin is
  visible to later plugins in deterministic order.
- The runner stamps every added node and edge with reserved `pluginName` and
  `pluginVersion` properties from `PluginMetadata`. Matching caller values are
  accepted, but conflicting values fail the analysis. Each executed plugin is
  also recorded in `AnalysisVersion.components` as
  `plugin:<phase>:<name>` with its declared version.
- A failing plugin or invalid mutation raises `PluginError` (with plugin
  name and phase) and rejects the entire candidate: nothing is published
  and the previously accepted snapshot stays intact.

## Correlation providers

A `CorrelationProvider` runs on every `analyze()` after local derivation.
`CorrelationContext` supplies the candidate snapshot, the accepted peer
`ProjectSnapshot` records, and a bounded read-only `graph_reader` for
querying accepted peer databases. Providers return `CorrelationEdge` values
whose `NodeRef` endpoints connect the candidate project to an accepted
target project, with provider name/version, confidence in `[0, 1]`, a
required reason, and optional structured evidence.

Requirements enforced before publication:

- Every edge must touch the candidate project, and both endpoints must
  exist in their snapshots (validated against the graphs).
- Correlations must be grounded in authoritative identities (module,
  package, or schema coordinates) before symbol-level evidence; fuzzy
  name-only edges are prohibited by policy.
- Providers must resolve symmetrically: the same pair of projects produces
  the same correlation regardless of which project is analyzed second.
- Bounds (`ProviderRunLimits` defaults): at most 32 registered providers;
  per analysis, `max_edges_per_provider=1000`, `max_total_edges=5000`,
  `max_reader_queries=256`, `max_rows_per_query=1000`,
  `max_total_rows=10000`. Exceeding a bound fails the analysis.
- Correlation providers share their own 300-second deadline, which starts
  when correlation starts.

A provider failure or invalid edge raises `PluginError` and leaves every
accepted snapshot and correlation unchanged.

## Correlation provider lifecycle

Provider name and version ownership is persisted for every accepted project
snapshot and correlation. At workspace initialization and before every analysis (including a new unrelated project), the workspace verifies all accepted provider manifests and owned correlations against the complete registered name/version set. Missing or changed providers fail before candidate mutation or
publication; omission never silently drops accepted correlations.

Provider name and exact version are workspace-stable. Mixed-version accepted
edges are not allowed: changing or removing a provider requires creating a new
workspace/catalog and reanalyzing its projects with the new stable provider set;
ordinary `analyze()` does not perform that rebuild.

## Structured correlation traversal

`CodeGraph.correlations()` is bounded and project-local at its source. It
returns the persisted relationship direction unchanged (`source`, `target`,
and whether the queried endpoint is the source or target), provider
name/version, confidence, reason, evidence, and the related accepted
snapshot. It does not expose federated raw Cypher.

The manager resolves correlation metadata and target locators in one catalog
read transaction, acquires target snapshot leases before allowing
publication/GC to proceed, and releases them after optional target context
queries. A missing target path is re-resolved once and then raises a
snapshot lifecycle error. Optional context continuation
(`target_context_limits=...`) is performed only for symbol-like targets;
Module, File, Dependency, and other non-symbol endpoints retain their
correlation metadata with `context=None`.

## Index providers

`IndexProvider` is a seam for BM25/regex/vector indexes. Its lifecycle contract
exists (immutable accepted snapshot, provider-owned artifact location,
fingerprint and bounded readers via `IndexContext`), but no search
implementation ships and index failures must never affect the graph.
