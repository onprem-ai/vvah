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

# Engine plugins

Add nodes and edges to the code graph, or link two analyzed projects, with a trusted Python plugin that runs inside the engine.

> [!NOTE]
> An engine plugin is not an SDK plugin. To extend a scan from Python, see [Write a plugin](../sdk.md#write-a-plugin).

> [!WARNING]
> A plugin is trusted code that runs in-process with host privileges: no sandbox, no permission tier, no package scanning. The runner cannot interrupt a blocked callback, so a hung plugin hangs the analysis. Load only reviewed code.

## Plugin capabilities

Every plugin exposes `metadata`, a `PluginMetadata(phase, priority, name, version)`, and runs by phase, then `priority` (lower first), then `name`. The protocols are in `vvaharness.context_graph_sdk.plugins`; registration is explicit.

| Capability | Method | Registered through |
| --- | --- | --- |
| `GraphEnricher` | `enrich(PluginContext) -> GraphMutation` | `Workspace.analyze(..., plugins=...)` |
| `CorrelationProvider` | `correlate(CorrelationContext) -> tuple[CorrelationEdge, ...]` | `Workspace(..., correlation_providers=...)` |

`LanguageExtractor` and `ProjectExtractor` are built in (see [the extraction workflow](extraction-development.md#workflow-for-an-extraction-change)). The engine never calls `IndexProvider`.

## Local enrichers

A `GraphEnricher` reads the candidate graph and returns one `GraphMutation` of project-local nodes and edges, such as scanner findings. It runs once per `analyze()` and sees the graph after earlier plugins' changes. Use `PluginPhase.POST_DERIVATION` by default: it runs after communities and processes are derived, so your nodes do not change their ranking. Use `PRE_DERIVATION` only when your edges must shape them.

`PluginContext` carries `project`, the immutable `graph`, `source_reader`, `reporter`, `cancellation`, `configuration` (always empty) and `deadline_monotonic` (a `time.monotonic()` timestamp). `source_reader.read_text(relative_path, max_bytes)` reads repository files up to 10 MiB.

Example: add one finding node and link it to the first `File` node.

```python
from vvaharness.context_graph_sdk import (
    GraphEdge, GraphMutation, GraphNode, PluginContext, PluginMetadata, PluginPhase,
    Workspace, freeze_properties,
)
from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory


class ScannerPlugin:
    metadata = PluginMetadata(PluginPhase.POST_DERIVATION, 10, "scanner", "1")

    def enrich(self, context: PluginContext) -> GraphMutation:
        file_node = next(n for n in context.graph.nodes if "File" in n.labels)
        pid = context.project.project_id
        finding = GraphNode(pid, "scanner:finding:1", ("Finding",), freeze_properties({"severity": "high"}))
        return GraphMutation(pid, (finding,), (GraphEdge(pid, file_node.id, "FLAGGED_BY", finding.id),))


with Workspace("<workspace-dir>", ArcadeDBBackendFactory()) as workspace:
    graph = workspace.analyze("<repo-path>", "demo", [ScannerPlugin()])
```

Custom labels, relationship types and properties persist ([Project graph schema](schema.md#project-graph-schema)). Attach a finding to the narrowest containing symbol; leave an ambiguous match unresolved. The runner stamps `pluginName` and `pluginVersion` on every node and edge you add, and records each plugin in `AnalysisVersion.components` as `plugin:<phase>:<name>`. Shipped enrichers: `vvaharness/plugins/semgrep/` and `vvaharness/codegraph/security/`.

### Rules, limits and failures

The runner rejects a mutation that targets another project, adds an existing identity or removes an unknown one, uses a missing edge endpoint or leaves an edge on a removed node, uses a correlation type or a `ProjectSnapshot` or `NodeRef` label, or sets a conflicting `pluginName` or `pluginVersion`. Limits: 64 plugins per `analyze()`; a name of 128 characters, a version of 64 and a priority of -10,000 to 10,000; per plugin 10,000 nodes, 20,000 edges and 20,000 removals (50,000 in total); and 300 seconds for the plugin run, excluding derivation.

The runner checks the deadline before each plugin and after `enrich()` returns. The reporter holds at most 1,000 records. An invalid registry (not a `GraphEnricher`, duplicate name, other phase, value out of bounds) raises `ModelValidationError` before analysis starts. A plugin failure (exception, broken rule, exceeded limit or deadline) raises `PluginError` with `plugin_name`, `phase` and `context`; nothing is published, the accepted snapshot stays, and a scan stops on it.

An enricher may run one synchronous external analyzer, because a rollback cannot undo a side effect. The analyzer must stay inside the deadline, bound its output, end its whole process tree on every exit path and finish before `enrich()` returns.

## Correlation providers

A `CorrelationProvider` links the project under analysis to an accepted project, such as a caller and its dependency. It runs on every `analyze()` after local derivation; a scan registers none. Give it `PluginPhase.CORRELATION` and pass `correlation_providers=[...]` to `Workspace`.

`CorrelationContext` carries `candidate`, `accepted` (the other projects' snapshots), `graph_reader`, `reporter`, `configuration`, `cancellation` and `deadline_monotonic`. `graph_reader.query(locator, cypher, parameters, row_limit)` runs read-only Cypher on an accepted snapshot; a truncated result fails. Return `CorrelationEdge(source, relationship_type, target, provider_name, provider_version, confidence, reason, evidence)` values; the type is `CROSS_REPO_IMPORTS`, `CROSS_REPO_CALLS`, `CROSS_REPO_DEPENDENCY` or `SHARED_TYPE`.

The analysis fails when an edge names another provider or version, lacks exactly one existing endpoint in the candidate project, joins one project to itself, has `confidence` outside 0 to 1 or an empty `reason`, or repeats an earlier edge. The engine does not check that an edge rests on a module, package or schema identity, or that the result is the same in either analysis order: keep both in the provider.

Limits: 32 providers; 1,000 edges per provider and 5,000 per analysis; 256 reader queries, 1,000 rows per query and 10,000 rows per analysis; a 300-second deadline, separate from the plugin run.

## Lifecycle and traversal

The workspace stores each provider's name and version with every accepted correlation, and compares them with the registered providers at open and before each `analyze()`: a missing provider or changed version raises `PluginError`. To change or remove a provider, create a new workspace and analyze again.

`CodeGraph.correlations(selector, limits=None, *, target_context_limits=None)` returns the bounded correlations that touch one symbol. Each `CorrelationMatch` holds the edge fields, `queried_endpoint` (`source` or `target`) and the related `ProjectSnapshot`. Limits: [Structured operations](README.md#structured-operations). With `target_context_limits`, symbol targets also get a `context`.
