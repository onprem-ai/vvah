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

# Graph schema and DTO reference

Use this reference to know which labels, relationships, properties and DTOs a query or plugin can rely on. See also the [overview](README.md), [cypher.md](cypher.md) and [plugins.md](plugins.md).

## Mental model

A workspace holds immutable project graphs and one catalog database ([Physical workspace layout](README.md#physical-workspace-layout)). Each project graph is one complete snapshot of one repository analysis, and `CodeGraph` queries only the latest accepted snapshot of its project: a project query cannot reach another project or the catalog. The catalog records each project's accepted snapshot and the cross-project edges between `NodeRef` endpoints; traverse them with `CodeGraph.correlations()`.

## Conventions

| Topic | Rule |
|---|---|
| Names | DTO fields use `snake_case`. Persisted graph properties use `camelCase`. |
| Line numbers | `startLine`, `endLine`, `EntityReference` lines and `SymbolSelector.line` are zero-based. `PluginDiagnostic.line` is one-based. `line1` and `end1` on security nodes are one-based. |
| Open schema | Trusted plugins add labels, types and properties; `CodeGraph.schema()` reports them. |
| Custom names | With the shipped backend, a custom label or relationship type must match `[A-Za-z_][A-Za-z0-9_]*`. |

## Identity and property values

### IDs

- `ProjectId.value`: caller-owned stable project key, 1-128 characters matching `[A-Za-z0-9][A-Za-z0-9._-]*`.
- `SnapshotId.value`: opaque accepted-snapshot key with the same syntax; the engine creates a new one for each analysis.
- `GraphNode.local_id`: repository-local identity, at most 512 characters. Structural IDs use readable prefixes such as `file:`, `folder:` and `module:`; extracted symbols use a stable hash of their source identity.
- `GraphNode.id`: SHA-256 global node ID of `(project_id, local_id)`. The engine computes it when you omit it and validates it when you pass it.
- `GraphEdge.id`: SHA-256 edge ID of `(project_id, source_id, relationship_type, target_id, discriminator)`. The optional `discriminator` keeps parallel edges with the same endpoints and type distinct; built-in edges use the empty string.

The discriminator is not stored as a property; copy it into `properties` if a query must read it. `source_id` and `target_id` are global node IDs and must name nodes of the same snapshot. A correlation type is rejected on a `GraphEdge`; use `CorrelationEdge`. The graph fingerprint excludes snapshot IDs.

### Property values

`FrozenMap` is the immutable, key-sorted property map: build it with `freeze_properties(mapping)`, read it with `to_dict()`. Keys are non-empty strings. Values:

```text
str | int | finite float | bool | None | tuple[PropertyValue, ...] | FrozenMap
```

A tree has at most 8 nested levels and 10,000 entries and items in total.

## Project graph schema

### Properties on every persisted node

The backend adds these when it writes a snapshot: `id` (global node ID), `localId`, `projectId`, `snapshotId` (the snapshot that holds the node), `analysisVersion` (the vvaharness version that produced it) and `labels` (the full logical label set, including plugin labels). Every relationship carries `id` and `projectId`. Plugin nodes and relationships also carry `pluginName` and `pluginVersion` from their `PluginMetadata`, which a plugin cannot override; the system keys replace a plugin property of the same name.

A node with several labels is stored in a type named by its labels joined with `~`, a subtype of each label, so a query on any one label finds it. Keep label combinations short: the type name becomes part of the database file names and has no length bound, so a long name can exceed a file-system path limit.

### Built-in structural and derived nodes

Optional properties are absent when unavailable.

| Label | Purpose | Domain properties |
|---|---|---|
| `Project` | Root of one snapshot. | `name` (the repository directory name), `sourcePath`. `analyze()` sets no `sourceUrl` or `revision`. |
| `Folder` | Repository directory. | `name`, `filePath`. |
| `File` | A discovered file. | `name`, `filePath`, `language` (empty for an unknown type), `size`; optional `content` for documentation files, cut at 50,000 bytes. `content` is not a source corpus. |
| `Module` | Manifest, package or workspace module, or a source symbol in the Module category. | Manifest module: `name`, `version` (can be null; a synthetic workspace member has none), `filePath`, `language`, `source`. Source form: see below. |
| `Dependency` | A manifest dependency. | `name`, `source`; optional `version`, `devDep` (only when true), `scope`. |
| `Community` | Community derived from the call graph. | `name`, `modularity`, `size`. |
| `Process` | Manifest process, or derived execution flow. | Two shapes, below. |

`Process` has two shapes. A manifest process has `name`, `entryPoint`, `filePath`, `language` and `source`. A `File` reaches it through `DEFINES`. A derived flow has `name`, `entryPoint` (the local ID of its entry symbol), `entryPointScore`, `heuristicLabel`, `importance`, `stepCount`, `callerCount` and optional `crossCommunity` (only when true). Its steps point to it through `STEP_IN_PROCESS`.

Filter derived flows with `p.stepCount IS NOT NULL`.

### Source-symbol labels

Each symbol has one category label:

```text
Annotation  Class       CodeElement  Const        Constructor
Delegate    Enum        Function     Impl         Interface
Macro       Method      Module       Namespace    Property
Record      Static      Struct       Template     Trait
TypeAlias   Typedef     Union        Variable
```

Every source-symbol node has `name`, `filePath` (repository-relative), `startLine` and `endLine` (inclusive), `isExported` (language-aware public status; a test function or method in a test file is always false), `language`, `isTest` (the file path follows a recognized test convention) and `symbolLabels` (`['Symbol', <category>]`).

Optional properties: `kind`, `content` (the symbol text, not the whole file), `description`, `annotations` (a string), `signature`, `parameterCount` (only when greater than 0), `returnType` and `parameterTypes`. `parameterTypes` is one string of `name:type` pairs joined with `, `.

A built-in symbol has only its category as a database label, so `(n:Symbol)` matches only plugin nodes. To match any built-in symbol, test `'Symbol' IN n.symbolLabels`. The `Module` label covers manifest modules and source module symbols; `symbolLabels` tells them apart. `context()` and `impact()` skip a node whose only label is `Module`, so a plugin module needs the `Symbol` label to be selectable.

### Built-in project relationships

Arrows show the stored direction. Each relationship also carries `id` and `projectId`.

| Relationship | Source to target | Properties |
|---|---|---|
| `CONTAINS` | `Project` to a top-level `Folder` or `File`; `Folder` to a child; `File` to a symbol; an owner symbol to a member | none |
| `DEFINES` | `File` to a manifest `Module`, a manifest `Process` or a symbol | none |
| `IMPORTS` | `File` to `File`; `Folder` to `Folder` | none |
| `CALLS` | enclosing symbol, or `File`, to the symbol the call resolves to (a constructor call can resolve to a class) | `confidence` (always 0.8), `reason` (`tree-sitter call extraction`) |
| `SPAWNS` | enclosing symbol, or `File`, to a callable | `confidence` (always 0.9) |
| `DELEGATES_TO` | enclosing symbol, or `File`, to a callable | `confidence` (always 0.7) |
| `ACCESSES` | enclosing symbol, or `File`, to the accessed symbol | `accessKind` (always `write`) |
| `USES` | enclosing symbol, or `File`, to a type symbol | `reason` (`type-binding:<kind>`, for example `type-binding:constructor`) |
| `INHERITS` | child type to parent type | none |
| `IMPLEMENTS` | type to interface or trait | none |
| `DEPENDS_ON` | manifest `File` to `Dependency` | none |
| `MEMBER_OF` | root `Module` to a workspace member `Module`; symbol to `Community` | none |
| `HAS_METHOD`, `HAS_PROPERTY` | owner symbol to a callable member; owner symbol to a `Property` or `Const` | none |
| `OVERRIDES` | child method to ancestor method | none |
| `STEP_IN_PROCESS` | symbol to a derived `Process` | `step`, the one-based position in the flow |

A resolved call has a `File` source when no enclosing symbol exists, so do not assume every relationship joins two symbols; check `graph.schema().patterns`.

### Security graph

Every scan graph carries a security subgraph written by the security enricher: confirmed dangerous calls, taint sources and attacker-reachable entry points. A workspace built without it, such as one from `scripts/context_graph.py`, has none of these labels.

| Label | Purpose | Properties |
|---|---|---|
| `SecuritySink` | A confirmed dangerous call, with a second label for its category: `InjectionSink`, `MissingControl`, `InsecureSetting`, `Secret`, `WeakCrypto` or `DataExposure`. | `name`, `filePath`, `line1`, `callee`, `family`, `category`, `construction`, `symbol`, and the reach summary below. |
| `SecuritySource` | A confirmed taint source. | `name`, `filePath`, `line1`, `symbol`. |
| `SecurityEntryPoint` | A route, handler or other entry that an attacker can reach. | `name`, `kind`, `basis`, `filePath`, `line1`, `end1`, `symbol`. |
| `Cwe` | One CWE, shared by every sink that carries it. | `cwe`, `family`. |
| `SecurityScan` | One per analysis: what the enricher wrote, or why it wrote nothing. | `complete`, `sinkCount`, `entryPointCount`, `inferredCallCount`, `droppedCount`, `note`, `tool`. |

- `category` is `injection-sink`, `missing-control`, `insecure-setting`, `secret`, `weak-crypto` or `data-exposure`, matching the second label; [Sink families](../../vvaharness/codegraph/security/rules/README.md#sink-families) lists the families of each.
- `symbol` is a readable label of the enclosing symbol, empty when none.
- Reach summary on a sink: `reachStatus` (`reached`, `dispatch-unresolved`, `internal-only` or `import-time`), `reachEntry`, `reachHops`, `reachVia` and `reachPath` (lists).
- `SecurityScan.tool` is `vvah-security`. If the enricher fails, `complete` is false and `note` says why.
- The enricher caps sinks, sources, entry points and edges ([the caps](../../vvaharness/codegraph/security/rules/README.md#what-the-rules-give-a-scan)). `droppedCount` counts what the caps cut, and `complete` is then false.

| Relationship | Source to target | Meaning |
|---|---|---|
| `IN_SYMBOL` | `SecuritySink` or `SecuritySource` to its enclosing symbol | Present when the symbol is known. |
| `OPENS` | `SecurityEntryPoint` to a symbol | Present when the entry point maps to a symbol. |
| `CLASSIFIED_AS` | `SecuritySink` to `Cwe` | The sink's weakness class, when it has a CWE. |
| `INFERRED_CALL` | symbol to symbol | A call that the resolver missed, matched from import text. Property `basis` is `import-text`. |

### Semgrep graph

The Semgrep SDK plugin writes these elements when it has rules; the tools `GraphSemgrepFindings`, `GraphSemgrepTaintTrace`, `GraphSemgrepSinkCallers` and `GraphSemgrepCoverage` query them.

| Element | Carries or connects |
|---|---|
| `SemgrepScan` node, one | `complete`, `findingCount`, `errorCount`, `skippedCount`, `ruleCount`, `note`, `tool` (`semgrep`) |
| `SemgrepRule` node, one per rule | `name`, `ruleId`, `cweIds`, `vulnerabilityClasses` |
| `SemgrepFinding` node, one per result | `name`, `ruleId`, `filePath`, `semgrepStartLine`, `semgrepEndLine`, `fingerprint`, `severity`, `message` |
| `SemgrepLocation` node | `name`, `filePath`. The plugin creates one when a finding has no symbol and no `File` node to attach to. |
| `FLAGGED_BY` edge | The innermost existing symbol containing the line, else the `File` node, else a `SemgrepLocation` node, to the finding |
| `DETECTED_BY` edge | The finding, to its rule |
| `TRACE_TOUCHES` edge | The finding, to each traced symbol, with `step`, `role` (`source`, `intermediate`, `sink`), `filePath` and `startLine` |

The graph keeps at most 500 findings (the most severe stay; `note` says how many were dropped) and 20 trace steps for each. Semgrep reports representative taint routes, so an empty trace does not mean no flow exists.

## Correlation/catalog graph

`CodeGraph.cypher()` cannot read the catalog. `ProjectSnapshot` and `NodeRef` are catalog-only labels; `GraphSnapshot` rejects them in a project graph.

Catalog nodes: `ProjectSnapshot` (`key`, `projectId`, `snapshotId`, `databasePath`, `displayName`, `sourcePath`, `sourceUrl`, `revision`, `accepted`, `sdkVersion`, `components` as a JSON string), `NodeRef` (`key`, `nodeId`, `projectId`, `snapshotId`, `localId`: a pointer to a node, not a copy) and `ProviderManifest` (`projectId`, `snapshotId`, `providerName`, `providerVersion`).

A correlation edge joins `NodeRef` nodes of different projects. Types: `CROSS_REPO_IMPORTS`, `CROSS_REPO_CALLS`, `CROSS_REPO_DEPENDENCY`, `SHARED_TYPE`. It stores `key`, `sourceKey`, `targetKey`, `providerName`, `providerVersion`, `confidence` (0 to 1), a required `reason` and `evidence` (a JSON string in the catalog, a `FrozenMap` in `CorrelationEdge` and results). Direction is preserved: `queried_endpoint` says which side you selected.

## DTO reference

DTOs come from `vvaharness.context_graph_sdk`, fields in constructor order; `=` marks a default.

| DTO | Fields |
|---|---|
| `ProjectMetadata` | `project_id`, `display_name`, `source_path=None`, `source_url=None`, `revision=None` |
| `GraphNode` | `project_id`, `local_id`, `labels`, `properties=FrozenMap()`, `id=''` |
| `GraphEdge` | `project_id`, `source_id`, `relationship_type`, `target_id`, `discriminator=''`, `properties=FrozenMap()`, `id=''` |
| `GraphSnapshot` | `project`, `snapshot_id`, `analysis_version`, `nodes=()`, `edges=()` |
| `GraphMutation` | `project_id`, `nodes=()`, `edges=()`, `removed_node_ids=()`, `removed_edge_ids=()` |
| `CorrelationEdge` | `source`, `relationship_type`, `target`, `provider_name`, `provider_version`, `confidence`, `reason`, `evidence=FrozenMap()` |
| `GraphSchema` | `labels`, `relationship_types`, `node_property_keys`, `relationship_property_keys=()`, `patterns=()`, `node_count=0`, `relationship_count=0` |
| `SchemaPattern` | `source_label`, `relationship_type`, `target_label`, `count` |
| `PluginDiagnostic` | `code`, `message`, `path=None`, `line=None` (one-based) |

Other DTOs: `ProjectId` and `SnapshotId` (`value`), `AnalysisVersion` (`sdk_version`, `components=()`), `SnapshotLocator`, `SnapshotInfo`, `NodeRef` and `ProjectSnapshot` (catalog records), `QueryLimits` and `QueryWorkerResult` ([cypher.md](cypher.md)), `SymbolSelector`, `AnalysisProgress` and the context, impact and correlation results ([README](README.md)), and `PluginMetadata`, `PluginContext` and `CorrelationContext` ([plugins.md](plugins.md)).

`GraphMutation` cannot add and remove the same ID, and removing a node needs its edges removed explicitly. `GraphSnapshot` checks unique IDs, project ownership and existing endpoints. `SchemaPattern` reports the first label of a multi-label node. `GraphSchema.property_keys` is the union of node and relationship keys. For limits objects see [Structured operations](README.md#structured-operations).

`impact()` reads `ACCESSES`, `CALLS`, `DELEGATES_TO`, `DEPENDS_ON`, `IMPLEMENTS`, `IMPORTS`, `INHERITS`, `OVERRIDES`, `SPAWNS` and `USES`. `context()` also reads `DEFINES`, `HAS_METHOD`, `HAS_PROPERTY` and `STEP_IN_PROCESS`.

| Enum | Values |
|---|---|
| `NodeLabel` | `Project`, `File`, `Folder`, `Module`, `Dependency`, `Symbol`, `Community`, `Process`, `ProjectSnapshot`, `NodeRef` |
| `AnalysisPhase` | `discovery`, `configuration`, `extraction`, `resolution`, `graph_build`, `derivation`, `correlation`, `publication` |
| `PluginPhase` | `extraction`, `pre_derivation`, `post_derivation`, `correlation`, `index` |
| `RelationshipDirection`, `ImpactDirection` | `incoming`, `outgoing`; `upstream`, `downstream` |
| `CorrelationEndpointRole`, `TruncationReason` | `source`, `target`; `rows`, `bytes` |

## Compatibility guidance

Treat labels, directions, property names, DTO fields, enum values and line-number rules as compatibility-sensitive. Read `CodeGraph.schema()` to adapt to plugin extensions, use a structured operation when it fits, and keep raw Cypher tolerant of optional properties (a missing property reads as null). Matching IDs do not imply cross-project visibility: only a catalog correlation establishes a cross-project fact.
