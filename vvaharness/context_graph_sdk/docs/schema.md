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

This guide describes the graph exposed to SDK consumers and the immutable data
transfer objects (DTOs) used to build, query, and extend it. For workspace
lifecycle and API usage, see [the overview](../README.md). For query execution and limits,
see [cypher.md](cypher.md). For plugin contracts, see [plugins.md](plugins.md).

## Mental model

A workspace contains two kinds of physical graph databases:

```text
Workspace
├── projects/<project>/<snapshot>/   immutable project graph
├── projects/<project>/<snapshot>/   a newer immutable snapshot
└── catalog/                         accepted-snapshot metadata and
                                     cross-project correlations
```

Each project graph is a complete snapshot of one repository analysis. It holds
source structure, extracted symbols, resolved relationships, communities, and
process flows. `CodeGraph` resolves the latest accepted snapshot before each
operation and queries only that physical database.

The catalog is separate. It records which snapshot is accepted for each project
and stores cross-project edges between lightweight `NodeRef` endpoints. A
project query therefore cannot accidentally cross into another project or the
catalog. Use `CodeGraph.correlations()` rather than raw Cypher for cross-project
traversal.

Publication is atomic at the catalog boundary. A failed analysis does not
replace the accepted snapshot, and an in-flight reader keeps a lease on the
snapshot it started with.

## Conventions

- Public Python DTO fields use `snake_case`; persisted graph properties use
  `camelCase`.
- DTOs are frozen dataclasses unless identified as protocols or callbacks.
  Collections are tuples and property maps are `FrozenMap` values.
- Line numbers in graph nodes, `EntityReference`, and `SymbolSelector` are
  zero-based. `PluginDiagnostic.line` is one-based.
- Built-in node and relationship identities are deterministic. Snapshot IDs are
  opaque per-analysis identifiers; the graph fingerprint deliberately excludes
  the snapshot ID.
- Labels, relationship types, and properties form an open schema. Trusted
  plugins may add their own values, and `CodeGraph.schema()` reports what is
  present in the selected snapshot. See the
  [Semgrep graph schema](../../../docs/integrations.md#semgrep-graph-schema) for a concrete
  finding, rule, scan, and trace schema.

## Identity and property values

### IDs

| Identity                  | Meaning                                                                                                                                                                                |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ProjectId.value`         | Caller-owned stable project key: 1–128 characters matching `[A-Za-z0-9][A-Za-z0-9._-]*`.                                                                                               |
| `SnapshotId.value`        | Opaque accepted-snapshot key with the same syntax. The SDK creates a new value for each analysis.                                                                                      |
| `GraphNode.local_id`      | Repository-local identity, at most 512 characters. Structural IDs use readable prefixes such as `file:`, `folder:`, and `module:`; extracted symbols use a stable source-derived hash. |
| `GraphNode.id`            | SHA-256 global node ID derived from `(project_id, local_id)`. It is computed when omitted and validated when supplied.                                                                 |
| `GraphEdge.id`            | SHA-256 edge ID derived from `(project_id, source_id, relationship_type, target_id, discriminator)`.                                                                                   |
| `GraphEdge.discriminator` | Optional identity input for distinct parallel edges with the same endpoints and type. Built-in edges use the empty discriminator.                                                      |

The discriminator contributes to the edge ID but is not automatically persisted
as a relationship property. Put it in `properties` too if queries need to read
it. `source_id` and `target_id` on `GraphEdge` are global node IDs, not local IDs.
Every project-local edge must connect nodes in the same project snapshot.
Correlation relationship types are rejected from `GraphEdge` and represented by
`CorrelationEdge` in the catalog instead.

### Property values

`FrozenMap` is the canonical recursively immutable property map. Use
`freeze_properties(mapping)` when constructing graph DTOs and
`FrozenMap.to_dict()` when a regular Python dictionary is needed.

Supported values are:

```text
str | int | finite float | bool | None | tuple[PropertyValue, ...] | FrozenMap
```

Mappings require non-empty string keys and are sorted when frozen. Sequences
become tuples. Property trees are limited to 8 nested levels and 10,000
aggregate map entries/list items.

## Project graph schema

### Properties on every persisted node

The backend adds these properties when the immutable project snapshot is
written. They are available to Cypher even though identity and labels are
separate fields on an in-memory `GraphNode`.

| Property          | Type          | Meaning                                                    |
| ----------------- | ------------- | ---------------------------------------------------------- |
| `id`              | `str`         | Global deterministic node ID.                              |
| `localId`         | `str`         | Stable repository-local ID.                                |
| `projectId`       | `str`         | Owning project ID.                                         |
| `snapshotId`      | `str`         | Physical snapshot containing the node.                     |
| `analysisVersion` | `str`         | vvaharness version that produced the snapshot.             |
| `labels`          | list of `str` | Complete logical label set, including plugin-added labels. |

Nodes and edges a plugin adds also carry `pluginName` and `pluginVersion`, stamped
from its `PluginMetadata` (see [plugins.md](plugins.md)).

The database label returned by `labels(n)` is the queryable label mechanism.
The `labels` property preserves the same logical set as data. Multi-label nodes
are queryable through every supplied label. A multi-label node is stored in an
ArcadeDB type named by its labels joined with `~` (ArcadeDB's own naming), and that
name is part of the database's file names. Keep multi-label combinations short:
nothing bounds their length, and long combinations can exceed the Windows path limit.

### Built-in structural and derived nodes

Properties marked optional are absent when unavailable unless noted otherwise.
All rows also have the persisted properties listed above.

| Label        | Purpose                                                                         | Domain properties                                                                                                                        |
| ------------ | ------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `Project`    | Root of one repository snapshot.                                                | `name`; optional `sourcePath`, `sourceUrl`, `revision`.                                                                                  |
| `Folder`     | Repository directory.                                                           | `name`, `filePath`.                                                                                                                      |
| `File`       | Discovered repository file.                                                     | `name`, `filePath`, `language`, `size`; optional `content` for bounded documentation content. `content` is not a complete source corpus. |
| `Module`     | Manifest/package/workspace module, or a source symbol whose category is Module. | Structural module: `name`, `version` (possibly null), `filePath`, `language`, `source`. Source-symbol fields are described below.        |
| `Dependency` | Dependency declared by a manifest.                                              | `name`, `source`; optional `version`, `devDep`, `scope`.                                                                                 |
| `Community`  | Deterministic community derived from the call graph.                            | `name`, `modularity`, `size`.                                                                                                            |
| `Process`    | Manifest build/runtime process or derived execution flow.                       | See the two Process shapes below.                                                                                                        |

`Process` intentionally has two shapes:

- A manifest process has `name`, `entryPoint`, `filePath`, `language`, and
  `source` and is reached through `File-[:DEFINES]->Process`.
- A derived flow has `name`, `entryPoint` (the entry symbol's local ID),
  `entryPointScore`, `heuristicLabel`, `importance`, `stepCount`,
  `callerCount`, and optional `crossCommunity`. Its steps point to it through
  `STEP_IN_PROCESS`.

Use `p.stepCount IS NOT NULL` when a query specifically requires derived flows.

### Source-symbol labels

Built-in extraction emits one concrete category label per symbol:

```text
Annotation  Class       CodeElement  Const        Constructor
Delegate    Enum        Function     Impl         Interface
Macro       Method      Module       Namespace    Property
Record      Static      Struct       Template     Trait
TypeAlias   Typedef     Union        Variable
```

Every source-symbol node has these properties:

| Property               | Type          | Meaning                                                                 |
| ---------------------- | ------------- | ----------------------------------------------------------------------- |
| `name`                 | `str`         | Extracted symbol name.                                                  |
| `filePath`             | `str`         | Repository-relative source path.                                        |
| `startLine`, `endLine` | `int`         | Inclusive, zero-based source range.                                     |
| `isExported`           | `bool`        | Language-aware public/exported status; test functions are forced false. |
| `language`             | `str`         | Normalized extraction language.                                         |
| `isTest`               | `bool`        | Whether the source path follows a recognized test convention.           |
| `symbolLabels`         | list of `str` | `['Symbol', <category>]`, used as explicit symbol metadata.             |

Optional symbol properties are `kind`, bounded `content`, `description`,
`annotations`, `signature`, `parameterCount`, `returnType`, and
`parameterTypes`. `content` is the extracted symbol text, not the complete file.
`parameterTypes` is currently a rendered string of `name:type` pairs.

`Symbol` is a logical umbrella represented in `symbolLabels`; plugins may also
supply it as an actual database label. Built-in symbol nodes use only their
concrete category as a database label. The `Module` label can therefore describe
either a manifest module or a source module symbol, and `symbolLabels`
distinguishes the source-symbol form in raw queries. Structured symbol selection
deliberately excludes a `Module`-only node; a plugin-created module must also
carry the `Symbol` database label to be selectable by `context()` or `impact()`.

### Built-in project relationships

Arrows below show the stored direction. Plugins may add other endpoint shapes
or relationship types.

| Relationship      | Built-in source → target                                                                                 | Meaning                                               |
| ----------------- | -------------------------------------------------------------------------------------------------------- | ----------------------------------------------------- |
| `CONTAINS`        | `Project` → top-level `Folder`/`File`; `Folder` → child `Folder`/`File`; `File` or owner symbol → symbol | Physical or lexical containment.                      |
| `DEFINES`         | `File` → `Module`, manifest `Process`, or source symbol                                                  | Definition originates in the file.                    |
| `IMPORTS`         | `File` → `File`; `Folder` → `Folder`                                                                     | Resolved source or package-level import.              |
| `CALLS`           | enclosing symbol or `File` → callable symbol                                                             | Resolved call.                                        |
| `SPAWNS`          | enclosing symbol or `File` → callable symbol                                                             | Resolved asynchronous/concurrent spawn.               |
| `DELEGATES_TO`    | enclosing symbol or `File` → callable symbol                                                             | Resolved callback or delegated execution.             |
| `ACCESSES`        | enclosing symbol or `File` → accessed symbol                                                             | Resolved assignment/access fact.                      |
| `USES`            | enclosing symbol or `File` → type symbol                                                                 | Resolved type binding.                                |
| `INHERITS`        | child type → parent type                                                                                 | Explicit inheritance.                                 |
| `IMPLEMENTS`      | implementing type → interface/trait                                                                      | Explicit or structural implementation.                |
| `DEPENDS_ON`      | manifest `File` → `Dependency`                                                                           | Declared package dependency.                          |
| `MEMBER_OF`       | root `Module` → workspace member `Module`; symbol → `Community`                                          | Workspace membership or derived community membership. |
| `HAS_METHOD`      | owner symbol → callable member                                                                           | Lexical method/function/constructor ownership.        |
| `HAS_PROPERTY`    | owner symbol → `Property`/`Const`                                                                        | Lexical property ownership.                           |
| `OVERRIDES`       | child method → ancestor method                                                                           | Resolved override.                                    |
| `STEP_IN_PROCESS` | symbol → derived `Process`                                                                               | Membership and order in a derived execution flow.     |

Every persisted relationship has `id` and `projectId`. Built-in relationship
properties are:

| Relationship             | Additional properties                         |
| ------------------------ | --------------------------------------------- |
| `CALLS`                  | `confidence`, `reason`.                       |
| `SPAWNS`, `DELEGATES_TO` | `confidence`.                                 |
| `ACCESSES`               | `accessKind` (currently `write`).             |
| `USES`                   | `reason`.                                     |
| `STEP_IN_PROCESS`        | `step`, a one-based position within the flow. |
| All other built-ins      | No additional built-in properties.            |

### Common topology

```text
Project -[:CONTAINS]-> Folder -[:CONTAINS]-> File
Project -[:CONTAINS]-> File
File    -[:DEFINES]-> Module
File    -[:DEPENDS_ON]-> Dependency
File    -[:DEFINES|CONTAINS]-> Symbol
Type    -[:HAS_METHOD|HAS_PROPERTY|CONTAINS]-> Symbol
Symbol  -[:CALLS|SPAWNS|DELEGATES_TO]-> Symbol
Symbol  -[:INHERITS|IMPLEMENTS|USES|OVERRIDES]-> Symbol
Symbol  -[:MEMBER_OF]-> Community
Symbol  -[:STEP_IN_PROCESS {step: n}]-> Process
```

A resolved call can originate at a `File` when no enclosing symbol was found.
Do not assume every semantic relationship is symbol-to-symbol without checking
`graph.schema().patterns` for the analyzed repository.

## Correlation/catalog graph

The catalog is manager-owned and is not accessible through
`CodeGraph.cypher()`. These storage shapes explain the cross-project DTOs and
`CodeGraph.correlations()` results. `ProjectSnapshot` and `NodeRef` are
catalog-only labels; `GraphSnapshot` rejects them in project graphs.

| Catalog node       | Properties                                                                                                                                                          |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ProjectSnapshot`  | `key`, `projectId`, `snapshotId`, `databasePath`, `displayName`, nullable `sourcePath`, `sourceUrl`, `revision`, `accepted`, `sdkVersion`, serialized `components`. |
| `NodeRef`          | `key`, `nodeId`, `projectId`, `snapshotId`, `localId`. It references a node without copying that project's graph.                                                   |
| `ProviderManifest` | `projectId`, `snapshotId`, `providerName`, `providerVersion`.                                                                                                       |

Correlation edges connect `NodeRef` nodes in different projects. Built-in
correlation types are:

```text
CROSS_REPO_IMPORTS
CROSS_REPO_CALLS
CROSS_REPO_DEPENDENCY
SHARED_TYPE
```

Every correlation stores `key`, `sourceKey`, `targetKey`, `providerName`,
`providerVersion`, `confidence` in `[0, 1]`, required `reason`, and structured
`evidence` (stored as a JSON string; `CorrelationEdge.evidence` and results return it as a
`FrozenMap`). Direction is preserved: querying from the target does not reverse
the returned `source` and `target`; `queried_endpoint` reports which side was
selected.

## DTO reference

The following graph-facing DTOs are exported from `vvaharness.context_graph_sdk` unless a
more specific module is shown. Constructor fields are listed in order; fields
with `= ...` have defaults.

### Core graph DTOs

| DTO               | Fields                                                                                                                       | Contract                                                                                                                           |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `ProjectId`       | `value`                                                                                                                      | Validated stable project identity.                                                                                                 |
| `SnapshotId`      | `value`                                                                                                                      | Validated snapshot identity.                                                                                                       |
| `AnalysisVersion` | `sdk_version`, `components=()`                                                                                               | SDK version plus sorted unique `(name, version)` component pairs.                                                                  |
| `ProjectMetadata` | `project_id`, `display_name`, `source_path=None`, `source_url=None`, `revision=None`                                         | Repository metadata carried by a snapshot.                                                                                         |
| `SnapshotLocator` | `project_id`, `snapshot_id`, `database_path`                                                                                 | Physical immutable database location. Treat paths as workspace-managed.                                                            |
| `GraphNode`       | `project_id`, `local_id`, `labels`, `properties=FrozenMap()`, `id=''`                                                        | Immutable project-local node; labels are deduplicated/sorted and `id` is derived or validated.                                     |
| `GraphEdge`       | `project_id`, `source_id`, `relationship_type`, `target_id`, `discriminator=''`, `properties=FrozenMap()`, `id=''`           | Immutable local edge; correlation types are forbidden.                                                                             |
| `GraphSnapshot`   | `project`, `snapshot_id`, `analysis_version`, `nodes=()`, `edges=()`                                                         | Complete candidate graph. Validates unique IDs, project ownership, and existing local endpoints; nodes and edges are sorted by ID. |
| `GraphMutation`   | `project_id`, `nodes=()`, `edges=()`, `removed_node_ids=()`, `removed_edge_ids=()`                                           | Transactional plugin delta. Added and removed IDs cannot overlap; incident edges must be removed explicitly when removing a node.  |
| `ProjectSnapshot` | `project`, `snapshot_id`, `locator`, `analysis_version`, `accepted`                                                          | Catalog record for a physical project snapshot.                                                                                    |
| `NodeRef`         | `project_id`, `snapshot_id`, `local_id`, `node_id`                                                                           | Lightweight cross-project endpoint; `node_id` must match the project/local identity.                                               |
| `CorrelationEdge` | `source`, `relationship_type`, `target`, `provider_name`, `provider_version`, `confidence`, `reason`, `evidence=FrozenMap()` | Provenance-bearing edge between different projects.                                                                                |
| `FrozenMap`       | `entries=()`                                                                                                                 | Sorted immutable property map; index by key or call `to_dict()`.                                                                   |

Related enums are `NodeLabel`, `LocalRelationshipType`, `CorrelationType`, and
`CorrelationEndpointRole`.

### Schema and raw-query DTOs

| DTO                 | Fields                                                                                                                                       | Contract                                                                                                                              |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `GraphSchema`       | `labels`, `relationship_types`, `node_property_keys`, `relationship_property_keys=()`, `patterns=()`, `node_count=0`, `relationship_count=0` | Runtime schema returned by `CodeGraph.schema()`. Values are sorted and deduplicated. `property_keys` is the union compatibility view. |
| `SchemaPattern`     | `source_label`, `relationship_type`, `target_label`, `count`                                                                                 | Observed relationship shape and count. For multi-label nodes, the backend reports a representative first label.                       |
| `QueryLimits`       | `timeout_seconds`, `memory_bytes`, `row_limit`, `byte_limit`                                                                                 | Per-query bounds. Workspace defaults are 5 seconds, 1 GiB RSS, 1,000 rows, and 1 MiB serialized output.                               |
| `QueryWorkerResult` | `request_id`, `rows`, `serialized_bytes`, `truncated=False`, `truncation_reason=None`                                                        | Raw Cypher result. `rows` is `tuple[FrozenMap, ...]`; truncation reason is `rows` or `bytes`.                                         |

### Structured-query DTOs

| DTO                 | Fields                                                                                                                                                                   | Meaning                                                                                       |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------- |
| `SymbolSelector`    | `value`, `file_path=None`, `line=None`                                                                                                                                   | Select by global ID, local ID, or name, optionally disambiguated by file and zero-based line. |
| `EntityReference`   | `id`, `local_id`, `name`, `labels`, `file_path=None`, `start_line=None`, `end_line=None`                                                                                 | Compact node projection used in structured results.                                           |
| `RelationshipGroup` | `relationship_type`, `direction`, `entities`                                                                                                                             | Immediate neighbors grouped by type and incoming/outgoing direction.                          |
| `TraversalPath`     | `nodes`, `relationships`                                                                                                                                                 | Ordered path; `len(relationships) == len(nodes) - 1`. `depth` is derived.                     |
| `ContextLimits`     | `candidate_limit=20`, `group_limit=100`, `call_depth=3`, `max_nodes=500`, `max_edges=1000`, `max_paths=500`                                                              | Bounds for `context()`.                                                                       |
| `ContextResult`     | `symbol`, `callers`, `callees`, `imports`, `implementors`, `processes`, `relationships`, `call_paths`                                                                    | Deterministic local neighborhood and outbound call-flow paths.                                |
| `ImpactLimits`      | `candidate_limit=20`, `max_depth=3`, `max_nodes=500`, `max_edges=1000`, `max_paths=500`                                                                                  | Bounds for `impact()`.                                                                        |
| `ImpactResult`      | `symbol`, `direction`, `affected`, `paths`                                                                                                                               | Upstream or downstream reachable entities and paths.                                          |
| `CorrelationLimits` | `candidate_limit=20`, `max_results=100`                                                                                                                                  | Bounds for `correlations()`.                                                                  |
| `CorrelationMatch`  | `relationship_type`, `source`, `target`, `queried_endpoint`, `related_snapshot`, `provider_name`, `provider_version`, `confidence`, `reason`, `evidence`, `context=None` | One persisted cross-project fact plus optional bounded context from the related project.      |
| `CorrelationResult` | `source`, `matches`                                                                                                                                                      | Selected local entity and its ordered correlation matches.                                    |

`ContextResult.callers` and `callees` contain incoming and outgoing
`CALLS`/`SPAWNS`/`DELEGATES_TO` neighbors. `imports` comes from the selected
symbol's containing file, `relationships` groups every immediate allowlisted
neighbor, and `call_paths` contains outbound call-like paths. For impact,
`upstream` follows incoming edges and `downstream` follows outgoing edges.

Validated ranges are:

| Limits DTO          | Ranges                                                                                                                           |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `ContextLimits`     | `candidate_limit` 1–100; `group_limit` 1–500; `call_depth` 0–10; `max_nodes` 1–5,000; `max_edges` 1–10,000; `max_paths` 1–2,000. |
| `ImpactLimits`      | `candidate_limit` 1–100; `max_depth` 1–10; `max_nodes` 1–5,000; `max_edges` 1–10,000; `max_paths` 1–2,000.                       |
| `CorrelationLimits` | `candidate_limit` 1–100; `max_results` 1–1,000.                                                                                  |

The default impact allowlist is `ACCESSES`, `CALLS`, `DELEGATES_TO`,
`DEPENDS_ON`, `IMPLEMENTS`, `IMPORTS`, `INHERITS`, `OVERRIDES`, `SPAWNS`, and
`USES`. Supplying an empty tuple currently selects this default; pass a
non-empty subset to narrow traversal.

### Analysis and plugin DTOs

| DTO                  | Fields                                                                                                     | Meaning                                                                                       |
| -------------------- | ---------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `AnalysisProgress`   | `phase`, `message`, `step`, `step_count`, `completed=None`, `total=None`, `finished=False`                 | Synchronous observational progress event. Item counts are either both present or both absent. |
| `PluginMetadata`     | `phase`, `priority`, `name`, `version`                                                                     | Stable plugin identity and deterministic ordering key.                                        |
| `PluginDiagnostic`   | `code`, `message`, `path=None`, `line=None`                                                                | Plugin diagnostic; line numbers are one-based.                                                |
| `PluginContext`      | `project`, `graph`, `source_reader`, `reporter`, `cancellation`, `configuration`, `deadline_monotonic`     | Analysis-scoped immutable input and bounded capabilities for `GraphEnricher`.                 |
| `CorrelationContext` | `candidate`, `accepted`, `graph_reader`, `reporter`, `configuration`, `cancellation`, `deadline_monotonic` | Candidate plus bounded accepted-snapshot access for `CorrelationProvider`.                    |

The remaining public enum values are:

| Enum                      | Values                                                                                                               |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `NodeLabel`               | `Project`, `File`, `Folder`, `Module`, `Dependency`, `Symbol`, `Community`, `Process`, `ProjectSnapshot`, `NodeRef`. |
| `AnalysisPhase`           | `discovery`, `configuration`, `extraction`, `resolution`, `graph_build`, `derivation`, `correlation`, `publication`. |
| `PluginPhase`             | `extraction`, `pre_derivation`, `post_derivation`, `correlation`, `index`.                                           |
| `RelationshipDirection`   | `incoming`, `outgoing`.                                                                                              |
| `ImpactDirection`         | `upstream`, `downstream`.                                                                                            |
| `CorrelationEndpointRole` | `source`, `target`.                                                                                                  |
| `TruncationReason`        | `rows`, `bytes`.                                                                                                     |

`LocalRelationshipType` and `CorrelationType` values are listed in the graph
schema sections above. See [plugins.md](plugins.md) for the capability
protocols, execution phases, mutation limits, and provider lifecycle.

## Query examples

Inspect the runtime schema before depending on plugin-defined labels or
properties:

```python
schema = graph.schema()
print(schema.labels)
print(schema.relationship_types)
for pattern in schema.patterns:
    print(pattern.source_label, pattern.relationship_type, pattern.target_label)
```

Find functions defined by files:

```cypher
MATCH (f:File)-[:DEFINES]->(s:Function)
RETURN f.filePath AS path, s.name AS name, s.signature AS signature
ORDER BY path, s.startLine
```

Follow resolved calls:

```cypher
MATCH (caller)-[r:CALLS]->(callee)
RETURN caller.name AS caller, callee.name AS callee,
       r.confidence AS confidence, r.reason AS reason
ORDER BY caller, callee
```

Read derived processes without mixing in manifest processes:

```cypher
MATCH (step)-[membership:STEP_IN_PROCESS]->(process:Process)
WHERE process.stepCount IS NOT NULL
RETURN process.name AS process, membership.step AS position, step.name AS symbol
ORDER BY process, position
```

## Compatibility guidance

Treat labels, relationship directions, property names, DTO fields, enum values,
and line-number conventions as compatibility-sensitive. Prefer
`CodeGraph.schema()` when adapting to plugin extensions, use structured
operations when they express the question, and keep raw Cypher tolerant of
optional properties. With the shipped ArcadeDB backend, custom labels and
relationship types must match `[A-Za-z_][A-Za-z0-9_]*`. Do not infer
cross-project visibility from matching IDs: only catalog correlations establish
a cross-project fact.
