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

# Context Graph SDK

The Context Graph SDK (`vvaharness.context_graph_sdk`) is vvaharness's code-graph
engine: a synchronous, Python-native library. One `Workspace` owns a directory of
immutable physical project-snapshot databases plus one correlation/catalog
database. `Workspace.analyze()` builds and atomically publishes one project
snapshot; `CodeGraph` is a non-owning project view for read-only Cypher and
bounded structured operations.

A scan uses it through `vvaharness/codegraph/` (one workspace per scan, built
after S0; see [Code graph](../../docs/architecture.md#code-graph)). These docs are
for vvaharness developers who change the engine or query it directly; the engine
and its plugin contract are internal, not a public API.

| Doc                                                    |                                                                                 |
| ------------------------------------------------------ | ------------------------------------------------------------------------------- |
| [schema.md](docs/schema.md)                                 | Graph topology, built-in labels, relationships, properties, identities and DTOs |
| [cypher.md](docs/cypher.md)                                 | Read-only Cypher scope, enforcement, limits, timeout and dialect notes          |
| [plugins.md](docs/plugins.md)                               | Engine plugin contracts: graph enrichers and correlation providers              |
| [extraction-development.md](docs/extraction-development.md) | Changing extraction, adding a language, upgrading grammars, benchmarks          |

Requires Python `>=3.11`. Workspace ownership uses native file locking through
`fcntl` on POSIX and `msvcrt` on Windows. The backend (`arcadedb-embedded`) and
every Tree-sitter grammar are pinned exactly in the root `pyproject.toml`,
because the bundled queries are tested against those versions.

To index and inspect a repository with the engine alone, without a scan, use
[`scripts/context_graph.py`](../../scripts/README.md).

## Quickstart

```python
from vvaharness.context_graph_sdk import Workspace
from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory


def main() -> None:
    with Workspace("/tmp/context-graph-ws", ArcadeDBBackendFactory()) as workspace:
        graph = workspace.analyze("/path/to/repository", "my-service")
        rows = graph.cypher(
            "MATCH (f:File)-[:DEFINES]->(s) RETURN f.filePath AS path, s.name AS name"
            " ORDER BY path, name"
        ).rows
        info = graph.info()  # published fingerprint and node/edge counts
        schema = graph.schema()  # labels/types, node/edge properties, patterns, counts
        context = graph.context("main")
        impact = graph.impact("main", "downstream")
        same = workspace.project("my-service")


if __name__ == "__main__":
    main()
```

The caller supplies a stable `project_id` (1–128 characters,
`[A-Za-z0-9][A-Za-z0-9._-]*`). Display names, source paths, and revisions may
change between analyses; the project ID must not.

## Physical workspace layout

```text
<workspace>/
  .workspace.lock                    OS file lock; one manager process only
  catalog/                           correlation/catalog database
                                     (ProjectSnapshot manifests, provider
                                     manifests, NodeRef endpoints,
                                     CROSS_REPO_* / SHARED_TYPE edges)
  candidates/<project>-<snapshot>/   in-progress candidate databases
  projects/<project>/<snapshot>/     one immutable database per accepted
                                     snapshot, containing a JSON
                                     .context-graph-sdk-fingerprint integrity sidecar
```

Each accepted snapshot is a complete physical graph database. Every project-owned
node carries `projectId`, `snapshotId`, and `analysisVersion` (the vvaharness
version) provenance. The catalog round-trips display name, source path/URL,
revision, snapshot locator, and component versions while storing lightweight
endpoint references and cross-project relationships; it never duplicates project
graphs.

## Lifecycle, locking, and cleanup

- Exactly one manager process may own a workspace directory. The `Workspace`
  constructor takes an exclusive OS file lock for its lifetime; a second
  manager raises `WorkspaceLockedError`. External readers or writers are
  unsupported while the workspace is open.
- Before startup reconciliation, authorization, or deletion, the manager
  resolves every catalog locator and requires the canonical path to match
  `<workspace>/projects/<project>/<snapshot>`. A moved workspace or stale,
  missing, symlinked, or foreign locator raises `SnapshotLifecycleError`
  without deleting any candidate or project directory. Workspaces therefore
  are not relocatable; rebuild them at the new path. Only after this validation
  does reconciliation delete unpublished candidate databases and unaccepted
  snapshot directories.
- `analyze()` builds a complete candidate database, validates it, runs
  correlation providers, and publishes it through one catalog transaction
  that switches the accepted-snapshot pointer and refreshes every touching
  correlation. Failure at any point leaves the previously accepted snapshot
  and correlations intact and deletes the candidate.
- `CodeGraph` stores only the workspace reference and `project_id`. Every
  operation resolves the latest accepted snapshot and takes a reader lease.
  An operation already in flight completes against its original snapshot;
  the next operation sees the newly accepted one. Retired snapshots are
  deleted only after their last lease is released.
- `Workspace.close()` (or leaving the context manager) enters a closing state,
  rejects new work, cancels/drains workers, and waits up to 10 seconds for
  reader leases. Cleanup failures are aggregated and reported to every
  concurrent or later `close()` caller. If leases do not drain, the manager
  retains workspace ownership and leaves catalog/lease state fail closed;
  successful cleanup closes the catalog and releases the lock. A failed close
  is terminal for that `Workspace` instance: later `close()` calls re-raise the
  recorded failure, and process termination releases any remaining OS-owned
  resources. Operations while closing or after successful closure raise
  `WorkspaceClosedError`.

## analyze and project

```python
Workspace(path, backend_factory, *, worker_manager=None,
          correlation_providers=(), default_query_limits=None)
Workspace.analyze(repository, project_id, plugins=(), *, progress=None, files=None) -> CodeGraph
Workspace.project(project_id) -> CodeGraph
Workspace.close() -> None
```

- `analyze()` walks the repository (`.gitignore`-aware, bounded file sizes), or
  takes `files`, repository-relative paths a caller has already scoped (a scan
  passes S0's walk; symlinks and oversized files are still skipped), extracts symbols for all 17 supported Tree-sitter languages, resolves
  imports/calls/heritage/MRO, derives communities and processes, applies
  local plugins, runs the workspace's correlation providers, and publishes
  atomically. Reanalysis publishes a new snapshot without touching other
  projects.
- `project()` returns a view for an already accepted project; an unknown ID
  raises `SnapshotLifecycleError`. There is no public `list()` or `status()`
  API: the caller already knows its project IDs.
- `plugins` accepts trusted local `GraphEnricher` instances for this analysis
  only; `correlation_providers` is fixed workspace configuration
  (see [plugins.md](docs/plugins.md)).

### Analysis progress

`progress` is an optional synchronous callback receiving immutable
`AnalysisProgress` events. Events identify the `AnalysisPhase`, human-readable
message, current pipeline `step`/`step_count`, optional file
`completed`/`total`, and the final `finished` event. The pipeline emits
discovery, configuration, extraction, resolution, graph-build, derivation,
correlation, and publication phases. File updates are throttled so an analysis
emits at most 210 progress callbacks in total. Progress is observational:
callback exceptions are logged at debug level and ignored so a renderer cannot
change publication correctness.

```python
from vvaharness.context_graph_sdk import AnalysisProgress


def show_progress(event: AnalysisProgress) -> None:
    detail = f" ({event.completed}/{event.total})" if event.total is not None else ""
    print(f"[{event.step}/{event.step_count}] {event.message}{detail}")


graph = workspace.analyze(repository, "my-service", progress=show_progress)
```

## Query workers

Raw Cypher and structured operations never execute in the manager process.
The workspace owns a bounded pool of local query-worker subprocesses
(default: one). Workers receive a leased immutable snapshot locator, query
text, parameters, and limits over private IPC; they cannot acquire the
workspace lock or write to the catalog. The manager enforces wall-clock,
worker-memory (fail-closed if RSS cannot be measured), row, and serialized-byte
limits without rewriting query text. After every forced or unexpected worker
exit it verifies the integrity sidecar plus logical node/relationship counts
under an independent recovery budget and confirms a clean reopen before
surfacing the typed query failure. Verification failure instead raises
`SnapshotLifecycleError` and leaves the worker manager failed closed. See
[cypher.md](docs/cypher.md) for limits and dialect details.

## Structured operations

`schema()`, `context()`, and `impact()` are bounded, deterministic,
project-local operations built for model-facing use; prefer them over raw
Cypher.

```python
graph.info() -> SnapshotInfo                 # published fingerprint and node/edge counts
graph.schema() -> GraphSchema                # labels/types/properties/patterns/counts
graph.context(selector, limits=None) -> ContextResult
graph.impact(selector, direction, limits=None, relationship_types=None) -> ImpactResult
graph.correlations(selector, limits=None, *, target_context_limits=None) -> CorrelationResult
```

- `info()` reads the snapshot's integrity sidecar; it runs no query.
- `selector` is a symbol name, a repository-local ID, or a `SymbolSelector`
  with optional `file_path`/`line` disambiguation. An unknown symbol raises
  `SymbolNotFoundError`; multiple candidates raise `SymbolAmbiguousError`
  with the candidate IDs.
  Source `startLine`/`endLine` values and `SymbolSelector.line` are zero-based; plugin diagnostic line numbers are one-based.
- `schema()` uses the same query-worker/read-only path as public Cypher and returns `labels`, `relationship_types`, separate `node_property_keys` and `relationship_property_keys`, representative `patterns` (`SchemaPattern`) with counts, and `node_count`/`relationship_count`. The compatibility `property_keys` property returns the union of node and relationship keys. Any worker truncation raises `StructuredQueryLimitError`.
- `context()` returns the symbol, callers, callees, imports, implementors,
  processes, grouped relationships, and bounded call paths following
  `CALLS`/`SPAWNS`/`DELEGATES_TO`.
- `impact(direction=...)` traverses `"upstream"` or `"downstream"` with an
  optional relationship-type allowlist (project-local types only).
- `correlations()` resolves persisted cross-project correlation edges for
  the selected node and can optionally continue with a bounded `context()`
  in each target project (see [plugins.md](docs/plugins.md) for direction and
  non-symbol endpoint semantics).

Bounds are explicit dataclasses with validated ranges; exceeding a bound
raises `StructuredQueryLimitError` instead of silently truncating:

| Limits              | Defaults                                                                                                    |
| ------------------- | ----------------------------------------------------------------------------------------------------------- |
| `ContextLimits`     | `candidate_limit=20`, `group_limit=100`, `call_depth=3`, `max_nodes=500`, `max_edges=1000`, `max_paths=500` |
| `ImpactLimits`      | `candidate_limit=20`, `max_depth=3`, `max_nodes=500`, `max_edges=1000`, `max_paths=500`                     |
| `CorrelationLimits` | `candidate_limit=20`, `max_results=100`                                                                     |

## Errors

All SDK errors derive from `ContextGraphError` and live in
`vvaharness.context_graph_sdk.errors`; all are also exported from the package
root.

| Error                                     | Raised when                                                       |
| ----------------------------------------- | ----------------------------------------------------------------- |
| `ModelValidationError`                    | a value violates a graph/identity/limit invariant                 |
| `DiscoveryError`                          | repository input is missing, unsafe, or over a bound              |
| `WorkspaceLockedError`                    | another manager owns the workspace directory                      |
| `WorkspaceClosedError`                    | an operation runs after `close()`                                 |
| `SnapshotLifecycleError`                  | an accepted/leased snapshot cannot be resolved safely             |
| `QueryValidationError`                    | Cypher is outside the read-only subset                            |
| `QueryTimeoutError`                       | the manager killed a worker at its deadline                       |
| `QueryResourceLimitError`                 | a worker memory/row/byte bound was exceeded                       |
| `QueryWorkerError` / `QueryProtocolError` | worker crash or malformed IPC frame                               |
| `StructuredQueryError` and subclasses     | a bounded structured operation failed                             |
| `PluginError`                             | a plugin or correlation provider failed (includes name and phase) |

## Backend injection

`Workspace` accepts any `GraphBackendFactory`
(`vvaharness.context_graph_sdk.backends.GraphBackendFactory`). The engine ships
`ArcadeDBBackendFactory` and uses it for both project and catalog databases. A
non-ArcadeDB factory must also supply an explicit `worker_manager` implementing
the `vvaharness.context_graph_sdk.query.worker.QueryWorkerManager` contract; the
built-in worker only executes against ArcadeDB databases. Extraction, analysis,
and plugins never import backend modules, so another backend can map physical
project snapshots to its own databases without changing extraction.

## Not supported

BM25, regex or vector search; remote repository cloning; workspace-global or
federated Cypher; built-in correlation heuristics; incremental file-level
analysis; public `list()`/`status()` APIs; out-of-process plugins; and an
asynchronous API. The `IndexProvider` capability and correlation seams exist so
these can be added without redesigning extraction or project identity.
