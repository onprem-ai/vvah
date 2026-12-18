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

The Context Graph SDK (`vvaharness.context_graph_sdk`) is the code-graph engine of vvaharness. It indexes a repository into an immutable graph snapshot of symbols, calls, imports and derived structure. You query the snapshot with read-only Cypher or with bounded lookups such as `context()` and `impact()`.

These docs are for engine developers. The engine and its plugin contract are internal, not a public API.

Next: [schema.md](schema.md) (labels, relationships, properties, DTOs), [cypher.md](cypher.md) (read-only queries), [plugins.md](plugins.md) (enrichers and correlation providers) and [extraction-development.md](extraction-development.md) (extraction changes, new languages, grammar upgrades).

Each scan builds one graph before S0, in a new workspace under the state directory, from the configured scan scope, with the security enricher and any SDK plugin enrichers. It queries with the scan limits in [cypher.md](cypher.md#limits-and-truncation); a build failure stops the scan. See [Code graph](../architecture.md#code-graph) and [Security graph](schema.md#security-graph).

> [!IMPORTANT]
> The engine needs Python 3.11 or later. The root `pyproject.toml` pins `arcadedb-embedded` and the Tree-sitter packages with `==`; the bundled queries are tested against those versions.

## Quickstart

Workers are fresh interpreters: the script needs no `__main__` guard.

```python
from vvaharness.context_graph_sdk import Workspace
from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory

with Workspace("/tmp/context-graph-ws", ArcadeDBBackendFactory()) as workspace:
    graph = workspace.analyze("/path/to/repository", "my-service")
    rows = graph.cypher(
        "MATCH (f:File)-[:DEFINES]->(s) RETURN f.filePath AS path, s.name AS name"
        " ORDER BY path, name"
    ).rows
    info = graph.info()  # fingerprint, node_count, edge_count
    same_graph = workspace.project("my-service")
```

The caller owns the `project_id`: 1-128 characters matching `[A-Za-z0-9][A-Za-z0-9._-]*`, stable across analyses.

For a shell, see `scripts/context_graph.py` in [scripts/README.md](../../scripts/README.md); it runs no enrichers.

## Physical workspace layout

```text
<workspace>/
  .workspace.lock                    OS file lock; one manager process only
  catalog/                           snapshot records, provider manifests, NodeRef endpoints,
                                     CROSS_REPO_* / SHARED_TYPE edges
  candidates/<project>-<snapshot>/   in-progress candidate databases
  projects/<project>/<snapshot>/     one immutable database per accepted snapshot, with a
                                     JSON .context-graph-sdk-fingerprint sidecar
```

## Lifecycle, locking, and cleanup

An open workspace holds its exclusive lock until a close succeeds.

<p align="center">
<img src="../images/graph-workspace-lifecycle.svg" alt="A code-graph workspace takes an exclusive lock while opening and holds it until a close succeeds; a failed open releases it." width="820">
</p>

- **Open.** Takes an exclusive non-blocking lock on `.workspace.lock` (`fcntl` on POSIX, `msvcrt` on Windows), opens the catalog, checks that each location resolves to `<workspace>/projects/<project>/<snapshot>`, deletes unpublished candidates and unaccepted snapshot directories, and registers accepted snapshots. `WorkspaceLockedError` means another manager owns the lock; `SnapshotLifecycleError`, a stale, missing, symlinked or foreign location. A failed open releases the lock.
- **`analyze()`.** Builds and validates a candidate database, runs correlation providers, then publishes in one catalog transaction. Any failure deletes the candidate and keeps the old snapshot.
- **Any `CodeGraph` call.** Resolves the latest accepted snapshot and takes a reader lease: a call in flight finishes on its snapshot, and a replaced snapshot is deleted after its last lease. `SnapshotLifecycleError` if no accepted snapshot exists.
- **`close()`.** Rejects new work (`WorkspaceClosedError` for any later call), stops workers, waits up to 10 seconds for leases, closes the catalog and releases the lock.

> [!IMPORTANT]
> A workspace is not relocatable: the catalog stores absolute paths. To move one, run `analyze()` again there.

A failed `close()` is final for that instance: it keeps the lock, and undrained leases keep the catalog open. Its errors collect into one `LifecycleError` that every later `close()` raises again; a concurrent `close()` waits up to 75 seconds. Use one process per workspace: the lock guards managers, not the directories.

## analyze and project

```python
Workspace(path, backend_factory, *, worker_manager=None,
          correlation_providers=(), default_query_limits=None)
Workspace.analyze(repository, project_id, plugins=(), *, progress=None, files=None) -> CodeGraph
Workspace.project(project_id) -> CodeGraph
Workspace.snapshot_info(project_id) -> SnapshotInfo
```

`analyze()` runs eight steps: discovery, configuration, extraction, resolution, graph build, derivation, correlation, publication. It extracts symbols with Tree-sitter for 17 languages: C, C++, C#, Dart, Go, Java, JavaScript, Kotlin, PHP, Python, Ruby, Rust, Scala, Solidity, Swift, TSX and TypeScript; no other language gets symbols. A file that fails extraction stays in the graph with no symbols; one warning counts the failures by language and names the first three.

With `files=None` the engine walks the repository. Built-in ignore defaults, the root `.gitignore` and `.contextgraphignore` apply, and entries starting with `.`, symlinks and files over 10 MiB are skipped. More than 500,000 entries, or a symlink or non-directory root, raises `DiscoveryError`. With `files=[...]` you pass exactly the repository-relative POSIX paths: no ignore rules apply, and paths that leave the root or cross a symlink, missing paths and files over 10 MiB are skipped.

- `project()` needs an accepted snapshot; an unknown ID raises `SnapshotLifecycleError`.
- `plugins` takes trusted local `GraphEnricher` instances; `correlation_providers` is fixed workspace configuration ([plugins.md](plugins.md)).
- `progress` is a synchronous callback for `AnalysisProgress` events (`phase`, `message`, `step`, `step_count`, optional `completed` and `total`, `finished`), throttled to about 200 file updates. A callback exception is ignored.

## Query workers

Raw Cypher and structured operations run in a separate worker process, so the manager can kill a slow query. Limits, termination and dialect are in [cypher.md](cypher.md). The shipped `SpawnQueryWorkerManager` runs one worker and one request at a time. The worker starts on the first request and opens only the project database it names; an unregistered snapshot raises `QueryValidationError`.

## Structured operations

`schema()`, `context()` and `impact()` are bounded, deterministic and project-local. Prefer them to raw Cypher for model-facing tools.

```python
graph.context(selector, limits=None) -> ContextResult
graph.impact(selector, direction, limits=None, relationship_types=None) -> ImpactResult
graph.correlations(selector, limits=None, *, target_context_limits=None) -> CorrelationResult
```

- `info()` reads the integrity sidecar and runs no query; `schema()` returns its labels and property keys.
- `selector` is a name, local ID, global ID or `SymbolSelector(value, file_path, line)`. No match raises `SymbolNotFoundError`; several raise `SymbolAmbiguousError` with the IDs. An exact ID beats a name.
- `context()` returns the symbol, callers and callees (`CALLS`, `SPAWNS`, `DELEGATES_TO`), imports, implementors, processes, grouped neighbors and outbound call paths.
- `impact()` follows incoming edges for `"upstream"` and outgoing for `"downstream"`. `relationship_types` narrows the default set; an unsupported type raises `StructuredQueryError`.
- `correlations()` returns stored cross-project facts; `target_context_limits` adds a `context()` per related project.

These operations use the workspace `default_query_limits`. A result over a bound raises `StructuredQueryLimitError`; nothing truncates silently.

| Limits | Fields, defaults (valid range; a value outside it raises `ModelValidationError`) |
|---|---|
| `ContextLimits` | `candidate_limit=20` (1-100), `group_limit=100` (1-500), `call_depth=3` (0-10), `max_nodes=500` (1-5,000), `max_edges=1000` (1-10,000), `max_paths=500` (1-2,000) |
| `ImpactLimits` | `candidate_limit=20` (1-100), `max_depth=3` (1-10), `max_nodes=500`, `max_edges=1000`, `max_paths=500` (ranges as above) |
| `CorrelationLimits` | `candidate_limit=20` (1-100), `max_results=100` (1-1,000) |

## Errors

All errors derive from `ContextGraphError`.

- `ModelValidationError` (a `ValueError`): a value breaks a graph, identity or limit rule.
- `LifecycleError`: a close fails. Children: `WorkspaceLockedError`, `WorkspaceClosedError` and `SnapshotLifecycleError`.
- `DiscoveryError`: repository input is missing, unsafe or over a bound.
- `QueryError`: parent of every query error; also an engine error such as a syntax error. Children: `QueryValidationError` (Cypher outside the read-only subset), `QueryTimeoutError` (deadline kill), `QueryCancelledError` (the manager cancelled the request), `QueryResourceLimitError` (memory or response-size bound), `QueryWorkerError` (worker crash or failed start), `QueryProtocolError` (malformed worker frame) and `StructuredQueryError` (parent of `SymbolNotFoundError`, `SymbolAmbiguousError` and `StructuredQueryLimitError`).
- `PluginError`: a plugin or provider failed; it carries its name and phase.

## Backend injection

`Workspace` accepts any `GraphBackendFactory`; the engine ships `ArcadeDBBackendFactory`. Any other factory needs a `worker_manager` that implements `QueryWorkerManager` (`vvaharness.context_graph_sdk.query.worker`), because the built-in worker opens only ArcadeDB databases; otherwise the constructor raises `TypeError`.

## Not supported

A text or vector search index (`IndexProvider` has no runner); cloning a remote repository; Cypher across projects (use `correlations()`); built-in correlation heuristics; incremental analysis; `list()` or `status()`; out-of-process plugins; an asynchronous API.
