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

# Project-local read-only Cypher

`CodeGraph.cypher()` is the discovery escape hatch for arbitrary graph
patterns. Prefer `schema()`, `context()`, and `impact()` for routine
model-facing queries; they are bounded and deterministic. See
[schema.md](schema.md) for built-in labels, relationships, properties, and DTOs.

```python
result = graph.cypher(
    "MATCH (f:File)-[:DEFINES]->(s:Function {name:$name}) RETURN s.signature AS sig",
    {"name": "Greet"},
)
for row in result.rows:  # tuple[FrozenMap, ...]
    print(row["sig"])  # or row.to_dict()
```

## Physical scope

Each query runs against one accepted physical project database inside a
killable local query-worker launched through the importable `python -m vvaharness.context_graph_sdk.query.worker_entry` entry point. This avoids multiprocessing main-module recursion in notebooks and standalone scripts; normal Python entry-point guards remain recommended. Queries need no `projectId`
predicates and cannot see other projects, the correlation/catalog database,
or `CROSS_REPO_*`/`SHARED_TYPE` edges. Query text is executed unchanged —
never rewritten. Workspace-global and federated Cypher are not supported; use
`CodeGraph.correlations()` for bounded cross-project traversal.

## Read-only enforcement

Two independent barriers apply:

1. **SDK validation before dispatch.** The lexical validator is string,
   quoted-identifier, and comment aware, so read-only queries containing
   reserved words as data (for example `RETURN 'CREATE' AS text`) are
   accepted. It rejects multiple statements and any query containing these
   tokens outside strings/comments: `ALTER`, `CALL`, `COMMIT`, `CREATE`,
   `DELETE`, `DETACH`, `DROP`, `EXPORT`, `GRANT`, `IMPORT`, `INSERT`,
   `LOAD`, `MERGE`, `REMOVE`, `REVOKE`, `ROLLBACK`, `SET`, `SHOW`, `START`,
   `STOP`, `TRANSACTION`, `TRUNCATE`, `UPDATE`, `UPSERT`. Rejection raises
   `QueryValidationError`.
2. **Engine idempotent query path.** The worker executes only ArcadeDB's
   idempotent (`query`) API, which rejects mutations at the engine level.
   This is the authoritative write barrier; each worker proves it once, on
   its first request, before serving results.

## Limits and truncation

Every request carries `QueryLimits(timeout_seconds, memory_bytes,
row_limit, byte_limit)`. The workspace default is 5 seconds, 1 GiB worker RSS,
1,000 rows, and 1 MiB of serialized results; override per call with
`graph.cypher(query, parameters, limits=...)` or per workspace with
`Workspace(default_query_limits=...)`. A scan sets its own workspace defaults in
`vvaharness/codegraph/build.py`.

The deadline covers the request, not worker startup. A new worker first starts
its JVM under its own budget, `WorkerPoolLimits.startup_timeout_seconds`
(default 60 seconds), and a startup that fails or runs over that budget raises
`QueryWorkerError` instead of a query timeout.

Hard bounds (`ModelValidationError` if exceeded):

| Bound                                   | Maximum |
| --------------------------------------- | ------- |
| `timeout_seconds`                       | 3,600   |
| `row_limit`                             | 100,000 |
| `byte_limit`                            | 16 MiB  |
| serialized request (query + parameters) | 256 KiB |

Row and byte limits truncate results cooperatively: `QueryWorkerResult`
reports `truncated=True` and `truncation_reason` (`"rows"` or `"bytes"`).
Timeout and memory limits are enforced by the manager process against the
worker's wall clock and RSS; they terminate the worker rather than letting
hidden work continue.

## Timeout, termination, and restart

When a worker exceeds its deadline or memory limit (including an unavailable or over-limit final RSS sample) the manager kills the process, waits for exit, uses an independent 30-second/1-GiB recovery budget, verifies the integrity sidecar plus logical node and relationship counts, confirms that the database reopens cleanly, and starts a
replacement worker. The caller receives `QueryTimeoutError` or
`QueryResourceLimitError`; the next query on the same `CodeGraph` succeeds
without caller intervention. A failed post-kill verification raises
`SnapshotLifecycleError` and fails closed.

## Dialect notes

Queries run as OpenCypher through ArcadeDB Embedded, at the version pinned in the
root `pyproject.toml`. Portable
`MATCH`/`WHERE`/`RETURN`/`ORDER BY`/`LIMIT`/`UNWIND` patterns with
parameters behave as expected. Known constraints:

- Some grouped-aggregation forms (aggregating alongside grouped pattern
  variables) are unsupported; fetch plain rows and aggregate in Python, or
  aggregate over a single expression (`RETURN count(*) AS n`).
- Sorting by a projection alias that collides with an engine keyword (for
  example `... AS file ... ORDER BY file`) can silently return zero rows;
  choose non-reserved aliases such as `path`.
- Administrative surfaces (`SHOW`, procedures via `CALL`, transactions) are
  rejected by the validator and unavailable through the idempotent path.
- Queries relying on backend-specific behavior are non-portable across
  backends; keep canonical queries within the conservative subset.

Labels, relationship types, and properties created by plugins are queryable
like built-in ones and appear in `graph.schema()`.
