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

`CodeGraph.cypher(query, parameters=None, limits=None)` runs one read-only OpenCypher query against one accepted project snapshot and returns a `QueryWorkerResult` (`rows`, `truncated`, `truncation_reason`). Use it where the structured operations do not fit. Labels and properties: [schema.md](schema.md).

Each row is a `FrozenMap` (`row["alias"]` or `row.to_dict()`). A query runs against one project database inside a [query worker](README.md#query-workers); it cannot see other projects, the catalog or `CROSS_REPO_*` edges (use `CodeGraph.correlations()`).

## Read-only enforcement

> [!IMPORTANT]
> The validator rejects a reserved word anywhere in a query's code, even as an alias: `RETURN n.size AS start` raises `QueryValidationError`. Rename or quote it: ``AS `start` ``.

Two barriers apply to every query, structured ones included.

1. **Validation before dispatch.** The check is case-insensitive and ignores strings, quoted identifiers and comments, so `RETURN 'CREATE' AS text` passes. It raises `QueryValidationError` for an empty query, more than one statement (a trailing `;` is fine), an unterminated string or comment, and: `ALTER`, `CALL`, `COMMIT`, `CREATE`, `DELETE`, `DETACH`, `DROP`, `EXPORT`, `GRANT`, `IMPORT`, `INSERT`, `LOAD`, `MERGE`, `REMOVE`, `REVOKE`, `ROLLBACK`, `SET`, `SHOW`, `START`, `STOP`, `TRANSACTION`, `TRUNCATE`, `UPDATE`, `UPSERT`.
2. **Engine idempotent path.** A worker runs queries only through the ArcadeDB idempotent `query` API, which rejects mutations. It is the authoritative barrier: each worker proves it on its first request with a `CREATE` the engine must reject, else the request fails with `QueryError`.

## Limits and truncation

Every request carries `QueryLimits(timeout_seconds, memory_bytes, row_limit, byte_limit)`. Override per call (`limits=...`) or per workspace (`default_query_limits=...`); `schema()`, `context()` and `impact()` use `default_query_limits`. A value outside a hard bound, or a request over 256 KiB, raises `ModelValidationError`.

| Setting | Workspace default | Scan | Hard bound |
|---|---|---|---|
| `timeout_seconds` | 5 | 30 | above 0, at most 3,600 |
| `memory_bytes` (RSS) | 1 GiB | 5 GiB | above 0 |
| `row_limit` | 1,000 | 1,000 | 1 to 100,000 |
| `byte_limit` (serialized rows) | 1 MiB | 1 MiB | 1 byte to 16 MiB |

- Over `row_limit` or `byte_limit`: `truncated=True` with `truncation_reason` `rows` or `bytes`. The encoded response (rows plus about 130 bytes of framing) must fit `byte_limit`, else `QueryResourceLimitError`.
- Over `timeout_seconds`: the manager kills the worker and raises `QueryTimeoutError`. Over `memory_bytes`, or when it cannot measure RSS: it kills the worker and raises `QueryResourceLimitError`.
- A worker that takes over 60 seconds to start raises `QueryWorkerError`.

After a kill or an unexpected worker exit, the manager stops the worker (kill after 5 seconds), checks the integrity sidecar against the registered fingerprint, starts a replacement, checks the node and relationship counts (30 seconds, 1 GiB) and raises the original error. A failed check raises `SnapshotLifecycleError`.

## Dialect notes

- Queries run as OpenCypher on ArcadeDB Embedded. Return properties and expressions; a whole node or relationship raises `QueryError`.
- Bind values with `$name` and `parameters`. A missing property is null.
- A row key is the alias or the expression text.
