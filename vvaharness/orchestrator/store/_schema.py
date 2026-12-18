# Copyright 2026 Visa, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""The state DB's SQL: the current schema for a fresh DB, and the migrations that bring an older DB to it."""
from __future__ import annotations

from typing import Literal, get_args, get_origin

from vvaharness.codegraph.security.categories import CATEGORIES
from vvaharness.models.scan.findings import Finding
from vvaharness.models.scan.threat import Threat
from vvaharness.models.vocab import Severity, VulnClass


def _literal_values(annotation: object) -> tuple[str, ...]:
    """Every string a ``Literal`` annotation allows, looking through ``| None``."""
    if get_origin(annotation) is Literal:
        return tuple(a for a in get_args(annotation) if isinstance(a, str))
    return tuple(v for arg in get_args(annotation) for v in _literal_values(arg))


RECORDED_DROP_REASONS: tuple[str, ...] = ("FALSE_POSITIVE", "UNCONFIRMED", "VERIFY_ERROR",
                                          "GUARDRAIL_BLOCKED")
VERDICTS: tuple[str, ...] = tuple(dict.fromkeys(
    (*_literal_values(Finding.model_fields["verdict"].annotation), *RECORDED_DROP_REASONS)))
SEVERITIES: tuple[str, ...] = tuple(m.value for m in Severity)
VULN_CLASSES: tuple[str, ...] = tuple(m.value for m in VulnClass)
SITE_CATEGORIES: tuple[str, ...] = tuple(c.name for c in CATEGORIES)
STRIDE_TYPES: tuple[str, ...] = _literal_values(Threat.model_fields["stride_type"].annotation)
IMPACTS: tuple[str, ...] = _literal_values(Threat.model_fields["impact"].annotation)
SITE_KINDS: tuple[str, ...] = ("sink", "entry_point")
CANDIDATE_ROLES: tuple[str, ...] = ("first", "extra_line", "alias")
CANDIDATE_OUTCOMES: tuple[str, ...] = (
    "cut_by_cap", "merged_s4", "excluded_s5", "merged_s5", "false_positive", "unconfirmed",
    "verify_error", "guardrail_blocked", "merged_s7", "reported")


def _quoted(values: tuple[str, ...]) -> str:
    """*values* as a comma-separated list of SQL string literals."""
    return ", ".join("'" + v.replace("'", "''") + "'" for v in values)


def _in(column: str, values: tuple[str, ...]) -> str:
    """A ``CHECK`` that *column* is NULL or one of *values*."""
    return f"CHECK ({column} IS NULL OR {column} IN ({_quoted(values)}))"


_REPOS = """
CREATE TABLE IF NOT EXISTS repos (
  repo_id    TEXT PRIMARY KEY,
  repo_root  TEXT NOT NULL,
  repo_name  TEXT,
  started_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""

_SCANS = """
CREATE TABLE IF NOT EXISTS scans (
  scan_id              TEXT PRIMARY KEY,
  repo_id              TEXT NOT NULL REFERENCES repos(repo_id) ON DELETE CASCADE,
  repo_head            TEXT,
  config_sha256        TEXT,
  stop_after           TEXT,
  started_at           TEXT NOT NULL DEFAULT (datetime('now')),
  finished_at          TEXT,
  findings_recorded_at TEXT,
  resumed_from         TEXT REFERENCES scans(scan_id) ON DELETE SET NULL
);
"""

_CHECKPOINTS = """
CREATE TABLE IF NOT EXISTS checkpoints (
  scan_id    TEXT    NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
  stage      TEXT    NOT NULL,
  payload    BLOB    NOT NULL,
  size       INTEGER NOT NULL CHECK (size <= 104857600),
  created_at TEXT    NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (scan_id, stage)
);
"""

_EV_REPLAYS = """
CREATE TABLE IF NOT EXISTS ev_replays (
  scan_id    TEXT    NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
  replay_key TEXT    NOT NULL,
  payload    BLOB    NOT NULL,
  size       INTEGER NOT NULL CHECK (size <= 1048576),
  created_at TEXT    NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (scan_id, replay_key)
);
"""

_EV_PROBES = """
CREATE TABLE IF NOT EXISTS ev_probes (
  id              INTEGER PRIMARY KEY,
  scan_id         TEXT    NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
  replay_key      TEXT    NOT NULL,
  finding_title   TEXT,
  file            TEXT,
  line_start      INTEGER,
  line_end        INTEGER,
  cwe             TEXT,
  vuln_class      TEXT,
  ev_class        TEXT,
  ev_subtype      TEXT,
  ev_verdict      TEXT,
  endpoint_method TEXT,
  endpoint_path   TEXT,
  payload_label   TEXT,
  injection_point TEXT,
  req_method      TEXT,
  req_url         TEXT,
  req_query       TEXT,
  req_body        TEXT,
  authed          INTEGER,
  auth_applied    TEXT,
  resp_status     INTEGER,
  resp_ms         INTEGER,
  resp_snippet    TEXT,
  created_at      TEXT    NOT NULL DEFAULT (datetime('now'))
);
"""

#: One row per added column, shared by the fresh-install table and the v6->v7 ALTER TABLE steps.
_FINDINGS_V7_COLUMNS: tuple[tuple[str, str], ...] = (
    ("content_id", "TEXT"),
    ("place_id", "TEXT"),
)

_FINDINGS_V7_FIELDS = ",\n  ".join(f"{col} {ddl}" for col, ddl in _FINDINGS_V7_COLUMNS)

_FINDINGS = f"""
CREATE TABLE IF NOT EXISTS findings (
  finding_id          INTEGER PRIMARY KEY,
  scan_id             TEXT    NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
  repo_id             TEXT    NOT NULL REFERENCES repos(repo_id) ON DELETE CASCADE,
  finding_key         TEXT    NOT NULL,
  weakness_group      TEXT    NOT NULL,
  file                TEXT    NOT NULL,
  line                INTEGER NOT NULL,
  title               TEXT    NOT NULL,
  cwe                 TEXT,
  vuln_class          TEXT    {_in("vuln_class", VULN_CLASSES)},
  severity            TEXT    {_in("severity", SEVERITIES)},
  category            TEXT    {_in("category", SITE_CATEGORIES)},
  verdict             TEXT    {_in("verdict", VERDICTS)},
  verdict_confidence  INTEGER,
  verdict_reason      TEXT,
  evidence_json       TEXT,
  created_at          TEXT    NOT NULL DEFAULT (datetime('now')),
  origin              TEXT,
  {_FINDINGS_V7_FIELDS}
);
"""

#: One row per added column, shared by the fresh-install table and the v5->v6 ALTER TABLE steps.
_THREAT_V6_COLUMNS: tuple[tuple[str, str], ...] = (
    ("cwe", "TEXT"),
    ("surface", "TEXT"),
    ("surface_files", "TEXT NOT NULL DEFAULT '[]'"),
    ("asset", "TEXT"),
    ("actor", "TEXT"),
    ("likelihood", "TEXT"),
    ("category", "TEXT"),
    # Raw (file, line)/(file, func) pairs, not threat_sites' resolved site_key -- lossless,
    # so load_threats can round-trip Threat.related_sinks/related_entry_points exactly.
    ("related_sinks", "TEXT NOT NULL DEFAULT '[]'"),
    ("related_entry_points", "TEXT NOT NULL DEFAULT '[]'"),
)

_THREAT_V6_FIELDS = ",\n  ".join(f"{col} {ddl}" for col, ddl in _THREAT_V6_COLUMNS)

_THREATS = f"""
CREATE TABLE IF NOT EXISTS threats (
  threat_id    INTEGER PRIMARY KEY,
  scan_id      TEXT    NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
  threat_ref   TEXT    NOT NULL,
  site_key     TEXT,
  title        TEXT    NOT NULL,
  stride_type  TEXT    {_in("stride_type", STRIDE_TYPES)},
  impact       TEXT    {_in("impact", IMPACTS)},
  evidence     TEXT,
  controls     TEXT,
  enables      TEXT    NOT NULL DEFAULT '[]',
  {_THREAT_V6_FIELDS}
);
"""

_THREAT_SITES = f"""
CREATE TABLE IF NOT EXISTS threat_sites (
  threat_id  INTEGER NOT NULL REFERENCES threats(threat_id) ON DELETE CASCADE,
  site_key   TEXT    NOT NULL,
  kind       TEXT    NOT NULL {_in("kind", SITE_KINDS)}
);
"""

# One row per S4 candidate of a scan, written once after the report; no product code reads it
_CANDIDATES = f"""
CREATE TABLE IF NOT EXISTS candidates (
  candidate_row       INTEGER PRIMARY KEY,
  scan_id             TEXT    NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
  repo_id             TEXT    NOT NULL REFERENCES repos(repo_id) ON DELETE CASCADE,
  candidate_id        TEXT    NOT NULL,
  description_key     TEXT    NOT NULL,
  unit_id             TEXT,
  threat_id           TEXT,
  role                TEXT    NOT NULL {_in("role", CANDIDATE_ROLES)},
  first_line          INTEGER,
  alias_of            TEXT,
  file                TEXT    NOT NULL,
  line                INTEGER NOT NULL,
  line_end            INTEGER,
  model_line          INTEGER,
  site_key            TEXT,
  anchor_tier         TEXT,
  sink_ref            TEXT,
  source_ref          TEXT,
  content_id          TEXT,
  place_id            TEXT,
  statement_key       TEXT,
  shape_key           TEXT,
  cwe                 TEXT,
  weakness_group      TEXT,
  vuln_class          TEXT,
  category            TEXT,
  outcome             TEXT    NOT NULL {_in("outcome", CANDIDATE_OUTCOMES)},
  merge_rule          TEXT,
  merged_into         TEXT,
  verdict             TEXT,
  verdict_confidence  INTEGER,
  verdict_reason      TEXT,
  same_control_as     TEXT,
  tags                TEXT    NOT NULL DEFAULT '[]',
  finding_key         TEXT,
  case_id             TEXT,
  severity            TEXT,
  cvss_vector         TEXT,
  cvss_score          REAL,
  channel             TEXT,
  title               TEXT    NOT NULL,
  description         TEXT,
  impact              TEXT,
  exploit_scenario    TEXT,
  recommendation      TEXT,
  preconditions       TEXT    NOT NULL DEFAULT '[]',
  UNIQUE (scan_id, candidate_id)
);
CREATE INDEX IF NOT EXISTS ix_candidates_repo_key ON candidates(repo_id, finding_key);
CREATE INDEX IF NOT EXISTS ix_candidates_scan_description ON candidates(scan_id, description_key);
"""

_INDEXES = """
CREATE INDEX IF NOT EXISTS ix_scans_repo ON scans(repo_id, started_at);
CREATE INDEX IF NOT EXISTS ix_scans_started ON scans(started_at);
CREATE INDEX IF NOT EXISTS ix_ev_probes_scan ON ev_probes(scan_id, replay_key);
CREATE UNIQUE INDEX IF NOT EXISTS ux_findings_scan_key ON findings(scan_id, finding_key, weakness_group);
CREATE INDEX IF NOT EXISTS ix_findings_repo_key ON findings(repo_id, finding_key);
CREATE UNIQUE INDEX IF NOT EXISTS ux_threats_scan_ref ON threats(scan_id, threat_ref);
CREATE INDEX IF NOT EXISTS ix_threats_scan ON threats(scan_id);
CREATE INDEX IF NOT EXISTS ix_threat_sites_site_key ON threat_sites(site_key);
CREATE INDEX IF NOT EXISTS ix_threat_sites_threat ON threat_sites(threat_id);
"""

# auto_vacuum MUST precede the first CREATE TABLE or it is silently ignored; journal_mode=WAL persists once set.
_DDL = ("PRAGMA auto_vacuum  = INCREMENTAL;\nPRAGMA journal_mode = WAL;\n"
        + _REPOS + _SCANS + _CHECKPOINTS + _EV_REPLAYS + _EV_PROBES + _FINDINGS + _THREATS
        + _THREAT_SITES + _CANDIDATES + _INDEXES)

_DDL_BASE = """
PRAGMA auto_vacuum  = INCREMENTAL;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS runs (
  run_id     TEXT PRIMARY KEY,
  repo_root  TEXT NOT NULL,
  repo_name  TEXT,
  app_id     TEXT,
  started_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS checkpoints (
  run_id     TEXT    NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  step       TEXT    NOT NULL,
  payload    BLOB    NOT NULL,
  size       INTEGER NOT NULL CHECK (size <= 104857600),
  created_at TEXT    NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (run_id, step)
);

-- Exploit-verification replay bundles: the confirming exchange for each exploit-verified
-- finding, kept so a later `ev-replay` (a SEPARATE invocation, after the fix is
-- deployed) can re-send it and re-decide. Deliberately NOT a `checkpoints` row: unlike
-- resume state, these must SURVIVE a fresh rescan so replay works after a
-- remediate+rescan cycle. They are pruned with their scan (FK cascade).
CREATE TABLE IF NOT EXISTS ev_replays (
  run_id      TEXT    NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  finding_key TEXT    NOT NULL,
  payload     BLOB    NOT NULL,
  size        INTEGER NOT NULL CHECK (size <= 1048576),
  created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (run_id, finding_key)
);

-- Exploit-verification probe log: EVERY payload EV sent this run (confirmed or not),
-- one row per request, tagged with the finding it came from and the endpoint it hit.
-- Distinct from ev_replays (which keeps only the single CONFIRMING exchange per verified
-- finding): this is the broad corpus for replay/analysis, written only when the profile
-- opts in (step6_exploit_verification.store_probes). The caller redacts credential
-- material (JWTs and credential-named values) from the request/response fields before
-- insert; auth_applied holds channel NAMES only, never a token.
CREATE TABLE IF NOT EXISTS ev_probes (
  id              INTEGER PRIMARY KEY,
  run_id          TEXT    NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  finding_key     TEXT    NOT NULL,
  finding_title   TEXT,
  file            TEXT,
  line_start      INTEGER,
  line_end        INTEGER,
  cwe             TEXT,
  vuln_class      TEXT,
  ev_class        TEXT,
  ev_subtype      TEXT,
  ev_verdict      TEXT,
  endpoint_method TEXT,
  endpoint_path   TEXT,
  payload_label   TEXT,
  injection_point TEXT,
  req_method      TEXT,
  req_url         TEXT,
  req_query       TEXT,
  req_body        TEXT,
  authed          INTEGER,
  auth_applied    TEXT,
  resp_status     INTEGER,
  resp_ms         INTEGER,
  resp_snippet    TEXT,
  created_at      TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS ix_ev_probes_run ON ev_probes(run_id);
CREATE INDEX IF NOT EXISTS ix_ev_probes_finding ON ev_probes(run_id, finding_key);

CREATE TABLE IF NOT EXISTS callgraph_snapshots (
    run_id            TEXT    NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    graph_id          TEXT    NOT NULL,
    node_count        INTEGER NOT NULL DEFAULT 0,
    edge_count        INTEGER NOT NULL DEFAULT 0,
    entry_point_count INTEGER NOT NULL DEFAULT 0,
    sink_count        INTEGER NOT NULL DEFAULT 0,
    created_at        TEXT    NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (run_id, graph_id)
);

CREATE TABLE IF NOT EXISTS callgraph_nodes (
    run_id                 TEXT    NOT NULL,
    graph_id               TEXT    NOT NULL,
    qnode                  TEXT    NOT NULL,
    file_path              TEXT    NOT NULL DEFAULT '',
    function_name          TEXT    NOT NULL DEFAULT '',
    start_line             INTEGER NOT NULL DEFAULT 0,
    end_line               INTEGER NOT NULL DEFAULT 0,
    is_entry_point         INTEGER NOT NULL DEFAULT 0,
    entry_kind             TEXT    NOT NULL DEFAULT '',
    reachable_from_unauth  INTEGER NOT NULL DEFAULT 0,
    is_sink                INTEGER NOT NULL DEFAULT 0,
    sink_line              INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (run_id, graph_id, qnode),
    FOREIGN KEY (run_id, graph_id)
        REFERENCES callgraph_snapshots(run_id, graph_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS callgraph_edges (
    run_id        TEXT NOT NULL,
    graph_id      TEXT NOT NULL,
    caller_qnode  TEXT NOT NULL,
    callee_qnode  TEXT NOT NULL,
    PRIMARY KEY (run_id, graph_id, caller_qnode, callee_qnode),
    FOREIGN KEY (run_id, graph_id)
        REFERENCES callgraph_snapshots(run_id, graph_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS callgraph_stage_refs (
    run_id      TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    step        TEXT NOT NULL,
    graph_id    TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (run_id, step),
    FOREIGN KEY (run_id, graph_id)
        REFERENCES callgraph_snapshots(run_id, graph_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_runs_updated ON runs(updated_at);
CREATE INDEX IF NOT EXISTS ix_callgraph_stage_refs_graph
    ON callgraph_stage_refs(run_id, graph_id);
CREATE INDEX IF NOT EXISTS ix_callgraph_nodes_file
    ON callgraph_nodes(run_id, file_path, function_name);
CREATE INDEX IF NOT EXISTS ix_callgraph_edges_caller
    ON callgraph_edges(run_id, caller_qnode);
CREATE INDEX IF NOT EXISTS ix_callgraph_edges_callee
    ON callgraph_edges(run_id, callee_qnode);
"""



_DDL_V2 = """
CREATE TABLE IF NOT EXISTS callgraph_snapshots (
    run_id            TEXT    NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    graph_id          TEXT    NOT NULL,
    node_count        INTEGER NOT NULL DEFAULT 0,
    edge_count        INTEGER NOT NULL DEFAULT 0,
    entry_point_count INTEGER NOT NULL DEFAULT 0,
    sink_count        INTEGER NOT NULL DEFAULT 0,
    created_at        TEXT    NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (run_id, graph_id)
);

CREATE TABLE IF NOT EXISTS callgraph_nodes (
    run_id                 TEXT    NOT NULL,
    graph_id               TEXT    NOT NULL,
    qnode                  TEXT    NOT NULL,
    file_path              TEXT    NOT NULL DEFAULT '',
    function_name          TEXT    NOT NULL DEFAULT '',
    start_line             INTEGER NOT NULL DEFAULT 0,
    end_line               INTEGER NOT NULL DEFAULT 0,
    is_entry_point         INTEGER NOT NULL DEFAULT 0,
    entry_kind             TEXT    NOT NULL DEFAULT '',
    reachable_from_unauth  INTEGER NOT NULL DEFAULT 0,
    is_sink                INTEGER NOT NULL DEFAULT 0,
    sink_line              INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (run_id, graph_id, qnode),
    FOREIGN KEY (run_id, graph_id)
        REFERENCES callgraph_snapshots(run_id, graph_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS callgraph_edges (
    run_id        TEXT NOT NULL,
    graph_id      TEXT NOT NULL,
    caller_qnode  TEXT NOT NULL,
    callee_qnode  TEXT NOT NULL,
    PRIMARY KEY (run_id, graph_id, caller_qnode, callee_qnode),
    FOREIGN KEY (run_id, graph_id)
        REFERENCES callgraph_snapshots(run_id, graph_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS callgraph_stage_refs (
    run_id      TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    step        TEXT NOT NULL,
    graph_id    TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (run_id, step),
    FOREIGN KEY (run_id, graph_id)
        REFERENCES callgraph_snapshots(run_id, graph_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_callgraph_stage_refs_graph
    ON callgraph_stage_refs(run_id, graph_id);
CREATE INDEX IF NOT EXISTS ix_callgraph_nodes_file
    ON callgraph_nodes(run_id, file_path, function_name);
CREATE INDEX IF NOT EXISTS ix_callgraph_edges_caller
    ON callgraph_edges(run_id, caller_qnode);
CREATE INDEX IF NOT EXISTS ix_callgraph_edges_callee
    ON callgraph_edges(run_id, callee_qnode);
"""

# v2->v3: adds ev_replays + ev_probes; idempotent; one migration, not two, as neither has shipped
_DDL_V3 = """
CREATE TABLE IF NOT EXISTS ev_replays (
  run_id      TEXT    NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  finding_key TEXT    NOT NULL,
  payload     BLOB    NOT NULL,
  size        INTEGER NOT NULL CHECK (size <= 1048576),
  created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (run_id, finding_key)
);
    
CREATE TABLE IF NOT EXISTS ev_probes (
  id              INTEGER PRIMARY KEY,
  run_id          TEXT    NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  finding_key     TEXT    NOT NULL,
  finding_title   TEXT,
  file            TEXT,
  line_start      INTEGER,
  line_end        INTEGER,
  cwe             TEXT,
  vuln_class      TEXT,
  ev_class        TEXT,
  ev_subtype      TEXT,
  ev_verdict      TEXT,
  endpoint_method TEXT,
  endpoint_path   TEXT,
  payload_label   TEXT,
  injection_point TEXT,
  req_method      TEXT,
  req_url         TEXT,
  req_query       TEXT,
  req_body        TEXT,
  authed          INTEGER,
  auth_applied    TEXT,
  resp_status     INTEGER,
  resp_ms         INTEGER,
  resp_snippet    TEXT,
  created_at      TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS ix_ev_probes_run ON ev_probes(run_id);
CREATE INDEX IF NOT EXISTS ix_ev_probes_finding ON ev_probes(run_id, finding_key);
"""

# The instance table of a store whose checkpoints carry an instance_id; `_upgrade` creates it
# empty for a store without one, so `_DDL_V4` reads both shapes.
_RUN_INSTANCES = """
CREATE TABLE IF NOT EXISTS run_instances (
  run_id      TEXT NOT NULL,
  instance_id TEXT NOT NULL,
  started_at  TEXT,
  finished_at TEXT,
  PRIMARY KEY (run_id, instance_id)
);
"""


def _scan_of(alias: str) -> str:
    """The migrated scan_id of the run instance a row *alias* names: `migrated-<run_id>` for 'legacy'."""
    return (f"'migrated-' || {alias}.run_id || "
            f"CASE {alias}.instance_id WHEN 'legacy' THEN '' ELSE '-' || {alias}.instance_id END")


#: When an instance last wrote a checkpoint: how `--resume` ranked an instance with no start of its own.
_LAST_CHECKPOINT = ("(SELECT MAX(c.created_at) FROM checkpoints c "
                    "WHERE c.run_id = i.run_id AND c.instance_id = i.instance_id)")

# The v4 tables, stamped v5: runs become repos, each run instance becomes a scan that its
# checkpoints and EV rows move under, the call-graph cache tables go. One script, run in one
# transaction by ``_upgrade``: every 1.x release up to 1.5.1 shipped schema 2 or 3, one 'legacy'
# instance per run whose scan keeps the run's last update. A run with other instances orders its
# scans as `--resume` ranked them: by start, else by last checkpoint, a tie by start order. An
# instance without its own repo_identity records no HEAD, so `--resume` does not judge it by another's.
_DDL_V4 = f"""
DROP TABLE IF EXISTS callgraph_stage_refs; DROP TABLE IF EXISTS callgraph_edges;
DROP TABLE IF EXISTS callgraph_nodes;      DROP TABLE IF EXISTS callgraph_snapshots;
{_REPOS}
INSERT INTO repos(repo_id, repo_root, repo_name, started_at)
  SELECT run_id, repo_root, repo_name, started_at FROM runs;
{_SCANS}
WITH inst(run_id, instance_id) AS (
  SELECT run_id, instance_id FROM checkpoints
  UNION SELECT run_id, instance_id FROM ev_replays
  UNION SELECT run_id, instance_id FROM ev_probes),
keyed(run_id) AS (SELECT DISTINCT run_id FROM inst WHERE instance_id <> 'legacy')
INSERT INTO scans(scan_id, repo_id, repo_head, stop_after, started_at, finished_at)
  SELECT {_scan_of("i")}, i.run_id,
         (SELECT trim(CAST(c.payload AS TEXT), '"') FROM checkpoints c
           WHERE c.run_id = i.run_id AND c.instance_id = i.instance_id
             AND c.step = 'repo_identity'),
         'migrated',
         CASE WHEN k.run_id IS NULL THEN r.updated_at
              ELSE COALESCE(ri.started_at, {_LAST_CHECKPOINT}, r.updated_at) END,
         CASE WHEN k.run_id IS NULL THEN r.updated_at
              WHEN ri.run_id IS NOT NULL THEN ri.finished_at
              ELSE COALESCE({_LAST_CHECKPOINT}, r.updated_at) END
  FROM inst i JOIN runs r ON r.run_id = i.run_id
  LEFT JOIN keyed k ON k.run_id = i.run_id
  LEFT JOIN run_instances ri ON ri.run_id = i.run_id AND ri.instance_id = i.instance_id
  ORDER BY ri.rowid;
ALTER TABLE checkpoints RENAME TO checkpoints_v3;
ALTER TABLE ev_replays  RENAME TO ev_replays_v3;
ALTER TABLE ev_probes   RENAME TO ev_probes_v3;
{_CHECKPOINTS}{_EV_REPLAYS}{_EV_PROBES}{_FINDINGS}{_THREATS}{_THREAT_SITES}{_CANDIDATES}
INSERT INTO checkpoints(scan_id, stage, payload, size, created_at)
  SELECT {_scan_of("c")}, c.step, c.payload, c.size, c.created_at
  FROM checkpoints_v3 c WHERE c.step <> 'repo_identity';
INSERT INTO ev_replays(scan_id, replay_key, payload, size, created_at)
  SELECT {_scan_of("e")}, e.finding_key, e.payload, e.size, e.created_at FROM ev_replays_v3 e;
INSERT INTO ev_probes(id, scan_id, replay_key, finding_title, file, line_start, line_end, cwe,
  vuln_class, ev_class, ev_subtype, ev_verdict, endpoint_method, endpoint_path, payload_label,
  injection_point, req_method, req_url, req_query, req_body, authed, auth_applied,
  resp_status, resp_ms, resp_snippet, created_at)
  SELECT p.id, {_scan_of("p")}, p.finding_key, p.finding_title, p.file, p.line_start,
  p.line_end, p.cwe, p.vuln_class, p.ev_class, p.ev_subtype, p.ev_verdict, p.endpoint_method,
  p.endpoint_path, p.payload_label, p.injection_point, p.req_method, p.req_url, p.req_query,
  p.req_body, p.authed, p.auth_applied, p.resp_status, p.resp_ms, p.resp_snippet, p.created_at
  FROM ev_probes_v3 p;
DROP TABLE checkpoints_v3; DROP TABLE ev_replays_v3; DROP TABLE ev_probes_v3;
DROP TABLE run_instances; DROP TABLE runs;
{_INDEXES}
"""
