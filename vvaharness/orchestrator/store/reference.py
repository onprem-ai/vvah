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
"""MITRE's CWE and CAPEC reference data, a read-only SQLite file `vvaharness setup` builds from MITRE's pinned XML."""
from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from functools import cache
from pathlib import Path
from xml.etree import ElementTree as ET

from vvaharness.orchestrator.store import mitre_catalog
from vvaharness.rules.cwe import CWE_TERMS_URL, LATEST_KNOWN_CWE_VERSION
from vvaharness.util import logs
from vvaharness.util.warn_once import warn_once

log = logs.get_logger(__name__)
_WARNED_REFERENCE: set[str] = set()

REFERENCE_DB_NAME = "mitre.db"
REFERENCE_DB_ENV = "VVAHARNESS_MITRE_DB"

_DDL = """
CREATE TABLE cwe_relationships (
  cwe_id         TEXT NOT NULL,
  related_cwe_id TEXT NOT NULL,
  nature         TEXT NOT NULL,
  PRIMARY KEY (cwe_id, related_cwe_id, nature)
);
CREATE INDEX ix_cwe_relationships_related ON cwe_relationships(related_cwe_id);
CREATE TABLE cwe_weaknesses (
  cwe_id        TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  description   TEXT NOT NULL,
  mitigations   TEXT NOT NULL,
  abstraction   TEXT NOT NULL CHECK (abstraction IN ('Pillar', 'Class', 'Base', 'Variant', 'Compound')),
  status        TEXT NOT NULL,
  mapping_usage TEXT NOT NULL
);
CREATE TABLE capec_attack_patterns (
  capec_id        TEXT PRIMARY KEY,
  name            TEXT NOT NULL,
  description     TEXT NOT NULL,
  prerequisites   TEXT NOT NULL,
  execution_flow  TEXT NOT NULL,
  abstraction     TEXT NOT NULL CHECK (abstraction IN ('Meta', 'Standard', 'Detailed')),
  status          TEXT NOT NULL,
  domains         TEXT NOT NULL,
  mechanisms      TEXT NOT NULL
);
CREATE TABLE cwe_capec (
  cwe_id   TEXT NOT NULL,
  capec_id TEXT NOT NULL,
  PRIMARY KEY (cwe_id, capec_id)
);
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
"""

#: Every table the reference DB holds with its column count, in load order.
TABLES: tuple[tuple[str, int], ...] = (
    ("cwe_relationships", 3),
    ("cwe_weaknesses", 7),
    ("capec_attack_patterns", 9),
    ("cwe_capec", 2),
)


#: How many releases the vendored CWE data may trail LATEST_KNOWN_CWE_VERSION before doctor warns.
_ALLOWED_RELEASE_LAG = 1


def reference_path() -> Path:
    """Where the reference DB lives: ``$VVAHARNESS_MITRE_DB``, else ``~/.vvaharness/reference/mitre.db``."""
    return Path(os.environ.get(REFERENCE_DB_ENV)
                or Path.home() / ".vvaharness" / "reference" / REFERENCE_DB_NAME)


def connect_reference() -> sqlite3.Connection:
    """Open the reference DB read-only; it is never written by a scan."""
    if not reference_path().is_file():
        raise sqlite3.OperationalError(f"{reference_path()} is missing; run `vvaharness setup`")
    return sqlite3.connect(f"{reference_path().as_uri()}?mode=ro&immutable=1", uri=True)


def fetch_reference(sql: str, params: tuple, what: str) -> list[tuple] | None:
    """Rows for *sql* from the reference DB, or None (logged) when it cannot be opened or queried."""
    try:
        with closing(connect_reference()) as con:
            return con.execute(sql, params).fetchall()
    except sqlite3.Error as exc:
        warn_once(_WARNED_REFERENCE, type(exc).__name__,
                  f"WARN [reference]: the MITRE reference database could not be read for {what} "
                  f"({type(exc).__name__}); site categories, CWE guidance, skill choice, "
                  f"chain classes and CAPEC context run without MITRE data. "
                  f"Run `vvaharness setup` to build it.")
        return None


def catalog_rows(cwe: ET.Element, capec: ET.Element) -> dict[str, list[tuple[str, ...]]]:
    """Each reference table's rows, extracted from the parsed CWE and CAPEC catalogs."""
    mapping = mitre_catalog.cwe_capec(cwe)
    return {"cwe_relationships": mitre_catalog.relationships(cwe),
            "cwe_weaknesses": mitre_catalog.weaknesses(cwe),
            "capec_attack_patterns": mitre_catalog.attack_patterns(capec, {c for _, c in mapping}),
            "cwe_capec": mapping}


def build_reference_db(target: Path, cwe: ET.Element, capec: ET.Element) -> None:
    """Write a fresh reference DB at *target* from the parsed catalogs, swapped in atomically."""
    rows = catalog_rows(cwe, capec)
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    staging.unlink(missing_ok=True)
    with closing(sqlite3.connect(staging)) as con:
        con.executescript(_DDL)
        with con:
            for table, width in TABLES:
                marks = ", ".join("?" * width)
                con.executemany(f"INSERT OR IGNORE INTO {table} VALUES ({marks})", rows[table])
            con.executemany("INSERT INTO meta VALUES (?, ?)", mitre_catalog.versions(cwe, capec))
        con.execute("VACUUM")
    os.replace(staging, target)
    reference_versions.cache_clear()


def ensure_reference_db(*, refresh: bool = False) -> Path:
    """Build the reference DB from MITRE's pinned releases unless it already exists."""
    target = reference_path()
    if refresh or not target.is_file():
        build_reference_db(target, *mitre_catalog.download())
    return target


#: This module's own license header, reused verbatim at the top of the generated module.
_LICENSE = Path(__file__).read_text(encoding="utf-8").split(chr(34) * 3, 1)[0]

#: The generated report-side name table: a stdlib-free copy of cwe_weaknesses.name.
NAMES_MODULE = Path(__file__).resolve().parents[2] / "report" / "cwe_names.py"

_NAMES_HEADER = '''"""CWE id -> MITRE name for every non-deprecated weakness, generated from the MITRE reference DB."""
# Generated by scripts/build_mitre_db.py from MITRE CWE {version} -- do not hand-edit.
# The CWE names are MITRE data, not licensed under the Apache License above:
# Copyright © 2006-2026, The MITRE Corporation. {terms}
# Imports nothing, so report.cwe stays importable from the contracts without the store.

CWE_NAMES: dict[str, str] = {{
'''


def names_module_text(db: Path) -> str:
    """The source of report/cwe_names.py for the reference DB at *db*."""
    with closing(sqlite3.connect(db)) as con:
        meta = dict(con.execute("SELECT key, value FROM meta").fetchall())
        rows = con.execute("SELECT cwe_id, name FROM cwe_weaknesses WHERE status != 'Deprecated' "
                           "ORDER BY CAST(SUBSTR(cwe_id, 5) AS INTEGER)").fetchall()
    body = "".join(f"    {cwe!r}: {name!r},\n" for cwe, name in rows)
    return (_LICENSE + _NAMES_HEADER.format(version=meta.get("cwe_version", "?"),
                                           terms=CWE_TERMS_URL)
            + body + "}\n")


@cache
def reference_versions() -> dict[str, str]:
    """The catalog versions and dates stamped into the reference DB, e.g. ``{"cwe_version": "4.20"}``."""
    try:
        with closing(connect_reference()) as con:
            return dict(con.execute("SELECT key, value FROM meta").fetchall())
    except sqlite3.Error as exc:
        log.warning("reference DB version lookup failed: %s", exc)
        return {}


def _release(version: str) -> tuple[int, ...]:
    """*version* as comparable integers; empty when it is not dotted digits."""
    parts = version.split(".")
    return tuple(int(p) for p in parts) if all(p.isdigit() for p in parts) else ()


def cwe_staleness(vendored: str, latest: str = LATEST_KNOWN_CWE_VERSION) -> str:
    """A warning when *vendored* trails *latest* by more than the allowed releases, else ""."""
    have, want = _release(vendored), _release(latest)
    if not have:
        return "the MITRE reference DB is missing or unstamped; run `vvaharness setup`"
    if have[:1] != want[:1] or want[-1] - have[-1] > _ALLOWED_RELEASE_LAG:
        return (f"CWE {vendored} is more than {_ALLOWED_RELEASE_LAG} release behind {latest}; "
                f"bump CWE_VERSION in vvaharness/rules/cwe.py and run `vvaharness setup --refresh-mitre`")
    return ""


__all__ = ["LATEST_KNOWN_CWE_VERSION", "NAMES_MODULE", "REFERENCE_DB_ENV", "REFERENCE_DB_NAME",
           "TABLES", "build_reference_db", "catalog_rows", "connect_reference", "cwe_staleness",
           "ensure_reference_db", "names_module_text", "reference_path", "reference_versions"]
