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
"""The state DB itself: where it lives, how it is opened and hardened, and repo rows."""
from __future__ import annotations

import errno
import os
import re
import shutil
import sqlite3
import stat
import sys
import threading
import time
from collections.abc import Collection
from contextlib import closing, contextmanager, suppress
from functools import partial
from pathlib import Path
from typing import Final

from vvaharness.orchestrator.store._schema import (
    _CANDIDATES,
    _DDL,
    _DDL_V2,
    _DDL_V3,
    _DDL_V4,
    _FINDINGS_V7_COLUMNS,
    _RUN_INSTANCES,
    _THREAT_V6_COLUMNS,
)
from vvaharness.util import console
from vvaharness.util.warn_once import warn_once

# Guarded at IMPORT, not at use: fcntl does not exist on Windows.
try:
    import fcntl
except ImportError:
    fcntl = None

# v7 adds the findings content-id columns, v6 the threats columns; v5 kept v4's tables as-is.
_SCHEMA_VERSION = 7

#: The tables an instance-keyed store keys by `(run_id, instance_id, ...)`.
_INSTANCE_KEYED = ("checkpoints", "ev_replays", "ev_probes")

# Bundles are small (bodies capped at 512 bytes); enforced here AND by a CHECK, so direct INSERT too
_REPLAY_MAX_BYTES = 1024 * 1024

# Confidentiality: payloads embed scanned SOURCE, sqlite3 creates at umask 0644; pin 0600 + sidecars
_DB_FILE_MODE = 0o600
_STATE_DIR_MODE = 0o700
_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
# Windows has no meaningful chmod/POSIX mode bits: every hardening step below is gated on this.
_POSIX = os.name == "posix"
_PERM_WARNED: set[str] = set()
# Absent on Windows, where the flock path returns before any open() anyway.
_O_NOFOLLOW: Final = getattr(os, "O_NOFOLLOW", 0)
# What O_NOFOLLOW reports on a symlink (ELOOP Linux, EMLINK macOS/BSD); ENOTDIR = planted file
_SYMLINK_ERRNOS: Final = frozenset({errno.ELOOP, errno.EMLINK, errno.ENOTDIR})


def _warn_once(key: str, message: str) -> None:
    """Permission problems degrade to a single stderr warning per path per process — a confidentiality hardening..."""
    warn_once(_PERM_WARNED, key, f"  [store] WARN: {message}")


def _tighten_mode(path: Path, mode: int) -> None:
    """Best-effort chmod of *path* down to *mode* when it is looser."""
    # Never raises; never loosens an already-tighter mode; non-POSIX is skipped entirely
    # lstat, and a symlink is left alone: chmod follows it, and a planted link must not be followed
    if not _POSIX:
        return
    try:
        st = os.lstat(path)
    except OSError:
        return  # absent (e.g. no sidecar yet) — nothing to tighten
    if stat.S_ISLNK(st.st_mode):
        _warn_once(str(path),
                   f"not tightening permissions on {path}: it is a symlink. "
                   f"Nothing under the state root should be one — inspect it")
        return
    current = stat.S_IMODE(st.st_mode)
    if not (current & ~mode):
        return  # already at least as tight as the target
    try:
        os.chmod(path, mode)
    except OSError as e:
        _warn_once(str(path),
                   f"could not tighten permissions on {path} (mode "
                   f"{current:o}; it holds scanned-source snippets): {e}")


class StoreError(RuntimeError):
    """A state-store precondition we refuse to silently work around: a symlinked state directory or DB path, or a state root that exists but is not a directory."""


class StateIntegrityError(StoreError):
    """A value read back from the state tree is not one this code could have written."""
    # The state dir is container-writable at every sandbox.fs level: what comes out is untrusted


def state_root() -> Path:
    """Where scan state lives, resolved and nothing more."""
    # Deliberately NO I/O: scan.py resolves this pre-safety-check, so --stop-after must not mkdir ~
    return Path(os.environ.get("VVAHARNESS_STATE_DIR")
                or Path.home() / ".vvaharness" / "state")


def ensure_state_dir(*parts: str) -> Path:
    """Return ``state_root()/ *parts``, creating each level owner-only."""
    # Only place state-root dirs are made; tighten EVERY level (parents=True leaves umask default)
    root = state_root()
    if _POSIX:
        # lstat BEFORE anything follows it: is_dir() would follow, letting a planted link redirect
        try:
            lst = root.lstat()
        except OSError:
            lst = None
        if lst is not None and stat.S_ISLNK(lst.st_mode):
            raise StoreError(
                f"refusing to use state directory {root}: it is a symlink")
    if root.is_dir():
        # NOT one decision: VVAHARNESS_STATE_DIR -> warn only (operator chose it); default -> repair
        if _POSIX:
            try:
                mode = stat.S_IMODE(root.stat().st_mode)
            except OSError:
                mode = 0
            if mode & 0o077:
                if os.environ.get("VVAHARNESS_STATE_DIR"):
                    _warn_once(
                        str(root),
                        f"state directory {root} is group/other-accessible "
                        f"(mode {mode:o}) and holds scanned-source snippets — "
                        "consider `chmod 700` if it is not shared on purpose")
                else:
                    _tighten_mode(root, _STATE_DIR_MODE)
                    _warn_once(
                        str(root),
                        f"tightened {root} from mode {mode:o} to 700 — it holds "
                        "scanned-source snippets. Set VVAHARNESS_STATE_DIR to a "
                        "path you manage if you need to share this state")
    else:
        try:
            root.mkdir(parents=True, exist_ok=True)
        except FileExistsError as e:
            # exist_ok forgives only an existing *directory*; a plain file is refused cleanly
            raise StoreError(
                f"refusing to use state directory {root}: it exists and is not "
                "a directory") from e
        # A directory this process created is owner-only by construction.
        _tighten_mode(root, _STATE_DIR_MODE)
    path = root
    for part in parts:
        _check_component(part)
        path = path / part
        _mkdir_no_symlink(path)
        _tighten_mode(path, _STATE_DIR_MODE)
    # Every level created beneath the root is pinned; the resolved leaf must still land inside it
    if parts and not _resolved_within(path, root):
        raise StateIntegrityError(
            f"refusing state directory {path}: it resolves outside the state root "
            f"{root}")
    return path


def _resolved_within(path: Path, root: Path) -> bool:
    """True when *path* resolves inside *root*; a resolve() that cannot complete (a loop) is not inside."""
    try:
        return path.resolve().is_relative_to(root.resolve())
    except OSError:
        return False


def within_state_root(path: Path) -> bool:
    """True when *path* resolves inside the state root."""
    # Seam for host-side readers of the container-writable artifacts tree (remediation discovery)
    return _resolved_within(path, state_root())


def _check_component(part: str) -> None:
    """Refuse a path component that could leave the state root."""
    # Path("/a") / "/etc" is /etc and mkdir resolves "..": ids read from the DB are checked first
    if (not part or part in (".", "..") or os.path.isabs(part)
            or "/" in part or "\\" in part):
        raise StateIntegrityError(
            f"refusing unsafe state-directory component {part!r}")


def _mkdir_no_symlink(path: Path) -> None:
    """Create one level under the state root, refusing a symlink or non-directory."""
    # mkdir(exist_ok=True) accepts a symlink-to-dir and _tighten_mode would chmod through it
    try:
        path.mkdir()
    except FileExistsError:
        pass
    if path.is_symlink():
        raise StateIntegrityError(
            f"refusing state directory {path}: it is a symlink, and everything "
            f"beneath the state root must be a real directory")
    if not path.is_dir():
        raise StateIntegrityError(
            f"refusing state directory {path}: it exists and is not a directory")


#: Shared by both resolvers below so the filename exists once.
_DB_NAME = "vvaharness.db"


def db_location() -> Path:
    """The DB path, creating NOTHING -- the read-only counterpart of `db_path`."""
    # Asking whether state exists must not create the state directory; `gc` needs exactly this
    return state_root() / _DB_NAME


def repo_exists(repo_id: str) -> bool:
    """Look up a repo without creating, migrating or changing store permissions."""
    path = db_location()
    try:
        for candidate in (state_root(), path):
            if candidate.is_symlink():
                raise StoreError(f"refusing to inspect state path {candidate}: it is a symlink")
        try:
            path.stat()
        except FileNotFoundError:
            return False
        con = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            return _repo_row(con, repo_id)
        finally:
            con.close()
    except (OSError, sqlite3.Error) as error:
        raise StoreError(f"could not inspect state database at {path}: {error}") from error


def _repo_row(con: sqlite3.Connection, repo_id: str) -> bool:
    """Whether *repo_id* has a row, reading whichever repo table this DB has."""
    table, column = (("repos", "repo_id") if "repos" in _table_names(con)
                     else ("runs", "run_id"))
    return con.execute(f"SELECT 1 FROM {table} WHERE {column} = ?",
                       (repo_id,)).fetchone() is not None


def db_path() -> Path:
    """Resolve the state DB path the same way scan.py resolves the legacy ``checkpoints/`` root, so ``--resume`` and the in-target safety check see the same location."""
    return ensure_state_dir() / _DB_NAME


def _create_db_file_safe(path: Path) -> None:
    """Create the DB file owner-only, refusing a symlink planted at *path*."""
    # Pre-create 0600 before sqlite3's 0644; O_EXCL|O_NOFOLLOW (sqlite3 lacks both), lstat if extant
    try:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR,
                         _DB_FILE_MODE))
        return  # freshly created by us, so not a symlink
    except OSError as err:
        open_err = err  # already exists, or is a symlink; either way, checked below
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        # Report the create's own cause (e.g. EACCES on a read-only dir), not lstat's ENOENT.
        raise FileNotFoundError(
            f"could not create state DB at {path}: {open_err.strerror}") from open_err
    if stat.S_ISLNK(st.st_mode):
        raise StoreError(f"refusing to open state DB at {path}: it is a symlink")
    if not stat.S_ISREG(st.st_mode):
        # sqlite3.connect would open a device or FIFO planted in the container-writable state dir
        raise StateIntegrityError(
            f"refusing to open state DB at {path}: it is not a regular file. The state "
            f"store has been written to by something other than vvaharness; inspect or "
            f"evict it before re-running.")


def connect() -> sqlite3.Connection:
    """Open the state DB, ensure the schema exists, and return a connection — cheap enough to call per operation since sqlite3 connections are thread-affine."""
    path = db_path()
    if _POSIX:
        _create_db_file_safe(path)
    con = sqlite3.connect(path)
    # Per-connection pragmas — must be set on every handle.
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 30000")
    con.execute("PRAGMA synchronous  = NORMAL")
    # The schema defines no trigger or view, so one here was planted -- a container that shared
    # this root could -- and SQLite would run its body inside this process's own writes. Matched
    # as what IS allowed: SQLite also loads a trigger whose `type` is written `TRIGGER`, or
    # `trigger` followed by a NUL, and neither equals 'trigger' in SQL.
    if con.execute("SELECT 1 FROM sqlite_master WHERE type NOT IN ('table', 'index')").fetchone():
        con.close()
        raise StateIntegrityError(
            f"refusing to use state DB at {path}: it defines a trigger or view, which "
            f"vvaharness never creates. The state store has been written to by something "
            f"other than vvaharness; inspect it and then remove the state directory "
            f"({state_root()}) — it is rebuilt on the next run, at the cost of losing "
            f"resumable state — before re-running.")
    # Skipped once user_version matches, so the hot path is three pragmas and two reads.
    have = con.execute("PRAGMA user_version").fetchone()[0]
    if have != _SCHEMA_VERSION:
        try:
            _migrate(con, have, path)
        except BaseException:
            con.close()
            raise
    if "candidates" not in _table_names(con):
        _add_candidates(con, path)
    # Tighten a 0644 DB from an older release plus WAL/SHM/journal sidecars (same payload bytes)
    for p in (path, *(path.with_name(path.name + s)
                      for s in _SIDECAR_SUFFIXES)):
        _tighten_mode(p, _DB_FILE_MODE)
    return con


def _backup_before(con: sqlite3.Connection, path: Path, version: int) -> None:
    """Copy the DB to ``<db>.pre-v<version>.bak`` through SQLite's backup API, WAL included."""
    final = path.with_name(f"{path.name}.pre-v{version}.bak")
    part = final.with_name(f"{final.name}.{os.getpid()}.{threading.get_ident()}.part")
    try:
        target = sqlite3.connect(part)
        try:
            con.backup(target)
            copied = target.execute("PRAGMA user_version").fetchone()[0]
        finally:
            target.close()
        _tighten_mode(part, _DB_FILE_MODE)
        if copied < version:                    # a copy of an already upgraded store is never kept
            os.replace(part, final)
    finally:
        part.unlink(missing_ok=True)


def pre_upgrade_copies() -> list[tuple[Path, int, float]]:
    """``(path, size in bytes, last write in epoch seconds)`` of each ``<db>.pre-v<N>.bak`` copy beside the DB, sorted; reads only, creates nothing."""
    found = []
    for copy in sorted(db_location().parent.glob(f"{_DB_NAME}.pre-v*.bak")):
        try:
            st = copy.lstat()
        except OSError:
            continue                                    # removed since the glob
        found.append((copy, st.st_size, st.st_mtime))
    return found


def _run_atomically(con: sqlite3.Connection, script: str) -> None:
    """Run *script* in one transaction, so a failure leaves the DB exactly as it was."""
    try:
        con.executescript(f"BEGIN IMMEDIATE;\n{script}\nCOMMIT;")
    except sqlite3.Error:
        con.rollback()
        raise


#: Walks a scan and the scans it resumed from, newest first; bind the starting scan id.
CHAIN_CTE = ("WITH RECURSIVE chain(scan_id, depth) AS ("
             " SELECT ?, 0"
             " UNION ALL SELECT s.resumed_from, c.depth + 1 FROM scans s"
             " JOIN chain c ON s.scan_id = c.scan_id"
             " WHERE s.resumed_from IS NOT NULL AND c.depth < 1000) ")


def _migrate(con: sqlite3.Connection, have: int, path: Path | None = None) -> None:
    """Build a fresh DB from ``_DDL``, carry a released one forward, or refuse a newer one."""
    if have > _SCHEMA_VERSION:
        raise StoreError(f"the state database at {path} has schema v{have}, newer than this "
                         f"release reads (v{_SCHEMA_VERSION}); run the release that wrote it, "
                         f"or move the file aside to start a new history")
    if have == 0:
        con.executescript(_DDL)
        # A first open that stopped before its stamp can leave an older release's tables behind
        if _column_steps(con):
            _upgrade(con, have, path)
            return
        con.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
        con.commit()
        return
    _upgrade(con, have, path)


def _add_candidates(con: sqlite3.Connection, path: Path) -> None:
    """Give a store of this version from before the candidates table that table; no copy, as no row changes."""
    try:
        _run_atomically(con, _CANDIDATES)
    except sqlite3.Error as exc:
        _warn_once(f"candidates:{path}", f"could not add the candidates table to {path} "
                                         f"({type(exc).__name__}: {exc}); this scan records no "
                                         f"candidate rows")


def _table_names(con: sqlite3.Connection) -> set[str]:
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def _has_current_tables(con: sqlite3.Connection) -> bool:
    """True for a store already in this release's tables under an older stamp: a release that does not know the stamp resets it."""
    names = _table_names(con)
    return "scans" in names and "runs" not in names


def _columns(con: sqlite3.Connection, table: str) -> set[str]:
    return {c[1] for c in con.execute(f"PRAGMA table_info({table})")}


def _added_columns(con: sqlite3.Connection, table: str,
                   columns: tuple[tuple[str, str], ...]) -> list[str]:
    """An ``ALTER TABLE`` step for each of *columns* that an existing *table* lacks; none for a table not yet created."""
    have = _columns(con, table)
    return [f"ALTER TABLE {table} ADD COLUMN {col} {ddl};"
            for col, ddl in columns if have and col not in have]


def _column_steps(con: sqlite3.Connection) -> str:
    """The steps that give an existing ``threats`` and ``findings`` table this release's columns; empty when both have them."""
    return "\n".join(_added_columns(con, "threats", _THREAT_V6_COLUMNS)
                     + _added_columns(con, "findings", _FINDINGS_V7_COLUMNS))


def _instance_columns(con: sqlite3.Connection) -> str:
    """DDL that gives `_DDL_V4` an instance_id on every row: 'legacy' where a table has none, after finishing an interrupted instance-keying rebuild."""
    out = []
    for t in _INSTANCE_KEYED:
        cols = _columns(con, t)
        if "instance_id" in cols:
            continue
        # That rebuild drops the table before it renames the keyed copy into place
        if not cols and "instance_id" in _columns(con, f"{t}_v4"):
            out.append(f"ALTER TABLE {t}_v4 RENAME TO {t};")
            continue
        out.append(f"DROP TABLE IF EXISTS {t}_v4;\n"
                   f"ALTER TABLE {t} ADD COLUMN instance_id TEXT NOT NULL DEFAULT 'legacy';")
    return "\n".join(out)


def _take_backup(con: sqlite3.Connection, path: Path | None) -> Path | None:
    """One pre-upgrade copy of the state DB at *path*, or None when there is no file to copy."""
    if path is None:
        return None
    bak = path.with_name(f"{path.name}.pre-v{_SCHEMA_VERSION}.bak")
    try:
        _backup_before(con, path, _SCHEMA_VERSION)
    except (sqlite3.Error, OSError) as exc:
        raise StoreError(f"could not write the copy before the upgrade at {bak} "
                         f"({type(exc).__name__}: {exc}); the state database at {path} "
                         f"is unchanged") from exc
    return bak


def _upgrade(con: sqlite3.Connection, have: int, path: Path | None) -> None:
    """Carry a released v2 or v3 store, an instance-keyed one, or a table without this release's columns, to the current tables in one transaction, keeping one pre-upgrade copy."""
    if _has_current_tables(con):
        steps = _column_steps(con)
        if steps:
            bak = _take_backup(con, path)
            try:
                # The column steps reach only tables that exist; v7 also needs the candidates table
                _run_atomically(con, steps + _CANDIDATES
                                + f"\nPRAGMA user_version = {_SCHEMA_VERSION};")
            except sqlite3.Error as exc:
                if (not _column_steps(con)
                        or con.execute("PRAGMA user_version").fetchone()[0] == _SCHEMA_VERSION):
                    return                              # a parallel opener finished first
                raise StoreError(f"upgrading the state database at {path} to v{_SCHEMA_VERSION} "
                                 f"failed and left it unchanged ({type(exc).__name__}: {exc}); "
                                 f"the copy before the upgrade is {bak}") from exc
            console.write(f"  [store] upgraded the state database to v{_SCHEMA_VERSION}; "
                          f"the copy before the upgrade is {bak}")
            return
        if con.execute("PRAGMA user_version").fetchone()[0] != _SCHEMA_VERSION:
            con.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
            con.commit()
            console.write(f"  [store] WARN: the state database at {path} already had the "
                          f"v{_SCHEMA_VERSION} tables under stamp v{have}, now restored to "
                          f"v{_SCHEMA_VERSION}")
        return
    bak = _take_backup(con, path)
    # _DDL_V4 creates threats and findings with every column; the column steps reach only a table
    # that already exists in an older shape, so they are empty for every released layout
    steps = (_DDL_V2 if have < 2 else "", _DDL_V3 if have < 3 else "", _RUN_INSTANCES,
             _instance_columns(con), _DDL_V4, _column_steps(con))
    con.execute("PRAGMA foreign_keys = OFF")          # a no-op inside a transaction
    try:
        _run_atomically(con, "\n".join(steps) + f"\nPRAGMA user_version = {_SCHEMA_VERSION};")
    except sqlite3.Error as exc:
        if con.execute("PRAGMA user_version").fetchone()[0] == _SCHEMA_VERSION:
            return                                      # a parallel opener finished first
        raise StoreError(f"upgrading the state database at {path} to v{_SCHEMA_VERSION} "
                         f"failed and left it unchanged ({type(exc).__name__}: {exc}); "
                         f"the copy before the upgrade is {bak}") from exc
    finally:
        con.execute("PRAGMA foreign_keys = ON")
    con.executescript("PRAGMA incremental_vacuum;")
    console.write(f"  [store] upgraded the state database to v{_SCHEMA_VERSION}; "
                  f"the copy before the upgrade is {bak}")


def register_repo(repo_id: str, *, repo_root: str, repo_name: str | None = None) -> None:
    """Record the repo's root and name, called once at the top of ``scan_repo()``."""
    with closing(connect()) as con, con:
        con.execute(
            "INSERT INTO repos(repo_id, repo_root, repo_name) VALUES (?, ?, ?) "
            "ON CONFLICT(repo_id) DO UPDATE SET "
            "  repo_root = excluded.repo_root, "
            "  repo_name = excluded.repo_name",
            (repo_id, repo_root, repo_name),
        )


def ensure_scan(con: sqlite3.Connection, scan_id: str) -> None:
    """Open an unknown *scan_id* (tests, ad-hoc callers) as its own one-scan repo, so per-scan rows keep their FK."""
    con.execute("INSERT OR IGNORE INTO repos(repo_id, repo_root) SELECT ?, '' "
                "WHERE NOT EXISTS (SELECT 1 FROM scans WHERE scan_id = ?)", (scan_id, scan_id))
    con.execute("INSERT OR IGNORE INTO scans(scan_id, repo_id) VALUES (?, ?)", (scan_id, scan_id))


def latest_scan(repo_id: str, *, with_checkpoints: bool = False) -> str | None:
    """The newest scan of *repo_id* (only one that holds a checkpoint when asked), or ``None`` when there is none."""
    held = ("AND EXISTS (SELECT 1 FROM checkpoints k WHERE k.scan_id = scans.scan_id) "
            if with_checkpoints else "")
    con = connect()
    try:
        row = con.execute(f"SELECT scan_id FROM scans WHERE repo_id = ? {held}"
                          "ORDER BY started_at DESC, rowid DESC LIMIT 1", (repo_id,)).fetchone()
        return row[0] if row else None
    finally:
        con.close()


def scan_head(scan_id: str) -> str | None:
    """The git HEAD *scan_id* recorded at its start, or ``None`` for a non-git target."""
    with closing(connect()) as con:
        row = con.execute("SELECT repo_head FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    return row[0] if row else None


def steps_with_prefix(scan_id: str, prefix: str) -> list[str]:
    """Return the checkpoint stage keys of *scan_id* and the scans it resumed from that start with *prefix*, sorted — the dynamic keys hash engine identity and a case id, so no caller can reconstruct one to look it up directly."""
    con = connect()
    try:
        rows = con.execute(CHAIN_CTE + "SELECT DISTINCT k.stage FROM checkpoints k "
                           "JOIN chain c ON k.scan_id = c.scan_id", (scan_id,)).fetchall()
        return sorted(r[0] for r in rows if r[0].startswith(prefix))
    finally:
        con.close()


def prune_steps(scan_id: str, prefix: str, keep: Collection[str]) -> list[str]:
    """Delete *scan_id*'s checkpoint rows whose stage starts with *prefix* and is not in *keep*, for the standalone remediate/validate commands. Returns the deleted keys, sorted."""
    con = connect()
    try:
        with con:
            rows = con.execute("SELECT stage FROM checkpoints WHERE scan_id = ?",
                               (scan_id,)).fetchall()
            victims = sorted(r[0] for r in rows
                             if r[0].startswith(prefix) and r[0] not in keep)
            con.executemany("DELETE FROM checkpoints WHERE scan_id = ? AND stage = ?",
                            [(scan_id, v) for v in victims])
        return victims
    finally:
        con.close()


_REPO_ID_SHAPE = re.compile(r"[0-9a-f]{32}")


def is_repo_id(value: object) -> bool:
    """True for a string of the shape ``repo_id_for`` mints."""
    return isinstance(value, str) and _REPO_ID_SHAPE.fullmatch(value) is not None


def delete_repo_files(repo_id: str) -> bool:
    """Remove the repo's code-graph workspaces under ``graphs/<repo_id>`` and its auto-step1 overlay under ``checkpoints/<repo_id>``; absent is fine. An id without the minted shape is left alone and returns False."""
    if not is_repo_id(repo_id):
        return False
    for area in ("graphs", "checkpoints"):
        shutil.rmtree(state_root() / area / repo_id, ignore_errors=True)
    return True


def delete_repo(repo_id: str) -> bool:
    """Fully evict a single repo: delete its ``repos`` row, which cascades to its scans and everything they hold, and remove its graphs and auto-step1 overlay."""
    # Same guard as `prune_checkpoints`: `connect()` would create the DB just to report no such repo
    if not db_location().exists():
        return False
    con = connect()
    try:
        with con:
            cur = con.execute("DELETE FROM repos WHERE repo_id = ?", (repo_id,))
            deleted = cur.rowcount or 0
        if deleted:
            # executescript steps the pragma to completion; a bare execute() frees one page on 3.11
            con.executescript("PRAGMA incremental_vacuum;")
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        delete_repo_files(repo_id)
        purge_repo_artifacts(repo_id)
        return deleted > 0
    finally:
        con.close()


#: What `findings.start_scan` mints (uuid4 hex), or the migrated name an upgrade gives a 1.5.1 run
#: or an instance-keyed run; every scan id that reaches a host path is matched against it.
_SCAN_ID_RE: Final = re.compile(r"\A(?:[0-9a-f]{32}|migrated-[0-9a-f]{32}(?:-[0-9a-f]{32})?)\Z")


def is_scan_id(value: object) -> bool:
    """True for a string of the shape a scan id can have."""
    return isinstance(value, str) and _SCAN_ID_RE.fullmatch(value) is not None


def check_repo_id(repo_id: str) -> None:
    """Refuse a ``repos.repo_id`` this code could not have minted (32 hex characters, what repo_id_for mints)."""
    # Public seam for callers vetting a batch BEFORE acting on any
    if is_repo_id(repo_id):
        return
    raise StateIntegrityError(
        f"refusing repo id {repo_id!r}: expected 32 hex characters (what repo_id_for mints), "
        f"because a repo id becomes a delete path under the artifacts tree and a lock path. "
        f"Nothing has been deleted. The state store has been written to by something other "
        f"than vvaharness; inspect it and then remove the state directory ({state_root()}) "
        f"-- it is rebuilt on the next run, at the cost of losing resumable state -- before "
        f"re-running.")


def _checked_scan_id(scan_id: str) -> str:
    """*scan_id* when it has a scan id's shape; else StateIntegrityError, before any path is built."""
    if is_scan_id(scan_id):
        return scan_id
    raise StateIntegrityError(
        f"refusing scan id {scan_id!r} for an artifacts path: it is not one this code mints. "
        f"Nothing was written. The state store has been written to by something other than "
        f"vvaharness; inspect it before re-running.")


_ARTIFACTS_DIR_NAME = "artifacts"


def state_artifacts_dir(repo_id: str, scan_id: str) -> Path:
    """Return ``<state_root>/artifacts/<repo_id>/<scan_id>/``, created owner-only."""
    # Contained runs' output: the repo mount may be read-only; the scan separates concurrent runs
    check_repo_id(repo_id)
    return ensure_state_dir(_ARTIFACTS_DIR_NAME, repo_id, _checked_scan_id(scan_id))


def state_artifacts_root(repo_id: str) -> Path:
    """Return ``<state_root>/artifacts/<repo_id>/`` without creating it; report discovery only reads."""
    # Validated like every joined component: an absolute id would discard the base entirely
    _check_component(repo_id)
    return state_root() / _ARTIFACTS_DIR_NAME / repo_id


@contextmanager
def run_lock(repo_id: str):
    """Advisory per-repo lock in ``<state_dir>/locks/<repo_id>.lock``; yields True if acquired, False if held."""
    # Non-blocking flock: the caller refuses, never waits; the OS drops it on crash; no fcntl -> True
    if fcntl is None:
        yield True
        return
    # O_NOFOLLOW protects only the final component, so the name goes through the component guard
    _check_component(f"{repo_id}.lock")
    lock_path = ensure_state_dir("locks") / f"{repo_id}.lock"
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | _O_NOFOLLOW, _DB_FILE_MODE)
    except OSError as e:
        if e.errno in _SYMLINK_ERRNOS:
            raise StateIntegrityError(
                f"refusing to lock {lock_path}: {e}. A lock file must be a regular "
                f"file under the state root, never a symlink.") from e
        raise  # ENOSPC/EACCES/EROFS etc. -- an environment fault, not an attack
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        yield False
        return
    try:
        yield True
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def purge_repo_artifacts(repo_id: str) -> int:
    """Remove one repo's relocated artifacts from the state tree; returns scan directories removed."""
    # repo_id comes from the container-writable repos table: validated BEFORE it is joined
    _check_component(repo_id)
    target = state_root() / _ARTIFACTS_DIR_NAME / repo_id
    try:
        removed = 0 if target.is_symlink() else sum(1 for p in target.iterdir() if p.is_dir())
    except OSError:
        removed = 0
    return removed if _rmtree_within_root(target) else 0


def purge_scan_artifacts(repo_id: str, scan_id: str) -> bool:
    """Remove one scan's relocated artifacts; True if a directory was removed."""
    _check_component(repo_id)
    if not is_scan_id(scan_id):
        return False
    return _rmtree_within_root(state_root() / _ARTIFACTS_DIR_NAME / repo_id / scan_id)


def _rmtree_within_root(target: Path) -> bool:
    """Delete *target* if it is a real directory inside the state root; True if it is gone."""
    root = state_root()
    if not target.exists() and not target.is_symlink():
        return False
    # A symlinked leaf or intermediate level would redirect the rmtree off the state tree
    if target.is_symlink() or not _resolved_within(target, root):
        _warn_once(str(target),
                   f"not deleting {target}: it is a symlink or resolves outside the "
                   f"state root {root}. Remove it by hand after checking what it "
                   f"points at")
        if target.is_symlink():
            target.unlink()          # drop the planted link, never its target
        return False
    failure: OSError | None = None
    for _ in range(_RMTREE_PASSES):
        failed: list[tuple[str, OSError]] = []
        shutil.rmtree(target, **{_RMTREE_ERROR_HOOK: partial(_record_failure, failed)})
        if not failed:
            return not os.path.lexists(target)
        failure = failed[0][1]
        if any(exc.errno == errno.EMFILE for _, exc in failed):
            _raise_fd_limit()
        for path, _exc in failed:
            _owner_dir_access(path)
    _warn_once(str(target),
               f"could not fully delete {target} — some entries remain, and they can "
               f"quote scanned source: {failure}")
    return False


#: Passes `_rmtree_within_root` makes over a subtree: a contained run owns its files, so it can
#: take its own directories away from their owner, and each pass gives back the ones the last
#: one could not enter. A chain locked deeper than this is left behind with a warning rather
#: than retried without bound.
_RMTREE_PASSES: Final = 32

#: `shutil.rmtree`'s error hook: `onexc` from 3.12, where `onerror` is deprecated.
_RMTREE_ERROR_HOOK: Final = "onexc" if sys.version_info >= (3, 12) else "onerror"


def _record_failure(sink: list[tuple[str, OSError]], _func: object, path: str,
                    exc: object) -> None:
    """`shutil.rmtree`'s hook: note what could not be removed, for the next pass to retry."""
    error = exc[1] if isinstance(exc, tuple) else exc  # `onerror` passes exc_info
    sink.append((path, error if isinstance(error, OSError) else OSError(str(error))))


def _owner_dir_access(path: str) -> None:
    """Give *path*, and the directory holding it, back to their owner, where each is a directory."""
    # `lstat` decides, so a link is never followed to a mode change outside the subtree.
    for candidate in (path, os.path.dirname(path)):
        with suppress(OSError):
            if stat.S_ISDIR(os.lstat(candidate).st_mode):
                os.chmod(candidate, stat.S_IRWXU)


def _raise_fd_limit() -> None:
    """Raise this process's soft open-file limit toward its hard one, for a deep subtree."""
    # `shutil.rmtree` holds one descriptor per directory level, so a deep enough chain runs out
    # of them (macOS's default soft limit is 256). Best effort: some systems cap below the hard
    # limit, so smaller targets are tried in turn.
    try:
        import resource  # POSIX only
    except ImportError:
        return
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    unlimited = resource.RLIM_INFINITY
    for wanted in (hard, 65536, 10240):
        if wanted == unlimited or wanted <= soft or (hard != unlimited and wanted > hard):
            continue
        with suppress(ValueError, OSError):
            resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
            return


#: Each contained target's whole state root (`sandbox.config.spec_from` mounts it): a container
#: reads and writes only its own target's state, never another target's, nor the host's.
_CONTAINED_DIR_NAME: Final = "contained"


def contained_state_location(repo_id: str) -> Path:
    """Where *repo_id*'s contained state lives, creating NOTHING."""
    _check_component(repo_id)
    return state_root() / _CONTAINED_DIR_NAME / repo_id


def contained_state_dir(repo_id: str) -> Path:
    """Create and return *repo_id*'s contained state subtree, every level owner-only."""
    return ensure_state_dir(_CONTAINED_DIR_NAME, repo_id)


def purge_contained_state(repo_id: str) -> bool:
    """Remove *repo_id*'s contained state subtree; True if one was removed."""
    # Container-authored, so it is deleted unopened: nothing in it is read
    return _rmtree_within_root(contained_state_location(repo_id))


def prune_contained_states(max_age_days: int, *,
                           dry_run: bool = False) -> tuple[list[str], list[str]]:
    """Delete contained subtrees unwritten for *max_age_days*; returns ``(deleted, skipped)``."""
    # Age is the newest mtime of the subtree, its DB and the DB's WAL, read without opening the
    # DB (`_contained_age_mtime`). A subtree whose target's run lock is held -- a contained scan in
    # progress takes it on the host -- is skipped, and one written again by the time the lock is
    # taken is kept. ``dry_run`` reports the victims as deleted and touches nothing.
    base = state_root() / _CONTAINED_DIR_NAME
    if base.is_symlink() or not base.is_dir():
        return [], []
    cutoff = time.time() - max_age_days * 86400
    victims = sorted(
        entry.name for entry in base.iterdir()
        if _REPO_ID_SHAPE.fullmatch(entry.name) and not entry.is_symlink() and entry.is_dir()
        and _contained_age_mtime(entry) < cutoff
    )
    if dry_run:
        return victims, []
    deleted: list[str] = []
    skipped: list[str] = []
    for repo_id in victims:
        with run_lock(repo_id) as acquired:
            if not acquired:
                skipped.append(repo_id)
            elif (_contained_age_mtime(base / repo_id) < cutoff
                  and purge_contained_state(repo_id)):
                deleted.append(repo_id)
    return deleted, skipped


#: How far ahead of this clock an mtime may be and still count. The contained run sets its own
#: subtree's times, and one dated far ahead would keep the subtree from ever ageing out; within
#: this slack, clock skew between the host and a network state directory reads as "now".
_FUTURE_MTIME_SLACK_SECONDS: Final = 86400


def _contained_age_mtime(entry: Path) -> float:
    """The mtime a contained subtree's age is judged by, a far-future one not believed."""
    now = time.time()
    newest = max(_mtime(entry / name) for name in ("", _DB_NAME, f"{_DB_NAME}-wal"))
    return 0.0 if newest > now + _FUTURE_MTIME_SLACK_SECONDS else min(newest, now)


def _mtime(path: Path) -> float:
    """*path*'s own mtime, not following a link; 0 when it is absent."""
    try:
        return path.lstat().st_mtime
    except OSError:
        return 0.0
