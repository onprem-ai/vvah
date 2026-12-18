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

"""Per-scan artifacts: each scan owns its rows, a resume reads its parent's, and nothing rewrites another scan."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from vvaharness.orchestrator import checkpoints as ck
from vvaharness.orchestrator import store

_PKG = Path(__file__).resolve().parents[1] / "vvaharness"
_PER_SCAN = ("checkpoints", "ev_replays", "ev_probes", "findings", "threats", "threat_sites")


@pytest.fixture(autouse=True)
def _state(tmp_path, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))


def test_a_resumed_scan_reads_its_parents_stages_and_writes_its_own():
    parent = store.start_scan("repo")
    ck.save_ckpt(None, parent, "s9", "/parent.sarif")
    child = store.start_scan("repo", resumed_from=parent)
    ck.save_ckpt(None, child, "ingest", True)
    assert ck.load_ckpt(None, child, "s9") == "/parent.sarif"
    assert ck.load_ckpt(None, child, "ingest") is True
    assert ck.load_ckpt(None, parent, "ingest") is None


def test_a_child_stage_shadows_the_parents_without_changing_it():
    parent = store.start_scan("repo")
    ck.save_ckpt(None, parent, "s9", "/old.sarif")
    child = store.start_scan("repo", resumed_from=parent)
    ck.save_ckpt(None, child, "s9", "/new.sarif")
    assert ck.load_ckpt(None, child, "s9") == "/new.sarif"
    assert ck.load_ckpt(None, parent, "s9") == "/old.sarif"


def test_a_resume_chain_reads_through_every_ancestor():
    first = store.start_scan("repo")
    ck.save_ckpt(None, first, "s9", "/first.sarif")
    second = store.start_scan("repo", resumed_from=first)
    third = store.start_scan("repo", resumed_from=second)
    assert ck.load_ckpt(None, third, "s9") == "/first.sarif"


def test_a_scan_with_no_checkpoint_is_not_a_resume_source():
    from vvaharness.orchestrator.scan import core
    first = store.start_scan("repo")
    ck.save_ckpt(None, first, "s9", "/first.sarif")
    store.start_scan("repo")
    assert core._resume_source("repo", None) == first


def test_a_fresh_scan_inherits_nothing():
    earlier = store.start_scan("repo")
    ck.save_ckpt(None, earlier, "s9", "/earlier.sarif")
    fresh = store.start_scan("repo")
    assert ck.load_ckpt(None, fresh, "s9") is None
    assert store.latest_scan("repo") == fresh


@pytest.mark.parametrize("age_days, keep_runs", [(30, 10), (0, 1)], ids=["age", "count"])
def test_gc_keeps_the_scan_a_kept_scan_resumed_from(age_days, keep_runs):
    parent = store.start_scan("repo")
    ck.save_ckpt(None, parent, "s9", "/parent.sarif")
    child = store.start_scan("repo", resumed_from=parent)
    ck.save_ckpt(None, child, "ingest", True)
    con = store.connect()
    with con:
        # One second back: started_at has second resolution, so a tick must not make the parent newer
        con.execute("UPDATE scans SET started_at = datetime('now', ?, '-1 seconds') WHERE scan_id = ?",
                    (f"-{age_days} days", parent))
    con.close()
    r = ck.prune_checkpoints(keep_runs=keep_runs, max_age_days=5)
    assert (r["deleted"], r["kept_resumed"]) == ([], [parent])
    assert ck.load_ckpt(None, child, "s9") == "/parent.sarif"


def test_gc_keeps_the_whole_resume_chain_of_a_kept_scan():
    first = store.start_scan("repo")
    second = store.start_scan("repo", resumed_from=first)
    store.start_scan("repo", resumed_from=second)
    con = store.connect()
    with con:
        con.execute("UPDATE scans SET started_at = datetime('now', '-30 days') "
                    "WHERE scan_id IN (?, ?)", (first, second))
    con.close()
    r = ck.prune_checkpoints(keep_runs=10, max_age_days=5)
    assert (r["deleted"], r["kept_resumed"]) == ([], [first, second])


def _sql_by_function(path: Path) -> list[tuple[str, str]]:
    """``(function name, SQL string)`` for every string literal inside a function in *path*."""
    out: list[tuple[str, str]] = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out += [(node.name, c.value) for c in ast.walk(node)
                    if isinstance(c, ast.Constant) and isinstance(c.value, str)]
    return out


def _store_modules() -> list[Path]:
    """The runtime SQL writers: the store package minus its migration script, plus checkpoints."""
    return [p for p in (_PKG / "orchestrator" / "store").glob("*.py") if p.name != "_schema.py"] + [
        _PKG / "orchestrator" / "checkpoints.py"]


#: Writers that refresh a row of the scan they are saving into, found by scan_id and ref; never another scan's.
_OWN_SCAN_WRITERS = frozenset({("threats.py", "_refresh")})


def _source_without_own_scan_writers(path: Path) -> str:
    """*path*'s source with the bodies of :data:`_OWN_SCAN_WRITERS` cut out."""
    text = path.read_text(encoding="utf-8")
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.FunctionDef) and (path.name, node.name) in _OWN_SCAN_WRITERS:
            text = text.replace(ast.get_source_segment(text, node) or "", "")
    return text


def test_no_per_scan_table_is_ever_updated():
    tables = "|".join(_PER_SCAN)
    update = re.compile(rf"UPDATE\s+({tables})\b", re.IGNORECASE)
    offenders = [str(p) for p in _store_modules() if update.search(_source_without_own_scan_writers(p))]
    assert offenders == []


def test_per_scan_rows_are_deleted_only_by_a_prune_function():
    tables = "|".join(_PER_SCAN)
    delete = re.compile(rf"DELETE\s+FROM\s+({tables})\b", re.IGNORECASE)
    offenders = [f"{p.name}:{fn}" for p in _store_modules() for fn, sql in _sql_by_function(p)
                 if delete.search(sql) and not fn.startswith("prune")
                 and (p.name, fn) not in _OWN_SCAN_WRITERS]
    assert offenders == []
