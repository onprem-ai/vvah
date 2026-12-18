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

"""``scan_repo`` releases the code-graph workspace on every exit: a stage
that raises, an early ``--stop-after`` return and the normal return all close
the handle exactly once (one ``try/finally``, not a close per return site).
It also hands S6 output to S7 in one stable order, fresh or resumed."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest
from test_scan_s10_s11_gates import (
    _DEFAULT_PROFILE,
    _args,
    _load_cfg,
    _stub_through_s9,
)

from vvaharness.orchestrator import scan


@pytest.fixture(autouse=True)
def _isolate_state(monkeypatch, tmp_path):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")


@pytest.fixture
def handle(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    _stub_through_s9(monkeypatch, repo)
    h = MagicMock()
    # Real GraphHandle.node_count/edge_count are int | None; graph_is_degenerate() (now
    # called unconditionally by the diff-scan finalize() step) does `nodes < min_nodes`,
    # which crashes on a bare MagicMock. These tests don't care about graph shape, so
    # give it a non-degenerate int here rather than letting the mock auto-create one.
    h.node_count = 100
    h.edge_count = 10
    monkeypatch.setattr(scan, "build_graph", lambda *a, **k: h)
    return repo, h


def test_stage_exception_still_closes_graph_handle(handle, monkeypatch):
    repo, h = handle

    def _boom(*a, **k):
        raise RuntimeError("s1 exploded")

    monkeypatch.setattr(scan.s1_preprocess, "run", _boom)
    cfg = _load_cfg(_DEFAULT_PROFILE)

    with pytest.raises(RuntimeError, match="s1 exploded"):
        scan.scan_repo(repo, "repo", None, _args(_DEFAULT_PROFILE), cfg)

    h.close.assert_called_once_with()


def test_graph_indexes_the_scan_scope(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    _stub_through_s9(monkeypatch, repo)
    monkeypatch.setattr(scan.s0_seed, "run",
                        lambda *a, **k: scan.s0_seed.SeedPackage(all_files=["app.py"]))
    built: dict = {}

    def _build(*args, **kwargs):
        built.update(kwargs)
        return MagicMock()

    monkeypatch.setattr(scan, "build_graph", _build)
    scan.scan_repo(repo, "repo", None, _args(_DEFAULT_PROFILE, stop_after="s0"),
                   _load_cfg(_DEFAULT_PROFILE))

    assert built["files"] == ["app.py"]


def test_a_relative_repo_reaches_every_stage_as_an_absolute_root(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("sink(value)\n", encoding="utf-8")
    _stub_through_s9(monkeypatch, repo)
    seen: list[str] = []

    def _seed(root, *a, **k):
        seen.append(root)
        return scan.s0_seed.SeedPackage(all_files=["app.py"])

    monkeypatch.setattr(scan.s0_seed, "run", _seed)
    monkeypatch.setattr(scan, "build_graph", lambda *a, **k: MagicMock())
    monkeypatch.chdir(tmp_path)
    scan.scan_repo(Path("repo"), "repo", None, _args(_DEFAULT_PROFILE, stop_after="s0"),
                   _load_cfg(_DEFAULT_PROFILE))

    assert seen == [str(repo.resolve())]


@pytest.mark.parametrize("stop_after", ["s0", "s4", "s9", None])
def test_every_return_closes_graph_handle_once(handle, stop_after):
    repo, h = handle
    cfg = _load_cfg(_DEFAULT_PROFILE)

    scan.scan_repo(repo, "repo", None,
                   _args(_DEFAULT_PROFILE, stop_after=stop_after), cfg)

    h.close.assert_called_once_with()


# ── S6 output reaches S7 (and the s6 checkpoint) in one stable order ──────

def _rows():
    from vvaharness.models import Finding

    def _f(file, line, cwe, title):
        return Finding(chunk_id="chunk-01", file=file, line_start=line,
                       line_end=line, vuln_class="injection", cwe=cwe,
                       title=title, description="d", code_snippet="s")
    # Same site twice (differs only by cwe/title) plus a None-cwe row.
    return [_f("b.py", 3, "CWE-89", "sqli"), _f("a.py", 9, None, "x"),
            _f("a.py", 9, "CWE-78", "cmd"), _f("a.py", 2, "CWE-79", "xss")]


def _s7_input(monkeypatch, repo, verified, *, resume=False):
    """Run ``scan_repo`` with S6 yielding ``verified``; return what S7 received."""
    seen: list = []

    def _s7(v, *a, **k):
        seen.extend(v)
        return list(v), []

    monkeypatch.setattr(scan.s6_verify, "run", lambda *a, **k: (list(verified), []))
    monkeypatch.setattr(scan.s7_dedup, "run", _s7)
    args = _args(_DEFAULT_PROFILE)
    if resume:
        ckpts = {"s4": {"findings": list(verified), "outcomes": {}},
                 "s5": {"findings": list(verified), "pre_dropped": []},
                 "s6": {"verified": list(verified), "dropped": []}}
        monkeypatch.setattr(scan, "load_ckpt",
                            lambda _d, _r, step: ckpts.get(step))
        args.resume = True
    scan.scan_repo(repo, "repo", None, args, _load_cfg(_DEFAULT_PROFILE))
    return [(f.file, f.line_start, f.cwe, f.title) for f in seen]


@pytest.mark.parametrize("resume", [False, True], ids=["fresh", "s6-checkpoint"])
def test_verified_order_is_independent_of_s6_return_order(handle, monkeypatch, resume):
    repo, _ = handle
    rows = _rows()
    forward = _s7_input(monkeypatch, repo, rows, resume=resume)
    backward = _s7_input(monkeypatch, repo, list(reversed(rows)), resume=resume)

    assert forward == backward == [
        ("a.py", 2, "CWE-79", "xss"), ("a.py", 9, None, "x"),
        ("a.py", 9, "CWE-78", "cmd"), ("b.py", 3, "CWE-89", "sqli")]
