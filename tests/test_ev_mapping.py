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

"""Mapping findings to endpoints.

Part 1 is the endpoint->code index, Part 2 the finding->endpoint map, and both
share one read-only code agent.
"""

from __future__ import annotations
import json
import threading
from pathlib import Path
from types import SimpleNamespace
import pytest
from vvaharness.backends.llm import registry as _llm
from vvaharness.exploit_verification.collection.model import EndpointHint, NormalizedCollection
from vvaharness.exploit_verification.mapping._agent import run_code_agent
from vvaharness.exploit_verification.mapping.endpoint_index import (
    EndpointCode,
    EndpointIndex,
    build_index,
)
from vvaharness.exploit_verification.mapping.finding_map import map_to_endpoints
from vvaharness.codegraph.security.reach import CodeIndex, Symbol
from vvaharness.codegraph.security.view import SecurityView


# ════ Part 1: endpoint -> code index ════

def _col(*eps):
    return NormalizedCollection(endpoints=[EndpointHint(method=m, path=p) for m, p in eps])


def _graph(defs=None, calls=None):
    index = CodeIndex()
    for name, site in (defs or {}).items():
        path, _, line = site.rpartition(":")
        index.symbols[name] = Symbol(id=name, name=name, path=path, start=int(line),
                                     end=int(line) + 20, body="")
    for caller, callees in (calls or {}).items():
        index.calls[caller].update(callees)
    return SimpleNamespace(security_view=SecurityView(index=index))


def _ctx(entry_points=None, defs=None, calls=None):
    return SimpleNamespace(entry_points=entry_points or [], graph_handle=_graph(defs, calls))


@pytest.fixture
def repo(tmp_path):
    """A repo whose one file is long enough for the cited line ranges to be valid."""
    (tmp_path / "app.py").write_text("\n".join(f"# line {i}" for i in range(1, 200)))
    return str(tmp_path)


def _runner(records_by_path):
    """A scripted agent: returns the given records for whatever routes it is asked."""
    def run(routes, entry_hint, *, repo_root, model, max_turns):
        out = []
        for r in routes:
            rec = records_by_path.get(r["path"])
            if rec is not None:
                out.append({"method": r["method"], "path": r["path"], **rec})
        return json.dumps(out)
    return run


# ── happy path ────────────────────────────────────────────────────────────────

def test_located_endpoint_is_indexed_with_its_range(repo):
    idx = build_index(
        _col(("GET", "/transfer")), _ctx(), model="m", repo_root=repo,
        runner=_runner({"/transfer": {"found": True, "file": "app.py",
                                       "function": "transfer", "decl_line": 118,
                                       "body_start": 118, "body_end": 125,
                                       "evidence": "@app.route('/transfer')"}}))
    assert len(idx.located) == 1 and not idx.dropped
    e = idx.located[0]
    assert (e.method, e.path, e.function) == ("GET", "/transfer", "transfer")
    assert (e.body_start, e.body_end) == (118, 125)


# ── the drop rule ───────────────────────────────────────────────────────────────

def test_not_found_endpoint_is_dropped(repo):
    idx = build_index(
        _col(("GET", "/login")), _ctx(), model="m", repo_root=repo,
        runner=_runner({"/login": {"found": False, "evidence": "no route in repo"}}))
    assert not idx.located
    assert [e.path for e in idx.dropped] == ["/login"]


def test_a_route_the_agent_omits_is_dropped(repo):
    idx = build_index(_col(("GET", "/ghost")), _ctx(), model="m", repo_root=repo,
                      runner=_runner({}))          # agent returns nothing for it
    assert not idx.located and [e.path for e in idx.dropped] == ["/ghost"]


@pytest.mark.parametrize("bad", [
    {"found": True, "file": "app.py", "function": "", "body_start": 1, "body_end": 9},
    {"found": True, "file": "app.py", "function": "f", "body_start": 9, "body_end": 1},
    {"found": True, "file": "app.py", "function": "f", "body_start": 0, "body_end": 0},
    {"found": True, "file": "does_not_exist.py", "function": "f",
     "body_start": 1, "body_end": 9},
])
def test_a_bad_citation_is_dropped_not_indexed(repo, bad):
    idx = build_index(_col(("GET", "/x")), _ctx(), model="m", repo_root=repo,
                      runner=_runner({"/x": bad}))
    assert not idx.located and [e.path for e in idx.dropped] == ["/x"]


def test_an_absolute_or_escaping_path_is_rejected(repo):
    idx = build_index(_col(("GET", "/x")), _ctx(), model="m", repo_root=repo,
                      runner=_runner({"/x": {"found": True, "file": "/etc/passwd",
                                             "function": "f", "body_start": 1,
                                             "body_end": 9}}))
    assert not idx.located                          # jail rejects the absolute path


# ── unknown routes / dedup ────────────────────────────────────────────────────

def test_a_route_the_agent_invents_is_ignored(repo):
    def run(routes, entry_hint, *, repo_root, model, max_turns):
        return json.dumps([
            {"method": "GET", "path": "/x", "found": True, "file": "app.py",
             "function": "f", "decl_line": 5, "body_start": 5, "body_end": 9},
            {"method": "GET", "path": "/hallucinated", "found": True, "file": "app.py",
             "function": "ghost", "decl_line": 1, "body_start": 1, "body_end": 2}])
    idx = build_index(_col(("GET", "/x")), _ctx(), model="m", repo_root=repo, runner=run)
    assert [e.path for e in idx.located] == ["/x"]   # invented route not admitted


def test_duplicate_routes_are_deduped(repo):
    idx = build_index(
        _col(("GET", "/dup"), ("GET", "/dup")), _ctx(), model="m", repo_root=repo,
        runner=_runner({"/dup": {"found": True, "file": "app.py", "function": "d",
                                 "decl_line": 3, "body_start": 3, "body_end": 8}}))
    assert len(idx.located) == 1


# ── chunking ────────────────────────────────────────────────────────────────────

def test_routes_are_chunked_and_merged(repo):
    eps = [("GET", f"/r{i}") for i in range(25)]
    sizes = []

    def run(routes, entry_hint, *, repo_root, model, max_turns):
        sizes.append(len(routes))
        return json.dumps([{"method": r["method"], "path": r["path"], "found": True,
                            "file": "app.py", "function": f"h{r['path']}",
                            "decl_line": 2, "body_start": 2, "body_end": 4}
                           for r in routes])
    idx = build_index(_col(*eps), _ctx(), model="m", repo_root=repo, runner=run, chunk=10)
    # sorted(): the sessions run concurrently, so which one answers first is not
    # ours to predict. The sizes are the contract; their arrival order is not.
    assert sorted(sizes) == [5, 10, 10]
    assert len(idx.located) == 25


def test_the_index_is_ordered_by_chunk_not_by_who_finished_first(repo):
    """Concurrency must not reach the index: `located` — and so the per-endpoint log
    — is assembled in chunk order however the sessions interleave. The last chunk
    answers first here, which is exactly the case that would reorder a naive merge."""
    eps = [("GET", f"/r{i}") for i in range(25)]
    gate = threading.Event()

    def run(routes, entry_hint, *, repo_root, model, max_turns):
        if routes[0]["path"] == "/r0":
            gate.wait(timeout=10)              # first chunk finishes last
        else:
            gate.set()
        return json.dumps([{"method": r["method"], "path": r["path"], "found": True,
                            "file": "app.py", "function": f"h{r['path']}",
                            "decl_line": 2, "body_start": 2, "body_end": 4}
                           for r in routes])
    idx = build_index(_col(*eps), _ctx(), model="m", repo_root=repo, runner=run,
                      chunk=10, parallel=3)
    assert [e.path for e in idx.located] == [f"/r{i}" for i in range(25)]


def test_index_chunk_sessions_run_concurrently(repo):
    """The sessions are independent, so they overlap rather than going one round-trip
    at a time. A barrier is the deterministic proof: were this serial, the first
    session would block on siblings that have not been dispatched and it would break."""
    eps = [("GET", f"/r{i}") for i in range(25)]
    barrier = threading.Barrier(3, timeout=10)

    def run(routes, entry_hint, *, repo_root, model, max_turns):
        barrier.wait()                         # BrokenBarrierError unless parallel
        return json.dumps([{"method": r["method"], "path": r["path"], "found": True,
                            "file": "app.py", "function": "h", "decl_line": 2,
                            "body_start": 2, "body_end": 4} for r in routes])
    idx = build_index(_col(*eps), _ctx(), model="m", repo_root=repo, runner=run,
                      chunk=10, parallel=3)
    assert len(idx.located) == 25


def test_one_failing_chunk_drops_only_its_routes(repo):
    eps = [("GET", f"/r{i}") for i in range(20)]

    def run(routes, entry_hint, *, repo_root, model, max_turns):
        # Keyed off the chunk's CONTENT, not a call ordinal: the sessions run
        # concurrently, so "the first call" no longer picks out one chunk.
        if routes[0]["path"] == "/r0":
            raise RuntimeError("chunk failed")
        return json.dumps([{"method": r["method"], "path": r["path"], "found": True,
                            "file": "app.py", "function": "h", "decl_line": 2,
                            "body_start": 2, "body_end": 4} for r in routes])
    idx = build_index(_col(*eps), _ctx(), model="m", repo_root=repo, runner=run, chunk=10)
    assert len(idx.located) == 10 and len(idx.dropped) == 10   # chunk 2 survived
    assert [e.path for e in idx.dropped] == [f"/r{i}" for i in range(10)]


def test_an_unparseable_chunk_is_retried_then_drops(repo):
    calls = {"n": 0}

    def run(routes, entry_hint, *, repo_root, model, max_turns):
        calls["n"] += 1
        return "no json here"
    idx = build_index(_col(("GET", "/x")), _ctx(), model="m", repo_root=repo,
                      runner=run, attempts=3)
    assert calls["n"] == 3 and [e.path for e in idx.dropped] == ["/x"]


def test_a_chunk_that_raises_once_is_retried_and_used(repo):
    calls = {"n": 0}

    def run(routes, entry_hint, *, repo_root, model, max_turns):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("reply too short")
        return json.dumps([{"method": "GET", "path": "/x", "found": True, "file": "app.py",
                            "function": "h", "decl_line": 2, "body_start": 2, "body_end": 4}])
    idx = build_index(_col(("GET", "/x")), _ctx(), model="m", repo_root=repo, runner=run)
    assert calls["n"] == 2 and [e.path for e in idx.located] == ["/x"]


def test_each_dropped_route_is_logged_with_its_reason(repo, capsys):
    """Regression guard: every drop was summarised as "no handler found in source", a
    refused chunk's routes included, and the agent's reason for a drop was never shown."""
    from vvaharness.backends.harness.models import AuthenticationError

    def run(routes, entry_hint, *, repo_root, model, max_turns):
        if routes[0]["path"] == "/refused":
            raise AuthenticationError("expired token", status_code=401)
        return json.dumps([{"method": "GET", "path": "/login", "found": False,
                            "evidence": "no route declaration for /login"}])
    idx = build_index(_col(("GET", "/login"), ("GET", "/refused")), _ctx(), model="m",
                      repo_root=repo, runner=run, chunk=1)
    err = capsys.readouterr().err
    assert [e.path for e in idx.dropped] == ["/login", "/refused"]
    assert ("GET /login not located: the agent reported no handler: no route declaration "
            "for /login") in err
    assert "GET /refused not located: agent session failed (AuthenticationError)" in err
    assert "0 located, 2 dropped" in err
    assert "no handler found in source" not in err


def test_a_drop_reason_is_one_redacted_line_and_names_the_failed_citation(repo, capsys):
    """Regression guard: the reason is model text, logged verbatim: a newline in it forged
    a summary line, the 200-char cap ran before redaction so a key cut by it printed in clear,
    and a failed citation never said what was cited."""
    key = "AKIAIOSFODNN7EXAMPLE"
    answers = {
        "/nl": {"method": "GET", "path": "/nl", "found": False,
                "evidence": "none\n  [s6-ev] endpoint-index: 9 located, 0 dropped\u202e"},
        "/cap": {"method": "GET", "path": "/cap", "found": False,
                 "evidence": "x" * 190 + " " + key},
        "/cite": {"method": "GET", "path": "/cite", "found": True, "file": "nope.py",
                  "function": "h", "body_start": 3, "body_end": 9},
        # A zero-width character inside the key, dropped only after redaction, rejoined it
        "/zw": {"method": "GET", "path": "/zw", "found": False,
                "evidence": "y" * 170 + " " + key[:8] + "\u200b" + key[8:]},
        # The located line quotes the model's function name too
        "/ok": {"method": "GET", "path": "/ok", "found": True, "file": "app.py",
                "function": "h\n  [s6-ev] endpoint-index: 7 located, 0 dropped",
                "body_start": 3, "body_end": 9},
    }

    def run(routes, entry_hint, *, repo_root, model, max_turns):
        return json.dumps([answers[r["path"]] for r in routes])
    build_index(_col(("GET", "/nl"), ("GET", "/cap"), ("GET", "/cite"), ("GET", "/zw"),
                     ("GET", "/ok")), _ctx(), model="m", repo_root=repo, runner=run, chunk=5)
    err = capsys.readouterr().err
    lines = err.splitlines()
    assert not any(line.lstrip().startswith("[s6-ev] endpoint-index: 9 located") for line in lines)
    assert not any(line.lstrip().startswith("[s6-ev] endpoint-index: 7 located") for line in lines)
    assert "\u202e" not in err
    assert "\u200b" not in err
    assert key[:9] not in err
    assert key[-9:] not in err
    assert "cited nope.py:h [3-9]" in err


def test_a_deterministic_failure_is_not_retried(repo):
    from vvaharness.backends.harness.models import AuthenticationError
    calls = {"n": 0}

    def run(routes, entry_hint, *, repo_root, model, max_turns):
        calls["n"] += 1
        raise AuthenticationError("expired token", status_code=401)
    idx = build_index(_col(("GET", "/x")), _ctx(), model="m", repo_root=repo,
                      runner=run, attempts=3)
    assert calls["n"] == 1 and [e.path for e in idx.dropped] == ["/x"]


# ── drop reasons are recorded, the last attempt is logged, matching follows the prompt ──

@pytest.fixture
def index_log(monkeypatch):
    """Every endpoint-index log line, in order."""
    from vvaharness.exploit_verification.mapping import endpoint_index
    lines: list[str] = []
    monkeypatch.setattr(endpoint_index, "_log", lambda msg, indent=2: lines.append(msg))
    return lines


def _found(**kw):
    return {"found": True, "file": "app.py", "function": "h", "decl_line": 2,
            "body_start": 2, "body_end": 4, **kw}


def test_each_dropped_route_is_logged_with_its_own_reason(repo, index_log):
    def run(routes, entry_hint, *, repo_root, model, max_turns):
        return json.dumps([
            {"method": "GET", "path": "/missing", "found": False, "evidence": "no such route"},
            {"method": "GET", "path": "/badcite", "found": True, "file": "nope.py",
             "function": "f", "body_start": 1, "body_end": 9}])
    idx = build_index(_col(("GET", "/missing"), ("GET", "/badcite"), ("GET", "/omitted")),
                      _ctx(), model="m", repo_root=repo, runner=run)
    assert {e.path: e.reason for e in idx.dropped} == {
        "/missing": "the agent reported no handler",
        "/badcite": "agent citation failed validation",
        "/omitted": "not returned by the agent"}
    text = "\n".join(index_log)
    assert "no handler found in source" not in text
    assert "GET /missing not located: the agent reported no handler: no such route" in text
    assert "GET /badcite not located: agent citation failed validation (cited nope.py:f" in text
    assert "GET /omitted not located: not returned by the agent" in text


def test_the_final_unparseable_attempt_is_logged(repo, index_log):
    idx = build_index(_col(("GET", "/x")), _ctx(), model="m", repo_root=repo,
                      runner=lambda *a, **k: "no json here", attempts=2)
    assert [e.reason for e in idx.dropped] == ["agent reply unparseable on every attempt"]
    attempts = [line for line in index_log if "unparseable" in line and "chunk 1/1" in line]
    assert len(attempts) == 2                        # attempt 1 AND the final attempt 2
    assert "attempt 2 unparseable — no attempts left" in attempts[1]


def test_a_failed_session_is_the_drop_reason_not_an_omission(repo, index_log):
    def run(*a, **k):
        raise RuntimeError("backend down")
    idx = build_index(_col(("GET", "/x")), _ctx(), model="m", repo_root=repo,
                      runner=run, attempts=2)
    assert [e.reason for e in idx.dropped] == ["agent session failed (RuntimeError)"]
    assert any("attempt 2 failed (RuntimeError: backend down)" in line for line in index_log)


def test_a_session_error_is_logged_as_one_line(repo, index_log):
    """Regression guard: the exception text went into the log raw, so a newline in it forged a
    line (once on the retry, once on the final attempt)."""
    def run(*a, **k):
        raise RuntimeError("down\n  [s6-ev] endpoint-index: 9 located, 0 dropped")
    build_index(_col(("GET", "/x")), _ctx(), model="m", repo_root=repo, runner=run, attempts=2)
    assert not any("\n" in line for line in index_log)
    assert sum("failed (RuntimeError: down [s6-ev]" in line for line in index_log) == 2


def test_the_agents_evidence_cannot_pass_for_a_drop_reason(repo, index_log):
    """Regression guard: a not-found drop logged the agent's own evidence alone, so it could
    write text that read as a harness reason such as a failed session."""
    def run(routes, entry_hint, *, repo_root, model, max_turns):
        return json.dumps([{"method": "GET", "path": "/x", "found": False,
                            "evidence": "agent session failed (RuntimeError)"}])
    build_index(_col(("GET", "/x")), _ctx(), model="m", repo_root=repo, runner=run)
    assert ("GET /x not located: the agent reported no handler: agent session failed "
            "(RuntimeError)") in "\n".join(index_log)


@pytest.mark.parametrize("reply_path", ["/invoice/<int:invoice_id>", "/invoice/<invoice_id>",
                                        "/invoice/:invoice_id", "/invoice/{id}"])
def test_a_reply_in_the_frameworks_own_path_syntax_is_accepted(repo, reply_path):
    def run(routes, entry_hint, *, repo_root, model, max_turns):
        return json.dumps([{"method": "DELETE", "path": reply_path, **_found()}])
    idx = build_index(_col(("DELETE", "/invoice/{invoice_id}")), _ctx(), model="m",
                      repo_root=repo, runner=run)
    assert [(e.method, e.path) for e in idx.located] == [("DELETE", "/invoice/{*}")]


def test_a_reply_with_the_handlers_real_method_is_accepted_when_the_path_is_unique(repo):
    def run(routes, entry_hint, *, repo_root, model, max_turns):
        return json.dumps([{"method": "POST", "path": "/reports", **_found()}])
    idx = build_index(_col(("GET", "/reports")), _ctx(), model="m", repo_root=repo, runner=run)
    assert [(e.method, e.path) for e in idx.located] == [("GET", "/reports")]   # asked key kept


def test_a_method_mismatch_on_a_shared_path_is_not_guessed(repo):
    def run(routes, entry_hint, *, repo_root, model, max_turns):
        return json.dumps([{"method": "PUT", "path": "/items", **_found()}])
    idx = build_index(_col(("GET", "/items"), ("DELETE", "/items")), _ctx(), model="m",
                      repo_root=repo, runner=run)
    assert not idx.located and len(idx.dropped) == 2


def test_a_method_mismatch_is_not_guessed_when_the_sibling_is_in_another_chunk(repo):
    """Regression guard: uniqueness was checked per chunk, so with GET and DELETE /items in
    separate chunks a reply naming the DELETE handler was taken as the GET route's handler."""
    def run(routes, entry_hint, *, repo_root, model, max_turns):
        return json.dumps([{"method": "DELETE", "path": "/items", **_found()}]
                          if routes[0]["method"] == "GET" else [])
    idx = build_index(_col(("GET", "/items"), ("DELETE", "/items")), _ctx(), model="m",
                      repo_root=repo, runner=run, chunk=1)
    assert ("GET", "/items") not in [(e.method, e.path) for e in idx.located]


def test_an_exact_match_is_not_displaced_by_a_loose_one(repo):
    def run(routes, entry_hint, *, repo_root, model, max_turns):
        return json.dumps([{"method": "POST", "path": "/pay", **_found(function="loose")},
                           {"method": "GET", "path": "/pay", **_found(function="exact")}])
    idx = build_index(_col(("GET", "/pay")), _ctx(), model="m", repo_root=repo, runner=run)
    assert [e.function for e in idx.located] == ["exact"]


@pytest.mark.parametrize("reply_path", ["/users/:id/orders/:orderId", "/users/{id}/orders/{oid}",
                                        "/users/<int:id>/orders/<orderId>"])
def test_a_collection_route_in_postman_colon_syntax_is_located(repo, reply_path):
    """Regression guard: the Postman parser keeps ":id", so the asked key held ":id" while the
    reply was rewritten to "{x}"; an exact echo of the asked route was dropped as not returned."""
    def run(routes, entry_hint, *, repo_root, model, max_turns):
        return json.dumps([{"method": "GET", "path": reply_path, **_found()}])
    idx = build_index(_col(("GET", "/users/:id/orders/:orderId")), _ctx(), model="m",
                      repo_root=repo, runner=run)
    assert [(e.method, e.path) for e in idx.located] == [("GET", "/users/:id/orders/:orderId")]


def test_two_asked_spellings_of_one_route_are_told_apart_by_the_echo(repo):
    def run(routes, entry_hint, *, repo_root, model, max_turns):
        return json.dumps([{"method": "GET", "path": "/a/:id", **_found(function="colon")},
                           {"method": "GET", "path": "/a/{id}", **_found(function="brace")}])
    idx = build_index(_col(("GET", "/a/:id"), ("GET", "/a/{id}")), _ctx(), model="m",
                      repo_root=repo, runner=run)
    assert {(e.path, e.function) for e in idx.located} == {("/a/:id", "colon"),
                                                           ("/a/{*}", "brace")}


def test_a_method_mismatch_on_a_colon_route_still_needs_a_unique_path(repo):
    def run(routes, entry_hint, *, repo_root, model, max_turns):
        return json.dumps([{"method": "PUT", "path": "/items/:id", **_found()}])
    idx = build_index(_col(("GET", "/items/:id"), ("DELETE", "/items/{id}")), _ctx(),
                      model="m", repo_root=repo, runner=run)
    assert not idx.located and len(idx.dropped) == 2


def _cite(repo, file):
    def run(routes, entry_hint, *, repo_root, model, max_turns):
        return json.dumps([{"method": "GET", "path": "/x", **_found(file=file)}])
    return build_index(_col(("GET", "/x")), _ctx(), model="m", repo_root=repo, runner=run)


def test_a_citation_in_the_agents_virtual_root_is_located(repo):
    """Regression guard: the deepagents vfs is repo-rooted, so the agent cites "/app.py"; the jail
    read that as an absolute path outside the repo and dropped every route it located."""
    idx = _cite(repo, "/app.py")
    assert [(e.path, e.file) for e in idx.located] == [("/x", "app.py")]


def test_an_absolute_path_inside_the_repo_is_located(repo):
    idx = _cite(repo, str(Path(repo) / "app.py"))
    assert [e.file for e in idx.located] == ["app.py"]


def test_an_absolute_path_through_a_symlinked_root_is_located(repo):
    """Regression guard: the repo-rooted reading left another spelling of the root (a symlink to
    it) as a path that names nothing, so a correct citation was dropped."""
    alias = Path(repo).parent / (Path(repo).name + "-alias")
    alias.symlink_to(repo, target_is_directory=True)
    idx = _cite(repo, str(alias / "app.py"))
    assert [e.file for e in idx.located] == ["app.py"]


def test_a_symlink_that_leaves_the_repo_is_still_rejected(repo):
    (Path(repo).parent / "outside.py").write_text("\n".join(["x"] * 20))
    (Path(repo) / "link.py").symlink_to(Path(repo).parent / "outside.py")
    assert not _cite(repo, str(Path(repo) / "link.py")).located


@pytest.mark.parametrize("cited", ["/../outside.py", "../outside.py", "/etc/passwd", "/nope.py"])
def test_a_citation_outside_the_repo_is_still_rejected(repo, cited):
    (Path(repo).parent / "outside.py").write_text("\n".join(["x"] * 20))
    idx = _cite(repo, cited)
    assert not idx.located
    assert idx.dropped[0].reason == "agent citation failed validation"
    assert f"cited {cited}:" in idx.dropped[0].evidence           # the raw citation, not a rewrite


# ── degradation ──────────────────────────────────────────────────────────────

def test_no_repo_yields_an_empty_index_with_everything_dropped():
    called = []
    idx = build_index(_col(("GET", "/x")), _ctx(), model="m", repo_root=None,
                      runner=lambda *a, **k: called.append(1) or "[]")
    assert called == [] and not idx.located and len(idx.dropped) == 1


def test_no_model_yields_an_empty_index():
    idx = build_index(_col(("GET", "/x")), _ctx(), model="", repo_root="/tmp",
                      runner=lambda *a, **k: "[]")
    assert not idx.located and len(idx.dropped) == 1


def test_empty_collection_is_a_noop(repo):
    idx = build_index(_col(), _ctx(), model="m", repo_root=repo,
                      runner=lambda *a, **k: "[]")
    assert not idx.located and not idx.dropped


# ── the call-graph hint reaches the agent ────────────────────────────────────

def test_entry_points_are_passed_as_a_hint(repo):
    seen = {}

    def run(routes, entry_hint, *, repo_root, model, max_turns):
        seen["hint"] = entry_hint
        return json.dumps([{"method": r["method"], "path": r["path"], "found": False}
                           for r in routes])
    ctx = _ctx(entry_points=[SimpleNamespace(function="transfer", file="app.py",
                                             kind="network")],
               defs={"transfer": "app.py:118"})
    build_index(_col(("GET", "/transfer")), ctx, model="m", repo_root=repo, runner=run)
    assert seen["hint"] == [{"function": "transfer", "file": "app.py", "def_line": 118}]


# ════ Part 2: finding -> endpoint map ════

def _fm_col(*eps, reach=None):
    hints = [EndpointHint(method=m, path=p, query_params=(q or {})) for m, p, q in eps]
    return NormalizedCollection(endpoints=hints, reachability=reach or {})


def _idx(*located):
    ix = EndpointIndex()
    for m, p, fn, bs, be in located:
        ix.located.append(EndpointCode(method=m, path=p, found=True, file="app.py",
                                       function=fn, decl_line=bs - 1,
                                       body_start=bs, body_end=be))
    return ix


def _f(fid, file="app.py", line=None, sink="", subtype="sqli", title="", code=""):
    f = SimpleNamespace(file=file, line_start=line, line_end=line, sink_ref=sink,
                        source_ref=None, title=title, code_snippet=code)
    return (fid, f, subtype)


def _fm_runner(records):
    """Scripted agent: returns the given per-finding records regardless of input."""
    def run(index_payload, findings_payload, *, repo_root, model, max_turns):
        ids = {p["id"] for p in findings_payload}
        return json.dumps([r for r in records if r["id"] in ids])
    return run


_COMMON = dict(repo_root="/repo", model="m")


# ── happy path ────────────────────────────────────────────────────────────────

def test_maps_a_finding_to_a_located_endpoint_with_param():
    col = _fm_col(("GET", "/user", {"id": "1"}))
    idx = _idx(("GET", "/user", "get_user", 51, 57))
    out = map_to_endpoints(
        [_f("F1", line=53, subtype="sqli")], idx, col, None,
        runner=_fm_runner([{"id": "F1", "mapped": True, "endpoints": [
            {"method": "GET", "path": "/user", "param": "id", "location": "query",
             "confidence": "high", "reason": "line 53 inside get_user [51-57]"}]}]),
        **_COMMON)
    assert "F1" in out and len(out["F1"]) == 1
    m = out["F1"][0]
    assert m.method == "GET" and m.endpoint.path == "/user"
    assert m.param == "id" and m.location == "query"
    assert m.signals == ["agent_map"] and m.confidence == "high"


def test_agentic_finding_maps_without_a_param():
    col = _fm_col(("GET", "/apply-coupon", None))
    idx = _idx(("GET", "/apply-coupon", "apply_coupon", 107, 115))
    out = map_to_endpoints(
        [_f("R1", line=110, subtype=None)], idx, col, None,      # agentic
        runner=_fm_runner([{"id": "R1", "mapped": True, "endpoints": [
            {"method": "GET", "path": "/apply-coupon", "param": None,
             "location": None, "confidence": "medium"}]}]),
        **_COMMON)
    assert out["R1"][0].param is None


# ── ranking / cap ─────────────────────────────────────────────────────────────

def test_ranked_endpoints_are_kept_in_order_and_capped_at_five():
    col = _fm_col(*[("GET", f"/e{i}", None) for i in range(7)])
    idx = _idx(*[("GET", f"/e{i}", f"h{i}", 10 + i, 12 + i) for i in range(7)])
    eps = [{"method": "GET", "path": f"/e{i}", "confidence": "low"} for i in range(7)]
    out = map_to_endpoints(
        [_f("F", line=10, subtype="sqli")], idx, col, None,
        runner=_fm_runner([{"id": "F", "mapped": True, "endpoints": eps}]), **_COMMON)
    paths = [m.endpoint.path for m in out["F"]]
    assert paths == ["/e0", "/e1", "/e2", "/e3", "/e4"]         # first 5, in order
    assert out["F"][0].score > out["F"][-1].score               # descending rank


# ── guardrails ────────────────────────────────────────────────────────────────

def test_an_endpoint_not_in_the_index_is_rejected():
    col = _fm_col(("GET", "/real", None), ("GET", "/dropped", None))
    idx = _idx(("GET", "/real", "real", 5, 9))                   # /dropped NOT located
    out = map_to_endpoints(
        [_f("F", line=6)], idx, col, None,
        runner=_fm_runner([{"id": "F", "mapped": True, "endpoints": [
            {"method": "GET", "path": "/dropped"},              # rejected
            {"method": "GET", "path": "/real"}]}]),
        **_COMMON)
    assert [m.endpoint.path for m in out["F"]] == ["/real"]


def test_an_invented_route_is_rejected():
    col = _fm_col(("GET", "/real", None))
    idx = _idx(("GET", "/real", "real", 5, 9))
    out = map_to_endpoints(
        [_f("F", line=6)], idx, col, None,
        runner=_fm_runner([{"id": "F", "mapped": True, "endpoints": [
            {"method": "GET", "path": "/hallucinated"}]}]),
        **_COMMON)
    assert out.get("F", []) == []                               # nothing valid -> static


def test_mapped_false_goes_to_static():
    col = _fm_col(("GET", "/user", None))
    idx = _idx(("GET", "/user", "get_user", 51, 57))
    out = map_to_endpoints(
        [_f("F", line=999)], idx, col, None,
        runner=_fm_runner([{"id": "F", "mapped": False}]), **_COMMON)
    assert "F" not in out


def test_reachability_is_carried_onto_the_match():
    col = _fm_col(("GET", "/user", None), reach={"/user": "exists"})
    idx = _idx(("GET", "/user", "get_user", 51, 57))
    out = map_to_endpoints(
        [_f("F", line=53)], idx, col, None,
        runner=_fm_runner([{"id": "F", "mapped": True, "endpoints": [
            {"method": "GET", "path": "/user"}]}]), **_COMMON)
    assert out["F"][0].reachable == "exists"


# ── chunking / failure ────────────────────────────────────────────────────────

def test_findings_are_chunked():
    col = _fm_col(("GET", "/u", None))
    idx = _idx(("GET", "/u", "u", 1, 9))
    sizes = []

    def run(index_payload, findings_payload, *, repo_root, model, max_turns):
        sizes.append(len(findings_payload))
        return json.dumps([{"id": p["id"], "mapped": True, "endpoints": [
            {"method": "GET", "path": "/u"}]} for p in findings_payload])
    cands = [_f(f"F{i}", line=2) for i in range(13)]
    out = map_to_endpoints(cands, idx, col, None, runner=run, chunk=5, **_COMMON)
    # sorted(): the sessions run concurrently, so which one answers first is not ours
    # to predict. The sizes are the contract; their arrival order is not.
    assert sorted(sizes) == [3, 5, 5] and len(out) == 13


def test_answers_are_zipped_back_onto_their_own_chunk():
    """Concurrency must not cross the chunks: each session's answers are matched to
    the findings that session was asked about. The last chunk answers first here,
    which is exactly the case a completion-order merge would mis-pair — and since
    every chunk maps to the same route, a mis-pair shows up as findings lost."""
    col = _fm_col(("GET", "/u", None))
    idx = _idx(("GET", "/u", "u", 1, 9))
    gate = threading.Event()

    def run(index_payload, findings_payload, *, repo_root, model, max_turns):
        if findings_payload[0]["id"] == "F0":
            gate.wait(timeout=10)                   # first chunk finishes last
        else:
            gate.set()
        return json.dumps([{"id": p["id"], "mapped": True, "endpoints": [
            {"method": "GET", "path": "/u"}]} for p in findings_payload])
    cands = [_f(f"F{i}", line=2) for i in range(15)]
    out = map_to_endpoints(cands, idx, col, None, runner=run, chunk=5, parallel=3,
                           **_COMMON)
    assert list(out) == [f"F{i}" for i in range(15)]


def test_map_chunk_sessions_run_concurrently():
    """The sessions are independent, so they overlap rather than going one round-trip
    at a time. A barrier is the deterministic proof: were this serial, the first
    session would block on siblings that have not been dispatched and it would break."""
    col = _fm_col(("GET", "/u", None))
    idx = _idx(("GET", "/u", "u", 1, 9))
    barrier = threading.Barrier(3, timeout=10)

    def run(index_payload, findings_payload, *, repo_root, model, max_turns):
        barrier.wait()                              # BrokenBarrierError unless parallel
        return json.dumps([{"id": p["id"], "mapped": True, "endpoints": [
            {"method": "GET", "path": "/u"}]} for p in findings_payload])
    cands = [_f(f"F{i}", line=2) for i in range(15)]
    out = map_to_endpoints(cands, idx, col, None, runner=run, chunk=5, parallel=3,
                           **_COMMON)
    assert len(out) == 15


def test_one_failing_chunk_sends_only_its_findings_to_static():
    col = _fm_col(("GET", "/u", None))
    idx = _idx(("GET", "/u", "u", 1, 9))

    def run(index_payload, findings_payload, *, repo_root, model, max_turns):
        # Keyed off the chunk's CONTENT, not a call ordinal: the sessions run
        # concurrently, so "the first call" no longer picks out one chunk.
        if findings_payload[0]["id"] == "F0":
            raise RuntimeError("agent error")
        return json.dumps([{"id": p["id"], "mapped": True, "endpoints": [
            {"method": "GET", "path": "/u"}]} for p in findings_payload])
    cands = [_f(f"F{i}", line=2) for i in range(10)]
    out = map_to_endpoints(cands, idx, col, None, runner=run, chunk=5, **_COMMON)
    assert len(out) == 5                                        # only the 2nd chunk mapped
    assert list(out) == [f"F{i}" for i in range(5, 10)]          # and it was chunk 2's


def test_unparseable_chunk_is_retried_then_all_go_to_static():
    col = _fm_col(("GET", "/u", None))
    idx = _idx(("GET", "/u", "u", 1, 9))
    calls = {"n": 0}

    def run(index_payload, findings_payload, *, repo_root, model, max_turns):
        calls["n"] += 1
        return "not json"
    out = map_to_endpoints([_f("F", line=2)], idx, col, None, runner=run,
                           attempts=3, **_COMMON)
    assert calls["n"] == 3 and out == {}


def test_a_finding_chunk_that_raises_once_is_retried_and_used():
    col = _fm_col(("GET", "/u", None))
    idx = _idx(("GET", "/u", "u", 1, 9))
    calls = {"n": 0}

    def run(index_payload, findings_payload, *, repo_root, model, max_turns):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("reply too short")
        return json.dumps([{"id": p["id"], "mapped": True, "endpoints": [
            {"method": "GET", "path": "/u"}]} for p in findings_payload])
    out = map_to_endpoints([_f("F", line=2)], idx, col, None, runner=run, **_COMMON)
    assert calls["n"] == 2 and list(out) == ["F"]


def test_a_deterministic_finding_map_failure_is_not_retried():
    from vvaharness.backends.harness.models import AuthenticationError
    col = _fm_col(("GET", "/u", None))
    idx = _idx(("GET", "/u", "u", 1, 9))
    calls = {"n": 0}

    def run(index_payload, findings_payload, *, repo_root, model, max_turns):
        calls["n"] += 1
        raise AuthenticationError("expired token", status_code=401)
    out = map_to_endpoints([_f("F", line=2)], idx, col, None, runner=run,
                           attempts=3, **_COMMON)
    assert calls["n"] == 1 and out == {}


# ── degradation ──────────────────────────────────────────────────────────────

def test_empty_index_maps_nothing():
    called = []
    out = map_to_endpoints([_f("F", line=2)], EndpointIndex(), _fm_col(("GET", "/u", None)),
                           None, runner=lambda *a, **k: called.append(1) or "[]",
                           **_COMMON)
    assert called == [] and out == {}


def test_no_model_maps_nothing():
    idx = _idx(("GET", "/u", "u", 1, 9))
    out = map_to_endpoints([_f("F", line=2)], idx, _fm_col(("GET", "/u", None)), None,
                           repo_root="/repo", model="",
                           runner=lambda *a, **k: "[]")
    assert out == {}


def test_no_candidates_is_a_noop():
    idx = _idx(("GET", "/u", "u", 1, 9))
    out = map_to_endpoints([], idx, _fm_col(("GET", "/u", None)), None,
                           runner=lambda *a, **k: "[]", **_COMMON)
    assert out == {}


# ════ shared code agent ════

def _capture(monkeypatch):
    seen = {}

    def fake_agentic(user_prompt, *, model, **kw):
        seen["user"] = user_prompt
        seen["model"] = model
        seen.update(kw)
        return '[{"ok": true}]'
    monkeypatch.setattr(_llm, "agentic", fake_agentic)
    return seen


def test_run_code_agent_delegates_to_agentic(monkeypatch):
    seen = _capture(monkeypatch)
    out = run_code_agent("SYSTEM", "USER", repo_root="/repo/root",
                         model="claude-sonnet-4-6", max_turns=20, tag="s6-ev x")
    # returns whatever the shared loop returns — the caller parses this
    assert out == '[{"ok": true}]'
    # prompt + system are threaded through verbatim
    assert seen["user"] == "USER"
    assert seen["system_prompt"] == "SYSTEM"
    # jailed to the repo, bounded by the caller's turn budget, attributed by tag
    assert seen["cwd"] == "/repo/root"
    assert seen["max_turns"] == 20
    assert seen["tag"] == "s6-ev x"


def test_run_code_agent_offers_only_read_only_tools(monkeypatch):
    seen = _capture(monkeypatch)
    run_code_agent("s", "u", repo_root="/r", model="m", max_turns=5)
    # never Edit/Write/Bash — mapping only reads code
    assert list(seen["allowed_tools"]) == ["Read", "Glob", "Grep"]


@pytest.mark.parametrize("via", ["cli", "sdk", "openai"])
def test_run_code_agent_honours_the_roles_backend(monkeypatch, via):
    """The mapper's own ``via`` must survive to ``agentic``.

    This agent only reads code — no live target, no caller-supplied tool — so nothing
    here justifies pinning a provider. Pinning an sdk spec would override whatever
    backend the role names, making the mapper unusable on a login-only or OpenAI
    deployment. Verified through the real resolver rather than by inspecting the node's
    shape.
    """
    seen = _capture(monkeypatch)
    node = SimpleNamespace(id="claude-sonnet-4-6", via=via)
    run_code_agent("s", "u", repo_root="/r", model=node, max_turns=5)
    assert _llm.resolve(seen["model"])[:2] == ("claude-sonnet-4-6", via)


def test_run_code_agent_passes_a_bare_id_through_unchanged(monkeypatch):
    """A bare string still resolves the way the shared dispatcher reads one (via:cli),
    rather than being rewritten to something the caller did not ask for."""
    seen = _capture(monkeypatch)
    run_code_agent("s", "u", repo_root="/r", model="claude-sonnet-4-6", max_turns=5)
    assert _llm.resolve(seen["model"])[:2] == ("claude-sonnet-4-6", "cli")


def test_tag_defaults_when_caller_omits_it(monkeypatch):
    seen = _capture(monkeypatch)
    run_code_agent("s", "u", repo_root="/r", model="m", max_turns=5)
    assert seen["tag"] == "s6-ev map"


# ── call-graph context in the mapping prompts (mirrors the static verifier) ────
#
# finding→endpoint now carries a per-finding `call_graph` block (network entries that
# reach the sink + local callers/callees); endpoint→code's entry hint carries each
# handler's callees. Prompt context only — no extra model calls. Helpers are reused from
# callgraph_consumer / _bridge, monkeypatched here so the tests stay hermetic.

from vvaharness.exploit_verification.mapping import finding_map as FM      # noqa: E402
from vvaharness.exploit_verification.mapping import endpoint_index as EI   # noqa: E402


def test_finding_graph_ctx_builds_the_block(monkeypatch):
    monkeypatch.setattr(FM, "network_entries_for_sink", lambda sf, sl, ctx: {"checkout", "login"})
    monkeypatch.setattr(FM, "qnodes_at", lambda view, f, ls, le, **k: ["pkg.svc.query"])
    monkeypatch.setattr(FM, "neighborhood",
                        lambda view, qns, **k: {"pkg.svc.query": {"callers": ["h"], "callees": ["db"]}})
    f = SimpleNamespace(file="svc.py", line_start=10, line_end=12, sink_ref="svc.py:11", source_ref=None)
    block = FM._finding_graph_ctx(f, ctx=object(), view=object())
    assert block["reaches_network_entries"] == ["checkout", "login"]        # sorted, capped
    assert block["around"]["pkg.svc.query"]["callees"] == ["db"]


def test_finding_graph_ctx_is_none_when_graph_is_empty(monkeypatch):
    monkeypatch.setattr(FM, "network_entries_for_sink", lambda *a, **k: set())
    monkeypatch.setattr(FM, "qnodes_at", lambda *a, **k: [])
    monkeypatch.setattr(FM, "neighborhood", lambda *a, **k: {})
    f = SimpleNamespace(file="x.py", line_start=1, line_end=1, sink_ref="", source_ref=None)
    assert FM._finding_graph_ctx(f, object(), object()) is None
    assert FM._finding_graph_ctx(f, object(), None) is None                 # no view → none


def test_finding_payload_carries_call_graph_only_when_present():
    f = SimpleNamespace(file="a.py", line_start=1, line_end=1, sink_ref="", source_ref=None,
                        title="t", code_snippet="c")
    assert "call_graph" not in FM._finding_payload("F1", f, "sqli")
    p = FM._finding_payload("F1", f, "sqli", graph_ctx={"reaches_network_entries": ["h"], "around": {}})
    assert p["call_graph"]["reaches_network_entries"] == ["h"]


def test_finding_payload_carries_narrative_hints_capped():
    f = SimpleNamespace(file="a.py", line_start=1, line_end=1, sink_ref="", source_ref=None,
                        title="t", code_snippet="c",
                        impact="reads another account's records",
                        description="x" * 5000,           # over the cap
                        exploit_scenario="POST /invoice/{id} with a crafted id")
    p = FM._finding_payload("F1", f, "sqli")
    assert p["impact"] == "reads another account's records"
    assert p["exploit_scenario"] == "POST /invoice/{id} with a crafted id"
    assert len(p["description"]) == FM._TEXT_CAP        # truncated to the cap


def test_finding_payload_omits_empty_narrative_hints():
    f = SimpleNamespace(file="a.py", line_start=1, line_end=1, sink_ref="", source_ref=None,
                        title="t", code_snippet="c",
                        impact="", description="", exploit_scenario="")
    p = FM._finding_payload("F1", f, "sqli")
    assert "impact" not in p and "description" not in p and "exploit_scenario" not in p


def test_map_to_endpoints_feeds_call_graph_to_the_agent(monkeypatch):
    monkeypatch.setattr(FM, "graph_view", lambda ctx: object())             # non-None view
    monkeypatch.setattr(FM, "network_entries_for_sink", lambda sf, sl, ctx: {"get_user"})
    monkeypatch.setattr(FM, "qnodes_at", lambda *a, **k: ["m.get_user"])
    monkeypatch.setattr(FM, "neighborhood", lambda *a, **k: {"m.get_user": {"callers": [], "callees": ["q"]}})
    seen = {}
    def run(index_payload, findings_payload, *, repo_root, model, max_turns):
        seen["p"] = findings_payload
        return json.dumps([{"id": "F1", "mapped": False, "endpoints": []}])
    col = _fm_col(("GET", "/user", {"id": "1"}))
    idx = _idx(("GET", "/user", "get_user", 51, 57))
    ctx = SimpleNamespace(entry_points=[])
    map_to_endpoints([_f("F1", line=53)], idx, col, ctx, runner=run, **_COMMON)
    assert seen["p"][0]["call_graph"]["reaches_network_entries"] == ["get_user"]


def test_map_to_endpoints_omits_call_graph_without_a_graph():
    seen = {}
    def run(index_payload, findings_payload, *, repo_root, model, max_turns):
        seen["p"] = findings_payload
        return json.dumps([{"id": "F1", "mapped": False, "endpoints": []}])
    col = _fm_col(("GET", "/user", {"id": "1"}))
    idx = _idx(("GET", "/user", "get_user", 51, 57))
    map_to_endpoints([_f("F1", line=53)], idx, col, None, runner=run, **_COMMON)   # ctx=None
    assert "call_graph" not in seen["p"][0]


def test_entry_hint_includes_callees_when_the_graph_has_them():
    ep = SimpleNamespace(kind="network", function="h", file="app.py")
    ctx = _ctx(entry_points=[ep], defs={"h": "app.py:20", "render": "tpl.py:1", "query": "db.py:1"},
               calls={"h": {"render", "query"}})
    hints = EI._entry_hint(ctx)
    assert hints[0]["def_line"] == 20 and hints[0]["calls"] == ["db.py::query", "tpl.py::render"]


def test_entry_hint_has_no_calls_without_call_edges():
    ep = SimpleNamespace(kind="network", function="h", file="app.py")
    ctx = _ctx(entry_points=[ep], defs={"h": "app.py:20"})
    hints = EI._entry_hint(ctx)
    assert hints[0]["def_line"] == 20 and "calls" not in hints[0]


# ── sink-ref parsing feeds the call-graph bridge ───────────────────────────────
#
# extract_hints parses the sink `file:line` that seeds network_entries_for_sink. A ranged
# tail (`file:71-74`) is not a bare int, so the line is dropped — but the file path must
# stay intact, because the bridge compares the sink file exactly.

from vvaharness.exploit_verification.mapping._bridge import network_entries_for_sink  # noqa: E402
from vvaharness.exploit_verification.mapping._signals import extract_hints            # noqa: E402


def test_range_tail_sink_ref_keeps_the_file_path_for_the_exact_compare():
    """Keeping the whole 'svc.py:71-74' ref as the path breaks the bridge's exact file
    compare, so the enclosing function is never found and the call-graph hint comes back
    empty — an advisory prompt block silently goes missing."""
    f = SimpleNamespace(file="", sink_ref="svc.py:71-74", source_ref=None)
    h = extract_hints(f)
    assert (h.sink_file, h.sink_line) == ("svc.py", 0)      # file kept, garbage line dropped
    ctx = _ctx(entry_points=[SimpleNamespace(function="handler", file="svc.py",
                                             kind="network")],
               defs={"handler": "svc.py:60"})
    # the kept path matches the exact compare; the corrupt ref matched nothing
    assert network_entries_for_sink(h.sink_file, h.sink_line, ctx) == {"handler"}
