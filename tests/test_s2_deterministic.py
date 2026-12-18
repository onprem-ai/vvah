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

"""Deterministic S2: an entry point reaching a sink is rated from the rule-family and entry-kind vocabulary."""
from __future__ import annotations

from types import SimpleNamespace

from fixtures.ctx_builders import make_ctx

from vvaharness.codegraph.security.ruleset import ENTRY_POINTS, FAMILIES
from vvaharness.codegraph.security.view import EntryPointNode, SecurityView, Sink
from vvaharness.pipeline.stages.s2 import deterministic
from vvaharness.pipeline.stages.s2.deterministic_shapes import REMOTE_DOOR_KINDS


def _sink(symbol_id: str, family: str, cwe: str, line: int) -> Sink:
    return Sink(path="app.py", line=line, callee="run", family=family, construction="",
                symbol_id=symbol_id, status="reached", entry="GET /users", cwe=cwe)


def test_an_http_entry_reaching_a_sql_sink_is_critical_remote_unauth_with_the_sinks_cwe():
    assert set(deterministic._SEVERITY) <= FAMILIES
    assert REMOTE_DOOR_KINDS <= ENTRY_POINTS
    view = SecurityView(
        entry_points={"m1": EntryPointNode("GET /users", "http-route", "app.py", 10, 20)},
        sinks=[_sink("m1", "sql", "CWE-89", 12), _sink("helper", "command", "CWE-78", 30)])
    ctx = make_ctx(graph_handle=SimpleNamespace(security_view=view))

    command, sql = deterministic.build_threat_model(ctx).threats

    assert (sql.impact, sql.likelihood, sql.actor) == ("critical", "almost_certain", "remote_unauth")
    assert (sql.cwe, sql.related_sinks) == ("CWE-89", (("app.py", 12),))
    assert (command.actor, command.asset, command.cwe) == ("remote_unauth", "host OS", "CWE-78")
