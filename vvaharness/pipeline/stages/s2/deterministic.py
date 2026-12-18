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


"""Step 2 deterministic mode: threats synthesised from graph sinks/entry-points with no model call; trades breadth for perfect run-to-run stability."""
from __future__ import annotations

import hashlib

from vvaharness.codegraph.security.view import view_for
from vvaharness.models import ContextPackage, Threat, ThreatModel
from vvaharness.pipeline.stages.s2.deterministic_shapes import (
    REMOTE_DOOR_KINDS,
    Actor,
    Group,
    Impact,
    Likelihood,
)

_SEVERITY: dict[str, tuple[Impact, Likelihood]] = {
    "sql": ("critical", "almost_certain"),
    "command": ("critical", "almost_certain"),
    "code-eval": ("critical", "almost_certain"),
    "ssrf": ("high", "likely"),
    "path": ("high", "likely"),
    "deserialize": ("high", "likely"),
    "debug-mode": ("medium", "possible"),
}
_DEFAULT_SEVERITY: tuple[Impact, Likelihood] = ("medium", "possible")


def _actor_for(door_kind: str) -> Actor:
    return "remote_unauth" if door_kind in REMOTE_DOOR_KINDS else "local_user"


def _asset_for(family: str) -> str:
    return "host OS" if family in ("command", "code-eval") else "application data"


def build_threat_model(ctx: ContextPackage) -> ThreatModel:
    """One Threat per (entry label, sink family) group the graph already confirmed."""
    view = view_for(ctx.graph_handle)
    kinds = {d.label: d.kind for d in (*view.entry_points.values(), *view.spans)}
    groups: dict[tuple[str, str], Group] = {}
    for sink in view.sinks:
        door = view.entry_points.get(sink.symbol_id)
        reach = view.sink_reach(sink)
        entry_label = (door.label if door else None) or sink.entry or reach.entry or "unresolved"
        key = (entry_label, sink.family)
        group = groups.setdefault(key, Group(door.kind if door else kinds.get(entry_label, "internal")))
        group.files.add(sink.path)
        group.sinks.append(f"{sink.path}:{sink.line}:{sink.callee}")
        group.sites.append((sink.path, sink.line))
        if sink.cwe:
            group.cwes.add(sink.cwe)

    threats: list[Threat] = []
    for (entry_label, family), group in sorted(groups.items()):
        impact, likelihood = _SEVERITY.get(family, _DEFAULT_SEVERITY)
        sinks_sorted = sorted(group.sinks)
        raw = f"{entry_label}|{family}|{'|'.join(sinks_sorted)}"
        tid = "RT-" + hashlib.sha256(raw.encode()).hexdigest()[:12]
        threats.append(Threat(
            id=tid,
            cwe=min(group.cwes, default=""),
            threat=f"{family} reachable from {entry_label} via {sinks_sorted[0]}",
            actor=_actor_for(group.door_kind),
            surface=entry_label,
            surface_files=sorted(group.files),
            related_sinks=tuple(sorted(set(group.sites))),
            asset=_asset_for(family),
            impact=impact,
            likelihood=likelihood,
            evidence=f"{len(sinks_sorted)} confirmed sink(s): {', '.join(sinks_sorted[:5])}",
        ))
    system_context = (
        f"Deterministic threat model (step2.mode: deterministic): {len(threats)} threat(s) "
        f"synthesised from {len(view.sinks)} graph-confirmed sink(s) and "
        f"{len(view.entry_points)} entry point(s). No model call; covers only weakness "
        f"classes with a sink/entry-point rule anchor.")
    return ThreatModel(system_context=system_context, threats=threats)


__all__ = ["build_threat_model"]
