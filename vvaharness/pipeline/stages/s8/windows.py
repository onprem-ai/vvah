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

"""Evidence windows over S8's findings, and the prompt payload each chain review reads."""
from __future__ import annotations

import posixpath
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from itertools import pairwise

from vvaharness.codegraph.security.categories import category_for_cwe
from vvaharness.models import ContextPackage, Finding, Severity
from vvaharness.models.vocab import SEV_RANK, strongest
from vvaharness.pipeline.stages.s8.links import (
    MAX_PRECONDITIONS,
    PRECEDENCE_CAPABILITY,
    PRECEDENCE_MITRE,
    PRECEDENCE_NEAR,
    Link,
    _Reach,
    contextual,
    cut,
    path_steps,
)
from vvaharness.pipeline.stages.s8.outcomes import final_severity
from vvaharness.report.appcontext import parse_vector
from vvaharness.util.config import knob
from vvaharness.util.counters import COUNTERS

_EVIDENCE = {PRECEDENCE_NEAR: "same code path", PRECEDENCE_CAPABILITY: "capability",
             PRECEDENCE_MITRE: "MITRE relation"}
_CVSS_KEYS = ("AV", "AC", "PR", "UI")


@dataclass(frozen=True)
class Window:
    """One chain review's findings: related members, and the contextual findings beside them."""

    members: tuple[int, ...]
    context: tuple[int, ...]
    reached: bool
    band: Severity


def _groups(items: list[int], pairs: list[tuple[int, int]]) -> list[list[int]]:
    """*items* joined into connected groups by *pairs*, each group ascending."""
    parent = {i: i for i in items}

    def root(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for a, b in pairs:
        ra, rb = root(a), root(b)
        parent[max(ra, rb)] = min(ra, rb)
    out: dict[int, list[int]] = defaultdict(list)
    for i in items:
        out[root(i)].append(i)
    return sorted(out.values())


def _components(findings: list[Finding], reach: _Reach) -> list[list[int]]:
    """The non-contextual findings joined by a rule link, a shared entry point or a shared file."""
    members = [i for i, f in enumerate(findings) if not contextual(f)]
    shared: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i in members:
        shared[("file", findings[i].file)].append(i)
        if entry := reach.entry(i):
            shared[("entry", entry)].append(i)
    pairs = [(i, lk.dst) for i, links in reach.links().items() for lk in links]
    pairs += [(g[0], j) for g in shared.values() for j in g[1:]]
    return _groups(members, pairs)


def _split(part: list[int], findings: list[Finding], size: int,
           paths: list[list[Link]]) -> list[list[int]]:
    """*part* as is, or in chunks of about even size that keep each rule chain's steps together."""
    if len(part) <= size:
        return [part]
    COUNTERS.bump("s8_window_split")
    inside = set(part)
    steps = [path_steps(p) for p in paths if set(path_steps(p)) <= inside]
    units = sorted(_groups(part, [pair for s in steps for pair in pairwise(s)]),
                   key=lambda u: (posixpath.dirname(findings[u[0]].file),
                                  min(findings[i].location() for i in u)))
    n, k = len(part), -(-len(part) // size)
    chunks: list[list[int]] = [[]]
    placed = 0
    for unit in units:
        if chunks[-1] and placed + len(unit) > len(chunks) * n / k:
            chunks.append([])
        chunks[-1].extend(unit)
        placed += len(unit)
    return [sorted(c) for c in chunks]


def _placed_context(groups: list[tuple[int, ...]], findings: list[Finding],
                    reach: _Reach) -> dict[int, list[int]]:
    """Each contextual finding under the first window holding its file, else its entry point."""
    by_file: dict[str, int] = {}
    by_entry: dict[str, int] = {}
    for w, group in enumerate(groups):
        for i in group:
            by_file.setdefault(findings[i].file, w)
            if entry := reach.entry(i):
                by_entry.setdefault(entry, w)
    placed: dict[int, list[int]] = defaultdict(list)
    for i, f in enumerate(findings):
        if not contextual(f):
            continue
        w = by_file.get(f.file)
        if w is None and (entry := reach.entry(i)):
            w = by_entry.get(entry)
        if w is None:
            COUNTERS.bump("s8_window_context_unplaced")
            continue
        placed[w].append(i)
    return placed


def build_windows(findings: list[Finding], reach: _Reach, paths: list[list[Link]],
                  cfg) -> list[Window]:
    """Windows of two or more related findings: entry-reached first, then band, then location."""
    size = knob(cfg, "step8.window_findings")
    groups = [tuple(g) for part in _components(findings, reach)
              for g in _split(part, findings, size, paths) if len(g) >= 2]
    keyed = sorted(((any(reach.start(i) for i in g),
                     strongest([final_severity(findings[i], findings[i].severity) for i in g]), g)
                    for g in groups),
                   key=lambda k: (not k[0], SEV_RANK[k[1]],
                                  min(findings[i].location() for i in k[2])))
    context = _placed_context([g for _, _, g in keyed], findings, reach)
    windows = [Window(g, tuple(context.get(w, ())), reached, band)
               for w, (reached, band, g) in enumerate(keyed)]
    if windows:
        COUNTERS.bump("s8_windows_built", len(windows))
    return windows


def _member_lines(i: int, f: Finding, reach: _Reach, title_w: int, detail_w: int) -> list[str]:
    """One finding's facts as the window prompt shows them, named only ``f<index>``."""
    vector = parse_vector(f.cvss_vector or "")
    cvss = " ".join(f"{k}:{vector[k]}" for k in _CVSS_KEYS if k in vector)
    lines = [(f"f{i} {f.file}:{f.line_start} {f.cwe or 'no CWE'} "
              f"{f.category or category_for_cwe(f.cwe)}: {cut(f.title, title_w)}"),
             f"  severity: {final_severity(f, f.severity).value}"
             + (f"; CVSS {cvss}" if cvss else "")
             + (f"; verdict confidence {f.verdict_confidence}/10"
                if f.verdict_confidence is not None else ""),
             (f"  reach: {reach.status(i)}; capabilities: "
              f"{', '.join(sorted(reach.classes(i))) or 'none'}")]
    if f.source_ref or f.sink_ref:
        lines.append(f"  flow: {f.source_ref or 'unknown'} -> {f.sink_ref or 'unknown'}")
    pre = [cut(p, detail_w) for p in f.preconditions if p.strip()][:MAX_PRECONDITIONS]
    if pre:
        lines.append(f"  preconditions: {'; '.join(pre)}")
    for label, text in (("verdict", f.verdict_reason), ("impact", f.impact),
                        ("exploit", f.exploit_scenario)):
        if text.strip():
            lines.append(f"  {label}: {cut(text, detail_w)}")
    return lines


def _context_line(i: int, f: Finding, title_w: int) -> str:
    """A contextual finding as a condition the chain may require, never a step."""
    why = ("missing control" if f.control_absence else
           "deployment posture" if f.channel == "posture" else "insecure setting")
    return f"f{i} {f.file}:{f.line_start} ({why}): {cut(f.title, title_w)}"


def _link_line(lk: Link) -> str:
    """A rule link between two members: direction, evidence type and the rule's sentence."""
    a, b = f"f{lk.src}", f"f{lk.dst}"
    return f"{a} -> {b} [{_EVIDENCE.get(lk.precedence, 'file handoff')}] {lk.text(a, b)}"


def _rule_chain_lines(window: Window, paths: list[list[Link]]) -> list[str]:
    """The rule chains with every step a member, numbered by their place among all of them."""
    members = set(window.members)
    out = []
    for n, path in enumerate(paths, 1):
        if not set(path_steps(path)) <= members:
            continue
        out.append(f"R{n}: " + " -> ".join(f"f{s}" for s in path_steps(path)))
        out.extend(f"  {_link_line(lk)}" for lk in path)
    return out


def _hint_lines(window: Window, findings: list[Finding], ctx: ContextPackage,
                unit_threats: Mapping[str, tuple[str, ...]]) -> list[str]:
    """Member pairs whose threats the threat model says enable one another: an unverified claim."""
    tm = ctx.threat_model
    if tm is None or not unit_threats:
        return []
    edges = {(tid, e) for tid, t in zip(tm.threat_ids(), tm.threats, strict=True)
             for e in t.enables}
    threats = {i: unit_threats.get(findings[i].chunk_id, ())
               for i in window.members}
    out = []
    for i in window.members:
        follow = [j for j in window.members if j != i
                  if any((a, b) in edges for a in threats[i] for b in threats[j])]
        if follow:
            out.append(f"f{i} may enable {', '.join(f'f{j}' for j in follow)}")
    return out


def window_payload(window: Window, findings: list[Finding], reach: _Reach,
                   paths: list[list[Link]], ctx: ContextPackage, cfg,
                   unit_threats: Mapping[str, tuple[str, ...]] | None = None) -> str:
    """Everything one chain review needs about its window, so no round goes to lookups."""
    title_w, detail_w = knob(cfg, "step8.title_chars"), knob(cfg, "step8.detail_chars")
    files = {findings[i].file for i in window.members}
    members = set(window.members)
    sections = [("FINDINGS", [line for i in window.members
                              for line in _member_lines(i, findings[i], reach, title_w, detail_w)]),
                ("CONTEXT (conditions a step may require, never steps)",
                 [_context_line(i, findings[i], title_w) for i in window.context]),
                ("RULE LINKS", [_link_line(lk) for i in window.members
                                for lk in reach.links().get(i, []) if lk.dst in members]),
                ("RULE CHAINS (assess each one)", _rule_chain_lines(window, paths)),
                ("DECLARED DESIGN CONTROLS",
                 [f"{c.name} [{c.kind}] protects {', '.join(c.protects) or 'every file'}"
                  + (f": {cut(c.notes, detail_w)}" if c.notes.strip() else "")
                  for c in ctx.design_controls if any(c.covers(f) for f in files)]),
                ("KNOWN CVES", [f"{c.id} in {', '.join(hit)}: {cut(c.summary, detail_w)}"
                                for c in ctx.known_cves
                                if (hit := sorted(files.intersection(c.affected_files)))]),
                ("THREAT MODEL HINTS (unverified claims; the direction is unreliable, test both)",
                 _hint_lines(window, findings, ctx, unit_threats or {}))]
    return "\n\n".join(f"{title}:\n" + "\n".join(lines) for title, lines in sections if lines)


__all__ = ["Window", "build_windows", "window_payload"]
