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


"""Deterministic attack chains: capability links between verified findings, gated on graph reach."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from functools import cache

from vvaharness.codegraph.security import reach as _reach
from vvaharness.codegraph.security.categories import INSECURE_SETTING, MISSING_CONTROL
from vvaharness.codegraph.security.view import UNREACHED, SecurityView, view_for
from vvaharness.models import Chain, ContextPackage, Finding, LinkEvidence
from vvaharness.models.vocab import SEV_RANK, strongest
from vvaharness.pipeline.stages.s8 import facts as _facts
from vvaharness.pipeline.stages.s8.outcomes import final_severity
from vvaharness.rules.cwe import norm_cwe
from vvaharness.util.counters import COUNTERS

EXEC, FILE, WRITE, QUERY = "EXEC", "FILE", "WRITE", "QUERY"
AUTHB, SECRET, STORE = "AUTHB", "SECRET", "STORE"

CAPABILITY_ROOTS: dict[str, tuple[str, ...]] = {
    "CWE-77": (EXEC,), "CWE-94": (EXEC,), "CWE-502": (EXEC,), "CWE-434": (EXEC,),
    "CWE-913": (EXEC,),
    "CWE-706": (FILE,), "CWE-611": (FILE,), "CWE-918": (FILE,),
    "CWE-943": (QUERY,),
    "CWE-798": (SECRET,), "CWE-547": (SECRET,), "CWE-540": (SECRET,),
    "CWE-522": (STORE,), "CWE-916": (STORE,),
    "CWE-287": (AUTHB,), "CWE-285": (AUTHB,), "CWE-345": (AUTHB,), "CWE-602": (AUTHB,),
}

_NO_CAPABILITY = frozenset({"CWE-307", "CWE-352", "CWE-601", "CWE-384", "CWE-613", "CWE-614",
                            "CWE-1004", "CWE-565", "CWE-1275", "CWE-915", "CWE-732", "CWE-306",
                            "CWE-862"})

_WINDOW_LINES = 13
_WRITE_OPEN = re.compile(r"""\bopen\s*\([^)]*['"][wax]b?\+?['"]""")
_WRITE_RX = re.compile(r"write_bytes|write_text|writeFile|createWriteStream|appendFile|"
                       r"file_put_contents|FileOutputStream|move_uploaded_file|copyfile|"
                       r"shutil\.(?:copy|move)|\.save\s*\(|\.mv\s*\(|extractall")
_READ_RX = re.compile(r"\bopen\s*\(|read|send_?file|sendFile|send_from_directory|"
                      r"file_get_contents|\binclude\b|require\s*\(|FileInputStream|"
                      r"createReadStream|\.download\s*\(")
_LOCAL_FETCH_RX = re.compile(r"\burlopen\s*\(|\bfile_get_contents\s*\(|\bURI\.open\s*\(|"
                             r"\bopenStream\s*\(|file://")

_CONTEXT_CATEGORIES = frozenset({MISSING_CONTROL, INSECURE_SETTING})

_BUILD_ONLY_PATHS = (".github/", ".gitlab-ci", ".circleci/", "Jenkinsfile", "azure-pipelines",
                     ".travis")

_ACCESS = "{a} grants the access that {b} requires"

_LOCAL, _FLOW, _HANDOFF = "local", "flow", "handoff"

# No rule starts at code execution: no later step adds an outcome it does not already give
_CAPABILITY_RULES: tuple[tuple[str, str, str, str], ...] = (
    (FILE, SECRET, "{a} reads the file that holds the secret {b} commits", _HANDOFF),
    (QUERY, STORE, "{a} reads the credential rows that {b} stores weakly", _LOCAL),
    (AUTHB, EXEC, _ACCESS, _FLOW),
    (SECRET, EXEC, "the secret disclosed by {a} authenticates the request {b} needs", _FLOW),
    (AUTHB, FILE, _ACCESS, _FLOW),
    (AUTHB, WRITE, _ACCESS, _FLOW),
    (AUTHB, QUERY, _ACCESS, _FLOW),
)
_MITRE_RANK = len(_CAPABILITY_RULES)

_MITRE_TEXT = "MITRE lists {ca} as a weakness that can precede {cb}, linking {a} to {b}"

_OUTCOME = {EXEC: "code execution", FILE: "file disclosure", WRITE: "file overwrite",
            QUERY: "data access", SECRET: "secret disclosure", STORE: "credential theft"}
_TERMINAL = frozenset(_OUTCOME)
_REAL = frozenset({EXEC, FILE, WRITE, QUERY, AUTHB, SECRET})

PRECEDENCE_NEAR, PRECEDENCE_CAPABILITY, PRECEDENCE_HANDOFF = 1, 2, 3
PRECEDENCE_MITRE = 6
NEAR_LINES = 40
DUPLICATE_LINES = 5
MAX_STEPS = 4
MAX_CHAINS = 12
_PER_TERMINAL = 3
_ANCESTOR_DEPTH = 8
_PRECEDE_DEPTH = 3
_TITLE_CHARS = 48
MAX_PRECONDITIONS = 4


@dataclass(frozen=True)
class Link:
    """One directed hop: *src* hands *dst* a capability, at the stated precedence and rule rank."""

    src: int
    dst: int
    precedence: int
    mechanism: str
    rank: int = _MITRE_RANK
    carries: str = ""

    def text(self, a: str, b: str) -> str:
        """The mechanism as one sentence, naming the source as *a* and the target as *b*."""
        body = self.mechanism.format(a=a, b=b)
        return body[0].upper() + body[1:] + "."


def _lineage(cwe: str, depth: int) -> list[list[str]]:
    """*cwe* itself, its research-view ancestors by level (at most *depth* up), then its Pillars."""
    from vvaharness.orchestrator.store.cwe_relationships import (
        ancestor_levels,
        pillars_of,
    )
    return [level for level in ([cwe], *ancestor_levels(cwe, depth), pillars_of(cwe)) if level]


@cache
def capabilities_of(cwe: str | None) -> frozenset[str]:
    """The capability classes of *cwe*: every root at the nearest ancestry level that has one or is barred."""
    norm = norm_cwe(cwe)
    if not norm:
        return frozenset()
    for level in _lineage(norm, _ANCESTOR_DEPTH):
        hits = {c for root in level for c in CAPABILITY_ROOTS.get(root, ())}
        if hits or _NO_CAPABILITY.intersection(level):
            return frozenset(hits)
    return frozenset()


@cache
def can_precede(cwe_a: str | None, cwe_b: str | None) -> bool:
    """Whether MITRE says *cwe_a* (or an ancestor) can precede *cwe_b* (or an ancestor)."""
    a, b = norm_cwe(cwe_a), norm_cwe(cwe_b)
    if not a or not b:
        return False
    from vvaharness.orchestrator.store.cwe_relationships import precedes
    up_b = {c for level in _lineage(b, _PRECEDE_DEPTH) for c in level}
    return any(precedes(x) & up_b for level in _lineage(a, _PRECEDE_DEPTH) for x in level)


def contextual(f: Finding) -> bool:
    """Whether *f* is a missing control, an insecure setting or posture: context for a chain, never a step."""
    return f.control_absence or f.channel == "posture" or f.category in _CONTEXT_CATEGORIES


@cache
def _descends(cwe: str | None, root: str) -> bool:
    """Whether *root* is *cwe* or one of its research-view ancestors."""
    norm = norm_cwe(cwe)
    return bool(norm) and any(root in level for level in _lineage(norm, _ANCESTOR_DEPTH))


def _file_access(cwe: str | None, text: str) -> frozenset[str]:
    """What a file weakness lets the attacker do, read off the code around it."""
    if _descends(cwe, "CWE-611"):
        return frozenset({FILE})
    if _descends(cwe, "CWE-918"):
        return frozenset({FILE}) if _LOCAL_FETCH_RX.search(text) else frozenset()
    if not text.strip():
        return frozenset({FILE})
    read = {FILE} if _READ_RX.search(_WRITE_OPEN.sub("", text)) else set()
    write = {WRITE} if _WRITE_OPEN.search(text) or _WRITE_RX.search(text) else set()
    return frozenset(read | write)


def classes_of(f: Finding, text: str = "") -> frozenset[str]:
    """*f*'s capability classes; a contextual finding has none, and *text* decides file access."""
    if contextual(f):
        return frozenset()
    found = capabilities_of(f.cwe)
    if FILE in found:
        return (found - {FILE}) | _file_access(f.cwe, text)
    return found


@dataclass
class _Reach:
    """Per-finding graph facts: enclosing function, entry point, downstream set."""

    view: SecurityView | None
    findings: list[Finding]
    entry_files: frozenset[str]
    repo_root: str = ""
    _symbols: dict[int, str | None] = field(default_factory=dict)
    _down: dict[str, frozenset[str]] = field(default_factory=dict)
    _classes: dict[int, frozenset[str]] = field(default_factory=dict)
    _links: dict[int, list[Link]] | None = None

    @property
    def graph(self) -> bool:
        """Whether a populated graph backs the reach questions."""
        return self.view is not None and bool(self.view.index.symbols)

    def classes(self, i: int) -> frozenset[str]:
        """Finding *i*'s capability classes, file access judged on the lines it cites."""
        if i not in self._classes:
            f = self.findings[i]
            lines = _facts._file_lines(self.repo_root, f.file) if self.repo_root else []
            window = lines[max(f.line_start - 1, 0):f.line_start - 1 + _WINDOW_LINES]
            self._classes[i] = classes_of(f, "\n".join([*window, f.code_snippet]))
        return self._classes[i]

    def symbol(self, i: int) -> str | None:
        """The innermost graph function around finding *i*, or None."""
        if i not in self._symbols:
            f = self.findings[i]
            self._symbols[i] = (self.view.resolve(f.file, None, f.line_start).symbol_id
                                if self.graph else None)
        return self._symbols[i]

    def _walk(self, i: int) -> _reach.Reach | None:
        """The graph walk's answer for finding *i*'s function, or None outside every function."""
        sid = self.symbol(i)
        return None if sid is None else self.view.reach_of(sid)

    def entry(self, i: int) -> str:
        """The entry point the walk reached finding *i*'s function from, or ''."""
        found = self._walk(i)
        return found.entry if found is not None and found.status == _reach.STATUS_REACHED else ""

    def downstream(self, sid: str) -> frozenset[str]:
        """Every function *sid* can call into, bounded like TraceImpact."""
        if sid not in self._down:
            self._down[sid] = frozenset(s for s, _ in self.view.impact(sid, True))
        return self._down[sid]

    def same_function(self, a: int, b: int) -> bool:
        """Whether findings *a* and *b* sit in one graph function."""
        sa = self.symbol(a)
        return sa is not None and sa == self.symbol(b)

    def linked(self, a: int, b: int) -> bool:
        """Whether *b* runs on *a*'s request path: same function, same entry, or downstream."""
        sa, sb = self.symbol(a), self.symbol(b)
        if sa is None or sb is None:
            return False
        ea = self.entry(a)
        return sa == sb or (bool(ea) and ea == self.entry(b)) or sb in self.downstream(sa)

    def start(self, i: int) -> bool:
        """Whether an attacker can reach finding *i* directly from an entry point."""
        if self.graph:
            return bool(self.entry(i))
        return self.findings[i].file in self.entry_files

    def status(self, i: int) -> str:
        """How the walk saw finding *i*: the entry reaching it, the walk's status and why, or no graph."""
        if not self.graph:
            return "no graph"
        found = self._walk(i)
        if found is None:
            return "outside every graph function"
        if found.status == _reach.STATUS_REACHED:
            return f"reached from {found.entry}"
        why = UNREACHED.get(found.status)
        return f"{found.status} ({why})" if why else found.status

    def links(self) -> dict[int, list[Link]]:
        """Each finding's outgoing rule links, best-ranked first, computed once per scan."""
        if self._links is None:
            self._links = _adjacency(self.findings, self)
        return self._links

    def reachability(self, i: int, label: str) -> str:
        """One clause naming how the first step, called *label*, is reached."""
        entry = self.entry(i)
        if entry:
            return f"{label} is reached from the entry point {entry}"
        if self.findings[i].file in self.entry_files:
            return f"{label} sits in {self.findings[i].file}, which declares an entry point"
        return ""


def _near(a: Finding, b: Finding) -> bool:
    """Same file within :data:`NEAR_LINES` lines."""
    return a.file == b.file and abs(a.line_start - b.line_start) <= NEAR_LINES


def duplicates(i: int, j: int, findings: list[Finding], reach: _Reach) -> bool:
    """Whether findings *i* and *j* are one weakness: one location, or close by in one file and class."""
    a, b = findings[i], findings[j]
    if a.location() == b.location():
        return True
    return (a.file == b.file and abs(a.line_start - b.line_start) <= DUPLICATE_LINES
            and bool(reach.classes(i) & reach.classes(j)))


def _handoff_reach(a: Finding, b: Finding) -> int:
    """How far *b*'s file sits from *a*'s: 0 the same file, 1 the same top directory, 2 elsewhere."""
    if a.file == b.file:
        return 0
    return 1 if a.file.split("/", 1)[0] == b.file.split("/", 1)[0] else 2


def link_for(i: int, j: int, findings: list[Finding], reach: _Reach) -> Link | None:
    """The best-ranked rule link from finding *i* to *j* that its evidence supports, or None."""
    a, b = findings[i], findings[j]
    if contextual(a) or contextual(b) or duplicates(i, j, findings, reach):
        return None
    ca, cb = reach.classes(i), reach.classes(j)
    same_function = reach.same_function(i, j)
    flow = reach.graph and reach.linked(i, j)
    for rank, (x, y, text, evidence) in enumerate(_CAPABILITY_RULES):
        if x not in ca or y not in cb:
            continue
        close = same_function or (evidence == _LOCAL and _near(a, b))
        if close:
            return Link(i, j, PRECEDENCE_NEAR, f"{text}, in the same code path", rank, x)
        if evidence == _HANDOFF and not any(m in b.file for m in _BUILD_ONLY_PATHS):
            return Link(i, j, PRECEDENCE_HANDOFF + _handoff_reach(a, b), text, rank, x)
        if flow or (evidence == _LOCAL and a.file == b.file):
            return Link(i, j, PRECEDENCE_CAPABILITY, text, rank, x)
    if flow and can_precede(a.cwe, b.cwe):
        return Link(i, j, PRECEDENCE_MITRE,
                    _MITRE_TEXT.format(ca=norm_cwe(a.cwe), cb=norm_cwe(b.cwe), a="{a}", b="{b}"))
    return None


def _graph_view(ctx: ContextPackage) -> SecurityView | None:
    """The scan's security view, or None when S0 left no graph handle."""
    handle = ctx.graph_handle
    return view_for(handle) if handle is not None else None


def _severity_rank(f: Finding) -> int:
    """*f*'s shipped severity as a sort key, strongest first."""
    return SEV_RANK[final_severity(f, f.severity)]


def _link_key(lk: Link, findings: list[Finding]) -> tuple[int, bool, int, int, int, int, int]:
    """Rank: rule rank, sink before missing control, stronger source, stronger target, precedence."""
    a, b = findings[lk.src], findings[lk.dst]
    return (lk.rank, a.control_absence, _severity_rank(a), _severity_rank(b), lk.precedence,
            lk.src, lk.dst)


def _adjacency(findings: list[Finding], reach: _Reach) -> dict[int, list[Link]]:
    """Each finding's outgoing links, best-ranked first."""
    out: dict[int, list[Link]] = {}
    for i in range(len(findings)):
        links = [lk for j in range(len(findings)) if j != i
                 if (lk := link_for(i, j, findings, reach)) is not None]
        out[i] = sorted(links, key=lambda lk: _link_key(lk, findings))
    return out


def _terminal(classes: frozenset[str]) -> bool:
    """Whether reaching a finding with *classes* is an outcome: code, file, data or credential impact."""
    return bool(classes & _TERMINAL)


def _extend(first: Link, reach: _Reach,
            adjacency: dict[int, list[Link]]) -> list[Link] | None:
    """*first* followed by each step's best-ranked link to a new location until a terminal, or None."""
    path = [first]
    while not _terminal(reach.classes(path[-1].dst)):
        if len(path) >= MAX_STEPS - 1:
            return None
        visited = {reach.findings[s].location() for s in path_steps(path)}
        nxt = next((lk for lk in adjacency.get(path[-1].dst, [])
                    if reach.findings[lk.dst].location() not in visited), None)
        if nxt is None:
            return None
        path.append(nxt)
    return path


def within(run: tuple, path: tuple) -> bool:
    """Whether *run* equals *path* or is a contiguous part of it."""
    n = len(run)
    return any(path[k:k + n] == run for k in range(len(path) - n + 1))


def best_paths(findings: list[Finding], reach: _Reach) -> list[list[Link]]:
    """At most :data:`MAX_CHAINS` paths, best-ranked first: one per start, few per end, no tail of another."""
    adjacency = reach.links()
    linked = [i for i in range(len(findings)) if adjacency[i]]
    starts = [i for i in linked if reach.start(i)] or linked
    candidates = [path for s in starts for lk in adjacency.get(s, [])
                  if (path := _extend(lk, reach, adjacency)) is not None
                  and any(hop.carries in _REAL for hop in path)]
    candidates.sort(key=lambda p: (_link_key(p[0], findings), len(p)))
    chosen: list[list[Link]] = []
    places: list[frozenset[tuple[str, int]]] = []
    per_end: dict[tuple[str, int], int] = defaultdict(int)
    for path in candidates:
        start, end = path[0].src, findings[path[-1].dst].location()
        place = frozenset(findings[s].location() for s in path_steps(path))
        if per_end[end] >= _PER_TERMINAL or place in places or any(
                duplicates(start, c[0].src, findings, reach) for c in chosen):
            continue
        per_end[end] += 1
        places.append(place)
        chosen.append(path)
        if len(chosen) >= MAX_CHAINS:
            break
    runs = [tuple(findings[s].location() for s in path_steps(p)) for p in chosen]
    kept = [p for p, run in zip(chosen, runs, strict=True)
            if not any(len(other) > len(run) and within(run, other) for other in runs)]
    if len(kept) < len(chosen):
        COUNTERS.bump("s8_chain_tail_dropped", len(chosen) - len(kept))
    return kept


def cut(text: str, width: int) -> str:
    """*text* on one line, cut at a word to at most *width* characters plus an ellipsis."""
    flat = " ".join(text.split())
    if len(flat) <= width:
        return flat
    return flat[:width].rsplit(" ", 1)[0] + "…"


def _label(f: Finding) -> str:
    """A short step name for a chain title: the finding's own title, cut at a word."""
    return cut(f.title, _TITLE_CHARS)


def _outcome(classes: frozenset[str]) -> str:
    """What reaching a finding with *classes* finally gives the attacker, in a few words."""
    return next((_OUTCOME[c] for c in _OUTCOME if c in classes), "compromise")


def path_steps(path: list[Link]) -> list[int]:
    """The finding indices *path* visits, in order."""
    return [path[0].src] + [lk.dst for lk in path]


def chain_paths(findings: list[Finding], ctx: ContextPackage) -> tuple[_Reach, list[list[Link]]]:
    """The scan's reach facts and its best link paths over *findings*."""
    reach = _Reach(_graph_view(ctx), findings, frozenset(e.file for e in ctx.entry_points),
                   ctx.repo_root)
    return reach, best_paths(findings, reach)


def chain_of(path: list[Link], findings: list[Finding], reach: _Reach,
             number: dict[int, int]) -> Chain:
    """*path*, whose steps sit at distinct locations, as a report Chain renumbered by *number*."""
    steps = path_steps(path)
    label = {s: f"#{number[s] + 1}" for s in steps}
    links = [LinkEvidence(from_id=label[lk.src], to_id=label[lk.dst],
                          mechanism=lk.text(label[lk.src], label[lk.dst]),
                          file=findings[lk.dst].file, line=findings[lk.dst].line_start)
             for lk in path]
    raw = list(dict.fromkeys(p for s in steps for p in findings[s].preconditions))
    preconditions = list(dict.fromkeys(p.strip() for p in raw[:MAX_PRECONDITIONS] if p.strip()))
    first = label[steps[0]]
    reached = reach.reachability(steps[0], first)
    end = f"{_outcome(reach.classes(steps[-1]))} at {label[steps[-1]]}"
    if not reached:
        COUNTERS.bump("s8_chain_no_entry_shown")
    return Chain(
        title=" → ".join(_label(findings[s]) for s in steps),
        steps=[number[s] for s in steps],
        severity=strongest([final_severity(findings[s], findings[s].severity) for s in steps]),
        preconditions=preconditions,
        link_evidence=links,
        entry_reachability=reached,
        narrative=(f"Starting at {first}, an attacker carries each step's result into the next "
                   f"and ends with {end}." if reached else
                   f"If an attacker reaches {first}, each step's result carries into the next "
                   f"and ends with {end}. No entry point reaching {first} was shown."),
    )


__all__ = [
    "AUTHB",
    "CAPABILITY_ROOTS",
    "EXEC",
    "FILE",
    "MAX_CHAINS",
    "MAX_PRECONDITIONS",
    "MAX_STEPS",
    "NEAR_LINES",
    "QUERY",
    "SECRET",
    "STORE",
    "WRITE",
    "Link",
    "best_paths",
    "can_precede",
    "capabilities_of",
    "chain_of",
    "chain_paths",
    "classes_of",
    "contextual",
    "cut",
    "duplicates",
    "link_for",
    "path_steps",
    "within",
]
