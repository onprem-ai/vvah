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

"""The chain review's judgements checked in code, rated by the severity matrix, made into chains."""
from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field

from vvaharness.models import Chain, ContextPackage, Finding, Severity
from vvaharness.models.scan.findings import INFEASIBLE_DECISION as INFEASIBLE
from vvaharness.models.scan.findings import UNPROVEN_DECISION as UNPROVEN
from vvaharness.pipeline.stages.s8.links import (
    MAX_STEPS,
    PRECEDENCE_CAPABILITY,
    Link,
    _Reach,
    chain_of,
    contextual,
    cut,
    link_for,
    path_steps,
    within,
)
from vvaharness.pipeline.stages.s8.session import ChainJudgement, WindowResult
from vvaharness.pipeline.stages.s8.windows import Window
from vvaharness.util.config import knob
from vvaharness.util.counters import COUNTERS

IMPACTS = ("critical", "high", "medium", "low")
LIKELIHOODS = ("high", "medium", "low")

PROPOSED_NOTE = "Proposed by the chain review; not found by the linking rules."
UNPROVEN_NOTE = "Unproven: {k} of {m} step link(s) have no evidence the scan could check in code."

_ID = re.compile(r"\bf(\d+)\b")
_RULE, _GRAPH, _CLAIM = "rule", "graph", "claim"
_HOP_SUFFIX = {_GRAPH: " (the code graph puts both steps on one request path)",
               _CLAIM: " (not confirmed in code)"}


@dataclass(frozen=True)
class Blocker:
    """One control the review says would stop the chain, and whether the operator declared it."""

    text: str
    declared: bool = False
    covers: int | None = None


@dataclass(frozen=True)
class Assessment:
    """One chain's judgement after the code checks, with every finding named by its index."""

    steps: tuple[int, ...]
    hops: tuple[tuple[str, str], ...]
    impact: str
    impact_reason: str
    likelihood: str
    weakest: int
    weakest_reason: str
    realism: str
    realism_reason: str
    conditions: tuple[int, ...]
    blocked_by: tuple[Blocker, ...]
    severity: Severity

    @property
    def unproven(self) -> int:
        """How many hops rest on the model's word alone."""
        return sum(1 for status, _ in self.hops if status == _CLAIM)


@dataclass
class Judged:
    """The checked judgements: rule chains by position, proposed chains, and what was refused."""

    rule: dict[int, Assessment] = field(default_factory=dict)
    proposed: list[Assessment] = field(default_factory=list)
    invalid: int = 0
    dropped: int = 0
    deduped: int = 0


def rate(impact: str, likelihood: str, cfg) -> Severity:
    """The chain band: ``step8.severity_matrix`` at the chain's impact and its least likely step."""
    matrix = knob(cfg, "step8.severity_matrix")
    return Severity(matrix[IMPACTS.index(impact)][LIKELIHOODS.index(likelihood)])


def _index(name: str | None) -> int | None:
    """The finding index in an ``f<index>`` id, or None for anything else."""
    m = _ID.fullmatch((name or "").strip())
    return int(m.group(1)) if m else None


def _hops(cj: ChainJudgement, steps: list[int], findings: list[Finding], reach: _Reach,
          width: int) -> tuple[tuple[str, str], ...]:
    """Each hop's status, decided in code, with the model's sentence for it."""
    out = []
    for k, (a, b) in enumerate(itertools.pairwise(steps)):
        said = cj.hops[k] if k < len(cj.hops) else ""
        status = (_RULE if link_for(a, b, findings, reach) is not None
                  else _GRAPH if reach.linked(a, b) else _CLAIM)
        out.append((status, cut(said, width).rstrip(".") if said.strip()
                    else "the model gave no reason"))
    return tuple(out)


def _conditions(cj: ChainJudgement, window: Window, findings: list[Finding]) -> tuple[int, ...]:
    """The contextual findings of this window the steps cite as what makes them possible."""
    context = set(window.context)
    out: list[int] = []
    for judgement in cj.judgements:
        for cited in judgement.requires:
            c = _index(cited)
            if c in context and contextual(findings[c]):
                out.append(c)
            else:
                COUNTERS.bump("s8_agent_condition_dropped")
    return tuple(dict.fromkeys(out))


def _blockers(cj: ChainJudgement, steps: list[int], findings: list[Finding],
              ctx: ContextPackage, width: int) -> tuple[Blocker, ...]:
    """Each control the review names, matched against the operator's declared controls."""
    out = []
    for entry in cj.blocked_by:
        text = cut(entry, width)
        name = entry.strip().casefold()
        control = next((c for c in ctx.design_controls if c.name.strip().casefold() == name),
                       None)
        covered = (next((s for s in steps if control.covers(findings[s].file)), None)
                   if control is not None else None)
        out.append(Blocker(text, control is not None, covered))
    return tuple(b for b in out if b.text)


def _checked(cj: ChainJudgement, window: Window, findings: list[Finding], reach: _Reach,
             ctx: ContextPackage, cfg) -> Assessment | str:
    """*cj* as an Assessment, or the counter name that refuses it."""
    steps = [_index(s) for s in cj.steps]
    if (None in steps or len(set(steps)) != len(steps) or not set(steps) <= set(window.members)
            or not 2 <= len(steps) <= MAX_STEPS):
        return "invalid"
    by_step: dict[int, object] = {}
    for judgement in cj.judgements:
        by_step.setdefault(_index(judgement.finding), judgement)
    if not set(steps) <= set(by_step):
        return "invalid"
    if len({findings[s].location() for s in steps}) < 2:
        return "dropped"
    weakest = max(steps, key=lambda s: LIKELIHOODS.index(by_step[s].likelihood))
    likelihood = by_step[weakest].likelihood
    realism = cj.realism
    if realism == INFEASIBLE and _index(cj.infeasible_step) not in steps:
        COUNTERS.bump("s8_agent_realism_downgraded")
        realism = "unlikely"
    width = knob(cfg, "step8.hop_chars")
    return Assessment(
        steps=tuple(steps), hops=_hops(cj, steps, findings, reach, width), impact=cj.impact,
        impact_reason=cj.impact_reason, likelihood=likelihood, weakest=weakest,
        weakest_reason=by_step[weakest].reason, realism=realism,
        realism_reason=cj.realism_reason, conditions=_conditions(cj, window, findings),
        blocked_by=_blockers(cj, steps, findings, ctx, width),
        severity=rate(cj.impact, likelihood, cfg))


def check(results: list[WindowResult], findings: list[Finding], reach: _Reach,
          paths: list[list[Link]], ctx: ContextPackage, cfg) -> Judged:
    """Every judgement the review returned, checked in code before it can change the report."""
    judged = Judged()
    rule_of = {tuple(path_steps(p)): n for n, p in enumerate(paths)}
    known = [tuple(findings[s].location() for s in key) for key in rule_of]
    for result in results:
        for cj in (result.judgements.chains if result.judgements else []):
            a = _checked(cj, result.window, findings, reach, ctx, cfg)
            n = rule_of.get(a.steps) if isinstance(a, Assessment) else None
            if isinstance(a, Assessment) and cj.rule_chain is not None and (
                    n is None or n != cj.rule_chain - 1):
                # The reply named a rule chain but not its steps: neither can be trusted
                a = "invalid"
            if isinstance(a, str):
                outcome = a
            elif n is not None:
                outcome = "reassessed" if n in judged.rule else ""
                judged.rule.setdefault(n, a)
            else:
                places = tuple(findings[s].location() for s in a.steps)
                outcome = ("dropped" if a.realism == INFEASIBLE or len(set(places)) < len(places)
                           else "deduped" if any(within(places, k) for k in known) else "")
                if not outcome:
                    known.append(places)
                    judged.proposed.append(a)
            if outcome:
                COUNTERS.bump(f"s8_agent_chain_{outcome}")
                if outcome != "reassessed":
                    setattr(judged, outcome, getattr(judged, outcome) + 1)
            elif isinstance(a, Assessment):
                for status, _ in a.hops:
                    COUNTERS.bump(f"s8_agent_hop_{status}")
    return judged


def members(judged: Judged, paths: list[list[Link]]) -> set[int]:
    """Findings on a proven chain: rule chains not judged infeasible, proposed chains proven."""
    on_rule = {s for n, p in enumerate(paths)
               if (a := judged.rule.get(n)) is None or a.realism != INFEASIBLE
               for s in path_steps(p)}
    return on_rule | {s for a in judged.proposed if not a.unproven for s in a.steps}


def _label(text: str, number: dict[int, int]) -> str:
    """*text* with each ``f<index>`` rewritten to the report's ``#N``."""
    return _ID.sub(lambda m: (f"#{number[int(m.group(1))] + 1}"
                              if int(m.group(1)) in number else m.group(0)), text)


def _hop_link(a: int, b: int, status: str, said: str, findings: list[Finding], reach: _Reach,
              number: dict[int, int]) -> Link:
    """A proposed hop as a Link: the rule's own when one holds, else the model's sentence."""
    if status == _RULE:
        return link_for(a, b, findings, reach)
    text = _label(said, number).replace("{", "{{").replace("}", "}}")
    return Link(a, b, PRECEDENCE_CAPABILITY, text + _HOP_SUFFIX[status])


def _rated(base: Chain, a: Assessment, findings: list[Finding], number: dict[int, int],
           cfg) -> Chain:
    """*base* with the review's rating, reasons, conditions and blocking controls."""
    width = knob(cfg, "step8.detail_chars")
    weakest = f"#{number[a.weakest] + 1}"
    parts = [base.narrative,
             f"Impact ({a.impact}): {cut(_label(a.impact_reason, number), width)}",
             (f"Likelihood: {a.likelihood}, lowest at {weakest}: "
              f"{cut(_label(a.weakest_reason, number), width)}"),
             f"Realism ({a.realism}): {cut(_label(a.realism_reason, number), width)}"]
    blocked = [b.text + (f" (declared; covers #{number[b.covers] + 1})" if b.covers is not None
                         else " (declared, for other files)" if b.declared else " (not declared)")
               for b in a.blocked_by]
    conditions = [f"#{number[c] + 1} ({cut(findings[c].title, width)})" for c in a.conditions]
    return base.model_copy(update={
        "severity": a.severity,
        "narrative": " ".join(parts),
        "preconditions": [*base.preconditions, *conditions],
        "blocked_by_controls": [_label(b, number) for b in blocked],
        "severity_decision": INFEASIBLE if a.realism == INFEASIBLE else "",
    })


def apply(judged: Judged, paths: list[list[Link]], findings: list[Finding], reach: _Reach,
          number: dict[int, int], cfg) -> list[Chain]:
    """The rule chains, rated where the review assessed them, then the proposed chains."""
    chains = [_rated(chain_of(p, findings, reach, number), a, findings, number, cfg)
              if (a := judged.rule.get(n)) is not None else chain_of(p, findings, reach, number)
              for n, p in enumerate(paths)]
    for a in judged.proposed:
        path = [_hop_link(x, y, status, said, findings, reach, number)
                for (x, y), (status, said) in zip(itertools.pairwise(a.steps), a.hops,
                                                  strict=True)]
        chain = _rated(chain_of(path, findings, reach, number), a, findings, number, cfg)
        notes = [PROPOSED_NOTE]
        if a.unproven:
            notes.append(UNPROVEN_NOTE.format(k=a.unproven, m=len(a.hops)))
        chains.append(chain.model_copy(update={
            "disclosures": [*notes, *chain.disclosures],
            "severity_decision": UNPROVEN if a.unproven else chain.severity_decision}))
    return chains


__all__ = ["IMPACTS", "INFEASIBLE", "LIKELIHOODS", "PROPOSED_NOTE", "UNPROVEN", "UNPROVEN_NOTE",
           "Assessment", "Blocker", "Judged", "apply", "check", "members", "rate"]
