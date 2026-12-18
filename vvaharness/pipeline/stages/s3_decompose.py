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

"""Step 3 — builds the risk-ranked TaskManifest deterministically from S2's ThreatModel, one InvestigationUnit per threat."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from vvaharness.util import logs

log = logs.get_logger(__name__)

from vvaharness.codegraph.security import reach
from vvaharness.codegraph.security.categories import category_order
from vvaharness.codegraph.security.ruleset import SITE_FAMILIES
from vvaharness.codegraph.security.view import SecurityView, view_for
from vvaharness.lang.detect import detect_languages
from vvaharness.models import (
    ContextPackage,
    InvestigationUnit,
    Sink,
    TaskManifest,
    UnitSize,
)
from vvaharness.models.scan.threat import Threat
from vvaharness.models.scan.work import SiteDisposition, threat_unit_id
from vvaharness.pipeline.stages.s3.claims import (
    claim_category,
    claim_cwe,
    claim_sinks,
    unit_class,
)
from vvaharness.pipeline.stages.s3.ledger import (
    cwe_order,
    family_cwe,
    owner_key,
    sweep_groups,
    sweep_slug,
    unowned_sites,
)
from vvaharness.rules.cwe import norm_cwe
from vvaharness.util import console
from vvaharness.util.config import knob

_LOC_KILO = 1_000       # for the "12.3k"-style LOC report formatting
_P90_FRACTION = 0.9

_SMALL_UNIT_LOC_MAX = 2_000
_MEDIUM_UNIT_LOC_MAX = 8_000
_MAX_MERGED_PER_UNIT = 3

_IMPACT_ORDINAL = {"low": 1, "medium": 2, "high": 3, "critical": 4, "existential": 5}
_LIKELIHOOD_ORDINAL = {
    "very_rare": 1, "rare": 2, "possible": 3, "likely": 4, "almost_certain": 5,
}
_DEFAULT_IMPACT_ORDINAL = _IMPACT_ORDINAL["medium"]
_DEFAULT_LIKELIHOOD_ORDINAL = _LIKELIHOOD_ORDINAL["possible"]
_MAX_RISK_SCORE = max(_IMPACT_ORDINAL.values()) * max(_LIKELIHOOD_ORDINAL.values())


def run(ctx: ContextPackage, cfg) -> TaskManifest:
    log.info("s3/decompose: starting task decomposition - threats=%d modules=%d",
             len(ctx.threat_model.threats) if ctx.threat_model else 0, len(ctx.modules))
    manifest = TaskManifest(units=[])

    n_threat = _investigation_units(manifest, ctx)
    merged = _merge_duplicate_units(manifest, ctx)
    if merged:
        console.write(f"    [s3] dedup: merged {merged} duplicate threat(s) into existing "
                      "units of the same class via shared sites")
    n_sweep = _sweep_units(manifest, ctx, knob(cfg, "step3.sweep_max_sites"),
                           knob(cfg, "step3.sweep_max_units"))
    manifest.site_ledger = _site_ledger(manifest, ctx)

    repo_root = Path(ctx.repo_root)
    for u in manifest.units:
        u.languages = detect_languages(u.files, repo_root=repo_root)

    manifest.unreachable_files = _coverage_report(manifest, ctx)
    _report_unit_loc(manifest, repo_root)

    tracker = getattr(cfg, "_scan_progress", None)
    if tracker is not None:
        for unit in manifest.units:
            tracker.queued(unit)

    console.write(
        f"  [s3] done: {len(manifest.units)} unit(s) from {n_threat} threat(s) and {n_sweep} sweep(s), "
        f"top risk = {manifest.sorted_units()[0].id if manifest.units else 'none'}"
    )
    log.info(
        "s3/decompose: decomposition complete - units=%d threats=%d sweeps=%d sites=%d",
        len(manifest.units), n_threat, n_sweep, len(manifest.site_ledger),
    )
    return manifest


def _threat_risk_rank(t) -> int:
    """Returns 1 (most urgent) .. `_MAX_RISK_SCORE` (least) from Threat.impact x Threat.likelihood."""
    score = (_IMPACT_ORDINAL.get(t.impact, _DEFAULT_IMPACT_ORDINAL)
            * _LIKELIHOOD_ORDINAL.get(t.likelihood, _DEFAULT_LIKELIHOOD_ORDINAL))
    return _MAX_RISK_SCORE + 1 - score


def _resolve_reach(view: SecurityView, t: Threat, fset: set[str]) -> list[Sink] | None:
    """Sinks in the threat's files that its one matched entry point reaches, `[]` for none, or `None` (no unique entry point) to fall back to the file join."""
    candidates = [(sid, d) for sid, d in view.entry_points.items() if d.path in fset]
    candidates += [(None, d) for d in view.spans if d.path in fset]
    surface_lower = t.surface.lower()
    matches = [(sid, d) for sid, d in candidates
               if d.label and (d.label.lower() in surface_lower or surface_lower in d.label.lower())
               or (d.kind and d.kind.lower() in surface_lower)]
    if len(matches) != 1:
        return None
    sid, entry_point = matches[0]
    # A sink stores only the first entry point that reached it, under the walk's own label
    reached = reach.reachable_from(view.index, sid, view.inferred) if sid else frozenset()
    return [s.as_model() for s in view.sinks
            if s.path in fset and (s.symbol_id in reached or s.entry == entry_point.label)]


def _resolve_chain(view: SecurityView, t: Threat, fset: set[str]) -> list[Sink] | None:
    """This threat's chain-confirmed sinks: named in `t.related_sinks`, reached by a confirmed source."""
    named = {(file, line) for file, line in t.related_sinks if file in fset}
    if not named:
        return None
    matched = [s for s in view.sinks if (s.path, s.line) in named and view.sources_reaching(s)]
    if not matched:
        return None
    return [s.as_model() for s in matched]


def _with_weakness_sites(sinks: list[Sink], view: SecurityView, fset: set[str]) -> list[Sink]:
    """*sinks* plus the unit files' weakness and outside-any-function sites, which no call path reaches."""
    seen = {(s.file, s.line) for s in sinks}
    extra = [s.as_model()
             for s in view.sinks
             if s.path in fset and (s.path, s.line) not in seen
             and (s.family in SITE_FAMILIES or not s.symbol_id)]
    return sinks + extra


def _file_module_index(ctx: ContextPackage) -> dict[str, str]:
    """Returns ``file -> community name`` from `ctx.modules`, a reported annotation that nothing groups or splits files by."""
    file_community: dict[str, str] = {}
    for m in ctx.modules:
        for f in m.files:
            file_community.setdefault(f, m.name)
    return file_community


def _investigation_units(manifest: TaskManifest, ctx: ContextPackage) -> int:
    """Appends one InvestigationUnit per threat, carrying its whole validated surface uncut but only its own weakness class, and returns how many it added."""
    tm = ctx.threat_model
    if not tm or not tm.threats:
        return 0

    all_files = set(ctx.all_files)
    file_community = _file_module_index(ctx)
    repo_root = Path(ctx.repo_root)
    base_rank = max((u.risk_rank for u in manifest.units), default=0)

    added = 0
    with_surface = 0
    classless: list[str] = []
    used_ids = {u.id for u in manifest.units}
    for threat_id, t in zip(tm.threat_ids(), tm.threats, strict=True):
        files = [f for f in dict.fromkeys(t.surface_files) if f in all_files]
        if not files:
            manifest.threats_without_unit.append(threat_id)
            console.write(f"    [s3] {threat_id}: no validated surface file — "
                          "never reviewed")
            continue
        with_surface += 1

        cid = threat_unit_id(threat_id)
        if cid in used_ids:
            n = 2
            while f"{cid}-{n}" in used_ids:
                n += 1
            cid = f"{cid}-{n}"
        used_ids.add(cid)

        fset = set(files)
        view = view_for(ctx.graph_handle) if ctx.graph_handle else None
        chain_sinks = _resolve_chain(view, t, fset) if view else None
        resolved_sinks = chain_sinks if chain_sinks is not None else (
            _resolve_reach(view, t, fset) if view else None)
        pool = resolved_sinks if resolved_sinks is not None else [
            s for s in ctx.unsafe_sinks if s.file in fset]
        if resolved_sinks is not None and view:
            pool = _with_weakness_sites(pool, view, fset)
        cwe = claim_cwe(t, ctx.unsafe_sinks)
        category = claim_category(t, cwe)
        sinks = claim_sinks(pool, cwe, set(t.related_sinks))
        if not cwe:
            classless.append(threat_id)

        manifest.units.append(InvestigationUnit(
            id=cid,
            threat_id=threat_id,
            threat=t.threat,
            surface=t.surface,
            actor=t.actor,
            asset=t.asset,
            impact=t.impact,
            likelihood=t.likelihood,
            controls=t.controls,
            evidence=t.evidence,
            file_ids=files,
            sinks=sinks,
            **_file_joins(files, ctx, file_community, repo_root),
            cwes=[cwe] if cwe else [],
            categories=[category],
            risk_rank=base_rank + _threat_risk_rank(t),
            reach_resolved=resolved_sinks is not None,
            chain_resolved=chain_sinks is not None,
        ))
        added += 1

    if classless:
        log.info("s3/decompose: threats naming no CWE and citing no classed site own only the "
                 "sites they cite - count=%d ids=%s", len(classless), ",".join(classless))
    console.write(f"    [s3] threats: {added} unit(s) from "
                  f"{with_surface}/{len(tm.threats)} threat(s) with a validated "
                  "surface")
    return added


def _sweep_units(manifest: TaskManifest, ctx: ContextPackage, max_sites: int,
                 max_units: int) -> int:
    """Appends single-class sweep units, injection sinks first and at most *max_units*, for the enriched sites no unit lists, and returns how many it added."""
    scoped = set(ctx.all_files)
    owned = {owner_key(s) for u in manifest.units for s in u.sinks}
    loose = unowned_sites((s for s in ctx.unsafe_sinks if s.file in scoped), owned)
    if not loose:
        return 0
    file_community = _file_module_index(ctx)
    repo_root = Path(ctx.repo_root)
    rank = max((u.risk_rank for u in manifest.units), default=0) + 1
    counts: dict[str, int] = {}
    groups = sorted(sweep_groups(loose, max_sites),
                    key=lambda g: (_group_order(g[1]), g[0].casefold()))
    for cls, sites in groups[:max_units]:
        slug = sweep_slug(cls)
        counts[slug] = counts.get(slug, 0) + 1
        files = sorted({s.file for s in sites})
        firsts = Counter(c for s in sites if (c := norm_cwe(s.cwe[0] if s.cwe else None)))
        cwe = min(firsts, key=lambda c: (-firsts[c], cwe_order(c)), default="") or family_cwe(cls)
        manifest.units.append(InvestigationUnit(
            id=f"sweep-{slug}-{counts[slug]}",
            threat=f"No threat in the model claims these {len(sites)} {cls} site(s); "
                   "decide each one listed.",
            surface=f"{len(sites)} scanner site(s) across {len(files)} file(s)",
            actor="unspecified",
            asset="the data and functions behind the listed sites",
            impact="medium",
            likelihood="possible",
            file_ids=files,
            sinks=sites,
            **_file_joins(files, ctx, file_community, repo_root),
            cwes=[cwe] if cwe else [],
            categories=sorted({s.category for s in sites}, key=category_order),
            risk_rank=rank + _group_order(sites),
        ))
    added = sum(counts.values())
    left = sum(len(sites) for _, sites in groups[max_units:])
    console.write(f"    [s3] sweep: {added} unit(s) for {len(loose) - left} enriched site(s) "
                  "that no threat's class owns")
    if left:
        console.write(f"    [s3] coverage: {left} enriched site(s) beyond step3.sweep_max_units "
                      "in no unit — never reviewed")
        log.info("s3/decompose: enriched sites beyond the sweep cap are listed by no unit - "
                 "sites=%d max_units=%d", left, max_units)
    return added


def _group_order(sites: list[Sink]) -> int:
    """The most urgent site category in a group, by the categories table: 0 is first."""
    return min(category_order(s.category) for s in sites)


def _site_ledger(manifest: TaskManifest, ctx: ContextPackage) -> list[SiteDisposition]:
    """One entry per enriched site in scope: the unit that lists it, claim or sweep, else unclaimed."""
    scoped = set(ctx.all_files)
    owner: dict[tuple[str, str], InvestigationUnit] = {}
    for u in manifest.units:
        for s in u.sinks:
            owner.setdefault(owner_key(s), u)
    ledger: dict[tuple[str, str], SiteDisposition] = {}
    for s in ctx.unsafe_sinks:
        key = owner_key(s)
        if s.file not in scoped or key in ledger:
            continue
        unit = owner.get(key)
        ledger[key] = SiteDisposition(
            site_key=key[0], family=s.family, owner_unit_id=unit.id if unit else "",
            state="unclaimed" if unit is None else "claimed" if unit.threat_id else "swept")
    return list(ledger.values())


def _merge_duplicate_units(manifest: TaskManifest, ctx: ContextPackage) -> int:
    """Folds units of one weakness class that list an identical, non-empty site set into one, capped per unit."""
    file_community = _file_module_index(ctx)
    repo_root = Path(ctx.repo_root)
    by_sites: dict[tuple[str, frozenset[tuple[str, str]]], InvestigationUnit] = {}
    merged = 0
    kept: list[InvestigationUnit] = []
    for u in manifest.units:
        key = (unit_class(u), frozenset(map(owner_key, u.sinks))) if u.sinks and u.cwes else None
        if key is None:
            kept.append(u)
            continue
        prior = by_sites.get(key)
        # +1 counts prior itself, not just what it has already absorbed.
        if prior is None or len(prior.merged_threat_ids) + 1 >= _MAX_MERGED_PER_UNIT:
            by_sites[key] = u
            kept.append(u)
        else:
            prior.merged_threat_ids.append(u.threat_id)
            prior.merged_claims.append(f"{u.id}: {u.threat}")
            prior.cwes = list(dict.fromkeys(prior.cwes + u.cwes))
            # The folded threat's own files must stay in scope, or S4 never opens them.
            prior.files = list(dict.fromkeys(prior.files + u.files))
            for field, value in _file_joins(prior.files, ctx, file_community, repo_root).items():
                setattr(prior, field, value)
            merged += 1
    manifest.units[:] = kept
    return merged


def _file_joins(files: list[str], ctx: ContextPackage, file_community: dict[str, str],
                repo_root: Path) -> dict:
    """The unit fields derived from its file set: entry points, CVEs, communities and size."""
    fset = set(files)
    return {
        "entry_points": [e for e in ctx.entry_points if e.file in fset],
        "related_cves": [c.id for c in ctx.known_cves if set(c.affected_files) & fset],
        "communities": sorted({file_community.get(f, f"file:{f}") for f in files}),
        "size": _size_for(sum(_count_loc(repo_root / f) for f in files)),
    }


def _size_for(loc: int) -> UnitSize:
    if loc < _SMALL_UNIT_LOC_MAX:
        return UnitSize.SMALL
    if loc < _MEDIUM_UNIT_LOC_MAX:
        return UnitSize.MEDIUM
    return UnitSize.LARGE


def _coverage_report(manifest: TaskManifest, ctx: ContextPackage) -> list[str]:
    """Returns the files named by no unit, also printing that coverage gap to stderr."""
    covered: set[str] = set()
    for u in manifest.units:
        covered.update(u.files)
    unreachable = sorted(set(ctx.all_files) - covered)
    if unreachable:
        console.write(f"    [s3] coverage: {len(unreachable)}/{len(ctx.all_files)} "
                      "file(s) named by no unit — never reviewed")
    # No COUNTERS bump: metrics.build() reads manifest.unreachable_files, which survives --resume
    return unreachable


def _report_unit_loc(manifest: TaskManifest, repo_root: Path) -> None:
    locs = sorted(sum(_count_loc(repo_root / f) for f in u.files)
                  for u in manifest.units)
    if not locs:
        return
    n = len(locs)
    fmt = lambda x: f"{x / _LOC_KILO:.1f}k" if x >= _LOC_KILO else str(x)
    p90 = locs[min(n - 1, int(n * _P90_FRACTION))]
    console.write(f"    [s3] unit LOC: n={n} min={fmt(locs[0])} "
                  f"p50={fmt(locs[n // 2])} p90={fmt(p90)} max={fmt(locs[-1])}")


_LOC_CACHE: dict[str, int] = {}


def _count_loc(p: Path) -> int:
    """Returns the file's line count, memoised on its (always absolute) path string."""
    k = str(p)
    v = _LOC_CACHE.get(k)
    if v is not None:
        return v
    try:
        with p.open("r", encoding="utf-8", errors="replace") as fh:
            v = sum(1 for _ in fh)
    except OSError:
        v = 0
    _LOC_CACHE[k] = v
    return v
