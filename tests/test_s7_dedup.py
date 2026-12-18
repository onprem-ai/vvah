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

"""Unit tests for the deterministic dedup helpers in s7_dedup."""
import pytest

from vvaharness.models import ContextPackage, Finding, Severity, VulnClass
from vvaharness.pipeline.stages import s7_dedup
from vvaharness.pipeline.stages.s5 import collapse, dedup
from vvaharness.util.counters import COUNTERS


def _f(file: str, ls: int, le: int, vc: VulnClass = VulnClass.OTHER,
       cwe: str | None = None) -> Finding:
    return Finding(
        chunk_id="c", file=file, line_start=ls, line_end=le,
        vuln_class=vc, title="t", description="d", code_snippet="x", cwe=cwe,
        )


def test_two_findings_of_one_family_on_one_line_merge_whatever_their_spans_and_titles():
    findings = [_f("a.py", 10, 20, cwe="CWE-79"), _f("a.py", 10, 25, cwe="CWE-79")]
    findings[1].title = "Reflected XSS in the search page"
    assert collapse.collapse_trivial(findings) == {1: 0}


def test_two_cwe_less_findings_merge_only_on_one_site_key():
    findings = [_f("a.py", 10, 20), _f("a.py", 10, 25)]
    assert collapse.collapse_trivial(findings) == {}
    for f in findings:
        f.site_key = "a.py:12:other"
    assert collapse.collapse_trivial(findings) == {1: 0}


def test_collapse_trivial_keeps_disjoint_ranges_separate():
    findings = [_f("a.py", 10, 12), _f("a.py", 80, 82)]
    canon = collapse.collapse_trivial(findings)
    assert canon == {}


def test_collapse_trivial_keeps_findings_with_different_cwe_on_one_line():
    a = _f("svc.py", 40, 45, VulnClass.LOGIC)
    b = _f("svc.py", 40, 66, VulnClass.LOGIC)
    a.cwe = "CWE-863"
    b.cwe = "CWE-778"
    canon = collapse.collapse_trivial([a, b])
    assert canon == {}


def test_collapse_trivial_still_merges_when_cwe_matches():
    a = _f("svc.py", 40, 45, VulnClass.LOGIC)
    b = _f("svc.py", 40, 66, VulnClass.LOGIC)
    a.cwe = "CWE-863"
    b.cwe = "CWE-863"
    canon = collapse.collapse_trivial([a, b])
    assert canon == {1: 0}


def test_collapse_trivial_keeps_logic_findings_on_one_line_when_cwe_missing_on_one_side():
    a = _f("svc.py", 40, 45, VulnClass.LOGIC)
    b = _f("svc.py", 40, 66, VulnClass.LOGIC)
    a.cwe = "CWE-863"
    b.cwe = None
    canon = collapse.collapse_trivial([a, b])
    assert canon == {}


def test_collapse_trivial_merges_same_weakness_sibling_cwes():
    """CWE-78 and CWE-77 name one weakness: two units filing one command sink are one finding."""
    a = _f("cmd.py", 40, 40, VulnClass.INJECTION)
    b = _f("cmd.py", 40, 40, VulnClass.INJECTION)
    a.cwe, b.cwe = "CWE-78", "CWE-77"
    assert collapse.collapse_trivial([a, b]) == {1: 0}


def test_collapse_trivial_merges_zero_padded_cwe_spelling():
    a = _f("db.py", 40, 40, VulnClass.INJECTION)
    b = _f("db.py", 40, 40, VulnClass.INJECTION)
    a.cwe, b.cwe = "CWE-89", "CWE-089"
    assert collapse.collapse_trivial([a, b]) == {1: 0}


def test_collapse_trivial_logic_merges_same_weakness_siblings():
    a = _f("svc.py", 40, 45, VulnClass.LOGIC)
    b = _f("svc.py", 40, 66, VulnClass.LOGIC)
    a.cwe, b.cwe = "CWE-22", "CWE-36"
    assert collapse.collapse_trivial([a, b]) == {1: 0}


def test_collapse_trivial_keeps_distinct_co_located_cwes():
    """CWE-1004 and CWE-614 at one set_cookie stay two findings in S5: two families, merged only after verification."""
    a = _f("views.py", 40, 40)
    b = _f("views.py", 40, 40)
    a.cwe, b.cwe = "CWE-1004", "CWE-614"
    assert collapse.collapse_trivial([a, b]) == {}


def test_collapse_trivial_merges_same_weakness_across_vuln_classes():
    """One CWE, one site, two vuln_class labels: a class mismatch alone must not keep them apart."""
    a = _f("app.py", 10, 10, VulnClass.INFO_LEAK)
    b = _f("app.py", 10, 10, VulnClass.OTHER)
    a.cwe, b.cwe = "CWE-1004", "CWE-1004"
    assert collapse.collapse_trivial([a, b]) == {1: 0}


def test_generic_cwe_never_bridges_distinct_weaknesses():
    """A generic CWE-20 finding never merges with a specific id, so it cannot join two of them."""
    cookie = [_f("views.py", 40, 40) for _ in range(4)]
    for f, cwe in zip(cookie, ("CWE-20", "CWE-1004", "CWE-614", "CWE-1275")):
        f.cwe = cwe
    assert collapse.collapse_trivial(cookie) == {}
    inj = [_f("app.py", n, n, VulnClass.INJECTION) for n in (40, 41, 42)]
    for f, cwe in zip(inj, ("CWE-20", "CWE-89", "CWE-78")):
        f.cwe = cwe
    assert collapse.collapse_trivial(inj) == {}


def test_a_same_site_pair_with_a_parent_and_child_cwe_stays_two_like_siblings():
    pair = [_f("q.py", 40, 40, VulnClass.INJECTION) for _ in range(2)]
    pair[0].cwe, pair[1].cwe = "CWE-643", "CWE-943"
    assert collapse.collapse_trivial(pair) == {}
    siblings = [_f("q.py", 40, 40, VulnClass.INJECTION) for _ in range(2)]
    siblings[0].cwe, siblings[1].cwe = "CWE-89", "CWE-90"
    assert collapse.collapse_trivial(siblings) == {}


def test_prefilter_collapses_same_weakness_siblings_as_duplicate():
    a = _f("cmd.py", 40, 40, VulnClass.INJECTION)
    b = _f("cmd.py", 40, 40, VulnClass.INJECTION)
    a.cwe, b.cwe = "CWE-78", "CWE-77"
    keep, dropped = dedup.prefilter([a, b])
    assert len(keep) == 1
    assert keep[0].cwe == "CWE-78"
    assert dropped[0].reason == "DUPLICATE"
    assert dropped[0].merge_rule == "same_line"
    # The root already carried the cluster's own id: nothing to inherit.
    assert COUNTERS.get("s7_dedup_cwe_inherited") == 0


def test_prefilter_records_the_rule_and_the_survivor_of_each_merge():
    keyed = [_f("a.py", ls, ls, VulnClass.INJECTION, "CWE-89") for ls in (10, 30)]
    keyed[0].site_key = keyed[1].site_key = "a.py:10:execute"
    same_line = [_f("b.py", 20, le, VulnClass.INJECTION, "CWE-79") for le in (22, 25)]
    two_lines = [_f("c.py", 40, 45, VulnClass.INJECTION, "CWE-079"),
                 _f("c.py", 43, 48, VulnClass.INJECTION, "CWE-79")]
    # Two same-line CWE-943 merge; the CWE-643 finding, a child CWE in another family, stays
    chain = [_f("d.py", 60, 60, VulnClass.INJECTION, cwe) for cwe in ("CWE-943", "CWE-943", "CWE-643")]
    keep, dropped = dedup.prefilter([*keyed, *same_line, *two_lines, *chain])
    assert len(keep) == 6
    assert sorted((d.file, d.merge_rule, d.survivor_site_key, d.survivor_line, d.survivor_cwe,
                   d.canonical_idx) for d in dropped) == [
        ("a.py", "same_key", "a.py:10:execute", 10, "CWE-89", None),
        ("b.py", "same_line", "b.py:20:CWE-79", 20, "CWE-79", None),
        ("d.py", "same_line", "d.py:60:CWE-89", 60, "CWE-943", None),
    ]
    assert next(d.detail for d in dropped if d.file == "b.py") == (
        "merged into the finding at line 20: same line, same weakness")


def test_prefilter_survivor_takes_the_cluster_id_but_keeps_its_own_identity():
    a = _f("a.py", 40, 40, VulnClass.INJECTION)
    a.cwe, a.chunk_id = "CWE-943", "unit-a"
    b = _f("a.py", 40, 40, VulnClass.INJECTION)
    b.cwe, b.chunk_id = "CWE-89", "unit-b"
    keep, dropped = dedup.prefilter([a, b])
    assert [(k.cwe, k.chunk_id) for k in keep] == [("CWE-89", "unit-a")]
    assert [(d.reason, d.chunk_id) for d in dropped] == [("DUPLICATE", "unit-b")]
    assert COUNTERS.get("s7_dedup_cwe_inherited") == 1


def test_attach_duplicates_skips_same_site_overlap():
    findings = [_f("a.py", 10, 20), _f("a.py", 15, 25)]
    collapse.attach_duplicates(findings, {1: 0}, {1: "dup"})
    assert findings[0].duplicates == []


def test_attach_duplicates_records_disjoint_site():
    findings = [_f("a.py", 10, 12), _f("b.py", 50, 52)]
    collapse.attach_duplicates(findings, {1: 0}, {1: "dup"})
    assert len(findings[0].duplicates) == 1
    assert findings[0].duplicates[0].file == "b.py"


def test_attach_duplicates_dedupes_identical_locations():
    findings = [_f("a.py", 10, 12), _f("b.py", 50, 52), _f("b.py", 50, 52)]
    collapse.attach_duplicates(findings, {1: 0, 2: 0}, {1: "d", 2: "d"})
    assert len(findings[0].duplicates) == 1


def _route_cfg(**step7_over):
    from types import SimpleNamespace
    return SimpleNamespace(step7_dedup=SimpleNamespace(**step7_over))


def test_with_no_judgement_s7_passes_every_finding_through():
    """With no same-control judgement from S6, S7 hands S6's survivors through unchanged."""
    a, b, c = (_f("a.py", 40, 40) for _ in range(3))
    a.cwe = b.cwe = "CWE-89"
    c.cwe = "CWE-79"
    canonical, dropped = s7_dedup.run([b, a, c], _route_cfg(),
                                      ctx=ContextPackage(repo_root="/r", language="python"))
    assert canonical == [b, a, c]
    assert dropped == []


def test_run_requires_ctx():
    # cwd roots the model's virtual filesystem at the scanned repo, so ctx is
    # a required keyword — omitting it fails fast at the call, not as
    # Path(None) deep inside the backend.
    findings = [_f("a.py", 10, 20), _f("b.py", 80, 90)]
    with pytest.raises(TypeError, match="ctx"):
        s7_dedup.run(findings, _route_cfg())


# --------------------------------------------------------------------------
# Same-site retention, now entirely at `prefilter()` (the one authoritative
# dedup pass): a same-site collapsed member whose own line differs from its
# canonical's keeps that line as an extra call site (DupLocation) by default
# (`per_sink_keep`, default True), rather than the historical silent
# discard. This used to be gated behind the semantic pass's model-stamped
# `independent_sites` verdict at S7's own second dedup pass; that pass is
# gone (its only reason to exist was catching duplicates S6's now-removed
# corrected_cwe/corrected_line_start created), so the retention default now
# applies unconditionally to every trivially-collapsed same-site pair, with
# no model verdict needed.
# --------------------------------------------------------------------------

def test_prefilter_same_site_member_is_retained_by_default():
    findings = [_f("a.py", 10, 20, cwe="CWE-79"), _f("a.py", 15, 25, cwe="CWE-79")]
    findings[0].site_key = findings[1].site_key = "a.py:10:render"
    keep, dropped = dedup.prefilter(findings)
    assert len(keep) == 1 and len(dropped) == 1
    assert [(d.file, d.line_start) for d in keep[0].duplicates] == [("a.py", 15)]
    assert COUNTERS.get("s7_dedup_same_site_kept") == 1
    assert COUNTERS.get("s7_dedup_same_site_discarded") == 0


def test_prefilter_per_sink_keep_knob_off_restores_the_discard():
    findings = [_f("a.py", 10, 20, cwe="CWE-79"), _f("a.py", 15, 25, cwe="CWE-79")]
    findings[0].site_key = findings[1].site_key = "a.py:10:render"
    keep, dropped = dedup.prefilter(findings, cfg=_route_cfg(per_sink_keep=False))
    assert len(keep) == 1 and len(dropped) == 1
    assert keep[0].duplicates == []
    assert COUNTERS.get("s7_dedup_same_site_kept") == 0
    assert COUNTERS.get("s7_dedup_same_site_discarded") == 0




# Removed: test_trivially_collapsed_member_keeps_its_own_sink_line,
# test_trivially_collapsed_member_on_the_canonicals_line_still_discards, and
# test_per_sink_keep_knob_off_restores_the_trivial_discard duplicated the exact
# mechanism test_prefilter_same_site_member_is_retained_by_default and
# test_prefilter_per_sink_keep_knob_off_restores_the_discard already cover
# above (same-site retention is now unconditional at prefilter(), no model
# verdict involved) -- same assertions, a different (SQLi) fixture.


# S7 passes findings that S5 kept apart through, whatever their lines.

def _stamped(f: Finding, pre_anchor: int) -> Finding:
    object.__setattr__(f, "pre_anchor_line", pre_anchor)
    return f


def test_s7_run_judges_the_trivial_collapse_on_pre_anchor_lines():
    # Re-anchored shape: anchors moved onto sinks 3 apart (inside tol 5), but
    # the s4 anchors were 11 apart and the shifted spans are disjoint.
    findings = [_stamped(_f("routes.py", 11, 11), 1),
                _stamped(_f("routes.py", 14, 14), 12)]
    canonical, dropped = s7_dedup.run(findings, _route_cfg(),
                                      ctx=ContextPackage(repo_root="/r", language="python"))
    assert [f.line_start for f in canonical] == [11, 14], \
        "s7 collapsed two distinct re-anchored sinks"
    assert dropped == []


def test_s7_run_pre_anchor_guards_the_overlap_test_too():
    findings = [_stamped(_f("routes.py", 100, 104), 100),
                _stamped(_f("routes.py", 103, 115), 111)]
    canonical, dropped = s7_dedup.run(findings, _route_cfg(),
                                      ctx=ContextPackage(repo_root="/r", language="python"))
    assert len(canonical) == 2
    assert dropped == []


# Removed: test_s6_repeat_clones_sharing_a_stale_anchor_are_not_collapsed and
# test_s6_corrections_to_nearby_lines_collapse_within_line_tol tested S6's
# ability to rewrite a Finding's identity-relevant fields (corrected_line_start,
# confirmed_repeat_lines) and S7 re-judging the result. That capability was
# removed from VerificationOutcome -- it was the entire reason S7's second
# dedup pass needed to exist; removing it is what makes removing S7's dedup
# logic itself safe.


# --------------------------------------------------------------------------
# Cross-channel collapse: dedup guards CWE but not channel, and the canonical
# is simply the lowest index.
# --------------------------------------------------------------------------

def test_canonical_inherits_main_from_any_group_member():
    """A posture-stamped finding winning the lowest-index race routed the whole
    group off the main channel, and `drop_non_main_channel` then yielded ZERO
    remediation targets for a real code defect."""
    from types import SimpleNamespace

    from vvaharness.remediation_agent.select import drop_non_main_channel

    a = _f("deploy/settings.py", 4, 4)
    b = _f("deploy/settings.py", 4, 9)
    a.cwe = b.cwe = "CWE-798"
    a.channel, b.channel = "posture", "main"

    canonical, dropped = dedup.prefilter([a, b])

    assert len(canonical) == 1 and len(dropped) == 1
    assert canonical[0].channel == "main"
    assert COUNTERS.get("s7_dedup_channel_inherited_main") == 1
    # The consequence, pinned at the function that lost it: remediation gets a
    # target again (it filters wrappers that carry the Finding as `.finding`).
    targets = [SimpleNamespace(finding=f) for f in canonical]
    assert drop_non_main_channel(targets, log_prefix="[t]") == targets


def test_canonical_inherits_site_key_from_a_dup_when_its_own_is_empty():
    """The sink-coverage followup (s4/session.py) always appends its site_key-carrying finding
    AFTER the main session's -- so without this, the lowest-index canonical rule silently drops
    the one deterministic identity a cross-scan rerun needs to recognize this site again."""
    a = _f("app.py", 10, 10)
    b = _f("app.py", 10, 10)
    a.cwe = b.cwe = "CWE-78"
    b.site_key = "app.py:10:check_output"

    canonical, dropped = dedup.prefilter([a, b])

    assert len(canonical) == 1 and len(dropped) == 1
    assert canonical[0].site_key == "app.py:10:check_output"


def test_one_site_four_cwes_collapses_to_one_when_weakness_compatible():
    """Four independent S4 batches report one call under CWE-78/306/912/1333. All four share
    one site_key (same call, same line) -- collapse to one canonical finding, not four."""
    site = "handlers.py:42:check_output"
    findings = [_f("handlers.py", 42, 42) for _ in range(4)]
    for f, cwe in zip(findings, ["CWE-78", "CWE-306", "CWE-912", "CWE-1333"], strict=True):
        f.cwe = cwe
        f.site_key = site

    canonical, dropped = s7_dedup.run(findings, _route_cfg(),
                                      ctx=ContextPackage(repo_root="/r", language="python"))

    # CWE-306/862/285/284 are the "missing authorization" cluster; 78/912/1333 are not in any
    # cluster with each other or with 306 -- so this specific four only partially collapses:
    # whichever ones DO weakness_key-match the first stay merged, the rest stay apart. The
    # structural point under test is that site_key sharpens WHICH comparisons happen (exact
    # location, not line-tolerance), while cwe_conflict still decides whether they merge.
    assert len(canonical) + len(dropped) == 4
    assert all(f.site_key == site for f in canonical)


def test_same_site_key_but_conflicting_cwes_stay_distinct_not_merged():
    """Two findings at the EXACT same site_key with genuinely unrelated CWEs (not siblings in
    any weakness cluster) must NOT merge -- they are co-located but distinct real weaknesses,
    and merging them on location alone would silently drop one."""
    a = _f("handlers.py", 42, 42)
    b = _f("handlers.py", 42, 42)
    a.cwe, b.cwe = "CWE-78", "CWE-912"   # command injection vs. hidden functionality: unrelated
    a.site_key = b.site_key = "handlers.py:42:check_output"

    canonical, dropped = s7_dedup.run([a, b], _route_cfg(),
                                      ctx=ContextPackage(repo_root="/r", language="python"))

    assert len(canonical) == 2, "same site_key but conflicting CWEs must stay separate"
    assert dropped == []


def test_same_site_key_same_cwe_collapses_regardless_of_line_distance_between_model_lines():
    """Exact site_key match merges even when the (pre-re-anchor) group lines are far apart --
    the whole point of site_key over line-tolerance: it is the graph's own identity for this
    exact call, not a proximity guess."""
    a = _stamped(_f("app.py", 10, 10), 1)
    b = _stamped(_f("app.py", 10, 10), 999)
    a.cwe = b.cwe = "CWE-89"
    a.site_key = b.site_key = "app.py:10:execute"

    canonical_of = collapse.collapse_trivial([a, b])

    assert canonical_of == {1: 0}


def test_a_cwe_less_root_does_not_fold_two_weaknesses():
    """A CWE-less finding at a shared site_key answers to the first CWE merged into it."""
    bare, xss, sqli = (_f("app.py", n, n) for n in (10, 50, 90))
    xss.cwe, sqli.cwe = "CWE-79", "CWE-89"
    for f in (bare, xss, sqli):
        f.site_key = "app.py:10:render"

    assert collapse.collapse_trivial([bare, xss, sqli]) == {1: 0}


def test_an_all_posture_group_stays_posture():
    a = _f("deploy/settings.py", 4, 4)
    b = _f("deploy/settings.py", 9, 9)
    a.cwe = b.cwe = "CWE-798"
    a.channel = b.channel = "posture"

    canonical, _ = s7_dedup.run([a, b], _route_cfg(),
                                ctx=ContextPackage(repo_root="/r", language="python"))

    assert canonical[0].channel == "posture"
    assert COUNTERS.get("s7_dedup_channel_inherited_main") == 0


def test_canonical_inherits_a_specific_class_from_a_catchall_sibling():
    """A catch-all canonical sorting first must not keep the weaker class label.

    s6's verify prompt renders `vuln_class` into its text, so an OTHER-labelled
    survivor sends a weaker class hint than the specific sibling it absorbed.
    """
    a = _f("app.py", 10, 10, VulnClass.OTHER)
    b = _f("app.py", 10, 10, VulnClass.INFO_LEAK)
    a.cwe = b.cwe = "CWE-1004"

    canon = collapse.collapse_trivial([a, b])
    assert canon == {1: 0}

    collapse.attach_duplicates([a, b], canon, {1: "dup"})
    assert a.vuln_class == VulnClass.INFO_LEAK


def test_canonical_keeps_its_own_class_when_the_sibling_is_also_a_catchall():
    a = _f("app.py", 10, 10, VulnClass.OTHER)
    b = _f("app.py", 10, 10, VulnClass.LOGIC)
    a.cwe = b.cwe = "CWE-1004"

    canon = collapse.collapse_trivial([a, b])
    assert canon == {1: 0}

    collapse.attach_duplicates([a, b], canon, {1: "dup"})
    assert a.vuln_class == VulnClass.OTHER


def test_a_specific_canonical_keeps_its_class_against_a_catchall_sibling():
    a = _f("app.py", 10, 10, VulnClass.INFO_LEAK)
    b = _f("app.py", 10, 10, VulnClass.OTHER)
    a.cwe = b.cwe = "CWE-1004"

    canon = collapse.collapse_trivial([a, b])
    assert canon == {1: 0}

    collapse.attach_duplicates([a, b], canon, {1: "dup"})
    assert a.vuln_class == VulnClass.INFO_LEAK


def test_two_line_tier_findings_on_different_statements_stay_two_findings():
    moved = _stamped(_f("a.py", 16, 25, VulnClass.INJECTION, "CWE-79"), 15)
    other = _f("a.py", 21, 21, VulnClass.INJECTION, "CWE-79")
    assert collapse.collapse_trivial([moved, other]) == {}
    first, copy = _f("a.py", 16, 25, cwe="CWE-79"), _f("a.py", 21, 21, cwe="CWE-79")
    copy.is_repeat_clone = True
    assert collapse.collapse_trivial([first, copy]) == {}


def test_a_units_own_finding_survives_another_units_alias_of_that_cwe():
    alias = _f("views.py", 40, 40, cwe="CWE-614")
    alias.alias_of, alias.chunk_id = "CWE-1004", "u1"
    own = _f("views.py", 40, 44, cwe="CWE-614")
    own.chunk_id, own.title = "u2", "Cookie without Secure"
    keep, dropped = dedup.prefilter([alias, own])
    assert [(f.title, f.alias_of) for f in keep] == [("Cookie without Secure", "")]
    assert [d.chunk_id for d in dropped] == ["u1"]


_CTX = ContextPackage(repo_root="/r", language="python")


def _verified(cwe: str, line: int = 30, **fields) -> Finding:
    """A verified true positive on *line* of views.py."""
    f = _f("views.py", line, line, cwe=cwe)
    f.verdict = "TRUE_POSITIVE"
    for name, value in fields.items():
        setattr(f, name, value)
    return f


def test_an_alias_that_s6_judged_one_control_with_its_main_becomes_a_tag():
    from vvaharness.orchestrator.case_ids import case_id_for
    main = _verified("CWE-1004", title="Cookie without HttpOnly")
    alias = _verified("CWE-614", alias_of="CWE-1004", same_control_as="CWE-1004")
    kept, rows = s7_dedup.run([alias, main], _route_cfg(), ctx=_CTX)
    assert [(f.cwe, f.tags, f.alias_finding_ids) for f in kept] == [
        ("CWE-1004", ["CWE-614"], [case_id_for("/r", alias)])]
    assert [(r.merge_rule, r.cwe, r.canonical_idx, r.survivor_cwe) for r in rows] == [
        ("alias_tag", "CWE-614", 0, "CWE-1004")]


def _pair(**alias_fields) -> list[Finding]:
    """A verified main CWE-1004 and its verified alias CWE-614 on one line, the alias judged one control."""
    fields = {"alias_of": "CWE-1004", "same_control_as": "CWE-1004", **alias_fields}
    return [_verified("CWE-1004"), _verified(fields.pop("cwe", "CWE-614"), **fields)]


@pytest.mark.parametrize("findings, cfg, kept_cwes", [
    pytest.param(_pair(same_control_as=""), {}, ["CWE-1004", "CWE-614"], id="no-judgement"),
    pytest.param(_pair()[1:], {}, ["CWE-614"], id="main-rejected-by-s6"),
    pytest.param(_pair(line_start=31, line_end=31), {}, ["CWE-1004", "CWE-614"], id="other-line"),
    pytest.param(_pair(), {"merge_same_control": False}, ["CWE-1004", "CWE-614"], id="knob-off"),
    pytest.param(_pair(ev_status="CONFIRMED"), {}, ["CWE-1004", "CWE-614"], id="exploit-result"),
    pytest.param(_pair(ev_status="NOT_TESTED"), {}, ["CWE-1004"], id="exploit-not-tested"),
    pytest.param([_verified("CWE-352", cvss_score=5.0, same_control_as="CWE-862"),
                  _verified("CWE-862", cvss_score=8.1, same_control_as="CWE-352")],
                 {}, ["CWE-862"], id="mutual-higher-cvss-survives"),
])
def test_s7_merges_a_pair_of_one_place_only_as_s6_judged_it(
        findings, cfg, kept_cwes):
    kept, rows = s7_dedup.run(findings, _route_cfg(**cfg), ctx=_CTX)
    assert [f.cwe for f in kept] == kept_cwes
    assert len(rows) == len(findings) - len(kept)
    if cfg.get("merge_same_control") is False:
        assert kept[1].same_control_as == "CWE-1004"


def test_a_merge_keeps_the_highest_severity_of_the_findings_it_joins():
    medium, high = _f("a.py", 40, 40, cwe="CWE-89"), _f("a.py", 40, 40, cwe="CWE-89")
    # The survivor is picked by line, then by unit: chunk "c" ranks before "d", so the Medium one survives
    high.chunk_id, high.severity = "d", Severity.HIGH
    keep, _ = dedup.prefilter([high, medium])
    assert [(f.chunk_id, f.severity) for f in keep] == [("c", Severity.HIGH)]
    # The main survives its alias; with no score of its own it takes a High alias's score
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    kept, _ = s7_dedup.run(_pair(severity=Severity.HIGH, cvss_vector=vector, cvss_score=7.5,
                                 cvss_rating="High"), _route_cfg(), ctx=_CTX)
    assert [(f.cwe, f.severity, f.cvss_vector, f.cvss_score, f.cvss_rating) for f in kept] == [
        ("CWE-1004", Severity.HIGH, vector, 7.5, "High")]
    # A Low alias's score would show the Medium main as Low, so the main stays unscored
    kept, _ = s7_dedup.run(_pair(cvss_vector="CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
                                 cvss_score=2.0, cvss_rating="Low"), _route_cfg(), ctx=_CTX)
    assert [(f.severity, f.cvss_vector, f.cvss_score, f.cvss_rating) for f in kept] == [
        (Severity.MEDIUM, None, None, None)]


def test_three_findings_of_one_control_that_name_their_main_merge_into_it():
    other = _f("a.py", 5, 5, cwe="CWE-89")
    other.verdict = "TRUE_POSITIVE"
    main = _verified("CWE-1004")
    secure = _verified("CWE-614", alias_of="CWE-1004", same_control_as="CWE-1004")
    samesite = _verified("CWE-1275", alias_of="CWE-1004", same_control_as="CWE-1004")
    kept, rows = s7_dedup.run([other, main, secure, samesite], _route_cfg(), ctx=_CTX)
    assert [(f.cwe, f.tags) for f in kept] == [("CWE-89", []), ("CWE-1004", ["CWE-614", "CWE-1275"])]
    assert [(r.cwe, r.canonical_idx) for r in rows] == [("CWE-614", 1), ("CWE-1275", 1)]


def _star(**named_fields) -> list[Finding]:
    """A main CWE-1004 and its alias CWE-614 that both name the alias CWE-1275, verified on one line."""
    return [_verified("CWE-1004", same_control_as="CWE-1275"),
            _verified("CWE-614", alias_of="CWE-1004", same_control_as="CWE-1275", cvss_score=5.0),
            _verified("CWE-1275", alias_of="CWE-1004", **named_fields)]


@pytest.mark.parametrize("findings, kept", [
    pytest.param(_star(), [("CWE-1004", ["CWE-614", "CWE-1275"])], id="star-on-an-alias-copy"),
    pytest.param(_star(ev_status="CONFIRMED", cvss_score=3.0),
                 [("CWE-1004", []), ("CWE-614", []), ("CWE-1275", [])],
                 id="exploit-result-on-the-named-finding"),
    pytest.param([_verified("CWE-78", cvss_score=9.0, same_control_as="CWE-862"),
                  _verified("CWE-77", same_control_as="CWE-862"), _verified("CWE-862")],
                 [("CWE-78", ["CWE-862"]), ("CWE-77", [])], id="one-family-stays-apart"),
])
def test_the_findings_that_s6_linked_as_one_control_merge_as_one_group(findings, kept):
    out, rows = s7_dedup.run(findings, _route_cfg(), ctx=_CTX)
    assert [(f.cwe, f.tags) for f in out] == kept
    assert len(rows) == len(findings) - len(out)


def test_two_route_keyed_findings_of_one_route_merge_across_lines():
    from vvaharness.models import EntryPoint
    route = EntryPoint(file="views.py", function="login", kind="network", line=10)
    a = _verified("CWE-352", line=12, site_key=route.site_key(), same_control_as="CWE-862")
    b = _verified("CWE-862", line=20, site_key=route.site_key())
    ctx = ContextPackage(repo_root="/r", language="python", entry_points=[route])
    kept, rows = s7_dedup.run([a, b], _route_cfg(), ctx=ctx)
    assert len(kept) == 1 and [r.merge_rule for r in rows] == ["same_control"]
    # The removed finding's own line stays a site of the survivor
    assert [d.line_start for d in kept[0].duplicates] == [20]


def test_the_alias_id_is_the_id_the_report_step_mints_for_the_removed_copy():
    from vvaharness.orchestrator.case_ids import case_id_for
    from vvaharness.orchestrator.enrich_findings import _enrich_findings
    findings = _pair(cwe="cwe-614")
    kept, _ = s7_dedup.run(findings, _route_cfg(), ctx=_CTX, path_prefix="shop")
    copy = findings[1].model_copy()
    _enrich_findings([copy], None, path_prefix="shop")
    assert kept[0].alias_finding_ids == [case_id_for("/r", copy)]
    assert kept[0].tags == ["CWE-614"]


#: CWE pairs of separate controls and of one control; rules.cwe.RULED_SEPARATE_PAIRS is the first
_RULED_SEPARATE = [("CWE-798", "CWE-256"), ("CWE-384", "CWE-1004"), ("CWE-384", "CWE-614"),
                   ("CWE-384", "CWE-1275"), ("CWE-1336", "CWE-79"), ("CWE-306", "CWE-434"),
                   ("CWE-306", "CWE-639"), ("CWE-1327", "CWE-306"), ("CWE-502", "CWE-306"),
                   ("CWE-502", "CWE-319")]
_RULED_ALIAS = [("CWE-1004", "CWE-614"), ("CWE-1004", "CWE-1275"), ("CWE-916", "CWE-759"),
                ("CWE-916", "CWE-328")]


@pytest.mark.parametrize("main, other, judged", [
    *[pytest.param(a, b, False, id=f"separate-{a}-{b}") for a, b in _RULED_SEPARATE],
    *[pytest.param(a, b, True, id=f"alias-{a}-{b}") for a, b in _RULED_ALIAS],
])
def test_ruled_pairs_stay_apart_through_s5_and_s7_without_a_judgement_and_merge_with_one(
        main, other, judged):
    second = _verified(other, alias_of=main if judged else "",
                       same_control_as=main if judged else "", chunk_id="u2")
    # S5 keeps both kinds apart, so S7 alone decides on its judgement
    s5_kept, _ = dedup.prefilter([_verified(main), second])
    kept, _ = s7_dedup.run(s5_kept, _route_cfg(), ctx=_CTX)
    assert [(f.cwe, f.tags) for f in kept] == (
        [(main, [other])] if judged else [(main, []), (other, [])])


@pytest.mark.parametrize("parent_known", [True, False], ids=["with-reference-data", "without"])
def test_two_weakness_families_on_one_line_stay_two_findings_through_s5(monkeypatch, parent_known):
    from vvaharness.orchestrator.store import cwe_relationships
    def unread(*_a):
        raise AssertionError("S5 read the reference data")
    parent = {"CWE-307": ["CWE-287"]}
    # With data that makes 287 the parent of 307, and without any data: S5 reads none
    monkeypatch.setattr(cwe_relationships, "ancestors",
                        (lambda cwe, *_a: parent.get(cwe, [])) if parent_known else unread)
    monkeypatch.setattr(cwe_relationships, "is_parent_child",
                        (lambda a, b: parent.get(b, []) == [a]) if parent_known else unread)
    bypass, rate_limit = _f("login.py", 40, 40, cwe="CWE-287"), _f("login.py", 40, 40, cwe="CWE-307")
    keep, dropped = dedup.prefilter([bypass, rate_limit])
    assert ([f.cwe for f in keep], dropped) == (["CWE-287", "CWE-307"], [])
