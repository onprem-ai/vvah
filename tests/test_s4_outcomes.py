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

"""Agentic S4's output contract: parsing every reply shape, and the reducer."""
from __future__ import annotations

import json

import pytest

from vvaharness.backends.llm.models import response_model_tool
from vvaharness.models.scan.surface import EntryPoint, Sink
from vvaharness.models.scan.work import InvestigationUnit, UnitSize
from vvaharness.pipeline.stages.s4.outcomes import (
    InvestigationOutcome,
    parse_outcome,
    reduce_outcomes,
)
from vvaharness.util.counters import COUNTERS


def _unit(uid: str, cwes: list[str] | None = None,
          sinks: list[Sink] | None = None,
          entry_points: list[EntryPoint] | None = None) -> InvestigationUnit:
    return InvestigationUnit(
        id=uid, threat="x", surface="s", actor="remote_unauth", asset="a",
        impact="high", likelihood="likely", size=UnitSize.SMALL,
        file_ids=["a.py"], cwes=cwes or [], sinks=sinks or [],
        entry_points=entry_points or [],
    )


def _valid_finding(**overrides) -> dict:
    base = {
        "cwe": "cwe-089", "file": "a.py", "line_start": 10, "vuln_class": "injection",
        "title": "SQLi", "severity": "high", "description": "d",
        "exploit_scenario": "e", "recommendation": "r",
    }
    base.update(overrides)
    return base


# Every path a fixture finding may name; reduce_outcomes resolves `file` against it.
_INV = {"a.py", "t1.py"}
def _reduce(units, raw_outcomes):
    return reduce_outcomes(units, raw_outcomes, repo_root="/repo", inventory=_INV,
                           sinks=[s for u in units for s in u.sinks])


def test_valid_outcome_two_findings_cwe_normalised():
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "found it",
        "findings": [_valid_finding(), _valid_finding(title="second")],
    })
    outcome = parse_outcome(raw)
    assert outcome is not None
    assert outcome.verdict == "confirmed"
    assert len(outcome.findings) == 2
    assert outcome.findings[0].cwe == "cwe-089"  # normalisation happens at the Finding boundary


def test_refuted_with_empty_findings_is_accepted():
    raw = json.dumps({"unit_id": "t1", "verdict": "refuted",
                       "rationale": "controls hold", "findings": []})
    outcome = parse_outcome(raw)
    assert outcome is not None
    assert outcome.verdict == "refuted"
    assert outcome.findings == []


def test_json_wrapped_in_prose_is_salvaged():
    payload = json.dumps({"unit_id": "t1", "verdict": "inconclusive",
                           "rationale": "could not reach it", "findings": []})
    raw = f"Here is my analysis:\n```json\n{payload}\n```\nDone."
    outcome = parse_outcome(raw)
    assert outcome is not None
    assert outcome.verdict == "inconclusive"


def test_unparseable_garbage_returns_none_without_raising():
    assert parse_outcome("not json at all, just prose") is None


def test_truncated_mid_json_returns_none_and_counts_truncated():
    before = COUNTERS.snapshot().get("s4_outcome_truncated", 0)
    assert parse_outcome('{"unit_id": "t1", "verdict": "confirmed"') is None
    after = COUNTERS.snapshot().get("s4_outcome_truncated", 0)
    assert after == before + 1


def test_malformed_but_balanced_json_counts_malformed_not_truncated():
    before = COUNTERS.snapshot().get("s4_outcome_malformed", 0)
    # Balanced braces, but missing every required field.
    assert parse_outcome('{"foo": "bar"}') is None
    after = COUNTERS.snapshot().get("s4_outcome_malformed", 0)
    assert after == before + 1


def test_reduce_outcomes_end_to_end():
    units = [_unit("t1", cwes=["CWE-79"]), _unit("t2"), _unit("t3")]
    raw_outcomes = {
        "t1": json.dumps({
            "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
            "findings": [_valid_finding(file="t1.py")],
        }),
        "t2": json.dumps({"unit_id": "t2", "verdict": "refuted",
                          "rationale": "clean", "findings": []}),
        # t3 never returns anything.
    }
    findings, by_unit = _reduce(units, raw_outcomes)
    assert by_unit == {"t1": "confirmed", "t2": "refuted", "t3": "uninvestigated"}
    assert len(findings) == 1
    assert findings[0].file == "t1.py"
    assert findings[0].chunk_id == "t1"


def test_site_key_stamped_when_finding_line_matches_a_known_sink():
    """A finding anchored at a grep-known sink's exact line carries that sink's site_key,
    regardless of what title/CWE the model chose -- the identity comes from the sink, not the model."""
    units = [_unit("t1", sinks=[Sink(file="t1.py", line=10, function="check_output")])]
    raw_outcomes = {"t1": json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(file="t1.py", line_start=10, title="Totally different wording")],
    })}
    findings, _ = _reduce(units, raw_outcomes)
    assert findings[0].site_key == "t1.py:10:check_output"


def test_the_sink_line_keys_a_finding_whose_span_starts_above_it():
    """A handler span opens at its decorator while `sink_line` names the call; the call's sink owns the key."""
    units = [_unit("t1", sinks=[Sink(file="t1.py", line=10, function="check_output")])]
    raw_outcomes = {"t1": json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(file="t1.py", line_start=8, sink_line=10)],
    })}
    findings, _ = _reduce(units, raw_outcomes)
    assert findings[0].site_key == "t1.py:10:check_output"


def test_site_key_falls_to_the_file_weakness_tier_when_no_sink_matches_the_line():
    """No sink at this exact line -- not identifier-less either: file+weakness-category
    is the next tier, still deterministic and independent of the model's own title."""
    units = [_unit("t1", sinks=[Sink(file="t1.py", line=999, function="check_output")])]
    raw_outcomes = {"t1": json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(file="t1.py", line_start=10)],
    })}
    findings, _ = _reduce(units, raw_outcomes)
    assert findings[0].site_key == "t1.py:10:CWE-89"


def test_route_tied_finding_resolves_site_key_from_a_known_entry_point():
    """A CSRF-style finding, with no sink of its own, anchors to the entry point it names --
    computed from the KNOWN entry point's own site_key(), never the model's free text."""
    ep = EntryPoint(file="a.py", function="submit_transfer", kind="network", line=5, end_line=20)
    units = [_unit("t1", entry_points=[ep])]
    raw_outcomes = {"t1": json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(cwe="CWE-352", entry_point_ref="a.py::submit_transfer")],
    })}
    findings, _ = _reduce(units, raw_outcomes)
    assert findings[0].site_key == ep.site_key() == "a.py:5:submit_transfer"


@pytest.mark.parametrize("cwe", ["CWE-306", "CWE-307", "CWE-620", "CWE-639"])
def test_a_missing_control_finding_keys_on_its_entry_point(cwe):
    ep = EntryPoint(file="a.py", function="submit_transfer", kind="network", line=5, end_line=20)
    units = [_unit("t1", entry_points=[ep])]
    raw_outcomes = {"t1": json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(cwe=cwe, entry_point_ref="a.py::submit_transfer")],
    })}
    findings, _ = _reduce(units, raw_outcomes)
    assert findings[0].site_key == ep.site_key()


def test_a_named_route_binds_only_a_finding_inside_its_handler():
    """The route goes to the one named entry point whose handler holds the finding; else the finding keeps its line."""
    invoice = EntryPoint(file="a.py", function="invoice", kind="network", line=120, end_line=126)
    views = [EntryPoint(file="a.py", function="get", kind="network", line=n, end_line=n + 10)
             for n in (20, 40)]
    refs = {108: "a.py::invoice", 122: "a.py::invoice", 45: "a.py::get"}
    raw_outcomes = {"t1": json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(cwe="CWE-306", line_start=n, entry_point_ref=ref,
                                    title=f"No login check {n}") for n, ref in refs.items()],
    })}
    COUNTERS.reset()
    findings, _ = _reduce([_unit("t1", entry_points=[invoice, *views])], raw_outcomes)
    assert {f.line_start: f.site_key for f in findings} == {
        108: "a.py:108:CWE-306", 122: invoice.site_key(), 45: views[1].site_key()}
    assert COUNTERS.get("s4_finding_entry_point_ref_elsewhere") == 1


def test_route_tied_finding_with_an_invented_entry_point_ref_is_counted_not_trusted():
    """An entry_point_ref that names something not in `unit.entry_points` is rejected, counted,
    and falls through to the file+weakness-category tier -- never accepted as free text."""
    units = [_unit("t1", entry_points=[EntryPoint(file="a.py", function="real_handler",
                                                  kind="network")])]
    raw_outcomes = {"t1": json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(cwe="CWE-352", entry_point_ref="a.py::made_up_handler")],
    })}
    COUNTERS.reset()
    findings, _ = _reduce(units, raw_outcomes)
    assert findings[0].site_key == "a.py:10:CWE-352"
    assert COUNTERS.get("s4_finding_entry_point_ref_invented") == 1


def test_dockerfile_style_findings_on_the_same_file_get_distinct_category_keys():
    """Two genuinely different weaknesses on the same file (no sink, no route) each get a
    stable key -- same category collapses, different categories stay distinct."""
    units = [_unit("t1")]
    raw_outcomes = {"t1": json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [
            _valid_finding(cwe="CWE-250", file="Dockerfile", vuln_class="other"),
            _valid_finding(cwe="CWE-1104", file="Dockerfile", vuln_class="other"),
        ],
    })}
    findings, _ = _reduce(units, raw_outcomes)
    keys = {f.site_key for f in findings}
    assert keys == {"Dockerfile:10:CWE-250", "Dockerfile:10:CWE-1104"}


def test_file_weakness_tier_keeps_different_lines_of_the_same_cwe_distinct():
    """Two distinct bugs of one CWE in one file, with no sink at either line, keep two keys: the line is part of the key, and only one line or one key merges two reports."""
    units = [_unit("t1", sinks=[Sink(file="a.py", line=999, function="check_output")])]
    raw_outcomes = {"t1": json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [
            _valid_finding(cwe="CWE-89", line_start=12, title="SQLi in search handler"),
            _valid_finding(cwe="CWE-89", line_start=140, title="SQLi in login handler"),
        ],
    })}
    findings, _ = _reduce(units, raw_outcomes)
    keys = {f.site_key for f in findings}
    assert keys == {"a.py:12:CWE-89", "a.py:140:CWE-89"}


def test_listed_sites_are_counted_by_how_the_session_answered_them():
    sites = [Sink(file="a.py", line=n, function="execute", cwe=["CWE-89"]) for n in (10, 20, 30)]
    units = [_unit("t1", sinks=sites)]
    raw = json.dumps({"unit_id": "t1", "verdict": "confirmed", "rationale": "r",
                      "findings": [_valid_finding(file="a.py", line_start=10)],
                      "cleared_sites": [{"site": "a.py:20", "reason": "constant"}]})
    names = ("s4_site_answered", "s4_site_cleared", "s4_site_unanswered")
    before = [COUNTERS.snapshot().get(n, 0) for n in names]

    _reduce(units, {"t1": raw})

    assert [COUNTERS.snapshot().get(n, 0) - b for n, b in zip(names, before, strict=True)] == [1, 1, 1]


def test_co_located_finding_keeps_the_scan_wide_sink_key():
    listed = Sink(file="a.py", line=10, function="execute", cwe=["CWE-89"], family="sql")
    elsewhere = Sink(file="a.py", line=20, function="system", cwe=["CWE-78"], family="command")
    units = [_unit("t1", sinks=[listed])]
    raw = json.dumps({"unit_id": "t1", "verdict": "confirmed", "rationale": "r",
                      "findings": [_valid_finding(cwe="CWE-78", file="a.py", line_start=20)]})

    findings, _ = reduce_outcomes(units, {"t1": raw}, repo_root="/repo", inventory=_INV,
                                  sinks=[listed, elsewhere])

    assert findings[0].site_key == elsewhere.site_key()


def test_category_tier_keeps_the_line_in_a_file_without_code_structure():
    """A line-less key merged different issues of one file; the content id links a moved key."""
    units = [_unit("t1")]
    raw_outcomes = {"t1": json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(cwe="CWE-250", file="Dockerfile", vuln_class="other",
                                    line_start=11)],
    })}
    findings, _ = _reduce(units, raw_outcomes)
    assert findings[0].site_key == "Dockerfile:11:CWE-250"


def test_unit_id_not_in_known_units_is_dropped_and_counted():
    units = [_unit("t1")]
    before = COUNTERS.snapshot().get("s4_unit_id_invented", 0)
    raw_outcomes = {"ghost-unit": json.dumps({
        "unit_id": "ghost-unit", "verdict": "confirmed", "rationale": "r", "findings": [],
    })}
    findings, by_unit = _reduce(units, raw_outcomes)
    after = COUNTERS.snapshot().get("s4_unit_id_invented", 0)
    assert after == before + 1
    assert by_unit == {"t1": "uninvestigated"}
    assert findings == []


def test_missing_outcome_bumps_s4_unit_no_outcome():
    units = [_unit("t1"), _unit("t2")]
    before = COUNTERS.snapshot().get("s4_unit_no_outcome", 0)
    findings, by_unit = _reduce(units, {})
    after = COUNTERS.snapshot().get("s4_unit_no_outcome", 0)
    assert after == before + 2
    assert by_unit == {"t1": "uninvestigated", "t2": "uninvestigated"}
    assert findings == []


def test_finding_cwe_backfilled_from_unit_when_model_normalises_to_nothing():
    units = [_unit("t1", cwes=["CWE-22"])]
    before = COUNTERS.snapshot().get("s4_finding_cwe_backfilled", 0)
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(cwe="not-a-real-cwe")],
    })
    findings, _ = _reduce(units, {"t1": raw})
    after = COUNTERS.snapshot().get("s4_finding_cwe_backfilled", 0)
    assert after == before + 1
    assert findings[0].cwe == "CWE-22"


def test_outcome_missing_required_field_fails_validation_not_a_crash():
    # `cwe` is required on InvestigatedFinding; an object missing it does not
    # parse as valid, but the caller never sees a raised exception.
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [{"file": "a.py", "line_start": 1, "vuln_class": "other",
                       "title": "t", "severity": "low", "description": "d",
                       "exploit_scenario": "e", "recommendation": "r"}],
    })
    assert parse_outcome(raw) is None


# ── sink_line: the LLM-side complement to s5's deterministic re-anchor ───────

def test_reply_without_sink_line_validates_unchanged():
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding()],
    })
    outcome = parse_outcome(raw)
    assert outcome is not None
    assert outcome.findings[0].sink_line == 0


def test_sink_line_maps_to_sink_ref_as_genuine_evidence():
    units = [_unit("t1")]
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(line_start=10, line_end=30, sink_line=25)],
    })
    findings, _ = _reduce(units, {"t1": raw})
    assert findings[0].sink_ref == "a.py:25"
    # Genuine s4 evidence, never marked as an s5 backfill.
    assert findings[0].backfilled_refs == []


def test_sink_line_zero_leaves_sink_ref_empty_for_the_s5_backstop():
    units = [_unit("t1")]
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(sink_line=0)],
    })
    findings, _ = _reduce(units, {"t1": raw})
    assert findings[0].sink_ref is None


def test_repeat_line_clones_never_inherit_the_primary_sink_line():
    units = [_unit("t1")]
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(line_start=10, line_end=20, sink_line=15,
                                    repeat_lines=[40, 70])],
    })
    findings, _ = _reduce(units, {"t1": raw})
    by_anchor = {f.line_start: f for f in findings}
    assert by_anchor[10].sink_ref == "a.py:15"
    # A clone carrying the primary's statement line would mis-point its
    # evidence at a different site; clones start empty and s5 re-derives.
    assert by_anchor[40].sink_ref is None
    assert by_anchor[70].sink_ref is None


def test_each_repeat_site_copy_keeps_its_own_line_span_and_key():
    """Only the first site holds the route key that the model named; a copy on another route's line takes that route's key."""
    named = EntryPoint(file="a.py", function="submit_transfer", kind="network", line=10,
                       end_line=20)
    other = EntryPoint(file="a.py", function="delete_account", kind="network", line=40)
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(cwe="CWE-352", entry_point_ref="a.py::submit_transfer",
                                    line_start=10, line_end=20, repeat_lines=[70, 40])],
    })
    findings, _ = _reduce([_unit("t1", entry_points=[named, other])], {"t1": raw})
    by_line = {f.line_start: f for f in findings}
    assert sorted(by_line) == [10, 40, 70]
    assert (by_line[10].site_key, by_line[40].site_key) == (named.site_key(), other.site_key())
    assert by_line[70].site_key not in {named.site_key(), other.site_key()}
    first, copies = by_line[10], [by_line[40], by_line[70]]
    assert (first.line_end, first.repeat_site_lines, first.is_repeat_clone) == (20, [40, 70], False)
    assert all((c.line_end, c.repeat_site_lines, c.is_repeat_clone) == (c.line_start, [], True)
               for c in copies)


def test_co_located_extra_cwe_shares_the_same_statement_evidence():
    units = [_unit("t1")]
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(cwe="CWE-1004", also_cwes=["CWE-614"],
                                    line_start=10, sink_line=12)],
    })
    findings, _ = _reduce(units, {"t1": raw})
    assert {f.cwe for f in findings} == {"CWE-1004", "CWE-614"}
    # Same location, same cookie-set statement: both carry the evidence.
    assert all(f.sink_ref == "a.py:12" for f in findings)


# ── sink_line coercion: one malformed integer must not cost a unit's work ────

def test_malformed_sink_line_never_discards_the_units_findings():
    """A bad `sink_line` used to reject the whole outcome, so `parse_outcome`
    returned None, the unit verdict became "failed" and EVERY finding the model
    reported for it was dropped. `null` is the likeliest emission for "no sink"
    even though the prompt asks for 0."""
    units = [_unit("t1")]
    for bad in (None, "n/a", 55.5, [], ""):
        raw = json.dumps({
            "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
            "findings": [_valid_finding(title="kept", sink_line=bad),
                         _valid_finding(title="also kept", line_start=40)],
        })
        outcome = parse_outcome(raw)
        assert outcome is not None, f"{bad!r} rejected the whole outcome"
        findings, by_unit = _reduce(units, {"t1": raw})
        assert by_unit["t1"] == "confirmed"
        assert {f.title for f in findings} == {"kept", "also kept"}


def test_non_int_sink_line_folds_to_no_statement_not_a_bad_ref():
    units = [_unit("t1")]
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(line_start=10, sink_line=None)],
    })
    findings, _ = _reduce(units, {"t1": raw})
    # Folded to 0 → "no single statement", which leaves the s5 backstop to work.
    assert findings[0].sink_ref is None


def test_json_infinity_or_nan_in_a_line_field_never_kills_the_unit():
    """`Infinity` parses to float('inf'), and the old hand-rolled coercion's
    `int(float(v))` raised OverflowError THROUGH the validator — an exception
    pydantic does not convert, so it escaped `parse_outcome` entirely and cost
    the whole co-batched unit's findings, not just one field."""
    units = [_unit("t1")]
    for field in ("sink_line", "line_end"):
        for bad in (float("inf"), float("-inf"), float("nan")):
            raw = json.dumps({
                "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
                "findings": [_valid_finding(title="kept", **{field: bad}),
                             _valid_finding(title="also kept", line_start=40)],
            })
            outcome = parse_outcome(raw)
            assert outcome is not None, f"{field}={bad!r} rejected the outcome"
            findings, by_unit = _reduce(units, {"t1": raw})
            assert by_unit["t1"] == "confirmed"
            assert {f.title for f in findings} == {"kept", "also kept"}


def test_line_field_family_folds_the_same_shapes_the_same_way():
    # One `_coerce_int(v, 0)` family: null and bool fold to the fail-safe 0,
    # an int-in-a-string is read as the integer it spells.
    cases = [
        ("sink_line", None, 0), ("sink_line", "12", 12), ("sink_line", True, 0),
        ("line_end", None, 0), ("line_end", "12", 12), ("line_end", False, 0),
    ]
    for field, bad, want in cases:
        raw = json.dumps({
            "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
            "findings": [_valid_finding(line_start=10, **{field: bad})],
        })
        outcome = parse_outcome(raw)
        assert outcome is not None, f"{field}={bad!r} rejected the outcome"
        assert getattr(outcome.findings[0], field) == want, (field, bad)


def test_string_sink_line_still_becomes_genuine_sink_ref_evidence():
    units = [_unit("t1")]
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(line_start=10, sink_line="12")],
    })
    findings, _ = _reduce(units, {"t1": raw})
    assert findings[0].sink_ref == "a.py:12"


def test_malformed_repeat_lines_cost_the_site_never_the_unit():
    units = [_unit("t1")]
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(
            line_start=10,
            repeat_lines=[40, float("inf"), None, "70", True, float("nan")])],
    })
    findings, by_unit = _reduce(units, {"t1": raw})
    assert by_unit["t1"] == "confirmed"
    # inf/nan/null/bool fold to 0 and fan_out skips them; "70" is a real site.
    assert sorted(f.line_start for f in findings) == [10, 40, 70]


# ── CWE fan-out sibling gate (rules.families.same_weakness) ─────────────

def test_same_family_also_cwe_is_dropped_and_counted():
    """CWE-943 is a same-family sibling of the primary CWE-89 (SQL injection):
    it must collapse into the primary rather than ship as its own finding."""
    units = [_unit("t1")]
    before = COUNTERS.snapshot().get("s4_finding_extra_cwe_collapsed", 0)
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(cwe="CWE-89", also_cwes=["CWE-943"])],
    })
    findings, _ = _reduce(units, {"t1": raw})
    after = COUNTERS.snapshot().get("s4_finding_extra_cwe_collapsed", 0)
    assert after == before + 1
    assert {f.cwe for f in findings} == {"CWE-89"}


def test_genuinely_distinct_also_cwe_survives():
    """CWE-1004 (cookie set without HttpOnly) and CWE-614 (without Secure) are
    different weakness families at the same location: both must ship."""
    units = [_unit("t1")]
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(cwe="CWE-1004", also_cwes=["CWE-614"])],
    })
    findings, _ = _reduce(units, {"t1": raw})
    assert {f.cwe for f in findings} == {"CWE-1004", "CWE-614"}


def test_max_extra_cwes_cap_is_enforced():
    """Three genuinely distinct also_cwes, default cap of 2: only the primary
    plus the first 2 survivors are emitted."""
    units = [_unit("t1")]
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(
            cwe="CWE-200", also_cwes=["CWE-611", "CWE-601", "CWE-798"])],
    })
    findings, _ = _reduce(units, {"t1": raw})
    assert {f.cwe for f in findings} == {"CWE-200", "CWE-611", "CWE-601"}


def test_max_extra_cwes_cap_counts_the_cut_extras():
    """Three genuinely distinct also_cwes, default cap of 2: the one cut CWE is counted."""
    units = [_unit("t1")]
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(
            cwe="CWE-200", also_cwes=["CWE-611", "CWE-601", "CWE-798"])],
    })
    _reduce(units, {"t1": raw})
    assert COUNTERS.snapshot().get("s4_finding_extra_cwes_capped", 0) == 1


def test_generic_parent_also_cwe_dropped_regardless_of_primary():
    """CWE-20 (Improper Input Validation) is a generic parent: paired with any
    specific primary it is redundant and must collapse, same as CWE-74."""
    units = [_unit("t1")]
    for generic in ("CWE-20", "CWE-74"):
        before = COUNTERS.snapshot().get("s4_finding_extra_cwe_collapsed", 0)
        raw = json.dumps({
            "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
            "findings": [_valid_finding(cwe="CWE-89", also_cwes=[generic])],
        })
        findings, _ = _reduce(units, {"t1": raw})
        after = COUNTERS.snapshot().get("s4_finding_extra_cwe_collapsed", 0)
        assert after == before + 1, generic
        assert {f.cwe for f in findings} == {"CWE-89"}, generic


def test_null_repeat_lines_reads_as_no_repeats():
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(repeat_lines=None)],
    })
    outcome = parse_outcome(raw)
    assert outcome is not None
    assert outcome.findings[0].repeat_lines == []


# ── preconditions: plumbed the same way sink_line becomes sink_ref ───────────

def test_reply_without_preconditions_validates_unchanged():
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding()],
    })
    outcome = parse_outcome(raw)
    assert outcome is not None
    assert outcome.findings[0].preconditions == []


def test_preconditions_survive_reduce_outcomes_onto_the_finding():
    """S4's `preconditions` must reach `Finding.preconditions` un-dropped —
    this is the field S6's verify prompt renders; before this, `fan_out`
    never carried it and the prompt's "Preconditions:" slot was permanently
    `(none listed)`."""
    units = [_unit("t1")]
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(preconditions=[
            "Caller needs no session or bearer token",
            "Feature flag ENABLE_LEGACY_IMPORT must be on",
        ])],
    })
    findings, _ = _reduce(units, {"t1": raw})
    assert findings[0].preconditions == [
        "Caller needs no session or bearer token",
        "Feature flag ENABLE_LEGACY_IMPORT must be on",
    ]


def test_preconditions_reach_the_s6_verify_prompt_rendered():
    """End-to-end regression: a precondition set in S4's raw reply must show
    up as real content in the block S6 actually sends to the model, not the
    permanent `(none listed)` placeholder."""
    from vvaharness.pipeline.stages.s6.prompts import _finding_block

    units = [_unit("t1")]
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(
            preconditions=["Caller needs no session or bearer token"])],
    })
    findings, _ = _reduce(units, {"t1": raw})
    block = _finding_block("f1", findings[0])
    assert "(none listed)" not in block
    assert "Caller needs no session or bearer token" in block


def test_repeat_line_clones_and_extra_cwes_all_carry_the_same_preconditions():
    """preconditions describe the weakness, not one anchor, so every fan-out
    clone — repeat sites and co-located extra CWEs alike — carries it, same
    as `description`/`exploit_scenario`."""
    units = [_unit("t1")]
    raw = json.dumps({
        "unit_id": "t1", "verdict": "confirmed", "rationale": "r",
        "findings": [_valid_finding(
            cwe="CWE-1004", also_cwes=["CWE-614"], line_start=10, line_end=20,
            repeat_lines=[40], preconditions=["Response sets a session cookie"])],
    })
    findings, _ = _reduce(units, {"t1": raw})
    assert len(findings) == 4  # 2 anchors x 2 cwes
    assert all(f.preconditions == ["Response sets a session cookie"] for f in findings)


def test_exploit_scenario_schema_carries_the_grounding_rule_on_every_route():
    """Field text IS prompt data: the same schema is sent on all RESPONSE_MODEL_VIAS."""
    for schema in (InvestigationOutcome.model_json_schema(),
                   response_model_tool(InvestigationOutcome)["input_schema"]):
        defs = schema["$defs"]["InvestigatedFinding"]
        text = defs["properties"]["exploit_scenario"]["description"]
        assert "must be one you saw in this repository's code" in text
        assert "'if the application offers a password reset'" in text
        # Still required: a default would drop it from `required`.
        assert "exploit_scenario" in defs["required"]


def test_alias_cwes_schema_states_the_same_control_rule_on_every_route():
    for schema in (InvestigationOutcome.model_json_schema(),
                   response_model_tool(InvestigationOutcome)["input_schema"]):
        text = schema["$defs"]["InvestigatedFinding"]["properties"]["alias_cwes"]["description"]
        assert "SAME control" in text and "own finding entry" in text
        dumped = json.dumps(schema)
        assert "also_cwes" not in dumped and "becomes its own reported finding" not in dumped


def test_file_schema_allows_a_file_outside_the_threats_files_on_every_route():
    for schema in (InvestigationOutcome.model_json_schema(),
                   response_model_tool(InvestigationOutcome)["input_schema"]):
        text = schema["$defs"]["InvestigatedFinding"]["properties"]["file"]["description"]
        assert "need not be in this threat's FILES list" in text


def test_repeat_lines_schema_asks_only_for_a_separate_place_on_every_route():
    for schema in (InvestigationOutcome.model_json_schema(),
                   response_model_tool(InvestigationOutcome)["input_schema"]):
        text = schema["$defs"]["InvestigatedFinding"]["properties"]["repeat_lines"]["description"]
        assert "separate place with its own fix" in text
        assert "Never list a second line of the same statement" in text


def test_an_alias_cwe_becomes_a_finding_that_names_its_main_cwe():
    units = [_unit("t1")]
    raw = json.dumps({"unit_id": "t1", "verdict": "confirmed", "rationale": "r",
                      "findings": [_valid_finding(cwe="CWE-1004", also_cwes=["CWE-614"],
                                                  repeat_lines=[30])]})
    findings, _ = _reduce(units, {"t1": raw})
    assert sorted((f.line_start, f.cwe, f.alias_of) for f in findings) == [
        (10, "CWE-1004", ""), (10, "CWE-614", "CWE-1004"),
        (30, "CWE-1004", ""), (30, "CWE-614", "CWE-1004")]


def test_reduce_outcomes_resolves_virtual_root_file_and_sink_ref():
    # deepagents' vfs presents `/a.py`; the s5 inventory gate would drop it and sink_ref
    # would disagree with `file`. Resolution happens once, in the Finding factory.
    units = [_unit("t1")]
    raw = json.dumps({"unit_id": "t1", "verdict": "confirmed", "rationale": "r",
                      "findings": [_valid_finding(file="/a.py", sink_line=12)]})
    findings, _ = reduce_outcomes(units, {"t1": raw}, repo_root="/repo", inventory={"a.py"}, sinks=[])
    assert [f.file for f in findings] == ["a.py"]
    assert findings[0].sink_ref == "a.py:12"


def test_reduce_outcomes_keeps_correct_spelling_under_colliding_relative_root():
    # Regression guard: a blind `_norm_rel` under repo_root="requests" turns the CORRECT
    # `requests/api.py` into `api.py`, which the s5 inventory gate then drops.
    units = [_unit("t1")]
    raw = json.dumps({"unit_id": "t1", "verdict": "confirmed", "rationale": "r",
                      "findings": [_valid_finding(file="requests/api.py"),
                                   _valid_finding(file="/requests/api.py", title="two")]})
    findings, _ = reduce_outcomes(units, {"t1": raw}, repo_root="requests",
                                  inventory={"requests/api.py"}, sinks=[])
    assert [f.file for f in findings] == ["requests/api.py", "requests/api.py"]


def test_reduce_outcomes_leaves_out_of_repo_spelling_for_the_s5_gate():
    """Fail-closed pin: resolution is not a jail; s5/gates.reject_path drops this."""
    units = [_unit("t1")]
    raw = json.dumps({"unit_id": "t1", "verdict": "confirmed", "rationale": "r",
                      "findings": [_valid_finding(file="../../etc/passwd")]})
    findings, _ = reduce_outcomes(units, {"t1": raw}, repo_root="/repo", inventory={"a.py"}, sinks=[])
    assert [f.file for f in findings] == ["../../etc/passwd"]
