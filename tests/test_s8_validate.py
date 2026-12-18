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

"""S8's deterministic chain gates: citation resolution, link coverage, comment citations, hardening steps, near-duplicates."""
from __future__ import annotations

from vvaharness.models import Chain, Finding, LinkEvidence, Severity, VulnClass
from vvaharness.pipeline.stages.s8.validate import (
    cited_comment_lines,
    hardening_steps,
    link_ok,
    near_duplicates,
    resolve_citation,
)


def _finding(title: str = "f", *, control_absence: bool = False) -> Finding:
    return Finding(chunk_id="c1", file="app.py", line_start=10, line_end=11,
                   vuln_class=VulnClass.OTHER, title=title, control_absence=control_absence)


class _Ranked:
    """Minimal stand-in for RankedFinding: the gates only read .finding/.severity."""

    def __init__(self, finding, severity=Severity.HIGH):
        self.finding = finding
        self.severity = severity


def _link(file: str = "app.py", line: int = 42) -> LinkEvidence:
    return LinkEvidence(from_id="#1", to_id="#2", mechanism="m", file=file, line=line)


# ── citation resolution (the anti-fabrication gate) ──────────────────────────

def test_citation_resolves_for_a_real_line(tmp_path):
    (tmp_path / "app.py").write_text("one\ntwo\nthree\n", encoding="utf-8")
    assert resolve_citation(tmp_path, "app.py", 3) is True


def test_citation_past_end_of_file_does_not_resolve(tmp_path):
    (tmp_path / "app.py").write_text("one\ntwo\n", encoding="utf-8")
    assert resolve_citation(tmp_path, "app.py", 99) is False


def test_citation_to_missing_file_does_not_resolve(tmp_path):
    assert resolve_citation(tmp_path, "nope.py", 1) is False


def test_citation_escaping_the_repo_is_refused(tmp_path):
    """A citation is evidence about the scanned repo; anything resolving
    outside it is not evidence, however real the file is. The escaped file
    must really EXIST at the resolved location, or this only re-tests the
    missing-file branch and the containment guard is never exercised."""
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.py"          # exactly where ../ resolves to
    outside.write_text("secret\n", encoding="utf-8")
    assert outside.is_file()
    assert resolve_citation(repo, "../outside.py", 1) is False


def test_stray_leading_slash_still_resolves(tmp_path):
    """The model is shown repo-relative paths, so a stray leading slash is a
    spelling slip, not fabrication — it must not cost the chain."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "h.py").write_text("\n" * 40, encoding="utf-8")
    assert resolve_citation(tmp_path, "/src/h.py", 10) is True
    assert resolve_citation(tmp_path, "src/h.py", 10) is True


def test_repo_name_prefixed_path_resolves(tmp_path):
    repo = tmp_path / "myrepo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "h.py").write_text("\n" * 40, encoding="utf-8")
    assert resolve_citation(repo, "myrepo/src/h.py", 10) is True


def test_symlink_loop_citation_is_refused_not_raised(tmp_path):
    """A symlink loop raises RuntimeError from Path.resolve(); it must read as unresolved."""
    loop = tmp_path / "self"
    loop.symlink_to(loop)                      # a -> a
    assert resolve_citation(tmp_path, "self/app.py", 1) is False


def test_citation_rejects_nonpositive_line(tmp_path):
    (tmp_path / "app.py").write_text("one\n", encoding="utf-8")
    assert resolve_citation(tmp_path, "app.py", 0) is False


# ── the canonical link-coverage predicate ────────────────────────────────────

def test_empty_link_evidence_with_two_steps_fails_the_predicate(tmp_path):
    assert link_ok([], [0, 1], tmp_path) == (False, 0, 1)


def test_complete_resolvable_evidence_passes_with_full_coverage(tmp_path):
    (tmp_path / "app.py").write_text("\n" * 50, encoding="utf-8")
    assert link_ok([_link()], [0, 1], tmp_path) == (True, 1, 1)


def test_unresolvable_citation_fails_and_is_not_counted_as_coverage(tmp_path):
    (tmp_path / "app.py").write_text("\n" * 5, encoding="utf-8")
    assert link_ok([_link(line=999)], [0, 1], tmp_path) == (False, 0, 1)


def test_short_evidence_list_fails_and_reports_the_shortfall(tmp_path):
    (tmp_path / "app.py").write_text("\n" * 50, encoding="utf-8")
    assert link_ok([_link(line=5)], [0, 1, 2], tmp_path) == (False, 1, 2)


def test_single_step_chain_needs_no_evidence():
    assert link_ok([], [0], "/nonexistent") == (True, 0, 0)


# ── cited-line-is-a-comment ──────────────────────────────────────────────────

def test_citation_landing_on_a_comment_line_is_reported(tmp_path):
    (tmp_path / "h.py").write_text(
        "def handler(request):\n    # TODO: sanitise the path here\n    run()\n",
        encoding="utf-8")
    assert cited_comment_lines([_link("h.py", 2)], tmp_path) == ["h.py:2"]


def test_trailing_comment_after_code_is_not_a_comment_line(tmp_path):
    (tmp_path / "h.py").write_text("run(cmd)  # unsafe\n", encoding="utf-8")
    assert cited_comment_lines([_link("h.py", 1)], tmp_path) == []


def test_unresolvable_citation_is_not_also_a_comment_claim(tmp_path):
    (tmp_path / "h.py").write_text("run()\n", encoding="utf-8")
    assert cited_comment_lines([_link("h.py", 99)], tmp_path) == []


# ── the hardening-step detector (the s6 trait stamp, no CWE lists) ───────────

def test_non_terminal_control_absence_step_is_flagged():
    ranked = [_Ranked(_finding("missing rate limit", control_absence=True)),
              _Ranked(_finding("command injection"))]
    assert hardening_steps([0, 1], ranked) == [0]


def test_terminal_control_absence_step_is_exempt():
    ranked = [_Ranked(_finding("path traversal")),
              _Ranked(_finding("no authz check", control_absence=True))]
    assert hardening_steps([0, 1], ranked) == []


def test_an_unstamped_finding_is_never_flagged():
    ranked = [_Ranked(_finding("missing HttpOnly")), _Ranked(_finding("stored xss"))]
    assert hardening_steps([0, 1], ranked) == []


# ── near-duplicates: one sink reached from two starts ────────────────────────

def _chain(steps) -> Chain:
    return Chain(title="t", steps=list(steps), severity=Severity.HIGH, narrative="n")


def test_same_terminal_from_a_different_start_is_related():
    assert near_duplicates([_chain([0, 2]), _chain([1, 2])]) == [(0, 1)]


def test_different_terminals_or_one_start_are_unrelated():
    assert near_duplicates([_chain([0, 1]), _chain([0, 2])]) == []
    assert near_duplicates([_chain([0, 2]), _chain([0, 1, 2])]) == []
