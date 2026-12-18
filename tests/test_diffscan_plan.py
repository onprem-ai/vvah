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

"""plan.py: the DiffPlan two-phase build (prepare/finalize) against real tmp
git repos -- the fallback triggers, the reference-older-than-base
widening rule, and the identity digest."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from vvaharness.diffscan import plan


def _git_init(repo: Path) -> None:
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "init"], check=True, capture_output=True)


def _commit_all(repo: Path, msg: str) -> str:
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", msg], check=True, capture_output=True)
    out = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                         check=True, capture_output=True, text=True)
    return out.stdout.strip()


def _head(repo: Path) -> str:
    out = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                         check=True, capture_output=True, text=True)
    return out.stdout.strip()


def _default_limits(**overrides) -> plan.DiffScanLimits:
    base = {"closure_depth": 0, "max_changed_ratio": 0.9, "threshold_action": "full"}
    base.update(overrides)
    return plan.DiffScanLimits(**base)


def test_no_diff_flags_at_all_is_not_requested(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    prep = plan.prepare(tmp_path, plan.DiffScanRequest())
    assert prep.requested is False
    final = plan.finalize(prep, walked_inventory=[], limits=_default_limits(),
                          graph_handle=None, graph_degenerate=False)
    assert final.mode == "full"
    assert final.force_full_reason is None


def test_force_full_wins_over_everything(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base="HEAD", force_full=True))
    final = plan.finalize(prep, walked_inventory=["a.py"], limits=_default_limits(),
                          graph_handle=None, graph_degenerate=False)
    assert final.mode == "full"
    assert final.force_full_reason == "operator_override"


def test_diff_mode_activates_under_the_ratio_cap(tmp_path):
    for i in range(20):
        (tmp_path / f"f{i}.py").write_text(f"x{i} = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "f0.py").write_text("x0 = 2\n", encoding="utf-8")

    inventory = [f"f{i}.py" for i in range(20)]
    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    final = plan.finalize(prep, walked_inventory=inventory,
                          limits=_default_limits(max_changed_ratio=0.07),
                          graph_handle=None, graph_degenerate=False)
    assert final.mode == "diff"
    assert final.scope == {"f0.py"}
    assert final.scanned_ratio == pytest.approx(1 / 20)


def test_ratio_above_cap_forces_full_with_change_ratio_reason(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("y = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    final = plan.finalize(prep, walked_inventory=["a.py", "b.py"],
                          limits=_default_limits(max_changed_ratio=0.07),
                          graph_handle=None, graph_degenerate=False)
    assert final.mode == "full"
    assert final.force_full_reason == "change_ratio"


def test_ratio_gate_ignores_untracked_clutter_outside_the_inventory(tmp_path):
    """Untracked clutter outside the walked inventory (e.g. run artifacts, logs) must
    not inflate the change ratio -- only files that are actually part of the walked
    inventory count toward it."""
    for i in range(20):
        (tmp_path / f"f{i}.py").write_text(f"x{i} = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "f0.py").write_text("x0 = 2\n", encoding="utf-8")
    # Untracked clutter a prior run left behind -- correctly picked up by
    # gitscope.changed_files (a real new file should count for SCOPE), but none of
    # these are part of the inventory the ratio is supposed to measure against.
    (tmp_path / "run_manifest_20261014T000000Z.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "log").mkdir()
    (tmp_path / "log" / "arcadedb.log").write_text("noise\n", encoding="utf-8")

    inventory = [f"f{i}.py" for i in range(20)]
    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    final = plan.finalize(prep, walked_inventory=inventory,
                          limits=_default_limits(max_changed_ratio=0.07),
                          graph_handle=None, graph_degenerate=False)

    # Scope itself still sees the clutter (it's real, if irrelevant, churn) --
    # only the ratio computation changed.
    assert "run_manifest_20261014T000000Z.json" in final.changed
    assert final.mode == "diff"
    assert final.scanned_ratio == pytest.approx(1 / 20)


def test_ratio_gate_still_trips_on_real_inventory_churn(tmp_path):
    """Narrowing the ratio's numerator to the inventory doesn't defeat the gate --
    real changes to inventory files still count the same as before."""
    for i in range(20):
        (tmp_path / f"f{i}.py").write_text(f"x{i} = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    for i in range(4):
        (tmp_path / f"f{i}.py").write_text(f"x{i} = 2\n", encoding="utf-8")

    inventory = [f"f{i}.py" for i in range(20)]
    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    final = plan.finalize(prep, walked_inventory=inventory,
                          limits=_default_limits(max_changed_ratio=0.07),
                          graph_handle=None, graph_degenerate=False)
    assert final.mode == "full"
    assert final.force_full_reason == "change_ratio"
    assert final.scanned_ratio == pytest.approx(4 / 20)


def test_finalize_leaves_a_dirty_binary_file_unknown_not_crashed(tmp_path):
    """A dirty tracked binary file in the diff set must not crash finalize()'s hunk
    computation -- it should land as "unknown" (absent from both hunks and added)."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "blob.bin").write_bytes(b"binary \x00 content\n")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "blob.bin").write_bytes(b"binary \x00 content, changed\n")

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    final = plan.finalize(prep, walked_inventory=["a.py", "blob.bin"],
                          limits=_default_limits(), graph_handle=None,
                          graph_degenerate=False, repo=tmp_path)
    assert final.mode == "diff"
    assert "blob.bin" in final.changed
    assert "blob.bin" not in final.hunks
    assert "blob.bin" not in final.added


def test_threshold_action_fail_raises_instead_of_falling_back(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("y = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    with pytest.raises(plan.DiffPlanError, match="max_changed_ratio"):
        plan.finalize(prep, walked_inventory=["a.py", "b.py"],
                      limits=_default_limits(max_changed_ratio=0.07, threshold_action="fail"),
                      graph_handle=None, graph_degenerate=False)


def test_require_reference_with_none_given_forces_full(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base, require_reference=True))
    final = plan.finalize(prep, walked_inventory=["a.py"], limits=_default_limits(),
                          graph_handle=None, graph_degenerate=False)
    assert final.mode == "full"
    assert final.force_full_reason == "no_reference"


def test_degenerate_graph_forces_full(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")
    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    final = plan.finalize(prep, walked_inventory=["a.py"], limits=_default_limits(),
                          graph_handle=None, graph_degenerate=True)
    assert final.mode == "full"
    assert final.force_full_reason == "graph_degenerate"


def test_dependency_manifest_change_forces_full(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "package-lock.json").write_text("{}\n", encoding="utf-8")
    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    final = plan.finalize(prep, walked_inventory=["a.py", "package-lock.json"],
                          limits=_default_limits(), graph_handle=None, graph_degenerate=False)
    assert final.mode == "full"
    assert final.force_full_reason == "dependency_manifest"


def test_policy_unavailable_forces_full_fail_closed(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")
    missing_policy = tmp_path / "does-not-exist.yaml"
    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base, policy_path=missing_policy))
    final = plan.finalize(prep, walked_inventory=["a.py"], limits=_default_limits(),
                          graph_handle=None, graph_degenerate=False)
    assert final.mode == "full"
    assert final.force_full_reason == "policy_unavailable"


def test_diff_base_and_diff_file_resolution_differ(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    assert prep.base_sha == base


def test_diff_file_parses_a_patch_without_touching_git_state(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    patch_text = (
        "diff --git a/new_file.py b/new_file.py\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/new_file.py\n"
        "@@ -0,0 +1 @@\n"
        "+x = 1\n"
    )
    patch_path = tmp_path / "the.patch"
    patch_path.write_text(patch_text, encoding="utf-8")
    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_file=str(patch_path)))
    assert prep.requested is True
    assert "new_file.py" in prep.change_set.changed
    assert prep.base_sha is None


def _write_reference(path: Path, git_sha: str) -> None:
    path.write_text(json.dumps({
        "repo_root": str(path.parent), "repo_name": "r", "git_sha": git_sha,
        "findings": [], "chains": [], "summary": "baseline",
    }), encoding="utf-8")


def test_reference_older_than_base_widens_the_effective_base(tmp_path):
    for i in range(5):
        (tmp_path / f"f{i}.py").write_text(f"x{i} = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    sha1 = _head(tmp_path)
    (tmp_path / "f0.py").write_text("x0 = 2\n", encoding="utf-8")
    sha2 = _commit_all(tmp_path, "second")
    (tmp_path / "f1.py").write_text("x1 = 2\n", encoding="utf-8")

    # load_reference() reads this as a plain file, not through git, so it's fine
    # anywhere -- but tmp_path.parent is the shared pytest-N/ directory every test
    # in this session uses, so writing there would be cross-test-visible, not
    # test-isolated. Keep it inside tmp_path, in its own subdirectory so it never
    # shows up in the repo's own changed-file set.
    ref_dir = tmp_path / "_reference"
    ref_dir.mkdir()
    ref_path = ref_dir / "ref.json"
    _write_reference(ref_path, sha1)

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=sha2, diff_reference=str(ref_path)))
    assert prep.base_sha == sha1  # widened back from sha2
    assert set(prep.change_set.changed) >= {"f0.py", "f1.py"}


def test_reference_newer_than_head_is_reference_stale(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    sha1 = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")
    _commit_all(tmp_path, "second")

    ref_dir = tmp_path / "_reference"
    ref_dir.mkdir()
    ref_path = ref_dir / "ref_future.json"
    # The reference claims an unrelated, unreachable commit -- is_ancestor(repo,
    # reference.git_sha, head_sha) checks it against the REAL current HEAD (the
    # second commit just above), independent of whatever --diff-base requests.
    _write_reference(ref_path, "0" * 40)

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=sha1, diff_reference=str(ref_path)))
    assert prep.force_full_reason == "reference_stale"


def test_identity_changes_when_base_sha_changes(tmp_path):
    for i in range(3):
        (tmp_path / f"f{i}.py").write_text(f"x{i} = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    sha1 = _head(tmp_path)
    (tmp_path / "f0.py").write_text("x0 = 2\n", encoding="utf-8")
    sha2 = _commit_all(tmp_path, "second")

    inventory = [f"f{i}.py" for i in range(3)]
    prep1 = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=sha1))
    final1 = plan.finalize(prep1, walked_inventory=inventory, limits=_default_limits(),
                           graph_handle=None, graph_degenerate=False)
    prep2 = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=sha2))
    final2 = plan.finalize(prep2, walked_inventory=inventory, limits=_default_limits(),
                           graph_handle=None, graph_degenerate=False)
    assert final1.identity != final2.identity


def test_identity_stable_for_identical_inputs(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")

    req = plan.DiffScanRequest(diff_base=base)
    prep1 = plan.prepare(tmp_path, req)
    final1 = plan.finalize(prep1, walked_inventory=["a.py"], limits=_default_limits(),
                           graph_handle=None, graph_degenerate=False)
    prep2 = plan.prepare(tmp_path, req)
    final2 = plan.finalize(prep2, walked_inventory=["a.py"], limits=_default_limits(),
                           graph_handle=None, graph_degenerate=False)
    assert final1.identity == final2.identity


def test_bad_ref_raises_diffplanerror_not_a_bare_subprocess_error(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    with pytest.raises(plan.DiffPlanError):
        plan.prepare(tmp_path, plan.DiffScanRequest(diff_base="not-a-real-ref"))


def test_closure_depth_zero_in_limits_means_scope_is_changed_only(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("y = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    final = plan.finalize(prep, walked_inventory=["a.py", "b.py"],
                          limits=_default_limits(closure_depth=0),
                          graph_handle=None, graph_degenerate=False)
    assert final.scope == {"a.py"}
    assert final.closure == []


# ---------------------------------------------------------------------------
# Force-full traceability, base-widening disclosure,
# the reference-digest fold into identity, and finalize()'s hunk computation.
# ---------------------------------------------------------------------------

def test_force_full_keeps_base_ref_and_explicit_reference_for_traceability(tmp_path):
    """--force-full keeps base_ref and the --diff-reference path, so the report
    traces what was actually asked for."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    ref_dir = tmp_path / "_reference"
    ref_dir.mkdir()
    ref_path = ref_dir / "ref.json"
    _write_reference(ref_path, base)

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(
        diff_base=base, diff_reference=str(ref_path), force_full=True))
    assert prep.base_ref == base
    assert prep.reference is not None
    assert prep.reference.path == str(ref_path)
    final = plan.finalize(prep, walked_inventory=["a.py"], limits=_default_limits(),
                          graph_handle=None, graph_degenerate=False)
    assert final.base_ref == base
    assert final.force_full_reason == "operator_override"


def test_force_full_without_an_explicit_reference_loads_none(tmp_path):
    """No --diff-reference given at all: force-full must not go hunting for the
    untracked-default candidate on its own."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base="HEAD", force_full=True))
    assert prep.reference is None


def test_reference_older_than_base_sets_base_widened_and_requested_base_sha(tmp_path):
    """The widening is disclosed through base_widened and requested_base_sha."""
    for i in range(5):
        (tmp_path / f"f{i}.py").write_text(f"x{i} = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    sha1 = _head(tmp_path)
    (tmp_path / "f0.py").write_text("x0 = 2\n", encoding="utf-8")
    sha2 = _commit_all(tmp_path, "second")
    (tmp_path / "f1.py").write_text("x1 = 2\n", encoding="utf-8")

    ref_dir = tmp_path / "_reference"
    ref_dir.mkdir()
    ref_path = ref_dir / "ref.json"
    _write_reference(ref_path, sha1)

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=sha2, diff_reference=str(ref_path)))
    assert prep.base_widened is True
    assert prep.requested_base_sha == sha2
    assert prep.base_sha == sha1

    final = plan.finalize(prep, walked_inventory=[f"f{i}.py" for i in range(5)],
                          limits=_default_limits(), graph_handle=None, graph_degenerate=False)
    assert final.base_widened is True
    assert final.requested_base_sha == sha2


def test_no_widening_when_base_already_older_than_reference(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")

    ref_dir = tmp_path / "_reference"
    ref_dir.mkdir()
    ref_path = ref_dir / "ref.json"
    _write_reference(ref_path, base)

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base, diff_reference=str(ref_path)))
    assert prep.base_widened is False
    assert prep.requested_base_sha == base


def test_identity_changes_when_reference_bytes_change_at_the_same_path(tmp_path):
    """An in-place-overwritten --diff-reference (same
    path, different bytes) must change identity, not just the path/sha fields."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")

    ref_dir = tmp_path / "_reference"
    ref_dir.mkdir()
    ref_path = ref_dir / "ref.json"
    _write_reference(ref_path, base)

    req = plan.DiffScanRequest(diff_base=base, diff_reference=str(ref_path))
    prep1 = plan.prepare(tmp_path, req)
    final1 = plan.finalize(prep1, walked_inventory=["a.py"], limits=_default_limits(),
                           graph_handle=None, graph_degenerate=False)

    # Overwrite the SAME path with different bytes (still a valid findings.json) --
    # every scan does this to its own in-place security-scan/findings.json.
    with ref_path.open("a", encoding="utf-8") as fh:
        fh.write("\n")

    prep2 = plan.prepare(tmp_path, req)
    final2 = plan.finalize(prep2, walked_inventory=["a.py"], limits=_default_limits(),
                           graph_handle=None, graph_degenerate=False)

    assert prep1.identity != prep2.identity
    assert final1.identity != final2.identity


def test_identity_changes_when_diff_file_content_changes_at_a_different_path(tmp_path):
    """--diff-file mode has no base_sha to fingerprint it (base_sha is always
    None for it), so without a digest of the patch's own bytes, two --resume runs
    passing DIFFERENT --diff-file patches against the same HEAD would hash
    identically and DIFF_SCAN_PLAN_STALE would never fire. A changed scope decision
    must never reuse stale work, so the identity must cover the --diff-file input
    path too."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)

    def _patch(path: Path, new_file: str) -> None:
        path.write_text(
            "diff --git a/new_file.py b/new_file.py\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/new_file.py\n"
            "@@ -0,0 +1 @@\n"
            f"+{new_file}\n",
            encoding="utf-8")

    patch1 = tmp_path / "one.patch"
    _patch(patch1, "x = 1")
    patch2 = tmp_path / "two.patch"
    _patch(patch2, "x = 2")

    prep1 = plan.prepare(tmp_path, plan.DiffScanRequest(diff_file=str(patch1)))
    final1 = plan.finalize(prep1, walked_inventory=["a.py"], limits=_default_limits(),
                           graph_handle=None, graph_degenerate=False)
    prep2 = plan.prepare(tmp_path, plan.DiffScanRequest(diff_file=str(patch2)))
    final2 = plan.finalize(prep2, walked_inventory=["a.py"], limits=_default_limits(),
                           graph_handle=None, graph_degenerate=False)

    assert prep1.identity != prep2.identity
    assert final1.identity != final2.identity


def test_identity_stable_for_identical_diff_file_inputs(tmp_path):
    """The companion stability check: re-reading the SAME --diff-file path with
    unchanged bytes must not spuriously trip staleness."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    patch_path = tmp_path / "the.patch"
    patch_path.write_text(
        "diff --git a/new_file.py b/new_file.py\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/new_file.py\n"
        "@@ -0,0 +1 @@\n"
        "+x = 1\n",
        encoding="utf-8")

    req = plan.DiffScanRequest(diff_file=str(patch_path))
    prep1 = plan.prepare(tmp_path, req)
    final1 = plan.finalize(prep1, walked_inventory=["a.py"], limits=_default_limits(),
                           graph_handle=None, graph_degenerate=False)
    prep2 = plan.prepare(tmp_path, req)
    final2 = plan.finalize(prep2, walked_inventory=["a.py"], limits=_default_limits(),
                           graph_handle=None, graph_degenerate=False)

    assert prep1.identity == prep2.identity
    assert final1.identity == final2.identity


def test_prepared_diff_identity_equals_diff_plan_identity(tmp_path):
    """``_PreparedDiff.identity`` and ``DiffPlan.identity`` must be the SAME value for the
    SAME scan -- this is exactly what scan.py's --resume staleness check compares."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    final = plan.finalize(prep, walked_inventory=["a.py"], limits=_default_limits(),
                          graph_handle=None, graph_degenerate=False)
    assert prep.identity == final.identity
    assert len(prep.identity) == 32


def test_finalize_computes_hunks_for_changed_files_when_repo_is_given(tmp_path):
    (tmp_path / "a.py").write_text("line1\nline2\nline3\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "a.py").write_text("line1\nCHANGED\nline3\n", encoding="utf-8")

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    final = plan.finalize(prep, walked_inventory=["a.py"],
                          limits=_default_limits(max_changed_ratio=1.0),
                          graph_handle=None, graph_degenerate=False, repo=tmp_path)
    assert final.hunks.get("a.py") == [(2, 1, 2, 1)]
    assert final.hunks_base_sha == base
    assert final.added == []


def test_finalize_marks_a_brand_new_file_as_added(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "new_file.py").write_text("z = 1\n", encoding="utf-8")

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    final = plan.finalize(prep, walked_inventory=["a.py", "new_file.py"],
                          limits=_default_limits(max_changed_ratio=1.0), graph_handle=None,
                          graph_degenerate=False, repo=tmp_path)
    assert "new_file.py" in final.added
    assert "new_file.py" not in final.hunks


def test_finalize_computes_hunks_for_a_renamed_file_from_its_old_path(tmp_path):
    """A pure rename has no hunks; a rename with an edit has the edit's, in the old file's numbering."""
    pure = "".join(f"pure{i}\n" for i in range(1, 9))
    edited = "".join(f"edited{i}\n" for i in range(1, 9))
    (tmp_path / "old_pure.py").write_text(pure, encoding="utf-8")
    (tmp_path / "old_edit.py").write_text(edited, encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "old_pure.py").rename(tmp_path / "new_pure.py")
    (tmp_path / "old_edit.py").rename(tmp_path / "new_edit.py")
    (tmp_path / "new_edit.py").write_text(edited.replace("edited5\n", "CHANGED\n"), encoding="utf-8")

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    final = plan.finalize(prep, walked_inventory=["new_pure.py", "new_edit.py"],
                          limits=_default_limits(max_changed_ratio=1.0), graph_handle=None,
                          graph_degenerate=False, repo=tmp_path)
    assert final.renames == {"old_pure.py": "new_pure.py", "old_edit.py": "new_edit.py"}
    assert final.hunks["new_pure.py"] == []
    assert final.hunks["new_edit.py"] == [(5, 1, 5, 1)]
    assert final.resolution_hunks["new_edit.py"] == [(5, 1, 5, 1)]
    assert final.added == []


def test_finalize_without_repo_leaves_hunks_empty(tmp_path):
    """Backward compatibility: existing callers that never pass repo= still work --
    hunks/added stay empty rather than raising."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    final = plan.finalize(prep, walked_inventory=["a.py"], limits=_default_limits(),
                          graph_handle=None, graph_degenerate=False)
    assert final.hunks == {}
    assert final.added == []


# ---------------------------------------------------------------------------
# Reference-only mode, the --diff-file empty-scope guard, force-full policy on
# deletes/renames, --force-full with an unreadable --diff-reference, the widened
# identity, and max_reference_age_days.
# ---------------------------------------------------------------------------

def test_diff_reference_alone_derives_scope_from_its_own_commit(tmp_path):
    """--diff-reference with no --diff-base/--diff-file must NOT compute an empty
    scope (every file silently dropped) -- it falls back to the reference's own
    commit, equivalent to --diff-base=<reference.git_sha>."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    sha1 = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")
    _commit_all(tmp_path, "second")

    ref_dir = tmp_path / "_reference"
    ref_dir.mkdir()
    ref_path = ref_dir / "ref.json"
    _write_reference(ref_path, sha1)

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_reference=str(ref_path)))
    assert prep.requested is True
    assert prep.base_sha == sha1
    assert "a.py" in prep.change_set.changed


def test_diff_reference_alone_without_git_sha_is_a_hard_error(tmp_path):
    """A reference with no recorded git_sha has nothing to anchor the fallback
    to -- this must raise, not silently fall through to an empty scope."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)

    ref_dir = tmp_path / "_reference"
    ref_dir.mkdir()
    ref_path = ref_dir / "ref.json"
    ref_path.write_text(json.dumps({
        "repo_root": str(ref_dir), "repo_name": "r", "git_sha": None,
        "findings": [], "chains": [], "summary": "baseline",
    }), encoding="utf-8")

    with pytest.raises(plan.DiffPlanError):
        plan.prepare(tmp_path, plan.DiffScanRequest(diff_reference=str(ref_path)))


def test_diff_file_with_no_parseable_changes_raises(tmp_path):
    """A --diff-file that parses to zero changed/deleted/renamed files must raise,
    never silently run a scope-less no-op scan."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)

    patch_path = tmp_path / "empty.patch"
    patch_path.write_text("not a real patch at all\n", encoding="utf-8")

    with pytest.raises(plan.DiffPlanError):
        plan.prepare(tmp_path, plan.DiffScanRequest(diff_file=str(patch_path)))


def test_diff_file_non_utf8_surfaces_as_diffplanerror(tmp_path):
    """A non-UTF-8 --diff-file must surface as the same clean DiffPlanError as any
    other unreadable patch, not crash with a raw UnicodeDecodeError."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)

    patch_path = tmp_path / "bad.patch"
    patch_path.write_bytes(b"\xff\xfe\x00bad bytes")

    with pytest.raises(plan.DiffPlanError):
        plan.prepare(tmp_path, plan.DiffScanRequest(diff_file=str(patch_path)))


def test_diff_base_with_a_genuinely_empty_diff_does_not_raise(tmp_path):
    """Unlike --diff-file, a --diff-base with nothing changed is a legitimate
    no-op -- it must NOT raise."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    assert prep.requested is True
    assert prep.change_set.changed == []


def test_force_full_policy_trips_on_a_deleted_dependency_manifest(tmp_path):
    """Deleting a dependency-manifest file must trip the change-class policy exactly like
    modifying one would -- not just additions/modifications in change_set.changed."""
    (tmp_path / "package-lock.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "package-lock.json").unlink()

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    assert prep.force_full_reason == "dependency_manifest"


def test_force_full_policy_trips_on_a_renamed_away_dependency_manifest(tmp_path):
    (tmp_path / "package-lock.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "package-lock.json").rename(tmp_path / "renamed-lock.txt")

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    assert prep.force_full_reason == "dependency_manifest"


def test_force_full_with_unreadable_reference_still_runs_the_full_scan(tmp_path):
    """--force-full is documented to win over every other diff flag -- an unreadable
    --diff-reference must not abort the scan it's supposed to be forcing through."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    missing_ref = tmp_path / "_reference" / "does_not_exist.json"

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(
        diff_base=base, diff_reference=str(missing_ref), force_full=True))
    assert prep.requested is True
    assert prep.force_full_reason == "operator_override"
    # The path is still recorded for visibility, with no git_sha (never read).
    assert prep.reference is not None
    assert prep.reference.path == str(missing_ref)
    assert prep.reference.git_sha is None


def test_identity_changes_when_limits_change(tmp_path):
    """diff_scan.* config limits must fold into identity -- changing
    closure_depth between two --resume attempts must invalidate a cached plan."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")

    req1 = plan.DiffScanRequest(diff_base=base, limits=_default_limits(closure_depth=0))
    req2 = plan.DiffScanRequest(diff_base=base, limits=_default_limits(closure_depth=2))
    prep1 = plan.prepare(tmp_path, req1)
    prep2 = plan.prepare(tmp_path, req2)
    assert prep1.identity != prep2.identity


def test_identity_changes_when_dirty_tree_change_set_changes(tmp_path):
    """A --diff-base run against a dirty working tree has no commit boundary
    of its own to fingerprint the change set -- the change set itself must fold
    into identity, or editing an in-scope file between two --resume attempts
    would go unnoticed."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("y = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)

    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")
    prep1 = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    (tmp_path / "b.py").write_text("y = 2\n", encoding="utf-8")
    prep2 = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    assert prep1.identity != prep2.identity


def test_identity_ignores_harness_output_dir_changes(tmp_path):
    """The digest must exclude the harness's own output dirs -- a
    scan-produced artifact changing between runs must never make a cached
    --resume plan look stale."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "security-scan").mkdir()
    (tmp_path / "security-scan" / "findings.json").write_text("{}\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)

    prep1 = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    (tmp_path / "security-scan" / "findings.json").write_text('{"x": 1}\n', encoding="utf-8")
    prep2 = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    assert prep1.identity == prep2.identity


def test_reference_older_than_max_age_forces_full_with_reference_stale(tmp_path):
    """diff_scan.max_reference_age_days, once configured, must force a full
    scan when the --diff-reference baseline's commit is older than the limit."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    sha1 = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")
    sha2 = _commit_all(tmp_path, "second")

    ref_dir = tmp_path / "_reference"
    ref_dir.mkdir()
    ref_path = ref_dir / "ref.json"
    _write_reference(ref_path, sha1)

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(
        diff_base=sha2, diff_reference=str(ref_path), max_reference_age_days=0))
    assert prep.force_full_reason == "reference_stale"
    assert prep.reference_scan_age_days is not None
    assert prep.reference_scan_age_days >= 0


def test_reference_within_max_age_does_not_force_full(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    sha1 = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")
    sha2 = _commit_all(tmp_path, "second")

    ref_dir = tmp_path / "_reference"
    ref_dir.mkdir()
    ref_path = ref_dir / "ref.json"
    _write_reference(ref_path, sha1)

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(
        diff_base=sha2, diff_reference=str(ref_path), max_reference_age_days=36500))
    assert prep.force_full_reason is None
    assert prep.reference_scan_age_days is not None


def test_max_reference_age_days_applies_to_diff_file_mode_too(tmp_path):
    """The staleness age check applies to --diff-file as well as --diff-base."""
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    sha1 = _head(tmp_path)
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")
    _commit_all(tmp_path, "second")

    ref_dir = tmp_path / "_reference"
    ref_dir.mkdir()
    ref_path = ref_dir / "ref.json"
    _write_reference(ref_path, sha1)

    patch_path = tmp_path / "change.patch"
    patch_path.write_text(
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ a/a.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
        encoding="utf-8")

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(
        diff_file=str(patch_path), diff_reference=str(ref_path), max_reference_age_days=0))
    assert prep.force_full_reason == "reference_stale"


def test_finalize_records_hunks_that_change_more_than_comments(tmp_path):
    (tmp_path / "a.py").write_text("a = 1\nb = 2\nc = 3\nd = 4\ne = 5\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base = _head(tmp_path)
    (tmp_path / "a.py").write_text("a = 1\n# note\nb = 2\nc = 3\nd = 40\ne = 5\n",
                                   encoding="utf-8")
    (tmp_path / "b.py").write_text("# x = 1\n", encoding="utf-8")

    prep = plan.prepare(tmp_path, plan.DiffScanRequest(diff_base=base))
    final = plan.finalize(prep, walked_inventory=["a.py", "b.py"],
                          limits=_default_limits(max_changed_ratio=1.0),
                          graph_handle=None, graph_degenerate=False, repo=tmp_path)

    assert final.mode == "diff"
    assert final.hunks["a.py"] == [(1, 0, 2, 1), (4, 1, 5, 1)]
    assert final.resolution_hunks == {"a.py": [(4, 1, 5, 1)], "b.py": [(1, 1, 1, 1)]}
