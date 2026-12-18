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

"""gitscope.py: changed-file detection (renames, deletes, untracked, dirty
tree), ref resolution/confinement, and the old-line -> new-line map."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from vvaharness.diffscan.gitscope import (
    GitScopeError,
    _file_line_count,
    changed_files,
    hunks,
    hunks_with_resolution,
    is_ancestor,
    line_map,
    parse_patch,
    rename_hunks_with_resolution,
    resolve_commit,
)
from vvaharness.diffscan.regions import (
    map_line_forward,
    new_region_modified,
    old_region_modified,
)

#: A standalone repo root for parse_patch's own confinement tests below -- never
#: actually created on disk; Path.resolve(strict=False) (what _confine uses) needs
#: no real directory to confine a purely-textual patch's paths against.
_REPO = Path("/repo")


def _git_init(repo: Path) -> None:
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True,
                   capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t",
                    "-c", "user.name=t", "commit", "-qm", "init"],
                   check=True, capture_output=True)


def _commit_all(repo: Path, msg: str) -> str:
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True,
                   capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t",
                    "-c", "user.name=t", "commit", "-qm", msg],
                   check=True, capture_output=True)
    out = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                         check=True, capture_output=True, text=True)
    return out.stdout.strip()


def test_resolve_commit_returns_full_sha(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    sha = resolve_commit(tmp_path, "HEAD")
    assert len(sha) == 40


def test_resolve_commit_refuses_hostile_flag_shaped_ref(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    with pytest.raises(GitScopeError):
        resolve_commit(tmp_path, "--output=/tmp/x")


def test_resolve_commit_refuses_unknown_ref(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    with pytest.raises(GitScopeError):
        resolve_commit(tmp_path, "not-a-real-ref")


def test_is_ancestor_is_directional(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")
    head_sha = _commit_all(tmp_path, "second")
    assert is_ancestor(tmp_path, base_sha, head_sha) is True
    assert is_ancestor(tmp_path, head_sha, base_sha) is False


def test_changed_files_detects_modify_add_delete(tmp_path):
    (tmp_path / "keep.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "doomed.py").write_text("y = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")

    (tmp_path / "keep.py").write_text("x = 2\n", encoding="utf-8")
    (tmp_path / "doomed.py").unlink()
    (tmp_path / "new_untracked.py").write_text("z = 1\n", encoding="utf-8")

    cs = changed_files(tmp_path, base_sha)
    assert "keep.py" in cs.changed
    assert "doomed.py" in cs.deleted
    assert "new_untracked.py" in cs.changed


def test_changed_files_detects_rename(tmp_path):
    (tmp_path / "old_name.py").write_text("x = 1\n" * 20, encoding="utf-8")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")

    (tmp_path / "old_name.py").rename(tmp_path / "new_name.py")

    cs = changed_files(tmp_path, base_sha)
    assert cs.renames.get("old_name.py") == "new_name.py"
    assert "new_name.py" in cs.changed


def test_rename_hunks_of_a_pure_rename_are_empty(tmp_path):
    (tmp_path / "old_name.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
    _git_init(tmp_path)
    sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "old_name.py").rename(tmp_path / "new_name.py")  # never staged

    assert rename_hunks_with_resolution(tmp_path, sha, "old_name.py", "new_name.py") == ([], [])


def test_rename_hunks_number_the_old_file_and_the_new_one(tmp_path):
    old = "".join(f"line{i}\n" for i in range(1, 9))
    (tmp_path / "old_name.py").write_text(old, encoding="utf-8")
    _git_init(tmp_path)
    sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "old_name.py").rename(tmp_path / "new_name.py")
    # One comment line added at the top, one code line rewritten
    (tmp_path / "new_name.py").write_text(
        "# note\n" + old.replace("line5\n", "CHANGED\n"), encoding="utf-8")

    all_hunks, resolution = rename_hunks_with_resolution(
        tmp_path, sha, "old_name.py", "new_name.py")
    assert all_hunks == [(0, 0, 1, 1), (5, 1, 6, 1)]
    assert resolution == [(5, 1, 6, 1)]


def test_rename_hunks_refuse_a_binary_file_and_an_old_path_missing_at_the_sha(tmp_path):
    (tmp_path / "blob.bin").write_bytes(b"a \x00 b\n")
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "blob.bin").rename(tmp_path / "blob2.bin")
    (tmp_path / "blob2.bin").write_bytes(b"a \x00 changed\n")

    with pytest.raises(GitScopeError):
        rename_hunks_with_resolution(tmp_path, sha, "blob.bin", "blob2.bin")
    with pytest.raises(GitScopeError):
        rename_hunks_with_resolution(tmp_path, sha, "never_existed.py", "a.py")
    with pytest.raises(GitScopeError):
        rename_hunks_with_resolution(tmp_path, sha, "../outside.py", "a.py")


def test_changed_files_scoped_to_dot_pathspec_within_repo(tmp_path):
    # The -- . pathspec confines results to repo itself; nothing outside it
    # should ever surface even if a changed file sits in an enclosing tree.
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")
    cs = changed_files(tmp_path, base_sha)
    assert cs.changed == ["a.py"]


def test_changed_files_refuses_hostile_base_ref(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    with pytest.raises(GitScopeError):
        changed_files(tmp_path, "-rf")


def test_line_map_unmodified_lines_map_one_to_one(tmp_path):
    (tmp_path / "a.py").write_text("line1\nline2\nline3\nline4\n", encoding="utf-8")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    # No change at all: every line maps straight across -- including the
    # whole-file tail, which no hunk ever reports on its own.
    mapping = line_map(tmp_path, base_sha, "a.py")
    assert mapping == {1: 1, 2: 2, 3: 3, 4: 4}


def test_line_map_trailing_deletion_maps_to_none(tmp_path):
    (tmp_path / "a.py").write_text("line1\nline2\nline3\n", encoding="utf-8")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "a.py").write_text("line1\nline2\n", encoding="utf-8")

    # The deleted trailing line must map to None, not fall through the
    # "no hunk ever reports the tail" gap as if it were still line 3.
    mapping = line_map(tmp_path, base_sha, "a.py")
    assert mapping == {1: 1, 2: 2, 3: None}


def test_line_map_insertion_shifts_lines_after_it(tmp_path):
    (tmp_path / "a.py").write_text("line1\nline2\nline3\n", encoding="utf-8")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "a.py").write_text("line1\nNEW\nline2\nline3\n", encoding="utf-8")

    mapping = line_map(tmp_path, base_sha, "a.py")
    # old line 2 ("line2") is now at new line 3; old line 3 is now at new line 4.
    assert mapping[2] == 3
    assert mapping[3] == 4


def test_line_map_modified_line_maps_to_none(tmp_path):
    (tmp_path / "a.py").write_text("line1\nline2\nline3\n", encoding="utf-8")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "a.py").write_text("line1\nCHANGED\nline3\n", encoding="utf-8")

    mapping = line_map(tmp_path, base_sha, "a.py")
    assert mapping[2] is None


def test_parse_patch_modified_file():
    patch = (
        "diff --git a/app.py b/app.py\n"
        "index abc123..def456 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-old\n"
        "+new\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.changed == ["app.py"]


def test_parse_patch_deleted_file():
    patch = (
        "diff --git a/gone.py b/gone.py\n"
        "deleted file mode 100644\n"
        "index abc123..0000000\n"
        "--- a/gone.py\n"
        "+++ /dev/null\n"
        "@@ -1,1 +0,0 @@\n"
        "-x = 1\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.deleted == ["gone.py"]


def test_parse_patch_rename():
    patch = (
        "diff --git a/old.py b/new.py\n"
        "similarity index 100%\n"
        "rename from old.py\n"
        "rename to new.py\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.renames == {"old.py": "new.py"}
    assert cs.changed == ["new.py"]


# ---------------------------------------------------------------------------
# hunks(), parse_patch's per-file hunk collection, and the
# pure region helpers in diffscan/regions.py.
# ---------------------------------------------------------------------------

def test_hunks_returns_the_raw_tuples_for_an_insertion(tmp_path):
    (tmp_path / "a.py").write_text("line1\nline2\nline3\n", encoding="utf-8")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "a.py").write_text("line1\nNEW\nline2\nline3\n", encoding="utf-8")

    hs = hunks(tmp_path, base_sha, "a.py")
    assert hs == [(1, 0, 2, 1)]


def test_hunks_returns_the_raw_tuples_for_a_modification(tmp_path):
    (tmp_path / "a.py").write_text("line1\nline2\nline3\n", encoding="utf-8")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "a.py").write_text("line1\nCHANGED\nline3\n", encoding="utf-8")

    hs = hunks(tmp_path, base_sha, "a.py")
    assert hs == [(2, 1, 2, 1)]


def test_hunks_empty_when_file_unchanged(tmp_path):
    (tmp_path / "a.py").write_text("line1\nline2\n", encoding="utf-8")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    assert hunks(tmp_path, base_sha, "a.py") == []


def test_hunks_refuses_a_path_escaping_the_repo(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    with pytest.raises(GitScopeError):
        hunks(tmp_path, base_sha, "../escape.py")


def test_line_map_still_matches_a_manual_walk_over_hunks(tmp_path):
    """line_map, refactored to build on hunks(), must still agree with a hand-rolled
    forward walk over those same tuples -- the regression ``map_line_forward`` is
    pinned against below."""
    (tmp_path / "a.py").write_text("l1\nl2\nl3\nl4\nl5\n", encoding="utf-8")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "a.py").write_text("l1\nl2\nNEW\nl3\nl4\nl5\n", encoding="utf-8")

    mapping = line_map(tmp_path, base_sha, "a.py")
    hs = hunks(tmp_path, base_sha, "a.py")
    for old_line in range(1, 6):
        assert map_line_forward(hs, old_line) == mapping[old_line]


def test_parse_patch_collects_hunks_per_file():
    """A single-line change with no surrounding context: header counts and the real
    +/- extent agree."""
    patch = (
        "diff --git a/app.py b/app.py\n"
        "index abc123..def456 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-old\n"
        "+new\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.hunks == {"app.py": [(1, 1, 1, 1)]}


def test_parse_patch_strips_context_from_hunk_extent():
    """A normally-generated unified diff carries context lines on each side of a real
    change -- the header's old_count/new_count include them, but the computed hunk
    must cover only the actual +/- lines, not the context padding."""
    patch = (
        "diff --git a/app.py b/app.py\n"
        "index abc123..def456 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -8,7 +8,7 @@ def foo():\n"
        " line6\n"
        " line7\n"
        " line8\n"
        "-old\n"
        "+new\n"
        " line10\n"
        " line11\n"
        " line12\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.hunks == {"app.py": [(11, 1, 11, 1)]}


def test_parse_patch_handles_multiple_runs_in_one_hunk():
    """Two separate changes inside ONE context-padded hunk become two separate,
    tightly-bounded entries -- not one entry spanning both plus the context between
    them."""
    patch = (
        "diff --git a/app.py b/app.py\n"
        "index abc123..def456 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,5 +1,5 @@\n"
        "-a1\n"
        "+a2\n"
        " ctx1\n"
        " ctx2\n"
        " ctx3\n"
        "-b1\n"
        "+b2\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.hunks == {"app.py": [(1, 1, 1, 1), (5, 1, 5, 1)]}


def test_parse_patch_pure_insertion_hunk_extent():
    """A pure insertion (old_count=0): the derived extent still matches gitscope.hunks's
    own ``-U0`` convention -- old_start is the preceding old line, new_start/new_count
    cover only the added line(s)."""
    patch = (
        "diff --git a/app.py b/app.py\n"
        "index abc123..def456 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,0 +2,1 @@\n"
        "+new\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.hunks == {"app.py": [(1, 0, 2, 1)]}


def test_parse_patch_body_line_shaped_like_a_file_header_is_not_misread():
    """An added line whose own content happens to start with '+++ b/...' must stay
    inside the hunk's run, never get misread as a new file's +++ header line."""
    patch = (
        "diff --git a/app.py b/app.py\n"
        "index abc123..def456 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-old\n"
        "+++ b/not_a_real_header\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.hunks == {"app.py": [(1, 1, 1, 1)]}
    assert "not_a_real_header" not in cs.changed


def test_parse_patch_hunks_keyed_by_the_rename_target():
    patch = (
        "diff --git a/old.py b/new.py\n"
        "similarity index 90%\n"
        "rename from old.py\n"
        "rename to new.py\n"
        "--- a/old.py\n"
        "+++ b/new.py\n"
        "@@ -5,1 +5,1 @@\n"
        "-x\n"
        "+y\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.hunks == {"new.py": [(5, 1, 5, 1)]}


def test_parse_patch_no_prefix_patch():
    """A ``--no-prefix`` patch (``git diff --no-prefix``) carries no ``a/``/``b/`` at
    all -- the bare path must be used as-is, not misread as a prefix + stripped
    path."""
    patch = (
        "diff --git app.py app.py\n"
        "index abc123..def456 100644\n"
        "--- app.py\n"
        "+++ app.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-old\n"
        "+new\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.changed == ["app.py"]


def test_parse_patch_mnemonic_prefix_patch():
    """``diff.mnemonicPrefix`` swaps ``a/``/``b/`` for ``i/``/``w/``/``c/``/``o/`` --
    all four must be recognized and stripped the same way."""
    patch = (
        "diff --git i/app.py w/app.py\n"
        "index abc123..def456 100644\n"
        "--- i/app.py\n"
        "+++ w/app.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-old\n"
        "+new\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.changed == ["app.py"]


def test_parse_patch_quoted_path_with_octal_escape():
    """A path with a non-ASCII byte is quoted and C-escaped per-byte by git --
    ``"b/caf\\303\\251.py"`` is the UTF-8 bytes of ``café.py``."""
    patch = (
        'diff --git "a/caf\\303\\251.py" "b/caf\\303\\251.py"\n'
        "index abc123..def456 100644\n"
        '--- "a/caf\\303\\251.py"\n'
        '+++ "b/caf\\303\\251.py"\n'
        "@@ -1,1 +1,1 @@\n"
        "-old\n"
        "+new\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.changed == ["café.py"]


def test_parse_patch_confines_an_escaping_path():
    """A patch's own paths are untrusted text -- one that climbs out of the repo via
    ``../`` must be dropped, never trusted the way git's own output already is."""
    patch = (
        "diff --git a/../../etc/passwd b/../../etc/passwd\n"
        "index abc123..def456 100644\n"
        "--- a/../../etc/passwd\n"
        "+++ b/../../etc/passwd\n"
        "@@ -1,1 +1,1 @@\n"
        "-old\n"
        "+new\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.changed == []
    assert cs.hunks == {}


def test_parse_patch_pure_insertion_anchor_with_surrounding_context():
    """A pure insertion embedded in a context-padded hunk (default -U-style padding):
    the derived tight extent must anchor on the line BEFORE it, matching what a real
    ``git diff -U0`` emits for the identical edit (inserting one line after old line 5
    of a 7-line file emits ``@@ -5,0 +6 @@``)."""
    patch = (
        "diff --git a/app.py b/app.py\n"
        "index abc123..def456 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -5,2 +5,3 @@ l4\n"
        " l5\n"
        "+NEW\n"
        " l6\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.hunks == {"app.py": [(5, 0, 6, 1)]}


def test_parse_patch_pure_deletion_anchor_with_surrounding_context():
    """The deletion mirror of the test above: deleting old line 6 of a 7-line file
    emits ``@@ -6 +5,0 @@``."""
    patch = (
        "diff --git a/app.py b/app.py\n"
        "index abc123..def456 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -5,3 +5,2 @@ l4\n"
        " l5\n"
        "-NEW\n"
        " l6\n"
    )
    cs = parse_patch(patch, _REPO)
    assert cs.hunks == {"app.py": [(6, 1, 5, 0)]}


def test_map_line_forward_unmodified_line_is_identity():
    assert map_line_forward([], 7) == 7


def test_map_line_forward_returns_none_inside_a_modified_hunk():
    assert map_line_forward([(3, 1, 3, 1)], 3) is None


def test_map_line_forward_shifts_a_line_after_an_insertion():
    # Real git -U0 header for "insert 15 lines after old line 10": old_start=10 is the
    # ANCHOR (the preceding, unaffected line) per git's own "-N,0" convention, not the
    # insertion point itself -- the new lines start right after it, at new_start=11.
    hs = [(10, 0, 11, 15)]
    assert map_line_forward(hs, 10) == 10
    assert map_line_forward(hs, 11) == 26
    assert map_line_forward(hs, 9) == 9


def test_old_region_modified_overlapping_a_deleted_or_changed_range():
    hs = [(5, 2, 5, 1)]  # old lines 5-6 modified/removed
    assert old_region_modified(hs, 4, 6) is True
    assert old_region_modified(hs, 7, 10) is False


def test_old_region_modified_insertion_strictly_inside_the_region():
    hs = [(5, 0, 5, 1)]  # pure insertion anchored at old line 5
    assert old_region_modified(hs, 3, 8) is True       # strictly inside (3, 8)
    # At the START boundary: an insertion anchored at the region's own first line is
    # still "after" that line, inside the region -- it counts.
    assert old_region_modified(hs, 5, 8) is True
    # At the END boundary: the anchor is the region's own LAST line, so the insertion
    # lands right after the region, not inside it -- no padding, it does not count.
    assert old_region_modified(hs, 1, 5) is False


def test_new_region_modified_mirrors_old_region_modified_on_the_new_side():
    hs = [(5, 1, 8, 2)]  # old line 5 replaced by new lines 8-9
    assert new_region_modified(hs, 7, 9) is True
    assert new_region_modified(hs, 1, 4) is False


# ---------------------------------------------------------------------------
# A tracked non-UTF-8 (binary or otherwise) file must never crash _git() -- it
# decodes best-effort, leaving the caller to treat the result as "no hunks" /
# "unknown".
# ---------------------------------------------------------------------------

def test_file_line_count_tolerates_a_non_utf8_blob(tmp_path):
    (tmp_path / "blob.bin").write_bytes(b"binary \xfc content\n")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "blob.bin").write_bytes(b"binary \xfc content, changed\n")

    count = _file_line_count(tmp_path, base_sha, "blob.bin")
    assert count is not None


def test_hunks_tolerates_a_true_binary_file_without_raising(tmp_path):
    # A NUL byte is what makes git itself classify a blob as binary (unlike a lone
    # non-UTF-8 byte, which git still diffs as text -- see the test below).
    (tmp_path / "blob.bin").write_bytes(b"binary \x00 content\n")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "blob.bin").write_bytes(b"binary \x00 content, changed\n")

    # git prints "Binary files ... differ" for this pair, not hunk headers.
    assert hunks(tmp_path, base_sha, "blob.bin") == []


def test_hunks_tolerates_a_non_utf8_text_blob_without_raising(tmp_path):
    # A single non-UTF-8 byte with no NUL: git still treats this as text and emits a
    # real hunk whose content line carries the raw byte.
    (tmp_path / "blob.bin").write_bytes(b"binary \xfc content\n")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "blob.bin").write_bytes(b"binary \xfc content, changed\n")

    assert hunks(tmp_path, base_sha, "blob.bin") == [(1, 1, 1, 1)]


def test_line_map_tolerates_a_true_binary_file_without_raising(tmp_path):
    (tmp_path / "blob.bin").write_bytes(b"binary \x00 content\n")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    (tmp_path / "blob.bin").write_bytes(b"binary \x00 content, changed\n")

    line_map(tmp_path, base_sha, "blob.bin")


# ---------------------------------------------------------------------------
# Hunks that change more than blank or comment lines
# ---------------------------------------------------------------------------

def test_hunks_with_resolution_drops_comment_and_blank_only_hunks(tmp_path):
    lines = [f"line{i} = {i}\n" for i in range(1, 21)]
    lines[17] = "# old note\n"
    (tmp_path / "a.py").write_text("".join(lines), encoding="utf-8")
    _git_init(tmp_path)
    base_sha = resolve_commit(tmp_path, "HEAD")
    lines.insert(4, "# a note\n\n")        # comment + blank above old line 5
    lines[7 + 1] = "# line8 = 8\n"         # comment a statement out: it removes code
    lines[11 + 1] = "line12 = 99\n"        # rewrite old line 12 (shifted by the insert)
    lines[17 + 1] = "# new note\n"         # edit one comment into another
    lines.append("\x0cextra = 1\n")        # code after a form feed
    (tmp_path / "a.py").write_text("".join(lines), encoding="utf-8")

    all_hunks, code_hunks = hunks_with_resolution(tmp_path, base_sha, "a.py")

    assert all_hunks == [(4, 0, 5, 2), (8, 1, 10, 1), (12, 1, 14, 1), (18, 1, 20, 1),
                         (20, 0, 23, 1)]
    assert code_hunks == [(8, 1, 10, 1), (12, 1, 14, 1), (20, 0, 23, 1)]
    assert hunks(tmp_path, base_sha, "a.py") == all_hunks


def test_parse_patch_collects_resolution_hunks_per_run():
    patch = (
        "diff --git a/svc/A.java b/svc/A.java\n"
        "--- a/svc/A.java\n"
        "+++ b/svc/A.java\n"
        "@@ -3,6 +3,8 @@\n"
        " ctx\n"
        "+// a note\n"
        "+\n"
        " ctx\n"
        " ctx\n"
        "-old();\n"
        "+new();\n"
        " ctx\n"
        " ctx\n"
        "diff --git a/svc/B.java b/svc/B.java\n"
        "--- a/svc/B.java\n"
        "+++ b/svc/B.java\n"
        "@@ -1,0 +2,1 @@\n"
        "+/* only a comment */\n"
        "diff --git a/svc/C.java b/svc/C.java\n"
        "--- a/svc/C.java\n"
        "+++ b/svc/C.java\n"
        "@@ -1,0 +2,1 @@\n"
        "+\x0cdoIt();\n"
    )

    cs = parse_patch(patch, _REPO)

    assert cs.hunks["svc/A.java"] == [(3, 0, 4, 2), (6, 1, 8, 1)]
    assert cs.resolution_hunks["svc/A.java"] == [(6, 1, 8, 1)]
    assert cs.hunks["svc/B.java"] == [(1, 0, 2, 1)]
    assert cs.resolution_hunks["svc/B.java"] == []
    assert cs.resolution_hunks["svc/C.java"] == [(1, 0, 2, 1)]
