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

"""Repo-relative file references in diff capture are confined to the repo.

``snapshot_files`` and ``synth_unified_diff`` take file references that originate
from the scan ``Finding`` and from LLM/plugin-controlled ``verdict.changes`` /
``files_touched``. An absolute path, a ``../`` traversal, or an in-repo symlink
resolving outside the tree must NOT read host or CI-workspace files into the
snapshot or the synthesized diff artifact (CWE-22). These tests assert each
escape is refused (fails closed) while ordinary in-repo files still work.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

from vvaharness.remediation_agent.artifacts.diff import (
    _resolve_ref,
    _safe_repo_path,
    capture_git_diff,
    snapshot_files,
    synth_unified_diff,
)
from vvaharness.remediation_agent.policy.revert import revert_files
from vvaharness.util.git_hardening import HostGit


def test_safe_repo_path_accepts_in_repo(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "x.py").write_text("ok\n")
    p = _safe_repo_path(repo, "app/x.py:10-12")  # location suffix tolerated
    assert p is not None
    assert p == (repo / "app" / "x.py").resolve()


def test_safe_repo_path_rejects_absolute(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("secret\n")
    assert _safe_repo_path(repo, str(outside)) is None


def test_safe_repo_path_rejects_dotdot(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "secret.txt").write_text("secret\n")
    assert _safe_repo_path(repo, "../secret.txt") is None


def test_safe_repo_path_rejects_symlink_escape(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "real.txt"
    outside.write_text("secret\n")
    (repo / "link.txt").symlink_to(outside)
    assert _safe_repo_path(repo, "link.txt") is None


def test_safe_repo_path_rejects_unc_and_drive(tmp_path: Path) -> None:
    """UNC and Windows drive-letter refs are host-rooted and must be
    rejected on ANY platform — Path.is_absolute() only flags them when running
    on Windows, so a Windows-style ref slips through on a POSIX runner."""
    repo = tmp_path / "repo"
    repo.mkdir()
    for ref in (r"\\attacker\share\x", "//attacker/share/x",
                r"C:\Windows\System32\x", "C:/Windows/x", "D:rel"):
        assert _safe_repo_path(repo, ref) is None, ref


def test_capture_git_diff_drops_unsafe_paths(tmp_path: Path, monkeypatch) -> None:
    """capture_git_diff must confine every ref to the repo before it
    reaches a git pathspec. An absolute / UNC / drive-letter / ../ ref (e.g.
    ``\\\\attacker\\share`` — an outbound SMB auth leak on a Windows runner)
    must never appear in the ``git add`` / ``git diff`` argv; only the in-repo
    file survives."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "x.py").write_text("v=1\n")
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True,
                   capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t",
                    "-c", "user.name=t", "commit", "-qm", "init"],
                   check=True, capture_output=True)
    (repo / "app" / "x.py").write_text("v=2\n")   # a real change to diff

    seen: list[list[str]] = []
    real_run = subprocess.run

    def spy(cmd, *a, **k):
        seen.append(list(cmd))
        return real_run(cmd, *a, **k)

    monkeypatch.setattr(
        "vvaharness.remediation_agent.artifacts.diff.gitcapture.subprocess.run",
        spy)

    malicious = [r"\\attacker\share\x", "//attacker/share/x",
                 r"C:\Windows\System32\x", "/etc/passwd", "../escape"]
    capture_git_diff(repo, ["app/x.py", *malicious])

    argv = [tok for cmd in seen for tok in cmd]
    for bad in malicious:
        assert bad not in argv, f"unsafe ref reached git argv: {bad!r}"
    assert "app/x.py" in argv          # the legit in-repo path WAS scoped


def test_capture_git_diff_pins_deterministic_safe_git_options(
    tmp_path: Path, monkeypatch
) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "x.py").write_text("v=2\n")
    calls: list[tuple[list[str], dict]] = []

    def fake_run(cmd, *args, **kwargs):
        calls.append((list(cmd), kwargs))
        stdout = "true\n" if "rev-parse" in cmd else ""
        if "diff" in cmd:
            stdout = "diff --git a/app/x.py b/app/x.py\n"
        if not kwargs.get("text"):
            return subprocess.CompletedProcess(cmd, 0, stdout=stdout.encode(), stderr=b"")
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(
        "vvaharness.remediation_agent.artifacts.diff.gitcapture.subprocess.run",
        fake_run,
    )

    # `host_git` reads the target's git config through the same `subprocess.run`; its own tests
    # cover that, and this one pins only the options `capture_git_diff` adds on top.
    monkeypatch.setattr(
        "vvaharness.remediation_agent.artifacts.diff.gitcapture.host_git",
        lambda _repo: HostGit(["git", "-C", str(repo)], {}),
    )

    assert capture_git_diff(repo, ["app/x.py"]) is not None
    assert all(kwargs["env"]["LC_ALL"] == "C" for _, kwargs in calls)
    assert all("color.ui=false" in command for command, _ in calls)
    diff_command = next(command for command, _ in calls if "diff" in command)
    assert "--no-ext-diff" in diff_command
    # --no-textconv: a textconv program named by the target's git config must not run.
    # --relative: headers name repo-relative paths when repo is below the git toplevel
    assert diff_command[-5:] == ["--no-ext-diff", "--no-textconv", "--relative", "--", "app/x.py"]


def test_snapshot_skips_absolute_path(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP SECRET\n")
    snap = snapshot_files(repo, [str(outside)])
    # The out-of-repo file is neither read nor recorded under any key.
    assert snap == {}
    assert "TOP SECRET" not in "".join(str(v) for v in snap.values())


def test_snapshot_skips_dotdot_but_keeps_in_repo(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "ok.py").write_text("clean\n")
    (tmp_path / "secret.txt").write_text("secret\n")
    snap = snapshot_files(repo, ["../secret.txt", "app/ok.py"])
    assert "app/ok.py" in snap and snap["app/ok.py"] == "clean\n"
    assert all("secret" not in (v or "") for v in snap.values())


def test_snapshot_skips_symlink_escape(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "real.txt"
    outside.write_text("secret\n")
    (repo / "link.txt").symlink_to(outside)
    snap = snapshot_files(repo, ["link.txt"])
    assert snap == {}


def test_synth_diff_does_not_read_out_of_repo_extra_file(tmp_path: Path) -> None:
    """An LLM-reported ``extra_files`` entry pointing outside the repo must not
    have its contents pulled into the synthesized diff."""
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("SECRET CONTENTS\n")
    diff = synth_unified_diff(repo, before={}, extra_files=[str(outside)])
    # No in-repo change + escape refused → nothing to diff.
    assert diff is None


def test_synth_diff_renders_in_repo_change(tmp_path: Path) -> None:
    """A genuine in-repo edit still produces a diff (escapes are dropped, not
    fatal)."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "x.py").write_text("new line\n")
    outside = tmp_path / "secret.txt"
    outside.write_text("SECRET\n")
    diff = synth_unified_diff(
        repo,
        before={"app/x.py": "old line\n"},
        extra_files=[str(outside), "app/x.py"],
    )
    assert diff is not None
    assert "app/x.py" in diff
    assert "new line" in diff
    # The out-of-repo file's contents never leak into the diff.
    assert "SECRET" not in diff


# ------------------------------------------- a leading "/" names the repo root
def _repo_with_app(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app.py").write_text("v=1\n")
    (repo / "app" / "x.py").write_text("x=1\n")
    return repo


def test_a_leading_slash_is_read_as_the_repo_root(tmp_path: Path) -> None:
    """``/app.py`` is how a model writes "the file at the repo root", not a host path."""
    repo = _repo_with_app(tmp_path)

    assert _safe_repo_path(repo, "/app.py") == (repo / "app.py").resolve()
    assert _safe_repo_path(repo, "/app.py:12") == (repo / "app.py").resolve()
    assert _safe_repo_path(repo, "/app/x.py:3-9") == (repo / "app" / "x.py").resolve()


def test_a_rooted_reference_to_a_file_not_yet_created_stays_in_the_repo(tmp_path: Path) -> None:
    repo = _repo_with_app(tmp_path)
    ref = "/vvah_leading_slash_probe_new.py"
    assert not Path(ref).exists()

    assert _safe_repo_path(repo, ref) == (repo / "vvah_leading_slash_probe_new.py").resolve()


def test_resolve_ref_labels_a_rooted_reference_without_the_slash(tmp_path: Path) -> None:
    repo = _repo_with_app(tmp_path)

    assert _resolve_ref(repo, "/app.py:10")[0] == "app.py"
    assert _resolve_ref(repo, "/app/x.py")[0] == "app/x.py"
    assert _resolve_ref(repo, "app.py")[0] == "app.py"


def test_an_absolute_path_inside_the_repo_is_accepted_with_a_relative_label(tmp_path: Path) -> None:
    repo = _repo_with_app(tmp_path)

    label, path = _resolve_ref(repo, str(repo / "app" / "x.py"))

    assert label == "app/x.py"
    assert path == (repo / "app" / "x.py").resolve()


def test_a_rooted_reference_naming_a_host_file_is_still_refused(tmp_path: Path) -> None:
    """The reinterpretation stops at anything that exists outside the repo."""
    repo = _repo_with_app(tmp_path)
    outside = tmp_path / "secret.txt"
    outside.write_text("secret\n")

    assert _safe_repo_path(repo, str(outside)) is None
    assert _safe_repo_path(repo, f"{outside}:1") is None
    assert _safe_repo_path(repo, "/") is None
    assert _safe_repo_path(repo, str(repo)) is None


def test_a_rooted_reference_cannot_climb_out_of_the_repo(tmp_path: Path) -> None:
    repo = _repo_with_app(tmp_path)
    (tmp_path / "secret.txt").write_text("secret\n")

    for ref in ("/../secret.txt", "/app/../../secret.txt", "/./../secret.txt"):
        assert _safe_repo_path(repo, ref) is None, ref


def test_a_rooted_reference_through_a_symlink_out_of_the_repo_is_refused(tmp_path: Path) -> None:
    repo = _repo_with_app(tmp_path)
    outside = tmp_path / "real.txt"
    outside.write_text("secret\n")
    (repo / "link.txt").symlink_to(outside)

    assert _safe_repo_path(repo, "/link.txt") is None
    assert _safe_repo_path(repo, str(repo / "link.txt")) is None


def test_unc_and_drive_references_are_refused_even_with_a_leading_slash(tmp_path: Path) -> None:
    repo = _repo_with_app(tmp_path)

    for ref in ("//attacker/share/x", "///attacker/x", "/\\attacker/x", r"\\attacker\share\x",
                "C:/Windows/x", "/C:/Windows/x:1"):
        resolved = _resolve_ref(repo, ref)
        # ``/C:/Windows/x`` is a plain rooted path, read as a (nonexistent) in-repo file; it must
        # never be treated as a drive, and nothing may leave the repo.
        assert resolved is None or resolved[1].is_relative_to(repo.resolve()), ref
    for ref in ("//attacker/share/x", "///attacker/x", r"\\attacker\share\x", "C:/Windows/x"):
        assert _resolve_ref(repo, ref) is None, ref


def test_snapshot_files_reads_a_rooted_reference_under_its_repo_relative_name(tmp_path: Path) -> None:
    repo = _repo_with_app(tmp_path)

    snap = snapshot_files(repo, ["/app.py", "app.py", "/app/x.py"])

    assert snap == {"app.py": "v=1\n", "app/x.py": "x=1\n"}


def test_snapshot_files_still_drops_an_escape(tmp_path: Path) -> None:
    repo = _repo_with_app(tmp_path)
    (tmp_path / "secret.txt").write_text("secret\n")

    assert snapshot_files(repo, [str(tmp_path / "secret.txt"), "/../secret.txt"]) == {}


def test_synth_diff_for_a_rooted_reference_matches_the_plain_one(tmp_path: Path) -> None:
    """The reported failure: ``/app.py`` was refused and the fix produced no diff."""
    repo = _repo_with_app(tmp_path)

    rooted = synth_unified_diff(repo, {}, ["/app.py"])

    assert rooted is not None
    assert rooted == synth_unified_diff(repo, {}, ["app.py"])
    assert "//app.py" not in rooted
    assert "b/app.py" in rooted


def test_synth_diff_pairs_a_rooted_reference_with_its_pre_edit_snapshot(tmp_path: Path) -> None:
    repo = _repo_with_app(tmp_path)
    before = snapshot_files(repo, ["/app.py"])
    (repo / "app.py").write_text("v=2\n")

    diff = synth_unified_diff(repo, before, ["/app.py"])

    assert diff is not None
    assert "-v=1" in diff and "+v=2" in diff
    assert diff.count("diff --git") == 1, "the snapshot key and the rooted reference are one file"


def test_synth_diff_still_refuses_an_escape_next_to_a_rooted_reference(tmp_path: Path) -> None:
    repo = _repo_with_app(tmp_path)
    (tmp_path / "secret.txt").write_text("secret\n")

    diff = synth_unified_diff(repo, {}, ["/app.py", str(tmp_path / "secret.txt"), "/../secret.txt"])

    assert diff is not None
    assert "secret" not in diff
    assert "b/app.py" in diff


def test_revert_files_restores_a_rooted_reference_inside_the_repo_only(tmp_path: Path,
                                                                       monkeypatch) -> None:
    """``repo / "/app.py"`` is the host path ``/app.py``; revert must write and unlink the repo file."""
    repo = _repo_with_app(tmp_path)
    (repo / "app.py").write_text("edited\n")
    (repo / "created.py").write_text("agent made me\n")
    touched: list[Path] = []
    real_write, real_unlink = Path.write_text, Path.unlink

    def spy_write(self, *args, **kwargs):
        touched.append(Path(self))
        return real_write(self, *args, **kwargs)

    def spy_unlink(self, *args, **kwargs):
        touched.append(Path(self))
        return real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", spy_write)
    monkeypatch.setattr(Path, "unlink", spy_unlink)

    reverted = revert_files(repo, ["/app.py", "/created.py"], {"app.py": "v=1\n", "created.py": None})

    assert sorted(reverted) == ["app.py", "created.py"]
    assert (repo / "app.py").read_text() == "v=1\n"
    assert not (repo / "created.py").exists()
    assert touched and all(p.resolve().is_relative_to(repo.resolve()) for p in touched), touched


def test_revert_files_still_refuses_a_host_file(tmp_path: Path) -> None:
    repo = _repo_with_app(tmp_path)
    outside = tmp_path / "secret.txt"
    outside.write_text("keep me\n")

    assert revert_files(repo, [str(outside), "/../secret.txt"], {"secret.txt": None}) == []
    assert outside.read_text() == "keep me\n"
