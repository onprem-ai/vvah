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

"""_ScopedReadBackend's path jail: a traversal attempt or a genuine root escape must
come back as ``error=...``, never a raised exception (which would kill the whole
deepagents session) — and a legitimate filename that merely CONTAINS '..' as a
substring, like a Next.js 'pages/[...slug].tsx' dynamic route, must stay readable.

_StockReadBackend (the frozen S10/S11 backend) shares the exact same _PathJail
mixin, so its tests below assert the identical crash-proofing — plus that it
narrows no inventory scope and writes still work (S10 fix mode needs them),
but it refuses version-control metadata and harness output (S10/S11 never
read them)."""
from __future__ import annotations

from pathlib import Path

from vvaharness.backends.harness.deepagents.options.filesystem import (
    _ScopedReadBackend,
    _StockReadBackend,
)
from vvaharness.util.counters import COUNTERS


def _backend(root: Path) -> _ScopedReadBackend:
    return _ScopedReadBackend(root_dir=root, virtual_mode=True)


def test_bracketed_slug_filename_is_readable(tmp_path: Path):
    (tmp_path / "pages").mkdir()
    target = tmp_path / "pages" / "[...slug].tsx"
    target.write_text("export default function Page() {}\n")

    result = _backend(tmp_path).read("/pages/[...slug].tsx")

    assert result.error is None
    assert "export default" in result.file_data["content"]


def test_traversal_component_is_refused_not_raised(tmp_path: Path):
    before = COUNTERS.get("deepagents_path_jail_refused")
    backend = _backend(tmp_path)

    read_result = backend.read("../etc/passwd")
    glob_result = backend.glob("*", "../x")
    ls_result = backend.ls("../x")

    assert read_result.error is not None
    assert glob_result.error is not None
    assert ls_result.error is not None
    assert COUNTERS.get("deepagents_path_jail_refused") > before


def test_traversal_read_counts_one_jail_refusal(tmp_path: Path):
    for backend in (_backend(tmp_path), _stock_backend(tmp_path)):
        before = COUNTERS.get("deepagents_path_jail_refused")

        assert backend.read("../etc/passwd").error is not None

        assert COUNTERS.get("deepagents_path_jail_refused") == before + 1


def test_tilde_path_is_refused(tmp_path: Path):
    # vpath is always "/"-prefixed before the tilde check runs, so the check must
    # look at the ORIGINAL key — otherwise `vpath.startswith("~")` can never fire.
    before = COUNTERS.get("deepagents_path_jail_refused")
    backend = _backend(tmp_path)

    result = backend.read("~/.ssh/id_rsa")

    assert result.error is not None
    assert COUNTERS.get("deepagents_path_jail_refused") > before


def test_grep_refusal_is_an_error_not_a_silent_empty_result(tmp_path: Path):
    result = _backend(tmp_path).grep(pattern="x", path="../x")
    assert result.error is not None
    assert result.matches == []


def test_symlink_escape_is_still_refused_after_component_fix(tmp_path: Path):
    outside = tmp_path.parent / f"{tmp_path.name}-outside-secret.txt"
    outside.write_text("do-not-leak")
    root = tmp_path / "root"
    root.mkdir()
    (root / "link.txt").symlink_to(outside)

    result = _backend(root).read("/link.txt")

    assert result.error is not None
    outside.unlink()


def test_upload_files_is_refused_like_every_other_write(tmp_path: Path):
    results = _backend(tmp_path).upload_files([("blob.bin", b"data")])
    assert len(results) == 1
    assert results[0].path == "blob.bin"
    assert results[0].error is not None
    assert not (tmp_path / "blob.bin").exists()


def _stock_backend(root: Path) -> _StockReadBackend:
    return _StockReadBackend(root_dir=root, virtual_mode=True)


def test_stock_backend_traversal_is_refused_not_raised(tmp_path: Path):
    """The crash this item fixes: before _PathJail, this raised ValueError
    straight out of the stock FilesystemBackend and killed the whole S10/S11
    agent session instead of coming back as a tool error."""
    before = COUNTERS.get("deepagents_path_jail_refused")
    backend = _stock_backend(tmp_path)

    read_result = backend.read("../etc/passwd")
    glob_result = backend.glob("*", "../x")
    ls_result = backend.ls("../x")

    assert read_result.error is not None
    assert glob_result.error is not None
    assert ls_result.error is not None
    assert COUNTERS.get("deepagents_path_jail_refused") > before


def test_stock_backend_bracketed_slug_filename_is_readable(tmp_path: Path):
    (tmp_path / "pages").mkdir()
    target = tmp_path / "pages" / "[...slug].tsx"
    target.write_text("export default function Page() {}\n")

    result = _stock_backend(tmp_path).read("/pages/[...slug].tsx")

    assert result.error is None
    assert "export default" in result.file_data["content"]


def test_stock_backend_symlink_escape_is_still_refused(tmp_path: Path):
    outside = tmp_path.parent / f"{tmp_path.name}-outside-secret.txt"
    outside.write_text("do-not-leak")
    root = tmp_path / "root"
    root.mkdir()
    (root / "link.txt").symlink_to(outside)

    result = _stock_backend(root).read("/link.txt")

    assert result.error is not None
    outside.unlink()


def test_stock_backend_refuses_vcs_and_harness_output_keeps_source(tmp_path: Path):
    """The stock backend keeps full source reach, but refuses version-control
    metadata and harness output — S10/S11 never read those — and still serves
    everything else, including an operator-excluded directory and a deepagents
    offload file, exactly as the un-jailed FilesystemBackend did before."""
    denied = (".git/config", ".SVN/entries", "security-remediation/01_x/evidence/triage.json")
    kept = ("excluded/notes.md", "large_tool_results/x")
    for rel in (*denied, *kept):
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("needle\n", encoding="utf-8")
    backend = _stock_backend(tmp_path)

    for rel in denied:
        result = backend.read(f"/{rel}")
        assert result.error is not None
        # Matches the sdk route's own wording, not the inventory-scope text: S10/S11 have
        # no file inventory, so "not in the scanned file inventory" would be false here.
        assert "never readable in a remediation/validation session" in result.error

    denied_tops = {".git", ".svn", "security-remediation"}
    grep_tops = {m["path"].lstrip("/").split("/", 1)[0].lower()
                 for m in backend.grep("needle").matches}
    glob_tops = {m["path"].lstrip("/").split("/", 1)[0].lower()
                 for m in backend.glob("**/*").matches}
    assert not (grep_tops & denied_tops)
    assert not (glob_tops & denied_tops)

    ls_names = {e["path"].strip("/").lower() for e in backend.ls("/").entries}
    assert not (ls_names & denied_tops)

    for rel in kept:
        assert backend.read(f"/{rel}").error is None


def test_stock_backend_write_access_still_works(tmp_path: Path):
    """S10 fix mode needs the stock backend to actually write — _PathJail must
    not have accidentally routed it through _NoWriteBackend's refusal."""
    backend = _stock_backend(tmp_path)
    result = backend.write("new.txt", "hello\n")
    assert result.error is None
    assert (tmp_path / "new.txt").read_text() == "hello\n"


def test_stock_backend_edit_restores_crlf_on_a_crlf_file(tmp_path: Path):
    """FilesystemBackend.edit() reads with universal newlines (CRLF ->
    LF in memory) and writes back with newline="" (no translation), so editing
    one line of a CRLF file used to rewrite the WHOLE file as LF. Only the
    actually-changed line may differ now; every other line must stay
    byte-identical, CRLF terminator included."""
    target = tmp_path / "app.py"
    original = b"import os\r\nquery = old\r\nprint(query)\r\n"
    target.write_bytes(original)
    backend = _stock_backend(tmp_path)

    result = backend.edit("app.py", "query = old", "query = fixed")
    assert result.error is None

    written = target.read_bytes()
    assert written == b"import os\r\nquery = fixed\r\nprint(query)\r\n"
    # Every line still ends CRLF; no bare LF anywhere.
    assert b"\n" not in written.replace(b"\r\n", b"")
    # The untouched lines are byte-for-byte the originals, not just text-equal.
    assert written.splitlines(keepends=True)[0] == original.splitlines(keepends=True)[0]
    assert written.splitlines(keepends=True)[2] == original.splitlines(keepends=True)[2]


def test_stock_backend_write_restores_crlf_when_overwriting_a_crlf_file(tmp_path: Path):
    """Same restoration for the Write tool's full-file overwrite, not just Edit."""
    target = tmp_path / "svc.py"
    target.write_bytes(b"a = 1\r\nb = 2\r\n")
    backend = _stock_backend(tmp_path)

    # The agent's content arrives LF-only, as deepagents' own read/edit cycle produces.
    result = backend.write("svc.py", "a = 1\nb = 3\n")
    assert result.error is None
    assert target.read_bytes() == b"a = 1\r\nb = 3\r\n"


def test_stock_backend_edit_leaves_an_lf_file_as_lf(tmp_path: Path):
    """The common case (no CRLF involved) must see zero behavior change."""
    target = tmp_path / "app.py"
    target.write_bytes(b"a = 1\nb = 2\n")
    backend = _stock_backend(tmp_path)

    result = backend.edit("app.py", "b = 2", "b = 3")
    assert result.error is None
    assert target.read_bytes() == b"a = 1\nb = 3\n"


def test_stock_backend_edit_does_not_touch_a_mixed_eol_file(tmp_path: Path):
    """A file that already mixes CRLF and bare LF is not a single convention to
    restore — left exactly as the underlying backend wrote it rather than
    guessing. (A no-op is the safe default.)"""
    target = tmp_path / "mixed.py"
    target.write_bytes(b"a = 1\r\nb = 2\n")
    backend = _stock_backend(tmp_path)

    result = backend.edit("mixed.py", "b = 2", "b = 3")
    assert result.error is None
    assert target.read_bytes() == b"a = 1\nb = 3\n"  # untouched: FilesystemBackend's own LF write


def test_stock_backend_edit_bumps_crlf_restored_counter(tmp_path: Path):
    target = tmp_path / "app.py"
    target.write_bytes(b"a = 1\r\nb = 2\r\n")
    backend = _stock_backend(tmp_path)
    before = COUNTERS.get("deepagents_crlf_restored")

    assert backend.edit("app.py", "b = 2", "b = 3").error is None

    assert COUNTERS.get("deepagents_crlf_restored") == before + 1


def test_stock_backend_refuses_writes_that_resolve_into_the_deny_set(tmp_path: Path):
    """edit/write must not reach what read refuses: by name, or through a link."""
    (tmp_path / "security-scan").mkdir()
    (tmp_path / "security-scan" / "report.md").write_text("needle\n", encoding="utf-8")
    (tmp_path / ".git").mkdir()
    (tmp_path / "scan").symlink_to(tmp_path / "security-scan")
    (tmp_path / "meta").symlink_to(tmp_path / ".git")
    backend = _stock_backend(tmp_path)

    for result in (
        backend.edit("/security-scan/report.md", "needle", "needle"),
        backend.write("/security-scan/report.md", "overwritten\n"),
        backend.write("/scan/report.md", "overwritten\n"),
        backend.write("/meta/config", "[core]\n"),
        backend.delete("/scan/report.md"),
    ):
        assert result.error is not None

    uploads = backend.upload_files([("/scan/x.md", b"x"), ("/ok.txt", b"ok")])
    assert [u.error is not None for u in uploads] == [True, False]
    assert (tmp_path / "security-scan" / "report.md").read_text(encoding="utf-8") == "needle\n"
    assert not (tmp_path / ".git" / "config").exists()
