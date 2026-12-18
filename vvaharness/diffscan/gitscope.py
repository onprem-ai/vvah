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

"""Read-only git plumbing for diff scope: changed files and ancestry."""
# Also an old-line -> new-line map (``line_map``) and a standalone patch
# parser (``parse_patch``). Extracted from
# ``remediation_agent/artifacts/diff/gitcapture.py``'s hardened conventions
# (argv-only, tiered timeouts, locale pinning, path confinement) rather than
# reinventing them. Every git call runs through ``host_git``, so a program the
# target's own git config names (fsmonitor, a filter, a textconv) never runs.
# The real git index is never touched:
# ``changed_files`` reuses ``gitcapture``'s throwaway-index technique (a
# disposable copy, written outside the repo, discarded on exit) only to make
# rename detection see an as-yet-untracked rename pair; every other operation
# here is pure read.
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path

from vvaharness.diffscan.noncode import is_noncode_line
from vvaharness.remediation_agent.artifacts.diff.paths import _safe_repo_path
from vvaharness.util import logs
from vvaharness.util.git_hardening import GitHardeningError, HostGit, host_git

log = logs.get_logger(__name__)

# A leading "-" would be read as a flag by git itself (argument injection); a ref must
# look like a ref, not an option.
_HOSTILE_REF = re.compile(r"^-")


class GitScopeError(ValueError):
    """A git operation needed for diff scoping failed or was refused."""


#: The hardened git per repo while a :func:`hardened_session` is open; ``None`` outside one.
_session: ContextVar[dict[Path, HostGit] | None] = ContextVar("gitscope_session", default=None)


@contextmanager
def hardened_session() -> Iterator[None]:
    """Read each repo's git configuration once for the calls inside, not once per call."""
    # ``host_git`` spawns a git process to list the config; a loop over every changed file would
    # otherwise double its git spawns. Outside a session every call still reads it afresh.
    token = _session.set({})
    try:
        yield
    finally:
        _session.reset(token)


def _hardened(repo: Path) -> HostGit:
    """The argv prefix and environment to run host git on *repo*, a target that may be hostile."""
    cache = _session.get()
    key = Path(repo).resolve()
    if cache is not None and key in cache:
        return cache[key]
    try:
        hardened = host_git(repo)
    except GitHardeningError as exc:
        raise GitScopeError(str(exc)) from exc
    if cache is not None:
        cache[key] = hardened
    return hardened


def _git(repo: Path, *args: str, timeout: int,
         env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    # *env* is layered on the hardened environment, which drops every ``GIT_*`` variable.
    hardened = _hardened(repo)
    cmd = [*hardened.argv, "-c", "color.ui=false", *args]
    # Decode best-effort rather than raising on a non-UTF-8 blob (e.g. a tracked
    # binary file) -- callers already treat unparseable output as "no hunks".
    return subprocess.run(  # noqa: S603 — argv-only, never shell=True; git is on PATH
        cmd, capture_output=True, text=True, timeout=timeout, check=False,
        env={**hardened.env, "LC_ALL": "C", **(env or {})}, encoding="utf-8", errors="replace")


def _require_ref(ref: str | None) -> str:
    ref = (ref or "").strip()
    if not ref or _HOSTILE_REF.match(ref):
        raise GitScopeError(f"refusing ref {ref!r}: empty or flag-shaped")
    return ref


def resolve_commit(repo: Path, ref: str | None) -> str:
    """Resolve *ref* to a full commit SHA, confined to a real commit object."""
    ref = _require_ref(ref)
    out = _git(repo, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}",
              timeout=15)
    sha = out.stdout.strip()
    if out.returncode != 0 or not sha:
        raise GitScopeError(f"{ref!r} does not resolve to a commit in {repo}: "
                            f"{out.stderr.strip()}")
    return sha


def is_ancestor(repo: Path, ancestor: str, descendant: str) -> bool:
    """Whether *ancestor* is reachable from *descendant* (or equal to it)."""
    out = _git(repo, "merge-base", "--is-ancestor",
              _require_ref(ancestor), _require_ref(descendant), timeout=15)
    return out.returncode == 0


#: One unified-diff hunk header: (old_start, old_count, new_start, new_count).
#: ``old_count``/``new_count`` are already defaulted to 1 when the header
#: omitted the comma -- callers never need to re-apply that rule.
Hunk = tuple[int, int, int, int]


@dataclass
class ChangeSet:
    """A changed-file set, repo-relative POSIX paths, confined to *repo*."""
    changed: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    renames: dict[str, str] = field(default_factory=dict)   # old -> new
    #: Only ever populated by ``parse_patch`` (``--diff-file`` mode) -- ``changed_files``
    #: (the git-based path) never fills this; ``plan.finalize`` computes those hunks
    #: itself, from the repo, once the final hunk basis is settled.
    hunks: dict[str, list[Hunk]] = field(default_factory=dict)
    #: ``hunks`` narrowed to the ones that change more than blank or comment lines, filled
    #: alongside it. A file with hunks but none of this kind maps to an empty list.
    resolution_hunks: dict[str, list[Hunk]] = field(default_factory=dict)


def _confine(repo: Path, rel: str) -> str | None:
    safe = _safe_repo_path(repo, rel)
    if safe is None:
        return None
    return safe.relative_to(repo.resolve()).as_posix()


def _parse_name_status_z(stdout: str) -> list[tuple[str, str, str | None]]:
    """Parse ``git diff -z --name-status`` output into ``(status, path, new_path)`` triples."""
    # Each record is its OWN NUL-delimited token -- the status token (e.g.
    # ``M``, ``D``, ``R100``) never shares a token with the path, and a
    # rename/copy record is three tokens: status, old path, new path.
    records = [r for r in stdout.split("\0") if r != ""]
    out: list[tuple[str, str, str | None]] = []
    i, n = 0, len(records)
    while i < n:
        status = records[i]
        i += 1
        if i >= n:
            break
        path = records[i]
        i += 1
        new_path: str | None = None
        if status[:1] in ("R", "C") and i < n:
            new_path = records[i]
            i += 1
        out.append((status, path, new_path))
    return out


def _git_dir(repo: Path) -> Path:
    gd = _git(repo, "rev-parse", "--git-dir", timeout=15)
    if gd.returncode != 0 or not gd.stdout.strip():
        raise GitScopeError(f"{repo} is not inside a git work tree")
    git_dir = Path(gd.stdout.strip())
    return git_dir if git_dir.is_absolute() else (repo / git_dir).resolve()


def _diff_name_status_unstaged(repo: Path, base: str) -> subprocess.CompletedProcess[str]:
    """``git diff --name-status -M <base> -- .`` of the working tree, staging nothing."""
    # This is the reliable primary signal: a plain ``git add`` into any index
    # (including a throwaway copy) is "racy git" -- when a file's mtime lands
    # in the same filesystem-timestamp tick as the index entry it's
    # replacing, git's own stat-cache optimization can skip rehashing it and
    # silently report no change. An unstaged ``git diff`` never consults the
    # index's stat cache for the working-tree side, so it isn't racy.
    #
    # ``--relative`` both scopes the diff to *repo* and reports paths relative to it, not
    # to the git toplevel -- without it, a *repo* that's a subdirectory of the real git
    # root (a monorepo checkout) gets back toplevel-relative paths that never match
    # anything *repo*-relative code here expects, so changed files silently fall out of
    # scope.
    return _git(repo, "diff", "-z", "--no-ext-diff", "--no-textconv", "--name-status", "-M",
               "--relative", base, "--", ".", timeout=60)


def _diff_name_status_against_throwaway_index(
        repo: Path, base: str) -> subprocess.CompletedProcess[str]:
    """``git diff --name-status -M --cached``, staged into a throwaway index copy first."""
    # The same technique ``gitcapture.capture_git_diff`` uses, scoped here to
    # read-only staging: a plain filesystem rename of an untracked-vs-committed
    # pair is otherwise invisible to rename detection, because ``git diff`` only
    # pairs a deletion against *tracked* content on the other side -- an
    # untracked new file never enters that pairing until something stages it.
    # The real index is never touched; the throwaway copy lives outside the
    # repo and is discarded on exit.
    #
    # Used ONLY as a rename-detection overlay on top of the unstaged primary
    # diff (see ``changed_files``) -- never as the primary modify/delete
    # signal, because ``git add`` into ANY index (including this throwaway
    # one) inherits git's own same-second "racy git" stat-cache miss.
    real_index = _git_dir(repo) / "index"
    with tempfile.TemporaryDirectory() as tmp:
        tmp_index = Path(tmp) / "index"
        if real_index.exists():
            shutil.copyfile(real_index, tmp_index)
        scoped_env = {"GIT_INDEX_FILE": str(tmp_index)}

        add = _git(repo, "add", "-A", "--", ".", timeout=30, env=scoped_env)
        if add.returncode != 0:
            raise GitScopeError(f"staging a throwaway index for diff scoping failed in "
                                f"{repo}: {add.stderr.strip()}")
        # --relative: see _diff_name_status_unstaged's docstring -- same subdirectory
        # --repo reasoning applies to this overlay call too.
        return _git(repo, "diff", "-z", "--no-ext-diff", "--no-textconv", "--name-status", "-M",
                   "--relative", "--cached", base, "--", ".", timeout=60, env=scoped_env)


def _rename_pairs(repo: Path, base: str) -> dict[str, str]:  # noqa: PLR0912
    """Rename/copy pairs detected only via the throwaway-staged diff."""
    # See that function's docstring for why this overlay exists and why it's
    # never the primary signal. A failure here is non-fatal: a rename then
    # shows up as a plain delete + untracked add instead, which is still
    # correct, just not identified as a rename.
    try:
        out = _diff_name_status_against_throwaway_index(repo, base)
    except GitScopeError:
        return {}
    if out.returncode != 0:
        return {}
    root = repo.resolve()
    pairs: dict[str, str] = {}
    for status, path, new_path in _parse_name_status_z(out.stdout):
        if status[:1] not in ("R", "C") or new_path is None:
            continue
        rel, new_rel = _confine(root, path), _confine(root, new_path)
        if rel is not None and new_rel is not None:
            pairs[rel] = new_rel
    return pairs


def _untracked_files(repo: Path, root: Path) -> list[str]:
    """Every untracked file, confined to *root*."""
    # ``git diff`` (staged or not) never reports these; they need their own
    # ``ls-files`` pass.
    out = _git(repo, "ls-files", "-z", "--others", "--exclude-standard", "--", ".", timeout=60)
    if out.returncode != 0:
        return []
    files = []
    for path in out.stdout.split("\0"):
        rel = _confine(root, path) if path else None
        if rel is not None:
            files.append(rel)
    return files


def changed_files(repo: Path, base: str) -> ChangeSet:
    """Files changed in *repo*'s working tree relative to *base*, plus every untracked file."""
    # *base* is a resolved SHA. A diff scan must see a dirty tree the same way
    # a developer does, not just what's already committed.
    repo = Path(repo)
    root = repo.resolve()
    base = _require_ref(base)

    out = _diff_name_status_unstaged(repo, base)
    if out.returncode != 0:
        raise GitScopeError(f"git diff against {base} failed in {repo}: "
                            f"{out.stderr.strip()}")
    renames = _rename_pairs(repo, base)

    result = ChangeSet()
    for record in _parse_name_status_z(out.stdout):
        _record_change(result, root, record, renames)
    for rel in _untracked_files(repo, root):
        if rel not in result.changed and rel not in result.renames.values():
            result.changed.append(rel)
    return result


def _record_delete(result: ChangeSet, rel: str, renames: dict[str, str]) -> None:
    """A ``D`` record: a plain deletion, or an untracked rename's old side."""
    # An untracked rename shows up in the primary diff as a bare delete (the
    # new side has no git history to pair against without staging) --
    # promote it to a rename using the staged-diff overlay when it's there.
    if rel in renames:
        new_rel = renames[rel]
        result.renames[rel] = new_rel
        if new_rel not in result.changed:
            result.changed.append(new_rel)
        return
    result.deleted.append(rel)


def _record_change(result: ChangeSet, root: Path, record: tuple[str, str, str | None],
                   renames: dict[str, str]) -> None:
    status, path, new_path = record
    rel = _confine(root, path)
    if rel is None:
        return
    if status[:1] in ("R", "C") and new_path is not None:
        new_rel = _confine(root, new_path)
        if new_rel is not None:
            result.renames[rel] = new_rel
            result.changed.append(new_rel)
        return
    if status[:1] == "D":
        _record_delete(result, rel, renames)
        return
    result.changed.append(rel)


# A hunk header: @@ -old_start[,old_count] +new_start[,new_count] @@
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _parse_hunk_header(raw_line: str) -> Hunk | None:
    """Parse one ``-U0`` hunk header into a :class:`Hunk`. ``None`` when it isn't one."""
    m = _HUNK_RE.match(raw_line)
    if m is None:
        return None
    old_start, old_count, new_start, new_count = m.groups()
    # No comma in the header means a count of 1; an explicit ",0" (a pure
    # insertion's old side, or a pure deletion's new side) must stay 0.
    return (
        int(old_start),
        int(old_count) if old_count is not None else 1,
        int(new_start),
        int(new_count) if new_count is not None else 1,
    )


def _diff_u0(repo: Path, old_sha: str, rel: str) -> subprocess.CompletedProcess[str]:
    return _git(repo, "diff", "-U0", "--no-ext-diff", "--no-textconv", _require_ref(old_sha),
               "--", rel, timeout=60)


def hunks(repo: Path, sha: str, path: str) -> list[Hunk]:
    """Every ``-U0`` hunk between *sha* and the working tree, for *path*."""
    # Each tuple is ``(old_start, old_count, new_start, new_count)`` -- the
    # four numbers a unified-diff hunk header carries. Empty when the file is
    # unchanged, binary (git prints "Binary files ... differ" instead of hunk
    # headers -- never matched by ``_HUNK_RE``), or has no textual hunks for
    # any other reason. ``line_map`` is built on top of this; so is
    # ``diffscan/plan.py``'s own per-file hunk computation.
    return hunks_with_resolution(repo, sha, path)[0]


def _u0_text(repo: Path, sha: str, path: str) -> tuple[str, str]:
    """``(confined path, -U0 diff text)`` between *sha* and the working tree."""
    repo = Path(repo)
    rel = _confine(repo, path)
    if rel is None:
        raise GitScopeError(f"refusing path {path!r}: escapes {repo}")
    out = _diff_u0(repo, sha, rel)
    if out.returncode != 0:
        raise GitScopeError(f"git diff -U0 {sha}..working for {rel} failed: "
                            f"{out.stderr.strip()}")
    return rel, out.stdout


def hunks_with_resolution(repo: Path, sha: str, path: str) -> tuple[list[Hunk], list[Hunk]]:
    """``(all hunks, hunks that change more than blank or comment lines)`` for *path*."""
    # One git call serves both lists: ``-U0`` carries each hunk's changed lines right
    # under its header.
    rel, text = _u0_text(repo, sha, path)
    return _parse_u0(rel, text)


def _parse_u0(rel: str, text: str) -> tuple[list[Hunk], list[Hunk]]:
    """``(all hunks, hunks that change more than blank or comment lines)`` of one ``-U0`` diff."""
    result: list[Hunk] = []
    resolution: list[Hunk] = []
    # Element 0 is the file header ahead of the first ``@@``; each later one is a hunk.
    for block in re.split(r"(?m)^(?=@@ )", text)[1:]:
        # Not ``splitlines()``: it also splits on a form feed or U+2028 inside a changed line.
        header, *body = block.split("\n")
        h = _parse_hunk_header(header)
        if h is None:
            continue
        result.append(h)
        if any(ln[:1] in ("+", "-") and not is_noncode_line(rel, ln[1:]) for ln in body):
            resolution.append(h)
    return result, resolution


def rename_hunks_with_resolution(repo: Path, sha: str, old: str,
                                 new: str) -> tuple[list[Hunk], list[Hunk]]:
    """``hunks_with_resolution`` for a rename: *old* at *sha* against *new* in the working tree."""
    # Old lines number the file at *sha*, new lines the working file, so a prior finding's
    # line maps forward as it does for a file that kept its path. ``--no-index`` reads the
    # working file as it is, so a rename that was never staged is covered too, and no index is
    # touched. Empty hunks mean the content is unchanged; a binary file, or an *old* path that
    # does not exist at *sha*, raises, and the caller leaves the file's hunks unknown.
    repo = Path(repo)
    old_rel, new_rel = _confine(repo, old), _confine(repo, new)
    if old_rel is None or new_rel is None:
        raise GitScopeError(f"refusing path {old!r} or {new!r}: escapes {repo}")
    hardened = _hardened(repo)
    cmd = [*hardened.argv, "show", f"{_require_ref(sha)}:./{old_rel}"]
    # Bytes, not text: the old file must reach the temp copy exactly as it is stored
    blob = subprocess.run(  # noqa: S603 — argv-only, never shell=True; git is on PATH
        cmd, capture_output=True, timeout=15, env={**hardened.env, "LC_ALL": "C"}, check=False)
    if blob.returncode != 0:
        raise GitScopeError(f"{old_rel} does not exist at {sha}")
    with tempfile.TemporaryDirectory() as tmp:
        old_file = Path(tmp) / "old"
        old_file.write_bytes(blob.stdout)
        out = _git(repo, "diff", "--no-index", "-U0", "--no-ext-diff", "--no-textconv",
                   "--", str(old_file), new_rel, timeout=60)
    if out.returncode == 0:
        return [], []
    hunk_lists = _parse_u0(new_rel, out.stdout)
    if out.returncode != 1 or not hunk_lists[0]:
        raise GitScopeError(f"no -U0 hunks for {old_rel} -> {new_rel} (binary or unreadable)")
    return hunk_lists


def _advance_over_hunk(mapping: dict[int, int | None], old_line: int, new_line: int,
                       hunk: Hunk) -> tuple[int, int]:
    """Advance ``(old_line, new_line)`` across one already-parsed :class:`Hunk`."""
    # Fills *mapping* for every line the hunk covers.
    old_start, old_count, _new_start, new_count = hunk
    # Every unmodified line between the previous hunk and this one maps 1:1.
    while old_line < old_start:
        mapping[old_line] = new_line
        old_line += 1
        new_line += 1
    if old_count == 0:
        # A pure insertion: old_start (== old_line here) is the anchor -- git's own
        # "line before the change" convention -- so it maps straight through,
        # UNAFFECTED by the insertion that follows it; only lines after it shift.
        mapping[old_line] = new_line
        old_line += 1
        new_line += 1
        new_line += new_count
        return old_line, new_line
    for _ in range(old_count):
        mapping[old_line] = None
        old_line += 1
    new_line += new_count
    return old_line, new_line


def line_map(repo: Path, old_sha: str, path: str) -> dict[int, int | None]:
    """Map every 1-based line number in *path* at *old_sha* to its current line number."""
    # ``None`` when the line falls inside a modified hunk, so a carried-forward
    # finding on a touched line is never silently misplaced. Built on top of
    # :func:`hunks` -- the hunk-walk itself lives in :func:`_advance_over_hunk`,
    # shared with nothing else only because nothing else needs the per-line
    # dict shape; ``map_line_forward`` (``diffscan/regions.py``) answers the
    # same question for one line at a time, from the SAME parsed hunks.
    repo = Path(repo)
    rel = _confine(repo, path)
    if rel is None:
        raise GitScopeError(f"refusing path {path!r}: escapes {repo}")
    hunk_list = hunks(repo, old_sha, path)
    old_total = _file_line_count(repo, old_sha, rel)
    mapping: dict[int, int | None] = {}
    old_line = new_line = 1
    for h in hunk_list:
        old_line, new_line = _advance_over_hunk(mapping, old_line, new_line, h)
    # No hunk ever reports the file's unmodified tail -- fill the lines after
    # the last hunk (or the whole file, when there is no hunk at all) 1:1.
    while old_total is not None and old_line <= old_total:
        mapping[old_line] = new_line
        old_line += 1
        new_line += 1
    return mapping


def _file_line_count(repo: Path, sha: str, rel: str) -> int | None:
    """The line count of *rel* as it existed at *sha*."""
    # ``None`` when the path didn't exist there (a brand-new file has no "old"
    # tail to fill).
    # "./rel" resolves against the current directory (the -C repo target) rather than
    # the tree root -- load-bearing when *repo* is a subdirectory of the real git
    # toplevel (see _diff_name_status_unstaged's docstring for the same reasoning).
    out = _git(repo, "show", f"{_require_ref(sha)}:./{rel}", timeout=15)
    if out.returncode != 0:
        return None
    return len(out.stdout.splitlines())


#: A file-section boundary marker (flush the previous file's hunks, reset
#: per-file state) -- its own ``a/...`` ``b/...`` paths are NOT trusted as the path
#: source (see ``_patch_path``'s docstring for why ``---``/``+++`` are more reliable).
_DIFF_GIT_RE = re.compile(r"^diff --git ")
_OLD_PATH_RE = re.compile(r"^--- (.+)$")
_NEW_PATH_RE = re.compile(r"^\+\+\+ (.+)$")
_RENAME_FROM_RE = re.compile(r"^rename from (.+)$")
_RENAME_TO_RE = re.compile(r"^rename to (.+)$")

#: A path's own leading-component prefix: git's default ``a/``/``b/``, the four
#: ``diff.mnemonicPrefix`` letters, or none at all (``--no-prefix``). Stripped before a
#: ``---``/``+++``/``rename from``/``rename to`` token is trusted as a real path.
_KNOWN_PATH_PREFIXES = ("a", "b", "i", "w", "c", "o")


#: One past the opening/closing quote -- a quoted path's minimum real length (`""`).
_MIN_QUOTED_LEN = 2
#: Git's own octal escape is always exactly one byte, so at most 3 digits (0-377).
_MAX_OCTAL_DIGITS = 3
#: The non-octal C escapes git's own quoting ever emits for a path.
_SIMPLE_C_ESCAPES = {"t": 0x09, "n": 0x0A, '"': 0x22, "\\": 0x5C}


def _is_c_quoted(raw: str) -> bool:
    return len(raw) >= _MIN_QUOTED_LEN and raw[0] == '"' and raw[-1] == '"'


def _consume_octal_escape(body: str, digits_start: int) -> tuple[int, int]:
    """``(byte_value, index just past the digits)`` for up to 3 octal digits."""
    # *digits_start* is the index of the FIRST octal digit (one past the ``\\``).
    j = digits_start
    digits = ""
    while j < len(body) and len(digits) < _MAX_OCTAL_DIGITS and body[j] in "01234567":
        digits += body[j]
        j += 1
    return int(digits, 8) & 0xFF, j


def _unquote_c_path(raw: str) -> str:  # noqa: PLR0912
    """Undo git's C-style quoting of a path."""
    # Git quotes a path (wraps it in ``"..."``) when it contains a double quote, a
    # backslash, or a non-ASCII byte -- the latter rendered as an octal escape per byte
    # (``"b/caf\303\251.py"`` -> ``b/café.py``). *raw* is returned unchanged when it
    # isn't quoted at all.
    if not _is_c_quoted(raw):
        return raw
    body = raw[1:-1]
    out = bytearray()
    i, n = 0, len(body)
    while i < n:
        ch = body[i]
        if ch != "\\" or i + 1 >= n:
            out.extend(ch.encode("utf-8"))
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in "01234567":
            byte_value, i = _consume_octal_escape(body, i + 1)
            out.append(byte_value)
        elif nxt in _SIMPLE_C_ESCAPES:
            out.append(_SIMPLE_C_ESCAPES[nxt])
            i += 2
        else:
            # An unrecognized escape -- keep the backslash literally rather than
            # swallowing a character that was never actually escaped.
            out.extend(ch.encode("utf-8"))
            i += 1
    return out.decode("utf-8", errors="replace")


def _strip_known_prefix(path: str) -> str:
    """Strip one leading ``<token>/`` when *token* is a known patch prefix."""
    # A ``--no-prefix`` patch's bare ``sub/foo.py`` must never be mistaken for a
    # prefixed ``sub/`` + ``foo.py`` -- only a token this module actually recognizes
    # is ever stripped.
    head, sep, rest = path.partition("/")
    if sep and head in _KNOWN_PATH_PREFIXES:
        return rest
    return path


def _patch_path(raw_path: str, root: Path) -> str | None:
    """The repo-relative, confined path a patch line's own path token refers to."""
    # ``None`` when the (unquoted, un-prefixed) path escapes *root* -- the same
    # confinement ``changed_files`` applies to git's own output, applied here too
    # since a patch's paths are untrusted, attacker-controllable text that git never
    # validated.
    path = _strip_known_prefix(_unquote_c_path(raw_path))
    return _confine(root, path)


@dataclass
class _HunkCursor:
    """Tracks a hunk's body lines to derive its exact ``+``/``-`` extents."""
    # The header's own ``old_count``/``new_count`` may include surrounding context (a
    # normal ``git diff`` carries 3 lines on each side by default); this walks the body
    # to find the real changed lines instead of trusting the header's span. A context
    # line (``' '``) advances and decrements both sides and closes any pending run;
    # ``'-'``/``'+'`` advance and decrement only their own side and extend the run. A run
    # flushes (becomes one :class:`Hunk`) when a context line closes it or the hunk's
    # counts are exhausted.
    #
    # A run that never touches one side (a pure insertion's old side, or a pure
    # deletion's new side) must report that side's anchor as git's own ``-N,0``/``+M,0``
    # convention does: the line BEFORE the change, never the line AT it. ``run_old_start``/
    # ``run_new_start`` are captured as whatever ``old_ptr``/``new_ptr`` already point to
    # when the run starts -- "the next real line on that side" -- so :meth:`flush` has to
    # subtract 1 off whichever side ends up with a zero count. The matching ``- 1`` doesn't
    # apply when the header's OWN count for a side is already 0 (the whole hunk is a pure
    # insertion/deletion with no context at all): there, ``old_ptr``/``new_ptr`` are seeded
    # one past the header's own anchor, so the two conventions -- our walk's "next real
    # line" and git's "line before" -- agree once seeded that way.
    file: str
    old_ptr: int
    new_ptr: int
    old_remaining: int
    new_remaining: int
    run_old_start: int = 0
    run_new_start: int = 0
    run_old_count: int = 0
    run_new_count: int = 0
    run_functional: bool = False
    resolution: dict[str, list[Hunk]] = field(default_factory=dict)

    @property
    def in_run(self) -> bool:
        return self.run_old_count > 0 or self.run_new_count > 0

    def flush(self, hunks: dict[str, list[Hunk]]) -> None:
        if self.in_run:
            old_start = (self.run_old_start - 1) if self.run_old_count == 0 \
                else self.run_old_start
            new_start = (self.run_new_start - 1) if self.run_new_count == 0 \
                else self.run_new_start
            hunk = (old_start, self.run_old_count, new_start, self.run_new_count)
            hunks.setdefault(self.file, []).append(hunk)
            kept = self.resolution.setdefault(self.file, [])
            if self.run_functional:
                kept.append(hunk)
        self.run_old_count = self.run_new_count = 0
        self.run_functional = False

    @property
    def done(self) -> bool:
        return self.old_remaining <= 0 and self.new_remaining <= 0


@dataclass
class _PatchParseState:
    result: ChangeSet = field(default_factory=ChangeSet)
    current: str | None = None
    rename_from: str | None = None
    #: The current file's OLD-side path, from its own ``---`` line -- the only way to
    #: know what to mark deleted once ``+++ /dev/null`` confirms there's no new side.
    old_path: str | None = None
    #: The hunk body currently being walked, line by line -- ``None`` between hunks.
    cursor: _HunkCursor | None = None


def _try_rename_line(state: _PatchParseState, raw_line: str, root: Path) -> bool:
    """Handle a ``rename from``/``rename to`` line pair."""
    # Returns whether *raw_line* was one of them. Either side silently drops the
    # rename (not just that side) when it escapes *root* -- a confined "from" paired
    # with an unconfined "to" (or vice versa) would be a rename to/from nowhere.
    m = _RENAME_FROM_RE.match(raw_line)
    if m:
        state.rename_from = _confine(root, _unquote_c_path(m.group(1)))
        return True
    m = _RENAME_TO_RE.match(raw_line)
    if m and state.rename_from:
        new_rel = _confine(root, _unquote_c_path(m.group(1)))
        if new_rel is not None:
            state.result.renames[state.rename_from] = new_rel
            if new_rel not in state.result.changed:
                state.result.changed.append(new_rel)
        state.rename_from = None
        return True
    return False


def _handle_old_path_line(state: _PatchParseState, raw_line: str, root: Path) -> bool:
    """Capture a ``--- <path>`` line's path -- the only source for a deletion's path."""
    # Returns whether *raw_line* was one of them.
    m = _OLD_PATH_RE.match(raw_line)
    if m is None:
        return False
    state.old_path = _patch_path(m.group(1), root)
    return True


def _handle_new_path_line(state: _PatchParseState, raw_line: str, root: Path) -> bool:
    """Capture a ``+++ <path>`` line's path, or (``+++ /dev/null``) a deletion."""
    # A deletion's "new" side has no path at all -- it's the literal token
    # ``/dev/null`` -- so its path comes from the OLD side (``state.old_path``,
    # captured moments earlier by :func:`_handle_old_path_line`). Returns whether
    # *raw_line* was one of them.
    m = _NEW_PATH_RE.match(raw_line)
    if m is None:
        return False
    raw_path = m.group(1)
    if raw_path == "/dev/null":
        if state.old_path and state.old_path not in state.result.deleted:
            state.result.deleted.append(state.old_path)
        state.current = None
        return True
    new_path = _patch_path(raw_path, root)
    state.current = new_path
    if new_path is not None and new_path not in state.result.changed:
        state.result.changed.append(new_path)
    return True


def _flush_cursor(state: _PatchParseState) -> None:
    """Flush and clear any in-progress hunk cursor, keeping whatever run it had going."""
    if state.cursor is not None:
        state.cursor.flush(state.result.hunks)
        state.cursor = None


def _try_hunk_header_line(state: _PatchParseState, raw_line: str) -> bool:
    """Start walking one hunk's body, keyed on ``state.current``. Returns whether it matched."""
    # The header tuple seeds the cursor; :func:`_consume_hunk_body_line` walks the body
    # to find the real extent.
    h = _parse_hunk_header(raw_line)
    if h is None:
        return False
    _flush_cursor(state)  # a prior hunk's body should already be done; defensive only
    old_start, old_count, new_start, new_count = h
    if state.current:
        # Seeded one past the header's own anchor when a side's count is already 0 at
        # the header level (a context-free pure insertion/deletion) -- see
        # _HunkCursor's docstring for why this makes the two "line before the change"
        # conventions (git's header, our run-start capture) agree.
        old_ptr = old_start + 1 if old_count == 0 else old_start
        new_ptr = new_start + 1 if new_count == 0 else new_start
        state.cursor = _HunkCursor(file=state.current, old_ptr=old_ptr, new_ptr=new_ptr,
                                   old_remaining=old_count, new_remaining=new_count,
                                   resolution=state.result.resolution_hunks)
    return True


def _advance_context_line(cursor: _HunkCursor, hunks: dict[str, list[Hunk]]) -> None:
    """A ``' '`` body line: closes the current run, advances/decrements both sides."""
    cursor.flush(hunks)
    cursor.old_ptr += 1
    cursor.new_ptr += 1
    cursor.old_remaining -= 1
    cursor.new_remaining -= 1


def _advance_run_line(cursor: _HunkCursor, prefix: str, text: str) -> None:
    """A ``'-'``/``'+'`` body line: extends the run, advances/decrements its own side."""
    cursor.run_functional = cursor.run_functional or not is_noncode_line(cursor.file, text)
    if not cursor.in_run:
        cursor.run_old_start, cursor.run_new_start = cursor.old_ptr, cursor.new_ptr
    if prefix == "-":
        cursor.run_old_count += 1
        cursor.old_ptr += 1
        cursor.old_remaining -= 1
    else:
        cursor.run_new_count += 1
        cursor.new_ptr += 1
        cursor.new_remaining -= 1


def _consume_hunk_body_line(state: _PatchParseState, raw_line: str) -> None:  # noqa: PLR0912
    """Advance ``state.cursor`` by one body line, splitting on context lines."""
    # ``' '`` (context) closes the current run; ``'-'``/``'+'`` extend it; ``'\'`` (the
    # "no newline at end of file" marker) is a no-op. Anything else inside what the
    # header claimed was the body is malformed -- flush what's confirmed and stop
    # trusting the rest of this hunk's counts rather than misreading unrelated lines as
    # content.
    cursor = state.cursor
    assert cursor is not None  # noqa: S101 — only ever called when state.cursor is set
    prefix = raw_line[:1]
    if prefix == "\\":
        return
    if prefix == " ":
        _advance_context_line(cursor, state.result.hunks)
    elif prefix in ("-", "+"):
        _advance_run_line(cursor, prefix, raw_line[1:])
    else:
        cursor.flush(state.result.hunks)
        state.cursor = None
        return
    if cursor.done:
        cursor.flush(state.result.hunks)
        state.cursor = None


def _parse_patch_line(state: _PatchParseState, raw_line: str, root: Path) -> None:
    if _DIFF_GIT_RE.match(raw_line):
        # A boundary marker ONLY -- its own a/...  b/... paths are never read; the
        # authoritative path for this file comes from the --- /+++ lines that follow.
        _flush_cursor(state)
        state.current = None
        state.rename_from = None
        state.old_path = None
        return
    # A hunk's own body lines (even one spelled "+++ b/..." or "rename from ...") are
    # never re-interpreted as one of the matchers below -- the header already committed
    # to exactly old_count+new_count lines of real content here.
    if state.cursor is not None:
        _consume_hunk_body_line(state, raw_line)
        return
    if (_try_rename_line(state, raw_line, root) or _handle_old_path_line(state, raw_line, root)
            or _handle_new_path_line(state, raw_line, root)
            or _try_hunk_header_line(state, raw_line)):
        return


def parse_patch(text: str, repo: Path) -> ChangeSet:
    """Parse a unified ``--diff-file`` patch into a :class:`ChangeSet`."""
    # Same shape ``changed_files`` returns, without touching git -- but every path is
    # still confined to *repo*, exactly as ``changed_files`` confines git's own output,
    # since a patch's paths are untrusted, attacker-controllable text that git itself
    # never validated.
    root = Path(repo).resolve()
    state = _PatchParseState()
    # Not ``splitlines()``: it also splits on a form feed or U+2028 inside a changed line
    for raw_line in text.removesuffix("\n").split("\n"):
        _parse_patch_line(state, raw_line, root)
    # A truncated/malformed trailing hunk (header counts never fully consumed) still
    # keeps whatever real content it did see rather than dropping it silently.
    _flush_cursor(state)
    return state.result
