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

"""Read a git index in process: a startup check must not spawn ``git`` inside an untrusted directory."""
from __future__ import annotations

import os
import stat
import struct
from collections.abc import Generator, Iterable
from pathlib import Path

from vvaharness.config import is_network_path
from vvaharness.util.git_paths import GIT_DIR, fold_name

_HEADER = struct.Struct(">4sII")
_MAX_INDEX = 256 << 20
_MAX_GITFILE = 4096
_MAX_PATH = 4096


def _git_dir(start: Path) -> tuple[Path, Path] | None:
    for root in (start, *start.parents):
        dot = root / GIT_DIR
        try:
            st = os.lstat(dot)
        except FileNotFoundError:
            continue
        if stat.S_ISDIR(st.st_mode):
            return root, dot
        if stat.S_ISREG(st.st_mode) and st.st_size <= _MAX_GITFILE:
            text = dot.read_bytes().decode("utf-8", "surrogateescape").strip()
            if text.startswith("gitdir:"):
                value = text[7:].strip()
                if is_network_path(value):
                    raise ValueError("network gitdir")
                target = root / value
                if stat.S_ISDIR(os.lstat(target).st_mode):
                    return root, target
        raise ValueError("unusable .git")
    return None


def _varint(buf: bytes, i: int) -> tuple[int, int]:
    c = buf[i]
    value, stop, i = c & 0x7F, i + 10, i + 1
    while c & 0x80:
        if i >= stop:
            raise ValueError("varint too long")
        c, i = buf[i], i + 1
        value = ((value + 1) << 7) + (c & 0x7F)
    return value, i


def _read(path: Path) -> bytes:
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or not _HEADER.size <= st.st_size <= _MAX_INDEX:
        raise ValueError("index is not a regular file of a readable size")
    return path.read_bytes()


def _find_nul(buf: bytes, i: int, limit: int, long_name: bool) -> int:
    # bounded so a far NUL can't balloon the copy; a miss is fatal only when the length field
    # says 0xFFF and the full bound fits before limit, else this hash length misparsed (skip)
    cap = i + _MAX_PATH + 1
    end = buf.find(b"\0", i, min(cap, limit))
    if end >= 0:
        return end
    if long_name and cap <= limit:
        raise RuntimeError("path exceeds the cap")
    raise ValueError("entry runs past the end of the index")


def _entries(buf: bytes, hash_len: int) -> Generator[bytes, None, bytes | None]:
    sig, version, count = _HEADER.unpack_from(buf, 0)
    if sig != b"DIRC" or version not in (2, 3, 4) or count > (len(buf) - 12) // (42 + hash_len):
        raise ValueError("unsupported index")
    i, prev, limit = 12, b"", len(buf) - hash_len
    for _ in range(count):
        start = i
        flags = struct.unpack_from(">H", buf, i + 40 + hash_len)[0]
        i += 42 + hash_len
        if flags & 0x4000:
            if version < 3:
                raise ValueError("extended flag in a v2 index")
            i += 2
        if version == 4:
            strip, i = _varint(buf, i)
            if strip > len(prev):
                raise ValueError("bad prefix length")
            end = _find_nul(buf, i, limit, (flags & 0xFFF) == 0xFFF)
            path, i = prev[: len(prev) - strip] + buf[i:end], end + 1
        else:
            end = _find_nul(buf, i, limit, (flags & 0xFFF) == 0xFFF)
            path, i = buf[i:end], start + (end - start + 8) // 8 * 8
        if (flags & 0xFFF) != 0xFFF and len(path) != flags & 0xFFF:
            raise ValueError("malformed entry")
        if len(path) > _MAX_PATH:
            # a prefix rebuild (v4) can still exceed the cap; RuntimeError so this can't be
            # mistaken for a clean parse at the wrong hash length
            raise RuntimeError("path exceeds the cap")
        if i > limit:
            raise ValueError("malformed entry")
        prev = path
        yield path
    link = None
    while i + 8 <= limit:
        ext, size = struct.unpack_from(">4sI", buf, i)
        if size > limit - i - 8:
            raise ValueError("extension overruns the file")
        if ext == b"link":
            link = buf[i + 8:i + 8 + hash_len]
        i += 8 + size
    return link


def _paths(git_dir: Path, hash_len: int) -> Generator[bytes, None, None]:
    link = yield from _entries(_read(git_dir / "index"), hash_len)
    if link and any(link):
        yield from _entries(_read(git_dir / f"sharedindex.{link.hex()}"), hash_len)


def _matches(paths: Iterable[bytes], wanted: set[str], bases: set[bytes]) -> bool:
    for path in paths:
        if path.endswith(b"/"):
            # a sparse-checkout directory entry: git treats a file inside it as tracked
            folded = fold_name(path.decode("utf-8", "surrogateescape"))
            if any(w.startswith(folded) for w in wanted):
                return True
            continue
        base = path.rsplit(b"/", 1)[-1]
        # full casefold, not a plain ASCII check: closes a ligature fold on case-insensitive volumes
        if (base.lower() in bases or not base.isascii()) \
                and fold_name(path.decode("utf-8", "surrogateescape")) in wanted:
            return True
    return False


def tracked(directory: Path, names: tuple[str, ...]) -> bool | None:
    """True when the index of the git repository enclosing *directory* lists one of *names* there.

    False when no repository exists or the index lists none of them.
    None when a ``.git`` exists and its index is missing or cannot be classified. Never raises.
    """
    try:
        here = Path(os.path.realpath(directory))
        found = _git_dir(here)
        if found is None:
            return False
        root, git_dir = found
        os.lstat(git_dir / "index")
        rel = here.relative_to(root).as_posix()
        prefix = "" if rel == "." else rel + "/"
        wanted = {fold_name(prefix + n) for n in names}
        bases = {n.casefold().encode() for n in names}
        parsed = False
        # try both hash lengths: a crafted SHA-256 index can also parse clean at 20 bytes
        for hash_len in (20, 32):
            try:
                if _matches(_paths(git_dir, hash_len), wanted, bases):
                    return True
                parsed = True
            except (ValueError, IndexError, struct.error):
                continue
        return False if parsed else None
    except (OSError, ValueError, RuntimeError):
        return None
