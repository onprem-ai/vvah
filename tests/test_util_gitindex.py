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

"""``tracked`` never raises and answers True, False or None, whatever the index bytes are."""
import os
import random
import struct
import subprocess

import pytest

from vvaharness.util.gitindex import tracked

ENV = (".env",)
CONFIGS = ("config.yaml", "config.local.yaml")
POSIX = hasattr(os, "geteuid")


def _git(cwd, *args, check=True):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(HOME=str(cwd.parent), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    return subprocess.run(["git", "-C", str(cwd), *args], env=env, check=check,
                          capture_output=True)


def _repo(path, files):
    path.mkdir()
    _git(path, "init", "-q")
    for name, data in files.items():
        (path / name).write_bytes(data)
    _git(path, "-c", "index.version=2", "add", "-f", *files)
    return path


def _entry(name, mode=0o100644, flags=0, ext=None, v4=False, oid=bytes(20)):
    body = struct.pack(">10I", 0, 0, 0, 0, 0, 0, mode, 0, 0, 0) + oid
    body += struct.pack(">H", flags | (0xFFF if v4 else min(len(name), 0xFFF)))
    if ext is not None:
        body += struct.pack(">H", ext)
    if v4:
        return body + b"\0" + name + b"\0"
    body += name
    return body + bytes(8 - len(body) % 8)


def _index(version, entries, checksum=bytes(20)):
    count = struct.pack(">II", version, len(entries))
    return b"DIRC" + count + b"".join(entries) + checksum


def _planted(tmp_path, data, names=ENV, under=""):
    root = tmp_path / "w"
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "index").write_bytes(data)
    (root / under).mkdir(exist_ok=True)
    return root / under, names


def _no_index(tmp_path, good):
    root = tmp_path / "w"
    (root / ".git").mkdir(parents=True)
    return root, ENV


def _hostile(mutate):
    return lambda tmp_path, good: _planted(tmp_path, mutate(good))


def _gitfile(text, mode=None):
    def build(tmp_path, good):
        if mode is not None and (not POSIX or os.geteuid() == 0):
            pytest.skip("a mode 000 file is readable here")
        root = tmp_path / "w"
        root.mkdir()
        (root / ".git").write_text(text, encoding="utf-8")
        if mode is not None:
            (root / ".git").chmod(mode)
        return root, ENV
    return build


def _dotgit_symlink(tmp_path, good):
    if not POSIX:
        pytest.skip("needs symlinks")
    real = _repo(tmp_path / "real", {".env": b"X=1\n"})
    root = tmp_path / "w"
    root.mkdir()
    (root / ".git").symlink_to(real / ".git")
    return root, ENV


def _index_symlink(tmp_path, good):
    if not POSIX:
        pytest.skip("needs symlinks")
    root, names = _planted(tmp_path, good)
    (root / ".git" / "index").rename(tmp_path / "elsewhere")
    (root / ".git" / "index").symlink_to(tmp_path / "elsewhere")
    return root, names


def _sha256_ground_blob(*flags):
    def build(tmp_path, good):
        root = tmp_path / "w"
        root.mkdir()
        if _git(root, "init", "-q", "--object-format=sha256", check=False).returncode:
            pytest.skip("git lacks sha256 repositories")
        (root / "!a").write_bytes(b"filler !a #5621\n")
        (root / ".env").write_bytes(b"X=1\n")
        _git(root, *flags, "add", "-f", "!a", ".env")
        return root, ENV
    return build


ROWS = [
    pytest.param(_hostile(lambda g: g), True, id="good index"),
    pytest.param(_no_index, None, id="repository without an index"),
    pytest.param(lambda t, g: _planted(t, g, ("other.txt",)), False, id="name not listed"),
    pytest.param(_hostile(lambda g: g[:8]), None, id="truncated header"),
    pytest.param(_hostile(lambda g: g[:60]), None, id="truncated mid entry"),
    pytest.param(_hostile(lambda g: g[:-25]), True, id="truncated before extensions"),
    pytest.param(_hostile(lambda g: b"XXXX" + g[4:]), None, id="bad signature"),
    pytest.param(_hostile(lambda g: g[:4] + struct.pack(">I", 5) + g[8:]), None, id="version 5"),
    pytest.param(_hostile(lambda g: g[:8] + struct.pack(">I", 2**32 - 1) + g[12:]), None,
                 id="count max"),
    pytest.param(_hostile(lambda g: g[:8] + struct.pack(">I", 0) + g[12:]), None, id="count zero"),
    pytest.param(_hostile(lambda g: g[:8] + struct.pack(">I", 1) + g[12:]), True, id="count one"),
    pytest.param(_hostile(lambda g: random.Random(0).randbytes(4096)), None, id="random bytes"),
    pytest.param(_hostile(lambda g: b""), None, id="empty index"),
    pytest.param(_hostile(lambda g: g[:4] + struct.pack(">I", 4) + g[8:72] + b"\xff" * 2000),
                 None, id="v4 varint overrun"),
    pytest.param(_hostile(lambda g: g[:4] + struct.pack(">I", 4) + g[8:72] + bytes(1)
                          + b"A" * 5000), None, id="v4 no terminator"),
    pytest.param(_hostile(lambda g: b"DIRC" + struct.pack(">II", 4, 10**6) + b"\xff" * (8 << 20)),
                 None, id="8 MiB of 0xff as v4"),
    pytest.param(_gitfile("not a gitdir pointer\n"), None, id="gitfile without gitdir"),
    pytest.param(_gitfile("gitdir: ../missing\n"), None, id="gitdir target missing"),
    pytest.param(_gitfile("gitdir: //host/share/x\n"), None, id="network gitdir"),
    pytest.param(_gitfile("gitdir: " + "x" * 5000), None, id="oversized gitfile"),
    pytest.param(_gitfile("gitdir: .git", mode=0), None, id="unreadable gitfile"),
    pytest.param(_dotgit_symlink, None, id=".git symlink to a real git directory"),
    pytest.param(_index_symlink, None, id="index symlink"),
    pytest.param(lambda t, g: _planted(t, _index(4, [_entry(b"a", v4=True)] * 20_000)), None,
                 id="v4 path grows one byte per entry"),
    pytest.param(lambda t, g: _planted(t, _index(2, [_entry("con\ufb01g.yaml".encode())]), CONFIGS),
                 True, id="ligature name folds to config.yaml"),
    pytest.param(lambda t, g: _planted(t, _index(2, [_entry(".e\u200cnv".encode())])),
                 True, id="HFS+ ignorable code point folds to .env"),
    pytest.param(lambda t, g: _planted(
        t, _index(3, [_entry(b"out/", mode=0o040000, flags=0x4000, ext=0x4000)]), ENV, "out"),
        True, id="file under a sparse directory entry"),
    pytest.param(_sha256_ground_blob(), True, id="sha256 ground object id"),
    pytest.param(_sha256_ground_blob("-c", "index.skipHash=true"), True,
                 id="sha256 ground object id, skipHash"),
    pytest.param(lambda t, g: _planted(t, _index(2, [_entry(b"README.md")], checksum=b"\x01" * 20)),
                 False, id="clean parse kept when the other hash length runs past the end"),
    pytest.param(lambda t, g: _planted(t, _index(2, [_entry(b"!" + b"d" * 4089, oid=b"\x01" * 32)],
                                              checksum=b"\x01" * 32)),
                 False, id="sha256 path just under the cap misread at 20 bytes"),
]


def _refusing_network(real):
    def guarded(path, *args, **kwargs):
        assert "host/share" not in str(path)
        return real(path, *args, **kwargs)
    return guarded


@pytest.fixture(scope="module")
def good_index(tmp_path_factory):
    files = {".env": b"X=1\n", "config.yaml": b"a: 1\n"}
    return (_repo(tmp_path_factory.mktemp("good") / "r", files) / ".git" / "index").read_bytes()


@pytest.mark.parametrize(("build", "expected"), ROWS)
def test_tracked_never_raises_on_hostile_or_unreadable_input(
        monkeypatch, tmp_path, good_index, build, expected):
    for name in ("stat", "lstat"):
        monkeypatch.setattr(os, name, _refusing_network(getattr(os, name)))
    directory, names = build(tmp_path, good_index)

    assert tracked(directory, names) is expected
