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

"""Security regressions for vvaharness.orchestrator.batch — inline-credential
scrubbing in logs/summaries, and rejection of option-shaped clone refs."""
from __future__ import annotations

import pytest

from vvaharness.orchestrator import batch


def test_scrub_url_secrets_masks_inline_userinfo():
    s = "git clone https://x-access-token:ghp_SECRET@github.com/o/r.git failed"
    out = batch._scrub_url_secrets(s)
    assert "ghp_SECRET" not in out
    assert "x-access-token" not in out
    assert "https://***@github.com/o/r.git" in out


def test_parse_repo_file_rejects_option_shaped_ref(tmp_path):
    # A ref beginning with "-" would be consumed by `git clone` as an option
    # (e.g. --upload-pack=…) — it must be rejected up front, not cloned.
    lst = tmp_path / "repos.txt"
    lst.write_text("app1,repo1,--upload-pack=touch /tmp/x\n", encoding="utf-8")
    with pytest.raises(ValueError) as ei:
        batch._parse_repo_file(lst)
    assert "may not start with '-'" in str(ei.value)


# Both parsers must reject an oversized manifest BEFORE decoding the whole file
# into memory — a byte cap on stat().st_size and a row/line cap during the
# stream. The manifest is operator-supplied (single-tenant), so this guards an
# accidental/runaway file, not a hostile party.
@pytest.mark.parametrize("name,write,parse", [
    ("repos.csv",
     lambda p: p.write_text("AppID,RepoName,Path\n" + "a,r,https://h/o/r.git\n" * 5,
                            encoding="utf-8"),
     lambda p: batch._parse_repo_csv(p, None)),
    ("repos.txt",
     lambda p: p.write_text("a,r,https://h/o/r.git\n" * 5, encoding="utf-8"),
     lambda p: batch._parse_repo_file(p)),
])
def test_parser_rejects_oversized_manifest_before_decode(tmp_path, monkeypatch,
                                                         name, write, parse):
    monkeypatch.setattr(batch, "_MANIFEST_MAX_BYTES", 16)
    lst = tmp_path / name
    write(lst)
    with pytest.raises(ValueError) as ei:
        parse(lst)
    assert "cap" in str(ei.value)


@pytest.mark.parametrize("name,write,parse,token", [
    ("repos.csv",
     lambda p: p.write_text("AppID,RepoName,Path\n"
                            + "".join(f"a{i},r{i},https://h/o/r{i}.git\n" for i in range(8)),
                            encoding="utf-8"),
     lambda p: batch._parse_repo_csv(p, None), "data rows"),
    ("repos.txt",
     lambda p: p.write_text("".join(f"a{i},r{i},https://h/o/r{i}.git\n" for i in range(8)),
                            encoding="utf-8"),
     lambda p: batch._parse_repo_file(p), "lines"),
])
def test_parser_rejects_too_many_rows(tmp_path, monkeypatch, name, write, parse, token):
    monkeypatch.setattr(batch, "_MANIFEST_MAX_ROWS", 3)
    lst = tmp_path / name
    write(lst)
    with pytest.raises(ValueError) as ei:
        parse(lst)
    assert token in str(ei.value)


# CWE-78: a ".git" suffix must not turn a remote-helper ref (ext::<cmd>) into a clone URL.
_BAD_REFS = ["ext::sh -c id x.git", "EXT::sh -c id x.git", "fd::3/x.git",
             "file:///tmp/x.git", "transport::https://h/x.git", "ftp://h/x.git",
             "git://h/x.git", "/no/such/dir/x.git"]
_GOOD_REFS = ["https://h/o/r.git", "https://h/o/r", "http://h/o/r.git",
              "ssh://git@h/o/r.git", "git@h:o/r.git"]


@pytest.mark.parametrize("ref", _BAD_REFS)
@pytest.mark.parametrize("fmt", ["csv", "txt"])
def test_parsers_reject_non_allowlisted_refs(tmp_path, ref, fmt):
    lst = tmp_path / f"repos.{fmt}"
    if fmt == "csv":
        lst.write_text(f"AppID,RepoName,Path\na,r,{ref}\n", encoding="utf-8")
        parse = lambda: batch._parse_repo_csv(lst, None)
    else:
        lst.write_text(f"a,r,{ref}\n", encoding="utf-8")
        parse = lambda: batch._parse_repo_file(lst)
    with pytest.raises(ValueError, match="neither a git URL"):
        parse()


@pytest.mark.parametrize("ref", _GOOD_REFS)
def test_parsers_accept_allowlisted_refs(tmp_path, ref):
    lst = tmp_path / "repos.txt"
    lst.write_text(f"a,r,{ref}\n", encoding="utf-8")
    assert batch._parse_repo_file(lst)[0]["ref"] == ref


def test_csv_rejects_ext_git_base_url(tmp_path):
    lst = tmp_path / "repos.csv"
    lst.write_text("AppID,RepoName,Path\na,r,\n", encoding="utf-8")
    with pytest.raises(ValueError, match="neither a git URL"):
        batch._parse_repo_csv(lst, "ext::sh -c id")


def test_clone_refuses_ext_even_when_host_allows_it(tmp_path, monkeypatch):
    import shutil
    if not shutil.which("git"):
        pytest.skip("git not installed")
    gitconfig = tmp_path / "gitconfig"
    gitconfig.write_text("[protocol]\n\tallow = always\n[protocol \"ext\"]\n\tallow = always\n",
                         encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(gitconfig))
    monkeypatch.setenv("GIT_ALLOW_PROTOCOL", "ext")
    pwned = tmp_path / "pwned"
    # Bypass the scheme allow-list: the env pin alone must stop git-remote-ext.
    monkeypatch.setattr(batch, "_is_remote", lambda ref: True)
    with pytest.raises(RuntimeError, match="not allowed"):
        batch._acquire_repo(f"ext::sh -c touch% {pwned} x.git", tmp_path / "ws",
                            None, dest_name="x")
    assert not pwned.exists()
