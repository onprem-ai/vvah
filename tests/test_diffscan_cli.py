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

"""The diff-scan CLI surface: --diff-base/--diff-reference/--diff-file/
--force-full parser definitions, their mutual exclusivity, and the
--repo-file (batch) refusal."""
from __future__ import annotations

import pytest

from vvaharness import cli
from vvaharness.orchestrator.entry import build_parser


def _parse(*argv):
    return build_parser().parse_args(["--repo", "/tmp/app", *argv])


def test_diff_base_parses():
    assert _parse("--diff-base", "main").diff_base == "main"


def test_diff_reference_parses():
    args = _parse("--diff-reference", "/tmp/app/security-scan/findings.json")
    assert args.diff_reference == "/tmp/app/security-scan/findings.json"


def test_diff_file_parses():
    assert _parse("--diff-file", "/tmp/x.patch").diff_file == "/tmp/x.patch"


def test_force_full_parses_as_flag():
    assert _parse("--force-full").force_full is True


def test_omitted_diff_flags_default_to_none_or_false():
    args = _parse()
    assert args.diff_base is None
    assert args.diff_reference is None
    assert args.diff_file is None
    assert args.force_full is False


def test_diff_base_and_diff_file_are_mutually_exclusive():
    with pytest.raises(SystemExit):
        _parse("--diff-base", "main", "--diff-file", "/tmp/x.patch")


def test_diff_reference_coexists_with_diff_base():
    # --diff-reference is NOT in the mutually-exclusive group -- it is the
    # carry-forward baseline, orthogonal to how the changed-file set itself
    # is derived.
    args = _parse("--diff-base", "main", "--diff-reference", "/tmp/f.json")
    assert args.diff_base == "main"
    assert args.diff_reference == "/tmp/f.json"


def test_diff_reference_coexists_with_diff_file():
    args = _parse("--diff-file", "/tmp/x.patch", "--diff-reference", "/tmp/f.json")
    assert args.diff_file == "/tmp/x.patch"
    assert args.diff_reference == "/tmp/f.json"


def test_step1_config_is_not_mutually_exclusive_with_diff_base():
    # A diff scan filters S3 units downstream of the walk, so --step1-config's
    # excludes and --diff-base compose rather than conflict.
    args = _parse("--diff-base", "main", "--step1-config", "/tmp/overlay.yaml")
    assert args.diff_base == "main"
    assert args.step1_config == "/tmp/overlay.yaml"


@pytest.mark.parametrize("flag,value", [
    ("--diff-base", "main"),
    ("--diff-file", "/tmp/x.patch"),
    ("--diff-reference", "/tmp/f.json"),
    ("--force-full", None),
])
def test_any_diff_flag_with_repo_file_refuses_with_exit_2(tmp_path, flag, value):
    list_file = tmp_path / "repos.txt"
    list_file.write_text("app1,repo1,/tmp/repo1\n", encoding="utf-8")
    argv = ["scan", "--repo-file", str(list_file), flag]
    if value is not None:
        argv.append(value)
    assert cli.main(argv) == 2


def test_repo_file_alone_is_unaffected(tmp_path, monkeypatch):
    # Confirms the new guard doesn't fire on an ordinary batch invocation that
    # carries no diff flag at all -- it should fail for its OWN reasons (here,
    # the list file doesn't resolve to anything scannable), never exit 2 from
    # the diff-scan guard specifically. Patch run_batch out so this stays a
    # pure argument-wiring check, not a real batch run.
    from vvaharness.orchestrator import entry

    list_file = tmp_path / "repos.txt"
    list_file.write_text("app1,repo1,/tmp/repo1\n", encoding="utf-8")
    monkeypatch.setattr(entry, "run_batch", lambda *a, **k: 0)
    monkeypatch.setattr(entry, "check_backends", lambda *a, **k: True)
    assert entry.main(["--repo-file", str(list_file), "--skip-preflight"]) == 0
