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

import errno
from pathlib import Path

import pytest

from vvaharness.cli._commands import _estimate


def test_estimate_matches_scope_before_and_after_outputs(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    monkeypatch.delenv("VVAHARNESS_ALLOW_CWD_CONFIG", raising=False)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.tsx").write_text("export default () => <div />;")
    (repo / "app.py").write_text("print('hello')")
    (repo / "Dockerfile").write_text("FROM python:3.11")
    (repo / "README.md").write_text("# Application")
    config = tmp_path / "profile.yaml"
    config.write_text("step1:\n  exclude_globs: ['README.md']\n  max_file_kb: 1\n")
    (repo / "large.py").write_text("x" * 2048)
    outside = tmp_path / "outside.py"
    outside.write_text("private")
    (repo / "external.py").symlink_to(outside)
    arguments = ["--repo", str(repo), "--config", str(config)]
    assert _estimate(arguments) == 0
    before = capsys.readouterr().out
    assert "in-scope files   : 3" in before
    assert "250," in before and "1,000," in before
    for directory, name in ((".vvaharness/skills/lens", "SKILL.md"),
                            ("security-scan", "findings.json"),
                            ("security-remediation/case", "finding_case.json"),
                            ("node_modules/pkg", "index.js"),
                            ("tests", "test_app.py")):
        output = repo / directory
        output.mkdir(parents=True)
        (output / name).write_text("x" * 5000)
    assert _estimate(arguments) == 0
    assert capsys.readouterr().out == before


def test_estimate_refuses_config_inside_target(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("VVAHARNESS_ALLOW_CWD_CONFIG", raising=False)
    config = tmp_path / "config.yaml"
    config.write_text("{}")
    assert _estimate([f"--repo={tmp_path}", f"--config={config}"]) == 2


def test_estimate_missing_repo_and_help(capsys):
    assert _estimate([]) == 2
    assert _estimate(["--help"]) == 0


@pytest.mark.parametrize("error", [OSError(errno.ENAMETOOLONG, "path too long"),
                                  OSError(22, "Windows path error", None, 206),
                                  ValueError("embedded null character")])
def test_estimate_invalid_path_does_not_load_config(tmp_path, monkeypatch, capsys, error):
    from vvaharness import config

    target = tmp_path / "invalid"
    original_stat = Path.stat

    def path_stat(path, *args, **kwargs):
        if path == target:
            raise error
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", path_stat)
    monkeypatch.setattr(config, "load", lambda *args: pytest.fail("invalid target loaded config"))
    assert _estimate(["--repo", str(target)]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_estimate_preserves_directory_requirement(tmp_path, capsys):
    target = tmp_path / "file.py"
    target.write_text("pass\n", encoding="utf-8")
    assert _estimate(["--repo", str(target)]) == 1
    assert _estimate(["--repo", str(tmp_path / "missing")]) == 1


def test_estimate_valid_directory_retains_configured_inventory(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("pass\n", encoding="utf-8")
    (repo / "ignored.py").write_text("pass\n", encoding="utf-8")
    config = tmp_path / "profile.yaml"
    config.write_text("step1:\n  exclude_globs: ['ignored.py']\n", encoding="utf-8")
    assert _estimate(["--repo", str(repo), "--config", str(config)]) == 0
    assert "in-scope files   : 1" in capsys.readouterr().out


def test_estimate_scope_walk_error_is_a_usage_error(tmp_path, monkeypatch, capsys):
    from vvaharness import scope

    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    config = tmp_path / "profile.yaml"
    config.write_text("{}", encoding="utf-8")

    def failed_walk(*args, **kwargs):
        raise OSError(errno.ENAMETOOLONG, "scope root too long")

    monkeypatch.setattr(scope, "_walk_repo", failed_walk)
    assert _estimate(["--repo", str(repo), "--config", str(config)]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_estimate_prints_the_session_caps_of_the_config(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    monkeypatch.delenv("VVAHARNESS_ALLOW_CWD_CONFIG", raising=False)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hello')")
    config = tmp_path / "config.yaml"
    config.write_text("step4:\n  max_model_calls: 7\n")
    assert _estimate(["--repo", str(repo), "--config", str(config)]) == 0
    s4 = [line for line in capsys.readouterr().out.splitlines() if line.strip().startswith("S4 ")]
    assert len(s4) == 1 and "model calls 7," in s4[0]
