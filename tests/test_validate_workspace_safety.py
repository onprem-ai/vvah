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

"""The ephemeral workspace is never allowed to delete operator data.

``_dispatch`` refuses a ``--workspace`` that points at a non-empty existing directory, or
one that resolves inside ``--repo`` (Claude Code's ancestor-directory settings walk would
then load the target's own CLAUDE.md). ``_cleanup_workspace`` removes the staging tree
without swallowing real failures.
"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from vvaharness.validation.cli import _dispatch, _is_nonempty_dir
from vvaharness.validation.cli._run import ValidationRunResult, _cleanup_workspace
from vvaharness.validation.models import RunMetadata

_CLI = "vvaharness.validation.cli"

# _dispatch reads .exit_code off the run result, so a stub must be the real NamedTuple.
_CLEAN_RUN = ValidationRunResult(exit_code=0, verdicts=(), metadata=RunMetadata())


def test_is_nonempty_dir(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    nonempty = tmp_path / "data"
    nonempty.mkdir()
    (nonempty / "f.txt").write_text("x", encoding="utf-8")

    assert _is_nonempty_dir(empty) is False
    assert _is_nonempty_dir(nonempty) is True
    assert _is_nonempty_dir(tmp_path / "missing") is False  # absent path is not a dir


def test_dispatch_refuses_nonempty_workspace(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "operator_data.txt").write_text("important", encoding="utf-8")
    called: list[object] = []

    with (
        patch(f"{_CLI}._apply_model_env", return_value=(0, {})),
        patch(f"{_CLI}.load_config", return_value=SimpleNamespace(max_findings=None)),
        patch(f"{_CLI}.run_validation", side_effect=lambda **k: called.append(k) or 0),
    ):
        rc = _dispatch(["--repo", str(repo), "--workspace", str(ws)])

    assert rc == 1
    assert called == []  # validation never ran, so the workspace was never deleted
    assert (ws / "operator_data.txt").exists()
    assert "not empty" in capsys.readouterr().err


def test_dispatch_allows_empty_workspace(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()  # exists but empty → allowed
    called: list[object] = []

    with (
        patch(f"{_CLI}._apply_model_env", return_value=(0, {})),
        patch(f"{_CLI}.load_config", return_value=SimpleNamespace(max_findings=None)),
        patch(f"{_CLI}.run_validation", side_effect=lambda **k: called.append(k) or _CLEAN_RUN),
    ):
        rc = _dispatch(["--repo", str(repo), "--workspace", str(ws)])

    assert rc == 0
    assert len(called) == 1  # proceeded into validation


def test_cleanup_workspace_removes_tree(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    (ws / "sub").mkdir(parents=True)
    (ws / "sub" / "f").write_text("x", encoding="utf-8")

    _cleanup_workspace(ws)

    assert not ws.exists()


def test_cleanup_workspace_missing_is_noop(tmp_path: Path) -> None:
    # An already-absent tree is clean; the helper must not raise.
    _cleanup_workspace(tmp_path / "never_existed")


@pytest.mark.parametrize("spelling", ["repo", "REPO"])
def test_dispatch_refuses_workspace_inside_repo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], spelling: str
) -> None:
    """A --workspace under --repo would put Claude Code's ancestor-directory settings
    walk back onto the target's own CLAUDE.md; also when --repo is spelled in another
    letter case on a case-insensitive volume."""
    (tmp_path / "repo").mkdir()
    repo = tmp_path / spelling
    if not repo.exists():
        pytest.skip("case-sensitive filesystem")
    ws = tmp_path / "repo" / "security-remediation" / "validation"
    called: list[object] = []

    with (
        patch(f"{_CLI}._apply_model_env", return_value=(0, {})),
        patch(f"{_CLI}.load_config", return_value=SimpleNamespace(max_findings=None)),
        patch(f"{_CLI}.run_validation", side_effect=lambda **k: called.append(k) or _CLEAN_RUN),
    ):
        rc = _dispatch(["--repo", str(repo), "--workspace", str(ws)])

    assert rc == 1
    assert called == []  # validation never ran
    assert "inside --repo" in capsys.readouterr().err


def test_dispatch_default_workspace_is_outside_repo_and_cleaned_up(tmp_path: Path) -> None:
    """With no --workspace, the staging root is a fresh temp dir outside --repo, and it
    is removed once the run finishes."""
    repo = tmp_path / "repo"
    repo.mkdir()
    captured: dict[str, Path] = {}

    def _capture(**kwargs: object) -> ValidationRunResult:
        workspace_root = kwargs["workspace_root"]
        assert isinstance(workspace_root, Path)
        captured["workspace_root"] = workspace_root
        assert workspace_root.exists()  # still there while the run is "in progress"
        return _CLEAN_RUN

    with (
        patch(f"{_CLI}._apply_model_env", return_value=(0, {})),
        patch(f"{_CLI}.load_config", return_value=SimpleNamespace(max_findings=None)),
        patch(f"{_CLI}.run_validation", side_effect=_capture),
    ):
        rc = _dispatch(["--repo", str(repo)])

    assert rc == 0
    workspace_root = captured["workspace_root"]
    assert workspace_root.name.startswith("vvah-validate-")
    assert not workspace_root.is_relative_to(repo.resolve())
    assert not workspace_root.exists()  # cleaned up after the run


def test_dispatch_cleans_up_default_workspace_on_failure(tmp_path: Path) -> None:
    """The owned tempdir must not leak even when run_validation raises."""
    repo = tmp_path / "repo"
    repo.mkdir()
    captured: dict[str, Path] = {}

    def _raise(**kwargs: object) -> None:
        workspace_root = kwargs["workspace_root"]
        assert isinstance(workspace_root, Path)
        captured["workspace_root"] = workspace_root
        raise RuntimeError("boom")

    with (
        patch(f"{_CLI}._apply_model_env", return_value=(0, {})),
        patch(f"{_CLI}.load_config", return_value=SimpleNamespace(max_findings=None)),
        patch(f"{_CLI}.run_validation", side_effect=_raise),
    ):
        with pytest.raises(RuntimeError):
            _dispatch(["--repo", str(repo)])

    assert not captured["workspace_root"].exists()


def test_dispatch_refuses_default_workspace_resolving_inside_repo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A TMPDIR pointed inside --repo must be refused, and the stray dir removed."""
    repo = tmp_path / "repo"
    repo.mkdir()
    stray = repo / "stray-ws"

    def _fake_mkdtemp(*, prefix: str = "") -> str:
        del prefix
        stray.mkdir(parents=True)
        return str(stray)

    called: list[object] = []
    with (
        patch(f"{_CLI}._apply_model_env", return_value=(0, {})),
        patch(f"{_CLI}.load_config", return_value=SimpleNamespace(max_findings=None)),
        patch(f"{_CLI}.tempfile.mkdtemp", side_effect=_fake_mkdtemp),
        patch(f"{_CLI}.run_validation", side_effect=lambda **k: called.append(k) or 0),
    ):
        rc = _dispatch(["--repo", str(repo)])

    assert rc == 1
    assert called == []
    assert not stray.exists()
    assert "resolved inside --repo" in capsys.readouterr().err
