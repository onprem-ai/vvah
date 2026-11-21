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

"""Semgrep in the sandbox image: one pinned version, an opt-in install, and a label the gate reads."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PIN_FILE = _REPO_ROOT / "docker" / "sandbox" / "semgrep-requirements.txt"
_DOCKERFILE = _REPO_ROOT / "docker" / "sandbox" / "Dockerfile"
_INTEGRATIONS = _REPO_ROOT / "docs" / "integrations.md"
_PIN_RE = re.compile(r"\bsemgrep==([0-9][0-9A-Za-z.]*)")


def _pinned_version() -> str:
    """The one version the pin file names, refusing a file that names none or several."""
    pins = [line.strip() for line in _PIN_FILE.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")]
    assert len(pins) == 1, f"{_PIN_FILE.name} must pin exactly one requirement: {pins}"
    match = _PIN_RE.fullmatch(pins[0])
    assert match, f"{_PIN_FILE.name} must pin semgrep to one exact version: {pins[0]!r}"
    return match.group(1)


def test_the_docs_name_the_version_the_image_pins() -> None:
    """A host install and the image must run one Semgrep; the docs are where a host learns it."""
    pinned = _pinned_version()
    named = set(_PIN_RE.findall(_INTEGRATIONS.read_text(encoding="utf-8")))
    assert named == {pinned}, (
        f"docs/integrations.md names semgrep {sorted(named)}, but {_PIN_FILE.name} pins "
        f"{pinned}: update the docs with the pin")


def test_the_image_installs_semgrep_only_on_request_and_from_the_pin_file() -> None:
    text = _DOCKERFILE.read_text(encoding="utf-8")
    assert "ARG INSTALL_SEMGREP=\n" in text, "Semgrep must be absent unless the build asks"
    assert "COPY docker/sandbox/semgrep-requirements.txt /opt/semgrep-requirements.txt" in text
    assert 'if [ "${INSTALL_SEMGREP}" = "1" ]' in text
    assert "/opt/semgrep/bin/pip install" in text and "-r /opt/semgrep-requirements.txt" in text
    # The project's own install must stay the last pip install, after the source is copied.
    assert text.index("/opt/semgrep/bin/pip install") < text.index("COPY vvaharness/")


def test_the_image_label_is_the_one_the_gate_reads() -> None:
    pytest.importorskip("docker")
    from vvaharness.backends.sandbox.docker.client import SEMGREP_IMAGE_LABEL

    text = _DOCKERFILE.read_text(encoding="utf-8")
    assert f'LABEL {SEMGREP_IMAGE_LABEL}="${{INSTALL_SEMGREP}}"' in text


@pytest.mark.parametrize(("labels", "warned"), [
    ({"org.vvaharness.semgrep": "1"}, False),
    ({"org.vvaharness.semgrep": ""}, True),
    ({}, True),
])
def test_an_image_built_without_semgrep_is_warned_about(
        labels: dict, warned: bool, capsys: pytest.CaptureFixture[str]) -> None:
    pytest.importorskip("docker")
    from fixtures.docker_fakes import IMAGE_ID, FakeDockerClient

    from vvaharness.backends.sandbox.docker import client as daemon

    daemon.warn_missing_semgrep(FakeDockerClient(labels=labels), IMAGE_ID)
    err = capsys.readouterr().err
    assert ("INSTALL_SEMGREP=1" in err) is warned


def test_an_image_that_cannot_describe_itself_still_runs(
        capsys: pytest.CaptureFixture[str]) -> None:
    """Advisory only: a label lookup that fails must not refuse the run, nor say anything."""
    pytest.importorskip("docker")
    from vvaharness.backends.sandbox.docker import client as daemon

    class _Broken:
        class images:  # noqa: N801 - mirrors docker-py's attribute name
            @staticmethod
            def get(_image: str) -> object:
                raise RuntimeError("daemon went away")

    daemon.warn_missing_semgrep(_Broken(), "sha256:any")
    assert capsys.readouterr().err == ""


def test_preflight_checks_the_image_only_for_a_scan_that_loads_the_plugin(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    pytest.importorskip("docker")
    from fixtures.docker_fakes import FakeDockerClient

    from vvaharness.backends.sandbox.docker import client as daemon
    from vvaharness.backends.sandbox.docker.backend import DockerSandbox
    from vvaharness.backends.sandbox.models import Mount, SandboxLevel, SandboxSpec

    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(daemon, "connect", lambda **_kwargs: FakeDockerClient())

    def _preflight(needs_semgrep: bool) -> str:
        DockerSandbox().preflight(SandboxSpec(
            level=SandboxLevel.WORKSPACE_WRITE,
            mounts=(Mount(source=repo, target=Path("/workspace"), writable=True),),
            image="vvaharness-sandbox:local", workdir=Path("/opt/vvaharness"),
            needs_semgrep=needs_semgrep))
        return capsys.readouterr().err

    assert "INSTALL_SEMGREP=1" in _preflight(True)
    assert "INSTALL_SEMGREP=1" not in _preflight(False)
