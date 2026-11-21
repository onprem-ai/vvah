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

"""The honesty contract: a level a backend cannot enforce must be refused, not run."""

from __future__ import annotations

import pytest

from vvaharness.backends.sandbox.capability import REQUIRED, assert_supports, missing
from vvaharness.backends.sandbox.models import Capability, CapabilityError, SandboxLevel

_FILESYSTEM = Capability.CONFINE_READS | Capability.CONFINE_WRITES


def test_every_level_has_a_requirement_entry() -> None:
    """A level with no row would silently require nothing at all."""
    assert set(REQUIRED) == set(SandboxLevel)


def test_none_requires_nothing() -> None:
    assert missing(SandboxLevel.NONE, Capability.NOTHING) is Capability.NOTHING


def test_a_backend_meeting_the_requirement_is_accepted() -> None:
    assert_supports("fake", SandboxLevel.WORKSPACE_WRITE, _FILESYSTEM)


def test_no_network_needs_more_than_filesystem_confinement() -> None:
    with pytest.raises(CapabilityError, match="deny_network"):
        assert_supports("fake", SandboxLevel.NO_NETWORK, _FILESYSTEM)


def test_the_refusal_names_the_backend_and_the_level() -> None:
    with pytest.raises(CapabilityError, match=r"via='fake'.*level='no-network'"):
        assert_supports("fake", SandboxLevel.NO_NETWORK, _FILESYSTEM)


def test_the_none_backend_cannot_enforce_any_real_level() -> None:
    """`via: none` declares nothing, so asking it for containment must fail loudly."""
    for level in (SandboxLevel.READ_ONLY, SandboxLevel.WORKSPACE_WRITE, SandboxLevel.NO_NETWORK):
        with pytest.raises(CapabilityError):
            assert_supports("none", level, Capability.NOTHING)


def test_docker_now_enforces_mediated_network() -> None:
    """Docker has no L7 egress control of its own, so this level is claimable only because the
    backend adds one: no network but loopback, and a socket to a CONNECT-proxy sidecar with a
    per-run allowlist. Withholding the capability -- the previous behaviour -- refused the level
    outright."""
    from vvaharness.backends.sandbox.docker.backend import DockerSandbox

    assert_supports("docker", SandboxLevel.MEDIATED_NETWORK, DockerSandbox().capabilities)


def test_docker_declares_the_levels_it_does_enforce() -> None:
    from vvaharness.backends.sandbox.docker.backend import DockerSandbox

    caps = DockerSandbox().capabilities
    for level in (SandboxLevel.READ_ONLY, SandboxLevel.WORKSPACE_WRITE, SandboxLevel.NO_NETWORK):
        assert_supports("docker", level, caps)
