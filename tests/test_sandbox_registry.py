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

"""Registry lookup, default selection, and the third-party BYOS seam."""

from __future__ import annotations

import pytest

from vvaharness.backends.sandbox.registry import get_sandbox, register_sandbox


def test_none_is_the_default_and_never_runs() -> None:
    sandbox = get_sandbox(None)
    with pytest.raises(RuntimeError, match="should never be called"):
        sandbox.run(["scan"], {}, None)


def test_unknown_via_raises() -> None:
    with pytest.raises(ValueError, match="unknown sandbox backend"):
        get_sandbox("nonexistent")


def test_register_sandbox_adds_a_third_party_backend() -> None:
    calls: list[str] = []

    class _Fake:
        def preflight(self, spec: object) -> None:
            calls.append("preflight")

        def run(self, argv: object, env: object, timeout: object) -> int:
            calls.append("run")
            return 0

        def teardown(self) -> None:
            calls.append("teardown")

    register_sandbox("fake-for-test", _Fake)
    sandbox = get_sandbox("fake-for-test")
    sandbox.preflight(None)
    assert calls == ["preflight"]


def test_register_sandbox_refuses_to_clobber_a_builtin() -> None:
    with pytest.raises(ValueError, match="already a built-in"):
        register_sandbox("docker", lambda: get_sandbox(None))
