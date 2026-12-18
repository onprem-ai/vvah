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

"""The upgrade note of docs/sdk.md: each 1.6.0 argument it names behaves as the note says."""
from __future__ import annotations

from pathlib import Path

import pytest

from vvaharness.sdk import ContextPackage, Handoff, SeedPackage

_NOTE = (Path(__file__).resolve().parents[1] / "docs" / "sdk.md").read_text(encoding="utf-8")


def test_the_note_names_each_removed_argument():
    assert "## Upgrading from 1.6.0" in _NOTE
    for call in ("`ContextPackage(seed_taint_paths=...)`", "`SeedPackage(taint_paths=...)`",
                 "`Handoff(run_id=...)`", "`ContextPackage.ast_context_view(max_edges=...)`"):
        assert call in _NOTE


def test_context_package_ignores_seed_taint_paths():
    ctx = ContextPackage(repo_root=".", language="python",
                         seed_taint_paths=[["a.py:1", "b.py:2"]])  # type: ignore[call-arg]
    assert not hasattr(ctx, "seed_taint_paths")
    assert "seed_taint_paths" not in ctx.model_dump()


def test_ast_context_view_refuses_max_edges():
    ctx = ContextPackage(repo_root=".", language="python")
    with pytest.raises(TypeError, match="max_edges"):
        ctx.ast_context_view(max_edges=10)  # type: ignore[call-arg]


def test_seed_package_refuses_taint_paths():
    with pytest.raises(TypeError, match="taint_paths"):
        SeedPackage(taint_paths=[["a.py:1"]])  # type: ignore[call-arg]


def test_handoff_refuses_run_id_and_still_reads_it_with_a_warning():
    with pytest.raises(TypeError, match="run_id"):
        Handoff(run_id="r", scan_id="s", stage="s4", finding_count=1)  # type: ignore[call-arg]
    handoff = Handoff(repo_id="r", scan_id="s", stage="s4", finding_count=1)
    with pytest.warns(DeprecationWarning, match="repo_id"):
        assert handoff.run_id == "r"
