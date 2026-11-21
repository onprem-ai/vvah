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

"""The S1 module map reads every community/file pair, however many pages that takes."""
from __future__ import annotations

from pathlib import Path

import pytest

from vvaharness.codegraph import queries
from vvaharness.codegraph.build import build_graph


def _repository(root: Path) -> Path:
    root.mkdir()
    for index in range(4):
        (root / f"service_{index}.py").write_text(
            f"def handler_{index}():\n    return helper_{index}()\n\n\n"
            f"def helper_{index}():\n    return {index}\n"
        )
    return root


def test_module_map_is_the_same_across_page_sizes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handle = build_graph(str(_repository(tmp_path / "repo")), "repo", tmp_path / "workspace")
    try:
        single_page = queries.communities_as_modules(handle)
        pairs = sum(len(paths) for paths in single_page.values())
        assert pairs > 1
        monkeypatch.setattr(queries, "_COMMUNITY_FILES_PAGE_ROWS", 1)
        assert queries.communities_as_modules(handle) == single_page
    finally:
        handle.close()
