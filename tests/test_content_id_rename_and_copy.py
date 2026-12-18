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

"""The content id on a renamed file and with a copy of its function inserted above, pinned as it is today."""
from __future__ import annotations

from vvaharness.codegraph.build import build_graph
from vvaharness.models import Finding
from vvaharness.models.vocab import VulnClass
from vvaharness.orchestrator.content_id import stamp_content_ids
from vvaharness.pipeline.stages.s5.enrich import FileCache

_APP = (
    "import os\n"
    "\n"
    "\n"
    "def handler(cmd):\n"
    "    os.system(cmd)\n"
    "    return 0\n"
)
_SINK = 5
_COPY = "def handler(cmd):\n    os.system(cmd)\n    return 0\n\n\n"


def _ids(tmp_path_factory, name: str, app: str, line: int, file: str = "app.py") -> tuple[str, str]:
    """The content id and place id of one finding at *file*:*line*, with a graph of the one-file repository."""
    repo = tmp_path_factory.mktemp(name)
    (repo / file).write_text(app, encoding="utf-8")
    handle = build_graph(str(repo), name, tmp_path_factory.mktemp(f"{name}-ws"))
    try:
        lines = FileCache(repo).lines(file)
        assert lines and lines[line - 1].strip() == "os.system(cmd)"
        finding = Finding(title="command injection", file=file, line_start=line,
                          vuln_class=VulnClass.INJECTION, cwe="CWE-78")
        stamp_content_ids([finding], FileCache(repo).lines, handle, str(repo))
        return finding.content_id, finding.place_id
    finally:
        handle.close()


def test_a_renamed_file_gives_new_ids(tmp_path_factory):
    """The path is in the material and in the graph id of the function, so diff mode links a renamed file's findings by its line tiers."""
    content, place = _ids(tmp_path_factory, "pin-base", _APP, _SINK)
    renamed_content, renamed_place = _ids(tmp_path_factory, "pin-renamed", _APP, _SINK, "service.py")
    assert content and place
    assert renamed_content != content
    assert renamed_place != place


def test_a_copy_of_the_function_inserted_above_changes_the_id_of_both(tmp_path_factory):
    """Two byte-identical definitions of one name are told apart by their lines, so neither keeps the id."""
    content, _place = _ids(tmp_path_factory, "pin-alone", _APP, _SINK)
    doubled = _APP.replace("def handler", _COPY + "def handler", 1)
    copy, _ = _ids(tmp_path_factory, "pin-copy", doubled, _SINK)
    original, _ = _ids(tmp_path_factory, "pin-original", doubled, _SINK + _COPY.count("\n"))
    assert len({content, copy, original}) == 3
