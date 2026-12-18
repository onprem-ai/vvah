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

"""The shared fallback site key keeps the exact shapes S4 and S5 built by hand."""
from vvaharness.codegraph.security.view import Sink as ViewSink
from vvaharness.pipeline import reconcile


def test_category_site_key_keeps_the_file_line_category_shape():
    got = [reconcile.category_site_key("app/db.py", 42, cwe, vc)
           for cwe, vc in (("CWE-89", "injection"), (None, "logic"), ("CWE-564", "injection"),
                           ("not-a-cwe", "other"))]
    assert got == ["app/db.py:42:CWE-89", "app/db.py:42:logic", "app/db.py:42:CWE-89",
                   "app/db.py:42:other"]


def test_view_sink_model_key_matches_the_hand_built_shape():
    s = ViewSink(path="app/db.py", line=7, callee="  Cursor.Execute ", family="sql",
                 construction="", symbol_id="", status="", entry="", cwe="CWE-89")
    assert s.as_model().site_key() == f"{s.path}:{s.line}:{s.callee.strip().lower()}"
