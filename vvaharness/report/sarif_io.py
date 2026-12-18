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

"""The one disk-write path for a built SARIF 2.1.0 document, used by S9."""
from __future__ import annotations

import json
from pathlib import Path

from vvaharness.report.redact import redact_tree
from vvaharness.util import console


def write_sarif_doc(doc: dict, sarif_path: Path) -> Path:
    """Redact *doc*, write it to *sarif_path*, log its result count, return the path."""
    with open(sarif_path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(redact_tree(doc), indent=2))
        fh.write("\n")
    n_results = len(doc["runs"][0]["results"])
    console.write(f"  SARIF written: {sarif_path} ({n_results} results)")
    return sarif_path


__all__ = ["write_sarif_doc"]
