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

"""Graph-sourced security facts: the always-on enricher that writes them, read back per read."""
from __future__ import annotations

from vvaharness.codegraph.security.enricher import (
    CLASSIFIED_AS,
    CWE_LABEL,
    ENTRY_POINT_LABEL,
    INFERRED_CALL,
    SCAN_LABEL,
    SINK_LABEL,
    SOURCE_LABEL,
    SecurityEnricher,
)
from vvaharness.codegraph.security.view import SecurityView, view_for

__all__ = ["CLASSIFIED_AS", "CWE_LABEL", "ENTRY_POINT_LABEL", "INFERRED_CALL", "SCAN_LABEL",
          "SINK_LABEL", "SOURCE_LABEL", "SecurityEnricher", "SecurityView", "view_for"]
