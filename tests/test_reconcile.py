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

"""reconcile keeps no cross-scan matching helper."""
from __future__ import annotations

from vvaharness.pipeline import reconcile


def test_cross_scan_matching_helpers_are_gone():
    assert not hasattr(reconcile, "anchor_hash")
    assert not hasattr(reconcile, "title_overlap")
