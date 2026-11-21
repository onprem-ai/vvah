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

from __future__ import annotations

import pytest

from vvaharness.context_graph_sdk import AnalysisPhase, AnalysisProgress, ModelValidationError


def test_analysis_progress_validates_pipeline_and_item_counts() -> None:
    event = AnalysisProgress(AnalysisPhase.EXTRACTION, "Extracting", 3, 8, 5, 10)
    assert event.completed == 5 and event.total == 10

    with pytest.raises(ModelValidationError, match="outside the pipeline"):
        AnalysisProgress(AnalysisPhase.DISCOVERY, "Discovering", 0, 8)
    with pytest.raises(ModelValidationError, match="must be paired"):
        AnalysisProgress(AnalysisPhase.EXTRACTION, "Extracting", 3, 8, completed=1)
    with pytest.raises(ModelValidationError, match="counts are invalid"):
        AnalysisProgress(AnalysisPhase.EXTRACTION, "Extracting", 3, 8, 11, 10)
