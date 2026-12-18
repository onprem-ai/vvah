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

"""The stage system prompts and the dedup agent's prompt, which read the scanned repository, say that its text is data."""
from __future__ import annotations

import pytest

from vvaharness.dedup import standalone
from vvaharness.pipeline.stages.s2 import prompts as s2
from vvaharness.pipeline.stages.s4.prompts import build_system_prompt as s4_system
from vvaharness.pipeline.stages.s6.prompts import build_system_prompt as s6_system
from vvaharness.pipeline.stages.s8.prompts import build_chain_system
from vvaharness.util.repo_text import REPO_TEXT_IS_DATA


@pytest.mark.parametrize("build", [
    lambda: s2.agentic_system(structured=True),
    s2.snapshot_system,
    lambda: s2.SYSTEM,
    s4_system,
    s6_system,
    lambda: build_chain_system(graph=True),
], ids=["s2-agentic", "s2-snapshot", "s2-json-repair", "s4", "s6", "s8"])
def test_system_prompt_says_repository_text_is_data(build):
    assert REPO_TEXT_IS_DATA in build()


def test_the_dedup_agent_prompt_says_repository_text_is_data_after_its_role():
    """The dedup agent reads the target with Read and Grep, so its prompt carries the sentence too."""
    assert f"never decide from the text alone.\n\n{REPO_TEXT_IS_DATA}\n\n" in standalone._SYSTEM
