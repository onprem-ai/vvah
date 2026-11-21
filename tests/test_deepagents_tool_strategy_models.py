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

"""A listed non-Anthropic model gets its S10/S11 outcome as a tool call, not native JSON."""

from __future__ import annotations

import pytest
from langchain.agents.structured_output import ToolStrategy

from vvaharness.backends.harness.deepagents.options.response_format import (
    _response_format,
    _strategy_for,
)
from vvaharness.remediation_agent.models import FixerResult, RemediationVerdict
from vvaharness.validation.models.persona_report import PersonaReport
from vvaharness.validation.session.setup import ValidationOutput

_OUTCOMES = (RemediationVerdict, FixerResult, PersonaReport, ValidationOutput)


@pytest.mark.parametrize("model_id", ["grok-4.7", "xai/grok-4.7", "GROK-4.7"])
@pytest.mark.parametrize("schema", _OUTCOMES, ids=lambda s: s.__name__)
def test_grok_4_7_gets_every_outcome_as_a_tool_call(model_id: str, schema: type) -> None:
    """On native JSON it ends the session on a first-turn status note; S10 and S11 alike."""
    strategy = _strategy_for(schema, model_id, "openai")
    assert isinstance(strategy, ToolStrategy)
    assert strategy.schema is schema


@pytest.mark.parametrize("model_id", ["grok-4.6", "grok-4.5", "gpt-5.5", "gpt-6-astra",
                                      "kimi-k2.7-code"])
def test_unlisted_openai_models_keep_the_bare_schema(model_id: str) -> None:
    assert _response_format(RemediationVerdict, model_id, "openai") is RemediationVerdict
