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

from vvaharness.context_graph_sdk import GraphMutation, ModelValidationError, ProjectId
from vvaharness.context_graph_sdk.pipeline import PluginContext
from vvaharness.context_graph_sdk.plugins import GraphEnricher, PluginMetadata, PluginPhase
from vvaharness.context_graph_sdk.plugins.registry import MAX_LOCAL_PLUGINS, PluginRegistry


class Plugin:
    def __init__(self, name: str, phase: PluginPhase, priority: int = 0) -> None:
        self.metadata = PluginMetadata(phase, priority, name, "1")

    def enrich(self, context: PluginContext) -> GraphMutation:
        return GraphMutation(context.project.project_id)


def test_registry_is_explicit_deterministic_and_phase_filtered() -> None:
    post = Plugin("post", PluginPhase.POST_DERIVATION, 20)
    early_post = Plugin("early-post", PluginPhase.POST_DERIVATION, 10)
    pre = Plugin("pre", PluginPhase.PRE_DERIVATION, 100)
    registry = PluginRegistry((post, early_post, pre))
    registered: tuple[GraphEnricher, ...] = tuple(registry)
    assert [plugin.metadata.name for plugin in registered] == ["pre", "early-post", "post"]
    assert registry.for_phase(PluginPhase.POST_DERIVATION) == (early_post, post)


def test_registry_rejects_duplicates_unsupported_phases_and_bounds() -> None:
    with pytest.raises(ModelValidationError, match="duplicate"):
        PluginRegistry(
            (
                Plugin("same", PluginPhase.POST_DERIVATION),
                Plugin("same", PluginPhase.PRE_DERIVATION),
            )
        )
    with pytest.raises(ModelValidationError, match="unsupported phase"):
        PluginRegistry((Plugin("correlator", PluginPhase.CORRELATION),))
    with pytest.raises(ModelValidationError, match="priority"):
        PluginRegistry((Plugin("large-priority", PluginPhase.POST_DERIVATION, 10_001),))
    too_many = tuple(
        Plugin(f"plugin-{index}", PluginPhase.POST_DERIVATION)
        for index in range(MAX_LOCAL_PLUGINS + 1)
    )
    with pytest.raises(ModelValidationError, match="count"):
        PluginRegistry(too_many)


def test_registry_rejects_non_enricher_objects() -> None:
    with pytest.raises(ModelValidationError, match="GraphEnricher"):
        PluginRegistry((ProjectId("not-a-plugin"),))  # type: ignore[arg-type]
