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

from vvaharness.context_graph_sdk.discovery.walker import RepositoryWalk
from vvaharness.context_graph_sdk.extractors.records import ExtractionResult
from vvaharness.context_graph_sdk.ingestion import BuiltinExtractionRegistry
from vvaharness.context_graph_sdk.plugins import PluginMetadata, PluginPhase
from vvaharness.context_graph_sdk.project.config import ProjectConfig


class LanguageCapability:
    metadata = PluginMetadata(PluginPhase.EXTRACTION, 10, "language-fixture", "1")
    languages = ("python",)

    def __init__(self) -> None:
        self.received: RepositoryWalk | None = None

    def extract(self, repository: RepositoryWalk) -> ExtractionResult:
        self.received = repository
        return ExtractionResult()


class ProjectCapability:
    metadata = PluginMetadata(PluginPhase.EXTRACTION, 20, "project-fixture", "1")

    def __init__(self) -> None:
        self.received: RepositoryWalk | None = None

    def extract(self, repository: RepositoryWalk) -> ProjectConfig:
        self.received = repository
        return ProjectConfig()


def test_builtin_registry_executes_capability_contracts() -> None:
    walk = RepositoryWalk("/repository", (), (), ())
    language = LanguageCapability()
    project = ProjectCapability()

    result = BuiltinExtractionRegistry(language, project).run(walk)

    assert language.received is walk
    assert project.received is walk
    assert result.extraction == ExtractionResult()
    assert result.config == ProjectConfig()
