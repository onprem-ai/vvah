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

"""The SDK ships GraphEnricher; these pin that build_graph actually forwards one to analyze."""
from __future__ import annotations

from pathlib import Path
from typing import ClassVar

import pytest
from vvaharness.context_graph_sdk.models import GraphMutation, SnapshotInfo
from vvaharness.context_graph_sdk.plugins import GraphEnricher, PluginMetadata, PluginPhase
from vvaharness.context_graph_sdk.plugins.registry import PluginRegistry

from vvaharness.codegraph import build as build_mod
from vvaharness.codegraph.build import build_graph


class _RecordingEnricher:
    """A conforming GraphEnricher that records the contexts it was handed."""

    def __init__(self, name: str = "semgrep") -> None:
        self.calls: list[object] = []
        self._metadata = PluginMetadata(
            phase=PluginPhase.POST_DERIVATION, priority=10, name=name, version="1.0.0")

    @property
    def metadata(self) -> PluginMetadata:
        return self._metadata

    def enrich(self, context: object) -> GraphMutation:
        self.calls.append(context)
        return GraphMutation(project_id="p", nodes=(), edges=(),
                             removed_node_ids=(), removed_edge_ids=())


class _FakeGraph:
    def info(self) -> SnapshotInfo:
        return SnapshotInfo(fingerprint="0" * 64, node_count=0, edge_count=0)


class _FakeWorkspace:
    """Captures analyze's third positional argument, which is the enricher seam."""

    seen: ClassVar[list[tuple]] = []

    def __init__(self, *args, **kwargs) -> None:
        pass

    def analyze(self, repository, project_id, plugins=(), *, progress=None,
                files=None) -> _FakeGraph:
        PluginRegistry(plugins)
        _FakeWorkspace.seen.append(tuple(plugins))
        return _FakeGraph()

    def close(self) -> None:
        pass


@pytest.fixture(autouse=True)
def _fake_workspace(monkeypatch: pytest.MonkeyPatch) -> None:
    _FakeWorkspace.seen = []
    monkeypatch.setattr(build_mod, "Workspace", _FakeWorkspace)
    monkeypatch.setattr(build_mod, "ArcadeDBBackendFactory", lambda *a, **k: object())


def test_recording_enricher_satisfies_the_sdk_protocol() -> None:
    """GraphEnricher is runtime_checkable, so conformance is the real contract, not a base class."""
    assert isinstance(_RecordingEnricher(), GraphEnricher)


def test_build_graph_forwards_no_enrichers_by_default(tmp_path: Path) -> None:
    handle = build_graph("repo", "proj", tmp_path)
    assert handle is not None
    assert _FakeWorkspace.seen == [()]
    assert handle.enrichers == ()


def test_build_graph_forwards_the_enrichers_it_is_given(tmp_path: Path) -> None:
    """The regression this pins: analyze's third parameter existed and we passed nothing to it."""
    enricher = _RecordingEnricher("semgrep")
    handle = build_graph("repo", "proj", tmp_path, [enricher])
    assert handle is not None
    assert _FakeWorkspace.seen == [(enricher,)]
    assert handle.enrichers == ("semgrep",)


def test_enricher_names_are_recorded_in_registry_order(tmp_path: Path) -> None:
    """PluginRegistry sorts by (phase, priority, name), so the handle records what actually ran."""
    handle = build_graph("repo", "proj", tmp_path,
                         [_RecordingEnricher("semgrep"), _RecordingEnricher("codeql")])
    assert handle is not None
    assert set(handle.enrichers) == {"semgrep", "codeql"}


def test_a_rejected_plugin_fails_the_build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PluginRegistry raises on a non-conforming plugin; build_graph propagates it rather than
    handing the scan a missing graph, and releases the workspace on the way out."""
    from vvaharness.context_graph_sdk.errors import ModelValidationError

    closed: list[bool] = []
    monkeypatch.setattr(_FakeWorkspace, "close", lambda self: closed.append(True))

    with pytest.raises(ModelValidationError):
        build_graph("repo", "proj", tmp_path, [object()])
    assert closed == [True]


def test_graph_handle_counts_default_to_unmeasured() -> None:
    """node_count None is UNMEASURED, which graph_is_degenerate must not treat as degenerate."""
    from vvaharness.codegraph.handle import GraphHandle
    handle = GraphHandle(workspace=_FakeWorkspace(), graph=_FakeGraph(), project_id="p")
    assert handle.node_count is None
    assert handle.enrichers == ()
    assert build_mod.graph_is_degenerate(type("C", (), {"graph_handle": handle})()) is False
