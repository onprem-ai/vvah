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

# pyright: reportPrivateUsage=false

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from vvaharness.context_graph_sdk import (
    CorrelationEdge,
    CorrelationEndpointRole,
    CorrelationType,
    NodeRef,
    PluginError,
    ProjectId,
    SnapshotLifecycleError,
    Workspace,
    freeze_properties,
    make_global_id,
)
from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory
from vvaharness.context_graph_sdk.models import ResolvedCorrelation
from vvaharness.context_graph_sdk.pipeline import CorrelationContext
from vvaharness.context_graph_sdk.plugins import PluginMetadata, PluginPhase
from vvaharness.context_graph_sdk.query import ContextLimits


def repository(path: Path) -> Path:
    path.mkdir()
    (path / "go.mod").write_text("module shared/pkg\n")
    (path / "api.go").write_text("package shared\n\nfunc SharedAPI() {}\n")
    return path


class PackageProvider:
    def __init__(self, version: str = "1") -> None:
        self.metadata = PluginMetadata(PluginPhase.CORRELATION, 0, "package-identity", version)

    def correlate(self, context: CorrelationContext) -> tuple[CorrelationEdge, ...]:
        candidate_modules = [
            node
            for node in context.candidate.nodes
            if "Module" in node.labels and node.properties.to_dict().get("name") == "shared/pkg"
        ]
        candidate_symbols = [
            node
            for node in context.candidate.nodes
            if "Function" in node.labels and node.properties.to_dict().get("name") == "SharedAPI"
        ]
        if len(candidate_modules) != 1 or len(candidate_symbols) != 1:
            return ()
        candidate_symbol = candidate_symbols[0]
        correlations: list[CorrelationEdge] = []
        for peer in context.accepted:
            modules = context.graph_reader.query(
                peer.locator,
                "MATCH (m:Module {name:$name}) RETURN m.id AS id,m.localId AS localId LIMIT 2",
                freeze_properties({"name": "shared/pkg"}),
                2,
            )
            if len(modules) != 1:
                continue
            symbols = context.graph_reader.query(
                peer.locator,
                "MATCH (n:Function {name:$name}) RETURN n.id AS id,n.localId AS localId LIMIT 2",
                freeze_properties({"name": "SharedAPI"}),
                2,
            )
            if len(symbols) != 1:
                continue
            candidate_ref = NodeRef(
                candidate_symbol.project_id,
                context.candidate.snapshot_id,
                candidate_symbol.local_id,
                candidate_symbol.id,
            )
            candidate_module = candidate_modules[0]
            candidate_module_ref = NodeRef(
                candidate_module.project_id,
                context.candidate.snapshot_id,
                candidate_module.local_id,
                candidate_module.id,
            )
            peer_ref = NodeRef(
                peer.project.project_id,
                peer.snapshot_id,
                str(symbols[0]["localId"]),
                str(symbols[0]["id"]),
            )
            peer_module_ref = NodeRef(
                peer.project.project_id,
                peer.snapshot_id,
                str(modules[0]["localId"]),
                str(modules[0]["id"]),
            )
            source, target = sorted((candidate_ref, peer_ref), key=lambda ref: ref.project_id.value)
            module_source, module_target = sorted(
                (candidate_module_ref, peer_module_ref),
                key=lambda ref: ref.project_id.value,
            )
            for relationship, edge_source, edge_target in (
                (CorrelationType.SHARED_TYPE, source, target),
                (CorrelationType.CROSS_REPO_DEPENDENCY, source, target),
                (CorrelationType.CROSS_REPO_DEPENDENCY, module_source, module_target),
            ):
                correlations.append(
                    CorrelationEdge(
                        edge_source,
                        relationship,
                        edge_target,
                        self.metadata.name,
                        self.metadata.version,
                        1.0,
                        "matching authoritative module coordinate shared/pkg",
                        freeze_properties({"module": "shared/pkg"}),
                    )
                )
        return tuple(correlations)


class FailingProvider(PackageProvider):
    def correlate(self, context: CorrelationContext) -> tuple[CorrelationEdge, ...]:
        raise RuntimeError(f"provider failed for {context.candidate.project.project_id}")


class InvalidEndpointProvider(PackageProvider):
    def correlate(self, context: CorrelationContext) -> tuple[CorrelationEdge, ...]:
        edges = super().correlate(context)
        if not edges:
            return ()
        edge = edges[0]
        invalid = NodeRef(
            edge.target.project_id,
            edge.target.snapshot_id,
            "missing",
            # Globally valid identity, but absent from the accepted target graph.
            make_global_id(edge.target.project_id, "missing"),
        )
        return (
            CorrelationEdge(
                edge.source,
                edge.relationship_type,
                invalid,
                edge.provider_name,
                edge.provider_version,
                edge.confidence,
                edge.reason,
            ),
        )


def analyze_order(workspace_path: Path, first: str, second: str):
    provider = PackageProvider()
    with Workspace(
        workspace_path,
        ArcadeDBBackendFactory(),
        correlation_providers=(provider,),
    ) as workspace:
        graphs = {
            first: workspace.analyze(repository(workspace_path.parent / f"repo-{first}"), first),
            second: workspace.analyze(repository(workspace_path.parent / f"repo-{second}"), second),
        }
        first_result = graphs[first].correlations("SharedAPI")
        second_result = graphs[second].correlations("SharedAPI")
        first_dependency = next(
            match
            for match in first_result.matches
            if match.relationship_type == CorrelationType.CROSS_REPO_DEPENDENCY
        )
        second_dependency = next(
            match
            for match in second_result.matches
            if match.relationship_type == CorrelationType.CROSS_REPO_DEPENDENCY
        )
        return (
            first_dependency.source.project_id,
            first_dependency.target.project_id,
            first_dependency.queried_endpoint,
            second_dependency.source.project_id,
            second_dependency.target.project_id,
            second_dependency.queried_endpoint,
        )


def test_provider_is_symmetric_in_both_analysis_orders(tmp_path: Path) -> None:
    forward = analyze_order(tmp_path / "forward", "alpha", "beta")
    reverse = analyze_order(tmp_path / "reverse", "beta2", "alpha2")
    assert forward == (
        ProjectId("alpha"),
        ProjectId("beta"),
        CorrelationEndpointRole.SOURCE,
        ProjectId("alpha"),
        ProjectId("beta"),
        CorrelationEndpointRole.TARGET,
    )
    assert reverse == (
        ProjectId("alpha2"),
        ProjectId("beta2"),
        CorrelationEndpointRole.TARGET,
        ProjectId("alpha2"),
        ProjectId("beta2"),
        CorrelationEndpointRole.SOURCE,
    )


def test_provider_manifest_preflight_failure_and_rebuild_guidance(tmp_path: Path) -> None:
    workspace_path = tmp_path / "workspace"
    alpha_repo = repository(tmp_path / "alpha")
    beta_repo = repository(tmp_path / "beta")
    with Workspace(
        workspace_path,
        ArcadeDBBackendFactory(),
        correlation_providers=(PackageProvider(),),
    ) as workspace:
        alpha = workspace.analyze(alpha_repo, "alpha")
        workspace.analyze(beta_repo, "beta")
        accepted = workspace._catalog.accepted_snapshot(ProjectId("alpha"))
        assert accepted is not None
        assert workspace._catalog.provider_manifests(ProjectId("alpha"))[0].provider_version == "1"
        assert len(alpha.correlations("SharedAPI").matches) == 2

    for providers in ((), (PackageProvider("2"),)):
        with pytest.raises(PluginError, match="require provider version 1"):
            Workspace(
                workspace_path,
                ArcadeDBBackendFactory(),
                correlation_providers=providers,
            )

    with Workspace(
        workspace_path,
        ArcadeDBBackendFactory(),
        correlation_providers=(PackageProvider(),),
    ) as reopened:
        still_accepted = reopened._catalog.accepted_snapshot(ProjectId("alpha"))
        assert still_accepted is not None and still_accepted.snapshot_id == accepted.snapshot_id


def test_missing_target_snapshot_reresolves_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace_path = tmp_path / "workspace"
    with Workspace(
        workspace_path,
        ArcadeDBBackendFactory(),
        correlation_providers=(PackageProvider(),),
    ) as workspace:
        alpha = workspace.analyze(repository(tmp_path / "alpha"), "alpha")
        workspace.analyze(repository(tmp_path / "beta"), "beta")
        target = workspace._catalog.accepted_snapshot(ProjectId("beta"))
        assert target is not None
        shutil.rmtree(target.locator.database_path)
        calls = 0
        resolve = workspace._catalog.resolve_correlations

        def counting_resolve(node_id: str, result_limit: int) -> tuple[ResolvedCorrelation, ...]:
            nonlocal calls
            calls += 1
            return resolve(node_id, result_limit)

        monkeypatch.setattr(workspace._catalog, "resolve_correlations", counting_resolve)
        with pytest.raises(SnapshotLifecycleError, match="after re-resolution"):
            alpha.correlations("SharedAPI")
        assert calls == 2


def test_provider_failure_invalid_endpoint_republish_and_target_lease(tmp_path: Path) -> None:
    workspace_path = tmp_path / "workspace"
    alpha_repo = repository(tmp_path / "alpha")
    beta_repo = repository(tmp_path / "beta")
    with Workspace(
        workspace_path,
        ArcadeDBBackendFactory(),
        correlation_providers=(PackageProvider(),),
    ) as workspace:
        alpha = workspace.analyze(alpha_repo, "alpha")
        workspace.analyze(beta_repo, "beta")
        source = alpha.context("SharedAPI").symbol
        resolved, leases = workspace._resolve_correlations_with_leases(source.id, 10)
        assert len(resolved) == 2
        old_target = Path(resolved[0].related_snapshot.locator.database_path)
        workspace.analyze(beta_repo, "beta")
        assert old_target.exists()
        for lease in leases:
            lease.release()
        workspace._collect_retired()
        assert not old_target.exists()

        result = alpha.correlations("SharedAPI", target_context_limits=ContextLimits(call_depth=0))
        assert len(result.matches) == 2
        assert all(match.source.project_id == ProjectId("alpha") for match in result.matches)
        assert all(match.target.project_id == ProjectId("beta") for match in result.matches)
        evidence = freeze_properties({"module": "shared/pkg"})
        assert all(match.evidence == evidence for match in result.matches)
        assert all(
            match.queried_endpoint == CorrelationEndpointRole.SOURCE for match in result.matches
        )
        assert all(match.context is not None for match in result.matches)
        assert all(
            match.context.symbol.name == "SharedAPI" for match in result.matches if match.context
        )
        module_result = alpha.correlations(
            "shared/pkg", target_context_limits=ContextLimits(call_depth=0)
        )
        assert len(module_result.matches) == 1
        assert module_result.matches[0].relationship_type == CorrelationType.CROSS_REPO_DEPENDENCY
        assert module_result.matches[0].context is None
        assert workspace._catalog.node_ref_count(ProjectId("alpha")) == 2
        assert workspace._catalog.node_ref_count(ProjectId("beta")) == 2

        before = workspace._catalog.accepted_snapshot(ProjectId("alpha"))
        assert before is not None

    with Workspace(
        workspace_path,
        ArcadeDBBackendFactory(),
        correlation_providers=(FailingProvider(),),
    ) as failing_workspace:
        with pytest.raises(PluginError, match="provider failed"):
            failing_workspace.analyze(alpha_repo, "alpha")
        after = failing_workspace._catalog.accepted_snapshot(ProjectId("alpha"))
        assert after is not None and after.snapshot_id == before.snapshot_id

    with Workspace(
        workspace_path,
        ArcadeDBBackendFactory(),
        correlation_providers=(InvalidEndpointProvider(),),
    ) as invalid_workspace:
        with pytest.raises(PluginError, match="endpoint does not exist"):
            invalid_workspace.analyze(alpha_repo, "alpha")
        after = invalid_workspace._catalog.accepted_snapshot(ProjectId("alpha"))
        assert after is not None and after.snapshot_id == before.snapshot_id
