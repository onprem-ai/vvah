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

"""The plugin seams: a plugin's tools must reach the stages, and a bad plugin must not ship."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from vvaharness import config
from vvaharness.codegraph.tools import (
    _WARNED_TOOL_FAILED,
    GRAPH_TOOL_NAMES,
    clear_plugin_graph_tools,
    graph_tool_names,
    register_graph_tools,
)
from vvaharness.models import Finding
from vvaharness.plugins.semgrep import SEMGREP_TOOL_NAMES, SemgrepPlugin
from vvaharness.sdk import Contribution, PluginInfo, PluginSet, VvahPlugin
from vvaharness.sdk.loading import BUILTIN_PLUGINS, load_plugin_set


@pytest.fixture(autouse=True)
def _clean_registry() -> None:
    """The plugin tool registry is module state; no test may leak registration into the next."""
    clear_plugin_graph_tools()


class _ToolOnly:
    """A plugin that fills only the tool seam, proving Contribution's fields are independent."""

    def __init__(self, name: str = "toolonly", priority: int = 100,
                 tool: str | None = None) -> None:
        self._name, self._priority = name, priority
        self._tool = tool or f"Graph_{name}"

    @property
    def info(self) -> PluginInfo:
        return PluginInfo(name=self._name, version="1", priority=self._priority)

    def contribute(self) -> Contribution:
        return Contribution(graph_tools={self._tool: lambda gtx: None})


def test_semgrep_variant_conforms_to_the_plugin_protocol() -> None:
    """VvahPlugin is runtime_checkable, so conformance is the contract, not inheritance."""
    assert isinstance(SemgrepPlugin(), VvahPlugin)


def test_a_plugin_may_fill_only_one_seam() -> None:
    contribution = _ToolOnly().contribute()
    assert contribution.enrichers == ()
    assert contribution.subagents == ()
    assert tuple(contribution.graph_tools) == ("Graph_toolonly",)


def test_installing_a_plugin_makes_the_stages_see_its_tools() -> None:
    """The regression this pins: stages read graph_tool_names(), not an import-time constant."""
    before = graph_tool_names()
    assert before == GRAPH_TOOL_NAMES
    PluginSet([SemgrepPlugin()]).install_graph_tools()
    after = graph_tool_names()
    assert after[:len(GRAPH_TOOL_NAMES)] == GRAPH_TOOL_NAMES
    assert after[len(GRAPH_TOOL_NAMES):] == SEMGREP_TOOL_NAMES


def test_installing_twice_does_not_raise() -> None:
    """Two scans in one process must not collide on an already-registered tool name."""
    PluginSet([SemgrepPlugin()]).install_graph_tools()
    PluginSet([SemgrepPlugin()]).install_graph_tools()
    assert len(graph_tool_names()) == len(GRAPH_TOOL_NAMES) + len(SEMGREP_TOOL_NAMES)


def test_plugin_order_is_deterministic_from_priority_then_name() -> None:
    lower = _ToolOnly("bbb", priority=1)
    higher = _ToolOnly("aaa", priority=9)
    assert PluginSet([higher, lower]).names == ("bbb", "aaa")


def test_two_plugins_registering_the_same_tool_name_raise() -> None:
    """A silent overwrite would let one plugin shadow another's tool; it must be loud."""
    with pytest.raises(ValueError, match="same graph tool"):
        PluginSet([_ToolOnly("first", tool="GraphShared"),
                   _ToolOnly("second", tool="GraphShared")])


def test_a_plugin_named_read_files_is_skipped_once_and_other_duplicates_still_raise(capsys) -> None:
    _WARNED_TOOL_FAILED.clear()
    register_graph_tools({"ReadFiles": lambda gtx: None})
    register_graph_tools({"ReadFiles": lambda gtx: None})
    assert capsys.readouterr().err.count("plugin graph tool ReadFiles ignored") == 1
    assert graph_tool_names() == GRAPH_TOOL_NAMES
    with pytest.raises(ValueError, match="already registered"):
        register_graph_tools({"TraceReach": lambda gtx: None})


def test_duplicate_plugin_names_raise() -> None:
    with pytest.raises(ValueError, match="duplicate plugin name"):
        PluginSet([SemgrepPlugin(), SemgrepPlugin()])


def test_a_non_conforming_object_raises_rather_than_being_skipped() -> None:
    with pytest.raises(TypeError, match="not a VvahPlugin"):
        PluginSet([object()])


def test_semgrep_without_rule_files_still_contributes_tools_and_triage() -> None:
    """No rule files means no enricher, but the variant must not raise on construction."""
    contribution = SemgrepPlugin().contribute()
    assert contribution.enrichers == ()
    assert tuple(contribution.graph_tools) == SEMGREP_TOOL_NAMES
    assert [s.name for s in contribution.subagents] == ["semgrep-triage"]


def test_the_triage_subagent_is_granted_exactly_the_semgrep_tools() -> None:
    """A subagent told to call a tool it was not granted is the absent-tool failure."""
    triage = SemgrepPlugin().contribute().subagents[0]
    assert triage.tools == SEMGREP_TOOL_NAMES


def test_triage_prompt_names_no_tool_that_is_not_granted() -> None:
    """The prompt is data the model acts on; naming an absent tool instructs a guaranteed failure."""
    triage = SemgrepPlugin().contribute().subagents[0]
    named = {word.strip(".,") for word in triage.prompt.split() if word.startswith("Graph")}
    assert named <= set(triage.tools or ())


def test_an_unknown_plugin_name_is_rejected_not_ignored() -> None:
    with pytest.raises(ValueError, match="unknown sdk plugin"):
        load_plugin_set(NS(sdk=NS(plugins=[{"name": "definitely-not-real"}])))


def test_a_dotted_import_path_is_not_loadable() -> None:
    """Config must not be a code-execution surface, so only the built-in table resolves."""
    assert all("." not in name for name in BUILTIN_PLUGINS)
    with pytest.raises(ValueError, match="unknown sdk plugin"):
        load_plugin_set(NS(sdk=NS(plugins=[{"name": "os.system"}])))


def test_a_profile_without_an_sdk_block_loads_no_plugins() -> None:
    """Every existing profile must behave exactly as before this seam existed."""
    assert len(load_plugin_set(NS())) == 0
    assert len(load_plugin_set(config.load("vvaharness/config/profiles/default.yaml"))) == 0


def test_the_shipped_semgrep_profile_loads_the_variant() -> None:
    plugins = load_plugin_set(config.load("vvaharness/config/profiles/semgrep.yaml"))
    assert plugins.names == ("semgrep",)
    assert plugins.install_graph_tools() == SEMGREP_TOOL_NAMES


def test_scan_options_build_the_argv_the_cli_accepts() -> None:
    """ScanOptions must not drift from the CLI, so its argv is parsed by the CLI's own parser."""
    from vvaharness.orchestrator.entry import build_parser
    from vvaharness.sdk import ScanOptions
    argv = ScanOptions(repo="/tmp/app", profile="semgrep", stop_after="s9",
                       resume=True, application_id="A1").argv()
    parsed = build_parser().parse_args(argv)
    assert parsed.repo == "/tmp/app"
    assert parsed.stop_after == "s9"
    assert parsed.resume is True
    assert parsed.application_id == "A1"
    assert parsed.config.endswith("profiles/semgrep.yaml")


def test_scan_options_omit_every_flag_they_were_not_given() -> None:
    """An omitted option must inherit the CLI default rather than be passed as an empty string."""
    from vvaharness.sdk import ScanOptions
    assert ScanOptions(repo="/r").argv() == ["--repo", "/r"]


def test_scan_options_diff_flags_build_argv_the_cli_accepts() -> None:
    """The diff-scan fields are first-class ScanOptions fields, not routed through
    extra_argv -- they must round-trip through the CLI's own parser too."""
    from vvaharness.orchestrator.entry import build_parser
    from vvaharness.sdk import ScanOptions
    argv = ScanOptions(repo="/tmp/app", diff_base="main",
                       diff_reference="/tmp/app/security-scan/findings.json").argv()
    parsed = build_parser().parse_args(argv)
    assert parsed.diff_base == "main"
    assert parsed.diff_reference == "/tmp/app/security-scan/findings.json"
    assert parsed.diff_file is None
    assert parsed.force_full is False


def test_scan_options_force_full_emits_the_flag() -> None:
    from vvaharness.orchestrator.entry import build_parser
    from vvaharness.sdk import ScanOptions
    argv = ScanOptions(repo="/tmp/app", force_full=True).argv()
    assert "--force-full" in argv
    assert build_parser().parse_args(argv).force_full is True


def test_scan_options_diff_file_path_object_stringifies() -> None:
    from vvaharness.sdk import ScanOptions
    argv = ScanOptions(repo="/tmp/app", diff_file=Path("/tmp/x.patch")).argv()
    assert argv == ["--repo", "/tmp/app", "--diff-file", "/tmp/x.patch"]


def test_a_bare_profile_name_resolves_to_a_shipped_profile() -> None:
    from vvaharness.sdk import ScanOptionsError, profile_path
    assert profile_path("default").name == "default.yaml"
    assert profile_path("/tmp/mine.yaml") == Path("/tmp/mine.yaml")
    with pytest.raises(ScanOptionsError, match="no shipped profile"):
        profile_path("definitely-not-a-profile")


def test_the_sdk_exposes_one_surface_including_remediate_and_validate() -> None:
    """api.py was the embeddable surface for S10/S11 only; the SDK must not be a second one."""
    from vvaharness import api, sdk
    assert sdk.remediate is api.remediate
    assert sdk.validate is api.validate
    assert {"scan", "ScanOptions", "remediate", "validate"} <= set(sdk.__all__)


# ── the per-stage DTO map must describe the pipeline that actually exists ──────

def _scan_source() -> str:
    """Every save_ckpt/load_ckpt call site, across the whole `orchestrator.scan` package --
    they all live in `core.py` today, but concatenate the full package rather than hardcode
    that, so a future file-level reshuffle inside the package doesn't silently blind this."""
    from pathlib import Path

    import vvaharness.orchestrator.scan as scan_mod
    pkg_dir = Path(scan_mod.__file__).parent
    return "\n".join(p.read_text() for p in sorted(pkg_dir.glob("*.py")))


def test_every_checkpointed_stage_is_one_scan_py_actually_saves() -> None:
    """A stage map that drifts from scan.py is worse than no map, so pin it to the source."""
    import re

    from vvaharness.sdk.stages import CHECKPOINTED
    # ckpt_dir/repo_id may be bare locals or threaded via a ScanState -- match either call shape.
    saved = set(re.findall(r'save_ckpt\([\w.]+, [\w.]+, "([a-z0-9]+)"', _scan_source()))
    assert set(CHECKPOINTED) <= saved, f"declared but never saved: {set(CHECKPOINTED) - saved}"


def test_every_injectable_stage_is_one_resume_reads_back() -> None:
    """Injecting a stage only works if --resume loads that key; otherwise it is silently ignored."""
    import re

    from vvaharness.sdk.stages import injectable_stages
    # ckpt_dir/repo_id may be bare locals or threaded via a ScanState -- match either call shape.
    loaded = set(re.findall(r'load_ckpt\([\w.]+, [\w.]+, "([a-z0-9]+)"', _scan_source()))
    declared = {s.id for s in injectable_stages()}
    assert declared <= loaded, f"injectable but never resumed: {declared - loaded}"


def test_stage_ids_are_unique_and_in_run_order() -> None:
    from vvaharness.sdk.stages import STAGES
    ids = [s.id for s in STAGES]
    assert len(ids) == len(set(ids))
    assert ids == sorted(ids, key=lambda i: int(i.removeprefix("s")))


def test_the_map_covers_all_four_phases() -> None:
    from vvaharness.sdk.stages import Phase, stages_in
    assert all(stages_in(p) for p in Phase)


def test_the_stage_the_findings_handoff_writes_is_marked_injectable() -> None:
    """inject_findings targets s4; if the map said otherwise one of the two would be wrong."""
    from vvaharness.sdk.stages import stage
    assert stage("s4").injectable is True
    assert stage("s4").dto is Finding


def test_an_unknown_stage_id_names_the_ones_that_exist() -> None:
    from vvaharness.sdk.stages import stage
    with pytest.raises(KeyError, match="known:"):
        stage("s99")


def test_every_dto_the_stage_map_names_is_importable_from_the_sdk() -> None:
    """A map that points at a type you cannot import is a dead reference, not documentation."""
    from vvaharness import sdk
    from vvaharness.sdk.stages import STAGES
    named = {s.dto.__name__ for s in STAGES if s.dto is not None}
    missing = named - set(sdk.__all__)
    assert not missing, f"named by STAGES but not exported by vvaharness.sdk: {sorted(missing)}"
    assert all(getattr(sdk, name, None) is not None for name in named)


def test_the_sdk_re_exports_every_public_name_its_stage_module_declares() -> None:
    """Half a module's __all__ reaching the package is how injectable_stages went missing."""
    from vvaharness import sdk
    from vvaharness.sdk import stages
    assert set(stages.__all__) <= set(sdk.__all__)
