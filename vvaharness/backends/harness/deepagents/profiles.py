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

"""Harness profiles for the OpenAI-compatible models deepagents ships none for, and the graph-first detection stages."""

from __future__ import annotations

import threading

from deepagents.profiles import HarnessProfile, register_harness_profile
from deepagents.profiles.harness.harness_profiles import _ensure_harness_profiles_loaded

from vvaharness.backends.harness.models import Provider

__all__ = [
    "GRAPH_FIRST_PROVIDERS",
    "GRAPH_FIRST_STAGES",
    "PROFILED_PROVIDERS",
    "STAGE_PROFILE_KEYS",
    "register_vvah_harness_profiles",
    "stage_excluded_natives",
    "stage_profile_suffix",
    "stage_skills_exclude",
    "stage_tool_descriptions",
]

# ruff: noqa: E501

_READ_BEFORE_ANSWERING = """\
<investigate_before_answering>
Never describe code you have not opened. Reading one file and generalising from it is the single most common way this task is failed: the answer is graded on what is actually in the repo, not on what a repo of this kind usually contains. Before you commit to any answer, open every file your answer depends on. If you have named a path, you must have read it. If a tool returned nothing, that is a fact about your query, not a fact about the repo — re-query differently rather than concluding the thing is absent.
</investigate_before_answering>"""

_PARALLEL_TOOL_CALLS = """\
<use_parallel_tool_calls>
Decide every file and lookup you need, then issue those calls together in one batch rather than one at a time. Reading five files is five calls in parallel, not five sequential turns. Only serialise a call whose arguments genuinely depend on a previous result. Never guess a parameter or use a placeholder to avoid a lookup.
</use_parallel_tool_calls>"""

_REFLECT_IN_WRITING = """\
<tool_result_reflection>
After each batch of tool results, state to yourself what you now know that you did not before, and what is still unverified. Let that decide the next batch. Do not proceed to the final answer while a load-bearing claim is still unverified.
</tool_result_reflection>"""

_ENUMERATE_DO_NOT_SUMMARISE = """\
<enumerate_do_not_summarise>
When the output schema asks for a list, the list is the deliverable and its length is part of the answer. One broad item that folds several distinct cases together is a worse answer than several narrow items, and anything you fold in is lost — nothing downstream can recover it. Exhaust the cases you have evidence for before you stop. Do not stop at the first few because they feel representative, and do not merge two cases because they happen to share a file.
</enumerate_do_not_summarise>"""

_INVESTIGATION_FLOOR = "\n\n".join(
    (
        _READ_BEFORE_ANSWERING,
        _PARALLEL_TOOL_CALLS,
        _REFLECT_IN_WRITING,
        _ENUMERATE_DO_NOT_SUMMARISE,
    )
)

PROFILED_PROVIDERS: tuple[str, ...] = ("openai",)

_GRAPH_FIRST = """\
<investigate_with_the_graph>
Never describe code you have not established. Code relationships — who calls a function, what it calls, whether an entry point reaches it, which untrusted inputs reach which dangerous calls — are answered by the graph tools in one deterministic call each: FindSources and FindSinks map inputs, dangerous calls and weakness sites under a path; TraceReach, InspectCode and TraceImpact answer reach, callers, callees and downstream effects for one function. Ask the graph first. Use read_file for what the graph does not model — templates, settings and configuration, deployment and CI files — or for a function body when the graph answer leaves the question open. If a tool returned nothing, that is a fact about your query, not about the repo: query differently before you conclude something is absent.
</investigate_with_the_graph>"""

#: S8 has only InspectCode and TraceImpact of the graph tools, so its block names no others
_S8_GRAPH_FIRST = """\
<investigate_with_the_graph>
Base every link between two findings on code you have read or a tool result. Who calls a function, how its dangerous calls are built and what it can call into are answered by the graph tools in one deterministic call each: InspectCode gives a function's callers and how each of its dangerous calls is built; TraceImpact gives everything a function can call into. Ask the graph first. Use read_file and grep for what the graph does not model — templates, settings and configuration, and the route or registration of a function the graph shows no caller for — or for a function body when the graph answer leaves the question open. If a tool returned nothing, that is a fact about your query, not about the repo: query differently before you conclude something is absent.
</investigate_with_the_graph>"""

_GRAPH_FIRST_BY_STAGE: dict[str, str] = {"s8-chain": _S8_GRAPH_FIRST}

_STAGE_LINE: dict[str, str] = {
    "s2-threatmodel": (
        "<map_breadth_first>\nYou are modelling the whole repository. Open with FindSources(path=\"\") "
        "and FindSinks(path=\"\"), issued together. Their rows are capped, but `total` counts every "
        "match, and FindSinks also counts every site in `by_kind` and `by_category`: where a count "
        "exceeds the rows returned, call again with a narrower `path` (FindSinks also takes "
        "`category` or `kind`). Map the breadth this way before you read any single file.\n"
        "</map_breadth_first>"),
    "s4-deepdive": (
        "<confirm_with_the_graph>\nThe unit's source is in front of you. Settle reach and callers with "
        "TraceReach and InspectCode on the implicated function rather than reading the callers' files, "
        "and use FindSinks on the unit's directory for sibling sites.\n</confirm_with_the_graph>"),
    "s6-verify": (
        "<confirm_with_the_graph>\nEach finding's source is in front of you. Settle whether an attacker "
        "reaches it with TraceReach (a status other than reached means no path was found, not "
        "that none exists) and who calls it with InspectCode, rather than walking "
        "caller files by hand.\n</confirm_with_the_graph>"),
    "s8-chain": (
        "<confirm_with_the_graph>\nEach finding's reach and the rule links are in front of you. "
        "Use InspectCode and TraceImpact to decide whether a request-path hop the rule links do "
        "not show is real. The scan checks every hop in code after your reply, and a hop it "
        "cannot confirm ships as unproven: spend no calls trying to confirm a hand-off hop.\n"
        "</confirm_with_the_graph>"),
}

GRAPH_FIRST_STAGES: tuple[str, ...] = tuple(_STAGE_LINE)

GRAPH_FIRST_PROVIDERS: tuple[str, ...] = tuple(p.value for p in Provider)


def _graph_first_suffix(stage: str) -> str:
    """The graph-first suffix for one detection stage: the shared block, its stage line, then the floor's habits."""
    return "\n\n".join((_GRAPH_FIRST_BY_STAGE.get(stage, _GRAPH_FIRST), _STAGE_LINE[stage],
                        _PARALLEL_TOOL_CALLS, _REFLECT_IN_WRITING, _ENUMERATE_DO_NOT_SUMMARISE))


_STAGE_SUFFIX: dict[str, dict[str, str]] = {
    stage: {key: _graph_first_suffix(stage) for key in GRAPH_FIRST_PROVIDERS} for stage in GRAPH_FIRST_STAGES
}

_READ_FILE_USAGE = (
    "Paths are absolute from the repository root (e.g. /app/views.py). Pass `limit` large enough to "
    "read the whole file in one call, e.g. limit=1000. A header such as "
    "`@@ lines 1-120 of 340 | next offset 120 @@` sits above the file's lines. Take line numbers "
    "from the lines when they carry them, else count from the header's first line number. A "
    "`next offset` means the file goes on; call read_file again at that offset."
)

_READ_FILE_DESCRIPTION = (
    "Read a file the code graph does not model: a template, settings or configuration module, a "
    "Dockerfile, compose or CI file, or a function body the graph answer leaves open. For who calls "
    "what, what reaches what, and where inputs and dangerous calls are, use the graph tools instead. "
    + _READ_FILE_USAGE
)

_GREP_USAGE = (
    "`path` narrows the search to a directory or file, `glob` to a file pattern; output_mode "
    "\"files_with_matches\" lists paths, \"content\" shows lines."
)

_GREP_DESCRIPTION = (
    "Search file contents for a LITERAL string (not a regex) the code graph does not index: a "
    "setting name, a template filter, a configuration key, a string constant. For callers, callees "
    "and reach, use the graph tools instead. " + _GREP_USAGE
)

_STAGE_TOOL_DESCRIPTIONS: dict[str, dict[str, str]] = {
    stage: {"read_file": _READ_FILE_DESCRIPTION, "grep": _GREP_DESCRIPTION} for stage in GRAPH_FIRST_STAGES
}

#: A graph-first stage whose graph cannot answer keeps the same tool guidance, minus the graph
_FILE_TOOL_DESCRIPTIONS: dict[str, str] = {
    "read_file": "Read a file from the repository. " + _READ_FILE_USAGE,
    "grep": "Search file contents for a LITERAL string (not a regex). " + _GREP_USAGE,
}

_STAGE_EXCLUDED_NATIVES: dict[str, frozenset[str]] = {
    "s2-threatmodel": frozenset({"ls"}),
    "s6-verify": frozenset({"ls"}),
    "s8-chain": frozenset({"ls"}),
}

_STAGE_SKILLS_EXCLUDE: dict[str, frozenset[str]] = {
    "s2-threatmodel": frozenset({"threat-modeling", "code-exploration", "attack-chains"}),
    "s4-deepdive": frozenset({"sibling-instances", "attack-chains"}),
}

STAGE_PROFILE_KEYS: tuple[str, ...] = tuple(_STAGE_SUFFIX)

_REGISTERED = False
_LOCK = threading.Lock()


def stage_profile_suffix(stage: str | None, registry_key: str, *,
                         graph_first: bool = True) -> str | None:
    """The suffix overriding `registry_key`'s for this stage, or None to leave it in place."""
    by_provider = _STAGE_SUFFIX.get(stage or "")
    suffix = by_provider.get(registry_key.partition(":")[0]) if by_provider else None
    # Without a usable graph the stage keeps the floor's habits, with no graph block or stage line
    if suffix is None or graph_first:
        return suffix
    return _INVESTIGATION_FLOOR


def stage_tool_descriptions(stage: str | None, *, graph_first: bool = True) -> dict[str, str]:
    """Native tool descriptions this stage replaces, keyed by native tool name."""
    described = _STAGE_TOOL_DESCRIPTIONS.get(stage or "", {})
    return dict(_FILE_TOOL_DESCRIPTIONS if described and not graph_first else described)


def stage_excluded_natives(stage: str | None) -> frozenset[str]:
    """Native tools this stage neither advertises nor permits, whatever its reads imply."""
    return _STAGE_EXCLUDED_NATIVES.get(stage or "", frozenset())


def stage_skills_exclude(stage: str | None) -> frozenset[str]:
    """Skills this stage's listing leaves out: those its prompt carries, and S8's attack-chains procedure."""
    return _STAGE_SKILLS_EXCLUDE.get(stage or "", frozenset())


def register_vvah_harness_profiles() -> None:
    """Register the investigation floor per provider."""
    global _REGISTERED
    with _LOCK:
        if _REGISTERED:
            return
        _ensure_harness_profiles_loaded()
        profile = HarnessProfile(system_prompt_suffix=_INVESTIGATION_FLOOR)
        for key in PROFILED_PROVIDERS:
            register_harness_profile(key, profile)
        _REGISTERED = True
