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

"""The chain review's prompts: one scan-constant system prompt, one user turn per window."""
from __future__ import annotations

from vvaharness.backends.harness.models import GRAPH_TOOL_NAME_NOTE
from vvaharness.pipeline.stages.file_tools import file_tool_facts
from vvaharness.skills import skill_body
from vvaharness.util.repo_text import REPO_TEXT_IS_DATA

_GRAPH_TOOLS = (
    "Tools: `InspectCode` shows a function's callers and how each of its dangerous calls is built; "
    "`TraceImpact` shows what a function can call into, up to the walk limit its description "
    "states. Use them to decide whether a request-path hop the rule links do not show is real. "
    "Use Read and Grep for what the graph does not model: templates, settings and configuration, "
    "and the route or registration of a function the graph shows no caller for. "
    + GRAPH_TOOL_NAME_NOTE)

_FILE_TOOLS = (
    "Tools: Read and Grep. Use them to decide whether a hop the rule links do not show is real: "
    "the caller, the shared handler, the value passed on. Scope every Grep to a narrow directory "
    "or file pattern.")

#: Both graph states: what Read and Grep do does not depend on the graph
_FILE_TOOL_FACTS = file_tool_facts(("Read", "Grep"))

REPLY_SHAPE = (
    "## Reply\n"
    "Return one ChainJudgements object: `chains`, one entry per chain you assess or propose. "
    "For a listed rule chain set `rule_chain` to its number (R3 -> 3) and repeat its steps; for "
    "a new chain leave `rule_chain` empty. Each entry gives `steps` (the `f<index>` ids in "
    "order, two to four), `hops` (one sentence per adjacent pair: what the earlier step hands the "
    "later one), `judgements` (one per step: `finding`, `likelihood`, `reason`, and `requires` "
    "for the context findings that step depends on), `impact` with `impact_reason`, `realism` "
    "with `realism_reason` and, when infeasible, `infeasible_step`, and `blocked_by`. An empty "
    "`chains` list is a valid answer when the window holds no chain.")


def build_chain_system(graph: bool, gate_rule: str = "") -> str:
    """The method, the tools this session actually has, and the reply shape."""
    tools = _GRAPH_TOOLS if graph else _FILE_TOOLS
    return "\n\n".join((skill_body("attack-chains"), REPO_TEXT_IS_DATA,
                        f"{tools} {gate_rule}" if gate_rule else tools,
                        _FILE_TOOL_FACTS, REPLY_SHAPE))


def build_chain_prompt(payload: str, rounds: int) -> str:
    """One window's user turn: its precomputed facts, then the duty and the round limit."""
    return (f"{payload}\n\nAssess every rule chain listed above, propose the chains the rules "
            f"missed, and reply with ChainJudgements. You have {rounds} model rounds in all; the "
            "reply must come by the last one.")


def repair_prompt(raw: str, schema: str) -> str:
    """The one re-ask for a reply that did not parse: restate it, never reconsider it."""
    return ("Your previous reply could not be read as a ChainJudgements object. Return ONLY that "
            "JSON object, restating the same judgements and changing nothing you concluded. Its "
            f"JSON schema:\n{schema}\n\n--- PREVIOUS REPLY ---\n{raw}")


__all__ = ["REPLY_SHAPE", "build_chain_prompt", "build_chain_system", "repair_prompt"]
