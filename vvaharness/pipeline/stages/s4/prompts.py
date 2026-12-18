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

"""Agentic s4 prompts: one scan-constant SYSTEM prompt, one per-unit INITIAL prompt."""
from __future__ import annotations

import posixpath
from collections import Counter

from vvaharness.backends.harness.models import GRAPH_TOOL_NAME_NOTE, NATIVE_SHELL_TOOL
from vvaharness.codegraph.security.categories import (
    MISSING_CONTROL,
    carries_flow,
    category_order,
    site_category,
    weakness_class,
)
from vvaharness.codegraph.security.ruleset import FAMILIES
from vvaharness.codegraph.tools import GRAPH_TOOL_NAMES, graph_tool_names
from vvaharness.models.scan.work import InvestigationUnit
from vvaharness.pipeline.stages.file_tools import file_tool_facts
from vvaharness.skills import skill_body, skills_for
from vvaharness.util.repo_text import REPO_TEXT_IS_DATA, quoted

_FILE_TOOLS = file_tool_facts(("Read", "Grep", "Glob"))

_MAX_LENSES = 2
_MAX_BATCH_LENSES = 4

#: Said up front, this keeps the schema's required-field retry off the normal path.
_CWE_CLAUSE = (
    'Every finding you report MUST carry `cwe`: one most-specific CWE id, formatted '
    'exactly as "CWE-79". This is required, not optional — a finding without a CWE cannot '
    'be acted on downstream, so there is no case in which you leave it out. Where your task '
    'line already gives a suspected weakness class and your own analysis agrees with it, use '
    'that id; where your analysis disagrees, use the id your evidence actually supports.'
)

#: One location often carries 2-3 distinct controls; a blanket finding is tracked and fixed as only one
_BREADTH_CLAUSE = (
    'One location often holds MORE THAN ONE distinct weakness. Report a SEPARATE finding entry '
    'for each distinct control you have evidence is missing or broken at a location, each with '
    'its own cwe, title, description and line_start/line_end spanning that specific construct. '
    'When several CWE ids name ONE control (one fix closes all of them), report one finding '
    'and put the other ids in `alias_cwes`. Do not fold two different controls into one broad '
    'finding, and do not split one control into near-duplicate findings. "Evidence for" is the '
    'bar — report what the code shows, not what could conceivably be wrong here.'
)

#: Inlined in the cached prefix, so the common pairs cost no CweGuidance round trip
_CWE_PAIRS = (
    'WEAKNESSES THAT TRAVEL TOGETHER. At one location these co-occur far more often than not, so '
    'when you confirm one, check for the other. The rule: the same control under another id goes '
    'into `alias_cwes`; a different control is its own finding entry, with its own title, '
    'description and lines. Examples of each, not a complete list.\n'
    'Same control, one finding with `alias_cwes`:\n'
    '  - a cookie set without HttpOnly (CWE-1004), Secure (CWE-614) and SameSite (CWE-1275)\n'
    '  - a weak or unsalted password hash, which CWE-916, CWE-759 and CWE-328 each name: the id '
    'your evidence fits best as `cwe`, the others in `alias_cwes`\n'
    'Different controls, separate finding entries:\n'
    '  - a route with no CSRF token (CWE-352) and no authorization check (CWE-862)\n'
    '  - user input reaching a template *engine* (CWE-1336) and unescaped output in the page '
    '(CWE-79)\n'
    '  - a hard-coded credential (CWE-798) and a password stored in plain text (CWE-256)\n'
    '  - session fixation (CWE-384) and a session cookie without its flags (CWE-1004, CWE-614, '
    'CWE-1275)\n'
    '  - a login endpoint with no rate limit or lockout (CWE-307) that also leaks which accounts '
    'exist (CWE-204) or allows weak passwords (CWE-521)\n'
    '  - a request built from a user-controlled host or URL (CWE-918) that also follows '
    'redirects to an attacker-chosen target (CWE-601)\n'
    'Input reaching `eval`/`exec` is CWE-95, not the broader CWE-94.\n'
    'Prefer the most specific id your evidence supports. The id you give names the finding\'s '
    'rule in the report and SARIF, and it is part of the key that deduplicates the finding. '
    'A parent id where the child is provable files the finding '
    'under a broader rule and can miss the same defect reported under the child id.'
)

_CWE_TOOL_DUTY = (
    'The pairs above cover the common cases. Call `CweGuidance` only for a CWE those lines do '
    'not address, and in your rationale address whether its listed mitigations are in place. '
    'Its attack patterns are context: their prerequisites describe the typical case and are '
    'not required for the finding to hold. Each call re-sends this whole '
    'session, so do not look up what you have just been told.'
)

#: Plugin graph tools are advertised by ``graph_tool_names()`` but no static clause can name them,
#: and a tool the prompt never names goes uncalled. Naming an unregistered tool is the opposite
#: bug, so build this from the registry and emit nothing when no plugin is loaded.
_PLUGIN_TOOL_DUTY_HEAD = (
    'A plugin has also registered these graph tools, and they are as callable as the six above: '
)
_PLUGIN_TOOL_DUTY_TAIL = (
    '. Their descriptions say what each returns and what an empty result does NOT prove — read '
    'them before you decide a question cannot be answered from the graph. A plugin tool costs the '
    'same budget as a built-in, so prefer whichever answers your actual question.'
)

_GRAPH_TOOL_DUTY = (
    'You have five graph tools, `ReadFiles` and native Read/Grep/Glob. Use `TraceReach` to check whether an '
    'entry point actually reaches a function before you rely on that in a verdict. Use '
    '`InspectCode` for a function\'s callers, callees, dangerous calls and confirmed taint '
    'sources with how each argument is built, without reading every file that might call it. '
    'Use `TraceImpact` for what a function ends up running, up to the walk limit its '
    'description states, when you weigh blast radius, '
    '`FindSinks` for the other dangerous calls under this unit\'s directories (each with any '
    'confirmed untrusted input, `tainted_from`, that reaches it), `FindSources` for '
    'confirmed untrusted-input entry points and the dangerous calls each one reaches, and '
    '`ReadFiles` to read multiple files in one call when neither `FindSinks` nor `FindSources` '
    'flagged a file you need to understand — prefer it over individual Read calls. It reads files and does not replace the graph tools. A '
    'graph-confirmed chain is still evidence to weigh, not a fact to take on faith -- the graph '
    'itself can be wrong (dynamic dispatch, framework routing). Reading a file to answer what a '
    'graph tool answers deterministically costs more and gives you a weaker answer. '
    + GRAPH_TOOL_NAME_NOTE
)

_VERDICT_CLAUSE = (
    'You must reach exactly one of three verdicts: `confirmed` (you have evidence the claim '
    'holds — list every distinct finding), `refuted` (you followed the threat to wherever it '
    'is actually implemented and the claim does not hold — this is a first-class, successful '
    'outcome, not a failure, and it is exactly as valuable as a confirmed finding), or '
    '`inconclusive` (you could not reach the evidence needed to decide either way, e.g. a tool '
    'or file was unavailable). `refuted` is not a fallback for running low on turns, and '
    '`confirmed` is never a default guess — each verdict must be earned by what you actually '
    'read or called.'
)

#: Without this, sessions stayed inside FILES: a targeting hint became a recall ceiling
_SCOPE_CLAUSE = (
    'FILES lists where the threat model first saw this threat. It is a STARTING POINT, NOT A '
    'BOUNDARY. You have the whole repository available through Read/Grep/Glob, and you are '
    'expected to leave FILES whenever the evidence leads out of it — a sink in a helper '
    'module, the caller that supplies the tainted value, a config or settings module holding '
    'the real default, a template that renders the value, a base class carrying the missing '
    'check. A finding in a file that FILES never mentioned is valid and expected when that is '
    'where the threat actually lives; report it with its real path and line. Do not widen into '
    'unrelated code for its own sake — follow THIS threat, and follow it as far as it goes.'
)

_FP_DISCIPLINE = (
    'ALREADY IN PLACE, when present, lists controls that exist in this codebase today. If one '
    'of them mitigates what you are looking at, either refute the claim, or — if you still '
    'believe it is exploitable — state explicitly in your rationale why that control fails to '
    'cover this path.'
)

_READ_COMPLETELY_CLAUSE = (
    '## Never fetch source you already hold, and finish any file you do read\n'
    'When your first user message has a SOURCE CODE block, it carries every file in FILES, '
    'whole. Reading it there costs nothing; calling Read on a path already in that block spends '
    'a turn on bytes you were handed, and every duplicate is re-sent on every later turn of this '
    'session. When there is no SOURCE CODE block, nothing was inlined: Read each path in FILES.\n'
    'Either way, call Read only for a path the block does not carry, and finish every file you '
    'open: read it page by page, as the File tools section says, to its last line. Silence in '
    'the part you read is not evidence of absence in the part you did not.'
)

_ABSENCE_METHOD = (
    '## When the claim is that something is MISSING\n'
    'You cannot grep for a decorator nobody wrote, so nothing upstream will hand you a line '
    'number for it. This is where recall is lost, and the method is inverted: do not ask "is this '
    'construct dangerous", ask "what should be here, and is it?" — which means ENUMERATE the '
    'sites first and judge second.\n'
    'A finding needs all three:\n'
    '  1. The site is real and reachable by an external actor — a concrete handler, route, cookie '
    'write, session config or storage write. Not a hypothetical.\n'
    '  2. The control genuinely belongs there. Name the asset it protects and the actor it stops. '
    '"Every endpoint should have rate limiting" is not analysis; "/api/login accepts unlimited '
    'password guesses against a user-supplied username" is.\n'
    '  3. It is absent on THIS path and you checked. Middleware, a base class, a decorator '
    'factory, a proxy config or a framework default can supply it somewhere you have not looked. '
    'A control applied centrally is NOT missing, and missing that is the classic false positive '
    'in this class.\n'
    'Enumerate the whole population with Grep, state its size, then report one finding per absent '
    'site with its own file and line. If the control is present everywhere you enumerated, REFUTE '
    'and say how many sites you checked — that is a real result and it is how the FP rate stays '
    'low.'
)

def _sibling_duty() -> str:
    """The sibling-instance sweep, rendered from its packaged skill so the cached prefix carries it."""
    return skill_body("sibling-instances")


_SURFACE_INLINED = (
    '  1. SURFACE — the source above already carries this unit\'s files. Work from it. Call Read '
    'only for a path that is NOT shown there, or for one the block marks as clipped. Re-reading a '
    'file you were already given spends a turn for bytes you hold, and the duplicate is re-sent on '
    'every later turn.\n'
)

_SURFACE_TO_READ = (
    '  1. SURFACE — no source was inlined, so Read every path in FILES, each to its end, page by '
    'page as the File tools section says. A weakness in the part you did not read is one you '
    'will report as absent.\n'
)


#: Reachability first: one graph call when the tools are registered, else callers found by name
_BUDGETED_REACHABILITY_GRAPH = (
    '  1. REACHABILITY — one `TraceReach` on the implicated function returns the entry point '
    'and call path that reach it, or why none was found. An unreachable sink is not a finding, '
    'and this is the one question no amount of reading the file answers.\n'
)

_BUDGETED_REACHABILITY_NO_GRAPH = (
    '  1. REACHABILITY — one repo-wide Grep for the implicated symbol\'s name returns its '
    'callers with their paths and lines; follow those toward an entry point. An unreachable sink '
    'is not a finding, and this is the one question no amount of reading the file answers.\n'
)


def _site_question(step: int, graph: bool) -> str:
    """The step that replaces reachability when no site here is decided by tainted input."""
    control = ("`InspectCode` on the handler gives its callers and entry point; read the "
               "handler's own lines for its decorators" if graph else
               "one repo-wide Grep for where the control would be registered (middleware, a "
               "decorator, a settings key) shows whether it is applied centrally")
    return (
        f'  {step}. EACH SITE\'S QUESTION — no site here is decided by tainted input reaching it, '
        f'so answer the question its category asks instead. For a missing control, {control}; '
        'check the app setup, base classes and settings before calling it absent. For a setting, '
        'find the value the deployed configuration really uses. For a secret or weak crypto, '
        'find what it protects.\n'
    )


def _budgeted_sweep(budget: int, inlined: bool, graph: bool, scope: str = "UNIT",
                    reach: bool = True, metered: bool = True) -> str:
    """The coverage passes rewritten as a spend plan when a model-call budget is set."""
    lookups = max(0, budget - 1)
    # Only a metered route reserves the last call and withdraws tools on it; elsewhere it is a plan
    allowance = (
        f'YOU HAVE {budget} MODEL CALLS FOR THIS {scope}, and the last one is reserved: every tool '
        f'except the outcome report is withdrawn on it. So you have {lookups} call(s) that may use '
        'tools, then you report. Plan the spend before you spend it.\n' if metered else
        f'YOUR BUDGET IS {budget} MODEL CALLS FOR THIS {scope}. Make the last one the outcome '
        f'report, so you have {lookups} call(s) that may use tools. Plan the spend before you '
        'spend it.\n')
    return (
    allowance
    + ('The source above already carries every file in FILES. You do not need a single Read.\n'
       if inlined else
       'No source was inlined, so one of your lookups must be the Read — prefer one call that '
       'batches what you need.\n')
    + 'Spend the lookups on what the prompt above cannot tell you, in this order of value:\n'
    + ((_BUDGETED_REACHABILITY_GRAPH if graph else _BUDGETED_REACHABILITY_NO_GRAPH)
       if reach else _site_question(1, graph))
    + '  2. SIBLINGS IN ONE CALL — for anything you confirm, issue one repo-wide Grep for each of '
    'two or three phrasings of the same construct, all in this one call, and ask for matching '
    'lines. Together they return the other sites with their paths and lines. Judge each hit on '
    'its own evidence and report each separate place with its own fix as its own finding, or as '
    '`repeat_lines` when the prose is identical.\n'
    'Then report EVERY distinct weakness you have evidence for — the claim you were handed plus '
    'anything else the code in front of you shows: injection, authorization, crypto, secrets, '
    'deserialization, sensitive data in logs or responses, request forgery, cookie and transport '
    'flags, resource exhaustion, logic flaws. A narrow budget is a reason to look at the whole '
    'surface in one pass, not a reason to report one finding.\n'
    'Do not spend a call re-fetching bytes you already hold, and do not end with an empty '
    'findings list because you ran out of lookups — report what you established.'
)


_REACHABILITY_GRAPH = (
    '  2. REACHABILITY — one `TraceReach` call on the implicated function returns the entry '
    'point and call path that reach it. Prefer it over several Reads. An unreachable sink '
    'is not a finding; a caller you never looked for is how a real one is missed.\n'
)

_REACHABILITY_NO_GRAPH = (
    '  2. REACHABILITY — Grep the repo for the implicated symbol\'s name to find its callers, and '
    'follow them toward an entry point. Prefer one wide Grep over several Reads. An unreachable '
    'sink is not a finding; a caller you never looked for is how a real one is missed.\n'
)


def _breadth_sweep(inlined: bool, graph: bool, reach: bool = True) -> str:
    """The four coverage passes, worded for whether source was pre-rendered and graph tools exist."""
    return (
    'FOUR PASSES, in this order, before you report. You have no sub-agents: every pass is yours, '
    'and the todo list is what proves you made them.\n'
    + (_SURFACE_INLINED if inlined else _SURFACE_TO_READ)
    + ((_REACHABILITY_GRAPH if graph else _REACHABILITY_NO_GRAPH)
       if reach else _site_question(2, graph))
    + '  3. CO-LOCATED CLASSES — having settled the claim, walk the same location for everything '
    'ELSE wrong with it: injection, authorization, crypto and randomness, secrets, '
    'deserialization, sensitive data in responses and logs, request forgery, cookie and transport '
    'flags, resource exhaustion, logic flaws on amounts and identifiers. You are anchored on your '
    'claim and will not see these unless you look deliberately.\n'
    '  4. SIBLINGS — for anything you confirm, issue one repo-wide Grep for each of two or three '
    'phrasings of the same pattern, all in one turn, and judge each hit on its own evidence. A '
    'weak hash in one function is usually the same weak hash in three. Each site is its own '
    'finding with its own cwe, file and line_start.\n'
    'A session that confirms one weakness and makes none of these passes has reported a fraction '
    'of what is there. Make them even when the claim looks narrow and obvious — that is exactly '
    'the case where the rest of the surface goes unexamined.'
)


_SHELL_DUTY = (
    'You have a POSIX shell. Available: `grep`, `sed`, `awk`, `sort`, `head`, `wc`, `python3`, and '
    'pipes. `rg`/`ripgrep` is NOT installed — use `grep`. Reach for the shell where a whole file '
    'is the wrong unit of answer:\n'
    '  - `grep -rEn "pat1|pat2|pat3" --include="*.py" .` — every occurrence of SEVERAL patterns '
    'at once, each with its path and line number, repo-wide, in ONE call. This is how you make '
    'the SIBLINGS pass: one command finds the other places the same weak construct appears, where '
    'Grep-then-Read-each is several turns per site.\n'
    '  - `sed -n "120,180p" path` — exactly the span you want. Prefer it to Read once you know '
    'roughly where you are going, e.g. following a caller a grep just located.\n'
    '  - `grep -rln pat .` for filenames, `grep -rc pat .` for counts, `... | head -40` to cap a '
    'result you expect to be wide.\n\n'
    'Why this matters, concretely: everything a tool returns stays in your context and is re-sent '
    'to the model on EVERY later turn of this session. A whole file read to find one line is paid '
    'again on every turn after it. Forty lines costs forty lines, once.\n\n'
)

#: The shell-to-graph hand-off; only true when graph tools are registered on the session.
_SHELL_GRAPH_HANDOFF = (
    'The shell does NOT replace the graph tools. Text search finds a NAME; `TraceReach` '
    'resolves what actually CALLS it, which is the reachability question, and your verdict is '
    'held until a graph tool has run. Grep to locate, graph to prove reachable.\n\n'
)

_SHELL_NOTES = (
    'Notes: grep exits 1 when nothing matched — that is a real answer, not an error, so do not '
    'retry it broader and broader hoping for text. Quote every pattern. Read-only commands only: '
    'no writes, no installs, no network, no `git` mutations, and stay inside this repository.'
)


def _shell_duty(graph: bool, tool: str) -> str:
    """The shell duty under the session's shell name, handing reachability to graph tools that exist."""
    return (f"## `{tool}` — ask a narrow question, get a narrow answer\n\n" + _SHELL_DUTY
            + (_SHELL_GRAPH_HANDOFF if graph else "") + _SHELL_NOTES)


def _sweep(budget: int, inlined: bool, graph: bool, scope: str = "UNIT",
           reach: bool = True, metered: bool = True) -> str:
    """The budgeted spend plan when calls are capped, else the unbounded four passes."""
    if budget > 0:
        return _budgeted_sweep(budget, inlined, graph, scope, reach, metered)
    return _breadth_sweep(inlined, graph, reach)


def _closing(budget: int) -> str:
    """The final line, which must not promise passes the call budget cannot fund."""
    if budget > 0:
        return "Spend your lookups, then report the outcome object."
    return "Work your plan, make all four passes, then report the outcome object."


_OUTPUT_EXAMPLE = (
    'Example of the JSON shape, one confirmed and one refuted outcome:\n'
    '{"outcomes": [\n'
    '  {"unit_id": "threat-t8", "verdict": "confirmed",\n'
    '   "rationale": "The bearer token in core/config.py is a single shared secret with no '
    'per-caller identity; ALREADY IN PLACE only checks that the token is set, not who holds it.",\n'
    '   "findings": [\n'
    '     {"cwe": "CWE-306", "file": "routers/repo_credentials.py",\n'
    '      "line_start": 42, "line_end": 58, "repeat_lines": [71, 96], "sink_line": 0,\n'
    '      "vuln_class": "logic-flaw", "title": "Missing per-caller authentication",\n'
    '      "severity": "high",\n'
    '      "description": "...", "exploit_scenario": "...", "recommendation": "...",\n'
    '      "preconditions": ["Caller needs no session or bearer token — this route accepts '
    'anonymous requests"]}\n'
    '   ]},\n'
    '  ^ line_start/line_end, sink_line and repeat_lines: the schema field descriptions are '
    'authoritative. Here 42-58 spans the whole construct (decorator to end of body); sink_line '
    'is 0 because a missing control has no single dangerous statement (a query executed at line '
    '55 would be "sink_line": 55); repeat_lines [71, 96] reports the SAME defect at two more '
    'handlers, each a separate place with its own fix, with the prose written once — never one '
    '42-96 span swallowing all three. '
    'preconditions and exploit_scenario are likewise governed by their own schema descriptions '
    '— name the gate (unauthenticated reach, a feature flag, a specific input shape), never '
    'leave preconditions empty by default, and let exploit_scenario reach only consequences '
    'the code you read supports.\n'
    '  {"unit_id": "threat-t7", "verdict": "refuted",\n'
    '   "rationale": "login() compares the hash with hmac.compare_digest and hashes a dummy '
    'value when the user does not exist, so its work does not depend on account existence — '
    'not exploitable as a side channel.",\n'
    '   "findings": []}\n'
    ']}'
)

_ROLE = 'You confirm or refute ONE specific threat claim against the code that implements it.'

_PLAN_HEAD = (
    '## Planning is mandatory here\n\n'
    'Your FIRST action in every session is `write_todos`. Do not answer, and do not call the '
    'outcome tool, before you have written a plan and worked it.\n\n'
    'The claim you were handed is a LEAD, not the scope of the work. A plan that only says '
    '"check the claim" is a bad plan. Every plan covers at least:\n'
    '  1. Account for EVERY path in FILES — one todo per file, or one todo naming a group of '
    'them. Their source is already inlined below, so this costs you no tool calls; what it buys '
    'is that no file on your surface goes unexamined. The lens for each of this unit\'s weakness '
    'classes is already in your first message; work from it.\n'
    '  2. Locate where this threat is actually implemented — the sink, the caller that supplies '
    'the tainted value, the config or base class holding the real default. Work from the inlined '
    'source; Read only what is not there.\n'
)

_PLAN_REACHABILITY_GRAPH = (
    '  3. Establish REACHABILITY from the call graph, not from the file list: one `TraceReach` '
    'call returns the entry point and call path that reach the function, and `InspectCode` its '
    'callers and dangerous calls. An unreachable sink is not a finding, and a '
    'caller you never looked for is how a real one gets missed.\n'
)

_PLAN_REACHABILITY_NO_GRAPH = (
    '  3. Establish REACHABILITY from the callers, not from the file list: Grep for the '
    'implicated symbol\'s name to find what calls it, and follow those callers toward an entry '
    'point. An unreachable sink is not a finding, and a caller you never looked for is how a real '
    'one gets missed.\n'
)

_PLAN_TAIL = (
    '  4. Decide the claim on that evidence, and address whether CweGuidance\'s mitigations for '
    'the CWE you are about to report are in place; its attack patterns are context, not a '
    'test.\n'
    '  5. Look for OTHER weakness classes at the same location. One handler routinely holds '
    'several — a missing authorization check and an injection sink and an unflagged cookie.\n'
    '  6. Look for SIBLING INSTANCES of whatever you confirm. A weak hash in one function is '
    'usually the same weak hash in three; Grep for the pattern and report each site.\n'
    '  7. For a claim that a control is MISSING, enumerate every place that control belongs '
    'before concluding it is absent anywhere.\n\n'
    'Mark each todo in_progress as you start it and completed only when you have actually done '
    'it. Keep at least one in_progress until the work is finished. Add todos when the evidence '
    'opens something new.\n\n'
    'The outcome tool is GATED on this list: a call to it while any todo is still pending or '
    'in_progress is refused and handed back to you with the outstanding items named. Finishing '
    'the plan is the only way to report. If a todo turns out not to apply, mark it completed and '
    'say why — do not leave it open, and do not retry the same verdict without doing the work.'
)


def build_plan_system_prompt(graph: bool = True) -> str:
    """The planner's system prompt; reachability worded for whether graph tools are registered."""
    return _PLAN_HEAD + (_PLAN_REACHABILITY_GRAPH if graph else _PLAN_REACHABILITY_NO_GRAPH) + _PLAN_TAIL


PLAN_TOOL_DESCRIPTION = (
    'Record and update your investigation plan for this threat. Call this FIRST, before any '
    'other tool and before any verdict, then keep it current as you work: mark a todo '
    'in_progress when you start it and completed when you have genuinely finished it, and add '
    'todos as new evidence opens new questions. This is not optional and it is not only for '
    'long tasks — a verdict reached without a worked plan is not acceptable output here. '
    'Statuses are "pending", "in_progress" and "completed". Never call this tool twice in one '
    'turn.'
)


def _plugin_tool_duty() -> str:
    """Names the registered plugin graph tools, or nothing when no plugin contributed any."""
    extra = tuple(n for n in graph_tool_names() if n not in GRAPH_TOOL_NAMES)
    if not extra:
        return ""
    return _PLUGIN_TOOL_DUTY_HEAD + ", ".join(f"`{n}`" for n in extra) + _PLUGIN_TOOL_DUTY_TAIL


def build_system_prompt(shell: bool = False, graph: bool = True, cwe_tool: bool = True,
                        shell_tool: str = NATIVE_SHELL_TOOL) -> str:
    """The scan-constant system prompt: the cacheable prefix, one per (shell, shell_tool, graph, cwe_tool)."""
    # shell and shell_tool mirror the session's real shell (route_shell_tool), graph real registration;
    # the SAME graph reaches all 4 prompts
    return "\n\n".join([
        c for c in (
            _ROLE,
            REPO_TEXT_IS_DATA,
            _SCOPE_CLAUSE,
            _VERDICT_CLAUSE,
            _BREADTH_CLAUSE,
            _CWE_CLAUSE,
            _CWE_PAIRS,
            _CWE_TOOL_DUTY if cwe_tool else "",
            _GRAPH_TOOL_DUTY if graph else "",
            _plugin_tool_duty() if graph else "",
            _FILE_TOOLS,
            _shell_duty(graph, shell_tool) if shell else "",
            _ABSENCE_METHOD,
            _sibling_duty(),
            _READ_COMPLETELY_CLAUSE,
            _FP_DISCIPLINE,
            _OUTPUT_EXAMPLE,
        ) if c
    ])


def _sink_lines(unit: InvestigationUnit) -> str:
    """The unit's sites grouped by category, each group with its question and where to report."""
    groups = []
    for name in sorted({s.category for s in unit.sinks}, key=category_order):
        c = site_category(name)
        rows = "\n".join(f"    {s.file}:{s.line}  {s.function}  {s.snippet}  {', '.join(s.cwe)}"
                         for s in unit.sinks if s.category == name)
        groups.append(f"  {c.title} — {c.question} Report at {c.report_at}.\n{rows}")
    return ("\nSITES TO ANSWER — each category asks its own question, and only an injection sink "
            "is decided by tainted input reaching it. Answer EVERY site: a finding at it, or a "
            "`cleared_sites` entry naming it exactly as listed (\"file:line\") with why it is not a "
            "weakness, in a few words. A site with neither is sent back to you.\n"
            + "\n".join(groups) + "\n")


def _entry_point_lines(unit: InvestigationUnit) -> str:
    lines = []
    for ep in unit.entry_points:
        auth_tag = "[unauth]" if ep.reachable_from_unauth else "[auth]"
        lines.append(f"  {auth_tag} [{ep.kind}] {ep.file}::{ep.function}")
    return "\nENTRY POINTS:\n" + "\n".join(lines) + "\n"


def _cve_lines(unit: InvestigationUnit) -> str:
    lines = [f"  - {cve}" for cve in unit.related_cves]
    return "\nKNOWN CVEs (hunt for variants/siblings):\n" + "\n".join(lines) + "\n"


def _community_lines(unit: InvestigationUnit) -> str:
    """The unit's call-graph community names."""
    lines = [f"  {c}" for c in unit.communities]
    return "\nCALL-GRAPH NEIGHBOURHOODS:\n" + "\n".join(lines) + "\n"


def _cwe_lines(unit: InvestigationUnit) -> str:
    """The unit's weakness class; a unit that folds same-class threats may list more ids, the first its own."""
    first, *rest = unit.cwes
    if not rest:
        return (f"\nWEAKNESS CLASS FOR THIS UNIT: {first}\n"
                "  This is the class this unit asks about. Settle it on the sites and sources this "
                "unit lists. The scanner only sees what its rules "
                "describe, so a missing control it has no rule for is yours to find.\n")
    return (f"\nWEAKNESS CLASSES FOR THIS UNIT: {', '.join(unit.cwes)}\n"
            "  The first is the class this unit asks about; any after it are related ids to check. "
            "The scanner only sees what its rules describe, so a missing control it has no rule "
            "for is yours to find.\n")


def lens_names(cwes: list[str]) -> tuple[str, ...]:
    """The detection skills inlined for *cwes*, at most _MAX_LENSES, the threat's own class first."""
    return skills_for(cwes)[:_MAX_LENSES]


def batch_lens_names(units: list[InvestigationUnit]) -> tuple[str, ...]:
    """Each unit's own lenses, unioned in unit order and capped for the session."""
    names = dict.fromkeys(n for u in units for n in lens_names(u.cwes))
    return tuple(names)[:_MAX_BATCH_LENSES]


def lens_coverage(sessions: list[list[InvestigationUnit]]) -> Counter[str]:
    """The planned units with no lens, with a lens the session cap cut, and with a broad CWE."""
    # Lazy: the orchestrator package imports the stages, so a module-level import would cycle
    from vvaharness.orchestrator.store.cwe_relationships import is_broad
    counts: Counter[str] = Counter()
    for units in sessions:
        kept = set(batch_lens_names(units))
        for u in units:
            own = lens_names(u.cwes)
            counts["s4_units_without_lens"] += int(not own)
            counts["s4_units_lens_cut_by_session_cap"] += int(not kept.issuperset(own))
            counts["s4_units_broad_cwe"] += int(bool(u.cwes) and is_broad(u.cwes[0]))
    return counts


def lens_block(names: tuple[str, ...]) -> str:
    """The named detection skills, inlined so the session needs no call to load one."""
    if not names:
        return ""
    bodies = "\n\n".join(f"### Lens: {n}\n{skill_body(n).strip()}" for n in names)
    return ("\nLENSES FOR THESE WEAKNESS CLASSES — the FP traps, the defences that genuinely "
            "mitigate, and the patterns worth searching for.\n\n" + bodies + "\n")


def _merged_claims_lines(unit: InvestigationUnit) -> str:
    """Other threats s3 folded into this unit -- distinct CWE framings, not duplicates to skip."""
    lines = "\n".join(f"  - {c}" for c in unit.merged_claims)
    return (
        "ALSO CLAIMED HERE (folded into this unit because it resolved to the same sinks -- "
        "investigate EACH of these as its own distinct weakness, not as a restatement of CLAIM "
        "above; a single site routinely holds more than one real CWE). When two claims name the "
        "same control at the same statement, report one finding and put the other CWE in "
        "`alias_cwes`:\n" + lines + "\n"
    )


def _file_list(unit: InvestigationUnit) -> str:
    """This unit's paths, named rather than inlined."""
    file_lines = "\n".join(f"  {f}" for f in unit.files)
    return f"FILES ({len(unit.files)}):\n{file_lines}\n"


def _source_section(unit: InvestigationUnit, code: str | None) -> str:
    if code is not None:
        return f"SOURCE CODE:\n{code}\n"
    return (
        f"{_file_list(unit)}\n"
        "No source is inlined for this unit. Read every path above — the sink lines are a "
        "starting point, not the full picture."
    )


_MAX_TRACED_SINKS = 3

_INSPECT_WHY = {
    MISSING_CONTROL: "its callers and entry point, then the handler's own lines for the "
                     "decorator: is the control applied there?",
    "weak-crypto": "its callers: what does this value protect?",
    "data-exposure": "its callers: where does this output go, and what reaches it?",
}


def _reaches(unit: InvestigationUnit) -> bool:
    """Whether reach decides any of this unit's sites or its own claim."""
    return not unit.categories or any(site_category(c).reach for c in unit.categories)


def _graph_calls(unit: InvestigationUnit) -> list[str]:
    """Graph calls aimed at this unit's own sites, each chosen by the site's category."""
    reached = [s for s in unit.sinks if site_category(s.category).reach]
    inspected = [s for s in unit.sinks if s.category in _INSPECT_WHY]
    calls = [f'TraceReach(file={quoted(s.file)}, line={s.line})  — does an entry point reach this sink?'
             for s in reached[:_MAX_TRACED_SINKS]]
    calls += [f'InspectCode(file={quoted(s.file)}, line={s.line})  — {_INSPECT_WHY[s.category]}'
              for s in inspected[:_MAX_TRACED_SINKS]]
    calls += [f'FindSinks(path="", kind="{family}")  — the other routes where this control '
              'is weakened, across the repository'
              for family in dict.fromkeys(s.family for s in unit.sinks
                                          if s.category == MISSING_CONTROL and s.family)]
    folder = posixpath.commonpath(unit.files) if len(unit.files) > 1 else (
        posixpath.dirname(unit.files[0]) if unit.files else "")
    family = weakness_class(unit.cwes[0]) if unit.cwes else ""
    if family not in FAMILIES:
        calls.append(f'FindSinks(path={quoted(folder)})  — the other sites around these files')
        return calls
    calls.append(f'FindSinks(path={quoted(folder)}, kind="{family}")  — every site of this class around '
                 'these files, with any untrusted input that reaches it')
    if carries_flow(family):
        calls.append(f'FindSources(path={quoted(folder)})  — the untrusted inputs there and the calls '
                     'each one reaches')
    return calls


def _tool_calls(unit: InvestigationUnit, graph: bool) -> str:
    """Ready-to-make graph calls for this unit, only when the session actually has the tools."""
    if not graph:
        return ""
    calls = _graph_calls(unit)
    return "\nTOOL CALLS FOR THIS UNIT:\n" + "\n".join(f"  {c}" for c in calls) + "\n"


def _tier_line(unit: InvestigationUnit) -> str:
    """Tells the model what tier `unit.sinks` is when reach decides any of them, else nothing."""
    if not any(site_category(s.category).reach for s in unit.sinks):
        return ""
    if unit.chain_resolved:
        return ("\nTIER: a confirmed source reaches this sink by a call path the graph traced "
                "-- treat that as a strong lead and confirm it against the real code, the same "
                "as any other evidence here.\n")
    if not unit.reach_resolved:
        return ("\nTIER: these injection sinks are the file-level fallback, not graph-confirmed "
                "-- establish reachability yourself before treating any as confirmed.\n")
    return ""


def _unit_block(unit: InvestigationUnit, code: str | None, *,
                files_only: bool = False, graph: bool = True) -> str:
    """One unit's facts; `files_only` names its paths because a batch inlines them once."""
    extra_lines = []
    if unit.controls:
        extra_lines.append(f"ALREADY IN PLACE: {unit.controls}")
    if unit.evidence:
        extra_lines.append(f"WHERE S2 SAW IT: {unit.evidence}")
    extra_block = ("\n" + "\n".join(extra_lines) + "\n") if extra_lines else ""

    sinks_block = _sink_lines(unit) if unit.sinks else ""
    tier_block = _tier_line(unit) if unit.sinks else ""
    eps_block = _entry_point_lines(unit) if unit.entry_points else ""
    cve_block = _cve_lines(unit) if unit.related_cves else ""
    comm_block = _community_lines(unit) if unit.communities else ""
    cwe_block = _cwe_lines(unit) if unit.cwes else ""
    tools_block = _tool_calls(unit, graph)
    absorbed_block = _merged_claims_lines(unit) if unit.merged_claims else ""

    return f"""UNIT: {unit.id}  SIZE: {unit.size.value}  RISK: {unit.impact}/{unit.likelihood}
ACTOR: {unit.actor}
CLAIM: {unit.threat}
{absorbed_block}SURFACE (prose, from the threat model): {unit.surface}
ASSET: {unit.asset}
{extra_block}{sinks_block}{tier_block}{cwe_block}{eps_block}{comm_block}{cve_block}{tools_block}
{_file_list(unit) if files_only else _source_section(unit, code)}"""


def build_initial_prompt(unit: InvestigationUnit, code: str | None, call_budget: int = 0,
                         graph: bool = True, gate_rule: str = "", metered: bool = True) -> str:
    """The per-unit first turn — never cached, pure formatter over InvestigationUnit fields."""
    rule = f"\n\n{gate_rule}" if gate_rule else ""
    return (f"{_unit_block(unit, code, graph=graph)}\n"
            f"{lens_block(lens_names(unit.cwes))}\n"
            f"{_sweep(call_budget, code is not None, graph, reach=_reaches(unit), metered=metered)}"
            f"{rule}\n\n"
            f"{_closing(call_budget)}")


def _batch_duty(units: list[InvestigationUnit]) -> str:
    """The clause that keeps a shared session from collapsing its units into one verdict."""
    ids = ", ".join(u.id for u in units)
    return (
        f"THIS SESSION CARRIES {len(units)} UNITS: {ids}\n\n"
        "They were put together to share lookups: where their files overlap or they ask about the "
        "same weakness class, one lookup often serves several — "
        "that is the point, and it is why you have them at once. What it is NOT is permission to "
        "merge them.\n\n"
        "Each unit gets its OWN entry in `outcomes`, with its own verdict, its own rationale and "
        "its own findings, echoing its own id. A unit you leave out is recorded as "
        "uninvestigated, which is worse than a refutation you had to reason your way to.\n\n"
        "Two units sharing a file do NOT share an answer: the same handler can satisfy one claim "
        "and refute another. Decide each claim on its own evidence. And a weakness you find while "
        "working one unit belongs to whichever unit's surface actually holds it — file it there, "
        "not wherever you happened to be looking.\n\n"
        "Report every distinct weakness in EACH unit, proportional to what is actually there. "
        "These units are NOT owed equal output: one may hold eleven findings while its neighbours "
        "hold one each, and that is the correct answer when that is what the code says. Enumerate "
        "every site you can evidence — do not ration findings across units, and do not summarise "
        "several call sites into one broad finding to keep the reply short."
    )


def _shared_code_section(code: str | None, n_files: int) -> str:
    """The batch's file text, inlined once for every member that references it."""
    if code is None:
        return ("No source is inlined for this session. Read the paths listed under each unit — "
                "the sink lines are a starting point, not the full picture.")
    return (
        f"SOURCE CODE — all {n_files} file(s) across every unit above, each inlined ONCE:\n{code}\n\n"
        "A file listed under two units appears here a single time. When two units name the same "
        "path, they are asking different questions of the same code."
    )


def build_batch_prompt(units: list[InvestigationUnit], code: str | None, n_files: int,
                       call_budget: int = 0, graph: bool = True, gate_rule: str = "",
                       metered: bool = True) -> str:
    """The first turn for a shared session, with the batch's file text inlined exactly once."""
    rule = f"\n\n{gate_rule}" if gate_rule else ""
    blocks = "\n\n---\n\n".join(
        _unit_block(u, None, files_only=True, graph=graph) for u in units)
    return (f"{_batch_duty(units)}\n\n---\n\n{blocks}\n\n---\n\n"
            f"{_shared_code_section(code, n_files)}\n"
            f"{lens_block(batch_lens_names(units))}\n"
            f"{_sweep(call_budget, code is not None, graph, 'SESSION', any(map(_reaches, units)), metered)}"
            f"{rule}\n\n{_closing(call_budget)}")
