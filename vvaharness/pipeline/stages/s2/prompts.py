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


"""Step 2's prompt text: the system brief, the evidence block and the repair re-ask."""
from __future__ import annotations

from vvaharness.backends.harness.models import GRAPH_TOOL_NAME_NOTE
from vvaharness.codegraph.tools import GRAPH_EVIDENCE_TOOL_NAMES
from vvaharness.evidence import (
    ThreatEvidence,
    render_api_artefacts_block,
    render_components_block,
    render_config_reps_block,
    render_docs_block,
    render_entry_points_block,
    render_inventory_block,
    render_known_chains_block,
    render_known_sinks_block,
    render_language_block,
    render_manifests_block,
    render_modules_block,
)
from vvaharness.models import CVE, AppProfile, ContextPackage, Control
from vvaharness.pipeline.stages.file_tools import file_tool_facts
from vvaharness.pipeline.stages.s2.baseline import baseline_items
from vvaharness.pipeline.stages.s2.record_threat_tool import ONE_THREAT_PER_ITEM
from vvaharness.rules.repo_kinds import STRIDE_BY_KIND, repo_kind
from vvaharness.skills import skill_body
from vvaharness.util.repo_text import REPO_TEXT_IS_DATA

_CORE = """\
You are an application-security threat modeler. You map what this system is,
what it protects, where untrusted input enters, and every weakness class an
attacker could use at each entry. Later stages investigate exactly the threats
you emit, against the real code: a weakness class you do not name is never
investigated, and a file you name in no threat is never opened.

""" + REPO_TEXT_IS_DATA + """

Produce, in this order:

1. SYSTEM CONTEXT — what the application is, what it does, who runs it, and
   where (service / CLI / library / batch job).

2. ASSETS — what it protects or produces: data (PII, payment data, secrets,
   credentials), process integrity, availability, downstream consumers.
   Sensitivity: low|medium|high|critical.

3. TRUST BOUNDARIES — every place untrusted input enters or privilege changes,
   anchored to one of the ENTRY POINTS where one matches. Include
   supply-chain, container, CI and infrastructure surfaces. Name the crossing
   ("unauth network → application logic", "tenant A → shared DB").

4. THREATS — each threat is ONE weakness class at ONE surface, carrying that
   class as "cwe" (the most specific CWE id you can defend). Two classes at the
   same site are two threats, and the same class in two files is two threats;
   merge two items only when they are the same CWE in the same file. Tag each threat with
   its single "stride_type". Score impact (low|medium|high|critical|existential)
   and likelihood (very_rare|rare|possible|likely|almost_certain); prior CVEs
   raise likelihood, design controls lower it. Assign ids T1, T2, … in emission
   order; ordering does not matter — the caller ranks deterministically.
   Do NOT drop a threat because you are unsure: a plausible threat with
   likelihood "rare" is useful, a missing threat is not. Later stages discard
   what the code does not support.

   "related_sinks" holds [file, line] pairs for sites listed under KNOWN
   SITES that this threat concerns. Copy, never paraphrase or invent
   one. "related_entry_points" holds [file, function] for the handlers it lives
   in. Leave either empty when nothing concrete applies.

5. ENABLES — when one threat's outcome is another's precondition and their
   surfaces connect (an SSRF that reaches the internal endpoint a
   credential-theft threat starts from), set the first threat's "enables" to
   the second's id. Only when the connection is real, not speculative.

6. OPEN QUESTIONS — what the evidence cannot tell you (deployment exposure,
   upstream WAF, who supplies inputs).

Coverage rules:
  - Every trust_boundary is the surface of ≥1 threat.
  - "surface_files" uses exact repo-relative paths from FILE INVENTORY — never
    a path you have not seen there. When that list was cut, a real in-scope path
    that you saw elsewhere in this prompt or in a file you read is valid too. An
    empty list on a code-backed threat means no later stage can act on it.
  - Every MINIMUM BASELINE item, if any are supplied, is either the basis of a
    threat (with "evidence" starting "baseline: <ID>") or named in
    open_questions with a one-clause reason. Never drop a baseline item without a
    written trace.
  - Subtract every path you named from FILE INVENTORY. For each file left, add
    the threat you missed, or — only if it cannot carry a weakness — record
    "unreviewed: <n> file(s) — <reason>" in open_questions."""

_JSON_CONTRACT = """

Respond with ONLY a JSON object — no prose, no markdown fences:
{
  "system_context": "1-3 paragraphs",
  "assets": [{"name":"str","description":"str","sensitivity":"low|medium|high|critical"}],
  "trust_boundaries": [{"entry_point":"str","crossing":"str","reachable_assets":["asset name"]}],
  "threats": [{"id":"T1","threat":"one sentence, names the weakness and its outcome",
               "cwe":"CWE-nnn",
               "actor":"remote_unauth|remote_auth|adjacent_network|local_user|local_admin|supply_chain|insider",
               "surface":"entry_point name from trust_boundaries",
               "surface_files":["repo-relative/path.py", "..."],
               "asset":"asset name",
               "impact":"low|medium|high|critical|existential",
               "likelihood":"very_rare|rare|possible|likely|almost_certain",
               "controls":"current mitigations or 'none'",
               "evidence":"CVE ids / commit hashes or ''",
               "enables":["other threat id this one enables", "..."],
               "stride_type":"spoofing|tampering|repudiation|info_disclosure|denial_of_service|elevation_of_privilege",
               "related_sinks":[["repo-relative/path.py", 42]],
               "related_entry_points":[["repo-relative/path.py", "function_name"]]}],
  "open_questions": ["str"]
}

Every element of "assets", "trust_boundaries" and "threats" MUST be an object
carrying the keys shown above — never a bare string. A bare string where an
object is required fails schema validation and discards the ENTIRE response."""

SYSTEM = _CORE + _JSON_CONTRACT


_SUBMIT_BY_TOOL = (
    "\n\nSubmit the finished threat model by calling the ThreatModel tool. Its schema is "
    "authoritative; do not write the threat model as text."
)


_GRAPH_STEPS_START = "1. **Pull the map from the graph first.**"
_FAMILY_STEP_START = "3. **At every entry point, check every family.**"
_SPEND_SECTION = "## Spend calls where the answer is"

_READ_STEP = (
    "1. **Read the code that carries the surface.** Read the handlers and routes, then the "
    "templates they render, then the settings, middleware and config they load. Templates are "
    "the most commonly skipped directory.\n"
    "2. **Search once across many files** rather than opening them one at a time.\n"
)

_NO_TOOLS_STEP = (
    "1. **Work from the evidence above.** This call has no tools: the inventory, entry points, "
    "dangerous calls and chains above are the whole map.\n"
)


def threat_procedure(graph: bool, tools: bool = True) -> str:
    """The threat-modeling skill body, its walk worded for the tools this call actually has."""
    body = skill_body("threat-modeling")
    if graph and tools:
        return body
    head, rest = body.split(_GRAPH_STEPS_START, 1)
    family = rest[rest.index(_FAMILY_STEP_START):]
    if _SPEND_SECTION in family:
        family = family[:family.index(_SPEND_SECTION)].rstrip() + "\n"
    return head + (_READ_STEP if tools else _NO_TOOLS_STEP) + family


def agentic_system(structured: bool, graph: bool = True) -> str:
    """The tool-carrying session's system prompt: the core, the threat-modeling procedure, then how to submit."""
    return (_CORE + "\n\n" + threat_procedure(graph)
            + (_SUBMIT_BY_TOOL if structured else _JSON_CONTRACT))


def snapshot_system() -> str:
    """The tool-free retry's system prompt: the core, the procedure without tool steps, the JSON contract."""
    return _CORE + "\n\n" + threat_procedure(graph=False, tools=False) + _JSON_CONTRACT


_AGENTIC_SYSTEM_LINE = "\n\nYou have read-only tools over the repository."

_GRAPH_TOOLS_SYSTEM_LINE = (
    " Use Read only for what the code graph cannot show: templates, settings and "
    "configuration, Dockerfiles and CI files."
    f"\n\nYou have {len(GRAPH_EVIDENCE_TOOL_NAMES)} read-only graph tools over the analyzed codebase, plus ReadFiles, and they are how you "
    "gather context here: one call returns what many file reads would. Start with them, in "
    "parallel: FindSources(path=\"\") for the untrusted inputs and the dangerous calls each "
    "reaches, and FindSinks(path=\"\") for the dangerous calls and weakness sites, each labelled "
    "with its category. Both lists are capped, and `total` counts every match: when `total` "
    "exceeds the rows returned, call again with a narrower `path` (FindSinks also takes one "
    "`category` or `kind`). Then "
    "InspectCode(file, symbol or line) for a handler's callers, callees, dangerous calls and "
    "sources without reading it; TraceReach(file, symbol or line) for whether and how an entry "
    "point reaches it; TraceImpact(file, symbol, direction=\"downstream\"|\"upstream\") for "
    "what it runs or what calls it; ReadFiles(paths=[...]) when you need the content of files "
    "neither sink nor source rule anchored — it reads files and does not replace the graph tools. "
    "Each tool's description states its caps. Read a code file "
    "only when a graph answer leaves the question open. A chain the tools confirm is evidence "
    "to weigh, not a fact to take on faith. " + GRAPH_TOOL_NAME_NOTE
)

#: Every graph state: what the file tools do is true with or without a graph
_FILE_TOOLS_SYSTEM_LINE = "\n\n" + file_tool_facts(("Read", "Grep"))

_COVERAGE_SYSTEM_LINE = (
    "\n\nCoverage is enforced: every file the graph relates to a sink or entry point, and every "
    "file its rules do not analyse, must reach you before you may finish, and you will be held "
    "until it has. Work from the graph, not around it: start with FindSinks and FindSources on "
    "each top-level directory, then InspectCode on every entry-point and sink function they "
    "list (TraceReach for who reaches it), and use ReadFiles for the files the graph does not "
    "analyse. Use read_file and grep to look closer at code the graph pointed you to. Do this "
    "as you model, not at the end."
)

_RECORD_THREAT_NAME_NOTE = (
    "Your tool list can show RecordThreat and RecordThreats with a prefix; "
    "call each by the name your tool list shows."
)

_RECORD_THREAT_SYSTEM_LINE = (
    "\n\nCall RecordThreats as soon as you have found up to 5 threats, and set ref on each "
    "(T1, T2, ...) so enables can name a threat in the same call; call RecordThreat for a single "
    "one, or when RecordThreats returns an error. " + ONE_THREAT_PER_ITEM + " Do not hold "
    "threats for your final reply. Keep reading until every file has reached you; each call is saved immediately. "
    "When every file has been covered and you have recorded every threat you found, submit "
    "your final ThreatModel with an EMPTY threats list -- every threat you already recorded is "
    "kept; repeating it in threats would only duplicate it. " + _RECORD_THREAT_NAME_NOTE
)

_RECORD_THREAT_HINT = (
    "Record every threat you found with RecordThreats or RecordThreat; a ThreatModel with no "
    "recorded threat is rejected."
)


def _shell_system_line(tool: str) -> str:
    """The shell line under the session's shell name; only where the session has one."""
    return (
        f"\n\nYou also have `{tool}`, a POSIX shell (`grep`, `sed`, "
        "`awk`, `head`, `python3`, pipes; `rg` is NOT installed). Reach for it when "
        "a whole file is the wrong unit of answer: "
        "`grep -rEn 'pat1|pat2' --include='*.py' .` locates every occurrence of "
        "several patterns with paths and line numbers in ONE call, `grep -rl` and "
        "`grep -rc` give filenames and counts, and `sed -n '40,80p' path` returns "
        "exactly the span you want. grep exiting 1 means no match, which is an answer. "
        "Read-only commands only: no writes, no installs, no network, and stay "
        "inside this repository."
    )
def _baseline_block(ev: ThreatEvidence, ctx: ContextPackage | None, mode: str) -> tuple[set[str], str]:
    if mode == "none":
        return set(), ""
    kinds = {"web-api"} if mode == "owasp" else repo_kind(ev, ctx)
    items = baseline_items(kinds)
    if not items:
        return kinds, ""
    body = "\n".join(f"  - [{bid}] {text}" for bid, text in items)
    return kinds, (
        f"\nMINIMUM BASELINE for repo kind {{{', '.join(sorted(kinds))}}} — this is "
        f"a coverage floor, not a checklist to tick. A disposition is REQUIRED for "
        f"EVERY item; silent omission is a contract violation. For each item, do "
        f"exactly one of:\n"
        f"  (a) emit a threat whose \"evidence\" starts with \"baseline: <ID>\", "
        f"setting likelihood to reflect how strongly this snapshot supports it "
        f"(\"rare\" is a perfectly good answer for a plausible-but-unconfirmed "
        f"surface). Continue the string after the id with the concrete evidence "
        f"for THIS repo — e.g. \"baseline: BL-WEB-A03; routes/search.ts builds "
        f"SQL by string concatenation\" — and give \"surface_files\" a real path when "
        f"one exists. Write the bare id alone only when this snapshot genuinely "
        f"offers nothing; a threat pinned to no file forfeits its guaranteed "
        f"review unit in a later stage;\n"
        f"  (b) add an open_questions entry starting \"<ID>: \" with a one-clause "
        f"reason no matching surface exists in the evidence above.\n"
        f"When the evidence cannot rule an item out, choose (a) with a low "
        f"likelihood. A later stage re-checks every threat against the real code."
        f"\n{body}\n")


_INVENTORY_HEAD = """\
FILE INVENTORY — every in-scope file, grouped by directory. This is the COMPLETE
list and the only exhaustive one in this prompt; MODULES below names modules,
not files. Every path you put in "surface_files" must come from here, and every
path here is one no later stage will ever open unless you name it:"""

#: The inventory cap cut the list; the threat model still accepts every in-scope path
_INVENTORY_CUT_HEAD = """\
FILE INVENTORY — the first in-scope files in path order, grouped by directory.
The list was cut, so it is not complete: a real in-scope path that it does not
show is valid in "surface_files" too, when you saw that path elsewhere in this
prompt or in a file you read. MODULES below names modules, not files. Every
path here is one no later stage will ever open unless you name it:"""


def _build_user_prompt(repo_name: str, ev: ThreatEvidence,
                       cves: list[CVE], controls: list[Control],
                       app_profile: AppProfile | None = None,
                       baseline_block: str = "", record_threat: bool = False) -> str:
    lang_block = render_language_block(ev)
    comp_block = render_components_block(ev)
    inv_block = render_inventory_block(ev)
    mod_block = render_modules_block(ev)
    ep_block = render_entry_points_block(ev, STRIDE_BY_KIND)
    sink_block = render_known_sinks_block(ev)
    chain_block = render_known_chains_block(ev)
    cfg_block = render_config_reps_block(ev)
    api_block = render_api_artefacts_block(ev)
    docs_block = render_docs_block(ev)
    manifest_block = render_manifests_block(ev)

    cve_block = "\n".join(
        f"  - {c.id} (CVSS {c.cvss}, {'patched' if c.patched else 'UNPATCHED'}): {c.summary}"
        for c in cves
    ) or "  (none on file)"
    ctl_block = "\n".join(
        f"  - [{c.kind}] {c.name} → protects: {', '.join(c.protects) or 'global'}"
        + (f" — {c.notes}" if c.notes else "")
        for c in controls
    ) or "  (none on file)"

    cmdb_block = ""
    if app_profile:
        cmdb_block = (app_profile.to_prompt_block()
                      + "\n  → Use externally_facing to set default actor "
                        "(remote_unauth only if YES; otherwise adjacent_network/"
                        "remote_auth). Use PCI/PAN/PII flags to set asset "
                        "sensitivity = critical.\n\n")

    notes_block = ""
    if ev.s1_notes:
        notes_block = f"\nMAPPER OBSERVATIONS (s1 free-form):\n{ev.s1_notes}\n"

    # Ordered by decreasing staticness for a stable cache prefix; repo_root deliberately unrendered
    return f"""{baseline_block}{cmdb_block}LANGUAGE BREAKDOWN:
{lang_block}

COMPONENTS (top-level directories):
{comp_block}

{_INVENTORY_CUT_HEAD if ev.inventory_truncated else _INVENTORY_HEAD}
{inv_block}

REPRESENTATIVE CONFIGURATION (one per component, post-dedup — entries under a
"=== path ===" header carry redacted, length-capped file contents revealing
data stores, message buses, key/secret managers, TLS posture, external
endpoints; entries listed as "- path" are present by name only):
{cfg_block}

API CONTRACT ARTEFACTS (OpenAPI/Swagger/Protobuf/GraphQL/WSDL/META-INF — the
explicit external interface):
{api_block}

DOCUMENTATION:
{docs_block}

BUILD / DEPENDENCY MANIFESTS:
{manifest_block}

KNOWN PRIOR CVEs (use as evidence; raises likelihood):
{cve_block}

DESIGN CONTROLS (lower likelihood where they apply):
{ctl_block}

TARGET: {repo_name}
PRIMARY LANGUAGE: {ev.primary_language or 'unknown'}
FILES IN AST FRONTIER: {ev.file_count} (from {ev.original_file_count} total in-scope files)

MODULES (s1-mapped — treat as asset candidates):
{mod_block}

ENTRY POINTS (s1-mapped candidate trust boundaries; STRIDE hint per kind — not exhaustive):
{ep_block}

KNOWN SITES (from static analysis, grouped by category; each category names
the question to answer about its sites and what to emit. This is additive
context, not an exhaustive list — write threats about anything else you find too):
{sink_block}

KNOWN SOURCE→SINK CHAINS (graph-confirmed: a source above reaches a sink above
by a real call path — a strong lead to verify against the real code, not a
settled fact; the graph itself can be wrong, and its absence never means no
chain exists):
{chain_block}
{notes_block}
Produce the threat model now: one threat per weakness class per surface, each
with its cwe. Anchor each trust_boundary.entry_point to one of the ENTRY POINTS
above where one matches.{_record_threat_reminder(record_threat)}"""


def _record_threat_reminder(record_threat: bool) -> str:
    """The user-turn reminder for RecordThreat mode, empty when it is off."""
    if not record_threat:
        return ""
    return (
        "\n\nCall RecordThreats for each group of up to 5 threats as you find them, with ref set "
        "on each (T1, T2, ...), instead of listing them in your final reply; call RecordThreat "
        "when RecordThreats returns an error. " + ONE_THREAT_PER_ITEM + " Keep reading until "
        "every file above has reached you, recording throughout. Your final ThreatModel's threats list must be empty: every "
        "threat you recorded is already saved. " + _RECORD_THREAT_NAME_NOTE
    )
def _repair_json_prompt(raw: str, err: Exception) -> str:
    """Returns a one-shot prompt asking the model to restructure `raw` into the schema without inventing content."""
    return f"""REPAIR TASK:
The previous threat-model response failed to parse against the required
schema. Return ONLY a corrected JSON object that (a) is syntactically valid
JSON and (b) matches the schema in the system prompt exactly — in particular,
every element of "assets", "trust_boundaries" and "threats" must be an object
with the keys shown there, never a bare string. Preserve the original content
faithfully: do not add, remove, or reword any asset, boundary, or threat
beyond what restructuring requires.

PARSE/VALIDATION ERROR:
{type(err).__name__}: {err}

BROKEN RESPONSE:
{raw}
"""


