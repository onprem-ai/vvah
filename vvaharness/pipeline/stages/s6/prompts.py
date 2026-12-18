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

"""Agentic s6 prompts: one scan-constant SYSTEM prompt, one per-batch VERIFY prompt."""
from __future__ import annotations

from collections.abc import Sequence

from vvaharness.backends.harness.models import GRAPH_TOOL_NAME_NOTE
from vvaharness.codegraph.security.categories import category_for_cwe, site_category
from vvaharness.models import ContextPackage, Finding
from vvaharness.models.scan._render import _one_line
from vvaharness.pipeline.reconcile import entry_keys
from vvaharness.pipeline.stages.file_tools import file_tool_facts
from vvaharness.pipeline.stages.s6.batching import by_place
from vvaharness.util.counters import COUNTERS
from vvaharness.util.repo_text import REPO_TEXT_IS_DATA, quoted

_FILE_TOOLS = file_tool_facts(("Read", "Grep"))

_CONTROLS_HEADER = "DESIGN CONTROLS IN EFFECT ON THESE PATHS"

_ROLE = (
    'You are the second-opinion reviewer in a security pipeline. A scanner has produced the '
    'findings below. Assume each one is WRONG until you have confirmed it yourself in the '
    'source: the description you are given is a claim, not evidence.'
)

EXCLUSION_RULES = """\
OUT OF SCOPE — do not report:

A. NO REAL ATTACKER
   - Code that is unreachable in production: tests, fixtures, samples, dead branches,
     build/tooling scripts run only on a developer's own workstation.
   - Inputs that can only be set by someone who already has shell or deploy access
     to the same host (local argv, local env). Exception: if the value crosses a
     boundary — CI/CD job parameters, scheduler args, shared config in a repo or
     mount that a different team or service can write — treat it as untrusted and
     report (usually LOW).

B. NO SECURITY IMPACT
   - Crashes from bad config, missing keys, import failures, or null derefs that
     don't expose data or grant access.
   - Functionality working as designed (legacy crypto kept for migration,
     compression, intentional wildcard CORS on a public asset, etc.).
   - Non-security randomness or placeholder secrets (jitter, test seeds,
     dev-profile fallbacks) when the prod value is injected from Vault/HSM/KMS.

C. WRONG LAYER
   - Server-side bug classes (SSRF, authZ, path traversal) raised against pure
     client/browser code — enforcement belongs to the service.
   - Memory-corruption findings in managed languages (Java, C#, Go, Python, JS)
     unless the code drops into JNI / cgo / unsafe / native bindings.
   - "../" in object-store or blob keys where the key space is flat and no
     filesystem boundary exists to cross.
   - SSRF where only the path is influenced; attacker must steer host or scheme.

D. HANDLED ELSEWHERE
   - Vulnerable third-party library versions — covered by the SCA/dependency
     pipeline, not this scan.
   - Pure volumetric / rate-limit DoS — infra concern. Still report
     input-driven complexity blowups (regex backtracking, recursive expansion,
     unbounded allocation from a single request).

E. NOISE FLOOR
   - Log injection / log forging with no downstream parser.
   - Prompt text passed to an LLM (tracked under the AI-governance program,
     not SAST).
   - Theoretical best-practice gaps with no demonstrated path to data exposure,
     auth bypass, or code execution.
     
F. INTENTIONALLY VULNERABLE TARGET (benchmark/training/CTF corpora)
   - If the target repository is itself a known vulnerability benchmark,
     CTF, or training corpus (self-documented "intentionally vulnerable" /
     "for teaching purposes" comments, OWASP-style labs, etc.), Rule A's
     "no real attacker" and Rule B's "working as designed" do NOT apply on
     the basis of that intent alone. The deliberate vulnerability is the
     object of the scan, not a mitigating context — report it exactly as
     you would in a production codebase, using the same reachability/impact
     analysis. Only drop a finding under A–E for a reason independent of
     "this is a training app" (e.g., genuinely unreachable/dead code,
     already-neutralized by a framework control)."""

_VERDICT_CLAUSE = (
    '## The two verdicts\n'
    '  TRUE_POSITIVE   you reached the code, an external or lower-privileged actor can reach '
    'the defect, and no control fully closes the path.\n'
    '  FALSE_POSITIVE  you read the code and the claim does not hold. Name the control, the '
    'proof the code never runs in production, or the misreading that refutes it. This is a '
    'real result and it is worth as much as a confirmation.\n'
    '\n'
    'What "can reach the defect" means depends on the finding\'s category, and each finding '
    'carries its category with the criterion that decides it. Judge it on that criterion: a '
    'missing control, an insecure setting, a secret or weak crypto is never refuted merely '
    'because no tainted input reaches a dangerous call.\n\n'
    'These are not equally expensive when wrong. A FALSE_POSITIVE deletes the finding and no '
    'later stage looks at that code again, so a refutation you did not actually establish is '
    'the one outcome that loses a real vulnerability silently. There is no third verdict: if '
    'you could not establish the refutation — a file was unavailable, the path leaves the '
    'repository, or whether the code is reached stays open — the claim stands, so return '
    'TRUE_POSITIVE with `confidence` at or below 4. A TRUE_POSITIVE under the floor is recorded '
    'as unconfirmed and stays visible to a human; it is not shipped as a confirmation.'
)

_CONFIDENCE_CLAUSE = (
    '`confidence` is a hard gate, not commentary: a TRUE_POSITIVE scoring below the configured '
    'floor is dropped as unconfirmed. Score the evidence you actually saw. 8-10 means you went '
    'looking for the opposite verdict and could not support it. 5 or below means you are '
    'guessing — and on a finding you did confirm, a deflated number throws the confirmation '
    'away as surely as refuting it would.'
)

_CALLERS_BY_GRAPH = (
    '  2. For an injection sink or unescaped output, settle reach with the graph, not by reading '
    'caller files: `TraceReach` returns the entry point and call path that reach the function, '
    'and `InspectCode` its callers and its dangerous calls with how each argument is built. A '
    'status other than `reached` means the graph found no path, not that none exists: framework '
    'routing, registration by name and dependency injection hide callers. Read the function\'s '
    'own lines and Grep for its name to find the route, decorator or registration. Refute on reach only '
    'when the code is test-only, not shipped, or disabled in the deployed config; a name with no '
    'callers is not proof, because routes are often matched by convention. Otherwise the '
    'refutation is not established: return TRUE_POSITIVE with confidence at or below 4. For any '
    'other '
    'category, answer its criterion instead: `InspectCode` on a handler gives its callers and '
    'entry point; read the handler\'s own lines for the decorators a missing control would come '
    'from.\n'
)

_CALLERS_BY_SEARCH = (
    '  2. For an injection sink or unescaped output, walk outward to the callers: Grep for the '
    'function\'s name, then follow each caller toward an external entry point. Refute on reach '
    'only when the code is test-only, not shipped, or disabled in the deployed config; a name '
    'with no callers is not proof, because routes are often matched by convention. Otherwise '
    'the refutation is not established: return TRUE_POSITIVE with confidence at or below 4. '
    'For any other '
    'category, answer its criterion instead: Grep for where a missing control would be '
    'registered, or where a setting is overridden.\n'
)


def _method(graph: bool) -> str:
    """The per-finding method, walking callers through the graph when the session has it."""
    return (
        '## Method, per finding\n'
        '  1. Find the cited line in the SOURCE CODE block of your first message — or, when no '
        'source is inlined, Read the cited file — and establish what the code really does.\n'
        + (_CALLERS_BY_GRAPH if graph else _CALLERS_BY_SEARCH)
        + '  3. Try to kill it. Look specifically for: validation or an allow-list earlier in the '
        'flow; framework-level encoding or parameterisation; type and length constraints; an '
        'auth or authz gate in front of the route; config or a feature flag that disables the path '
        'in production; the code being test-only or never invoked.\n'
        '  4. Probe whatever defence you found. Does it cover EVERY route into the sink, or only '
        'the one you happened to read? Can encoded, null or oversized input slip past it? A '
        'defence that covers one of three routes is not a refutation.\n\n'
        'When you use Grep, scope every call to a narrow, repo-relative directory or file '
        'pattern (e.g. `src/handlers/*.py`, not a bare/default pattern or `/`) — an unscoped call '
        'against a large repo can time out and return nothing.'
    )


_GRAPH_DUTY = (
    'Reachability decides most of these verdicts, and the graph answers it in one call where '
    'reading callers takes many. `TraceReach` names the entry point and call path that reach a '
    'function, or why none was found. `InspectCode` gives its callers, callees and dangerous '
    'calls with how each argument is built. `TraceImpact` follows the calls downstream or '
    'upstream. `FindSinks` and `FindSources` list the deterministic sites and untrusted inputs '
    'under a path. `ReadFiles` reads multiple files in one call when neither flagged a file you '
    'need. Use them for callers and reach instead of opening caller files. A missing '
    'graph edge is never a refutation by itself, because dynamic dispatch and framework routing '
    'hide edges. Refute on reach only with the evidence step 2 names. ' + GRAPH_TOOL_NAME_NOTE
)


#: Gated on step6_verify.trait_stamps (falls back to 'main'/False); criteria live in s6/outcomes.py
_TRAIT_STAMP_DUTY = (
    '## Two trait stamps, per finding\n'
    'Fill `control_absence` and `channel` on every outcome, exactly as their schema field '
    'descriptions define them. They route reporting and severity handling downstream and never '
    'change your verdict or confidence; when unsure, keep the defaults.'
)

_SCOPE_DUTY = (
    '## Scope: verify, never discover\n'
    'Your only job is to judge the findings listed below. Do not report any weakness that is '
    'not one of them: the outcome schema has no place for one, and a defect you notice in '
    'passing is out of scope for this stage.'
)

_CVSS_DUTY = (
    '## CVSS 3.1 base vector\n'
    '  AV  N network · A adjacent · L local · P physical\n'
    '  AC  L trivial · H needs a race, MITM or unusual state\n'
    '  PR  N none · L any authenticated user · H admin or operator\n'
    '  UI  N none · R the victim must act\n'
    '  S   U same component · C crosses a security boundary\n'
    '  C/I/A  H full · L limited · N none\n'
    'Score the vector against the claimed impact on every TRUE_POSITIVE: it sets the CVSS score '
    'and rating of the reported finding. A FALSE_POSITIVE needs no vector. '
    'Leave `cvss_vector` empty rather than inventing metrics you cannot justify.'
)

_OUTPUT_EXAMPLE = (
    'Example of the JSON shape, one confirmation and one refutation:\n'
    '{"outcomes": [\n'
    '  {"finding_id": "f7", "verdict": "TRUE_POSITIVE", "confidence": 9,\n'
    '   "reason": "login() interpolates request.form[\'username\'] straight into the SQL '
    'string; the route is unauthenticated and nothing validates the value first.",\n'
    '   "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},\n'
    '  {"finding_id": "f9", "verdict": "FALSE_POSITIVE", "confidence": 9,\n'
    '   "reason": "render_template autoescapes and autoescape is not disabled anywhere in the '
    'app, so the value reaches the template already encoded."}\n'
    ']}'
)


def build_system_prompt(graph: bool = False, trait_stamps: bool = True) -> str:
    """The scan-constant system prompt, identical for every s6 session, so it caches."""
    # graph must mirror the composed builder or the prompt names an absent tool; defaults=registry
    return "\n\n".join(c for c in (
        _ROLE,
        REPO_TEXT_IS_DATA,
        _VERDICT_CLAUSE,
        _CONFIDENCE_CLAUSE,
        _method(graph),
        _GRAPH_DUTY if graph else "",
        _FILE_TOOLS,
        _SCOPE_DUTY,
        _TRAIT_STAMP_DUTY if trait_stamps else "",
        EXCLUSION_RULES,
        _CVSS_DUTY,
        _OUTPUT_EXAMPLE,
    ) if c)


def _entry_point_lines(ctx: ContextPackage, limit: int = 25) -> str:
    """The repo's external entry points, which are scan-constant and so belong in the prefix."""
    eps = [f"  - {e.kind}: {e.function} @ {e.file}"
           f"{' [UNAUTH-REACHABLE]' if e.reachable_from_unauth else ''}"
           for e in ctx.entry_points]
    if not eps:
        return ""
    more = f"\n  ...(+{len(eps) - limit} more)" if len(eps) > limit else ""
    return ("KNOWN EXTERNAL ENTRY POINTS (from the architecture scan — verify before relying "
            "on one):\n" + "\n".join(eps[:limit]) + more)


def build_shared_context(ctx: ContextPackage) -> str:
    """The scan-constant half of the user turn, hoisted so every session pays for it once."""
    # Must stay AHEAD of the per-finding body: behind varying bytes it is re-billed every call.
    blocks = [_entry_point_lines(ctx)]
    if ctx.notes:
        blocks.append(f"ARCHITECTURE NOTES:\n{ctx.notes}")
    return "\n\n".join(b for b in blocks if b)


def _controls_for(file: str, ctx: ContextPackage) -> list[str]:
    """Design controls declared as protecting *file*, as prompt lines."""
    out = []
    for c in ctx.design_controls:
        if not c.covers(file):
            continue
        note = f" — {c.notes}" if c.notes else ""
        out.append(f"  - [{c.kind}] {c.name} protects this path{note}")
    return out


def _controls_block(files: list[str], ctx: ContextPackage) -> str:
    """The controls covering any file in this session, with the bypass duty attached."""
    lines: list[str] = []
    for file in files:
        for line in _controls_for(file, ctx):
            if line not in lines:
                lines.append(line)
    if not lines:
        return ""
    return (f"{_CONTROLS_HEADER}:\n" + "\n".join(lines)
            + "\nTo return TRUE_POSITIVE against one of these you must show how it is bypassed "
              "for that specific path. If a control fully mitigates a finding, refute it.")


def _attack_pattern_block(cwe: str | None, controls: list[str]) -> str:
    """The CAPEC pattern(s) MITRE relates to *cwe*, only where a declared control covers the file."""
    from vvaharness.orchestrator.store.capec import (
        MAX_ATTACK_PATTERNS,
        attack_patterns_for,
    )
    from vvaharness.rules.cwe import norm_cwe
    normalized = norm_cwe(cwe) if cwe and controls else None
    ranked = attack_patterns_for(normalized, limit=MAX_ATTACK_PATTERNS) if normalized else []
    patterns = [p for p in ranked if p["abstraction"] == ranked[0]["abstraction"]] if ranked else []
    if not patterns:
        return ""
    lines = [("Attack pattern MITRE relates to this CWE. Design controls are declared on this "
              f"path (listed under {_CONTROLS_HEADER}):")]
    for p in patterns:
        lines.append(f"  - {p['id']} {p['name']}")
        for pre in p["prerequisites"][:3]:
            lines.append(f"      precondition: {pre}")
    lines.append("A declared control that removes one of these preconditions may ground a "
                 "refutation: name the control and the precondition it removes. A precondition "
                 "alone, with no declared control removing it, never refutes the finding.")
    COUNTERS.bump("s6_capec_block_with_controls")
    return "\n".join(lines) + "\n"


def finding_category(f: Finding) -> str:
    """*f*'s site category: the one s4 stamped, else the one its CWE resolves to."""
    return f.category or category_for_cwe(f.cwe)


def _tool_calls(f: Finding, graph: bool) -> str:
    """The ready-to-make graph calls for this finding, chosen by its category."""
    if not graph:
        return ""
    calls = []
    if site_category(finding_category(f)).reach:
        calls.append(f'TraceReach(file={quoted(f.file)}, line={f.line_start})  — does an entry point '
                     'reach it?')
    calls.append(f'InspectCode(file={quoted(f.file)}, line={f.line_start})  — its callers '
                 'and how each of its dangerous calls is built')
    return "First calls for this finding, before any file read:\n" + "".join(
        f"  {c}\n" for c in calls)


def _finding_block(fid: str, f: Finding, graph: bool = False,
                   ctx: ContextPackage | None = None) -> str:
    """One finding's claim, as filed, with its id echoed back for the outcome key; it holds no prior-scan data, which would anchor the verdict."""
    from vvaharness.pipeline.stages.s4_deepdive import _redact_source
    # Field lines fire at line start, so prose left unfolded could forge a header or a field.
    pre = ("\n".join(f"  - {_one_line(p)}" for p in f.preconditions)
           or "  (none listed)")
    snippet = (f.code_snippet or "").strip()
    if snippet:
        # s5 backfills code_snippet from raw file text; unredacted it ships live secrets.
        snippet = _redact_source(snippet, f.file, stage="s6")
    snippet_block = (f"Snippet as reported by the scanner (verify it against the real file):\n"
                     f"{snippet}\n") if snippet else ""
    attack_block = _attack_pattern_block(f.cwe, _controls_for(f.file, ctx) if ctx is not None else [])
    category = site_category(finding_category(f))
    return (f"FINDING {fid}\n"
            f"  file: {f.file}\n"
            f"  lines: {f.line_start}-{f.line_end or f.line_start}\n"
            f"  cwe: {f.cwe or '(none given)'}\n"
            f"  category: {category.name} — {category.question}\n"
            f"  judge on: {category.verify}\n"
            f"  class: {f.vuln_class.value}\n"
            f"  title: {_one_line(f.title)}\n"
            f"  severity: {f.severity.value}\n"
            f"Claim:\n{_one_line(f.description) or '(none given)'}\n"
            f"Exploit scenario as filed:\n{_one_line(f.exploit_scenario) or '(not provided)'}\n"
            f"Preconditions:\n{pre}\n"
            f"{attack_block}"
            f"{snippet_block}{_tool_calls(f, graph)}")


#: "do not leave members empty" read as "spread evenly", so the clause asks for proportion
def _batch_duty(ids: list[str], files: list[str]) -> str:
    """The clause that keeps a shared session from giving its findings one collective verdict."""
    where = files[0] if len(files) == 1 else f"{len(files)} files"
    return (
        f"THIS SESSION CARRIES {len(ids)} FINDINGS, all in {where}: {', '.join(ids)}\n\n"
        "They are together because they sit in the same code. One reading serves all of them "
        "and the callers you trace for one are usually the callers for the next — that is the "
        "point of the grouping, and it is why you have them at once.\n\n"
        "It is not permission to give them one answer. Each finding gets its OWN entry in "
        "`outcomes`, echoing its own id, with its own verdict, its own confidence and its own "
        "reason. A finding you omit is recorded as unverified and dropped, so judge every one — "
        "including the ones you are refuting.\n\n"
        "A shared file is not shared evidence. The same handler routinely holds one real defect "
        "and one the scanner misread, and the control that refutes an injection claim at one "
        "line says nothing about a missing authorization check at another. Mixed verdicts are "
        "the normal result here. If you are about to return the same verdict for all of them, "
        "re-read your reasons and check that each one names evidence specific to that finding "
        "rather than to the file.\n\n"
        "Give each finding the work it actually needs, not an equal share of a fixed effort. "
        "Some of these are settled by one line of a file you have already read; another may "
        "need three callers traced before you can say anything. Both are correct outcomes."
    )


def _same_control_duty(shared: Sequence[list[str]]) -> str:
    """The question, asked after the verdicts, of which confirmed findings of one statement or route are one control."""
    if not shared:
        return ""
    groups = "; ".join(", ".join(ids) for ids in shared)
    scope = (f"These findings sit on one statement or route: {groups}." if len(shared) == 1 else
             f"These groups of findings each sit on one statement or route: {groups}. "
             "Answer for each group alone.")
    # Last in the prompt and bound to confirmed findings: verification is the session's first job
    return (
        "After the verdicts: one more question, only for findings you confirmed.\n"
        "Finish every verdict first. This question never changes a verdict.\n\n"
        f"{scope}\n"
        "Look at the ones you marked TRUE_POSITIVE. Are two or more of them one missing or broken "
        "control, reported more than once? They are only when one fix closes all of them. To "
        "check, name that one fix, then reason through each finding against it in the code you "
        "already read: a finding that the fix does not close stays out.\n"
        "- Yes: choose one of them. In each of the others, put the chosen finding's id in "
        "`same_control_as`. Leave the chosen one empty.\n"
        "- No, or not sure: leave `same_control_as` empty.\n"
        "A finding that is not TRUE_POSITIVE is never named and names nothing. A finding that "
        "needs its own fix stays out, even when the others belong together.\n\n"
        "One control:\n"
        "- Cookie set without HttpOnly (CWE-1004), without Secure (CWE-614) and without SameSite "
        "(CWE-1275) in one call: one fix sets the flags. Two of the three name the third.\n"
        "- Password hashed with a fast hash (CWE-916) and no salt (CWE-759) in one call: one fix "
        "is a password-hashing function. One names the other.\n"
        "Separate controls:\n"
        "- The same cookie call has a fourth finding: the client chose the session id (CWE-384). "
        "Setting the flags does not stop that. The fourth stays out; the three flag findings "
        "still link.\n"
        "- Upload route with no login check (CWE-306) that accepts any file type (CWE-434): a "
        "login check does not restrict the file. Neither names the other.\n"
        "- One route builds a SQL query from `name` (CWE-89) and writes `address` into the page "
        "unescaped (CWE-79): each needs its own fix. Neither names the other.")


def _source_section(code: str | None, n_files: int) -> str:
    """The session's file text, inlined once, or the instruction to read it."""
    if code is None:
        return ("No source is inlined. Read each cited file — the snippets above are the "
                "scanner's copy and may be stale or mis-located.")
    return (f"SOURCE CODE — all {n_files} file(s) these findings sit in, each inlined ONCE:\n"
            f"{code}\n\n"
            "This is the real current text of those files. The snippets above are the "
            "scanner's copy of it; where they disagree, this is right. Calling Read on a path "
            "shown here spends a turn on bytes you already hold, and the duplicate is re-sent "
            "on every later turn of this session.")


def build_verify_prompt(items: list[tuple[str, Finding]], ctx: ContextPackage,
                        code: str | None = None, *, graph: bool = False,
                        gate_rule: str = "") -> str:
    """The per-session user turn: the batch duty, one block per finding, the source, then the same-control question."""
    ids = [fid for fid, _ in items]
    files = list(dict.fromkeys(f.file for _, f in items))
    blocks = "\n\n".join(_finding_block(fid, f, graph, ctx) for fid, f in items)
    controls = _controls_block(files, ctx)
    places = by_place(items, entry_keys(getattr(ctx, "entry_points", None) or ()))
    shared = [[fid for fid, _ in group] for group in places.values() if len(group) > 1]
    parts = [_batch_duty(ids, files) if len(items) > 1 else "", blocks, controls,
             _source_section(code, len(files)), gate_rule,
             "Verify each finding, then report one outcome per finding id above.",
             _same_control_duty(shared)]
    return "\n\n---\n\n".join(p for p in parts if p)


def repair_prompt(raw: str, ids: list[str]) -> str:
    """The one bounded re-ask when a reply did not parse as VerificationOutcomes."""
    return (
        'REPAIR TASK: the previous reply was supposed to be a JSON object {"outcomes": [...]} '
        "holding one verdict (finding_id, verdict, confidence, reason) for EACH of these "
        f"findings, but it failed to parse. Return ONLY the corrected JSON object. The "
        f"`finding_id` values MUST be exactly these, one entry each: {ids}. Do NOT reconsider "
        "any verdict you already reached — restate it, preserving every reason, correction and "
        f"CVSS vector already present.\n\n--- ORIGINAL REPLY ---\n{raw}"
    )
