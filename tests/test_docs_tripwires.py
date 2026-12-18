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

"""Documentation tripwires.

Docs cannot derive from code the way the doctor message derives from
``DEEPAGENTS_ROLES`` (``environment.py`` builds its role list from the
frozenset, so it can never drift; a Markdown file can). Each test here pins a
claim that *did* go stale — nine doc sites plus the ``agentdoc.py`` generator
shipped "``verify``/``deepdive`` reject ``via: deepagents``" long after both
roles were admitted — or that was found to be false (the README coverage
"guarantee", the "every marker on every route"
cache kill-switch claim). Greps are the substitute for derivation: crude, but
they fail the moment the retracted wording returns.
"""
from __future__ import annotations

import re
import tomllib
from pathlib import Path

import yaml

from vvaharness.agentdoc import AGENT_DOC
from vvaharness.backends.llm.registry import DEEPAGENTS_ROLES
from vvaharness.orchestrator.content_id import (
    GRAPH_FAILED_COUNTER,
    NO_FUNCTION_COUNTER,
    NO_LINE_COUNTER,
)
from vvaharness.pipeline.stages.s9.typed_sarif import (
    CONTENT_FINGERPRINT_KEY,
    FINGERPRINT_KEY,
)

_REPO = Path(__file__).resolve().parents[1]
_DOC_FILES = sorted((_REPO / "docs").glob("*.md")) + [
    _REPO / "README.md",
    _REPO / "SECURITY.md",
]
_DIAGNOSTICS_RENDERER = _REPO / "vvaharness/models/scan/_sections_pipeline.py"
_ENV_TEMPLATES = (_REPO / ".env.example", _REPO / ".env.exploit.example")
_PROFILES = sorted((_REPO / "vvaharness/config/profiles").glob("*.yaml"))
_ISSUE_TEMPLATES = sorted((_REPO / ".github/ISSUE_TEMPLATE").glob("*.yml"))

# Words that, next to "deepagents" and a role name, assert the role cannot
# take the route. "no `deepagents`" was the models.md matrix spelling.
_REJECTION_RX = re.compile(
    r"reject|fatal at preflight|immediate exit|no `deepagents`", re.I
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_doc_files_exist():
    # If the layout moves, the greps below would vacuously pass — fail loudly
    # instead of silently checking nothing.
    assert len(_DOC_FILES) > 5, _DOC_FILES


def test_docs_do_not_advertise_unsupported_memory_profiling():
    affected = {_REPO / "docs/USER_GUIDE.md"}
    assert affected <= set(_DOC_FILES)
    for path in _DOC_FILES:
        text = _read(path)
        assert "VVAHARNESS_DEBUG_MEM" not in text, path
        assert "rules/_translate.py" not in text, path

    user_guide = _read(_REPO / "docs/USER_GUIDE.md")
    assert "| `VVAHARNESS_DEBUG` |" in user_guide
    assert "| `VVAHARNESS_DEBUG_LOG` |" in user_guide


def test_agent_doc_never_names_an_admitted_role_as_excluded():
    """The generator instance of the stale role-gate claim.

    ``setup --install-agents`` writes AGENT_DOC into every operator repo and
    never overwrites, so a stale exclusion here outlives the fix in-tree.
    """
    for role in sorted(DEEPAGENTS_ROLES):
        assert not re.search(rf"other than[^.\n]*`{role}`", AGENT_DOC), (
            f"AGENT_DOC excludes `{role}`, which is in DEEPAGENTS_ROLES"
        )
        assert f"rejected on `{role}`" not in AGENT_DOC, role


def test_profile_comparison_and_sdk_workflows_are_discoverable():
    user_guide = _read(_REPO / "docs/USER_GUIDE.md")
    assert "## 5. Configuration" in user_guide
    assert "### Shipped profiles and switching routes" in user_guide
    for profile in ("default", "semgrep"):
        assert f"`{profile}`" in user_guide
    for path in (_REPO / "README.md", _REPO / "CHANGELOG.md"):
        text = _read(path)
        assert "Semgrep" in text
        assert "inject_findings" in text
    assert "docs/sdk.md" in _read(_REPO / "README.md")


def test_user_guide_matches_scan_and_result_contracts():
    text = _read(_REPO / "docs/USER_GUIDE.md")
    assert "For scans that proceed past the EV readiness gate, S0 runs" in text
    assert "There is no supported\n`step0.enabled` switch" in text
    assert "Three ready profiles" in text
    assert "`semgrep.yaml`" in text
    assert "one session processes up to 4 units" in text
    assert "`sandbox.yaml`" in text
    assert "`findings.json` | Typed `FinalReport`" in text
    assert "A `DEGRADED` marker" in text
    assert "come from `.env` only" not in text
    assert "pipefail` preserves follows" not in text


def test_sdk_docs_describe_implemented_validation():
    text = _read(_REPO / "docs/sdk.md")
    assert "always raises `NotImplementedError`" not in text
    assert "sdk.validate(finding, remediation, *, repo, config=None)" in text
    assert "temporary workspace" in text
    assert "parent directory" in text
    assert "findings_from_semgrep(report, repo=repo)" in text
    assert "It does not seed" in text


def test_output_contract_lists_the_binary_drop_reasons():
    text = _read(_REPO / "docs/architecture.md")
    discovery = text.split('"Dropped", not "refuted":', 1)[1].split("alike.", 1)[0]
    assert "FALSE_POSITIVE, UNCONFIRMED, VERIFY_ERROR and GUARDRAIL_BLOCKED" in discovery
    assert "INCONCLUSIVE" not in discovery


def test_docs_never_claim_an_admitted_role_rejects_deepagents():
    """No doc line may pair an admitted role with a deepagents rejection."""
    offenders: list[str] = []
    for path in _DOC_FILES:
        for lineno, line in enumerate(_read(path).splitlines(), 1):
            if "deepagents" not in line.lower():
                continue
            if not _REJECTION_RX.search(line):
                continue
            named = [r for r in sorted(DEEPAGENTS_ROLES) if f"`{r}`" in line]
            if named:
                offenders.append(
                    f"{path.relative_to(_REPO)}:{lineno} names {named}: "
                    f"{line.strip()[:120]}"
                )
    assert not offenders, "\n".join(offenders)


def test_docs_never_reclaim_the_coverage_guarantee():
    """The retracted README claim: the catch-all backstop has a deliberate
    skip list (``_CATCHALL_SKIP_*`` in ``s3_decompose.py``), so 'no in-scope
    file reaches zero reviewers' is refutable from this repo's own source."""
    for path in _DOC_FILES:
        assert "no in-scope file reaches zero reviewers" not in _read(path), (
            f"{path} re-asserts the retracted coverage guarantee"
        )
    # The docs sweep alone missed the worst instance: the phrase also lived in
    # the report *renderer*, so every scan kept printing the guarantee at an
    # operator months after the prose retracted it. Pin the renderer too, not
    # only the prose that describes it.
    assert "guaranteed coverage" not in _read(_DIAGNOSTICS_RENDERER), (
        "the Pipeline Diagnostics label re-asserts the retracted guarantee"
    )


def test_docs_and_renderer_never_relabel_the_dead_fallback_counter():
    """`s3_fallback_chunks_dropped` only ever counted fallback chunks the
    step3 cap refused; the docs row and the renderer line said the opposite
    ('already covered by a real threat'). Producer and cap are gone."""
    for path in [*_DOC_FILES, _DIAGNOSTICS_RENDERER]:
        assert "already covered by a real threat" not in _read(path), (
            f"{path.relative_to(_REPO)} relabels the dead fallback counter"
        )


# The files that translate outcomes into process exit codes. Deliberately a
# short, named list rather than a package-wide sweep: in these files every bare
# `return <int>` *is* an exit code, so the AST scan below stays honest. A
# count-returning helper added to one of them would false-positive — keep such
# helpers elsewhere, or extend the docs table. cli/_dotenv.py and cli/_paths.py
# are excluded because they return no codes at all.
_EXIT_CODE_SOURCES = (
    "vvaharness/cli/__init__.py",
    "vvaharness/cli/_commands.py",
    "vvaharness/cli/_setup.py",
    "vvaharness/orchestrator/entry.py",
    "vvaharness/orchestrator/batch.py",
)


def _returned_exit_codes() -> set[int]:
    import ast

    codes: set[int] = set()
    for rel in _EXIT_CODE_SOURCES:
        for node in ast.walk(ast.parse(_read(_REPO / rel))):
            if (
                isinstance(node, ast.Return)
                and isinstance(node.value, ast.Constant)
                and type(node.value.value) is int  # excludes bool
            ):
                codes.add(node.value.value)
    return codes


def test_docs_publish_every_exit_code_the_cli_returns():
    """Every exit code the CLI actually returns has a row in the
    docs/architecture.md contract table.

    Direction matters and is one-way by design: code → docs. The docs may
    legitimately publish a code *before* the commit that returns it lands
    (the table documented ``3`` ahead of the code), so the reverse
    assertion (docs → code) must never be added here.
    """
    table_codes = {
        int(m)
        for m in re.findall(
            r"^\| `(\d+)` \|", _read(_REPO / "docs/architecture.md"), re.M
        )
    }
    from vvaharness.orchestrator.case_rollup import EXIT_NOT_REMEDIATED

    returned = _returned_exit_codes()
    # The AST scan cannot see a code that reaches the process through a variable
    # (entry.py returns outcome.exit_code), so the one code that travels that way is
    # pinned by its constant instead of by a literal search.
    returned.add(EXIT_NOT_REMEDIATED)
    # If either side comes back empty the assertion below would vacuously
    # pass — fail loudly instead of silently checking nothing.
    assert 130 in returned and 2 in returned, returned
    assert 0 in table_codes and 130 in table_codes, table_codes
    missing = returned - table_codes
    assert not missing, (
        f"the CLI returns exit codes with no row in docs/architecture.md's "
        f"Exit codes table: {sorted(missing)}"
    )


def test_docs_never_reclaim_the_universal_cache_kill_switch():
    """The retracted cache claim: ``cache_markers: off`` does not gate the
    deepagents route's middleware markers, so 'every marker on every route'
    was false. Docs must scope the switch to the cli/sdk/openai routes."""
    for path in _DOC_FILES:
        assert "every marker on every route" not in _read(path), (
            f"{path} re-asserts the universal cache kill-switch claim"
        )


def test_ev_safety_markers_present_in_front_door_docs():
    """EV front-door safety content regressed once with
    no test failing. Pin the markers — not exact prose — so the retracted content
    cannot silently vanish again. The README links to these docs instead of
    carrying its own EV section. Presence only — enforcement behaviour is covered
    by the exploit-verification safety tests, not here."""
    security = _read(_REPO / "SECURITY.md").lower()
    assert "exploit verification" in security and "loopback" in security

    sec_doc = _read(_REPO / "docs" / "security.md").lower()
    assert "exploit verification" in sec_doc and "loopback" in sec_doc


def test_cli_mcp_evidence_gate_doc_row_names_the_real_counter():
    """docs/architecture.md's row for the `via: cli` MCP-bridge evidence-gate
    counter must name the literal constant `cli_mcp.py` actually bumps — a
    typo'd or renamed counter here would leave an operator grepping a report
    for a key that no signal ever writes."""
    from vvaharness.backends.llm.cli_mcp import (
        EVIDENCE_UNENFORCED_COUNTER as CLI_MCP_COUNTER,
    )

    doc = _read(_REPO / "docs/architecture.md")
    assert f"`{CLI_MCP_COUNTER}`" in doc, (
        f"docs/architecture.md never names the real counter `{CLI_MCP_COUNTER}`"
    )


def test_architecture_doc_names_the_s6_confidence_counters():
    """The two S6 confidence-telemetry counters must be findable in the
    Pipeline Diagnostics table by the exact names the stage bumps."""
    doc = _read(_REPO / "docs/architecture.md")
    assert "`s6_confidence_clamped`" in doc
    assert "`s6_confidence_uniform`" in doc


def test_e003_accepted_and_used_wording_only_labels_the_non_raising_branch():
    """VVAH-E003's console WARN says a degenerate reply was "accepted and
    used" only on the branch that returns the reply to its caller unraised.
    The terminal branch — the one that actually raises DegenerateResponseError
    and drops the call — must never carry the same claim, or a reader of the
    raised error could believe a rejected reply was still used."""
    from vvaharness.util.events import Event

    # The wording lives in the catalogue now; the source carries the member name.
    assert "accepted and used" in Event.RESPONSE_DEGENERATE_ACCEPTED.value
    src = _read(_REPO / "vvaharness/util/response_quality.py")
    before_raise, sep, after_raise = src.partition("raise DegenerateResponseError")
    assert sep, "response_quality.py no longer raises DegenerateResponseError"
    assert "RESPONSE_DEGENERATE_ACCEPTED" in before_raise
    assert "RESPONSE_DEGENERATE_ACCEPTED" not in after_raise


def test_docs_do_not_cite_the_deleted_store_module_or_taint_classes():
    assert not (_REPO / "vvaharness/orchestrator/store.py").exists()
    assert (_REPO / "vvaharness/orchestrator/store/findings.py").is_file()
    store_py = re.compile(r"(?<![\w/])store\.py|store\._split_qnode")
    for path in _DOC_FILES:
        text = _read(path)
        assert not store_py.search(text), (
            f"{path} cites orchestrator/store.py, now the store/ package"
        )
        for para in text.split("\n\n"):
            if "TaintEvidencePath" in para or "TaintSymbolRef" in para:
                assert "deleted" in para, (
                    f"{path} describes deleted taint classes as live: {para!r}"
                )


def test_structured_retry_and_reask_doc_rows_name_the_real_counters():
    """docs/architecture.md's Pipeline Diagnostics rows for the re-dispatch and re-ask lines must
    name the literal counters the seams bump, for the same reason as the evidence-gate row."""
    doc = _read(_REPO / "docs/architecture.md")
    for name in ("s4_structured_retry_attempted", "s4_truncated_retry_attempted",
                 "ev_classify_truncated_retry_attempted", "s2_empty_retry_attempted",
                 "llm_structured_retry_truncated", "s4_outcome_repaired_attempt",
                 "llm_structured_prose_reask", "llm_structured_submit_rejected"):
        assert f"`{name}`" in doc, f"docs/architecture.md never names the real counter `{name}`"


def test_docs_never_list_the_removed_precision_property_as_pending():
    """ScanMetrics.verification_precision_pct was removed; no doc may still schedule it."""
    from vvaharness.models.scan.metrics import ScanMetrics

    assert not hasattr(ScanMetrics(), "verification_precision_pct")
    for path in _DOC_FILES:
        for lineno, line in enumerate(_read(path).splitlines(), 1):
            if "verification_precision_pct" in line:
                assert "done" in line.lower(), (
                    f"{path.relative_to(_REPO)}:{lineno} still schedules the removed property: "
                    f"{line.strip()[:120]}"
                )


def test_env_template_states_the_shipped_ingest_verify_default():
    """The template's upload-TLS line states the default every shipped profile resolves."""
    pattern = re.compile(r"ingest_verify: \$\{VVAHARNESS_INGEST_VERIFY:-(\w+)\}")
    defaults = {m.group(1) for path in _PROFILES for m in pattern.finditer(_read(path))}
    assert len(defaults) == 1, defaults
    text = _read(_ENV_TEMPLATES[0])
    lines = [ln for ln in text.splitlines() if re.match(r"#?\s*VVAHARNESS_INGEST_VERIFY=", ln)]
    assert len(lines) == 1, lines
    assert f"(default {defaults.pop()})" in lines[0], lines[0]
    named = set(re.findall(r"[\w.-]+\.yaml\b", text))
    assert named <= {path.name for path in _PROFILES}, sorted(named)


def test_issue_templates_offer_only_shipped_profiles():
    """A bug report cannot name a profile the package does not ship."""
    offered: set[str] = set()
    for path in _ISSUE_TEMPLATES:
        for item in yaml.safe_load(_read(path)).get("body", []):
            if item.get("type") == "dropdown":
                offered |= {o for o in item["attributes"]["options"] if o.endswith(".yaml")}
    shipped = {path.name for path in _PROFILES}
    assert offered and offered <= shipped, sorted(offered - shipped)


def _heading_slugs(path: Path) -> set[str]:
    text = _read(path)
    slugs = {re.sub(r"[^a-z0-9 _-]", "", re.sub(r"<[^>]+>", "", m.group(1)).lower()).replace(" ", "-")
             for m in re.finditer(r"^#{1,6}\s+(.+?)\s*$", text, re.MULTILINE)}
    return slugs | set(re.findall(r'<a id="([^"]+)"', text))


def test_env_templates_link_only_existing_docs():
    """A template's `docs/<file>.md#anchor` pointer names a file, and a heading, that exist."""
    missing: list[str] = []
    for template in _ENV_TEMPLATES:
        for name, anchor in re.findall(r"docs/([\w.-]+\.md)(?:#([\w-]+))?", _read(template)):
            doc = _REPO / "docs" / name
            if not doc.is_file() or (anchor and anchor not in _heading_slugs(doc)):
                missing.append(f"{template.name}: docs/{name}" + (f"#{anchor}" if anchor else ""))
    assert not missing, missing


_LINKED_DOCS = sorted((_REPO / "docs").rglob("*.md")) + [
    _REPO / name for name in ("README.md", "AGENTS.md", "SECURITY.md", "scripts/README.md",
                              "vvaharness/sdk/README.md")]


def test_every_relative_doc_link_resolves():
    """A moved doc or a renamed heading breaks each relative link to it; nothing else notices."""
    broken: list[str] = []
    for path in _LINKED_DOCS:
        text = re.sub(r"^```.*?^```", "", _read(path), flags=re.DOTALL | re.MULTILINE)
        for target in re.findall(r"\]\(([^)\s]+)\)", text):
            if re.match(r"[a-z]+:", target):
                continue
            rel, _, anchor = target.partition("#")
            doc = path.parent / rel if rel else path
            if not doc.exists() or (anchor and doc.suffix == ".md" and anchor not in _heading_slugs(doc)):
                broken.append(f"{path.relative_to(_REPO)} -> {target}")
    assert not broken, broken


def test_release_docs_name_the_project_version():
    """The README badge, the architecture overview and the newest CHANGELOG
    entry all name the version in ``pyproject.toml``. README.md is also the
    package long description, so a stale badge ships in the package metadata."""
    version = tomllib.loads(_read(_REPO / "pyproject.toml"))["project"]["version"]
    readme = _read(_REPO / "README.md")
    badge = re.search(r"badge/version-([^-]+)-", readme)
    assert badge is not None, "README.md has no version badge"
    assert badge.group(1) == version, f"README badge reads {badge.group(1)}, project is {version}"
    overview = re.search(r"how vvaharness (\S+) turns", _read(_REPO / "docs/architecture.md"))
    assert overview is not None, "docs/architecture.md no longer names its version"
    assert overview.group(1) == version, (
        f"docs/architecture.md reads {overview.group(1)}, project is {version}"
    )
    newest = re.search(r"^## \[([^\]]+)\]", _read(_REPO / "CHANGELOG.md"), re.MULTILINE)
    assert newest is not None, "CHANGELOG.md has no release entry"
    assert newest.group(1) == version, (
        f"CHANGELOG.md's newest entry is {newest.group(1)}, project is {version}"
    )


def test_user_guide_names_the_published_finding_ids_and_the_no_graph_counter():
    """A tracker reads a finding's ids by the exact keys S9 publishes, and a scan without a
    code graph counts its findings in one counter, those of a failed query in a second; the
    user guide must name all four."""
    text = _read(_REPO / "docs/USER_GUIDE.md")
    for name in (FINGERPRINT_KEY, CONTENT_FINGERPRINT_KEY, NO_FUNCTION_COUNTER, GRAPH_FAILED_COUNTER,
                 NO_LINE_COUNTER):
        assert f"`{name}`" in text, name
