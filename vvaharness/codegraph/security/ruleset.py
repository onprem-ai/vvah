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

"""The shipped sink, source and entry-point rules: YAML under this package's own ``rules/``."""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cache
from importlib import resources

import tree_sitter_go
import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_typescript
import yaml
from tree_sitter import Language, Query

from vvaharness.rules.cwe import norm_cwe

KIND_SINK = "sink"
KIND_ENTRY = "entry"
KIND_SOURCE = "source"
TEXT = "text"
ENTRY_POINTS = frozenset(
    {"http-route", "do-handler", "urls.py", "cli", "task", "serverless", "rpc"},
)
NOUNS = frozenset({"query", "command", "URL", "path", "template", "expression", "response",
                   "HTML"})

_LOADERS: dict[str, Callable[[], object]] = {
    "python": tree_sitter_python.language,
    "javascript": tree_sitter_javascript.language,
    "typescript": tree_sitter_typescript.language_typescript,
    "tsx": tree_sitter_typescript.language_tsx,
    "java": tree_sitter_java.language,
    "go": tree_sitter_go.language,
}
_FAMILY_OF = {"typescript": "javascript", "tsx": "javascript"}
_RULE_KEYS = frozenset({
    "id", "kind", "family", "cwe", "entry_point", "query", "confirm", "unless", "file_requires",
    "path_requires", "when", "classify", "says", "skip_fixed", "require_built", "cite", "show",
    "grammars", "pattern", "repo_requires", "repo_lacks", "within", "call_requires",
    "scope_requires", "scope_lacks", "file_lacks", "skip_seed_data"})
_CONFIRM_KEYS = frozenset({"receiver", "receiver_assigned", "arg_assigned", "sql_text"})
_WHEN_KEYS = frozenset({"call", "arg", "symbol", "says"})


class RulesetError(ValueError):
    """A shipped rule file is malformed; raised at load so tests catch it, never at a read."""


@dataclass(frozen=True)
class Family:
    """One sink family as its ``family.yaml`` declares it: category, flow, CWEs and purpose."""

    name: str
    category: str
    flow: bool
    cwes: frozenset[str]
    description: str


_FAMILY_FILE = "family.yaml"
_FAMILY_KEYS = frozenset({"description", "category", "flow", "cwes"})
_NON_FAMILY_BUCKETS = frozenset({"entry", "source", "__pycache__"})


def _family(name: str, raw: str) -> Family:
    """One validated Family from its ``family.yaml`` text."""
    entry = yaml.safe_load(raw) or {}
    where = f"{name}/{_FAMILY_FILE}"
    if set(entry) != _FAMILY_KEYS:
        raise RulesetError(f"{where}: keys must be exactly {sorted(_FAMILY_KEYS)}")
    listed = [norm_cwe(c) for c in entry["cwes"] or ()]
    cwes = [c for c in listed if c is not None]
    if not cwes or len(cwes) < len(listed):
        raise RulesetError(f"{where}: cwes must be a non-empty list of valid CWE ids")
    if not isinstance(entry["flow"], bool) or not entry["category"] or not entry["description"]:
        raise RulesetError(f"{where}: flow must be a bool; category and description are required")
    return Family(name=name, category=str(entry["category"]), flow=entry["flow"],
                  cwes=frozenset(cwes), description=str(entry["description"]))


@cache
def load_families() -> dict[str, Family]:
    """Every sink family, read from its directory's ``family.yaml``; a CWE belongs to one only."""
    root = resources.files("vvaharness.codegraph.security.rules")
    out: dict[str, Family] = {}
    for bucket in sorted(root.iterdir(), key=lambda p: p.name):
        if not bucket.is_dir() or bucket.name in _NON_FAMILY_BUCKETS:
            continue
        spec = bucket / _FAMILY_FILE
        if not spec.is_file():
            raise RulesetError(f"rules/{bucket.name}/ has no {_FAMILY_FILE}")
        out[bucket.name] = _family(bucket.name, spec.read_text(encoding="utf-8"))
    owners: dict[str, str] = {}
    for family in out.values():
        for cwe in family.cwes:
            if owners.setdefault(cwe, family.name) != family.name:
                raise RulesetError(
                    f"{cwe} is declared by families {owners[cwe]!r} and {family.name!r}")
    return out


FAMILIES = frozenset(load_families())
DATAFLOW_FAMILIES = frozenset(n for n, f in load_families().items() if f.flow)
SITE_FAMILIES = FAMILIES - DATAFLOW_FAMILIES


@dataclass(frozen=True)
class When:
    """One conditional construction: the first condition that matches sets what the sink says."""

    says: str
    call: re.Pattern[str] | None = None
    arg: re.Pattern[str] | None = None
    symbol: re.Pattern[str] | None = None


@dataclass(frozen=True)
class Confirm:
    """Any one of these holding confirms a name match as a real sink; none set means always."""

    receiver: re.Pattern[str] | None = None
    receiver_assigned: re.Pattern[str] | None = None
    arg_assigned: re.Pattern[str] | None = None
    sql_text: bool = False

    @property
    def required(self) -> bool:
        """True when the rule asks for confirmation at all."""
        return bool(self.receiver or self.receiver_assigned or self.arg_assigned or self.sql_text)


@dataclass(frozen=True)
class Rule:
    """One sink or entry-point rule, already validated."""

    id: str
    kind: str
    language: str
    framework: str
    query: str
    cite: str
    family: str = ""
    cwe: str = ""
    entry_point: str = ""
    show: str = ""
    confirm: Confirm = field(default_factory=Confirm)
    unless: re.Pattern[str] | None = None
    file_requires: re.Pattern[str] | None = None
    path_requires: re.Pattern[str] | None = None
    when: tuple[When, ...] = ()
    classify: str = ""
    says: str = ""
    skip_fixed: bool = False
    require_built: bool = False
    grammars: frozenset[str] = frozenset()
    pattern: re.Pattern[str] | None = None
    repo_requires: re.Pattern[str] | None = None
    repo_lacks: re.Pattern[str] | None = None
    within: re.Pattern[str] | None = None
    call_requires: re.Pattern[str] | None = None
    scope_requires: re.Pattern[str] | None = None
    scope_lacks: re.Pattern[str] | None = None
    file_lacks: re.Pattern[str] | None = None
    skip_seed_data: bool = False


def _rx(raw: object, where: str, flags: int = 0) -> re.Pattern[str] | None:
    """A compiled optional regex, or a RulesetError naming the rule that carries a bad one."""
    if raw is None:
        return None
    try:
        return re.compile(str(raw), flags)
    except re.error as exc:
        raise RulesetError(f"{where}: bad regex {raw!r}: {exc}") from exc


def _check_keys(entry: dict, allowed: frozenset[str], where: str) -> None:
    """Rejects unknown keys, so a typo cannot silently disable a guard."""
    unknown = set(entry) - allowed
    if unknown:
        raise RulesetError(f"{where}: unknown keys {sorted(unknown)}")


def _check_values(entry: dict, where: str) -> None:
    """Rejects a rule whose kind, family, cwe, entry_point or noun is outside the vocabulary."""
    checks = (
        (entry.get("kind") in {KIND_SINK, KIND_ENTRY, KIND_SOURCE},
         "kind must be sink, entry or source"),
        (entry.get("kind") != KIND_SINK or entry.get("family") in FAMILIES, "unknown family"),
        (entry.get("kind") != KIND_SINK or norm_cwe(entry.get("cwe")) is not None,
         "a sink rule must carry a valid cwe"),
        (entry.get("kind") != KIND_ENTRY or entry.get("entry_point") in ENTRY_POINTS,
         "unknown entry_point"),
        (not entry.get("classify") or entry.get("classify") in NOUNS, "unknown classify noun"),
        (bool(entry.get("cite")) and bool(entry.get("id")), "id and cite are required"),
        (bool(entry.get("pattern")) != bool(entry.get("query")),
         "exactly one of query and pattern is required"),
    )
    failed = next((why for ok, why in checks if not ok), "")
    if failed:
        raise RulesetError(f"{where}: {failed}")


def _when(raw: object, where: str) -> tuple[When, ...]:
    """The rule's ordered conditional constructions."""
    out = []
    for item in raw if isinstance(raw, list) else []:
        _check_keys(item, _WHEN_KEYS, where)
        out.append(When(str(item["says"]), _rx(item.get("call"), where),
                        _rx(item.get("arg"), where), _rx(item.get("symbol"), where)))
    return tuple(out)


def _check_language(entry: dict, language: str, where: str) -> None:
    """A text rule needs a pattern and a path gate; a tree-sitter rule needs a query."""
    if language == TEXT and not (entry.get("pattern") and entry.get("path_requires")):
        raise RulesetError(f"{where}: a text rule needs pattern and path_requires")
    if language != TEXT and entry.get("pattern"):
        raise RulesetError(f"{where}: pattern is for text rules; use query")


def _rule(entry: dict, language: str, framework: str) -> Rule:
    """One validated Rule from its YAML mapping."""
    where = f"{language}/{framework}:{entry.get('id', '?')}"
    _check_keys(entry, _RULE_KEYS, where)
    _check_values(entry, where)
    _check_language(entry, language, where)
    confirm = entry.get("confirm") or {}
    _check_keys(confirm, _CONFIRM_KEYS, where)
    return Rule(
        id=str(entry["id"]), kind=entry["kind"], language=language, framework=framework,
        query=str(entry.get("query") or ""), cite=str(entry["cite"]),
        family=entry.get("family", ""),
        cwe=norm_cwe(entry.get("cwe")) or "",
        entry_point=entry.get("entry_point", ""), show=str(entry.get("show") or ""),
        confirm=Confirm(_rx(confirm.get("receiver"), where),
                        _rx(confirm.get("receiver_assigned"), where),
                        _rx(confirm.get("arg_assigned"), where), bool(confirm.get("sql_text"))),
        unless=_rx(entry.get("unless"), where),
        file_requires=_rx(entry.get("file_requires"), where),
        path_requires=_rx(entry.get("path_requires"), where), when=_when(entry.get("when"), where),
        classify=str(entry.get("classify") or ""), says=str(entry.get("says") or ""),
        skip_fixed=bool(entry.get("skip_fixed")), require_built=bool(entry.get("require_built")),
        grammars=frozenset(entry.get("grammars") or ()),
        pattern=_rx(entry.get("pattern"), where, re.MULTILINE),
        repo_requires=_rx(entry.get("repo_requires"), where),
        repo_lacks=_rx(entry.get("repo_lacks"), where), within=_rx(entry.get("within"), where),
        call_requires=_rx(entry.get("call_requires"), where),
        scope_requires=_rx(entry.get("scope_requires"), where),
        scope_lacks=_rx(entry.get("scope_lacks"), where),
        file_lacks=_rx(entry.get("file_lacks"), where),
        skip_seed_data=bool(entry.get("skip_seed_data")))


def _rule_files() -> list[tuple[str, str, str]]:
    """``(language, bucket, yaml)`` for every shipped rule file; bucket is "entry" or a family."""
    root = resources.files("vvaharness.codegraph.security.rules")
    out = []
    for bucket_dir in sorted(root.iterdir(), key=lambda p: p.name):
        if not bucket_dir.is_dir() or bucket_dir.name == "__pycache__":
            continue
        out += [(f.name.removesuffix(".yaml"), bucket_dir.name, f.read_text(encoding="utf-8"))
                for f in sorted(bucket_dir.iterdir(), key=lambda p: p.name)
                if f.name.endswith(".yaml") and f.name != _FAMILY_FILE]
    return out


def _check_bucket(entry: dict, bucket: str, where: str) -> None:
    """A rule's own kind/family must agree with the directory it was found in."""
    if bucket in ("entry", "source"):
        expected = KIND_ENTRY if bucket == "entry" else KIND_SOURCE
        if entry.get("kind") != expected:
            raise RulesetError(f"{where}: a {entry.get('kind')!r} rule lives under rules/{bucket}/")
    elif entry.get("kind") == KIND_SINK and entry.get("family") != bucket:
        raise RulesetError(
            f"{where}: family {entry.get('family')!r} does not match its directory {bucket!r}")


@cache
def load_rules() -> tuple[Rule, ...]:
    """Every shipped rule, validated once; duplicate ids are an error."""
    rules: list[Rule] = []
    for language, bucket, raw in _rule_files():
        document = yaml.safe_load(raw) or {}
        for entry in document.get("rules") or []:
            where = f"{bucket}/{language}:{entry.get('id', '?')}"
            _check_bucket(entry, bucket, where)
            rule = _rule(entry, language, bucket)
            if rule.kind == KIND_SINK and rule.cwe not in load_families()[rule.family].cwes:
                raise RulesetError(f"{where}: {rule.cwe} is not in {bucket}/{_FAMILY_FILE}")
            rules.append(rule)
    ids = [r.id for r in rules]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise RulesetError(f"duplicate rule ids: {duplicates}")
    return tuple(rules)


@cache
def cwe_family_index() -> dict[str, str]:
    """A Finding's own reported CWE -> which sink family's lines are reanchor candidates."""
    return {cwe: f.name for f in load_families().values() for cwe in f.cwes}


@cache
def text_rules() -> tuple[Rule, ...]:
    """The rules read as regular expressions over raw file text, for files no grammar parses."""
    return tuple(r for r in load_rules() if r.language == TEXT)


@cache
def gated_rules() -> tuple[Rule, ...]:
    """The rules that apply only when the whole repository does or does not contain a pattern."""
    return tuple(r for r in load_rules() if r.repo_requires or r.repo_lacks)


@cache
def language(name: str) -> Language:
    """The tree-sitter grammar for a graph language name (``tsx`` picked by file suffix)."""
    return Language(_LOADERS[name]())


def family_of(name: str) -> str:
    """The rule directory a grammar reads: TypeScript and TSX share the JavaScript rules."""
    return _FAMILY_OF.get(name, name)


@cache
def compiled(name: str) -> tuple[tuple[Rule, Query], ...]:
    """The rules for grammar *name*, each query compiled against it once."""
    grammar = language(name)
    out = []
    for rule in load_rules():
        if rule.language != family_of(name) or (rule.grammars and name not in rule.grammars):
            continue
        try:
            out.append((rule, Query(grammar, rule.query)))
        except Exception as exc:
            raise RulesetError(f"{rule.id}: query does not compile for {name}: {exc}") from exc
    return tuple(out)


def supported(name: str) -> bool:
    """True when the shipped rules cover graph language *name*."""
    return name in _LOADERS


__all__ = [
    "DATAFLOW_FAMILIES", "ENTRY_POINTS", "FAMILIES", "KIND_ENTRY", "KIND_SINK", "KIND_SOURCE",
    "NOUNS", "SITE_FAMILIES", "TEXT", "Confirm", "Family", "Rule", "RulesetError", "When",
    "compiled", "cwe_family_index", "family_of", "gated_rules", "language", "load_families",
    "load_rules", "supported", "text_rules",
]
