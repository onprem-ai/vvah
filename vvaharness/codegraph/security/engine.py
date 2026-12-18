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

"""Runs the shipped rules over one file's tree: confirmed sinks and framework entry points."""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from tree_sitter import Node, Parser, QueryCursor

from vvaharness.codegraph.security import ruleset, shapes
from vvaharness.codegraph.security.ruleset import Confirm, Rule, When
from vvaharness.codegraph.security.shapes import Grammar

MAX_CALLED_NAMES = 40
_HTTP_VERBS = frozenset({"get", "post", "put", "delete", "patch", "head", "options", "all", "any"})
_BUILT = {shapes.SHAPE_CONCAT: "{noun} built by concatenation",
          shapes.SHAPE_FORMAT: "{noun} built by string formatting",
          shapes.SHAPE_JOIN: "{noun} joined from parts"}
_COMMENT_DELIMITERS = (("/*", "*/"), ("<!--", "-->"))
_LINE_COMMENT = re.compile(r"^[ \t]*(#|//).*$", re.M)
_NAMED = frozenset({"identifier", "property_identifier", "field_identifier", "attribute",
                    "member_expression", "selector_expression", "field_access"})


@dataclass(frozen=True)
class RawSink:
    """One confirmed sink at a 1-based line."""

    path: str
    line1: int
    callee: str
    family: str
    construction: str
    rule_id: str
    cwe: str = ""


@dataclass(frozen=True)
class RawEntryPoint:
    """One framework entry point: a function span, or a name the framework dispatches to."""

    path: str
    line1: int
    end1: int
    kind: str
    label: str
    rule_id: str
    name: str = ""
    called: tuple[str, ...] = ()


@dataclass(frozen=True)
class RawSource:
    """One confirmed taint source at a 1-based line: a user-controlled expression, not a call."""

    path: str
    line1: int
    name: str
    rule_id: str


def grammar_name(language: str, path: str) -> str:
    """The grammar to parse *path* with: TSX files need the TSX grammar, not plain TypeScript."""
    return "tsx" if language == "typescript" and path.endswith(".tsx") else language


def _first(captures: dict[str, list[Node]], name: str) -> Node | None:
    nodes = captures.get(name) or []
    return nodes[0] if nodes else None


def _root(node: Node) -> Node:
    """The file's root node, where a receiver's origin such as ``require(...)`` usually sits."""
    while node.parent is not None:
        node = node.parent
    return node


def _confirmed(confirm: Confirm, call: Node, arg: Node | None, recv: Node | None,
               grammar: Grammar) -> bool:
    """Whether the call site supports the name match: receiver, receiver origin or SQL text."""
    if not confirm.required:
        return True
    receiver = shapes.text(recv)
    scope = shapes.text(_root(call))
    origin = confirm.receiver_assigned
    assigned = bool(origin and receiver and re.search(
        rf"\b{re.escape(receiver)}\s*(?::=|=)\s*[^\n;]*?(?:{origin.pattern})", scope))
    by_receiver = bool(confirm.receiver and receiver and confirm.receiver.search(receiver))
    return (by_receiver or assigned or _arg_assigned(confirm.arg_assigned, call, arg, grammar)
            or (confirm.sql_text and shapes.is_sql_text(arg, grammar)))


_ASSIGN_HOPS = 3
_NAME = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*")


def _right_sides(name: str, scope: str) -> list[tuple[int, int]]:
    """Spans of what *scope* assigns to *name*, plainly or by destructuring ``{...}``/``[...]``."""
    word = rf"(?<![\w$.]){re.escape(name)}\b"
    plain = rf"{word}\s*(?::=|=)(?!=)([^\n;]*)"
    destructured = rf"[{{\[][^{{}}\[\]=;\n]*{word}[^{{}}\[\]=;\n]*[}}\]]\s*=(?!=)([^\n;]*)"
    return [m.span(1) for rx in (plain, destructured) for m in re.finditer(rx, scope)]


def _arg_assigned(origin: re.Pattern[str] | None, call: Node, arg: Node | None,
                  grammar: Grammar) -> bool:
    """True when a name *arg* holds whole is assigned from *origin* in its function (<= 3 hops)."""
    if origin is None or arg is None:
        return False
    scope = shapes.text(shapes.enclosing_scope(call, grammar))
    names, seen = _bare_names(arg), set()
    for _ in range(_ASSIGN_HOPS):
        spans = [span for name in names - seen for span in _right_sides(name, scope)]
        seen |= names
        if any((hit := origin.search(scope, start)) and hit.start() < end for start, end in spans):
            return True
        names = {n for start, end in spans for n in _NAME.findall(scope[start:end])} - seen
        if not names:
            return False
    return False


def _bare_names(arg: Node) -> set[str]:
    """*arg* itself when it is a name, else the names it holds whole as a collection value."""
    if arg.type == "identifier":
        return {shapes.text(arg)}
    values = [c.child_by_field_name("value") if c.type == "pair" else c for c in arg.named_children]
    return {shapes.text(v) for v in values
            if v is not None and v.type in ("identifier", "shorthand_property_identifier")}


def _holds(when: When, call: Node, arg: Node | None, grammar: Grammar) -> bool:
    """True when every condition this ``when`` sets matches."""
    checks = ((when.call, lambda: shapes.text(call)), (when.arg, lambda: shapes.text(arg)),
              (when.symbol, lambda: shapes.text(shapes.enclosing_scope(call, grammar))))
    return all(rx.search(read()) for rx, read in checks if rx is not None)


def describe(noun: str, arg: Node | None, grammar: Grammar) -> tuple[str, str]:
    """``(shape, label)`` for how a *noun* argument is built; "" label when the tree cannot say."""
    found = shapes.shape(arg, grammar)
    if found in _BUILT:
        return found, _BUILT[found].format(noun=noun)
    literal = found == shapes.SHAPE_LITERAL
    return found, _literal_label(noun, arg, grammar) if literal else ""


def _literal_label(noun: str, arg: Node | None, grammar: Grammar) -> str:
    """A literal SQL argument is bound, fixed, or unclear; any other literal is a fixed value."""
    if noun != "query":
        return f"fixed {noun}, no input"
    more = shapes.has_more_args(arg)
    if more and shapes.has_placeholder(arg, grammar):
        return "uses parameter binding for values"
    return "" if more else "fixed query, no input"


def _construction(rule: Rule, call: Node, arg: Node | None, grammar: Grammar) -> tuple[str, str]:
    """The first matching ``when``, else the classifier, else the rule's fixed ``says``."""
    said = next((w.says for w in rule.when if _holds(w, call, arg, grammar)), None)
    if said is not None:
        return "", said
    found, label = describe(rule.classify, arg, grammar) if rule.classify else ("", "")
    return found, label or rule.says


def _kept(rule: Rule, found: str) -> bool:
    """Drops fixed literals where the rule says they are noise, and unbuilt ones where it must."""
    if rule.skip_fixed and found == shapes.SHAPE_LITERAL:
        return False
    return not rule.require_built or found in _BUILT


def _uncommented(node: Node) -> str:
    """*node*'s source text with every comment inside it cut out."""
    raw = node.text or b""
    cuts: list[tuple[int, int]] = []
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type == "comment":
            cuts.append((current.start_byte - node.start_byte, current.end_byte - node.start_byte))
        else:
            stack.extend(current.children)
    kept, at = [], 0
    for start, end in sorted(cuts):
        kept.append(raw[at:start])
        at = max(at, end)
    kept.append(raw[at:])
    return b"".join(kept).decode("utf-8", "replace")


def _inside(rule: Rule, call: Node) -> bool:
    """True when the rule sets no ``within`` or some ancestor of *call* has a matching node type."""
    if rule.within is None:
        return True
    node = call.parent
    while node is not None and not rule.within.fullmatch(node.type):
        node = node.parent
    return node is not None


def _said_ok(rule: Rule, said: str) -> bool:
    """Whether the matched text passes ``unless`` and ``call_requires``."""
    return not ((rule.unless and rule.unless.search(said))
                or (rule.call_requires and not rule.call_requires.search(said)))


def _admitted(rule: Rule, call: Node, arg: Node | None, recv: Node | None, grammar: Grammar
              ) -> bool:
    """Whether ``unless``, ``call_requires``, scope gates, ``within`` and confirmation admit it."""
    scope = shapes.text(shapes.enclosing_scope(call, grammar)) if (
        rule.scope_requires or rule.scope_lacks) else ""
    scoped = ((not rule.scope_requires or bool(rule.scope_requires.search(scope)))
              and not (rule.scope_lacks and rule.scope_lacks.search(scope)))
    return (_said_ok(rule, _uncommented(call)) and scoped and _inside(rule, call)
            and _confirmed(rule.confirm, call, arg, recv, grammar))


def _sink(rule: Rule, captures: dict[str, list[Node]], grammar: Grammar, path: str
          ) -> RawSink | None:
    """One confirmed sink from a query match, or None when a guard rejects it."""
    call, arg = _first(captures, "call"), _first(captures, "arg")
    if call is None or not _admitted(rule, call, arg, _first(captures, "recv"), grammar):
        return None
    found, label = _construction(rule, call, arg, grammar)
    if not _kept(rule, found):
        return None
    return RawSink(path, call.start_point.row + 1, rule.show or shapes.callee(call), rule.family,
                   label, rule.id, rule.cwe)


def _called_names(node: Node, grammar: Grammar) -> tuple[str, ...]:
    """Bare names called inside *node*, which seed reach from an anonymous handler."""
    names: list[str] = []
    stack = [node]
    while stack and len(names) < MAX_CALLED_NAMES:
        current = stack.pop()
        if current.type == grammar.call:
            names.append(shapes.callee(current).split(".")[-1])
        stack.extend(current.named_children)
    return tuple(dict.fromkeys(n for n in names if n))


def _verb(raw: str) -> str:
    """``GET`` from ``get``, ``GetMapping`` or ``doGet``; "" when *raw* names no HTTP method."""
    verb = raw.lower().removesuffix("mapping")
    verb = verb.removeprefix("do") if verb.startswith("do") and verb[2:] in _HTTP_VERBS else verb
    return verb.upper() if verb in _HTTP_VERBS else ""


def _label(rule: Rule, captures: dict[str, list[Node]], handler_name: str, path: str) -> str:
    """The rule's ``show`` template, else ``GET /login``, else the entry point kind and handler."""
    raw_verb = shapes.text(_first(captures, "verb"))
    route = shapes.text(_first(captures, "route")).strip("'\"`")
    if rule.show:
        return rule.show.format(name=handler_name, route=route, verb=raw_verb, path=path)
    verb = _verb(raw_verb) or ("route" if route else "")
    return " ".join(p for p in (verb, route) if p) or f"{rule.entry_point} {handler_name}".strip()


def _entry_point(rule: Rule, captures: dict[str, list[Node]], grammar: Grammar, path: str
                 ) -> RawEntryPoint | None:
    """One entry point from a query match: by name when the handler is a reference, else a span."""
    handler = _first(captures, "handler")
    if handler is None:
        return None
    if handler.type in _NAMED:
        name = re.sub(r"\.as_view\(\)$", "", shapes.text(handler)).split(".")[-1]
        return RawEntryPoint(path, handler.start_point.row + 1, handler.end_point.row + 1,
                             rule.entry_point, _label(rule, captures, name, path), rule.id,
                             name=name)
    named = shapes.text(handler.child_by_field_name("name"))
    return RawEntryPoint(path, handler.start_point.row + 1, handler.end_point.row + 1,
                         rule.entry_point, _label(rule, captures, named or path, path), rule.id,
                         called=_called_names(handler, grammar))


def _source(rule: Rule, captures: dict[str, list[Node]], path: str) -> RawSource | None:
    """One confirmed source from a query match: just a location, no construction to classify."""
    site = _first(captures, "source")
    return RawSource(path, site.start_point.row + 1, shapes.text(site), rule.id) if site else None


_SEED_DATA_PATH = re.compile(
    r"(?i)(^|/)(seeds?|seeders?|seeding|fixtures?|factories|mocks?|demo[_-]?data|sample[_-]?data|"
    r"migrations?)/|(^|/)(seeds?|seeder|seed[_-]?data|seed[_-]?db|populate([_-]?db)?|fixtures?|"
    r"factories)\.(py|[cm]?[jt]s)$|(^|/)management/commands/(seed|populate|load|generate|demo)"
    r"[^/]*\.py$")


def _applies(rule: Rule, path: str, source: str) -> bool:
    """The rule's file-path and file-content gates."""
    return not ((rule.path_requires and not rule.path_requires.search(path))
                or (rule.skip_seed_data and _SEED_DATA_PATH.search(path))
                or (rule.file_requires and not rule.file_requires.search(source))
                or (rule.file_lacks and rule.file_lacks.search(source)))


def _without_block_comments(text: str) -> str:
    """*text* without its terminated block comments, one left-to-right pass per comment syntax."""
    for opener, closer in _COMMENT_DELIMITERS:
        kept, i = [], 0
        while (start := text.find(opener, i)) >= 0:
            end = text.find(closer, start + len(opener))
            if end < 0:
                break
            kept.append(text[i:start])
            i = end + len(closer)
        text = "".join(kept) + text[i:]
    return text


def repo_disabled(texts: Iterable[str]) -> frozenset[str]:
    """Ids of repository-gated rules whose ``repo_requires`` or ``repo_lacks`` fails on *texts*."""
    gated = ruleset.gated_rules()
    if not gated:
        return frozenset()
    corpus = "\n".join(_LINE_COMMENT.sub("", _without_block_comments(t)) for t in texts)
    return frozenset(r.id for r in gated
                     if (r.repo_requires and not r.repo_requires.search(corpus))
                     or (r.repo_lacks and r.repo_lacks.search(corpus)))


def text_applies(path: str) -> bool:
    """True when some text rule's path gate admits *path*."""
    return any(r.path_requires and r.path_requires.search(path) for r in ruleset.text_rules())


def _line_of(source: str, offset: int) -> int:
    """The 1-based line holding character *offset*."""
    return source.count("\n", 0, offset) + 1


def _text_sink(rule: Rule, match: re.Match[str], source: str, path: str) -> RawSink | None:
    """One sink from a text-rule match, at its ``site`` group when the pattern names one."""
    if not _said_ok(rule, match.group(0)):
        return None
    named = "site" in match.re.groupindex and match.start("site") >= 0
    start = match.start("site") if named else match.start()
    shown = rule.show or " ".join(match.group(0).split())[:80]
    return RawSink(path, _line_of(source, start), shown, rule.family, rule.says, rule.id, rule.cwe)


def scan_text(path: str, source: str, disabled: frozenset[str] = frozenset()) -> list[RawSink]:
    """Every sink the text rules find in one file's raw text, one per line and rule."""
    sinks: dict[tuple[int, str], RawSink] = {}
    for rule in ruleset.text_rules():
        if rule.id in disabled or not _applies(rule, path, source) or rule.pattern is None:
            continue
        for match in rule.pattern.finditer(source):
            found = _text_sink(rule, match, source, path)
            if found is not None:
                sinks.setdefault((found.line1, found.rule_id), found)
    return list(sinks.values())


def scan_file(path: str, language: str, source: str, disabled: frozenset[str] = frozenset()
              ) -> tuple[list[RawSink], list[RawEntryPoint], list[RawSource]]:
    """Every confirmed sink, entry point and source the shipped rules find in one file."""
    name = grammar_name(language, path)
    grammar = shapes.GRAMMARS[name]
    root = Parser(ruleset.language(name)).parse(source.encode("utf-8")).root_node
    sinks: dict[tuple[int, str], RawSink] = {}
    entry_points: list[RawEntryPoint] = []
    sources: dict[tuple[int, str], RawSource] = {}
    for rule, query in ruleset.compiled(name):
        live = rule.id not in disabled and _applies(rule, path, source)
        matches = QueryCursor(query).matches(root) if live else []
        for _, captures in matches:
            found = _match(rule, captures, grammar, path)
            if isinstance(found, RawSink):
                sinks.setdefault((found.line1, found.callee), found)
            elif isinstance(found, RawSource):
                sources.setdefault((found.line1, found.name), found)
            elif found is not None:
                entry_points.append(found)
    return list(sinks.values()), entry_points, list(sources.values())


def _match(rule: Rule, captures: dict[str, list[Node]], grammar: Grammar, path: str
           ) -> RawSink | RawEntryPoint | RawSource | None:
    """One query match read as the rule's kind: a sink, an entry point or a source."""
    if rule.kind == ruleset.KIND_SINK:
        return _sink(rule, captures, grammar, path)
    if rule.kind == ruleset.KIND_SOURCE:
        return _source(rule, captures, path)
    return _entry_point(rule, captures, grammar, path)


__all__ = ["MAX_CALLED_NAMES", "RawEntryPoint", "RawSink", "RawSource", "describe", "grammar_name",
          "repo_disabled", "scan_file", "scan_text", "text_applies"]
