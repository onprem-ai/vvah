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

"""How a call argument is built, read from its syntax tree: concatenated, formatted, or literal."""
from __future__ import annotations

import re
from dataclasses import dataclass

from tree_sitter import Node

SHAPE_CONCAT = "concat"
SHAPE_FORMAT = "format"
SHAPE_JOIN = "join"
SHAPE_LITERAL = "literal"

_MAX_SCOPE_NODES = 20_000
_SQL_START = re.compile(
    r"^\s*\(?\s*(SELECT|INSERT|UPDATE|DELETE|WITH|CREATE|DROP|ALTER|REPLACE|MERGE|PRAGMA|"
    r"TRUNCATE|EXEC|CALL)\b", re.IGNORECASE)
_PLACEHOLDER = re.compile(r"\?|%s|%\(\w+\)s|:\w+|\$\d+|@\w+")
_QUOTES = re.compile(r"""^[rbfuRBFU]{0,2}(?:'''|\"\"\"|'|"|`)|(?:'''|\"\"\"|'|"|`)$""")


@dataclass(frozen=True)
class Grammar:
    """The node vocabulary one language family uses for strings, calls, scopes and assignment."""

    strings: frozenset[str]
    interpolation: str
    binary: str
    call: str
    functions: frozenset[str]
    format_calls: re.Pattern[str]
    join_calls: re.Pattern[str]


_PYTHON = Grammar(
    frozenset({"string", "concatenated_string"}), "interpolation", "binary_operator", "call",
    frozenset({"function_definition", "lambda"}),
    re.compile(r"\.format$"), re.compile(r"^(?:path|posixpath|ntpath)\.join$"))
_JAVASCRIPT = Grammar(
    frozenset({"string", "template_string"}), "template_substitution", "binary_expression",
    "call_expression",
    frozenset({"function_declaration", "function_expression", "arrow_function",
               "method_definition", "generator_function_declaration"}),
    re.compile(r"^util\.format$"), re.compile(r"^path\.(?:join|resolve)$"))
_JAVA = Grammar(
    frozenset({"string_literal", "text_block"}), "", "binary_expression", "method_invocation",
    frozenset({"method_declaration", "constructor_declaration", "lambda_expression"}),
    re.compile(r"^String\.format$|\.formatted$"), re.compile(r"^Paths\.get$|^Path\.of$"))
_GO = Grammar(
    frozenset({"interpreted_string_literal", "raw_string_literal"}), "", "binary_expression",
    "call_expression", frozenset({"function_declaration", "method_declaration", "func_literal"}),
    re.compile(r"^fmt\.Sprintf$"), re.compile(r"^(?:filepath|path)\.Join$"))

GRAMMARS = {"python": _PYTHON, "javascript": _JAVASCRIPT, "typescript": _JAVASCRIPT,
            "tsx": _JAVASCRIPT, "java": _JAVA, "go": _GO}


def text(node: Node | None) -> str:
    """A node's source text, or "" for no node."""
    return node.text.decode("utf-8", "replace") if node is not None and node.text else ""


def callee(node: Node) -> str:
    """The called name as written, trimmed to its last two dotted parts."""
    named = node.child_by_field_name("function") or node.child_by_field_name("name")
    obj = node.child_by_field_name("object") if node.type == "method_invocation" else None
    raw = f"{text(obj)}.{text(named)}" if obj is not None else text(named) or text(node)
    raw = re.sub(r"\s+", "", re.sub(r"\bnew\s+", "new\0", raw)).replace("\0", " ")
    while re.search(r"\([^()]*\)", raw):
        raw = re.sub(r"\([^()]*\)", "", raw)
    return ".".join(raw.split("(", 1)[0].split(".")[-2:])


def enclosing_scope(node: Node, grammar: Grammar) -> Node:
    """The innermost function around *node*, or the file root."""
    current = node
    while current.parent is not None and current.type not in grammar.functions:
        current = current.parent
    return current


def _assignment(node: Node) -> tuple[str, Node | None, str]:
    """``(target, value, operator)`` for an assignment-like node, or ``("", None, "")``."""
    left = (node.child_by_field_name("left") or node.child_by_field_name("name"))
    value = node.child_by_field_name("right") or node.child_by_field_name("value")
    op = text(node.child_by_field_name("operator")) or ("=" if value is not None else "")
    if left is not None and left.type == "expression_list" and left.named_child_count:
        left = left.named_children[0]
    if value is not None and value.type == "expression_list":
        value = value.named_children[0] if value.named_child_count else None
    return text(left), value, op


_ASSIGNMENTS = frozenset({
    "assignment", "augmented_assignment", "variable_declarator", "assignment_expression",
    "augmented_assignment_expression", "short_var_declaration", "assignment_statement",
    "var_spec"})


def _assignments_before(name: str, at: Node, grammar: Grammar) -> list[tuple[Node | None, str]]:
    """Every ``(value, operator)`` assigned to *name* in *at*'s scope before *at*."""
    found = []
    stack = [enclosing_scope(at, grammar)]
    seen = 0
    while stack and seen < _MAX_SCOPE_NODES:
        node = stack.pop()
        seen += 1
        if node.type in _ASSIGNMENTS and node.end_byte <= at.start_byte:
            target, value, op = _assignment(node)
            found += [(value, op)] if target == name else []
        stack.extend(reversed(node.named_children))
    return found


def _resolved(node: Node, grammar: Grammar) -> tuple[str, Node | None]:
    """The shape of the last value assigned to identifier *node*, ``+=`` counting as concat."""
    history = _assignments_before(text(node), node, grammar)
    plain = [value for value, op in history if op in {"=", ":="} and value is not None]
    if any(op == "+=" for _, op in history):
        return SHAPE_CONCAT, plain[-1] if plain else None
    return (shape(plain[-1], grammar, resolve=False), plain[-1]) if plain else ("", None)


def _binary_shape(node: Node, grammar: Grammar) -> str:
    """``+`` is concatenation; Python's ``%`` on a string is formatting."""
    op = text(node.child_by_field_name("operator"))
    left = node.child_by_field_name("left")
    if op == "%" and left is not None and left.type in grammar.strings:
        return SHAPE_FORMAT
    return SHAPE_CONCAT if op == "+" else ""


def _call_shape(node: Node, grammar: Grammar) -> str:
    """A formatting or path-joining call, by the name it is called through."""
    name = callee(node)
    if grammar.format_calls.search(name):
        return SHAPE_FORMAT
    return SHAPE_JOIN if grammar.join_calls.search(name) else ""


def _string_shape(node: Node, grammar: Grammar) -> str:
    """Interpolated literals are formatting; anything else is a fixed literal."""
    interpolated = grammar.interpolation and any(
        child.type == grammar.interpolation for child in _descendants(node))
    return SHAPE_FORMAT if interpolated else SHAPE_LITERAL


def shape(node: Node | None, grammar: Grammar, *, resolve: bool = True) -> str:
    """How *node* is built: concat, format, join, literal, or "" when the tree cannot tell."""
    while node is not None and node.type == "parenthesized_expression" and node.named_child_count:
        node = node.named_children[0]
    if node is None:
        return ""
    readers = {grammar.binary: _binary_shape, grammar.call: _call_shape}
    readers.update(dict.fromkeys(grammar.strings, _string_shape))
    if node.type == "identifier" and resolve:
        return _resolved(node, grammar)[0]
    reader = readers.get(node.type)
    return reader(node, grammar) if reader else ""


def _descendants(node: Node) -> list[Node]:
    """Every node under *node*, pre-order, bounded."""
    out: list[Node] = []
    stack = [node]
    while stack and len(out) < _MAX_SCOPE_NODES:
        current = stack.pop()
        out.append(current)
        stack.extend(reversed(current.children))
    return out


def leading_literal(node: Node | None, grammar: Grammar) -> str:
    """The first string literal's text in *node*, following one identifier, quotes stripped."""
    if node is not None and node.type == "identifier":
        node = _resolved(node, grammar)[1]
    nodes = _descendants(node) if node is not None else []
    first = next((n for n in nodes if n.type in grammar.strings), None)
    return _QUOTES.sub("", text(first))


def is_sql_text(node: Node | None, grammar: Grammar) -> bool:
    """True when the argument's leading literal starts like a SQL statement."""
    return bool(_SQL_START.match(leading_literal(node, grammar)))


def has_placeholder(node: Node | None, grammar: Grammar) -> bool:
    """True when the argument's literal carries a bind placeholder such as ``?`` or ``$1``."""
    return bool(_PLACEHOLDER.search(leading_literal(node, grammar)))


def has_more_args(node: Node | None) -> bool:
    """True when another argument follows *node* in its argument list."""
    sibling = node.next_named_sibling if node is not None else None
    while sibling is not None and sibling.type == "comment":
        sibling = sibling.next_named_sibling
    return sibling is not None


__all__ = [
    "GRAMMARS", "SHAPE_CONCAT", "SHAPE_FORMAT", "SHAPE_JOIN", "SHAPE_LITERAL", "Grammar", "callee",
    "enclosing_scope", "has_more_args", "has_placeholder", "is_sql_text", "leading_literal",
    "shape", "text",
]
