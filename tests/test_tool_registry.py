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

"""The central tool registry: one declaration per tool, tagged by family."""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from vvaharness.backends.harness.models import FactToolSpec
from vvaharness.backends.harness.tool_registry import (
    ToolSpec,
    args_model,
    as_langchain_tool,
    get,
    names_for,
    register,
    tool_from_schema,
    unregister,
)
from vvaharness.codegraph.tools import GRAPH_TOOL_NAMES
from vvaharness.rules.kb_tools import KB_TOOL_NAMES


def test_graph_tools_are_registered_under_the_graph_family():
    assert set(names_for("graph")) == set(GRAPH_TOOL_NAMES)
    for name in GRAPH_TOOL_NAMES:
        spec = get(name)
        assert spec is not None
        assert spec.as_langchain is not None


def test_kb_tool_is_registered_under_the_kb_family():
    assert names_for("kb") == KB_TOOL_NAMES
    spec = get("CweGuidance")
    assert spec is not None
    assert spec.fn is not None
    assert spec.as_langchain is not None


def test_register_rejects_a_duplicate_name():
    register(ToolSpec(name="Probe", description="d", families=frozenset({"test"})))
    try:
        with pytest.raises(ValueError, match="already registered"):
            register(ToolSpec(name="Probe", description="d2", families=frozenset({"test"})))
    finally:
        unregister("Probe")


def test_names_for_is_empty_for_an_unknown_family():
    assert names_for("no-such-family") == ()


def test_args_model_marks_required_and_optional_fields():
    schema = {"type": "object",
             "properties": {"a": {"type": "string"}, "b": {"type": "integer"}},
             "required": ["a"]}
    model = args_model("Probe", schema)
    fields = model.model_fields
    assert fields["a"].is_required()
    assert not fields["b"].is_required()


@pytest.mark.parametrize(("json_type", "good", "bad"), [
    (["string", "null"], ("x", None), 1), (["integer", "string"], (3, "x"), None)])
def test_args_model_maps_a_list_type_to_a_union(json_type, good, bad):
    model = args_model("Probe", {"type": "object", "properties": {"a": {"type": json_type}},
                                 "required": ["a"]})
    for value in good:
        assert model.model_validate({"a": value}).a == value  # type: ignore[attr-defined]
    with pytest.raises(ValidationError):
        model.model_validate({"a": bad})


def test_as_langchain_tool_wraps_a_fact_tool_spec_faithfully():
    spec = FactToolSpec(
        name="Echo", description="Echoes its input.",
        input_schema={"type": "object", "properties": {"x": {"type": "string"}},
                     "required": ["x"]},
        fn=lambda x: {"echoed": x},
    )
    tool = as_langchain_tool(spec)
    assert tool.name == "Echo"
    assert set(tool.args) == {"x"}
    assert tool.invoke({"x": "hi"}) == {"echoed": "hi"}


def test_tool_from_schema_wraps_an_anthropic_shape_schema():
    calls = []

    def dispatch(name: str, args: dict) -> str:
        calls.append((name, args))
        return "ok"

    schema = {"name": "Probe", "description": "d",
             "input_schema": {"type": "object",
                              "properties": {"x": {"type": "string"}},
                              "required": ["x"]}}
    tool = tool_from_schema(schema, dispatch)
    assert tool.invoke({"x": "hi"}) == "ok"
    assert calls == [("Probe", {"x": "hi"})]
