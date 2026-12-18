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

"""CweGuidance tool + compose_tool_builders."""
from __future__ import annotations

from pathlib import Path

from vvaharness.backends.harness import StreamingOptions, compose_tool_builders
from vvaharness.backends.harness.deepagents.models import ALL_NATIVE_TOOLS
from vvaharness.backends.harness.deepagents.tools import session_tool_names
from vvaharness.rules.kb_tools import KB_TOOL_NAMES, CweGuidance, build_kb_tool_builder


def _options(fact_tools: tuple[str, ...] = ()) -> StreamingOptions:
    return StreamingOptions(model="stub-model", cwd=Path("."), fact_tools=fact_tools)


def test_cwe_guidance_returns_known_content():
    out = CweGuidance.invoke({"cwe_id": "CWE-89"})
    assert "SQL Injection" in out["title"]
    assert out["description"]
    assert out["mitigations"]
    assert any(p["id"].startswith("CAPEC-") for p in out["attack_patterns"])


def test_cwe_guidance_unknown_cwe_is_empty_not_raising():
    out = CweGuidance.invoke({"cwe_id": "CWE-99999"})
    assert out["mitigations"] == [] and out["attack_patterns"] == []


def test_cwe_guidance_offers_only_software_domain_non_reconnaissance_patterns():
    ids = {p["id"] for p in CweGuidance.invoke({"cwe_id": "CWE-200"})["attack_patterns"]}
    assert ids and not {"CAPEC-292", "CAPEC-300"} & ids
    assert CweGuidance.invoke({"cwe_id": "CWE-1240"})["attack_patterns"] == []


def test_cwe_guidance_includes_mitre_related_cwes():
    out = CweGuidance.invoke({"cwe_id": "CWE-89"})
    assert "CWE-943" in out["related_cwes"]


def test_cwe_guidance_related_cwes_empty_for_unknown_id():
    assert CweGuidance.invoke({"cwe_id": "CWE-99999"})["related_cwes"] == []


def test_cwe_guidance_normalizes_input():
    assert CweGuidance.invoke({"cwe_id": "cwe_089"})["cwe"] == ["CWE-89"]


def test_builder_yields_nothing_when_not_fact_gated():
    builder = build_kb_tool_builder()
    assert builder(_options(), allowed_tools=None) == []


def test_builder_yields_cwe_guidance_when_fact_gated():
    builder = build_kb_tool_builder()
    (t,) = builder(_options(KB_TOOL_NAMES), allowed_tools=None)
    assert t.name == "CweGuidance"


def _a(*_a_, **_k_):
    return ["a"]


def _b(*_a_, **_k_):
    return ["b"]


def test_compose_tool_builders_unions_both():
    assert compose_tool_builders(_a, _b)() == ["a", "b"]


def test_compose_tool_builders_skips_none():
    assert compose_tool_builders(_a, None)() == ["a"]


def test_kb_tool_names_do_not_collide_with_natives():
    builder = build_kb_tool_builder()
    tools = builder(_options(KB_TOOL_NAMES), allowed_tools=None)
    assert session_tool_names(tools) & ALL_NATIVE_TOOLS == frozenset()


def test_every_call_is_counted_so_a_never_consulted_kb_is_visible():
    """A flat FP rate and "the model never asked" are otherwise indistinguishable."""
    from vvaharness.util.counters import COUNTERS
    before = COUNTERS.snapshot().get("s4_cwe_guidance_called", 0)
    CweGuidance.invoke({"cwe_id": "CWE-89"})
    assert COUNTERS.snapshot()["s4_cwe_guidance_called"] == before + 1


def test_an_unknown_cwe_is_counted_separately_and_does_not_raise():
    """for_cwes returns every key with empty lists on a miss, so the dict alone cannot tell."""
    from vvaharness.util.counters import COUNTERS
    before = COUNTERS.snapshot().get("s4_cwe_guidance_unknown_cwe", 0)
    entry = CweGuidance.invoke({"cwe_id": "CWE-99999"})
    assert entry["cwe"] == []
    assert COUNTERS.snapshot()["s4_cwe_guidance_unknown_cwe"] == before + 1


def test_a_normalisable_id_still_hits_the_entry():
    assert CweGuidance.invoke({"cwe_id": "cwe_089"})["cwe"] == CweGuidance.invoke(
        {"cwe_id": "CWE-89"})["cwe"]


def test_unknown_cwe_ids_accumulate_in_the_note_not_just_the_last_one():
    """A flat miss count cannot tell a KB gap from a model inventing ids; the id set must."""
    from vvaharness.rules import kb_tools
    from vvaharness.util.counters import COUNTERS

    with kb_tools._unknown_cwe_lock:
        kb_tools._unknown_cwe_ids.clear()
    CweGuidance.invoke({"cwe_id": "CWE-99901"})
    CweGuidance.invoke({"cwe_id": "CWE-99902"})
    note = COUNTERS.snapshot()["s4_cwe_guidance_unknown_ids"]
    assert set(note.split(",")) == {"CWE-99901", "CWE-99902"}


def test_a_repeated_unknown_cwe_does_not_renote(monkeypatch):
    """A repeat id changes nothing in the joined string, so the second note is skipped."""
    from vvaharness.rules import kb_tools
    from vvaharness.util.counters import COUNTERS

    with kb_tools._unknown_cwe_lock:
        kb_tools._unknown_cwe_ids.clear()
    calls = []
    monkeypatch.setattr(COUNTERS, "note", lambda name, value: calls.append((name, value)))
    CweGuidance.invoke({"cwe_id": "CWE-99903"})
    CweGuidance.invoke({"cwe_id": "CWE-99903"})
    assert len(calls) == 1
