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

"""Every config read goes through knob(), and the registry and the code name the same keys."""
from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from vvaharness.config import _STEP_DEFAULTS
from vvaharness.util.config import effort_tier, knob, registered_default

_PKG = Path(__file__).resolve().parent.parent / "vvaharness"
_EV = "step6_exploit_verification"

#: Each reader's literal argument, as the (prefix, suffix) that turns it into a dotted path.
_READERS = {"knob": ("", ""), "effort_tier": ("", ""), "registered_default": ("", ""),
            "ev_knob": (f"{_EV}.", ""), "ev_default": (f"{_EV}.", ""),
            "ev_effort": (f"{_EV}.", ".effort"), "s2_bound": ("step2.", "")}


def _leaves(tree: dict, prefix: str = "") -> set[str]:
    out: set[str] = set()
    for key, value in tree.items():
        path = f"{prefix}{key}"
        if isinstance(value, dict) and value:
            out |= _leaves(value, f"{path}.")
        elif not isinstance(value, dict):
            out.add(path)
    return out


_REGISTERED = _leaves(_STEP_DEFAULTS)


def _calls() -> list[tuple[str, int, str, str, bool]]:
    """(file, line, reader, dotted path, passes a default) for every literal-path read."""
    out = []
    for path in sorted(_PKG.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            if name not in _READERS:
                continue
            literal = [a for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
            if not literal:
                continue
            arity = {"registered_default": 1, "ev_default": 1, "s2_bound": 3}.get(name, 2)
            prefix, suffix = _READERS[name]
            out.append((str(path.relative_to(_PKG.parent)), node.lineno, name,
                        prefix + literal[0].value + suffix, len(node.args) > arity))
    return out


_CALLS = _calls()


def test_the_scan_finds_the_reads() -> None:
    assert len(_CALLS) > 100


def test_a_registered_key_is_read_without_restating_its_default() -> None:
    bad = [f"{f}:{n} {p}" for f, n, _, p, has_default in _CALLS if p in _REGISTERED and has_default]
    assert not bad, bad


def test_an_unregistered_path_names_its_own_default() -> None:
    bad = [f"{f}:{n} {r}({p!r})" for f, n, r, p, has_default in _CALLS
           if p not in _REGISTERED and not (r == "knob" and has_default)]
    assert not bad, bad


def test_every_registered_key_is_read_somewhere() -> None:
    read = {p for _, _, _, p, _ in _CALLS}
    assert not _REGISTERED - read, sorted(_REGISTERED - read)


def test_knob_falls_back_to_the_registry_for_unset_and_null() -> None:
    assert knob(SimpleNamespace(), "step4.parallel") == registered_default("step4.parallel")
    assert knob(SimpleNamespace(step4=SimpleNamespace(parallel=None)), "step4.parallel") == 12
    assert knob(SimpleNamespace(step4=SimpleNamespace(parallel=3)), "step4.parallel") == 3
    assert knob(SimpleNamespace(step4=SimpleNamespace(bash=False)), "step4.bash") is False
    assert knob(None, "step4.parallel") == 12


def test_knob_rejects_an_unregistered_path_without_a_default() -> None:
    with pytest.raises(KeyError):
        knob(SimpleNamespace(), "step4.paralel")
    assert knob(SimpleNamespace(), "step1.exclude_dirs", ()) == ()


@pytest.mark.parametrize("cfg, expected", [
    (SimpleNamespace(), "high"),
    (SimpleNamespace(step4=SimpleNamespace(effort=None)), None),
    (SimpleNamespace(step4=SimpleNamespace(effort=" low ")), "low"),
    (SimpleNamespace(step4=SimpleNamespace(effort=3)), None),
], ids=["unset", "null", "tier", "not-a-tier"])
def test_effort_tier_keeps_an_explicit_null_as_no_tier(cfg, expected) -> None:
    assert effort_tier(cfg, "step4.effort") == expected
