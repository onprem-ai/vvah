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

"""The one shared probe sdk/openai/cli use to consult a `parent_middleware` tuple."""
from __future__ import annotations

from types import SimpleNamespace

from vvaharness.backends.harness import middleware_hooks as hooks


class _Recorder:
    def __init__(self):
        self.calls = []

    def note_call(self, name):
        self.calls.append(name)


class _Budget:
    def __init__(self, refuse):
        self._refuse = refuse

    def refusal_for(self, name):
        return self._refuse if name == "X" else None


class _Gate:
    def __init__(self, hold, required=frozenset()):
        self._hold = hold
        self._required = required

    def hold_for_verdict(self, response=None):
        return self._hold(response) if callable(self._hold) else self._hold

    @property
    def required_tools(self):
        return self._required


def test_note_call_skips_middleware_with_no_seam():
    hooks.note_call((SimpleNamespace(),), "X")  # must not raise


def test_note_call_reaches_every_middleware_that_has_the_seam():
    a, b = _Recorder(), _Recorder()
    hooks.note_call((a, SimpleNamespace(), b), "X")
    assert a.calls == ["X"]
    assert b.calls == ["X"]


def test_refusal_for_returns_none_when_nothing_objects():
    assert hooks.refusal_for((_Budget(None), SimpleNamespace()), "X") is None


def test_refusal_for_returns_the_first_non_empty_refusal():
    assert hooks.refusal_for((_Budget(None), _Budget("no budget left")), "X") == "no budget left"


def test_hold_for_verdict_returns_none_when_nothing_holds():
    assert hooks.hold_for_verdict((_Gate(None), SimpleNamespace())) is None


def test_hold_for_verdict_forwards_response_to_each_middleware():
    seen = []

    def _hold(response):
        seen.append(response)

    hooks.hold_for_verdict((_Gate(_hold),), "the-candidate")
    assert seen == ["the-candidate"]


def test_hold_for_verdict_returns_the_first_non_empty_rejection():
    out = hooks.hold_for_verdict((_Gate(None), _Gate("rejected: missing X")), "c")
    assert out == "rejected: missing X"


def test_required_tools_unions_across_middleware():
    g1 = _Gate(None, required=frozenset({"A"}))
    g2 = _Gate(None, required=frozenset({"B", "C"}))
    assert hooks.required_tools((g1, g2, SimpleNamespace())) == frozenset({"A", "B", "C"})


def test_required_tools_empty_when_nothing_requires():
    assert hooks.required_tools((SimpleNamespace(),)) == frozenset()


def test_note_tool_result_reaches_only_middleware_that_define_it():
    seen = []

    class _Sink:
        def note_tool_result(self, name, args, result, *, is_error=False):
            seen.append((name, args, result, is_error))

    hooks.note_tool_result((_Recorder(), _Sink()), "Read", {"path": "a.py"}, "1\tx", is_error=True)
    assert seen == [("Read", {"path": "a.py"}, "1\tx", True)]
