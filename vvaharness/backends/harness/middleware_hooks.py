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

"""Where non-langgraph routes (sdk/openai/cli) probe `parent_middleware`'s duck-typed hooks."""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from vvaharness.util.counters import COUNTERS
from vvaharness.util.warn_once import warn_once

#: One entry per distinct degradation already reported, so stderr is not flooded.
_WARNED: set[str] = set()


def note_call(parent_middleware: Sequence[Any], name: str) -> None:
    """Tell every middleware with a `note_call` that *name* was just invoked."""
    for mw in parent_middleware or ():
        note = getattr(mw, "note_call", None)
        if note is not None:
            note(name)


def note_tool_result(parent_middleware: Sequence[Any], name: str, args: dict[str, Any],
                     result: str, *, is_error: bool = False) -> None:
    """Tell every middleware with a `note_tool_result` what *name* returned, after the tool ran."""
    for mw in parent_middleware or ():
        note = getattr(mw, "note_tool_result", None)
        if note is not None:
            note(name, args, result, is_error=is_error)


def note_offered(parent_middleware: Sequence[Any], names: frozenset[str]) -> None:
    """Tell every middleware with a `note_offered` which tools the route bound."""
    for mw in parent_middleware or ():
        note = getattr(mw, "note_offered", None)
        if note is not None:
            note(names)


def refusal_for(parent_middleware: Sequence[Any], name: str) -> str | None:
    """Refusal text when one of the caller's own budgets has no allowance left for *name*."""
    for mw in parent_middleware or ():
        refusal = getattr(mw, "refusal_for", None)
        if refusal is None:
            continue
        text = refusal(name)
        if text:
            return text
    return None


def _available(parent_middleware: Sequence[Any],
               offered: frozenset[str] | None) -> dict[str, frozenset[str]]:
    """The `available` kwarg for a hold: *offered* less every spent budget's tools."""
    if offered is None:
        return {}
    note_offered(parent_middleware, offered)
    return {"available": offered - exhausted_tools(parent_middleware)}


def hold_credits(parent_middleware: Sequence[Any]) -> None:
    """Have every middleware with `hold_credits` keep its noted results until a submit is judged."""
    for mw in parent_middleware or ():
        hold = getattr(mw, "hold_credits", None)
        if hold is not None:
            hold()


def release_credits(parent_middleware: Sequence[Any]) -> None:
    """Have every middleware with `release_credits` credit what it kept: the submit is judged."""
    for mw in parent_middleware or ():
        release = getattr(mw, "release_credits", None)
        if release is not None:
            release()


def hold_for_verdict(parent_middleware: Sequence[Any], response: Any = None, *,
                     offered: frozenset[str] | None = None) -> str | None:
    """Rejection text from the first middleware that holds *response* back, else None."""
    # *offered*: the route's tools; a spent budget's count as withdrawn, so nothing re-asks for them
    kwargs = _available(parent_middleware, offered)
    try:
        for mw in parent_middleware or ():
            hold = getattr(mw, "hold_for_verdict", None)
            if hold is None:
                continue
            text = hold(response, **kwargs)
            if text:
                return text
        return None
    finally:
        release_credits(parent_middleware)


def hold_unshipped(parent_middleware: Sequence[Any], *, offered: frozenset[str] | None = None,
                   why: str, can_continue: bool) -> str | None:
    """Hold text from the first gate a session must not end under; one that cannot hold raises."""
    kwargs = _available(parent_middleware, offered)
    for mw in parent_middleware or ():
        hold = getattr(mw, "hold_unshipped", None)
        if hold is None:
            continue
        text = hold(why=why, can_continue=can_continue, **kwargs)
        if text:
            return text
    return None


def required_tools(parent_middleware: Sequence[Any]) -> frozenset[str]:
    """Union of every middleware's `required_tools`, for degradation telemetry only."""
    required: set[str] = set()
    for mw in parent_middleware or ():
        names = getattr(mw, "required_tools", None)
        if names:
            required |= set(names)
    return frozenset(required)


def exhausted_tools(parent_middleware: Sequence[Any]) -> frozenset[str]:
    """Union of every metered tool name whose caller-owned budget is now spent."""
    out: set[str] = set()
    for mw in parent_middleware or ():
        names = getattr(mw, "exhausted_tools", None)
        if names is not None:
            out |= set(names())
    return frozenset(out)


def report_evidence_degradation(parent_middleware: Sequence[Any], called: set[str], *,
                                tag: str, label: str, counter: str) -> None:
    """Count and announce a verdict that shipped without ever consulting a required tool."""
    required = required_tools(parent_middleware)
    if not required or (required & called):
        return
    COUNTERS.bump(counter)
    warn_once(
        _WARNED, f"evidence-gate:{label}:{tag}",
        f"WARN [{label}]: {tag or 'this stage'} requires graph evidence, but the "
        f"session called none of {sorted(required)}. The submit was already rejected "
        f"up to max_rejections times (the relent every EvidenceGate performs) before "
        f"being let through. The reply was accepted as-is and counted under "
        f"`{counter}` in Pipeline Diagnostics.")


__all__ = ["exhausted_tools", "hold_credits", "hold_for_verdict", "hold_unshipped", "note_call",
           "note_offered", "note_tool_result", "refusal_for", "release_credits",
           "report_evidence_degradation", "required_tools"]
