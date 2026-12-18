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

"""The per-stage `effort` knob reaches S1 auto-exclude, and an at-cap clip retries once without it."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from vvaharness.backends.harness.models import TruncatedResponseError
from vvaharness.backends.llm import deepagents as _deepagents
from vvaharness.pipeline.stages.s1_autoexclude import run as s1_run
from vvaharness.util.counters import COUNTERS


def _recorder(replies):
    """A dispatch_prompt/dispatch_agentic stand-in: records each call's effort, then plays *replies*
    in order (an Exception instance is raised instead of returned)."""
    calls: list = []

    def fake(_user_prompt, **kw):
        calls.append(kw)
        r = replies[min(len(calls), len(replies)) - 1]
        if isinstance(r, BaseException):
            raise r
        return r
    return fake, calls


# ── S1 auto-exclude (no response_model: forward only) ───────────────────────

def _s1_cfg(via=None, **step1):
    # A bare string resolves to via: cli (registry.DEFAULT_LLM_VIA); pass via= to pin a route
    model = "m" if via is None else SimpleNamespace(id="m", via=via)
    return SimpleNamespace(step1=SimpleNamespace(**step1),
                           models=SimpleNamespace(autoexclude=model))


@pytest.mark.parametrize("step1, want", [
    ({"auto_exclude_effort": "medium"}, "medium"),
    ({"auto_exclude_effort": None}, None),
    ({}, "high"),
])
def test_s1_auto_exclude_effort_reaches_dispatch(tmp_path, monkeypatch, step1, want):
    (tmp_path / "repo").mkdir()
    fake, calls = _recorder(["```yaml\nexclude_dirs: []\n```"])
    monkeypatch.setattr(_deepagents, "dispatch_prompt", fake)
    s1_run(tmp_path / "repo", _s1_cfg(**step1), out_path=tmp_path / "o.yaml")
    assert [c.get("effort") for c in calls] == [want]


# ── clipped at a budget the route could not grow: one resend without the tier ──

_S1_OK = "```yaml\nexclude_dirs: []\n```"


def _at_cap(stage, requested=64000):
    return TruncatedResponseError("at cap", stage=stage, requested=requested)


def test_s1_at_cap_truncation_retries_once_without_the_tier(tmp_path, monkeypatch):
    (tmp_path / "repo").mkdir()
    fake, calls = _recorder([_at_cap("s1 autoexclude", 8000), _S1_OK])
    monkeypatch.setattr(_deepagents, "dispatch_prompt", fake)
    out = s1_run(tmp_path / "repo", _s1_cfg(auto_exclude_effort="high", via="sdk"),
                 out_path=tmp_path / "o.yaml")
    assert out.exists()
    assert [c.get("effort") for c in calls] == ["high", None]
    assert COUNTERS.get("s1_truncated_retry_attempted") == 1
    assert COUNTERS.get("s1_truncated_retry_recovered") == 1


def test_s1_via_cli_at_cap_truncation_is_not_resent(tmp_path, monkeypatch):
    (tmp_path / "repo").mkdir()
    fake, calls = _recorder([_at_cap("s1 autoexclude", 8000), _S1_OK])
    monkeypatch.setattr(_deepagents, "dispatch_prompt", fake)
    with pytest.raises(TruncatedResponseError):
        s1_run(tmp_path / "repo", _s1_cfg(auto_exclude_effort="high"),
               out_path=tmp_path / "o.yaml")
    assert [c.get("effort") for c in calls] == ["high"]
    assert COUNTERS.get("s1_truncated_retry_attempted") == 0
