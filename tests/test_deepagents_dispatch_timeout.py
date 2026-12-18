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
"""Pinning tests: a caller-configured timeout must reach the deepagents dispatch
seam on every route that has somewhere to put it, and `cache_prefix` (real prompt
content, not a setting) must survive the cli tool-bridge leg too."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from vvaharness.backends.llm import deepagents as deep


def _model_node(**extra):
    return SimpleNamespace(id="claude-test", via="deepagents", **extra)


def _cfg_node(tmp_path, **extra):
    return SimpleNamespace(
        sdk=SimpleNamespace(api_key="sk-ant", base_url="https://gw.example/"),
        openai=None,
        _data={"_config_dir": str(tmp_path)},
        **extra,
    )


def _probe_builder():
    from langchain_core.tools import tool

    @tool
    def GraphProbe(file: str) -> dict:
        """A stand-in graph tool."""
        return {"file": file}

    def _build(options, *, allowed_tools=None):
        del allowed_tools
        return [GraphProbe] if "GraphProbe" in set(options.fact_tools) else []

    return _build


class _ExplodingRegistry:
    """A registry stand-in that fails the test if the legacy route is reached."""

    def agentic(self, *a, **kw):
        raise AssertionError("registry.agentic must not be called on this route")

    def prompt(self, *a, **kw):
        raise AssertionError("registry.prompt must not be called on this route")


def test_dispatch_agentic_deepagents_via_forwards_timeout(monkeypatch, tmp_path):
    """The via=='deepagents' leg must thread a caller timeout into agentic(),
    matching the pattern the via=='cli' MCP-bridge leg already uses."""
    monkeypatch.setattr(deep, "registry", _ExplodingRegistry())
    seen = {}
    monkeypatch.setattr(
        deep, "agentic", lambda *a, **kw: (seen.update(kw), "ok")[1]
    )

    deep.dispatch_agentic(
        "explore", model=_model_node(), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path), timeout=900,
    )

    assert seen["timeout"] == 900


def test_dispatch_agentic_deepagents_via_timeout_zero_means_unbounded(
    monkeypatch, tmp_path
):
    """`0` (or negative) means 'no timeout', the same convention as
    step6_verify.batch_wall_clock_ceiling — not 'abort immediately'."""
    monkeypatch.setattr(deep, "registry", _ExplodingRegistry())
    seen = {}
    monkeypatch.setattr(
        deep, "agentic", lambda *a, **kw: (seen.update(kw), "ok")[1]
    )

    deep.dispatch_agentic(
        "explore", model=_model_node(), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path), timeout=0,
    )

    assert seen["timeout"] is None


def test_dispatch_agentic_cli_bridge_prepends_cache_prefix(monkeypatch, tmp_path):
    """cache_prefix carries real prompt content (e.g. the app-profile/threat-model
    block) — it must not be silently discarded on the cli MCP-bridge leg, the one
    branch that never forwards **legacy_kw."""
    from vvaharness.backends.llm import cli_mcp

    monkeypatch.setattr(deep, "registry", _ExplodingRegistry())
    seen = {}
    monkeypatch.setattr(
        cli_mcp, "agentic_with_tools",
        lambda user_prompt, **kw: (seen.update({"user_prompt": user_prompt, **kw}),
                                    "bridged")[1],
    )
    deep._WARNED_LEGACY_KW.clear()

    out = deep.dispatch_agentic(
        "go", model=SimpleNamespace(id="m", via="cli"), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path), tool_builder=_probe_builder(),
        fact_tools=("GraphProbe",), tag="s6 verify[1] f0",
        cache_prefix="PREFIX ",
    )

    assert out == "bridged"
    assert seen["user_prompt"] == "PREFIX go"


def test_run_sync_timeout_message_names_the_deadline(monkeypatch):
    """When the deadline is genuinely hit (the future had to be cancelled), the
    TimeoutError must carry a usable message instead of the empty str() a bare
    `future.result(timeout=)` raise produces."""

    class _NeverDoneFuture:
        def result(self, timeout=None):
            del timeout
            raise TimeoutError

        def cancel(self):
            return True  # genuinely still pending: the cancel takes effect

    monkeypatch.setattr(
        deep.asyncio, "run_coroutine_threadsafe",
        lambda coro, loop: (coro.close(), _NeverDoneFuture())[1],
    )

    async def coro():
        return None

    with pytest.raises(TimeoutError, match="exceeded 5s"):
        deep._run_sync(coro(), timeout=5)


def test_run_sync_inner_timeout_is_not_relabelled(monkeypatch):
    """concurrent.futures.TimeoutError IS builtins.TimeoutError on 3.11 — a
    TimeoutError the coroutine itself raised, with the future already finished,
    must reach the caller unchanged, not be mistaken for the deadline firing."""

    class _AlreadyDoneFuture:
        def result(self, timeout=None):
            del timeout
            raise TimeoutError("inner tool timeout")

        def cancel(self):
            return False  # already finished: cancel() is a no-op by definition

    monkeypatch.setattr(
        deep.asyncio, "run_coroutine_threadsafe",
        lambda coro, loop: (coro.close(), _AlreadyDoneFuture())[1],
    )

    async def coro():
        return None

    with pytest.raises(TimeoutError, match="^inner tool timeout$"):
        deep._run_sync(coro(), timeout=5)


def test_dispatch_prompt_deepagents_via_forwards_timeout_to_run_oneshot(
    monkeypatch, tmp_path, capsys
):
    """The ONE intended inversion: dispatch_prompt's deepagents leg now has its own
    timeout parameter (S8 chain_call, the S2 json-repair re-ask) and threads it
    through to run_oneshot/_run_sync instead of merely screening it as an accepted
    no-op — so `timeout` is no longer in `_ACCEPTED_UNUSED_KW` at all."""
    from vvaharness.backends.harness.models import OneShotResult

    seen: dict[str, object] = {}
    monkeypatch.setattr(
        deep, "run_oneshot",
        lambda prompt, options, **kw: (
            seen.update(kw), OneShotResult(result_text="ok")
        )[1],
    )

    deep.dispatch_prompt(
        "p", model=_model_node(), cfg=_cfg_node(tmp_path), cwd=str(tmp_path),
        timeout=1800,
    )

    assert seen["timeout"] == 1800
    assert "timeout" not in deep._ACCEPTED_UNUSED_KW
    assert "WARN [deepagents]: legacy kwarg" not in capsys.readouterr().err


@pytest.mark.parametrize(("timeout", "forwarded"), [(0, False), (-1, False), (1800, True)])
def test_dispatch_prompt_cli_via_drops_a_non_positive_timeout(monkeypatch, tmp_path, timeout, forwarded):
    """0 means unbounded: the cli one-shot must fall back to its own default, not get timeout=0."""
    seen: dict[str, object] = {}

    class _Registry:
        def prompt(self, *a, **kw):
            seen.update(kw)
            return "ok"

    monkeypatch.setattr(deep, "registry", _Registry())

    deep.dispatch_prompt(
        "p", model=SimpleNamespace(id="m", via="cli"), cfg=_cfg_node(tmp_path),
        cwd=str(tmp_path), timeout=timeout,
    )

    assert ("timeout" in seen) is forwarded
    assert seen.get("timeout", timeout) == timeout
