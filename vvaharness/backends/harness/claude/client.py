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

"""ClaudeHarness: Claude Agent SDK concrete implementation of Harness."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from typing import cast

from claude_agent_sdk import (
    ClaudeSDKClient,
    CLIConnectionError,
    CLIJSONDecodeError,
    CLINotFoundError,
    ProcessError,
    ResultMessage,
)
from claude_agent_sdk._errors import MessageParseError
from pydantic import BaseModel

from vvaharness.backends.harness.claude.facts import build_fact_mcp
from vvaharness.backends.harness.claude.models import SDK_ERROR_MAP
from vvaharness.backends.harness.claude.options import (
    build_oneshot_sdk_options,
    build_streaming_sdk_options,
)
from vvaharness.backends.harness.claude.translate import translate, validate_structured
from vvaharness.backends.harness.harness import Harness
from vvaharness.backends.harness.models import (
    HarnessCLINotFoundError,
    HarnessMessage,
    HarnessProcessError,
    OneShotOptions,
    OneShotResult,
    StreamingOptions,
)
from vvaharness.backends.llm.agent_sdk import bank_result
from vvaharness.backends.llm.models import TIMEOUT_STOP_GRACE_SECONDS, call_timeout_error
from vvaharness.util.tokens import TokenUsage


def _wrap_sdk_error(e: Exception) -> Exception:
    """Map an SDK exception to the appropriate HarnessError subclass."""
    if isinstance(e, ProcessError):
        return HarnessProcessError(
            str(e),
            exit_code=getattr(e, "exit_code", None),
            stderr=getattr(e, "stderr", None),
        )
    for sdk_type, harness_type in SDK_ERROR_MAP:
        if isinstance(e, sdk_type):
            return harness_type(str(e))
    return e


class ClaudeHarness(Harness):
    """Claude Agent SDK implementation of the Harness interface."""

    async def run_oneshot(
        self, prompt: str, options: OneShotOptions
    ) -> OneShotResult:
        """Run a single-turn invocation and return the structured result."""
        if options.cache_prefix:
            # No marker seam on the Agent SDK query path; the prefix is content.
            prompt = options.cache_prefix + prompt
        sdk_opts = build_oneshot_sdk_options(options)
        result_text: str | None = None
        structured: BaseModel | None = None
        subtype = ""
        is_error = False
        usage: TokenUsage | None = None
        total_cost_usd: float | None = None
        try:
            async with ClaudeSDKClient(options=sdk_opts) as client:
                await client.query(prompt)
                async for message in client.receive_response():
                    if isinstance(message, ResultMessage):
                        subtype = message.subtype
                        is_error = bool(message.is_error)
                        result_text = message.result
                        structured = validate_structured(
                            message.structured_output, options.response_model
                        )
                        usage = cast("TokenUsage | None", message.usage)
                        total_cost_usd = message.total_cost_usd
                        bank_result(message)
                        break
        except CLINotFoundError:
            raise HarnessCLINotFoundError(
                "Claude CLI binary not found"
            ) from None
        except (ProcessError, CLIConnectionError, CLIJSONDecodeError, MessageParseError) as e:
            raise _wrap_sdk_error(e) from e

        return OneShotResult(
            is_error=is_error,
            subtype=subtype,
            result_text=result_text,
            structured=structured,
            usage=usage,
            total_cost_usd=total_cost_usd,
        )

    def run_streaming(
        self, prompt: str, options: StreamingOptions
    ) -> AsyncIterator[HarnessMessage]:
        """Return an async iterator of typed harness messages for a streaming session."""
        fact_server = None
        fact_tool_names: list[str] = []
        if options.fact_tool_specs:
            fact_server, fact_tool_names = build_fact_mcp(options.fact_tool_specs)
        sdk_opts = build_streaming_sdk_options(
            options, fact_server=fact_server, fact_tool_names=fact_tool_names)
        if options.cache_prefix:
            # No marker seam on the Agent SDK query path; the prefix is content.
            prompt = options.cache_prefix + prompt

        def _translate_message(message: object) -> list[HarnessMessage]:
            """Translate one SDK message into harness messages."""
            return list(translate(message, options.response_model))

        async def _gen() -> AsyncIterator[HarnessMessage]:
            # expired: set when OUR deadline (not an inner TimeoutError) fires; checked
            # AFTER the client context closes, so the raise never reaches __aexit__ while
            # a cancellation is in flight (see agent_sdk.drain_until_result).
            expired = False
            try:
                async with ClaudeSDKClient(options=sdk_opts) as client:
                    await client.query(prompt)
                    if options.timeout:
                        loop = asyncio.get_running_loop()
                        deadline = loop.time() + options.timeout
                        iterator = client.receive_response().__aiter__()
                        while True:
                            # A fresh Timeout cm per anext(): the deadline is one shared
                            # instant, but bounding only the await (never the yield below)
                            # means the clock never spans control handed back to the caller.
                            cm = asyncio.timeout_at(deadline)
                            try:
                                async with cm:
                                    message = await iterator.__anext__()
                            except StopAsyncIteration:
                                break
                            except TimeoutError:
                                # .expired() tells OUR deadline apart from a TimeoutError
                                # raised inside the session itself.
                                if not cm.expired():
                                    raise
                                expired = True
                                break
                            for translated in _translate_message(message):
                                yield translated
                        if expired:
                            with contextlib.suppress(Exception):
                                await client.interrupt()
                            # Grace drain: give the interrupted session a chance to
                            # settle before __aexit__ runs with no cancellation pending.
                            with contextlib.suppress(TimeoutError):
                                async with asyncio.timeout(TIMEOUT_STOP_GRACE_SECONDS):
                                    async for _ in client.receive_response():
                                        pass
                    else:
                        async for message in client.receive_response():
                            for translated in _translate_message(message):
                                yield translated
            except CLINotFoundError:
                raise HarnessCLINotFoundError(
                    "Claude CLI binary not found"
                ) from None
            except (ProcessError, CLIConnectionError, CLIJSONDecodeError, MessageParseError) as e:
                raise _wrap_sdk_error(e) from e
            if expired:
                # Raised OUTSIDE the client's `async with`: __aexit__ already ran clean.
                raise call_timeout_error(
                    stage=options.graph_name, route="claude", budget_s=options.timeout,
                    effort=options.effort,
                    cause_text=f"claude session exceeded {options.timeout:g}s")

        return _gen()
