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

"""The CLI route's auth classifier must not read an oversized-prompt 400 as a credential failure."""

from __future__ import annotations

import pytest

from vvaharness.backends.llm.models import CLI_AUTH_TEXT_RX


@pytest.mark.parametrize("text", [
    "invalid_request_error: prompt is too long: 300000 tokens > 200000 maximum",
    "400 invalid request: max_tokens must be at most 64000",
])
def test_oversized_prompt_and_token_cap_errors_are_not_auth(text):
    assert not CLI_AUTH_TEXT_RX.search(text)


@pytest.mark.parametrize("text", [
    "401 Unauthorized", "invalid api key", "error: invalid token", "token expired",
    "authentication_failed", "access denied",
])
def test_real_auth_failures_still_match(text):
    assert CLI_AUTH_TEXT_RX.search(text)
