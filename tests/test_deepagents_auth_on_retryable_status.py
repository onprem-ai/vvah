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

"""On the deepagents route, auth wording on a retryable status must retry, not halt the scan."""

from __future__ import annotations

import pytest

from vvaharness.backends.llm import deepagents


class _StatusError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


@pytest.mark.parametrize("status", [429, 500, 502, 503, 504, 529])
def test_auth_wording_on_a_retryable_status_is_not_an_auth_failure(status):
    assert deepagents._auth_failure(_StatusError(status, "upstream says: unauthorized")) is None


def test_a_401_is_an_auth_failure():
    assert deepagents._auth_failure(_StatusError(401, "nope")) == (401, "nope")


def test_auth_wording_on_a_403_is_an_auth_failure():
    assert deepagents._auth_failure(_StatusError(403, "invalid api key")) is not None
