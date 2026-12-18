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

"""norm_cwe canonicalises every spelling of a CWE id, and nothing that is not one."""

from __future__ import annotations

import pytest

from vvaharness.rules.cwe import norm_cwe


@pytest.mark.parametrize(("value", "expected"), [
    ("89", "CWE-89"), (89, "CWE-89"), (" 79 ", "CWE-79"), ("cwe_089", "CWE-89"),
    ("CWE-0089", "CWE-89"), ("CWE 22", "CWE-22"), ("CWE-89: SQL Injection", "CWE-89"),
    ("CWE-12345", "CWE-12345"),
])
def test_norm_cwe_canonicalises_every_spelling(value, expected):
    assert norm_cwe(value) == expected


@pytest.mark.parametrize("value", [None, "", "0", "CWE-0", "line 89", "A03:2021", "CWE-"])
def test_norm_cwe_returns_none_for_what_names_no_cwe(value):
    assert norm_cwe(value) is None
