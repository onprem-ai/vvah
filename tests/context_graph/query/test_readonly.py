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

from __future__ import annotations

import pytest

from vvaharness.context_graph_sdk.errors import QueryValidationError
from vvaharness.context_graph_sdk.query.readonly import validate_readonly_cypher


@pytest.mark.parametrize(
    "query",
    [
        "MATCH (n) RETURN n",
        "RETURN 'CREATE SET CALL' AS text",
        'RETURN "DELETE" AS text',
        "MATCH (n) RETURN n.`SET`",
        "/* CREATE (:Bad) */ MATCH (n) RETURN n",
        "// DELETE n\nMATCH (n) RETURN n;",
        "MATCH (n) WHERE EXISTS { MATCH (n)-[:CALLS]->(m) RETURN m } RETURN n",
    ],
)
def test_validator_accepts_legal_readonly_text(query: str) -> None:
    validate_readonly_cypher(query)


@pytest.mark.parametrize(
    "query",
    [
        "CREATE (:Bad)",
        "MATCH (n) SET n.x = 1 RETURN n",
        "MATCH (n) RETURN n; CREATE (:Bad)",
        "CALL db.schema()",
        "SHOW DATABASES",
        "MATCH (n) RETURN n; MATCH (m) RETURN m",
        "MATCH (n) RETURN 'unterminated",
    ],
)
def test_validator_rejects_writes_admin_procedures_and_malformed_lexing(query: str) -> None:
    with pytest.raises(QueryValidationError):
        validate_readonly_cypher(query)
