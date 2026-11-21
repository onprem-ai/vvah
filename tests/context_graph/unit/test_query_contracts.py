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

import json

import pytest

from vvaharness.context_graph_sdk import (
    ModelValidationError,
    ProjectId,
    QueryProtocolError,
    SnapshotId,
    SnapshotLocator,
    freeze_properties,
)
from vvaharness.context_graph_sdk.query import (
    QueryLimits,
    QueryWorkerRequest,
    QueryWorkerResult,
    TruncationReason,
    WorkerHealth,
    WorkerPoolLimits,
)
from vvaharness.context_graph_sdk.query.contracts import (
    MAX_QUERY_BYTES,
    MAX_QUERY_ROWS,
    MAX_REQUEST_BYTES,
)
from vvaharness.context_graph_sdk.query.protocol import (
    decode_request,
    decode_result,
    encode_request,
    encode_result,
)


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ((0.0, 1, 1, 1), "timeout"),
        ((1.0, 0, 1, 1), "memory"),
        ((1.0, 1, 0, 1), "row_limit"),
        ((1.0, 1, MAX_QUERY_ROWS + 1, 1), "row_limit"),
        ((1.0, 1, 1, MAX_QUERY_BYTES + 1), "byte_limit"),
    ],
)
def test_query_limits_reject_invalid_bounds(
    values: tuple[float, int, int, int], message: str
) -> None:
    with pytest.raises(ModelValidationError, match=message):
        QueryLimits(*values)


def test_worker_request_rejects_empty_or_oversized_query() -> None:
    locator = SnapshotLocator(ProjectId("alpha"), SnapshotId("s1"), "projects/alpha/s1")
    limits = QueryLimits(1.0, 1, 1, 1)
    with pytest.raises(ModelValidationError, match="cypher"):
        QueryWorkerRequest("r", locator, "", freeze_properties(), limits)
    with pytest.raises(ModelValidationError, match="serialized"):
        QueryWorkerRequest("r", locator, "x" * (MAX_REQUEST_BYTES + 1), freeze_properties(), limits)


def test_worker_request_bounds_complete_serialized_frame() -> None:
    locator = SnapshotLocator(ProjectId("alpha"), SnapshotId("s1"), "projects/alpha/s1")
    limits = QueryLimits(1.0, 1, 1, 1)
    with pytest.raises(ModelValidationError, match="serialized"):
        QueryWorkerRequest(
            "r",
            locator,
            "RETURN $value",
            freeze_properties({"value": "x" * MAX_REQUEST_BYTES}),
            limits,
        )
    request = QueryWorkerRequest(
        "r",
        locator,
        "RETURN $value",
        freeze_properties({"value": "small"}),
        limits,
    )
    assert request.encoded_size < MAX_REQUEST_BYTES


def test_worker_protocol_round_trip_is_deterministic() -> None:
    locator = SnapshotLocator(ProjectId("alpha"), SnapshotId("s1"), "projects/alpha/s1")
    request = QueryWorkerRequest(
        "request",
        locator,
        "RETURN $value",
        freeze_properties({"value": [1, "two"]}),
        QueryLimits(1.0, 1024, 10, 1024),
    )
    assert decode_request(encode_request(request)) == request
    result = QueryWorkerResult(
        "request",
        (freeze_properties({"value": 1}),),
        11,
        True,
        TruncationReason.ROWS,
    )
    assert decode_result(encode_result(result)) == result
    payload = json.loads(encode_request(request))
    payload["catalogPath"] = "forbidden"
    with pytest.raises(QueryProtocolError, match="unknown fields"):
        decode_request(json.dumps(payload).encode())


def test_worker_pool_limits_are_positive() -> None:
    assert WorkerPoolLimits(1).max_workers == 1
    with pytest.raises(ModelValidationError, match="max_workers"):
        WorkerPoolLimits(0)


def test_truncation_state_is_consistent() -> None:
    with pytest.raises(ModelValidationError, match="truncation"):
        QueryWorkerResult("r", (), 0, False, TruncationReason.ROWS)
    with pytest.raises(ModelValidationError, match="truncation"):
        QueryWorkerResult("r", (), 0, True, None)
    result = QueryWorkerResult("r", (), 10, True, TruncationReason.BYTES)
    assert result.truncated


def test_worker_health_rejects_negative_values() -> None:
    with pytest.raises(ModelValidationError, match="cannot be negative"):
        WorkerHealth(1, -1, 1, 1)
