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

import os
from collections.abc import Iterator
from pathlib import Path

import pytest


@pytest.fixture(scope="package", autouse=True)
def isolated_runtime_directory(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    """Keep ArcadeDB's hardcoded ./log output outside the repository."""
    original_directory = Path.cwd()
    original_error_file = os.environ.get("ARCADEDB_JVM_ERROR_FILE")
    runtime_directory = tmp_path_factory.mktemp("runtime")
    os.environ["ARCADEDB_JVM_ERROR_FILE"] = str(runtime_directory / "hs_err_pid%p.log")
    os.chdir(runtime_directory)
    try:
        yield
    finally:
        os.chdir(original_directory)
        if original_error_file is None:
            os.environ.pop("ARCADEDB_JVM_ERROR_FILE", None)
        else:
            os.environ["ARCADEDB_JVM_ERROR_FILE"] = original_error_file
