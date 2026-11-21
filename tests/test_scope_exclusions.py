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

"""The built-in exclusions treat every supported language alike."""
from __future__ import annotations

import types
from pathlib import Path

import pytest

from vvaharness.scope.walk import _walk_repo

_CFG = types.SimpleNamespace(step1=types.SimpleNamespace(max_file_kb=1024))


def _scope(root: Path, files: list[str]) -> list[str]:
    for rel in files:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x\n", encoding="utf-8")
    return _walk_repo(str(root), _CFG)[0]


@pytest.mark.parametrize("test_file", [
    "src/LoginTests.kt", "src/LoginTest.scala", "src/LoginSpec.scala", "src/LoginSuite.scala",
    "lib/login_spec.rb", "lib/login_test.rb", "src/LoginTest.php", "Sources/LoginTests.swift",
    "lib/login_test.dart", "src/login_test.cc", "src/login_unittest.cpp", "src/Vault.t.sol",
])
def test_co_located_test_files_are_excluded_in_every_language(tmp_path: Path,
                                                              test_file: str) -> None:
    assert _scope(tmp_path, ["src/app.py", test_file]) == ["src/app.py"]


@pytest.mark.parametrize("generated", [
    "api/user_pb2.py", "api/user_pb2_grpc.py", "api/user.pb.go", "api/user.pb.cc",
    "Forms/Main.Designer.cs", "obj2/Model.g.cs", "client/api.generated.ts",
    "ui/Button.stories.tsx", "ui/__snapshots__/Button.test.tsx.snap",
    "Resources/Strings.resx", "locale/fr.po",
])
def test_generated_code_stories_snapshots_and_translations_are_excluded(
        tmp_path: Path, generated: str) -> None:
    assert _scope(tmp_path, ["src/app.py", generated]) == ["src/app.py"]


@pytest.mark.parametrize("cache_file", [
    ".gradle/8.4/checksums.bin.txt", ".dart_tool/package_config.json", ".build/debug.yaml",
    ".tox/py312/log.txt", ".svelte-kit/output.js", "third_party/zlib/zlib.c",
    "bower_components/jquery/jquery.js",
])
def test_tool_caches_and_copied_dependencies_are_excluded(tmp_path: Path,
                                                         cache_file: str) -> None:
    assert _scope(tmp_path, ["src/app.py", cache_file]) == ["src/app.py"]


@pytest.mark.parametrize(("build_file", "output"), [
    ("Api.csproj", "bin/Debug/Api.deps.json"),
    ("Api.csproj", "obj/Debug/Api.AssemblyInfo.cs"),
    ("foundry.toml", "out/Vault.sol/Vault.json"),
    ("Podfile", "Pods/Alamofire/Source/Session.swift"),
    ("hardhat.config.ts", "artifacts/contracts/Vault.json"),
    ("meson.build", "build/meson-info/intro.json"),
])
def test_build_output_beside_its_build_file_is_excluded(tmp_path: Path, build_file: str,
                                                        output: str) -> None:
    assert output not in _scope(tmp_path, [build_file, output])


@pytest.mark.parametrize("source", [
    "bin/deploy.sh", "obj/model.py", "out/report.py", "Pods/pod_spec.py",
    "artifacts/publish.py", "cache/redis_cache.py",
])
def test_a_folder_named_like_build_output_without_a_build_file_is_source(
        tmp_path: Path, source: str) -> None:
    assert _scope(tmp_path, [source]) == [source]
