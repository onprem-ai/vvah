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

from vvaharness.context_graph_sdk.discovery import detect_language, is_documentation_file

ALL_CONFIGURATIONS = [
    ("main.go", "go"),
    ("app.ts", "typescript"),
    ("view.tsx", "tsx"),
    ("index.js", "javascript"),
    ("module.py", "python"),
    ("Main.java", "java"),
    ("lib.rs", "rust"),
    ("core.c", "c"),
    ("engine.cpp", "cpp"),
    ("model.rb", "ruby"),
    ("index.php", "php"),
    ("App.kt", "kotlin"),
    ("View.swift", "swift"),
    ("widget.dart", "dart"),
    ("Service.cs", "csharp"),
    ("Build.scala", "scala"),
    ("Token.sol", "solidity"),
]


@pytest.mark.parametrize(("filename", "language"), ALL_CONFIGURATIONS)
def test_all_seventeen_configurations_detected(filename: str, language: str) -> None:
    assert detect_language(filename) == language


def test_extension_overrides_and_supporting_languages() -> None:
    assert detect_language("header.h") == "cpp"
    assert detect_language("impl.inl") == "cpp"
    assert detect_language("Makefile") == "make"
    assert detect_language("GNUmakefile") == "make"
    assert detect_language("build.sbt") == "scala"
    assert detect_language("build.gradle") == "groovy"
    assert detect_language("Dockerfile") == "dockerfile"
    assert detect_language("config.yaml") == "yaml"
    assert detect_language("schema.proto") == "protobuf"
    assert detect_language("script.sh") == "bash"
    assert detect_language("unknown.xyz") == ""


def test_documentation_detection() -> None:
    assert is_documentation_file("README.md")
    assert is_documentation_file("readme")
    assert is_documentation_file("CONTRIBUTING")
    assert is_documentation_file("docs/anything.md")
    assert is_documentation_file("guides/setup.rst")
    assert is_documentation_file("getting-started.txt")
    assert is_documentation_file("USAGE_notes.md")
    assert not is_documentation_file("readme_parser.go")
    assert not is_documentation_file("docs/main.go")
    assert not is_documentation_file("src/module.py")
    assert not is_documentation_file("notes.md")
