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

from vvaharness.context_graph_sdk.extractors.records import ExtractionResult, FileExtraction, Import
from vvaharness.context_graph_sdk.models import LocalRelationshipType
from vvaharness.context_graph_sdk.project.config import ProjectConfig, ResolutionSettings
from vvaharness.context_graph_sdk.resolution.context import ResolutionContext, ResolutionResult
from vvaharness.context_graph_sdk.resolution.imports import resolve_imports


def run_imports(
    files: list[str],
    imports_by_file: dict[str, list[str]],
    languages: dict[str, str],
    settings: ResolutionSettings | None = None,
    folders: list[str] | None = None,
) -> set[tuple[str, str]]:
    extraction = ExtractionResult(
        tuple(
            (
                path,
                FileExtraction(
                    imports=tuple(Import(path, source) for source in imports_by_file.get(path, []))
                ),
            )
            for path in sorted(imports_by_file)
        )
    )
    config = ProjectConfig()
    if settings is not None:
        config.resolution = settings
    pairs = [(path, languages.get(path, "")) for path in files]
    context = ResolutionContext(pairs, folders or [], extraction, config)
    result = ResolutionResult()
    resolve_imports(context, result)
    return {
        (edge.source_local_id, edge.target_local_id)
        for edge in result.edges
        if edge.relationship is LocalRelationshipType.IMPORTS
    }


def test_go_module_and_package_imports() -> None:
    edges = run_imports(
        ["cmd/main.go", "internal/graph/types.go", "internal/graph/types_test.go"],
        {"cmd/main.go": ["example.com/demo/internal/graph", "fmt"]},
        {"cmd/main.go": "go"},
        ResolutionSettings(go_module_path="example.com/demo"),
    )
    # Non-test package file preferred; stdlib import unresolved.
    assert edges == {("file:cmd/main.go", "file:internal/graph/types.go")}


def test_ts_alias_baseurl_and_relative() -> None:
    settings = ResolutionSettings(
        ts_config_base_url="src",
        ts_config_paths=(("@/*", ("src/*",)),),
    )
    edges = run_imports(
        ["src/app.ts", "src/util/helper.ts", "src/components/index.ts", "src/base.ts"],
        {"src/app.ts": ["@/util/helper", "./base", "components"]},
        {"src/app.ts": "typescript"},
        settings,
    )
    assert edges == {
        ("file:src/app.ts", "file:src/util/helper.ts"),
        ("file:src/app.ts", "file:src/base.ts"),
        ("file:src/app.ts", "file:src/components/index.ts"),
    }


def test_python_dotted_relative_and_package_imports() -> None:
    edges = run_imports(
        ["pkg/app.py", "pkg/util.py", "pkg/sub/__init__.py", "core/models.py"],
        {"pkg/app.py": [".util", ".sub", "core.models"]},
        {"pkg/app.py": "python"},
    )
    assert edges == {
        ("file:pkg/app.py", "file:pkg/util.py"),
        ("file:pkg/app.py", "file:pkg/sub/__init__.py"),
        ("file:pkg/app.py", "file:core/models.py"),
    }


def test_jvm_package_wildcard_and_source_dirs() -> None:
    edges = run_imports(
        [
            "src/main/java/com/demo/util/Helper.java",
            "src/main/java/com/demo/App.java",
        ],
        {
            "src/main/java/com/demo/App.java": [
                "com.demo.util.Helper",
                "com.demo.util.*",
            ]
        },
        {"src/main/java/com/demo/App.java": "java"},
    )
    assert edges == {
        (
            "file:src/main/java/com/demo/App.java",
            "file:src/main/java/com/demo/util/Helper.java",
        )
    }


def test_rust_crate_super_and_mod_layout() -> None:
    edges = run_imports(
        ["src/lib.rs", "src/net/mod.rs", "src/net/tcp.rs", "src/util.rs"],
        {
            "src/net/tcp.rs": ["crate::util", "super::net", "self::helpers"],
            "src/lib.rs": ["crate::net::{tcp, udp}"],
        },
        {"src/net/tcp.rs": "rust", "src/lib.rs": "rust"},
    )
    assert ("file:src/net/tcp.rs", "file:src/util.rs") in edges
    assert ("file:src/lib.rs", "file:src/net/mod.rs") in edges


def test_csharp_namespace_and_root_namespace() -> None:
    edges = run_imports(
        ["Services/Orders.cs", "App.cs"],
        {"App.cs": ["Demo.Services.Orders"]},
        {"App.cs": "csharp"},
        ResolutionSettings(csharp_root_namespace="Demo"),
    )
    assert edges == {("file:App.cs", "file:Services/Orders.cs")}


def test_php_psr4_resolution() -> None:
    edges = run_imports(
        ["src/Http/Controller.php", "index.php"],
        {"index.php": ["App\\Http\\Controller"]},
        {"index.php": "php"},
        ResolutionSettings(
            composer_psr4=(("App\\", ("src/",)),),
        ),
    )
    assert edges == {("file:index.php", "file:src/Http/Controller.php")}


def test_ruby_require_paths_and_relative() -> None:
    edges = run_imports(
        ["lib/engine.rb", "app.rb", "helpers/util.rb"],
        {"app.rb": ["engine", "./helpers/util"]},
        {"app.rb": "ruby"},
    )
    assert edges == {
        ("file:app.rb", "file:lib/engine.rb"),
        ("file:app.rb", "file:helpers/util.rb"),
    }


def test_swift_target_and_sources_convention() -> None:
    edges = run_imports(
        ["Sources/Core/Engine.swift", "Packages/Extra/Item.swift", "App.swift"],
        {"App.swift": ["Core", "Extra"]},
        {"App.swift": "swift"},
        ResolutionSettings(swift_targets=(("Extra", "Packages/Extra"),)),
    )
    assert edges == {
        ("file:App.swift", "file:Sources/Core/Engine.swift"),
        ("file:App.swift", "file:Packages/Extra/Item.swift"),
    }


def test_unresolved_external_names_never_match_substring_similar_files() -> None:
    # A generic-fallback ecosystem (Scala) importing an external package must
    # not attach to a local file whose path merely contains the package name.
    edges = run_imports(
        ["thirdparty/akka/actor_utils.scala", "app.scala", "akka_actor_notes.scala"],
        {"app.scala": ["akka.actor"]},
        {"app.scala": "scala"},
    )
    assert edges == set()

    # A dedicated-resolver ecosystem (Python) importing an external package
    # skips the generic fallback entirely.
    python_edges = run_imports(
        ["my_requests_helpers.py", "app.py"],
        {"app.py": ["requests"]},
        {"app.py": "python"},
    )
    assert python_edges == set()


def test_folder_level_import_edges_and_determinism() -> None:
    files = ["a/one.py", "b/two.py"]
    first = run_imports(
        files,
        {"a/one.py": ["b.two"]},
        {"a/one.py": "python"},
        folders=["a", "b"],
    )
    assert first == {
        ("file:a/one.py", "file:b/two.py"),
        ("folder:a", "folder:b"),
    }
    assert first == run_imports(
        files, {"a/one.py": ["b.two"]}, {"a/one.py": "python"}, folders=["a", "b"]
    )
