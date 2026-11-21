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

import textwrap
from pathlib import Path

from vvaharness.context_graph_sdk.project import (
    BuildProcessRecord,
    DependencyRecord,
    ProjectConfig,
    load_project_config,
)


def load(tmp_path: Path, files: dict[str, str]) -> ProjectConfig:
    for relative, content in files.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content))
    return load_project_config(tmp_path, sorted(files))


def dependency_names(config: ProjectConfig, source: str) -> list[str]:
    return [dep.name for dep in config.dependencies if dep.source == source]


def test_go_module_dependencies_and_workspace(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "go.mod": """\
                module example.com/demo

                go 1.22

                require (
                \tgithub.com/pkg/errors v0.9.1
                \tgithub.com/old/name v1.0.0 // indirect
                )

                require github.com/single/dep v2.0.0

                replace github.com/old/name => github.com/new/name v1.5.0
            """,
            "go.work": """\
                go 1.22

                use (
                \t./service
                \t./library
                )
            """,
        },
    )
    deps = {dep.name: dep.version for dep in config.dependencies}
    assert deps == {
        "github.com/pkg/errors": "v0.9.1",
        "github.com/new/name": "v1.5.0",
        "github.com/single/dep": "v2.0.0",
    }
    by_source = {manifest.source: manifest for manifest in config.manifests}
    assert by_source["go.mod"].name == "example.com/demo"
    assert by_source["go.work"].workspaces == ("./service", "./library")


def test_package_json_scopes_workspaces_and_vscode_skip(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "package.json": """\
                {
                  "name": "demo",
                  "version": "1.2.3",
                  "workspaces": ["packages/*", "app"],
                  "dependencies": {"react": "^18.0.0"},
                  "devDependencies": {"vitest": "^1.0.0"},
                  "peerDependencies": {"react-dom": "^18.0.0"},
                  "optionalDependencies": {"fsevents": "^2.0.0"}
                }
            """,
            "extension/package.json": """\
                {"name": "ext", "engines": {"vscode": "^1.80.0"},
                 "dependencies": {"skip-me": "1.0.0"}}
            """,
            "pnpm-workspace.yaml": """\
                packages:
                  - "packages/*"   # comment
                  - 'tools'
            """,
        },
    )
    scoped = {dep.name: (dep.dev, dep.scope) for dep in config.dependencies}
    assert scoped == {
        "react": (False, ""),
        "vitest": (True, "dev"),
        "react-dom": (True, "peer"),
        "fsevents": (True, "optional"),
    }
    manifests = {manifest.source: manifest for manifest in config.manifests}
    assert manifests["package.json"].workspaces == ("packages/*", "app")
    assert manifests["pnpm-workspace.yaml"].workspaces == ("packages/*", "tools")
    assert "extension/package.json" not in manifests


def test_python_requirements_and_pyproject(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "requirements.txt": """\
                requests>=2.28.0  # http client
                flask[async]==2.3.0
                pinned ; python_version >= "3.11"
                -r extra/more.txt
                --index-url https://example.com/simple
                multi\\
                line==1.0
            """,
            "extra/more.txt": "extra-package~=0.5\n",
            "pyproject.toml": """\
                [project]
                name = "demo"
                version = "0.1.0"
                dependencies = ["pydantic>=2.0"]

                [project.optional-dependencies]
                dev = ["pytest>=8.0"]

                [tool.uv.workspace]
                members = ["libs/*"]
            """,
        },
    )
    requirement_names = dependency_names(config, "requirements.txt")
    assert requirement_names == ["requests", "flask", "pinned", "extra-package", "multiline"]
    pyproject = {dep.name: dep for dep in config.dependencies if dep.source == "pyproject.toml"}
    assert pyproject["pydantic"].version == ">=2.0"
    assert pyproject["pytest"].dev and pyproject["pytest"].scope == "dev"
    manifest = next(m for m in config.manifests if m.source == "pyproject.toml")
    assert manifest.name == "demo" and manifest.workspaces == ("libs/*",)


def test_poetry_dependencies(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "pyproject.toml": """\
                [tool.poetry]
                name = "poetry-demo"
                version = "2.0.0"

                [tool.poetry.dependencies]
                python = "^3.11"
                httpx = {version = "^0.27", extras = ["http2"]}

                [tool.poetry.group.dev.dependencies]
                ruff = "^0.4"
            """,
        },
    )
    deps = {dep.name: dep for dep in config.dependencies}
    assert "python" not in deps
    assert deps["httpx"].version == "^0.27"
    assert deps["ruff"].dev
    assert config.manifests[0].name == "poetry-demo"


def test_rust_cargo(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "Cargo.toml": """\
                [package]
                name = "demo"
                version = "0.3.0"

                [workspace]
                members = ["crates/core"]

                [dependencies]
                serde = "1.0"
                tokio = { version = "1.28", features = ["full"] }
                local-path = { path = "../local" }

                [dev-dependencies]
                insta = "1.34"

                [build-dependencies]
                cc = "1.0"
            """,
        },
    )
    deps = {dep.name: (dep.version, dep.dev, dep.scope) for dep in config.dependencies}
    assert deps == {
        "serde": ("1.0", False, ""),
        "tokio": ("1.28", False, ""),
        "insta": ("1.34", True, "dev"),
        "cc": ("1.0", True, "build"),
    }
    assert config.manifests[0].workspaces == ("crates/core",)


def test_maven_pom(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "pom.xml": """\
                <project xmlns="http://maven.apache.org/POM/4.0.0">
                  <parent>
                    <groupId>com.example</groupId>
                    <version>3.1.0</version>
                  </parent>
                  <artifactId>demo</artifactId>
                  <properties>
                    <guava.version>33.0.0</guava.version>
                  </properties>
                  <modules>
                    <module>core</module>
                    <module>web</module>
                  </modules>
                  <dependencies>
                    <dependency>
                      <groupId>com.google.guava</groupId>
                      <artifactId>guava</artifactId>
                      <version>${guava.version}</version>
                    </dependency>
                    <dependency>
                      <groupId>org.junit</groupId>
                      <artifactId>junit5</artifactId>
                      <scope>test</scope>
                    </dependency>
                    <dependency>
                      <groupId>${unresolved.group}</groupId>
                      <artifactId>skipped</artifactId>
                    </dependency>
                    <dependency>
                      <groupId>javax</groupId>
                      <artifactId>provided-api</artifactId>
                      <scope>provided</scope>
                    </dependency>
                  </dependencies>
                </project>
            """,
        },
    )
    deps = {dep.name: dep for dep in config.dependencies}
    assert deps["com.google.guava:guava"].version == "33.0.0"
    assert deps["org.junit:junit5"].dev and deps["org.junit:junit5"].scope == "test"
    assert "${unresolved.group}:skipped" not in deps
    assert "javax:provided-api" not in deps
    manifest = config.manifests[0]
    assert manifest.name == "demo"
    assert manifest.version == "3.1.0"
    assert manifest.workspaces == ("core", "web")


def test_gradle_settings_build_and_lockfile(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "settings.gradle": """\
                // include(":commented")
                rootProject.name = "demo"
                include(":core", ":plugins:web")
                include ':cli'
            """,
            "build.gradle": """\
                dependencies {
                    implementation "com.squareup.okhttp3:okhttp:4.12.0"
                    testImplementation("org.mockito:mockito-core:5.10.0")
                    implementation "org.example:interp:$version"
                    kapt 'com.google.dagger:dagger-compiler:2.51'
                }
            """,
            "gradle.lockfile": """\
                # comment
                com.fasterxml.jackson.core:jackson-databind:2.17.0=compileClasspath,runtimeClasspath
                org.assertj:assertj-core:3.25.0=testCompileClasspath
                empty=
            """,
        },
    )
    manifest = next(m for m in config.manifests if m.source == "settings.gradle")
    assert manifest.workspaces == ("core", "plugins/web", "cli")
    deps = {dep.name: dep for dep in config.dependencies}
    assert deps["com.squareup.okhttp3:okhttp"].version == "4.12.0"
    assert deps["org.mockito:mockito-core"].dev
    assert deps["com.google.dagger:dagger-compiler"].scope == "build"
    assert "org.example:interp" not in deps
    assert deps["com.fasterxml.jackson.core:jackson-databind"].dev is False
    assert deps["org.assertj:assertj-core"].dev and deps["org.assertj:assertj-core"].scope == "test"


def test_sbt_dependencies(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "build.sbt": """\
                libraryDependencies ++= Seq(
                  "org.typelevel" %% "cats-core" % "2.10.0",
                  "org.scalatest" %% "scalatest" % "3.2.18" % "test",
                  notADependency
                )
            """,
        },
    )
    deps = {dep.name: dep for dep in config.dependencies}
    assert deps["org.typelevel:cats-core"].version == "2.10.0"
    assert deps["org.scalatest:scalatest"].dev
    assert len(deps) == 2


def test_dotnet_csproj_and_solution(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "Demo/Demo.csproj": """\
                <Project Sdk="Microsoft.NET.Sdk">
                  <ItemGroup>
                    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
                    <PackageReference Update="Legacy.Pkg" Version="1.0.0" />
                    <PackageReference Include="Serilog"><Version>3.1.1</Version></PackageReference>
                    <PackageReference Include="$(SkipVariable)" Version="1.0.0" />
                  </ItemGroup>
                </Project>
            """,
            "Demo.sln": (
                "Microsoft Visual Studio Solution File, Format Version 12.00\n"
                'Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "Demo", '
                '"Demo\\Demo.csproj", "{GUID}"\n'
                "EndProject\n"
            ),
        },
    )
    deps = {dep.name: dep.version for dep in config.dependencies}
    assert deps == {
        "Newtonsoft.Json": "13.0.3",
        "Legacy.Pkg": "1.0.0",
        "Serilog": "3.1.1",
    }
    manifest = config.manifests[0]
    assert manifest.name == "Demo" and manifest.workspaces == ("Demo/Demo.csproj",)


def test_ruby_php_swift_vcpkg_families(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "Gemfile": """\
                source "https://rubygems.org"
                gem "rails", "~> 7.1"
                gem 'puma'
            """,
            "composer.json": """\
                {
                  "require": {"php": ">=8.2", "ext-json": "*", "monolog/monolog": "^3.0"},
                  "require-dev": {"phpunit/phpunit": "^11.0"}
                }
            """,
            "Package.swift": """\
                // swift-tools-version:5.9
                import PackageDescription
                let package = Package(
                    name: "DemoKit",
                    dependencies: [
                        .package(
                            url: "https://github.com/apple/swift-argument-parser.git",
                            from: "1.3.0"),
                        .package(url: "https://github.com/vapor/vapor.git", exact: "4.92.0")
                    ]
                )
            """,
            "vcpkg.json": """\
                {"dependencies": ["fmt", {"name": "boost-asio", "version>=": "1.84.0"}]}
            """,
        },
    )
    deps = {dep.name: dep for dep in config.dependencies}
    assert deps["rails"].version == "~> 7.1"
    assert deps["puma"].version == ""
    assert deps["monolog/monolog"].version == "^3.0"
    assert deps["phpunit/phpunit"].dev
    assert "php" not in deps and "ext-json" not in deps
    assert deps["swift-argument-parser"].version == "1.3.0"
    assert deps["vapor"].version == "4.92.0"
    assert deps["fmt"].version == ""
    assert deps["boost-asio"].version == "1.84.0"
    assert next(m for m in config.manifests if m.source == "Package.swift").name == "DemoKit"


def test_makefile_high_signal_targets(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "Makefile": """\
                VAR := value
                build: deps
                \tgo build ./...
                test lint:
                \tgo test ./...
                obscure-target:
                \techo skip
                .PHONY: build test lint
            """,
        },
    )
    assert config.build_processes == [
        BuildProcessRecord("build", "Makefile", "make", "make build"),
        BuildProcessRecord("test", "Makefile", "make", "make test"),
        BuildProcessRecord("lint", "Makefile", "make", "make lint"),
    ]


def test_malformed_manifests_are_isolated(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "package.json": "{not valid json",
            "Cargo.toml": "[package\nbroken",
            "pom.xml": "<project><unclosed></project>",
            "vcpkg.json": '{"dependencies": "not-a-list"}',
            "go.mod": "module example.com/still-works\n",
        },
    )
    assert config.dependencies == []
    assert [manifest.name for manifest in config.manifests] == ["example.com/still-works"]


def test_workspace_package_json_without_name_uses_root_name(tmp_path: Path) -> None:
    config = load(tmp_path, {"package.json": '{"workspaces": ["packages/*"]}'})
    manifest = config.manifests[0]
    assert manifest.name == tmp_path.name
    assert manifest.workspaces == ("packages/*",)


def test_same_name_multi_section_package_json_keeps_production_record(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "package.json": """\
                {
                  "name": "demo",
                  "dependencies": {"shared": "^1.0.0"},
                  "devDependencies": {"shared": "^2.0.0", "only-dev": "^1.0.0"},
                  "peerDependencies": {"shared": "^3.0.0"},
                  "optionalDependencies": {"shared": "^4.0.0"}
                }
            """,
        },
    )
    shared = [dep for dep in config.dependencies if dep.name == "shared"]
    assert shared == [DependencyRecord("shared", "^1.0.0", "package.json")]
    assert any(dep.name == "only-dev" and dep.dev for dep in config.dependencies)


def test_cross_variant_requirements_production_wins(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "requirements-dev.txt": "shared==9.9\ndev-only==1.0\n",
            "requirements-prod.txt": "shared==1.0\n",
        },
    )
    records = {dep.name: dep.version for dep in config.dependencies}
    assert records == {"shared": "==1.0", "dev-only": "==1.0"}


def test_duplicate_requirements_and_pom_entries_collapse(tmp_path: Path) -> None:
    config = load(
        tmp_path,
        {
            "requirements.txt": "requests>=2.28\nrequests==2.31\n-r more.txt\n",
            "more.txt": "requests<3\n",
            "pom.xml": """\
                <project>
                  <groupId>com.example</groupId>
                  <artifactId>demo</artifactId>
                  <version>1.0</version>
                  <dependencies>
                    <dependency>
                      <groupId>com.google.guava</groupId>
                      <artifactId>guava</artifactId>
                      <version>33.0.0</version>
                    </dependency>
                  </dependencies>
                  <dependencyManagement>
                    <dependencies>
                      <dependency>
                        <groupId>com.google.guava</groupId>
                        <artifactId>guava</artifactId>
                        <version>32.0.0</version>
                      </dependency>
                    </dependencies>
                  </dependencyManagement>
                </project>
            """,
        },
    )
    requirement_records = [dep for dep in config.dependencies if dep.name == "requests"]
    assert requirement_records == [DependencyRecord("requests", ">=2.28", "requirements.txt")]
    guava = [dep for dep in config.dependencies if dep.name == "com.google.guava:guava"]
    assert guava == [DependencyRecord("com.google.guava:guava", "33.0.0", "pom.xml")]


def test_manifest_reader_rejects_external_symlink(tmp_path: Path) -> None:
    outside = tmp_path.parent / f"{tmp_path.name}-outside.json"
    outside.write_text('{"name": "outside", "dependencies": {"escape": "1"}}')
    (tmp_path / "package.json").symlink_to(outside)
    try:
        config = load_project_config(tmp_path, ["package.json"])
        assert config.dependencies == []
        assert config.manifests == []
    finally:
        outside.unlink()


def test_manifest_include_must_have_been_walked(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("-r ignored/extra.txt\nkept==1\n")
    (tmp_path / "ignored").mkdir()
    (tmp_path / "ignored/extra.txt").write_text("escaped==1\n")
    config = load_project_config(tmp_path, ["requirements.txt"])
    assert dependency_names(config, "requirements.txt") == ["kept"]


def test_recursive_tsconfig_extends_uses_only_discovered_files(tmp_path: Path) -> None:
    files = {
        "tsconfig.json": '{"extends": "configs/base"}',
        "configs/base.json": '{"extends": "../shared", "compilerOptions": {}}',
        "shared.json": '{"compilerOptions": {"baseUrl": "src", "paths": {"@/*": ["lib/*"]}}}',
    }
    config = load(tmp_path, files)
    assert config.resolution.ts_config_base_url == "src"
    assert config.resolution.ts_config_paths == (("@/*", ("lib/*",)),)


def test_dependency_records_are_deterministic(tmp_path: Path) -> None:
    files = {
        "go.mod": "module demo\nrequire a.example/x v1.0.0\n",
        "package.json": '{"name": "demo", "dependencies": {"b": "1", "a": "2"}}',
    }
    first = load(tmp_path, files)
    second = load_project_config(tmp_path, sorted(files))
    assert first.dependencies == second.dependencies
    assert first.dependencies[0] == DependencyRecord("a.example/x", "v1.0.0", "go.mod")
