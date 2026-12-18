<!--
Copyright 2026 Visa, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-->

# Helper scripts

These seven contributor scripts are not installed. Run each from the repository root as `uv run python scripts/<script>` after `uv sync` (use `python3` after `pip install -e .`).

| Script | What it does |
|---|---|
| `show_exclusions.py` | Prints the S1 exclusion rules, each tagged `builtin`, `config` or `both`, and the file-size limit. It reads a `./config.yaml` that git does not track, else the packaged default, plus the `config.local.yaml` beside it. It takes no flags. |
| `inspect_units.py --repo <path>` | Shows how S3 split a scan into units: risk rank, files, lines of code, sink tier, languages, threat, then threats with no unit. `--file <path>` finds the unit of a file. `--json [path]` writes the S1 context and units. |
| `context_graph.py analyze <path> [<project-id>]` | Runs the code-graph engine alone: no scan, no model call. `summary`, `schema`, `cypher`, `context` and `impact` reopen an analyzed project. Workspace: `--workspace <dir>` before the subcommand, else `$CONTEXT_GRAPH_WORKSPACE`, else a temp folder. One process owns a workspace at a time. See the [extraction development guide](../docs/graph-sdk/extraction-development.md). |
| `build_mitre_db.py` | Downloads the MITRE catalogs, rebuilds the reference database and rewrites `vvaharness/report/cwe_names.py`. Set `VVAHARNESS_MITRE_DB` to spare your own database. Run it after you change the pinned CWE or CAPEC version in `vvaharness/rules/cwe.py`, then commit that file. |
| `check_license_headers.py` | CI gate. Lists each `.py`, `.yml`, `.yaml` or `.md` file without the Apache-2.0 phrase, in `vvaharness/`, `tests/`, `scripts/`, `.github/`, `inputs/` and the top-level `.md` files (not `docs/`). |
| `check_version_consistency.py [--tag v<version>]` | CI gate. Fails if the version differs between `pyproject.toml`, `vvaharness/__init__.py` and one test literal. `--tag` also compares that tag and needs a `## [<version>]` heading in `CHANGELOG.md`. |
| `lint_ratchet.py --tool ruff --base origin/<branch>` | CI gate. Runs each `--tool` (`ruff`, `pyflakes` or `pyright`, repeatable) on `HEAD` and on the `--base` merge base in a temporary worktree. It fails only on findings the change adds, and never without `--base`. Needs the `dev` extra. |

## Before you run `inspect_units.py`

Run `vvaharness scan --repo <path> --stop-after s3` first (it spends tokens on S2). Then run the script with the same `--repo`: it reads that repository's latest scan with checkpoints. Pass `--scan-id <id>` or `--state-dir <path>` for another.

> [!NOTE]
> The script opens the state database through the product's store, which creates it or upgrades its schema. Use a scratch `VVAHARNESS_STATE_DIR`, and set it for the scan too (or pass `--state-dir`), or the script finds no checkpoints.
