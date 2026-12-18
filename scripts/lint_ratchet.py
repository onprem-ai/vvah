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

"""CI gate: fail only on lint/type findings a change introduces.

Runs each tool on HEAD and on the merge-base with ``--base``, then diffs the
findings as multisets keyed on (path, code, message) -- line numbers are left
out so unrelated edits that shift code don't count as new findings. Without
``--base`` it reports HEAD's totals and never fails.

Run from the repo root, e.g.
``python scripts/lint_ratchet.py --tool ruff --tool pyflakes --base origin/main``.
"""

from __future__ import annotations

import argparse
import collections
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
from typing import NamedTuple


class Finding(NamedTuple):
    path: str
    line: int
    code: str
    message: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.path, self.code, self.message)


def _run(args: list[str], cwd: pathlib.Path) -> str:
    proc = subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=False)
    # ruff/pyflakes/pyright exit 1 when they report findings; anything else is a crash.
    if proc.returncode not in (0, 1):
        sys.exit(f"{' '.join(args)} failed in {cwd} (exit {proc.returncode}):\n{proc.stderr}")
    return proc.stdout


def _rel(path: str, root: pathlib.Path) -> str:
    return os.path.relpath(os.path.realpath(path), os.path.realpath(root))


def ruff(root: pathlib.Path) -> list[Finding]:
    # Only packages that opted into the standard carry a ruff.toml; a root config is
    # deliberately absent (see pyproject.toml).
    configs = _run(["git", "ls-files", "*ruff.toml"], root).split()
    paths = sorted({str(pathlib.Path(c).parent) for c in configs})
    if not paths:
        return []
    out = _run([sys.executable, "-m", "ruff", "check", "--output-format", "json",
                "--exit-zero", *paths], root)
    return [Finding(_rel(d["filename"], root), d["location"]["row"], d["code"] or "",
                    d["message"]) for d in json.loads(out or "[]")]


def pyflakes(root: pathlib.Path) -> list[Finding]:
    out = _run([sys.executable, "-m", "pyflakes", "vvaharness", "tests"], root)
    findings = []
    for line in out.splitlines():
        path, lineno, rest = line.split(":", 2)
        message = rest.split(" ", 1)[1] if rest[:1].isdigit() else rest
        findings.append(Finding(path, int(lineno), "", message.strip()))
    return findings


def pyright(root: pathlib.Path) -> list[Finding]:
    out = _run([sys.executable, "-m", "pyright", "--outputjson"], root)
    return [Finding(_rel(d["file"], root), d["range"]["start"]["line"] + 1,
                    d.get("rule", ""), d["message"].splitlines()[0])
            for d in json.loads(out)["generalDiagnostics"] if d["severity"] == "error"]


TOOLS = {"ruff": ruff, "pyflakes": pyflakes, "pyright": pyright}


def _base_tree(base: str, stack: list[str]) -> pathlib.Path:
    merge_base = _run(["git", "merge-base", base, "HEAD"], pathlib.Path.cwd()).strip()
    if not merge_base:
        sys.exit(f"no merge-base between {base} and HEAD")
    tree = pathlib.Path(tempfile.mkdtemp(prefix="lint-ratchet-"))
    _run(["git", "worktree", "add", "--detach", "--force", str(tree), merge_base],
         pathlib.Path.cwd())
    stack.append(str(tree))
    # pyright resolves imports through ./.venv (pyproject.toml's venvPath/venv).
    venv = pathlib.Path.cwd() / ".venv"
    if venv.exists():
        (tree / ".venv").symlink_to(venv)
    print(f"base: {base} -> merge-base {merge_base[:12]}")
    return tree


def _annotate(finding: Finding, tool: str) -> str:
    message = finding.message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    title = f"{tool} {finding.code}".strip()
    return f"::error file={finding.path},line={finding.line},title={title}::{message}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tool", action="append", choices=sorted(TOOLS), required=True)
    parser.add_argument("--base", default="", help="git rev to compare against; empty = report only")
    args = parser.parse_args()
    # `python -m <tool>` for a missing tool exits 1 with empty stdout, which reads as no findings.
    missing = [tool for tool in args.tool if importlib.util.find_spec(tool) is None]
    if missing:
        sys.exit(f"not installed for {sys.executable}: {', '.join(missing)}")

    head_root = pathlib.Path.cwd()
    worktrees: list[str] = []
    rows, new_total = [], 0
    try:
        base_root = _base_tree(args.base, worktrees) if args.base else None
        for tool in args.tool:
            head = TOOLS[tool](head_root)
            if base_root is None:
                rows.append((tool, "–", len(head), "–", "–"))
                continue
            base = TOOLS[tool](base_root)
            remaining = collections.Counter(f.key for f in base)
            new = []
            for finding in head:
                if remaining[finding.key]:
                    remaining[finding.key] -= 1
                else:
                    new.append(finding)
            for finding in new:
                print(_annotate(finding, tool))
            rows.append((tool, len(base), len(head), len(new), sum(remaining.values())))
            new_total += len(new)
    finally:
        for tree in worktrees:
            _run(["git", "worktree", "remove", "--force", tree], head_root)

    table = ["| Tool | Base | Head | New | Fixed |", "|---|---|---|---|---|"]
    table += [f"| `{t}` | {b} | {h} | {n} | {f} |" for t, b, h, n, f in rows]
    print("\n".join(table))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("\n".join(table) + "\n")
    if new_total:
        print(f"{new_total} new finding(s) introduced by this change.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
