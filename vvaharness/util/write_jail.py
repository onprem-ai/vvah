# Copyright 2026 Visa, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""PreToolUse hook for `via: cli` fix mode: blocks an edit whose target resolves outside the repo."""
# The CLI confines writes by path, so a symlink escapes it; this applies the `via: sdk` gate's check.
# It runs once per write, so it imports only light `vvaharness.util` modules.
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from functools import cache
from pathlib import Path

from vvaharness.util.git_paths import is_git_metadata
from vvaharness.util.paths import resolve_within_root

#: The CLI's file-mutation tools; the hook's matcher names each one
WRITE_TOOLS = ("Edit", "Write", "MultiEdit", "NotebookEdit")
_PATH_KEYS = ("file_path", "path", "notebook_path")
#: The CLI blocks a tool call only on this exit code; any other failure lets the call run
_BLOCK = 2
#: Seconds the CLI waits for the hook; a check this small finishes in well under one
_HOOK_TIMEOUT_S = 60
_PROBE_TIMEOUT_S = 30


def hook_command(root: Path) -> str:
    """The shell command the CLI runs for each write under *root*."""
    # -I: the CLI runs hooks with the scanned repo as cwd, and a plain -m would import a
    # `vvaharness` package that repo ships before ours
    argv = [sys.executable, "-I", "-m", "vvaharness.util.write_jail", str(root)]
    return subprocess.list2cmdline(argv) if os.name == "nt" else shlex.join(argv)


def hook_settings(root: str | Path) -> str:
    """The `--settings` JSON that registers the jail for *root*; raises when the hook cannot block."""
    real_root = Path(root).resolve()
    command = hook_command(real_root)
    _require_blocking(command, str(real_root))
    return json.dumps({"hooks": {"PreToolUse": [{
        "matcher": "|".join(WRITE_TOOLS),
        "hooks": [{"type": "command", "command": command, "timeout": _HOOK_TIMEOUT_S}],
    }]}})


@cache
def _require_blocking(command: str, root: str) -> None:
    """Run *command* once on a write outside *root*; a hook that cannot start would let every write through."""
    probe = {"tool_name": "Write",
             "tool_input": {"file_path": str(Path(root).parent / ".vvaharness-write-jail-probe")}}
    try:
        result = subprocess.run(command, shell=True, input=json.dumps(probe), text=True,  # noqa: S602 — our own quoted argv
                                capture_output=True, cwd=root, timeout=_PROBE_TIMEOUT_S,
                                check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"the via:cli write jail could not start ({type(exc).__name__}); "
                           "refusing to grant Edit/Write without it.") from exc
    if result.returncode != _BLOCK:
        raise RuntimeError(
            f"the via:cli write jail did not block a write outside the repository (exit "
            f"{result.returncode}: {result.stderr.strip()[:200]!r}); refusing to grant "
            "Edit/Write without it.")


def refusal(root: Path, payload: dict) -> str | None:
    """Why the write in hook *payload* is refused, or None to leave it to the CLI's own checks."""
    tool_name = payload.get("tool_name") or ""
    tool_input = payload.get("tool_input") or {}
    raw = next((tool_input[key] for key in _PATH_KEYS if tool_input.get(key)), None)
    resolved = resolve_within_root(root, raw)
    if resolved is None:
        return (f"{tool_name} target {raw!r} is outside the repository root, unresolvable, "
                f"or a symlink — edits are confined to {root}")
    if is_git_metadata(resolved.relative_to(root)):
        return (f"{tool_name} target {raw!r} is version-control metadata (.git), which "
                "remediation never edits.")
    return None


def main(argv: list[str]) -> int:
    """Hook entry point: exit 0 to let the CLI decide, ``_BLOCK`` with the reason on stderr to refuse."""
    try:
        reason = refusal(Path(argv[1]).resolve(), json.load(sys.stdin))
    except Exception as exc:  # noqa: BLE001 — a gate must fail closed, not open
        reason = (f"the write jail could not evaluate this call ({type(exc).__name__}) and "
                  "denies it as a precaution.")
    if reason is None:
        return 0
    print(reason, file=sys.stderr)
    return _BLOCK


if __name__ == "__main__":
    sys.exit(main(sys.argv))
