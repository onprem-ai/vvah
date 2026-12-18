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

"""Inject Claude runtime config files into a validation workspace."""

from __future__ import annotations

import shutil
from pathlib import Path

from vvaharness.util import logs
from vvaharness.validation.constants.artifacts import CLAUDE_DIRNAME, LOGGING_DIRNAME

log = logs.get_logger(__name__)

_PKG_ROOT = Path(__file__).resolve().parent.parent
CLAUDE_CONFIG_SOURCE = _PKG_ROOT / "claude_config"


def _inject_hooks(dest_claude: Path) -> None:
    """Copy transcript-capture hook into dest_claude/hooks/."""
    hooks_logging = dest_claude / "hooks" / LOGGING_DIRNAME
    hooks_logging.mkdir(parents=True)
    src_transcript = CLAUDE_CONFIG_SOURCE / "hooks" / LOGGING_DIRNAME / "capture_transcript.sh"
    if src_transcript.exists():
        dest_transcript = hooks_logging / "capture_transcript.sh"
        shutil.copy2(src_transcript, dest_transcript)
        dest_transcript.chmod(0o755)


def inject_claude_config(workspace_dir: Path) -> None:
    """Inject the .claude/ settings and hooks into the workspace, replacing the target's own."""
    # No rules/ or skills/: every persona gets its rules inline in its system prompt, on every
    # route, and the scoring is host-side code the sessions never see.
    try:
        dest_claude = workspace_dir / CLAUDE_DIRNAME
        if dest_claude.exists():
            shutil.rmtree(dest_claude)
        dest_claude.mkdir(parents=True)
        _inject_hooks(dest_claude)
        shutil.copy2(
            CLAUDE_CONFIG_SOURCE / "settings.json",
            dest_claude / "settings.json",
        )
    except OSError:
        log.exception("Failed to inject claude config into %s", workspace_dir)
        raise
