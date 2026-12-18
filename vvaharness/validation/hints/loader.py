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

"""Load per-CWE adversarial bypass hints from an operator-supplied ``validator_hints.yaml``."""
# Hints steer the S11 panel, so they are read only from operator-controlled locations: the active
# profile's directory first, then the shipped/configured ``inputs/`` dir. Never cwd — inside a
# sandbox cwd is the scanned target, which could plant its own hints. An absent file means no
# hints, and a malformed one is ignored with a warning rather than aborting.
from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict

from vvaharness.validation.constants.artifacts import (
    INPUTS_DIRNAME,
    VALIDATOR_HINTS_FILENAME,
)

#: The active profile's directory, set by the validate CLI once the config path is resolved.
_CONFIG_DIR: Path | None = None


def _shipped_path() -> Path:
    """The shipped/configured hints file, via the resolver the remediation rules already use."""
    # ``locate_rule`` searches the source checkout's ``inputs/``, then
    # ``<sys.prefix>/share/vvaharness/rules``, then the ``inputs_dir`` ``vvaharness setup``
    # recorded.
    # Imported here: `remediation_agent.__init__` pulls ~130 modules, and this is a cold path.
    from vvaharness.remediation_agent.rule_paths import locate_rule

    return locate_rule(VALIDATOR_HINTS_FILENAME, __file__)


def _candidate_paths() -> tuple[Path, ...]:
    """Trusted hints locations, most specific first; cwd is never one of them."""
    if _CONFIG_DIR is None:
        return (_shipped_path(),)
    return (
        _CONFIG_DIR / INPUTS_DIRNAME / VALIDATOR_HINTS_FILENAME,
        _CONFIG_DIR / VALIDATOR_HINTS_FILENAME,
        _shipped_path(),
    )


def _hints_path() -> Path | None:
    """The first trusted hints file that exists, or None when the operator supplied none."""
    return next((path for path in _candidate_paths() if path.is_file()), None)


def _parse_hints(path: Path) -> dict[str, object] | None:
    """Parse a hints YAML mapping, or None when the file is unreadable / malformed."""
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return None
    return loaded if isinstance(loaded, dict) else {}


def _resolve_raw() -> dict[str, object]:
    """Return the raw hints mapping from a trusted location; empty when absent or malformed."""
    path = _hints_path()
    if path is None:
        return {}  # optional operator input — run without per-CWE bypass hints
    raw = _parse_hints(path)
    if raw is None:
        print(
            "validate: ignoring malformed hints file; "
            "proceeding without per-CWE bypass hints"
        )
        return {}
    return raw


class CweHints(BaseModel):
    """Map of CWE identifier to a list of adversarial bypass hints."""

    model_config = ConfigDict(extra="ignore")

    hints: dict[str, list[str]]

    @classmethod
    def load(cls) -> CweHints:
        """Load hints from the profile dir or shipped inputs/; empty when absent or malformed."""
        raw = _resolve_raw()
        cleaned: dict[str, list[str]] = {}
        for key, val in raw.items():
            if isinstance(key, str) and isinstance(val, list):
                cleaned[key.strip()] = [str(h) for h in val]
        return cls(hints=cleaned)


_REGISTRY: CweHints | None = None


def _registry() -> CweHints:
    """Return the singleton loaded registry (lazy)."""
    global _REGISTRY  # singleton registry — intentional module-level state
    if _REGISTRY is None:
        _REGISTRY = CweHints.load()
    return _REGISTRY


def use_hints_dir(config_dir: Path | str | None) -> None:
    """Anchor hints to *config_dir* (the active profile's dir); drops the cached registry."""
    global _CONFIG_DIR, _REGISTRY  # module-level state, set once per invocation by the validate CLI
    _CONFIG_DIR = Path(config_dir) if config_dir is not None else None
    _REGISTRY = None


def hints_for(category: str) -> list[str]:
    """Return bypass hints for a CWE category string, or [] if unknown."""
    reg = _registry()
    direct = reg.hints.get(category.strip())
    if direct is not None:
        return direct
    # Try prefix match for "CWE-89: SQL Injection" style category strings
    prefix = category.split(":")[0].strip()
    return reg.hints.get(prefix, [])
