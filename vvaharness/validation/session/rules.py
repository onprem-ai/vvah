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

"""Read the bundled persona rules as prompt text, for every route."""

from __future__ import annotations

import re

from vvaharness.validation.session import config_inject

# The rules files open with an HTML licence comment that must not reach the model.
_LICENCE_COMMENT = re.compile(r"\A\s*<!--.*?-->\s*", re.DOTALL)

ADVERSARIAL_RULES = "adversarial-review.md"
GATE_CRITERIA = "gate-criteria.md"


def _rules_text(filename: str) -> str:
    """Return the body of a bundled rules file, licence comment stripped."""
    path = config_inject.CLAUDE_CONFIG_SOURCE / "rules" / filename
    if not path.is_file():
        raise FileNotFoundError(f"required claude_config rule missing at {path}")
    return _LICENCE_COMMENT.sub("", path.read_text(encoding="utf-8")).strip()


def persona_rules_text() -> str:
    """The adversarial-review rules and the gate criteria, for each persona's prompt."""
    return f"{_rules_text(ADVERSARIAL_RULES)}\n\n{_rules_text(GATE_CRITERIA)}"


__all__ = [
    "ADVERSARIAL_RULES",
    "GATE_CRITERIA",
    "persona_rules_text",
]
