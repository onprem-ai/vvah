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

"""The skills section a detection session sees, minus the skills its prompt already carries."""

from __future__ import annotations

from collections.abc import Sequence

from deepagents.backends.protocol import BackendProtocol
from deepagents.middleware.skills import SkillMetadata, SkillsMiddleware

# ruff: noqa: E501

DETECTION_SKILLS_PROMPT = """## Further skills

The skills this session needs are already written into your prompt above. The library below holds more, one weakness family each; read one only when the code shows a weakness class your prompt does not already cover.

{skills_locations}{skills_load_warnings}

{skills_list}

Read a skill with `read_file` on its path, passing limit=1000. A skill's shell probe is usable only when this session has a shell tool."""


class ListedSkills(SkillsMiddleware):
    """SkillsMiddleware with vvaharness wording, leaving out the skills a stage already inlined."""

    def __init__(self, *, backend: BackendProtocol, sources: Sequence[str],
                 system_prompt: str = DETECTION_SKILLS_PROMPT,
                 exclude: frozenset[str] = frozenset()) -> None:
        """List the skills under *sources* except those named in *exclude*."""
        super().__init__(backend=backend, sources=sources, system_prompt=system_prompt)
        self._exclude = exclude

    @property
    def name(self) -> str:
        """The default's name, so deepagents puts this in its skills slot rather than adding one."""
        return "SkillsMiddleware"

    def _format_skills_list(self, skills: list[SkillMetadata]) -> str:
        """The default listing without the excluded skills."""
        return super()._format_skills_list([s for s in skills if s["name"] not in self._exclude])


__all__ = ["DETECTION_SKILLS_PROMPT", "ListedSkills"]
