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

"""One finding queued for remediation: a thin wrapper around :class:`vvaharness.models.Finding` carrying only this run's state."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from vvaharness.models import Finding
from vvaharness.orchestrator.case_ids import case_id_for

__all__ = ["RemediationTarget"]


@dataclass
class RemediationTarget:
    """One finding to remediate, plus its position in this run; not frozen because ``done`` is flipped by the interactive picker."""

    finding: Finding
    index: int
    done: bool = False
    # A batch scan puts the module name in front of every finding path so reports from several repos
    # stay apart (``mod/app/main.py``). ``finding.file`` keeps that spelling for labels and reports;
    # ``module_prefix`` is it with a trailing slash when the scan knows it, and ``repo_file`` is the
    # path inside the repo that S10 compares against and reads, set by ``bind_repo``.
    module_prefix: str = ""
    repo_file: str = ""

    def bind_repo(self, repo: Path) -> None:
        """Set ``repo_file`` from *repo*: the known prefix taken off, else the longest tail of the finding's path that is a file there."""
        from vvaharness.remediation_agent.artifacts.diff.paths import split_repo_prefix

        shown = self.finding.file
        if self.module_prefix and shown.startswith(self.module_prefix):
            self.repo_file = shown[len(self.module_prefix):]
            return
        prefix, self.repo_file = split_repo_prefix(Path(repo), shown)
        self.module_prefix = prefix or self.module_prefix

    def repo_ref(self, ref: str) -> str:
        """*ref* with this target's module prefix taken off, for a path a model wrote the way the finding showed it."""
        return ref[len(self.module_prefix):] if self.module_prefix and ref.startswith(self.module_prefix) else ref

    @property
    def repo_finding(self) -> Finding:
        """The finding as the repo spells its paths, for what a model reads; ``finding`` itself stays as reported."""
        if not self.module_prefix:
            return self.finding

        def strip(ref: str | None) -> str | None:
            return None if ref is None else self.repo_ref(ref)

        return self.finding.model_copy(update={
            "file": self.repo_file or self.finding.file,
            "source_ref": strip(self.finding.source_ref),
            "sink_ref": strip(self.finding.sink_ref),
            "duplicates": [d.model_copy(update={"file": self.repo_ref(d.file),
                                                "source_ref": strip(d.source_ref),
                                                "sink_ref": strip(d.sink_ref)})
                           for d in self.finding.duplicates],
        })

    @property
    def case_id(self) -> str:
        """Stable identity across attempts: the finding's minted id, else the one the scan would mint."""
        return self.finding.case_id or case_id_for("", self.finding)

    def is_done(self, done: set[str]) -> bool:
        """Whether *done* holds this target, by its id or by the location id older runs wrote."""
        return self.case_id in done or legacy_case_id(self.finding) in done

    @property
    def severity(self) -> str:
        """The severity band, upper-cased the way the report and the label render it."""
        return self.finding.severity.value.upper()

    @property
    def title(self) -> str:
        """The finding's title, for display."""
        return self.finding.title

    @property
    def file(self) -> str:
        """The clean repo-relative path, with no line suffix."""
        return self.repo_file or self.finding.file

    @property
    def label(self) -> str:
        """One-line display label for the progress renderer."""
        loc = f" ({self.finding.file})" if self.finding.file else ""
        return f"[{self.severity}] {self.finding.title}{loc}"

    @property
    def slug(self) -> str:
        """Stable, filesystem-safe, index-prefixed artefact folder name, e.g. ``01_stored-jql-injection`` (``case_id`` is not in it — it contains path separators)."""
        base = re.sub(r"[^a-z0-9]+", "-", self.finding.title.lower()).strip("-")
        base = base[:60].rstrip("-") or "finding"
        return f"{self.index:02d}_{base}"


def legacy_case_id(finding: Finding) -> str:
    """The ``<hash6>-<class>-<file>-<line>`` id remediation minted before case ids, still read from old case files."""
    seed = f"{finding.title}|{finding.file}|{finding.line_start}".encode()
    digest = hashlib.sha1(seed).hexdigest()[:6]
    return f"{digest}-{finding.vuln_class.value}-{finding.file or 'unknown'}-{finding.line_start}"
