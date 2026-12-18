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


"""Types for deterministic.py: Threat Literal fields mirrored exactly, plus the per-(entry, family) evidence accumulator."""
from __future__ import annotations

from typing import Literal

#: Mirrors Threat.actor's Literal exactly, so a typo here is a type error, not a silent default.
Actor = Literal["remote_unauth", "remote_auth", "adjacent_network",
               "local_user", "local_admin", "supply_chain", "insider"]
Impact = Literal["low", "medium", "high", "critical", "existential"]
Likelihood = Literal["very_rare", "rare", "possible", "likely", "almost_certain"]

#: Entry kinds the entry rules emit that are network-reachable; ``cli``, ``task`` and the graph's ``process`` are local.
REMOTE_DOOR_KINDS = frozenset({"http-route", "do-handler", "urls.py", "serverless", "rpc"})


class Group:
    """One (entry label, sink family) group's accumulated evidence."""

    __slots__ = ("cwes", "door_kind", "files", "sinks", "sites")

    def __init__(self, door_kind: str) -> None:
        self.files: set[str] = set()
        self.sinks: list[str] = []
        self.sites: list[tuple[str, int]] = []
        self.cwes: set[str] = set()
        self.door_kind = door_kind


__all__ = ["REMOTE_DOOR_KINDS", "Actor", "Group", "Impact", "Likelihood"]
