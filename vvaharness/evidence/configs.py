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

"""Representative config files, one per directory, with redacted capped bodies."""
from __future__ import annotations

from pathlib import Path, PurePosixPath

from vvaharness.evidence._grouping import _round_robin_select
from vvaharness.evidence.read import _cap_text, _read_capped
from vvaharness.lang.detect import SECURITY_CONFIG_NAMES
from vvaharness.report.redact import redact
from vvaharness.scope import _DEDUP_DEFAULTS
from vvaharness.scope.configs import _rep_score
from vvaharness.util.paths import within_repo

_CONFIG_EXTS = set(_DEDUP_DEFAULTS["exts"])

# Raw ceiling for a config-rep read, floored at 4x an operator-raised cap.
_CONFIG_REP_RAW_CEILING = 500_000


def is_config(rel: str) -> bool:
    """Whether *rel* is a config file: a config suffix or name, or a security-config name."""
    p = PurePosixPath(rel)
    name = p.name.lower()
    return p.suffix.lower() in _CONFIG_EXTS or name in _CONFIG_EXTS or name in SECURITY_CONFIG_NAMES


def _select_config_reps(full_files: list[str], max_reps: int) -> list[str]:
    """One rep per parent dir, preferring a security-named file, then scope env tier."""
    by_dir: dict[str, list[str]] = {}
    for rel in full_files:
        if is_config(rel):
            parent = str(PurePosixPath(rel).parent)
            by_dir.setdefault(parent if parent != "." else "", []).append(rel)

    for d in by_dir:
        # _rep_score(f, 0)[0]: scope's env tier, as the tiebreak after security-name preference.
        by_dir[d].sort(key=lambda f: (
            PurePosixPath(f).name.lower() not in SECURITY_CONFIG_NAMES,
            _rep_score(f, 0)[0],
            f,
        ))

    pairs = _round_robin_select(by_dir, max_reps, keys=sorted(by_dir))
    return [rel for _dir, rel in pairs]


def read_ceiling(cap_chars: int) -> int:
    """The raw read ceiling of a config-rep body, floored at 4x the body cap."""
    return max(_CONFIG_REP_RAW_CEILING, cap_chars * 4)


def body_reps(rel_paths: list[str], max_bodies: int, cap_chars: int) -> frozenset[str]:
    """The reps chosen for a body: the first *max_bodies*, security-named first; none at cap 0."""
    if cap_chars <= 0:
        return frozenset()
    return frozenset(
        sorted(rel_paths, key=lambda r: PurePosixPath(r).name.lower() not in SECURITY_CONFIG_NAMES)
        [: max(max_bodies, 0)]
    )


def _config_rep_contents(root: Path, rel_paths: list[str], cap_chars: int,
                         max_bodies: int) -> list[tuple[str, str]]:
    """Body for the first max_bodies reps, redacted+capped, security-named first; rest path-only."""
    reps: list[tuple[str, str]] = []
    ceiling = read_ceiling(cap_chars)
    with_bodies = body_reps(rel_paths, max_bodies, cap_chars)
    for rel in rel_paths:
        body = ""
        if rel in with_bodies:
            # redact-before-cap: whole_or_nothing means redact() never sees a bisected secret.
            raw = _read_capped(root, root / rel, ceiling,
                               whole_or_nothing=True)
            if raw:
                body = _cap_text(redact(raw), cap_chars)
        reps.append((rel, body))
    return reps


def gather_config_reps(root: Path, full_files: list[str], max_reps: int,
                       cap_chars: int, max_bodies: int) -> list[tuple[str, str]]:
    """Select then read config representatives; see `_select_config_reps`/`_config_rep_contents`."""
    return _config_rep_contents(
        root, _select_config_reps(full_files, max_reps), cap_chars, max_bodies)


def file_type(rel: str) -> str:
    """The lower-case suffix of *rel*, or its lower-case name when it has none."""
    p = PurePosixPath(rel)
    return p.suffix.lower() or p.name.lower()


def no_body_reason(root: Path, rel: str, ceiling: int) -> str:
    """Why a file chosen for a body got none, from the containment check and one stat."""
    rp = within_repo(root, root / rel)
    if rp is None:
        return "outside_repo"
    try:
        size = rp.stat().st_size
    except OSError:
        return "unreadable"
    return "empty" if size == 0 else "over_ceiling" if size > ceiling else "unreadable"
