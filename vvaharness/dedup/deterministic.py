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

"""The mechanical half of `vvaharness dedup`: identity matches, drop evidence and code-change detection, all settled before the agent runs."""
from __future__ import annotations

import re
import subprocess
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from vvaharness.rules.cwe import same_weakness
from vvaharness.util.git_hardening import GitHardeningError, HostGit, host_git

#: Lines a finding may drift between two scans of the same code and still be the same site.
LINE_TOLERANCE = 3

#: A weakness-relation test over two CWE labels; the seam where a catalog-backed hierarchy plugs in.
Related = Callable[[object, object], bool]


def sort_key(row: dict) -> tuple:
    """A total order over rows, so the ids the agent sees never depend on store order."""
    return (row.get("file") or "", row.get("line") or 0, row.get("cwe") or "",
            row.get("title") or "", row.get("finding_key") or row.get("site_key") or "",
            row.get("weakness_group") or "", row.get("asset") or "")


def _identity(row: dict) -> tuple | None:
    """The scan's own site identity for *row*: finding_key plus weakness group, or a threat's site_key plus title."""
    if row.get("finding_key"):
        return ("f", row["finding_key"], row.get("weakness_group") or "")
    if row.get("site_key"):
        return ("t", row["site_key"], (row.get("title") or "").casefold())
    return None


def fold_newest(rows: list[dict]) -> list[dict]:
    """*rows* (newest scan first) with each identity and content id kept once, by its newest scan."""
    owner: dict[tuple, str | None] = {}
    kept = []
    for row in rows:
        ident = _identity(row) or ("x", row.get("file"), row.get("line"), row.get("title"),
                                   row.get("cwe"), row.get("asset"))
        content_id, scan_id = row.get("content_id"), row.get("scan_id")
        keys = [ident, ("c", content_id)] if content_id else [ident]
        # A folded row still claims its keys, so no older row reuses its content id
        owners = [owner.setdefault(key, scan_id) for key in keys]
        if all(o == scan_id for o in owners):
            kept.append(row)
    return kept


def pair_exact(prior: list[dict], target: list[dict], skip_prior: Iterable[int] = (),
               skip_target: Iterable[int] = ()) -> dict[int, int]:
    """prior index -> target index, one to one, for prior items whose scan identity a target item carries; repeats of one identity pair in list order."""
    skipped_prior, skipped_target = set(skip_prior), set(skip_target)
    by_identity: dict[tuple, list[int]] = defaultdict(list)
    for j, row in enumerate(target):
        ident = _identity(row)
        if ident is not None and j not in skipped_target:
            by_identity[ident].append(j)
    out: dict[int, int] = {}
    for i, row in enumerate(prior):
        ident = _identity(row)
        queue = by_identity.get(ident) if ident is not None and i not in skipped_prior else None
        if queue:
            out[i] = queue.pop(0)
    return out


def _by_content(rows: list[dict], skip: set[int]) -> dict[str, list[int]]:
    """The unskipped rows with a content id, grouped by it, each group in `sort_key` order."""
    groups: dict[str, list[int]] = defaultdict(list)
    kept = [i for i, row in enumerate(rows) if i not in skip and row.get("content_id")]
    for i in sorted(kept, key=lambda k: sort_key(rows[k])):
        groups[rows[i]["content_id"]].append(i)
    return groups


def pair_content(prior: list[dict], target: list[dict], skip_prior: set[int],
                 skip_target: set[int]) -> dict[int, int]:
    """prior index -> target index for rows with one content id: the same statement and weakness family at any line."""
    targets = _by_content(target, skip_target)
    out: dict[int, int] = {}
    for content_id, ps in _by_content(prior, skip_prior).items():
        out.update(_pair_group(prior, target, ps, list(targets.get(content_id, ()))))
    return out


def _pair_group(prior: list[dict], target: list[dict], ps: list[int],
                ts: list[int]) -> dict[int, int]:
    """One content id's rows: equal CWEs first, then the rest position by position in `sort_key` order."""
    out: dict[int, int] = {}
    for i in ps:
        j = next((j for j in ts if target[j].get("cwe") == prior[i].get("cwe")), None)
        if j is not None:
            out[i] = j
            ts.remove(j)
    out.update(zip([i for i in ps if i not in out], ts, strict=False))
    return out


def _sole_pairs(prior: list[dict], target: list[dict], skip_prior: set[int], skip_target: set[int],
                key_of: Callable[[dict], str | None]) -> dict[int, int]:
    """prior index -> target index for each key that exactly one unskipped row on each side carries."""
    by_prior: dict[str, list[int]] = defaultdict(list)
    by_target: dict[str, list[int]] = defaultdict(list)
    for rows, bucket, skip in ((prior, by_prior, skip_prior), (target, by_target, skip_target)):
        for i, row in enumerate(rows):
            if i not in skip and (key := key_of(row)):
                bucket[key].append(i)
    return {ps[0]: by_target[k][0] for k, ps in by_prior.items()
            if len(ps) == 1 and len(by_target.get(k, ())) == 1}


def pair_site(prior: list[dict], target: list[dict], skip_prior: set[int],
              skip_target: set[int]) -> dict[int, int]:
    """prior index -> target index for threats whose site_key exactly one item on each side carries."""
    return _sole_pairs(prior, target, skip_prior, skip_target,
                       lambda row: None if row.get("finding_key") else row.get("site_key"))


def pair_relabel(prior: list[dict], target: list[dict], skip_prior: set[int],
                 skip_target: set[int]) -> dict[int, int]:
    """prior index -> target index for one statement reported under another weakness family, the only one on each side."""
    # A row without a CWE still counts as a row of its place; it has no label to relabel
    pairs = _sole_pairs(prior, target, skip_prior, skip_target, lambda row: row.get("place_id"))
    return {p: t for p, t in pairs.items()
            if prior[p].get("cwe") and target[t].get("cwe")
            and prior[p].get("weakness_group") != target[t].get("weakness_group")}


def _near(a: dict, b: dict, related: Related) -> bool:
    return (bool(a.get("file")) and a.get("file") == b.get("file")
            and abs((a.get("line") or 0) - (b.get("line") or 0)) <= LINE_TOLERANCE
            and related(a.get("cwe"), b.get("cwe")))


def pair_near(prior: list[dict], target: list[dict], skip_prior: set[int],
              skip_target: set[int], related: Related = same_weakness) -> dict[int, int]:
    """prior index -> target index for same-file, related-CWE, nearby-line pairs where each side has exactly one candidate."""
    by_file: dict[str, list[int]] = defaultdict(list)
    for j, t in enumerate(target):
        if j not in skip_target and t.get("file"):
            by_file[t["file"]].append(j)
    forward: dict[int, list[int]] = defaultdict(list)
    backward: dict[int, list[int]] = defaultdict(list)
    for i, p in enumerate(prior):
        if i in skip_prior or not p.get("file"):
            continue
        for j in by_file.get(p["file"], ()):
            if _near(p, target[j], related):
                forward[i].append(j)
                backward[j].append(i)
    return {i: js[0] for i, js in forward.items() if len(js) == 1 and len(backward[js[0]]) == 1}


_COMMIT = re.compile(r"[0-9a-f]{7,64}")


@dataclass(frozen=True)
class CodeState:
    """What git says about the repo's files against one scan's recorded HEAD."""

    changed: frozenset[str]  # tracked files whose content now differs from that commit
    tracked: frozenset[str]  # files that commit tracks


def _git_names(git: HostGit, args: list[str]) -> frozenset[str] | None:
    """The NUL-separated paths git prints for *args*, relative to the repo; None when git cannot say."""
    try:
        done = subprocess.run([*git.argv, *args], capture_output=True, text=True, timeout=60,
                              env=git.env, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    return frozenset(path for path in done.stdout.split("\0") if path)


def _code_state(git: HostGit, head: str | None) -> CodeState | None:
    """The state of the repo's files against commit *head*; None for no head, a non-commit head, or a git failure."""
    if not head or not _COMMIT.fullmatch(head):
        return None
    changed = _git_names(git, ["diff", "-z", "--name-only", "--no-renames", "--no-textconv",
                               "--no-ext-diff", "--relative", head, "--", "."])
    tracked = _git_names(git, ["ls-tree", "-r", "-z", "--name-only", head, "--", "."])
    return None if changed is None or tracked is None else CodeState(changed, tracked)


def code_states(repo_root: str, heads: Iterable[str | None]) -> dict[str | None, CodeState | None]:
    """One CodeState per distinct head, all through a single hardened git; None for a head git cannot read."""
    unique = set(heads)
    try:
        git = host_git(repo_root)
    except (OSError, GitHardeningError):
        return dict.fromkeys(unique)
    return {head: _code_state(git, head) for head in unique}


def is_unchanged(repo_root: str, files: list[str], state: CodeState | None) -> bool:
    """True only when every file is on disk, tracked at the scan's HEAD, and git shows no change to it since."""
    if state is None or not files:
        return False
    root = Path(repo_root)
    return all(f in state.tracked and f not in state.changed and (root / f).is_file() for f in files)


__all__ = ["LINE_TOLERANCE", "CodeState", "Related", "code_states", "fold_newest", "is_unchanged",
           "pair_content", "pair_exact", "pair_near", "pair_relabel", "pair_site", "sort_key"]
