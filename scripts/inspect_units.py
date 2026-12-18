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

"""
Inspect s1/s2/s3 checkpoints without running deepdive.

Usage:
  python inspect_units.py --repo <target>            # full report
  python inspect_units.py --repo <target> --file src/auth/Login.java
  python inspect_units.py --repo <target> --json manifest.json

Run the pipeline with `--stop-after s3` first so the checkpoints exist.
Checkpoints are stored in the SQLite state DB at
``$VVAHARNESS_STATE_DIR/vvaharness.db`` (default ``~/.vvaharness/state/…``),
NOT inside the target repo.
"""
from __future__ import annotations
import argparse
import json
import os
import sys
from pathlib import Path

import vvaharness.models as models  # noqa: F401
# Reuse the package's checkpoint loader (SQLite-backed, schema-validating)
# rather than a local one.
from vvaharness.orchestrator.checkpoints import load_ckpt, repo_id_for
from vvaharness.orchestrator import store

_SCANS_WITH_CHECKPOINTS = (
    "SELECT s.scan_id, s.started_at, s.stop_after, r.repo_root FROM scans s "
    "JOIN repos r ON r.repo_id = s.repo_id "
    "WHERE EXISTS (SELECT 1 FROM checkpoints k WHERE k.scan_id = s.scan_id) "
    "ORDER BY s.started_at DESC, s.rowid DESC")


def _avail_scans() -> list[tuple[str, str, str | None, str]]:
    con = store.connect()
    try:
        return list(con.execute(_SCANS_WITH_CHECKPOINTS))
    finally:
        con.close()


def _tier(unit) -> str:
    """How S3 picked this unit's sinks: a traced source-to-sink chain, a reach walk, or the file join."""
    if unit.chain_resolved:
        return "chain"
    return "reach" if unit.reach_resolved else "file"


def _count_loc(p: Path) -> int:
    try:
        return sum(1 for _ in p.open("r", encoding="utf-8", errors="replace"))
    except OSError:
        return 0


def _fmt(n: int) -> str:
    return f"{n/1000:.1f}k" if n >= 1000 else str(n)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", required=True, help="target repo that was scanned")
    ap.add_argument("--scan-id",
                    help="scan to inspect; default = the repo's latest scan that holds "
                         "checkpoints, the one --resume continues (the repo id is derived "
                         "from the absolute path the scan ran against)")
    ap.add_argument("--state-dir",
                    help="state root containing vvaharness.db; default = "
                         "$VVAHARNESS_STATE_DIR or ~/.vvaharness/state")
    ap.add_argument("--file", help="show which unit(s) contain this file")
    ap.add_argument("--json", nargs="?", const="-",
                    help="dump TaskManifest as JSON (to path, or stdout if bare)")
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    if args.state_dir:
        os.environ["VVAHARNESS_STATE_DIR"] = args.state_dir
    scan_id = args.scan_id or store.latest_scan(repo_id_for(repo), with_checkpoints=True)

    ctx = load_ckpt(None, scan_id, "s1") if scan_id else None
    tm = load_ckpt(None, scan_id, "s2") if scan_id else None
    manifest = load_ckpt(None, scan_id, "s3") if scan_id else None
    if ctx is None or manifest is None:
        avail = _avail_scans()
        listing = ("\n    ".join(f"{sid}  {started}  {stop or '-'}  {root}"
                                 for sid, started, stop, root in avail)
                   if avail else "<none>")
        print(f"error: missing s1/s3 checkpoint for scan {scan_id or '<none>'} in "
              f"{store.db_path()}\n"
              f"  (run the pipeline with --stop-after s3 first; the repo id is derived\n"
              f"   from the scanned repo's absolute path — if the scan ran against a\n"
              f"   different path, pass --scan-id explicitly)\n"
              f"  scans with checkpoints (scan_id, started, stop_after, repo):\n    " + listing,
              file=sys.stderr)
        return 1

    print(f"# Inspect — {repo.name}")
    print(f"  db:      {store.db_path()}")
    print(f"  scan_id: {scan_id}\n")

    # ── ContextPackage summary ───────────────────────────────────────────
    print("## s1 ContextPackage")
    print(f"  language        : {ctx.language}")
    print(f"  files in scope  : {len(ctx.all_files)}")
    print(f"  modules         : {len(ctx.modules)}")
    print(f"  entry points    : {len(ctx.entry_points)}  "
          f"({sum(1 for e in ctx.entry_points if e.reachable_from_unauth)} unauth)")
    print(f"  unsafe sinks    : {len(ctx.unsafe_sinks)}")
    if tm:
        print(f"  threat model    : {len(tm.assets)} assets, "
              f"{len(tm.trust_boundaries)} boundaries, {len(tm.threats)} threats")
    print()

    # ── Investigation unit table ─────────────────────────────────────────
    # ctx.repo_root is the absolute path recorded at scan time. If the
    # repo was scanned elsewhere (e.g. an orchestrator clone that has since
    # been purged or relocated), those paths no longer resolve and every unit
    # would silently report 0 LOC. Prefer the live --repo the user passed,
    # falling back to the recorded scan-time root only if a unit's files
    # don't exist under --repo.
    scan_root = Path(ctx.repo_root)
    loc_root = repo
    # Decide which root resolves unit files; warn if neither does.
    probe_files = [f for u in manifest.sorted_units() for f in u.files][:25]
    live_hits = sum(1 for f in probe_files if (repo / f).exists())
    scan_hits = sum(1 for f in probe_files if (scan_root / f).exists())
    if probe_files and live_hits == 0 and scan_hits > 0:
        loc_root = scan_root
        print(f"  [warn] unit files not found under --repo {repo}; "
              f"using recorded scan-time root {scan_root} for LOC",
              file=sys.stderr)
    elif probe_files and live_hits == 0 and scan_hits == 0:
        print(f"  [warn] unit files resolve under neither --repo {repo} nor "
              f"recorded scan-time root {scan_root}; LOC will read 0",
              file=sys.stderr)
    repo_root = loc_root
    units = manifest.sorted_units()
    rows: list[tuple] = []
    for u in units:
        loc = sum(_count_loc(repo_root / f) for f in u.files)
        rows.append((u, loc))

    print(f"## s3 Investigation Units ({len(units)})")
    print(f"  {'id':<16} {'rank':>4} {'files':>5} {'LOC':>7} {'sinks':<5} "
          f"{'langs':<14} threat")
    print(f"  {'-'*16} {'-'*4} {'-'*5} {'-'*7} {'-'*5} {'-'*14} {'-'*40}")
    for u, loc in rows:
        langs = ",".join(u.languages[:3]) or "-"
        threat = (u.threat or "").replace("\n", " ")
        print(f"  {u.id:<16} {u.risk_rank:>4} {len(u.files):>5} {_fmt(loc):>7} "
              f"{_tier(u):<5} {langs:<14} {threat[:60]}")
    print()

    # ── LOC distribution ─────────────────────────────────────────────────
    locs = sorted(loc for _, loc in rows)
    if locs:
        n = len(locs)
        print("## Unit LOC distribution")
        print(f"  n={n}  min={_fmt(locs[0])}  p50={_fmt(locs[n//2])}  "
              f"p90={_fmt(locs[min(n-1, int(n*0.9))])}  max={_fmt(locs[-1])}  "
              f"total={_fmt(sum(locs))}")
        big = [(u.id, loc) for u, loc in rows if loc > 10000]
        if big:
            print(f"  >10k LOC ({len(big)}): "
                  + ", ".join(f"{uid}={_fmt(l)}" for uid, l in big))
        print()

    # ── Threat coverage ──────────────────────────────────────────────────
    if tm and tm.threats:
        ids = tm.threat_ids()
        missing = manifest.threats_without_unit_for(tm)
        print("## Threat coverage")
        print(f"  {len(ids) - len(missing)}/{len(ids)} threats have a unit")
        by_id = dict(zip(ids, tm.threats))
        for tid in missing:
            print(f"  UNCOVERED {tid}: {by_id[tid].threat[:70]}")
        print()

    # ── --file lookup ────────────────────────────────────────────────────
    if args.file:
        needle = args.file.replace("\\", "/")
        hits = [u for u in units
                if any(needle == f or needle in f or f.endswith("/" + needle)
                       for f in u.files)]
        print(f"## File lookup: {needle}")
        if not hits:
            in_scope = any(needle == f or f.endswith("/" + needle)
                           for f in ctx.all_files)
            print(f"  NOT in any unit "
                  f"({'in scope, named by no threat' if in_scope else 'not in scope (excluded by s1)'})")
        else:
            for u in hits:
                print(f"  -> {u.id} (rank {u.risk_rank}, {len(u.files)} files)")
        print()

    # ── --json dump ──────────────────────────────────────────────────────
    if args.json:
        payload = {
            "context": {
                "language": ctx.language,
                "files_in_scope": len(ctx.all_files),
                "entry_points": [e.model_dump() for e in ctx.entry_points],
                "unsafe_sinks": [s.model_dump() for s in ctx.unsafe_sinks],
            },
            "units": [
                dict(u.model_dump(), loc=loc) for u, loc in rows
            ],
        }
        out = json.dumps(payload, indent=2)
        if args.json == "-":
            print(out)
        else:
            Path(args.json).write_text(out, encoding="utf-8")
            print(f"  wrote {args.json}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
