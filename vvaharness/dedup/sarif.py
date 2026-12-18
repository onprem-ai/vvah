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

"""SARIF 2.1.0 emitter for a standalone DedupReport."""
from __future__ import annotations

from pathlib import Path

from vvaharness import __version__ as _PKG_VERSION
from vvaharness.dedup.standalone import DedupReport, DedupResult, Judged
from vvaharness.orchestrator.artifacts import SCAN_DIR_NAME, UnsafeArtifactDir, artifact_dir
from vvaharness.report.sarif_io import write_sarif_doc
from vvaharness.util import console

#: Bucket -> (SARIF level, what the bucket means); "matched" items need no attention, so emit none.
_BUCKETS = {
    "resolved": ("note", "Prior-scan item gone from the current code, with proof"),
    "missed": ("warning", "Prior-scan item still in the current code but absent from the target scan"),
    "unproven": ("warning", "Prior-scan item the dedup session gave no verifiable proof for"),
    "new": ("note", "Target-scan item no prior item matched"),
}
_RULES = [{"id": f"dedup-{b}", "name": f"dedup-{b}", "shortDescription": {"text": text},
           "properties": {"tags": ["dedup"]}} for b, (_, text) in _BUCKETS.items()]


def _where(row: dict) -> str:
    return f"{row.get('file')}:{row.get('line')}" if row.get("file") else row.get("asset") or "-"


def _location(file: str | None, line: object) -> dict | None:
    """A SARIF location for *file*:*line*, or None when there is no file."""
    if not file:
        return None
    physical: dict = {"artifactLocation": {"uri": file}}
    if isinstance(line, int) and line > 0:
        physical["region"] = {"startLine": line}
    return {"physicalLocation": physical}


def _result(bucket: str, kind: str, row: dict, judged: Judged | None = None) -> dict:
    v = judged.verdict if judged else None
    props = {"kind": kind, "cwe": row.get("cwe") or "", "title": row.get("title", "")}
    if v is not None:
        props["proof"] = {"file": v.file, "line": v.line, "quote": v.quote,
                          "reasoning": v.reasoning}
    if judged is not None and judged.basis:
        props["basis"] = judged.basis
    if judged is not None and judged.match is not None and judged.match.get("verdict"):
        props["targetVerdict"] = {"verdict": judged.match["verdict"],
                                  "confidence": judged.match.get("verdict_confidence")}
    result: dict = {
        "ruleId": f"dedup-{bucket}",
        "level": _BUCKETS[bucket][0],
        "message": {"text": f"{_BUCKETS[bucket][1]}: {kind} \"{row.get('title', '')}\" "
                            f"({row.get('cwe') or 'no CWE'}) at {_where(row)}."},
        "properties": props,
    }
    loc = (_location(v.file, v.line) if v is not None and v.file
           else _location(row.get("file"), row.get("line")))
    if loc is not None:
        result["locations"] = [loc]
    return result


def _results_for(result: DedupResult) -> list[dict]:
    out = [_result(b, result.kind, j.prior, j) for b in ("resolved", "missed", "unproven")
           for j in getattr(result, b)]
    return out + [_result("new", result.kind, row) for row in result.new]


def _counts(result: DedupResult) -> dict:
    return {"target": result.target_count, "prior": result.prior_count,
            "matched": len(result.matched),
            **{b: len(getattr(result, b)) for b in _BUCKETS}}


def build_sarif(report: DedupReport) -> dict:
    """The dedup report as a SARIF 2.1.0 document: one result per item needing attention."""
    run: dict = {
        "tool": {"driver": {"name": "Agentic SAST Dedup", "version": _PKG_VERSION,
                            "rules": _RULES}},
        "properties": {"repoId": report.repo_id, "targetScanId": report.target_scan_id,
                       "priorScanIds": list(report.prior_scan_ids),
                       "threats": _counts(report.threats),
                       "findings": _counts(report.findings)},
        "results": _results_for(report.threats) + _results_for(report.findings),
    }
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [run]}


def resolve_out(repo: str, out: str | None) -> Path:
    """The SARIF path: *out*, else `<repo>/security-scan/dedup.sarif` under the artifact-dir guard; never a symlinked file."""
    path = Path(out) if out else artifact_dir(repo, SCAN_DIR_NAME) / "dedup.sarif"
    if path.is_symlink():
        raise UnsafeArtifactDir(f"refusing to write the dedup report through a symlink: '{path}'")
    if path.is_dir():
        raise UnsafeArtifactDir(f"refusing to write the dedup report over a directory: '{path}'")
    return path


def write_sarif(report: DedupReport, sarif_path: Path) -> Path:
    """Build and write the dedup SARIF, creating its directory last; returns the path written."""
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    return write_sarif_doc(build_sarif(report), sarif_path)


def print_summary(report: DedupReport) -> None:
    """The console summary `vvaharness dedup` prints alongside the SARIF."""
    console.write(f"  [dedup] repo_id={report.repo_id}")
    console.write(f"  [dedup] target scan: {report.target_scan_id}")
    console.write(f"  [dedup] compared against {len(report.prior_scan_ids)} "
                  f"prior scan(s): {', '.join(report.prior_scan_ids) or '(none)'}")
    for result in (report.threats, report.findings):
        c = _counts(result)
        console.write(f"  [dedup] {result.kind}s: " + " ".join(f"{k}={n}" for k, n in c.items()))
        for b in ("resolved", "missed", "unproven"):
            for j in getattr(result, b):
                why = (f" — {j.basis}" if j.basis else
                       f" — {j.verdict.reasoning[:150]}" if j.verdict else " — no verdict")
                console.write(f"    {b.upper()}: {j.prior.get('title', '')!r} "
                              f"({j.prior.get('cwe') or '-'}){why}")
        for row in result.new:
            console.write(f"    NEW: {row.get('title', '')!r} ({row.get('cwe') or '-'})")


__all__ = ["build_sarif", "print_summary", "resolve_out", "write_sarif"]
