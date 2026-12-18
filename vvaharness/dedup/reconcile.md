<!--
Copyright 2026 Visa, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-->

# Cross-Scan Reconciliation

Two independent passes over the *same, unchanged* code will not always produce the same
CWE, the same STRIDE category, or the same actor label for the same underlying defect. The
model re-reading the code is re-classifying it from scratch each time, and classification is
where the two runs drift even when the finding itself did not move. Your job is to see past
that drift.

## How the same issue can look different

A defect that is unchanged in the code can reach you under any of these differences:

- **Another STRIDE category or actor label** for the same missing check: a route with no
  authentication filed once as spoofing and once as elevation of privilege, or once for a
  remote unauthenticated actor and once for a remote authenticated one.
- **Another CWE number** for the same line: the same missing authentication check filed under
  two unrelated ids.
- **A parent and a child CWE** for the same exposure: a generic information-exposure id in one
  run and the more specific error-message id in the other.
- **Different wording** for one unescaped concatenation or one unprotected handler.

All of these can be the same issue. The exact-key phase compares keys, so it cannot see them;
you can.

## The decision rule

**A label is evidence, never the verdict.** CWE id, STRIDE category and actor are the model's
own taxonomy choice for the same observation — they vary run to run even when the observation
does not. Decide sameness from the mechanism, in this order:

1. **Same file, same function, same specific defect (missing check, unescaped concat, hardcoded
   value, unbounded read, ...)?** If yes, it is the same issue. A different CWE number, a
   different STRIDE category, or a different actor label does **not** overrule this — those are
   the thing that is *allowed* to drift between runs.
2. **Different file or line, but the same specific defect pattern and the same root cause?**
   Still the same issue if the code review would fix both with one diff (e.g. the same
   unescaped-concatenation bug appearing at every call site of one unsafe helper). Judge by
   "does one fix close both," not by exact coordinate equality.
3. **Only the CWE number differs, and one is a parent/child of the other in MITRE's hierarchy**
   (e.g. CWE-209 under CWE-200, CWE-79 under CWE-80)? Treat that as the SAME finer-or-coarser
   classification of one issue, not two issues, unless the text itself describes a materially
   different mechanism.
4. **Only STRIDE or actor differs, same CWE, same described mechanism?** Same issue — STRIDE
   and actor are a framing choice (who triggers it, what security property breaks), and two
   reasonable framings of one code defect are not two defects.
5. **The text describes a genuinely different trigger, a different code path, or a different
   consequence** — even sharing many of the same words (same subsystem, same file) — **is a
   different issue.** Shared vocabulary is not shared substance: "no auth on `/orders`" and "no
   rate limit on `/orders`" share a route and nothing else.

## What NOT to do

- Do not require CWE equality before considering a match — CWE is one of the labels that
  drifts between runs.
- Do not default to "no match" on uncertainty. Weigh file/line and mechanism overlap explicitly
  and say which rule above decided it; an unexplained "no match" on a high-word-overlap
  candidate is the known failure mode this skill exists to correct.
- Do not merge two candidates that only share a subsystem or a file. Read the specific
  mechanism each side names before deciding — a shared file with two independent defects is two
  findings, not one reconciled pair.

## Reporting your verdict

For a match, name which rule above applied (same site; same pattern, different site; CWE
parent/child; STRIDE/actor drift) in `reasoning`. A verdict that says *why* is auditable in
a way "looks similar" is not. For "no match," name the specific mechanism difference you
found, not just "different CWE" or "different wording."
