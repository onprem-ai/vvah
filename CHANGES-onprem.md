# onprem-ai fork changes

This branch (`onprem-lab`) forks upstream `visa/visa-vulnerability-agentic-harness`
v1.7.0 (Apache-2.0). It carries the minimal source deltas the ai-cyber-lab needs,
which upstream exposes no config or plugin seam for. Upstream LICENSE and attribution
are unchanged.

Deltas vs upstream v1.7.0:

1. `vvaharness/backends/harness/deepagents/limits.py`
   MODEL_MAX_OUTPUT_TOKENS 64000 -> 250000 (the lab's gateway model needs a higher
   output ceiling; the default truncates long remediations).

2. `vvaharness/remediation_agent/runner.py`
   process_targets runs findings through a ThreadPoolExecutor sized by the
   VVAH_WORKERS env var (default 1 = stock sequential behaviour). Lets the lab's
   operator control blue-side concurrency. No behaviour change when VVAH_WORKERS<=1.

3. `vvaharness/remediation_agent/prompts.py`
   The fix orchestrator is asked to emit short `PROGRESS: <own words>` lines as it
   works. A watcher in the lab relays these to the ticket as the agent's own progress
   report. Prompt text only; no tool, network, or sandbox change.

4. `vvaharness/remediation_agent/plugin_runner/__init__.py`
   One-number change raising the VVAHARNESS_DEBUG_LOG ASSISTANT_TEXT capture from 200
   to 4000 chars, so a full PROGRESS line survives in the debug log the watcher relays
   from.

5. `vvaharness/backends/harness/deepagents/progress_nudge.py` (new) + a two-line wiring
   edit in `.../deepagents/options/subagents.py`.
   A `ProgressNudge` middleware: a cadence watcher on each subagent (the fixer). The
   fixer works in a long read/edit tool loop and emits no prose, so a ticket relaying
   ASSISTANT_TEXT stays silent through the whole fix. Every few tool-bearing model
   calls this injects ONE HumanMessage asking the agent to narrate, in its own words,
   what it has done and will do next, prefixed `PROGRESS: `, then continue in the same
   turn. The agent writes the words; the middleware only sets the cadence. It rides an
   existing model call (adds none), skips the forced-outcome final turn (no tools), and
   caps the nudges per session. This is the agentic shape: a watcher drives the cadence,
   the agent authors the content, the lab's relay transports it. It uses VVAH's own
   mid-run HumanMessage-injection pattern (cf. evidence_gate, model_call_budget,
   force_verdict_only); no new seam.
