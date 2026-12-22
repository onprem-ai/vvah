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

5. `vvaharness/backends/harness/deepagents/progress_nudge.py` (new), wired on the fixer
   subagent in `.../deepagents/options/subagents.py` (`_spec_middleware`) and on the
   orchestrator in `remediation_agent/plugin_runner/__init__.py` (`parent_middleware`).
   A `ProgressNudge` middleware: a cadence watcher that makes a working agent report its
   own progress to the ticket. The agent runs a long read/edit tool loop and emits no
   prose, so a ticket relaying ASSISTANT_TEXT stays silent through the fix; and the lab's
   gateway model IGNORES a request to write prose (verified: the nudge fires but the model
   keeps tool-calling, zero assistant text). It does reliably make TOOL CALLS. So progress
   reporting is a tool, not prose: the middleware registers a `report_progress(note)` tool
   (via langchain's `AgentMiddleware.tools` seam) that appends one `PROGRESS: <note>` line
   to the VVAHARNESS_DEBUG_LOG the launcher relays from. Paced by real work (it counts
   tool-bearing turns since the last report and never nudges on the turn right after a
   report, so a report never immediately follows a report with nothing new done), the
   middleware offers ONLY that tool for one turn and asks the agent for an own-words
   update sized to how much happened; with no other tool that turn a tool-calling model
   calls it, then the next turn restores the full tool set and work continues. The agent
   authors the words; the watcher sets the cadence; the relay transports it. No network
   for the agent (the tool writes a local line). Rides an existing model call (adds none),
   never fires on the forced-outcome final turn (no tools), caps per session.
