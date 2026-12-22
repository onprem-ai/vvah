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
   report. Prompt text only; no tool, network, or sandbox change. Paired with a
   one-number change in `remediation_agent/plugin_runner/__init__.py` raising the
   VVAHARNESS_DEBUG_LOG ASSISTANT_TEXT capture from 200 to 4000 chars so a full
   PROGRESS line survives in the debug log the watcher relays from.
