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

"""An S4 unit that fails on a halt-class error (expired/
invalid credentials, a broken proxy/TLS path -- anything ``is_halt_error``
recognises) used to be recorded as the generic outcome "error", indistinguishable
from a one-off timeout or parse error, and s4 kept dispatching every remaining
unit into the same dead credential/connection instead of stopping. s4 returned
normally either way, so ``STAGES`` never recorded it as "error", the existing
"an earlier stage's error starves downstream too" check in scan.py never fired,
and the final report could stay ``degraded: False`` with exit code 0 whenever
the units that DID complete happened to find nothing -- a truncated scan
reporting a clean bill of health.

Fixed by: ``s4_deepdive.run`` (both the serial and parallel legs, including the
split-retry loop) catches ``is_halt_error(e)`` distinctly, stops dispatching
new units, and tags the triggering unit AND every unit still queued/in-flight
behind it with a new outcome value, ``"halted"``. ``scan.scan_repo`` checks the
per-unit outcomes directly for that value (it cannot rely on the STAGES
"error" check, since s4 never raises) and sets ``FinalReport.degraded = True``
with a reason; the exit code now ORs in a degraded report the same way it
already ORs in a remediation/validation failure.

The first two tests drive the real ``s4_deepdive.run`` directly with a raising
stub, proving the fail-fast + outcome-tagging mechanics in isolation (serial
and parallel legs). The third drives the full ``scan_repo()`` (S0-S9) with S4
stubbed to the outcome shape ``run()`` now produces, proving the fix reaches
the actual exit code and findings.json -- S5-S9 run for real on the resulting
empty findings list with no LLM calls (s4/s6 short-circuit on empty input;
s8's zero-findings branch is a pure early return), so this stays deterministic
and offline.
"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from vvaharness import config as config_mod
from vvaharness.backends.harness.models import AuthenticationError, ProxyError
from vvaharness.backends.llm import cli
from vvaharness.models import ContextPackage, InvestigationUnit, TaskManifest
from vvaharness.orchestrator import scan
from vvaharness.orchestrator.findings_json import read_findings_json
from vvaharness.pipeline.stages import s4_deepdive as s4
from vvaharness.pipeline.stages.s4 import session as s4_session


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    # cli._ABORT is a process-global Event; the halt-fail-fast path calls
    # cli.abort() for real, same as the existing guardrail-fail-fast path --
    # clear it before and after every test, or it poisons every later test
    # in the full-suite run (same convention as test_s6_verify.py).
    monkeypatch.setattr(s4, "_BATCH_SIZE", 1)
    cli.reset_abort()
    yield
    cli.reset_abort()


_DEFAULT_PROFILE = Path("vvaharness/config/profiles/default.yaml").resolve()


def _unit(uid: str, rank: int, filename: str) -> InvestigationUnit:
    return InvestigationUnit(
        id=uid, threat="t", surface="s", actor="external", asset="a",
        impact="low", likelihood="low", files=[filename], risk_rank=rank,
    )


def _ctx() -> ContextPackage:
    return ContextPackage(repo_root="/nonexistent-repo", language="python",
                          all_files=[])


def _serial_cfg() -> SimpleNamespace:
    return SimpleNamespace(
        step4=SimpleNamespace(parallel=1),
        models=SimpleNamespace(deepdive=SimpleNamespace(id="claude-test", via="sdk")),
        _scan_progress=None,
    )


def _parallel_cfg(parallel: int = 3) -> SimpleNamespace:
    return SimpleNamespace(
        step4=SimpleNamespace(parallel=parallel),
        models=SimpleNamespace(deepdive=SimpleNamespace(id="claude-test", via="sdk")),
        _scan_progress=None,
    )


def test_serial_leg_halts_and_tags_remaining_units_on_credential_expiry(monkeypatch):
    """unit t2 hits expired credentials; t3 must never even be dispatched."""
    units = [_unit("t1", 1, "a.py"), _unit("t2", 2, "b.py"), _unit("t3", 3, "c.py")]
    dispatched: list[str] = []

    def fake_investigate_unit(unit, ctx, repo_root, cfg, *, stats=None):
        dispatched.append(unit.id)
        if unit.id == "t1":
            return []
        raise AuthenticationError("token rejected mid-scan")

    monkeypatch.setattr(s4_session, "investigate_unit", fake_investigate_unit)

    findings, outcomes = s4.run(units, _ctx(), _serial_cfg())

    assert findings == []
    assert dispatched == ["t1", "t2"], (
        "t3 was dispatched after credentials were already known dead -- "
        "the fail-fast never fired")
    assert outcomes == {"t1": "completed", "t2": "halted", "t3": "halted"}


def test_parallel_leg_halts_and_cancels_pending_units_on_proxy_failure(monkeypatch):
    """A ProxyError from one unit must stop every other in-flight/queued unit too.

    t0 raises instantly; t1/t2 sleep briefly first, so t0's future is reliably
    the one `as_completed` yields first and the halt fires while t1/t2's
    futures are still ``not done()`` -- exactly the race the real fix resolves
    (a unit that genuinely finishes before the halt is detected correctly
    keeps its real outcome instead; this test is about the ones that haven't)."""
    import time

    units = [_unit(f"t{i}", i, f"{i}.py") for i in range(3)]

    def fake_investigate_unit(unit, ctx, repo_root, cfg, *, stats=None):
        if unit.id == "t0":
            raise ProxyError("TLS handshake failed")
        time.sleep(0.3)
        return []

    monkeypatch.setattr(s4_session, "investigate_unit", fake_investigate_unit)

    findings, outcomes = s4.run(units, _ctx(), _parallel_cfg(parallel=3))

    assert findings == []
    assert outcomes == {u.id: "halted" for u in units}


def _args(config_path: Path) -> SimpleNamespace:
    return SimpleNamespace(resume=False, stop_after=None,
                           config=str(config_path), auto_step1=False,
                           remediate=False, top=None, force=False)


def _stub_s0_s1_s2_s3(monkeypatch, repo: Path) -> None:
    monkeypatch.setattr(scan, "load_cves", lambda *a, **k: [])
    monkeypatch.setattr(scan, "load_controls", lambda *a, **k: [])
    monkeypatch.setattr(scan, "_load_app_profile", lambda *a: (None, None))
    monkeypatch.setattr(scan, "_ev_prep", lambda *a, **k: None)
    monkeypatch.setattr(scan, "_enrich_findings", lambda *a, **k: None)
    monkeypatch.setattr(scan, "_prune_ev_replays", lambda *a, **k: None)
    monkeypatch.setattr(scan.s0_seed, "run", lambda *a, **k: scan.s0_seed.SeedPackage())
    monkeypatch.setattr(
        scan.s1_preprocess, "run",
        lambda *a, **k: ContextPackage(
            repo_root=str(repo), language="python",
            all_files=["app.py", "utils.py", "db.py"]))
    monkeypatch.setattr(
        scan.s3_decompose, "run",
        lambda *a, **k: TaskManifest(units=[
            _unit("t1", 1, "app.py"), _unit("t2", 2, "utils.py"),
            _unit("t3", 3, "db.py")]))


def _stub_s4_halted_mid_run(monkeypatch) -> None:
    """The exact outcome shape s4_deepdive.run() now produces once a halt-class
    error fires mid-scan -- t1 completed (found nothing), t2/t3 are "halted"
    (the mechanics of producing this shape are covered by the two tests above;
    this isolates what happens to it downstream)."""
    monkeypatch.setattr(
        scan.s4_deepdive, "run",
        lambda *a, **k: ([], {"t1": "completed", "t2": "halted", "t3": "halted"}))


def _load_cfg() -> config_mod.Config:
    cfg = config_mod.load(_DEFAULT_PROFILE)
    cfg._data["step2"]["enabled"] = False
    cfg._data["scan_progress"]["enabled"] = False
    return cfg


def test_mid_scan_credential_expiry_now_surfaces_as_degraded_with_nonzero_exit(
    tmp_path, monkeypatch,
):
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("VVAHARNESS_NO_LOCAL_CONFIG", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    for name in ("app.py", "utils.py", "db.py"):
        (repo / name).write_text("sink(value)\n", encoding="utf-8")

    _stub_s0_s1_s2_s3(monkeypatch, repo)
    _stub_s4_halted_mid_run(monkeypatch)

    outcome = scan.scan_repo(repo, "repo", None, _args(_DEFAULT_PROFILE), _load_cfg())

    # Fixed: a CI gate checking the process exit code now sees the coverage
    # loss instead of a clean 0.
    assert outcome.exit_code == 1

    report = read_findings_json(repo)
    assert report is not None

    # Fixed: findings.json itself says so too, with a reason naming the
    # actual cause -- not a clean bill of health.
    assert report.degraded is True
    assert "halted early" in report.degraded_reason
    assert "2 unit(s)" in report.degraded_reason
