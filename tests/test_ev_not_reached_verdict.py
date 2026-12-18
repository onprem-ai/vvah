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

"""A transcript where no request reached the code is INCONCLUSIVE, never NOT_CONFIRMED.

NOT_CONFIRMED reads as "refuted". When every response is a 404, or a 401/403 to an
AUTHENTICATED request, the request stopped before the code under test, so the verdict is
INCONCLUSIVE ("requires review"). The oracle counts a response as an answer only when
``repro.landed`` does, the rule ``verify/run.py`` already uses to skip the judge for 401/403/404,
so the two agree end to end through ``verify_finding``. The one exception is an unauthenticated
401/403 to an access-control claim, which is the answer to it (the last control below).
"""
from __future__ import annotations

from types import SimpleNamespace

from vvaharness.exploit_verification.auth import AuthConfig, AuthStrategy
from vvaharness.exploit_verification.collection.model import EndpointHint
from vvaharness.exploit_verification.executor import EvResponse
import vvaharness.exploit_verification.executor._core as core_mod
from vvaharness.exploit_verification.executor.model import RequestRecord
from vvaharness.exploit_verification.mapping import EndpointMatch
from vvaharness.exploit_verification.options import EVOptions
from vvaharness.exploit_verification.payloads.markers import mint_markers
from vvaharness.exploit_verification.verify import agent as agent_mod
from vvaharness.exploit_verification.verify import oracle
from vvaharness.exploit_verification.verify import run as run_mod

from test_ev_config import ev_block


def _finding():
    return SimpleNamespace(file="app.py", line_start=46, title="SQL injection via q in search",
                           description="user input concatenated into SQL", cwe="CWE-89",
                           vuln_class="injection", exploit_scenario="GET /search?q=x",
                           code_snippet="", sink_ref="app.py:47")


def _match():
    ep = EndpointHint(method="GET", path="/search", query_params={"q": "x"})
    return EndpointMatch(endpoint=ep, method="GET", param="q", location="query")


def _opts():
    return EVOptions(enabled=True, target_url="http://127.0.0.1:5000", safe_mode=True)


def _cfg():
    return SimpleNamespace(models=SimpleNamespace(verify="m"), step6_exploit_verification=ev_block())


def _wire(monkeypatch, status):
    """Every request gets `status`; a judge and an (idle) attacker are configured; count judge calls."""
    calls = []
    monkeypatch.setattr(core_mod, "_send",
                        lambda method, url, **kw: EvResponse(status, "not here", url=url, method=method))
    monkeypatch.setattr(run_mod, "_ev_model",
                        lambda cfg, purpose: SimpleNamespace(id="claude-x", via="sdk"))
    monkeypatch.setattr(agent_mod, "run_loop", lambda *a, **k: "")

    def judge(*a, **k):
        calls.append(1)
        return {"verdict": "insufficient_evidence", "benign_explanation": "nothing reached the code",
                "mechanism_confirmed": False, "evidence": ""}
    monkeypatch.setattr(run_mod.judge, "judge", judge)
    return calls


# ── not reached: INCONCLUSIVE ───────────────────────────────────────────────────

def test_all_404_is_not_reported_as_refuted(monkeypatch):
    """Every request 404 (wrong route, placeholder path value): the code was never reached."""
    calls = _wire(monkeypatch, 404)
    v = run_mod.verify_finding(_finding(), _match(), _opts(), AuthConfig(), cfg=_cfg())
    assert v.status != "NOT_CONFIRMED", (
        f"status={v.status} after {v.requests_made} requests that were all 404, judge calls="
        f"{len(calls)}; evidence={v.evidence!r}")
    assert v.status == "INCONCLUSIVE"


def test_all_401_on_authenticated_requests_is_not_reported_as_refuted(monkeypatch):
    """Every AUTHENTICATED request 401 (dead or rejected credential): nothing was tested."""
    calls = _wire(monkeypatch, 401)
    auth = AuthConfig(strategy=AuthStrategy.BEARER, token="t" * 24)
    v = run_mod.verify_finding(_finding(), _match(), _opts(), auth, cfg=_cfg())
    assert v.status != "NOT_CONFIRMED", (
        f"status={v.status} after {v.requests_made} authenticated requests that were all 401, "
        f"judge calls={len(calls)}; evidence={v.evidence!r}")
    assert v.status == "INCONCLUSIVE"


# ── controls: behaviour the fix must keep ───────────────────────────────────────

def test_control_a_served_200_without_a_tell_still_reaches_the_judge(monkeypatch):
    """A real answer (200) still goes to the judge; the judge's ruling decides."""
    calls = _wire(monkeypatch, 200)
    v = run_mod.verify_finding(_finding(), _match(), _opts(), AuthConfig(), cfg=_cfg())
    assert len(calls) == 1 and v.status == "INCONCLUSIVE"


def test_control_unauthenticated_403_still_refutes_missing_authorization():
    """For an access-control claim, a 403 to a deliberately UNAUTHENTICATED request is real
    evidence that access control works. Mirrors tests/test_ev_oracle.py::test_authz_enforced_refuted."""
    url = "http://127.0.0.1:5000/admin"
    rec = RequestRecord(method="GET", url=url, params={}, body=None, authed=False,
                        response=EvResponse(403, "forbidden", url=url, method="GET"),
                        payload_label="no_credentials", sent_headers={}, seq=1,
                        auth_applied=frozenset())
    f = SimpleNamespace(title="t", cwe="CWE-862", description="", file="app.py", line_start=1)
    v = oracle.confirm([rec], subtype="authz", markers=mint_markers(f), credentialed=True)
    assert v.status == "NOT_CONFIRMED"
