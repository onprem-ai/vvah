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

"""Mid-run re-authentication.

After a failed re-mint the request was already sent WITH the credential, so the log must not
call it unauthenticated, and the record and verdict must say the credential could not be re-minted.

A 403 still re-mints (some targets send 403 for an expired credential), but a re-mint is judged
by its retry: a 403 that stays 403 after a fresh login marks that route, and two such 403s with no
recovery make 403 "access denied" for the run, so the re-login budget stays for a real 401.
"""
from __future__ import annotations

import threading
import time
from types import SimpleNamespace

import pytest

import vvaharness.exploit_verification.executor._core as core_mod
from vvaharness.exploit_verification.auth import AuthConfig, AuthStrategy
from vvaharness.exploit_verification.auth_provider import AuthAcquireError, CredentialProvider
from vvaharness.exploit_verification.executor import EvResponse, make_handler
from vvaharness.exploit_verification.options import EVOptions
from vvaharness.exploit_verification.payloads.markers import mint_markers
from vvaharness.exploit_verification.verify import judge as judge_mod
from vvaharness.exploit_verification.verify import oracle


def _opts():
    return EVOptions(enabled=True, target_url="http://127.0.0.1:5000", timeout_s=5.0)


def _wire(monkeypatch, statuses):
    """Answer each live send with the next status; return the list of sent paths."""
    it, sent = iter(statuses), []

    def fake_send(method, url, **kw):
        sent.append(url.rsplit(":5000", 1)[-1])
        return EvResponse(next(it), "x", url=url, method=method)
    monkeypatch.setattr(core_mod, "_send", fake_send)
    return sent


def _provider(max_reauth=3, login_ok=True):
    """A real CredentialProvider whose login is stubbed (counts logins, or fails)."""
    auth = AuthConfig(strategy=AuthStrategy.OAUTH2_CLIENT_CREDENTIALS, token="t" * 24,
                      token_url="http://127.0.0.1:5000/token", client_id="c")
    prov = CredentialProvider(auth, _opts(), max_reauth=max_reauth)
    prov.logins = 0

    def fake_acquire():
        prov.logins += 1
        if not login_ok:
            raise AuthAcquireError("login endpoint returned HTTP 500")
        prov._state.version += 1
        auth.token = f"fresh-token-{prov.logins}" + "x" * 12
    prov._acquire_locked = fake_acquire
    return prov


def _send(prov, tx, path):
    return make_handler(_opts(), prov.auth, tx, provider=prov)({"method": "GET", "path": path})


# ── an honest log, record and verdict when the re-mint fails ─────────────────────

class _StubProvider:
    """A provider with only the old interface (can_mint / reauth / version)."""

    def __init__(self, reauth_result):
        self.version, self.reauth_calls, self._r = 0, 0, reauth_result

    def can_mint(self):
        return True

    def reauth(self, seen_version):
        self.reauth_calls += 1
        return self._r


def test_failed_remint_is_not_logged_as_unauthenticated(monkeypatch, capsys):
    _wire(monkeypatch, [401])
    tx = []
    auth = AuthConfig(strategy=AuthStrategy.BEARER, token="t" * 24)
    make_handler(_opts(), auth, tx, provider=_StubProvider(reauth_result=None))(
        {"method": "GET", "path": "/admin/reports"})
    err = capsys.readouterr().err
    assert tx[0].authed and tx[0].auth_applied          # the credential WAS sent
    assert "leaving this request unauthenticated" not in err
    assert "could not be re-minted" in err and "sent with the rejected credential" in err
    assert tx[0].auth_degraded                          # the record says so


def test_the_reason_and_the_verdict_name_the_stale_credential(monkeypatch, capsys):
    _wire(monkeypatch, [401])
    tx = []
    _send(_provider(max_reauth=0), tx, "/account")
    assert "re-login limit of 0 reached" in capsys.readouterr().err
    f = SimpleNamespace(title="t", cwe="CWE-89", description="", file="app.py", line_start=1)
    v = oracle.confirm(tx, subtype="sqli", markers=mint_markers(f), credentialed=True)
    assert v.status == "INCONCLUSIVE"
    assert "could not re-mint" in v.evidence


def test_the_judge_is_told_the_credential_could_not_be_re_minted(monkeypatch):
    _wire(monkeypatch, [401])
    tx = []
    _send(_provider(max_reauth=0), tx, "/account")
    note = judge_mod._transcript_view(tx)[0]["note"]
    assert "could not be re-minted" in note and "expired credential" in note


# ── a 403 re-mints until it proves useless ──────────────────────────────────────

def test_a_genuine_403_stops_spending_the_reauth_budget(monkeypatch, capsys):
    """A low-privilege user on admin-only routes. Two 403s stay 403 after a fresh login, so
    later 403s re-mint nothing, and a real 401 afterwards still recovers."""
    sent = _wire(monkeypatch, [403, 403,  403, 403,  403,  401, 200])
    prov, tx = _provider(max_reauth=3), []
    for path in ("/admin/reports", "/invoice", "/settings", "/account"):
        _send(prov, tx, path)
    assert prov.logins == 3                             # 2 learning 403s + the real 401
    assert len(sent) == 7                               # no retry for the third 403
    assert tx[-1].response.status == 200 and tx[-1].reauth_retried
    # No known expiry: "access denied" is a guess from the 403 history, so the record says the
    # credential may be dead and the run says it once (a known expiry keeps it a real answer)
    assert tx[2].auth_degraded
    err = capsys.readouterr().err
    assert "403 is now treated as access denied" in err
    assert err.count("has no known expiry") == 1


def test_a_route_that_stayed_403_is_not_re_minted_again(monkeypatch):
    sent = _wire(monkeypatch, [403, 403,  403])
    prov, tx = _provider(), []
    _send(prov, tx, "/admin/reports")
    _send(prov, tx, "/admin/reports")
    assert prov.logins == 1 and len(sent) == 3


def test_a_403_that_means_expired_keeps_re_minting(monkeypatch):
    """A target that answers 403 for an expired credential: the re-mint helps, so 403 is kept."""
    _wire(monkeypatch, [403, 200,  403, 200,  403, 200])
    prov, tx = _provider(max_reauth=3), []
    for path in ("/a", "/b", "/c"):
        _send(prov, tx, path)
    assert prov.logins == 3
    assert [r.response.status for r in tx] == [200, 200, 200]


def test_a_401_that_turns_into_a_403_counts_as_a_recovery(monkeypatch):
    """The fresh credential authenticates; the user just lacks the role. Not a dead credential."""
    _wire(monkeypatch, [401, 403,  401, 403,  401, 200])
    prov, tx = _provider(max_reauth=3), []
    for path in ("/a", "/b", "/c"):
        _send(prov, tx, path)
    assert prov.logins == 3 and tx[-1].response.status == 200


def test_a_fresh_credential_rejected_twice_in_a_row_stops_401_re_mints(monkeypatch, capsys):
    sent = _wire(monkeypatch, [401, 401,  401, 401,  401])
    prov, tx = _provider(max_reauth=5), []
    for path in ("/a", "/b", "/c"):
        _send(prov, tx, path)
    assert prov.logins == 2 and len(sent) == 5
    assert tx[-1].auth_degraded
    assert "a fresh credential got 401 2 times in a row" in capsys.readouterr().err


def test_a_failing_login_stops_after_three_attempts(monkeypatch, capsys):
    _wire(monkeypatch, [401, 401, 401, 401])
    prov, tx = _provider(max_reauth=5, login_ok=False), []
    for path in ("/a", "/b", "/c", "/d"):
        _send(prov, tx, path)
        prov._retry_login_at = 0.0                      # the wait after a failure has passed
    assert prov.logins == 3                             # the fourth 401 does not try again
    assert all(r.auth_degraded for r in tx)
    assert "the login failed 3 times in a row" in capsys.readouterr().err


def _locked_out(monkeypatch, statuses):
    """A provider with a known expiry, after two wasted 403 re-mints made 403 "access denied"."""
    _wire(monkeypatch, statuses)
    prov, tx = _provider(max_reauth=3), []
    prov._state.expires_at = time.time() + 3600
    _send(prov, tx, "/admin/reports")
    _send(prov, tx, "/settings")
    return prov, tx


def test_a_known_expiry_lifts_the_403_lockout(monkeypatch):
    """Regression guard: once 403 read as "access denied", a target that answers an EXPIRED
    credential with 403 was never re-minted again, so the rest of the run used a dead one."""
    prov, tx = _locked_out(monkeypatch, [403, 403,  403, 403,  403, 200])
    # The reactive path: an expiry the refresh before expiry did not catch (it passed in flight)
    monkeypatch.setattr(prov, "refresh_if_stale", lambda _v: "")
    prov._state.expires_at = time.time() - 1             # the credential's known expiry passes
    _send(prov, tx, "/invoice")
    assert prov.logins == 3
    assert tx[-1].reauth_retried and tx[-1].response.status == 200


def test_an_unexpired_credential_keeps_the_403_lockout(monkeypatch):
    prov, tx = _locked_out(monkeypatch, [403, 403,  403, 403,  403])
    _send(prov, tx, "/invoice")
    retried = [r for r in tx if r.reauth_retried]
    assert prov.logins == 2 and len(retried) == 2 and not tx[-1].auth_degraded


def test_a_peers_refresh_is_not_counted_as_this_requests_re_mint(monkeypatch):
    """Regression guard: a request that adopted a peer's fresh credential was judged as a re-mint
    of its own, so concurrent 403s used up the "access denied" allowance after one real login."""
    statuses, prov = iter([403, 403]), _provider()

    def fake_send(method, url, **kw):
        if prov._state.version == 0:
            prov._state.version += 1                    # a peer re-minted while this was in flight
        return EvResponse(next(statuses), "x", url=url, method=method)
    monkeypatch.setattr(core_mod, "_send", fake_send)
    tx = []
    _send(prov, tx, "/a")
    assert prov.logins == 0 and tx[0].reauth_retried    # adopted the peer's credential and retried
    assert prov._wasted[403] == 0 and not prov._denied_routes


def test_a_known_expiry_lifts_the_401_streak_stop(monkeypatch):
    """Regression guard: two role-denied 401 routes switched 401 re-login off for the run, so a
    real expiry afterwards was never recovered."""
    _wire(monkeypatch, [401, 401,  401, 401,  401, 200])
    prov, tx = _provider(max_reauth=3), []
    prov._state.expires_at = time.time() + 3600
    _send(prov, tx, "/admin/a")
    _send(prov, tx, "/admin/b")                         # the 401 streak stop is armed
    monkeypatch.setattr(prov, "refresh_if_stale", lambda _v: "")   # the reactive path
    prov._state.expires_at = time.time() - 1            # the credential's known expiry passes
    _send(prov, tx, "/account")
    assert prov.logins == 3 and tx[-1].response.status == 200


def test_a_403_on_a_route_that_answered_before_is_re_minted_under_the_lockout(monkeypatch):
    """Regression guard: on a target that answers an expired credential with 403, re-mints from
    role-denied routes armed the lockout, and a later expiry on a working route was never
    recovered, silently. A route that answered before is not role-denied."""
    _wire(monkeypatch, [200,  403, 403,  403, 403,  403, 200])
    prov, tx = _provider(max_reauth=3), []
    _send(prov, tx, "/statements")                      # answered with the credential
    _send(prov, tx, "/admin/a")
    _send(prov, tx, "/admin/b")                         # lockout armed (two wasted 403 re-mints)
    _send(prov, tx, "/statements")                      # now 403: the credential expired
    assert prov.logins == 3
    assert tx[-1].reauth_retried and tx[-1].response.status == 200


def test_a_stale_request_retries_with_a_peers_refresh_despite_the_lockout(monkeypatch):
    """Regression guard: the skip rules ran before the peer-refresh check, so a request sent on
    an old credential was not retried with the fresh one a peer had already minted."""
    prov, tx = _locked_out(monkeypatch, [403, 403,  403, 403,  403, 200])
    wired = core_mod._send

    def peer_refreshes_in_flight(method, url, **kw):
        prov._state.version += 1                        # a peer re-mints while this is in flight
        monkeypatch.setattr(core_mod, "_send", wired)
        return wired(method, url, **kw)
    monkeypatch.setattr(core_mod, "_send", peer_refreshes_in_flight)
    _send(prov, tx, "/invoice")
    assert prov.logins == 2                             # no login of its own
    assert tx[-1].reauth_retried and tx[-1].response.status == 200


def test_concurrent_403s_cannot_spend_more_than_the_403_allowance(monkeypatch):
    """Regression guard: the "two wasted 403s" rule was checked apart from the re-mint, and a 403
    re-mint counted only once its retry came back, so three role-denied 403s in flight together
    all re-minted and spent the whole budget before the credential ever expired."""
    release, local = threading.Event(), threading.local()
    in_retry = threading.Semaphore(0)

    def fake_send(method, url, **kw):
        local.n = getattr(local, "n", 0) + 1
        if local.n == 2:                                # the retry: hold it until all have decided
            in_retry.release()
            release.wait(5)
        return EvResponse(403, "x", url=url, method=method)
    monkeypatch.setattr(core_mod, "_send", fake_send)
    prov = _provider(max_reauth=3)
    threads = []
    for path in ("/admin/a", "/admin/b", "/admin/c"):
        th = threading.Thread(target=_send, args=(prov, [], path))
        th.start()
        threads.append(th)
        # the next request goes out once this one has re-minted (it waits in its retry) or not
        in_retry.acquire(timeout=0.5)
    release.set()
    for th in threads:
        th.join(5)
    assert prov.logins == 2                             # no third re-mint while two are judged
    assert prov._wasted[403] == 2 and prov._pending_403 == 0


@pytest.mark.parametrize("skew, minted", [(0.0, False), (120.0, True)])
def test_the_403_lockout_uses_the_configured_expiry_skew(skew, minted):
    """Regression guard: the mid-run rules read freshness with a fixed 60 s skew, not the
    configured auth_expiry_skew_s, so a credential 30 s from expiry counted as expired anyway."""
    auth = AuthConfig(strategy=AuthStrategy.OAUTH2_CLIENT_CREDENTIALS, token="t" * 24,
                      token_url="http://127.0.0.1:5000/token", client_id="c")
    prov = CredentialProvider(auth, _opts(), max_reauth=3, expiry_skew=skew)
    prov._acquire_locked = lambda: setattr(prov._state, "version", prov._state.version + 1)
    prov._state.expires_at = time.time() + 30
    prov._wasted[403] = 2                               # the 403 lockout is armed
    assert prov.reauth_for(403, ("GET", "/admin"), 0)[1] is minted


def test_the_router_passes_the_configured_skew_to_the_provider():
    import inspect

    from vvaharness.exploit_verification.verify import router
    src = inspect.getsource(router)
    assert "CredentialProvider(auth, opts, max_reauth=max_reauth, expiry_skew=skew)" in src


def test_a_403_re_mint_whose_retry_failed_in_transport_frees_its_slot():
    prov = _provider(max_reauth=3)
    _, minted, *_ = prov.reauth_for(403, ("GET", "/a"), 0)
    assert minted and prov._pending_403 == 1
    assert prov.record_outcome(403, ("GET", "/a"), None) == ""   # says nothing about the login
    assert prov._pending_403 == 0 and prov._wasted[403] == 0


# ── controls: behaviour that must not change ────────────────────────────────────

def test_control_401_is_reminted_and_retried(monkeypatch):
    sent = _wire(monkeypatch, [401, 200])
    prov, tx = _provider(), []
    out = _send(prov, tx, "/admin/reports")
    assert out.startswith("HTTP 200") and prov.logins == 1 and len(sent) == 2
    assert not getattr(tx[0], "auth_degraded", False)


def test_control_the_total_cap_still_holds(monkeypatch):
    sent = _wire(monkeypatch, [403, 200,  401, 200,  403, 200,  401])
    prov, tx = _provider(max_reauth=3), []
    for path in ("/a", "/b", "/c", "/d"):
        _send(prov, tx, path)
    assert prov.logins == 3 and len(sent) == 7          # the 4th rejection is not re-minted


@pytest.mark.parametrize("status", [401, 403])
def test_control_an_unauthenticated_401_403_never_re_mints(monkeypatch, status):
    sent = _wire(monkeypatch, [status])
    prov, tx = _provider(), []
    make_handler(_opts(), prov.auth, tx, provider=prov)(
        {"method": "GET", "path": "/x", "authenticated": False})
    assert prov.logins == 0 and len(sent) == 1
    assert not getattr(tx[0], "auth_degraded", False)
