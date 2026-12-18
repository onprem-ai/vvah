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

"""Re-login over a long run.

`max_reauth` is spent only by re-logins that helped (or are still being judged). A route that stays
rejected right after a fresh login is not re-logged in for again until the credential has really
expired, and the run allows at most _WASTED_MAX re-logins that did not help. Every login goes
through one gate: a first failed login is retried at once, a second waits _LOGIN_RETRY_WAIT, and
three in a row stop logging in. A credential whose
KNOWN expiry is near is refreshed before the request that would use it, at its halfway point when
it is short-lived and never more often than every _REFRESH_MIN_GAP, spending no re-login budget.
"""
from __future__ import annotations

import threading
import time
import types

import vvaharness.exploit_verification.executor._core as core_mod
from vvaharness.exploit_verification import auth_provider
from vvaharness.exploit_verification.auth import AuthConfig, AuthStrategy
from vvaharness.exploit_verification.auth_provider import (
    AuthAcquireError,
    CredentialProvider,
)
from vvaharness.exploit_verification.executor import EvResponse, make_handler
from vvaharness.exploit_verification.options import EVOptions

_LIFETIME = 1800.0          # what a login hands out in these tests: a 30-minute credential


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


def _provider(*, logins=None, lifetime=None, **kw):
    """A real CredentialProvider whose login is stubbed.

    *logins*: one bool per login (True = it works); default every login works. *lifetime*: the
    expiry each login hands out, in seconds from now (None = no known expiry, as a login without
    `expires_in` gives).
    """
    auth = AuthConfig(strategy=AuthStrategy.OAUTH2_CLIENT_CREDENTIALS, token="t" * 24,
                      token_url="http://127.0.0.1:5000/token", client_id="c")
    prov = CredentialProvider(auth, _opts(), **kw)
    prov.logins = 0
    outcomes = iter(logins) if logins is not None else None

    def fake_acquire():
        prov.logins += 1
        if outcomes is not None and not next(outcomes):
            raise AuthAcquireError("login endpoint returned HTTP 500")
        prov._state.version += 1
        now = auth_provider.time.time()         # the test's clock when one is installed
        prov._state.expires_at = None if lifetime is None else now + lifetime
        auth.token = f"fresh-token-{prov.logins}" + "x" * 12
    prov._acquire_locked = fake_acquire
    return prov


def _send(prov, tx, path):
    return make_handler(_opts(), prov.auth, tx, provider=prov)({"method": "GET", "path": path})


class _Clock:
    """The time the provider reads instead of the wall clock, so a test can let time pass."""

    def __init__(self, monkeypatch, start=1_000_000.0):
        self.now = start
        monkeypatch.setattr(auth_provider, "time", types.SimpleNamespace(time=lambda: self.now))

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


# ── the success budget is spent by successful re-logins only ────────────────────

def test_the_default_allows_ten_successful_re_logins_and_refuses_the_eleventh(monkeypatch, capsys):
    """A long run on a target whose expiry EV cannot see: every rejection is a real expiry."""
    _wire(monkeypatch, [401, 200] * 10 + [401])
    prov, tx = _provider(), []
    for i in range(11):
        _send(prov, tx, f"/r{i}")
    assert prov.logins == 10
    assert all(r.response.status == 200 for r in tx[:10])
    assert tx[-1].response.status == 401 and tx[-1].auth_degraded
    assert "re-login limit of 10 reached" in capsys.readouterr().err


def test_wasted_re_logins_never_spend_the_success_budget(monkeypatch):
    """A target that answers an expired credential with 403 (so 403 is never locked out) and has
    role-denied routes: the wasted 403 re-logins must leave the whole budget for real expiries."""
    statuses = [403, 200]                         # one real expiry: 403 keeps re-minting
    statuses += [403, 403] * 5                    # five role-denied routes, each wasted once
    statuses += [401, 200] * 9                    # nine more real expiries
    _wire(monkeypatch, statuses)
    prov, tx = _provider(max_reauth=10), []
    _send(prov, tx, "/statements")
    for i in range(5):
        _send(prov, tx, f"/admin/{i}")
    for i in range(9):
        _send(prov, tx, f"/account/{i}")
    assert prov.logins == 15                      # 10 helped + 5 wasted
    assert all(r.response.status == 200 for r in tx[-9:])


def test_wasted_re_logins_have_an_allowance_of_their_own(monkeypatch, capsys):
    """Without it, a target whose 403 lockout never arms could waste a re-login per route."""
    _wire(monkeypatch, [403, 200] + [403, 403] * 5 + [403] * 3)
    prov, tx = _provider(max_reauth=10), []
    _send(prov, tx, "/statements")
    for i in range(8):
        _send(prov, tx, f"/admin/{i}")
    assert prov.logins == 1 + auth_provider._WASTED_403_MAX == 6
    assert "5 re-logins on 403 did not help" in capsys.readouterr().err


def test_failed_logins_never_spend_the_success_budget(monkeypatch):
    """Two failed logins, then the login works again: all three successful re-logins still fit."""
    _wire(monkeypatch, [401,  401,  401, 200,  401, 200,  401, 200])
    clock = _Clock(monkeypatch)
    prov, tx = _provider(max_reauth=3, logins=[False, False, True, True, True]), []
    for i in range(5):
        _send(prov, tx, f"/r{i}")
        clock.advance(auth_provider._LOGIN_RETRY_WAIT)    # each retry wait has passed
    assert prov.logins == 5
    assert [r.response.status for r in tx[-3:]] == [200, 200, 200]


def test_a_judged_re_login_frees_its_pending_slot(monkeypatch):
    _wire(monkeypatch, [401, 200,  403, 403])
    prov, tx = _provider(), []
    _send(prov, tx, "/a")                         # helped
    _send(prov, tx, "/admin")                     # wasted
    assert prov._pending_mints == 0
    assert prov._helped[401] == 1 and prov._wasted[403] == 1


def test_concurrent_re_logins_cannot_pass_the_success_budget(monkeypatch):
    """Whether a re-login helped is known only after its retry, so the ones still in flight count
    against the budget: two in flight with a budget of two leave no room for a third."""
    release, local = threading.Event(), threading.local()
    in_retry = threading.Semaphore(0)

    def fake_send(method, url, **kw):
        local.n = getattr(local, "n", 0) + 1
        if local.n == 2:                          # the retry: hold it until all have decided
            in_retry.release()
            release.wait(5)
            return EvResponse(200, "x", url=url, method=method)
        return EvResponse(401, "x", url=url, method=method)
    monkeypatch.setattr(core_mod, "_send", fake_send)
    prov = _provider(max_reauth=2)
    threads = []
    for path in ("/a", "/b", "/c"):
        th = threading.Thread(target=_send, args=(prov, [], path))
        th.start()
        threads.append(th)
        in_retry.acquire(timeout=0.5)
    release.set()
    for th in threads:
        th.join(5)
    assert prov.logins == 2
    assert prov._helped[401] == 2 and prov._pending_mints == 0


# ── a credential near its known expiry is refreshed before it is used ───────────

def test_a_credential_near_its_known_expiry_is_refreshed_before_the_request(monkeypatch):
    sent = _wire(monkeypatch, [200])
    prov, tx = _provider(lifetime=_LIFETIME), []
    prov._state.expires_at = time.time() + 30     # inside the default 60 s skew
    _send(prov, tx, "/account")
    assert prov.logins == 1 and len(sent) == 1    # refreshed first: no rejected round trip
    assert not tx[0].reauth_retried and not tx[0].auth_degraded


def test_a_refresh_before_expiry_spends_no_re_login_budget(monkeypatch):
    _wire(monkeypatch, [200, 200, 200,  401, 200])
    clock = _Clock(monkeypatch)
    prov, tx = _provider(max_reauth=1, lifetime=_LIFETIME), []
    for i in range(3):
        prov._state.expires_at = clock() + 30
        _send(prov, tx, f"/r{i}")
        clock.advance(60)
    assert prov.logins == 3
    _send(prov, tx, "/later")                     # a rejection the expiry did not predict
    assert prov.logins == 4 and tx[-1].response.status == 200


def test_a_long_run_recovers_every_expiry(monkeypatch):
    """Six hours of a 30-minute credential: twelve expiries. Before, the re-login budget ran out
    after a few and the rest of the run used a dead credential."""
    clock = _Clock(monkeypatch)

    def fake_send(method, url, **kw):
        expired = prov._state.expires_at is not None and prov._state.expires_at < clock()
        return EvResponse(401 if expired else 200, "x", url=url, method=method)
    monkeypatch.setattr(core_mod, "_send", fake_send)
    prov, tx = _provider(lifetime=_LIFETIME), []
    prov._state.expires_at = clock() + _LIFETIME
    for i in range(12):
        clock.advance(_LIFETIME)                  # half an hour passes: the credential expires
        _send(prov, tx, f"/r{i}")
    assert all(r.response.status == 200 for r in tx)
    assert prov.logins == 12


def test_no_refresh_when_the_expiry_is_unknown_or_far(monkeypatch):
    _wire(monkeypatch, [200, 200])
    prov, tx = _provider(), []
    _send(prov, tx, "/a")                         # no known expiry
    prov._state.expires_at = time.time() + 3600
    _send(prov, tx, "/b")                         # far from expiry
    assert prov.logins == 0


def test_max_reauth_zero_also_turns_refresh_before_expiry_off(monkeypatch):
    _wire(monkeypatch, [200])
    prov, tx = _provider(max_reauth=0, lifetime=_LIFETIME), []
    prov._state.expires_at = time.time() + 30
    _send(prov, tx, "/a")
    assert prov.logins == 0


def _paced_run(monkeypatch, lifetime, seconds, every=1.0):
    """Send a request every *every* s for *seconds* s against a target that rejects an expired
    credential; return (provider, transcript)."""
    clock = _Clock(monkeypatch)

    def fake_send(method, url, **kw):
        expired = prov._state.expires_at is not None and prov._state.expires_at <= clock()
        return EvResponse(401 if expired else 200, "x", url=url, method=method)
    monkeypatch.setattr(core_mod, "_send", fake_send)
    prov, tx = _provider(lifetime=lifetime), []
    prov.acquire()                                # the S6-start login
    prov.logins = 0
    for i in range(int(seconds / every)):
        _send(prov, tx, f"/r{i}")
        clock.advance(every)
    return prov, tx


def test_a_short_lived_credential_is_refreshed_at_its_halfway_point(monkeypatch):
    """A 60 s credential under the default 60 s skew: refreshed about every 30 s, never rejected."""
    prov, tx = _paced_run(monkeypatch, lifetime=60.0, seconds=120)
    assert 3 <= prov.logins <= 5
    assert all(r.response.status == 200 for r in tx)


def test_a_credential_just_longer_than_the_skew_is_not_refreshed_on_every_request(monkeypatch):
    """A 61 s credential would have been refreshed before nearly every request after its first
    second; at its halfway point it is about one login per 30 s."""
    prov, tx = _paced_run(monkeypatch, lifetime=61.0, seconds=50)
    assert prov.logins <= 2
    assert all(r.response.status == 200 for r in tx)


def test_a_refresh_before_expiry_is_never_more_often_than_the_minimum_gap(monkeypatch):
    """A 12 s credential's halfway point is 6 s; refreshes still wait _REFRESH_MIN_GAP (10 s)."""
    prov, tx = _paced_run(monkeypatch, lifetime=12.0, seconds=60)
    assert prov.logins <= 60 / auth_provider._REFRESH_MIN_GAP
    assert all(r.response.status == 200 for r in tx)


def _served(prov, *paths):
    for path in paths:
        prov.note_served(("GET", path))


# ── a re-login that did not help is not repeated ────────────────────────────────

def test_an_object_of_someone_else_is_a_denial_not_an_expiry(monkeypatch):
    """The route answered for the run's own object, so its first 403 reads as expiry and gets one
    re-login; once that retry stays 403 the route is answering, and later 403s there are
    denials: no more logins, no auth_degraded."""
    _wire(monkeypatch, [403, 403] + [403] * 40)
    prov, tx = _provider(), []
    _served(prov, "/users/{id}")
    for _ in range(41):
        _send(prov, tx, "/users/{id}")
    assert prov.logins == 1
    assert not any(r.auth_degraded for r in tx)


def test_a_denial_on_one_route_still_lets_a_real_expiry_recover(monkeypatch):
    _wire(monkeypatch, [403, 403,  403,  401, 200])
    prov, tx = _provider(), []
    _served(prov, "/users/{id}", "/account")
    _send(prov, tx, "/users/{id}")                # re-login, retry still 403: a denial
    _send(prov, tx, "/users/{id}")                # denied: no login
    _send(prov, tx, "/account")                   # the credential really expired
    assert prov.logins == 2 and tx[-1].response.status == 200


def test_a_credential_that_lives_less_than_the_skew_logs_in_once_per_rejecting_route(monkeypatch):
    """Every rejection looks like an expiry when the credential expires within the skew of being
    minted, so the route has to remember that a fresh login did not help."""
    _wire(monkeypatch, [401, 401] + [401] * 20 + [403, 403] + [403] * 20)
    prov, tx = _provider(lifetime=10.0), []
    monkeypatch.setattr(prov, "refresh_if_stale", lambda _v: "")   # the reactive path under test
    for _ in range(21):
        _send(prov, tx, "/reports")
    for _ in range(21):
        _send(prov, tx, "/admin")
    assert prov.logins == 2


def test_re_logins_that_did_not_help_are_bounded_on_every_path(monkeypatch, capsys):
    """Each route wastes at most one re-login, and the run wastes at most _WASTED_MAX: a route
    that served before reads as expiry, so the 403 lockout alone never bounds it."""
    routes = [f"/users/{i}" for i in range(auth_provider._WASTED_MAX + 5)]
    _wire(monkeypatch, [403, 403] * auth_provider._WASTED_MAX + [403] * 5)
    prov, tx = _provider(), []
    _served(prov, *routes)
    for path in routes:
        _send(prov, tx, path)
    assert prov.logins == auth_provider._WASTED_MAX
    assert f"{auth_provider._WASTED_MAX} re-logins did not help" in capsys.readouterr().err


def test_a_peer_re_login_while_headers_are_built_costs_no_second_login(monkeypatch):
    """The version is read before the headers: a credential another request minted in between
    is retried as is, not taken as this request's own expiry."""
    _wire(monkeypatch, [401, 200])
    prov, tx = _provider(), []
    real_build = core_mod.auth_mod.build_headers

    def build_after_a_peer_minted(auth, headers):
        if prov.logins == 0:
            prov._acquire_locked()                # a peer re-logs in at this moment
        return real_build(auth, headers)
    monkeypatch.setattr(core_mod.auth_mod, "build_headers", build_after_a_peer_minted)
    _send(prov, tx, "/account")
    assert prov.logins == 1 and tx[0].response.status == 200


def test_a_route_that_refused_is_retried_once_the_credential_really_expired(monkeypatch):
    """The "stayed rejected" rule holds while the credential is alive; past its known expiry the
    route's rejection may be the expiry, so it gets a re-login again."""
    clock = _Clock(monkeypatch)
    _wire(monkeypatch, [403, 403,  403, 200])
    prov, tx = _provider(lifetime=_LIFETIME), []
    monkeypatch.setattr(prov, "refresh_if_stale", lambda _v: "")   # the reactive path under test
    prov._state.expires_at = clock() + _LIFETIME
    _send(prov, tx, "/statements")                # re-login, retry still 403: a denial
    clock.advance(_LIFETIME + 1)                  # the credential's known expiry passes
    _send(prov, tx, "/statements")
    assert prov.logins == 2 and tx[-1].response.status == 200


def test_in_flight_re_logins_count_toward_the_unhelpful_limit(monkeypatch):
    prov = _provider()
    prov._wasted[403] = auth_provider._WASTED_MAX - 1
    prov._pending_mints = 1                       # one more re-login is still being judged
    version, minted, refusal, _, _ = prov.reauth_for(403, ("GET", "/x"), prov.version)
    assert not minted and "did not help" in refusal


# ── every login goes through one gate ───────────────────────────────────────────

def test_a_failed_refresh_is_not_retried_on_every_request(monkeypatch):
    """The second failure waits: 20 requests inside a second make two login attempts, not 20,
    and do not reach the three-failure stop."""
    clock = _Clock(monkeypatch)
    _wire(monkeypatch, [200] * 20)
    prov, tx = _provider(lifetime=_LIFETIME, logins=[False] * 5), []
    prov._state.expires_at = clock() + 30         # inside the skew: a refresh is due
    for i in range(20):
        _send(prov, tx, f"/r{i}")
        clock.advance(0.04)
    assert prov.logins == 2 and prov._login_failures == 2


def test_a_single_failed_login_is_retried_at_once(monkeypatch):
    """No request pays for one failed login: the next one retries straight away."""
    _wire(monkeypatch, [401,  401, 200])          # /a; /b and its retry
    prov, tx = _provider(logins=[False, True]), []
    _send(prov, tx, "/a")                         # the re-login fails
    _send(prov, tx, "/b")                         # retried at once: works
    assert prov.logins == 2 and tx[-1].response.status == 200


def test_a_brief_login_outage_is_survived(monkeypatch):
    """Two failed refreshes wait _LOGIN_RETRY_WAIT instead of reaching the stop at once; once the
    auth endpoint is back, the refresh works and the failure streak is cleared."""
    clock = _Clock(monkeypatch)
    _wire(monkeypatch, [200] * 4)
    prov, tx = _provider(lifetime=_LIFETIME, logins=[False, False, True]), []
    prov._state.expires_at = clock() + 30
    _send(prov, tx, "/a")                         # refresh fails
    _send(prov, tx, "/b")                         # retried at once: fails again
    clock.advance(1.0)
    _send(prov, tx, "/c")                         # still waiting: no login
    clock.advance(auth_provider._LOGIN_RETRY_WAIT)
    _send(prov, tx, "/d")                         # the wait passed: the refresh works
    assert prov.logins == 3 and prov._login_failures == 0


def test_three_failed_logins_in_a_row_stop_logging_in_for_the_run(monkeypatch):
    clock = _Clock(monkeypatch)
    _wire(monkeypatch, [401] * 10)
    prov, tx = _provider(logins=[False] * 10), []
    for i in range(10):
        _send(prov, tx, f"/r{i}")
        clock.advance(auth_provider._LOGIN_RETRY_WAIT)
    assert prov.logins == auth_provider._LOGIN_FAILURES_STOP == 3
    assert all(r.auth_degraded for r in tx)


def test_a_failed_refresh_sends_with_the_current_credential(monkeypatch, capsys):
    sent = _wire(monkeypatch, [200])
    prov, tx = _provider(lifetime=_LIFETIME, logins=[False]), []
    prov._state.expires_at = time.time() + 30
    out = _send(prov, tx, "/account")
    assert out.startswith("HTTP 200") and len(sent) == 1
    assert prov._login_failures == 1
    assert "could not refresh the credential before it expired" in capsys.readouterr().err
