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

"""EV confirmation oracle — per-subtype tells over a real transcript.

The oracle is the authority for CONFIRMED: a tell must fire on an actual recorded
response. Transcripts are built in-memory; a fake OOB manager stands in for the
listener.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from vvaharness.exploit_verification.executor import EvResponse, RequestRecord
from vvaharness.exploit_verification.payloads.markers import Markers
from vvaharness.exploit_verification.verify import oracle

M = Markers(token="abcd1234", xss="<evxabcd1234>", ssti_expr="100*200",
            ssti_expected="20000", redirect_host="evredir-abcd1234.invalid")


class _OOB:
    """Fake listener: reports a callback only for the registered nonce, at ``path``."""
    def __init__(self, hit_nonce=None, path=""):
        self._n, self._path = hit_nonce, path or f"/{hit_nonce}"

    def interactions_for(self, nonce):
        return [SimpleNamespace(path=self._path)] if nonce and nonce == self._n else []


#: The cmd shell-arithmetic proof for M (cmd_calc_expr 4920*5040)
M_CMD = Markers(token="abcd1234", xss="<evxabcd1234>", ssti_expr="100*200",
                ssti_expected="20000", redirect_host="evredir-abcd1234.invalid",
                cmd_calc_expr="4920*5040", cmd_calc_expected="24796800")


def _rec(status=200, text="", headers=None, params=None, body=None, authed=True,
         label="p1", injection_point="query.p", elapsed=0.0, oob_nonce="", sent_headers=None,
         url="http://t/x", seq=0, auth_applied=(), method="GET", error=None):
    return RequestRecord(
        method=method, url=url, params=params or {}, body=body, authed=authed,
        payload_label=label, injection_point=injection_point, oob_nonce=oob_nonce,
        sent_headers=sent_headers or {}, seq=seq, auth_applied=frozenset(auth_applied),
        response=EvResponse(status=status, text=text, headers=headers or {},
                            elapsed=elapsed, url=url, error=error))


#: A credentialed request on the default route — the half an authz comparison needs.
def _authed_rec(status=200, text="ok", **kw):
    kw.setdefault("auth_applied", {"header:authorization"})
    return _rec(status=status, text=text, authed=True, label="__baseline__", seq=1, **kw)


class _Finding:
    """Minimal finding stand-in for the host-level relevance gate."""
    def __init__(self, title="t", description="d", cwe=""):
        self.title, self.description, self.cwe = title, description, cwe


def _c(tx, subtype, oob=None, finding=None, credentialed=True):
    # Host-level subtypes (headers/cookies/cors) require a corroborating finding;
    # payload-bound subtypes ignore it. ``credentialed`` gates authz (a credential
    # must exist to omit); defaults True so non-authz tests are unaffected.
    return oracle.confirm(tx, subtype=subtype, markers=M, oob=oob, finding=finding,
                          credentialed=credentialed)


# ── injection: reflection / error / marker ────────────────────────────────────

def test_sqli_error_confirms_high():
    v = _c([_rec(status=500, text="sqlite3.OperationalError: near \"'\": syntax error",
                 params={"p": "1'"})], "sqli")
    assert v.status == "CONFIRMED" and v.confidence == "high"


def test_sqli_no_error_refuted():
    assert _c([_rec(text="normal page", params={"p": "1'"})], "sqli").status == "NOT_CONFIRMED"


def test_request_count_includes_reauth_retries():
    # One record whose response came from a re-auth retry is two requests on the wire
    retried = _rec(text="normal page", params={"p": "1'"}, seq=2)
    retried.reauth_retried = True
    v = _c([_rec(text="normal page", params={"p": "1"}, seq=1), retried], "sqli")
    assert v.status == "NOT_CONFIRMED" and v.requests_made == 3
    assert v.evidence.startswith("3 live request(s) were sent")


def _sleeps(n=2, **kw):
    """``n`` sends of the same time-based SQLi payload (the oracle needs every send slow)."""
    kw.setdefault("label", "time_based_mysql_5s")
    kw.setdefault("params", {"p": "' AND SLEEP(5)"})
    return [_rec(**kw) for _ in range(n)]


def test_sqli_time_based_needs_a_baseline():
    # No baseline = no measure of the endpoint's own speed. An endpoint that always takes
    # 5-6s would otherwise read as an injected 5s sleep, so no timing tell can fire.
    assert _c(_sleeps(elapsed=5.5), "sqli").status != "CONFIRMED"


def test_sqli_time_based_confirms_on_delta_over_a_fast_baseline():
    # Baseline-relative — a 5s payload over a fast baseline is a real delta.
    tx = [_rec(label="__baseline__", elapsed=0.2), *_sleeps(elapsed=5.1)]
    v = _c(tx, "sqli")
    assert v.status == "CONFIRMED" and v.confidence == "medium"


def test_sqli_time_based_needs_every_send_slow():
    # One slow reply can be jitter: with one send fast, the payload does not count.
    tx = [_rec(label="__baseline__", elapsed=0.2),
          *_sleeps(1, elapsed=5.1), *_sleeps(1, elapsed=0.3)]
    assert _c(tx, "sqli").status != "CONFIRMED"


def test_sqli_time_based_needs_the_repeat():
    # A single slow send is not enough at confirm time (ev-replay passes timing_repeats=1).
    tx = [_rec(label="__baseline__", elapsed=0.2), *_sleeps(1, elapsed=5.1)]
    assert _c(tx, "sqli").status != "CONFIRMED"
    v = oracle.confirm(tx, subtype="sqli", markers=M, timing_repeats=1)
    assert v.status == "CONFIRMED"


def test_sqli_time_based_measures_against_the_slowest_baseline():
    # A jittery endpoint (one baseline 0.2s, another 5.5s) is as slow as its slowest sample.
    tx = [_rec(label="__baseline__", elapsed=0.2), _rec(label="__baseline__", elapsed=5.5),
          *_sleeps(elapsed=6.0)]
    assert _c(tx, "sqli").status != "CONFIRMED"


def test_cmd_time_based_needs_a_baseline_and_every_send_slow():
    sleeps = [_rec(label="time_based_sleep_5s", elapsed=5.5, body="x; sleep 5")
              for _ in range(2)]
    assert _c(sleeps, "cmd").status != "CONFIRMED"                 # no baseline
    v = _c([_rec(label="__baseline__", elapsed=0.2), *sleeps], "cmd")
    assert v.status == "CONFIRMED" and v.confidence == "medium"


def test_sqli_time_based_not_confirmed_when_baseline_is_equally_slow():
    # A naturally slow endpoint (heavy query / cold start) must not read as an injected
    # sleep. With an equally-slow baseline the payload adds no meaningful delta → no tell.
    tx = [_rec(label="__baseline__", elapsed=5.0), *_sleeps(elapsed=5.2)]
    assert _c(tx, "sqli").status != "CONFIRMED"


def test_sqli_time_based_ignores_a_timed_out_request():
    # A timed-out request comes back with no status and error set, but its `elapsed` sits
    # at the full timeout — a naive delta would read that dead/hung request as an injected
    # sleep. It carries no evidence either way, so it must NOT confirm; the honest outcome
    # is INCONCLUSIVE, and the finding still reaches the static verifier.
    tx = [_rec(label="__baseline__", elapsed=0.2),
          *_sleeps(status=None, elapsed=15.0, error="ReadTimeout: timed out")]
    assert _c(tx, "sqli").status != "CONFIRMED"


def test_cmd_time_based_ignores_a_timed_out_request():
    # Same guard on the command-injection timing branch: both tells share `_slow`, and a
    # timed-out probe must not fire either of them.
    tx = [_rec(label="__baseline__", elapsed=0.2),
          *[_rec(label="time_based_sleep_5s", status=None, elapsed=15.0,
                 error="ReadTimeout: timed out", body="x; sleep 5") for _ in range(2)]]
    assert _c(tx, "cmd").status != "CONFIRMED"


def test_sqli_time_based_not_confirmed_on_slow_baseline_with_modest_spike():
    # A slow, jittery endpoint (baseline ~8s) with a modest +3s spike clears the flat
    # absolute margin but NOT the proportional one (0.5 × 8s = 4s), so it is not read as an
    # injected sleep — the case a fixed 3s delta would have false-confirmed.
    tx = [_rec(label="__baseline__", elapsed=8.0), *_sleeps(elapsed=11.0)]
    assert _c(tx, "sqli").status != "CONFIRMED"


def test_sqli_time_based_confirms_real_sleep_over_a_slow_baseline():
    # The proportional margin does not swallow a genuine injected sleep: a full +5s over
    # the same slow baseline clears max(3s, 4s) and still confirms.
    tx = [_rec(label="__baseline__", elapsed=8.0), *_sleeps(elapsed=13.5)]
    v = _c(tx, "sqli")
    assert v.status == "CONFIRMED" and v.confidence == "medium"


def test_sqli_time_based_no_tell_when_the_BASELINE_timed_out():
    # A baseline that timed out is no baseline, and its `elapsed` (the full timeout) is no
    # measure either. Falling back to an absolute floor read a naturally slow endpoint as
    # an injected sleep, so no timing tell fires: INCONCLUSIVE, and static still decides.
    tx = [_rec(label="__baseline__", status=None, elapsed=15.0,
               error="ReadTimeout: timed out"), *_sleeps(elapsed=5.2)]
    assert _c(tx, "sqli").status != "CONFIRMED"


def test_sqli_time_based_confirms_when_the_payload_sleeps_then_errors():
    # A time-based injection that sleeps and THEN raises answers 5xx after the delay. The
    # delay is the whole evidence for the subtype, so requiring a sub-500 status here threw
    # it away. "The target answered at all" is the right test for a timing tell; "answered
    # usefully" is the right one for a content tell.
    tx = [_rec(label="__baseline__", elapsed=0.1), *_sleeps(status=500, elapsed=5.2)]
    v = _c(tx, "sqli")
    assert v.status == "CONFIRMED" and v.confidence == "medium"


def test_sqli_time_based_margin_never_exceeds_what_a_payload_injects():
    # Uncapped, the proportional margin grew past the payload's own 5s sleep once the
    # baseline passed ~10s, so on the endpoints most likely to be slow a real injected delay
    # became unreachable by construction. The cap keeps the tell attainable.
    tx = [_rec(label="__baseline__", elapsed=14.0), *_sleeps(elapsed=19.0)]
    v = _c(tx, "sqli")
    assert v.status == "CONFIRMED" and v.confidence == "medium"


def test_sqli_error_not_confirmed_when_it_is_only_the_reflected_payload():
    # An app that mirrors the request back must not self-fire the SQL-error tell — the
    # error signature has to be the target's, not the payload echoed.
    err = "you have an error in your SQL syntax"
    v = _c([_rec(text=f"echo: {err}", params={"p": f"1' {err}"})], "sqli")
    assert v.status != "CONFIRMED"


def test_xss_marker_reflected_confirms():
    v = _c([_rec(text=f"<b>{M.xss}</b>", params={"p": M.xss})], "xss")
    assert v.status == "CONFIRMED" and v.param == "p"


def test_xss_reflection_reports_the_content_type_for_the_judge():
    # The tell still fires (the reflection is a fact), but it reports the response
    # Content-Type so the judge rules on context — a marker echoed into application/json is
    # not XSS, and that call is the judge's, not a hardcoded allowlist's in the oracle.
    v = _c([_rec(text=f'{{"name":"{M.xss}"}}', params={"p": M.xss},
                 headers={"Content-Type": "application/json; charset=utf-8"})], "xss")
    assert v.status == "CONFIRMED"
    assert "application/json" in v.evidence


def test_xss_escaped_refuted():
    assert _c([_rec(text="&lt;evxabcd1234&gt;", params={"p": M.xss})], "xss").status == "NOT_CONFIRMED"


def test_ssti_evaluated_confirms_but_not_from_baseline():
    tx = [_rec(label="__baseline__", text="hello"),
          _rec(text="result 20000 ok", params={"p": M.ssti_expr})]
    assert _c(tx, "ssti").status == "CONFIRMED"


def test_path_passwd_confirms():
    assert _c([_rec(text="root:x:0:0:root:/root:/bin/bash")], "path").status == "CONFIRMED"


def test_open_redirect_to_canary_confirms():
    v = _c([_rec(status=302, headers={"Location": f"https://{M.redirect_host}/"})], "open_redirect")
    assert v.status == "CONFIRMED"


def test_open_redirect_evidence_redacts_the_location_it_quotes():
    """The tell quotes the whole `Location` header so a reader can see where it pointed —
    and that is unbounded target text which can carry a token in its query. Evidence is
    stamped onto the report AND spliced into the judge's prompt, so it is masked here, at
    the one place the header enters a string that leaves the process."""
    from vvaharness.exploit_verification import safety
    tok = "sess-9f2b1c7d4e8a0b3f6c2d"
    safety.register_secret(tok)
    loc = f"https://{M.redirect_host}/cb?token={tok}"
    v = _c([_rec(status=302, headers={"Location": loc})], "open_redirect")
    assert v.status == "CONFIRMED"                 # still confirms — the tell is intact
    assert tok not in v.evidence
    assert M.redirect_host in v.evidence           # the canary is what proves it


# ── cmd: reflection / OOB / timing ────────────────────────────────────────────

def test_cmd_output_reflected_confirms():
    assert _c([_rec(text="uid=0(root) gid=0(root) groups=0(root)")], "cmd").status == "CONFIRMED"


def test_cmd_oob_callback_with_the_computed_value_is_proof():
    # Only a shell turns $((4920*5040)) into 24796800 in the callback path
    v = oracle.confirm([_rec(oob_nonce="cmd0001x")], subtype="cmd", markers=M_CMD,
                       oob=_OOB("cmd0001x", path="/cmd0001x/24796800"))
    assert v.status == "CONFIRMED" and v.confidence == "high"
    assert oracle.is_oob_proof(v) and not oracle.is_hint(v)


@pytest.mark.parametrize("path", [
    "/cmd0001x",                                   # bare fetch, no arithmetic at all
    "/cmd0001x/$((4920*5040))",                    # URL fetched verbatim (SSRF / scraper)
    "/cmd0001x/%24%28%284920%2A5040%29%29",        # same, percent-encoded by the fetcher
], ids=["bare", "verbatim", "encoded"])
def test_cmd_oob_callback_without_the_computed_value_is_only_a_hint(path):
    v = oracle.confirm([_rec(oob_nonce="cmd0001x")], subtype="cmd", markers=M_CMD,
                       oob=_OOB("cmd0001x", path=path))
    assert v.status == "CONFIRMED" and v.confidence == "low"
    assert oracle.is_hint(v) and not oracle.is_oob_proof(v)


def test_cmd_markers_without_the_computed_value_never_prove():
    # Markers from before the field existed (empty expected) cannot produce a proof
    v = _c([_rec(oob_nonce="cmd0001x")], "cmd", oob=_OOB("cmd0001x", path="/cmd0001x/"))
    assert oracle.is_hint(v) and not oracle.is_oob_proof(v)


def test_minted_cmd_expected_value_is_not_in_its_own_expression():
    # The verbatim-fetch guard relies on the product never appearing in the expression text
    from vvaharness.exploit_verification.payloads.markers import mint_markers
    for i in range(200):
        m = mint_markers(SimpleNamespace(file=f"f{i}.py", line_start=i, title="t"))
        assert m.cmd_calc_expected and m.cmd_calc_expected not in m.cmd_calc_expr
        assert m.cmd_calc_expected != m.ssti_expected


# ── ssrf / xxe with reflection guard + OOB ────────────────────────────────────

def test_ssrf_oob_confirms():
    v = _c([_rec(oob_nonce="ssrf01x")], "ssrf", oob=_OOB("ssrf01x"))
    assert v.status == "CONFIRMED" and v.confidence == "high" and oracle.is_oob_proof(v)


def test_oob_proof_needs_the_exact_tell():
    # Other high tells are not callback proofs, and neither is a non-CONFIRMED verdict
    assert not oracle.is_oob_proof(_c([_rec(text="uid=0(root) gid=0(root)")], "cmd"))
    xxe = _c([_rec(oob_nonce="xxe01x")], "xxe", oob=_OOB("xxe01x"))
    assert xxe.status == "CONFIRMED" and not oracle.is_oob_proof(xxe)
    assert not oracle.is_oob_proof(_c([_rec(oob_nonce="ssrf01x")], "ssrf", oob=_OOB("other")))


def test_a_blind_xxe_callback_is_a_hint_not_proof():
    """A scraper or a link-previewing XML parser fetches the SYSTEM URL as a plain link, so the
    bare callback rated high made a hard proof that skipped static."""
    xxe = _c([_rec(oob_nonce="xxe01x")], "xxe", oob=_OOB("xxe01x"))
    assert xxe.status == "CONFIRMED" and oracle.is_hint(xxe) and not oracle.is_oob_proof(xxe)
    # The in-band file read is unchanged
    read = _c([_rec(text="root:x:0:0:root:/root:/bin/sh", body="<xml/>")], "xxe")
    assert read.confidence == "high" and not oracle.is_hint(read)


@pytest.mark.parametrize("order", ["callback-first", "read-first"])
def test_a_callback_in_the_same_plan_never_hides_an_xxe_file_read(order):
    """Regression guard: the xxe template sends its callback and file-read payloads together,
    so reading the callback first downgraded a real external-entity read to a hint."""
    cb = _rec(oob_nonce="xxe01x")
    read = _rec(text="root:x:0:0:root:/root:/bin/sh", body="<xml/>")
    tx = [cb, read] if order == "callback-first" else [read, cb]
    v = _c(tx, "xxe", oob=_OOB("xxe01x"))
    assert v.status == "CONFIRMED" and v.confidence == "high" and not oracle.is_hint(v)


def test_ssrf_metadata_fetched_confirms():
    v = _c([_rec(status=200, text="ami-1234abcd instance-id i-0", params={"url": "http://x"})], "ssrf")
    assert v.status == "CONFIRMED"


def test_ssrf_reflected_metadata_does_not_confirm():
    # the signature is only present because we asked for it (echoed) → not fetched
    v = _c([_rec(status=200, text="instance-id", params={"url": "instance-id"})], "ssrf")
    assert v.status != "CONFIRMED"


def test_xxe_file_read_confirms():
    assert _c([_rec(text="root:x:0:0:root:/root:/bin/sh", body="<xml/>")], "xxe").status == "CONFIRMED"


# ── authz ─────────────────────────────────────────────────────────────────────

def _authz_pair(**payload_kw):
    """A credentialed baseline plus an uncredentialed payload on the SAME route —
    the only shape that lets authz confirm."""
    payload_kw.setdefault("status", 200)
    payload_kw.setdefault("text", "secret admin data")
    return [_authed_rec(),
            _rec(authed=False, label="no_credentials", seq=2, **payload_kw)]


def test_authz_confirms_on_a_credentialed_uncredentialed_pair():
    """The confirming shape: one route, two identities, and the one that presented
    nothing still returns data."""
    v = _c(_authz_pair(), "authz")
    assert v.status == "CONFIRMED"
    assert v.control_seq == 1                    # points at the credentialed half
    assert "no credential was presented" in v.evidence


def test_authz_enforced_refuted():
    v = _c([_rec(authed=False, status=403, text="forbidden", label="no_credentials")],
           "authz", credentialed=True)
    assert v.status == "NOT_CONFIRMED"


def test_authz_is_inconclusive_when_no_credential_was_presented():
    """Dropping credentials only tests authorization if a credential actually went
    out. When none did, the "authenticated" baseline and the unauthenticated payload
    are the identical request, so a 200 here would "confirm" any public endpoint —
    the honest verdict is INCONCLUSIVE.

    Regression: on a run with no EV_AUTH_* set this vacuously confirmed every authz
    finding, because the gate asked whether a credential was *configured*
    (``has_credential`` answers True for strategy ``none``) instead of whether one was
    *presented*.
    """
    tx = [_rec(authed=False, status=200, text="secret admin data", label="no_credentials")]
    v = _c(tx, "authz", credentialed=False)
    assert v.status == "INCONCLUSIVE"
    assert "no credential was presented" in v.evidence


#: The wire shape shared by both causes: the baseline goes out as the primary identity and
#: attaches nothing, then the uncredentialed payload follows. Which cause it is cannot be
#: read from these records — only from whether the run configured a credential.
def _authed_but_empty_tx():
    return [_rec(authed=True, status=200, text="data", label="__baseline__", seq=1),
            _rec(authed=False, status=200, text="secret admin data",
                 label="no_credentials", seq=2)]


def test_authz_says_so_when_a_configured_credential_never_reached_the_wire():
    """A credential IS set up and did not go out — a login/OAuth2 flow that never minted,
    or an api-key location that attaches nothing. The comparison is unsound either way, but
    the cause is the opposite of "none configured", and it is the cause that decides what
    the reader does next: the general wording tells an operator who already set EV_AUTH_*
    to set EV_AUTH_*.
    """
    v = oracle.confirm(_authed_but_empty_tx(), subtype="authz", markers=M,
                       credentialed=False, credential_configured=True)
    assert v.status == "INCONCLUSIVE" and v.unverifiable is True
    assert "sent as authenticated but presented no credential" in v.evidence
    assert "never minted" in v.evidence            # names the actionable cause
    assert "Set EV_AUTH_*" not in v.evidence       # NOT the misdiagnosis


def test_authz_does_not_claim_a_credential_was_configured_when_none_was():
    """The same wire shape with NO auth configured, which is the common case and must keep
    the general advice. Every request carries `authed=True` by default and
    `EV_AUTH_STRATEGY=none` attaches nothing, so this transcript is identical to the one
    above — telling those two apart is why the config half is passed in rather than
    inferred. Claiming "a credential is configured" here would be simply false.
    """
    v = oracle.confirm(_authed_but_empty_tx(), subtype="authz", markers=M,
                       credentialed=False, credential_configured=False)
    assert v.status == "INCONCLUSIVE"
    assert "Set EV_AUTH_*" in v.evidence
    assert "credential is configured" not in v.evidence


def test_authz_still_says_set_ev_auth_when_nothing_was_configured():
    """The default: a caller that cannot say gets the general wording."""
    tx = [_rec(authed=False, status=200, text="secret admin data", label="no_credentials")]
    v = _c(tx, "authz", credentialed=False)
    assert v.status == "INCONCLUSIVE"
    assert "Set EV_AUTH_*" in v.evidence
    assert "sent as authenticated" not in v.evidence


def test_authed_without_credential_is_measured_not_configured():
    """The predicate itself: it reads the wire, so it is true for a credential that stopped
    working mid-run as well as one that never worked, and false once one really went out."""
    applied = [_rec(authed=True, auth_applied={"header:authorization"})]
    assert oracle.authed_without_credential(applied) is False
    assert oracle.authed_without_credential([_rec(authed=True, auth_applied=())]) is True
    # a deliberately unauthenticated probe is not a failure — it never claimed otherwise
    assert oracle.authed_without_credential([_rec(authed=False, auth_applied=())]) is False
    assert oracle.authed_without_credential([]) is False


def test_authz_does_not_confirm_when_no_record_carried_a_credential():
    """Belt and braces for the case above: even told ``credentialed=True``, the tell
    re-checks the records themselves and finds no credentialed half to compare
    against, so it cannot confirm."""
    tx = [_rec(authed=True, status=200, text="data", label="__baseline__", seq=1),
          _rec(authed=False, status=200, text="secret admin data",
               label="no_credentials", seq=2)]
    assert _c(tx, "authz", credentialed=True).status != "CONFIRMED"


def test_authz_needs_the_credentialed_counterpart_on_the_same_route():
    """Two unrelated requests are not a differential. The credentialed record must be
    on the same method+route, or what is being compared is two endpoints."""
    tx = [_authed_rec(url="http://t/other"),
          _rec(authed=False, status=200, text="secret admin data",
               label="no_credentials", seq=2)]
    assert _c(tx, "authz", credentialed=True).status != "CONFIRMED"


@pytest.mark.parametrize("body", ["null", "{}", "[]", '""', "   "])
def test_authz_rejects_an_empty_response_as_data(body):
    """"Returned 200 with data" is the whole claim, so an empty-ish body must not
    satisfy it. A handler that falls off the end without returning serialises to
    ``null`` — four bytes that are truthy as a string and mean the opposite of data
    disclosure. Regression: false confirmations rested on a 200 ``null``."""
    assert _c(_authz_pair(text=body), "authz").status != "CONFIRMED"


def test_authz_never_uses_the_invalid_credential_probe_as_evidence():
    """``invalid_bearer_token`` is a CONTROL — it characterises the endpoint. It rides
    ``identity: none`` but still sends an Authorization header, so it is not an
    uncredentialed request and must never be returned as the confirming record."""
    tx = [_authed_rec(),
          _rec(authed=False, status=200, text="secret admin data", seq=2,
               label="invalid_bearer_token", auth_applied={"header:authorization"})]
    assert _c(tx, "authz", credentialed=True).status != "CONFIRMED"


def test_authz_confirms_only_at_medium_so_static_still_decides():
    """A request cannot tell a *public* endpoint from a *broken-authz* one — both
    answer 200 with data anonymously. So authz is evidence, not proof: `medium`
    keeps it out of `_is_hard_proof`, and the static verifier keeps the verdict.

    Regression: at `high` this overrode static verification, so a finding
    mis-mapped onto an unrelated endpoint could publish that endpoint's ordinary
    behaviour as exploit-verified at CVSS 7.5.
    """
    from vvaharness.exploit_verification.verify.router import _is_hard_proof
    v = _c(_authz_pair(), "authz")
    assert v.status == "CONFIRMED"
    assert v.confidence == "medium"
    assert _is_hard_proof(v) is False       # -> _stamp_evidence, not _stamp


# ── noauth: missing authentication (single unauthenticated request) ────────────
#
# The other proof shape for auth: the endpoint requires NO credential at all, so a
# single unauthenticated request that succeeds is the proof — no credential to drop,
# no second identity. Distinct from `authz`, which is a differential.

#: A finding that genuinely claims a missing-auth defect (so `_corroborates` passes).
_MISSING_AUTH = _Finding(title="Endpoint requires no authentication", cwe="CWE-306")


def test_noauth_confirms_on_an_anonymous_state_change():
    """An unauthenticated POST the server accepts (2xx) is the tell — the privileged
    action ran with no credential. `medium`, so static still owns the verdict."""
    tx = [_rec(method="POST", authed=False, status=201, text="created",
               label="no_credentials")]
    v = _c(tx, "noauth", finding=_MISSING_AUTH, credentialed=False)
    assert v.status == "CONFIRMED"
    assert v.confidence == "medium"
    assert "unauthenticated" in v.evidence


def test_noauth_confirms_on_an_anonymous_get_with_data():
    tx = [_rec(method="GET", authed=False, status=200, text="secret catalog",
               label="no_credentials")]
    assert _c(tx, "noauth", finding=_MISSING_AUTH, credentialed=False).status == "CONFIRMED"


def test_an_empty_transcript_says_nothing_was_sent():
    """When the adaptive loop does not run, a subtype with no deterministic payload template
    can reach the oracle with an EMPTY transcript. The no-diagnostic wording ("every response
    was a transport error or a 5xx") is vacuously true of no responses at all and reads as a
    claim about the target, so the empty case gets its own sentence."""
    v = _c([], "", finding=None, credentialed=False)
    assert v.status == "INCONCLUSIVE"
    assert "no live request reached the target" in v.evidence
    assert "transport error" not in v.evidence


def test_noauth_inconclusive_without_corroboration():
    """The tell fires on any public endpoint, so the finding must actually CLAIM a
    missing-auth defect. A finding that does not is INCONCLUSIVE, not confirmed —
    the endpoint may be public by design.

    But it is NOT `unverifiable`: a failed noauth corroboration says the subtype is wrong,
    not that no evidence exists. This arrives on a route-bound active finding whose
    transcript may well prove the defect it does claim, so the tell is withheld and the
    judge keeps its authority over the rest — unlike the host-level subtypes, whose
    passive transcript holds nothing else and which do refuse outright."""
    unrelated = _Finding(title="Slow regex causes ReDoS", description="catastrophic backtracking",
                         cwe="CWE-400")
    tx = [_rec(method="GET", authed=False, status=200, text="data", label="no_credentials")]
    v = _c(tx, "noauth", finding=unrelated, credentialed=False)
    assert v.status != "CONFIRMED"
    assert v.unverifiable is False
    assert "tell was withheld" in v.evidence


@pytest.mark.parametrize("body", ["null", "{}", "[]", '""', "   "])
def test_noauth_confirms_on_an_empty_get_body(body):
    """Missing-authentication is proven by ACCESS, not by DATA: being served 200
    instead of turned away IS the tell, whether or not this particular call had
    anything to return. An empty test database must not sink an otherwise-genuine
    missing-auth confirm. Regression: this used to require `_has_content` and so
    wrongly fell to INCONCLUSIVE on a real no-auth endpoint whose response happened
    to be empty."""
    tx = [_rec(method="GET", authed=False, status=200, text=body, label="no_credentials")]
    v = _c(tx, "noauth", finding=_MISSING_AUTH, credentialed=False)
    assert v.status == "CONFIRMED"
    assert v.confidence == "medium"
    assert "no data to return" in v.evidence


def test_noauth_confirms_with_data_uses_the_data_wording():
    """The evidence sentence still names data when it was present, distinct from the
    served-but-empty wording above."""
    tx = [_rec(method="GET", authed=False, status=200, text="secret catalog",
               label="no_credentials")]
    v = _c(tx, "noauth", finding=_MISSING_AUTH, credentialed=False)
    assert v.status == "CONFIRMED"
    assert "with data" in v.evidence


def test_noauth_does_not_confirm_on_an_auth_rejection():
    """A 401/403 to the unauthenticated request means the control DID run — the
    opposite of the finding's claim — so it must not confirm regardless of body."""
    for status in (401, 403):
        tx = [_rec(method="GET", authed=False, status=status, text="",
                   label="no_credentials")]
        assert _c(tx, "noauth", finding=_MISSING_AUTH, credentialed=False).status != "CONFIRMED"


def test_noauth_ignores_a_request_that_presented_a_credential():
    """The tell is about UNauthenticated access, so a record that applied a credential
    is not evidence for it."""
    tx = [_rec(method="POST", authed=True, status=201, text="created",
               label="no_credentials", auth_applied={"header:authorization"})]
    assert _c(tx, "noauth", finding=_MISSING_AUTH).status != "CONFIRMED"


# ── passive: cors / headers / cookies ─────────────────────────────────────────

def _cors_tx():
    return [_rec(sent_headers={"Origin": "https://evil.example"},
                 headers={"Access-Control-Allow-Origin": "https://evil.example",
                          "Access-Control-Allow-Credentials": "true"})]


def test_cors_reflected_origin_with_credentials_confirms():
    f = _Finding(title="Wildcard CORS with credentials")
    assert _c(_cors_tx(), "cors", finding=f).status == "CONFIRMED"


def test_headers_missing_confirms():
    f = _Finding(title="Missing security headers allow clickjacking")
    v = _c([_rec(label="__baseline__", status=200, headers={"Content-Type": "text/html"})],
           "headers", finding=f)
    assert v.status == "CONFIRMED" and v.confidence == "medium"


def test_cookies_missing_flags_confirms():
    f = _Finding(title="Session cookie missing HttpOnly")
    v = _c([_rec(headers={"Set-Cookie": "sid=abc; Path=/"})], "cookies", finding=f)
    assert v.status == "CONFIRMED"


# ── host-level relevance gate ─────────────────────────────────────────────────
#
# headers/cookies/cors tells describe the TARGET, not any payload, so they fire
# for whatever finding happens to be routed to them. These pin that a hit only
# counts when the finding actually claims that class of defect.

def test_headers_tell_rejected_for_an_unrelated_finding():
    # a finding unrelated to headers must not confirm because the host lacks X-Frame-Options
    f = _Finding(title="TLS certificate verification disabled in an HTTP client",
                 description="verify=False on every outbound request",
                 cwe="CWE-295")
    v = _c([_rec(label="__baseline__", status=200, headers={"Content-Type": "text/html"})],
           "headers", finding=f)
    assert v.status == "INCONCLUSIVE" and "cannot speak to this finding" in v.evidence


def test_cors_tell_rejected_for_an_unrelated_finding():
    f = _Finding(title="Plaintext mysql:// URL in ConfigMap", description="no TLS")
    assert _c(_cors_tx(), "cors", finding=f).status == "INCONCLUSIVE"


def test_host_level_tell_fails_closed_without_a_finding():
    v = _c([_rec(label="__baseline__", status=200, headers={"Content-Type": "text/html"})],
           "headers")
    assert v.status == "INCONCLUSIVE"


def test_broad_origin_cwe_still_needs_corroborating_prose():
    """CWE-346 (Origin Validation Error) covers cache keying, postMessage and
    Referer checks too, so it must not be treated as definitionally CORS — a
    *caching* finding carrying 346 must not route to the cors tell."""
    f = _Finding(title="Refresh flag ignored: response served from cache",
                 description="the response is served from cache", cwe="CWE-346")
    assert _c(_cors_tx(), "cors", finding=f).status == "INCONCLUSIVE"


def test_cors_prose_corroborates_a_broad_cwe():
    f = _Finding(title="Permissive CORS policy reflects any Origin", cwe="CWE-346")
    assert _c(_cors_tx(), "cors", finding=f).status == "CONFIRMED"


def test_bare_word_origin_does_not_corroborate_cors():
    # "original" must not read as a CORS claim
    f = _Finding(title="Cache returns the original response", description="stale data")
    assert _c(_cors_tx(), "cors", finding=f).status == "INCONCLUSIVE"


def test_definitional_cwe_corroborates_without_matching_prose():
    # CWE-1021 *is* clickjacking, so it must not need the word in its description
    f = _Finding(title="Dashboard can be framed", description="no protection", cwe="CWE-1021")
    v = _c([_rec(label="__baseline__", status=200, headers={"Content-Type": "text/html"})],
           "headers", finding=f)
    assert v.status == "CONFIRMED"


def test_payload_bound_tell_needs_no_finding():
    # sqli et al are self-evidencing — the tell fires on OUR payload coming back
    v = _c([_rec(status=500, text="sqlite3.OperationalError: syntax error",
                 params={"p": "1'"})], "sqli")
    assert v.status == "CONFIRMED"


# ── absence-based tells must not fire on an error page ────────────────────────

def test_headers_tell_ignores_an_error_page():
    """A 404 legitimately omits headers a served page sets, so confirming off one
    reflects probing an unrouted path (map_passive's host-root fallback) rather
    than a real defect."""
    f = _Finding(title="Missing security headers")
    v = _c([_rec(label="__baseline__", status=404, headers={"Content-Type": "application/json"})],
           "headers", finding=f)
    assert v.status != "CONFIRMED"


def test_headers_tell_prefers_a_served_response_over_a_404_baseline():
    f = _Finding(title="Missing security headers")
    tx = [_rec(label="__baseline__", status=404, headers={}),
          _rec(label="p1", status=200, headers={"Content-Type": "text/html"})]
    v = _c(tx, "headers", finding=f)
    assert v.status == "CONFIRMED" and v.repro_detail.resp_status == 200


# ── conservative subtypes + fallback ──────────────────────────────────────────

def test_idor_is_inconclusive():
    v = _c([_rec(status=200, text="data")], "idor")
    assert v.status == "INCONCLUSIVE"


def test_deser_without_oob_is_inconclusive():
    assert _c([_rec(status=200, text="ok")], "deser").status == "INCONCLUSIVE"


def test_deser_oob_callback_is_only_a_hint():
    # An app that fetches URLs found in JSON calls back the same way: not deserialization proof
    v = _c([_rec(oob_nonce="deser1x")], "deser", oob=_OOB("deser1x"))
    assert v.status == "CONFIRMED" and v.confidence == "low"
    assert oracle.is_hint(v) and not oracle.is_oob_proof(v)


def test_empty_transcript_is_inconclusive():
    assert _c([], "sqli").status == "INCONCLUSIVE"


def test_diagnostic_but_no_tell_is_not_confirmed():
    assert _c([_rec(status=200, text="ok", params={"p": "x"})], "sqli").status == "NOT_CONFIRMED"


# ── a 401/403/404 never got past routing or access control ────────────────────

def test_all_404_is_inconclusive_not_refuted():
    tx = [_rec(status=404, text="nope", params={"p": "1'"}, seq=1),
          _rec(status=404, text="nope", params={"p": "x"}, seq=2)]
    v = _c(tx, "sqli")
    assert v.status == "INCONCLUSIVE" and v.requests_made == 2
    assert "none reached the code under test" in v.evidence and "404" in v.evidence


@pytest.mark.parametrize("status", [401, 403])
def test_authenticated_401_403_is_inconclusive_not_refuted(status):
    tx = [_rec(status=status, text="denied", params={"p": "1'"},
               auth_applied={"header:authorization"})]
    v = _c(tx, "sqli")
    assert v.status == "INCONCLUSIVE" and str(status) in v.evidence


@pytest.mark.parametrize("served", [200, 400, 405, 422])
def test_a_response_that_reached_the_code_among_404s_still_refutes(served):
    # 400/405/422 come from the app's own handler, so they answer the claim as a 200 does
    tx = [_rec(status=404, text="nope", params={"p": "1'"}, seq=1),
          _rec(status=served, text="answer", params={"p": "x"}, seq=2)]
    assert _c(tx, "sqli").status == "NOT_CONFIRMED"


def test_404_with_a_5xx_is_not_refuted():
    tx = [_rec(status=404, text="nope", params={"p": "1'"}, seq=1),
          _rec(status=500, text="boom", params={"p": "x"}, seq=2)]
    v = _c(tx, "sqli")
    assert v.status == "INCONCLUSIVE"
    # Regression guard: the evidence said every response was a transport error or a 5xx
    assert "transport error or a 5xx," not in v.evidence
    assert "a 404 that stopped the request before the code" in v.evidence


@pytest.mark.parametrize("status", [401, 403])
def test_authz_unauthenticated_refusal_alone_still_refutes(status):
    tx = [_rec(authed=False, status=status, text="denied", label="no_credentials")]
    assert _c(tx, "authz", credentialed=True).status == "NOT_CONFIRMED"


def test_authz_unauthenticated_404_is_not_an_answer():
    tx = [_rec(authed=False, status=404, text="nope", label="no_credentials")]
    assert _c(tx, "authz", credentialed=True).status == "INCONCLUSIVE"


def test_authz_refusal_refutes_when_the_credentialed_request_was_served():
    tx = [_authed_rec(status=200),
          _rec(authed=False, status=401, text="denied", label="no_credentials", seq=2)]
    assert _c(tx, "authz").status == "NOT_CONFIRMED"


def test_authz_refusal_does_not_refute_when_the_credentialed_request_was_refused():
    # The comparison is unsound: the credentialed identity itself never got through
    tx = [_authed_rec(status=403, text="Unauthorized"),
          _rec(authed=False, status=401, text="Not authenticated", label="no_credentials", seq=2)]
    assert _c(tx, "authz").status == "INCONCLUSIVE"


def test_noauth_refusal_follows_the_same_rule():
    f = _Finding(title="Missing authentication", cwe="CWE-306")
    refused = _rec(authed=False, status=401, text="denied", label="no_credentials", seq=2)
    assert _c([refused], "noauth", finding=f).status == "NOT_CONFIRMED"
    assert _c([_authed_rec(status=403), refused], "noauth", finding=f).status == "INCONCLUSIVE"


def test_an_idor_transcript_refused_at_every_step_is_inconclusive():
    """Every credentialed request 403 and both unauthenticated probes 401, on
    GET /invoice/{id}: the credentialed identity never got through, so nothing was compared."""
    bearer = {"header:authorization"}
    base = "http://127.0.0.1:5000/invoice/"
    tx = [
        _rec(status=403, text='{"error":"forbidden"}', url=base + "0", label="__baseline__",
             seq=1, auth_applied=bearer),
        _rec(authed=False, status=401, text='{"error":"login required"}', url=base + "0",
             label="no_credentials", seq=2),
        _rec(authed=False, status=401, text='{"error":"bad token"}',
             url=base + "0", label="invalid_bearer_token", seq=3, auth_applied=bearer),
    ] + [_rec(status=403, text='{"error":"forbidden"}', url=base + oid, label="",
              seq=4 + i, auth_applied=bearer) for i, oid in enumerate(("1", "2", "3", "4"))]
    v = _c(tx, "authz")
    assert v.status == "INCONCLUSIVE" and v.requests_made == 7
    assert "401/403" in v.evidence
