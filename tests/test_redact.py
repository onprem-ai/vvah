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

"""Unit tests for vvaharness.report.redact.

Offline and deterministic: pure-function string redaction, no network,
no subprocess, no clock -- except the single ReDoS regression bound
(`test_secret_long_whitespace_run_after_separator_is_linear`), whose loose
wall-clock ceiling only separates linear from quadratic backtracking. All
card numbers below are well-known public test PANs (e.g.
4111-1111-1111-1111) — not live cardholder data.
"""
import time

import pytest

from vvaharness.report import redact as R
from vvaharness.report.redact import (
    _cc_network,
    _luhn,
    _ssn_valid,
    redact,
    redact_counts,
    redact_tree,
)

# Low-level validators

@pytest.mark.parametrize("text, expected", [
    ("4111 1111 1111 1111 12", "[REDACTED-PAN] 12"),
    ("12 4111 1111 1111 1111", "12 [REDACTED-PAN]"),
])
def test_pan_window_preserves_adjacent_group(text, expected):
    assert redact(text, carry=False) == expected


@pytest.mark.parametrize("kind", ["RSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK"])
def test_complete_pem_variants(kind):
    text = f"-----BEGIN {kind}-----\nABCDEFGHIJKLMNOP\n-----END {kind}-----\nordinary prose"
    out, counts = redact_counts(text, carry=False)
    assert "ABCDEFGHIJKLMNOP" not in out
    assert out.endswith("\nordinary prose")
    assert out.count("\n") == text.count("\n")
    assert counts["PRIVATE-KEY"] == 1


def test_endless_pem_large_body_has_bounded_regex_memory():
    import tracemalloc

    # Isolate the complete-block matcher: the truncated-block rule has a separate
    # contract. Allocate input before tracing so only matcher working memory counts.
    complete_pem = next(rx for label, rx, _ in R._PATTERNS if label == "PRIVATE-KEY")
    text = "-----BEGIN RSA PRIVATE KEY-----\n" + "A" * (3 * 1024 * 1024)
    # Do not disturb a tracer owned by the caller (whose peak may predate this test).
    if tracemalloc.is_tracing():
        pytest.skip("requires an independent allocation tracing session")
    tracemalloc.start()
    try:
        assert complete_pem.search(text) is None
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 16 * 1024 * 1024, f"PEM matcher allocated {peak:,} bytes"


@pytest.mark.parametrize("prose", [
    "Impact: sensitive data exposure", "Severity: High", "File: a.py",
    "sixteenletterword", "A" * 31,
    "Comment: this is prose after the body",
])
def test_truncated_pem_stops_before_report_prose(prose):
    body = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
    text = f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n{prose}\ntail"
    out, counts = redact_counts(text, carry=False)
    assert body not in out
    assert out.endswith(f"\n{prose}\ntail")
    assert counts == {"PRIVATE-KEY": 1}


@pytest.mark.parametrize("header", [
    "Proc-Type", "DEK-Info", "Version", "Comment", "Charset", "Hash", "MessageID",
])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_truncated_pem_accepts_only_prebody_armour_headers(header, newline):
    body = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
    text = newline.join([
        "-----BEGIN PGP PRIVATE KEY BLOCK-----", f"{header}: synthetic metadata",
        "", body, "=ABCD", "Impact: preserved prose",
    ])
    out, counts = redact_counts(text, carry=False)
    assert body not in out
    assert "synthetic metadata" not in out
    assert "=ABCD" not in out
    assert out.endswith(newline + "Impact: preserved prose")
    assert out.count("\n") == text.count("\n")
    assert counts == {"PRIVATE-KEY": 1}


def test_truncated_pem_preserves_following_prose():
    text = "-----BEGIN RSA PRIVATE KEY-----\nABCDEFGHIJKLMNOPQRSTUVWXYZ012345\nordinary prose continues here\ntail"
    out, counts = redact_counts(text, carry=False)
    assert "ABCDEFGHIJKLMNOP" not in out
    assert out.endswith("ordinary prose continues here\ntail")
    assert out.count("\n") == text.count("\n")
    assert counts["PRIVATE-KEY"] == 1


def test_tempered_pem_does_not_cross_another_begin():
    text = ("-----BEGIN RSA PRIVATE KEY-----\nABCDEFGHIJKLMNOPQRSTUVWXYZ012345\n"
            "ordinary prose between blocks\n"
            "-----BEGIN EC PRIVATE KEY-----\nQRSTUVWXYZ012345\n"
            "-----END EC PRIVATE KEY-----")
    out, counts = redact_counts(text, carry=False)
    assert "ordinary prose between blocks" in out
    assert "ABCDEFGHIJKLMNOP" not in out
    assert "QRSTUVWXYZ012345" not in out
    assert counts["PRIVATE-KEY"] == 2


@pytest.mark.parametrize("token", [
    "glpat-" + "A" * 20, "npm_" + "B" * 36,
    "pypi-AgEIcHlwaS5vcmc" + "C" * 50,
    "SG." + "D" * 22 + "." + "E" * 43,
    "sk-proj-" + "F" * 40, "sk-svcacct-" + "G" * 40,
    "sk-admin-" + "H" * 40,
    "hooks.slack.com/services/T123/B456/" + "J" * 24,
    "AccountKey=" + "K" * 86 + "==",
])
def test_vendor_formats_masked_without_keyword(token):
    out, counts = redact_counts(f"before {token} after", carry=False)
    assert out == "before [REDACTED-VENDOR-TOKEN] after"
    assert counts == {"VENDOR-TOKEN": 1}


def test_closing_quote_after_password_label_does_not_hide_later_token(monkeypatch):
    from collections import OrderedDict

    monkeypatch.setattr(R, "_KNOWN_VALUES", OrderedDict())
    text = 'logger.warning("password: ", user, token="Zq9XvLk2mRwT")'
    out, counts = redact_counts(text)
    assert out == 'logger.warning("password: ", user, token="[REDACTED-SECRET]")'
    assert counts == {"SECRET": 1}
    assert ", user, token=" in out


def test_quoted_code_shaped_secret_not_exempted():
    assert redact('password="params.get(value)"', carry=False) == 'password="[REDACTED-SECRET]"'


@pytest.mark.parametrize("secret", [
    "/Qk3xP9vLm2Zr8TnWd4Yb7Hc1AeUo5Gs=",
    "correct horse battery staple 92",
])
def test_quoted_slash_secret_and_spaced_passphrase_carry(secret, monkeypatch):
    from collections import OrderedDict

    monkeypatch.setattr(R, "_KNOWN_VALUES", OrderedDict())
    out, counts = redact_counts(f'secret_key = "{secret}"')
    assert out == 'secret_key = "[REDACTED-SECRET]"'
    assert counts == {"SECRET": 1}
    out, counts = redact_counts(f"Leaked: {secret}")
    assert out == "Leaked: [REDACTED-SECRET-RESTATED]"
    assert counts == {"SECRET-RESTATED": 1}


@pytest.mark.parametrize("route", [
    "/api/private", "/tenant-name/v1/", "/users/~current/profile%20name",
    "/admin/reset_password", "/api/v1/users/login",
])
def test_route_shaped_values_do_not_carry(route, monkeypatch):
    from collections import OrderedDict

    monkeypatch.setattr(R, "_KNOWN_VALUES", OrderedDict())
    assert redact(f'password="{route}"') == 'password="[REDACTED-SECRET]"'
    text = f"Visit {route} for details"
    assert redact(text) == text
    assert redact.last_counts == {}


@pytest.mark.parametrize("secret, prefix, suffix", [
    ("Ab1+cD2/eF3gH4==", "", "x"),
    ("/Ab1+cD2eF3gH4", "x", ""),
    ("/Ab1+cD2eF3gH4==", "x", "y"),
])
def test_carry_boundary_checks_only_word_shaped_value_edges(secret, prefix, suffix, monkeypatch):
    from collections import OrderedDict

    monkeypatch.setattr(R, "_KNOWN_VALUES", OrderedDict())
    assert redact(f'secret_key="{secret}"') == 'secret_key="[REDACTED-SECRET]"'
    text = f"copy {prefix}{secret}{suffix}"
    out, counts = redact_counts(text)
    assert out == f"copy {prefix}[REDACTED-SECRET-RESTATED]{suffix}"
    assert counts == {"SECRET-RESTATED": 1}
    assert redact(out) == out


def test_distinctive_carried_secret_masks_inside_longer_token(monkeypatch):
    from collections import OrderedDict

    monkeypatch.setattr(R, "_KNOWN_VALUES", OrderedDict())
    secret = "sk_test_abcdef1234567890"
    assert secret not in redact(f"api_key = {secret}")
    out, counts = redact_counts(f"cache key prefix_{secret}_suffix and {secret}")
    assert out == "cache key prefix_[REDACTED-SECRET-RESTATED]_suffix and [REDACTED-SECRET-RESTATED]"
    assert counts == {"SECRET-RESTATED": 2}


@pytest.mark.parametrize("value", ["ShortKey92", "lowercasepassphrasevalue"])
def test_short_or_low_diversity_carry_requires_token_boundaries(value, monkeypatch):
    from collections import OrderedDict

    monkeypatch.setattr(R, "_KNOWN_VALUES", OrderedDict())
    assert value not in redact(f'password="{value}"')
    text = f"prefix_{value}_suffix then {value} then {value}9"
    out, counts = redact_counts(text)
    assert out == f"prefix_{value}_suffix then [REDACTED-SECRET-RESTATED] then {value}9"
    assert counts == {"SECRET-RESTATED": 1}


def test_carry_opt_out_preserves_unanchored_literal():
    R.reset_known_values()
    try:
        secret = "SyntheticCarryValue92"
        assert secret not in redact(f'password="{secret}"')
        prose = f"literal {secret} here"
        assert redact(prose, carry=False) == prose
        assert secret not in redact(prose)
    finally:
        R.reset_known_values()


@pytest.mark.parametrize("text, expected", [
    ("384 49 1332\u00a03591\u00a06063", "[REDACTED-SSN]\u00a03591\u00a06063"),
    ("9\u00a0123-45-6789\u00a0550\u00a0000\u00a0555\u00a0555\u00a0555\u00a09",
     "9\u00a0[REDACTED-SSN]\u00a0550\u00a0000\u00a0555\u00a0555\u00a0555\u00a09"),
])
def test_pan_recovery_never_overlaps_valid_ssn(text, expected):
    out, counts = redact_counts(text, carry=False)
    assert out == expected
    assert counts == {"SSN": 1}


@pytest.mark.parametrize("text, expected", [
    ('f("token: ") + g(password="Zq9XvLk2mRwT")',
     'f("token: ") + g(password="[REDACTED-SECRET]")'),
    ("password:'abc, token=='Zq9XvLk2mRwT'",
     "password:'abc, token=='[REDACTED-SECRET]'"),
])
def test_spaced_quote_fallback_preserves_later_assignments(text, expected, monkeypatch):
    from collections import OrderedDict

    monkeypatch.setattr(R, "_KNOWN_VALUES", OrderedDict())
    out = redact(text)
    assert out == expected
    assert redact(out) == out


def test_mixed_case_slash_secret_without_padding_is_carried(monkeypatch):
    from collections import OrderedDict

    monkeypatch.setattr(R, "_KNOWN_VALUES", OrderedDict())
    secret = "/aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7d"
    assert redact(f'secret_key = "{secret}"') == 'secret_key = "[REDACTED-SECRET]"'
    text = f"The leaked secret {secret} must be rotated"
    assert redact(text) == "The leaked secret [REDACTED-SECRET-RESTATED] must be rotated"


def test_unterminated_headers_are_linear():
    # Many END-less headers must not repeatedly scan the remaining report.
    text = "-----BEGIN RSA PRIVATE KEY-----\n" * 20_000
    start = time.perf_counter()
    redact(text, carry=False)
    assert time.perf_counter() - start < 5.0


def test_pan_recovery_rejects_groups_wider_than_four_digits():
    # Whole-run PAN recognition is unchanged; only recovery windows are restricted.
    assert R._is_pan("4111111111111111")
    assert R._pan_window("41111 111 1111 1111") is None
    assert R._pan_window("4111 1111 1111 1111 12") == (0, 19)
    assert redact("4111111111111111 123", carry=False) == "[REDACTED-PAN] 123"
    assert redact("3782 822463 10005 1225", carry=False) == "[REDACTED-PAN] 1225"
    assert redact("3614 890064 7913 1225", carry=False) == "[REDACTED-PAN] 1225"


@pytest.mark.parametrize("prefix", ["token = ", "Authorization: Bearer ", "literal "])
def test_routable_gitlab_pat_masks_complete_suffix(prefix):
    token = "glpat-" + "aB3" * 9 + ".01.abcdefghi"
    out, counts = redact_counts(prefix + token + " here", carry=False)
    assert token not in out
    assert ".01.abcdefghi" not in out
    assert "[REDACTED-VENDOR-TOKEN]" in out
    assert counts.get("VENDOR-TOKEN") == 1
    assert redact(out, carry=False) == out


def test_ssn_dense_pan_recovery_has_bounded_runtime():
    # A quadratic all-spans scan is far slower at this size. A loose bound
    # distinguishes the quadratic regression without requiring benchmark speed.
    row = "123-45-6789 987-65-4320 234-56-7890 345-67-8901\n"
    text = row * (160_000 // len(row))
    start = time.perf_counter()
    out, counts = redact_counts(text, carry=False)
    elapsed = time.perf_counter() - start
    assert counts == {"SSN": 4 * (160_000 // len(row))}
    assert out.count("[REDACTED-SSN]") == counts["SSN"]
    assert elapsed < 5.0, f"SSN-dense redaction took {elapsed:.2f}s"


def test_pan_window_does_not_consume_ssn_prefix():
    out, counts = redact_counts("384-49-1332 84106-3467", carry=False)
    assert out == "[REDACTED-SSN] 84106-3467"
    assert counts == {"SSN": 1}


def test_luhn_accepts_valid_check_digit():
    assert _luhn("4111111111111111") is True
    assert _luhn("378282246310005") is True


def test_luhn_rejects_bad_check_digit():
    # Flip the last digit of a valid card PAN.
    assert _luhn("4111111111111112") is False
    assert _luhn("1234567890123456") is False


def test_cc_network_gates_by_iin():
    assert _cc_network("4111111111111111") is True       # 16-digit PAN, IIN 4
    assert _cc_network("5555555555554444") is True       # Mastercard 51-55
    assert _cc_network("2223003122003222") is True        # Mastercard 2221-2720
    assert _cc_network("378282246310005") is True         # Amex (15 digits)
    # Leading "9" is not assigned to any network IIN.
    assert _cc_network("9000000000000001") is False


def test_cc_network_length_bounds():
    # Below 12 and above 19 digits are rejected outright.
    assert _cc_network("41111") is False
    assert _cc_network("4" + "1" * 19) is False


def test_ssn_valid_gate():
    assert _ssn_valid("078051120") is True
    # area 000 / 666, group 00, serial 0000 are structurally impossible.
    assert _ssn_valid("000051120") is False
    assert _ssn_valid("666051120") is False
    assert _ssn_valid("078001120") is False
    assert _ssn_valid("078050000") is False
    # area 900-999 is the ITIN range (taxpayer IDs) — sensitive PII, so it is
    # ALLOWED through the gate and masked (content guards flag these too).
    assert _ssn_valid("900051120") is True
    assert _ssn_valid("936184524") is True
    assert _ssn_valid("961080047") is True


def test_itin_9xx_is_masked():
    # 9XX-XX-XXXX (ITIN) must be masked, not just SSA-issued SSN areas.
    out = redact("itin 936-18-4524 and 961-08-0047 on file")
    assert "936-18-4524" not in out
    assert "961-08-0047" not in out
    assert redact.last_counts.get("SSN") == 2


@pytest.mark.parametrize(
    "sep_value",
    [
        "078-05-1120",   # dash (baseline)
        "078 05 1120",   # space
        "078.05.1120",   # dot
        "078\t05\t1120", # tab
    ],
)
def test_ssn_separator_variants_masked(sep_value):
    out = redact(f"value {sep_value} here")
    assert sep_value not in out
    assert "[REDACTED-SSN]" in out
    assert redact.last_counts.get("SSN") == 1


@pytest.mark.parametrize(
    "text",
    [
        "ssn=078051120",
        "SSN: 078051120",
        "social_security_number = 078051120",
        "taxpayer-id 078051120",
        "itin: 936184524",          # bare ITIN
    ],
)
def test_keyworded_bare_ssn_masked(text):
    out = redact(text)
    assert "078051120" not in out and "936184524" not in out
    assert "[REDACTED-SSN]" in out
    assert redact.last_counts.get("SSN") == 1
    # the keyword/prefix is preserved (only the 9-digit value is masked)
    assert out.split("[REDACTED-SSN]")[0].strip() != ""


def test_bare_9_digits_without_keyword_not_masked():
    # Precision boundary: a bare 9-digit number with NO SSN/ITIN keyword is an
    # ordinary id/timestamp — must stay untouched (no blanket \d{9} masking).
    for text in ("trace id 123456789 logged", "order 078051120 shipped",
                 "count = 936184524"):
        out = redact(text)
        assert out == text
        assert "SSN" not in redact.last_counts


# PAN: Luhn + IIN gating

@pytest.mark.parametrize(
    "pan",
    [
        "4111111111111111",       # 16-digit PAN
        "4111 1111 1111 1111",    # space-grouped PAN
        "5555555555554444",       # Mastercard
        "378282246310005",        # Amex
    ],
)
def test_valid_pan_is_masked(pan):
    out = redact(f"the card is {pan} on file")
    assert pan.replace(" ", "") not in out.replace(" ", "")
    assert "[REDACTED-PAN]" in out
    assert redact.last_counts.get("PAN") == 1


@pytest.mark.parametrize("suffix", [".", ".)", ". ", ",", "!",
                                     "/receipt", "-request", "_status", ".json"])
def test_valid_pan_with_punctuation_delimiter_is_masked(suffix):
    pan = "4111111111111111"
    out = redact(f"card {pan}{suffix}")
    assert pan not in out
    assert "[REDACTED-PAN]" in out


@pytest.mark.parametrize("prefix, suffix", [("x", ""), ("", "y"),
                                               ("prefix", "suffix")])
def test_valid_pan_in_alphanumeric_token_is_not_masked(prefix, suffix):
    pan = "4111111111111111"
    text = f"ref {prefix}{pan}{suffix}"
    assert redact(text) == text
    assert "PAN" not in redact.last_counts


def test_random_16_digits_not_masked():
    # Luhn-valid but no real network IIN (leading 9) → left untouched.
    assert _luhn("9000000000000001") is True
    text = "trace id 9000000000000001 here"
    out = redact(text)
    assert out == text
    assert "PAN" not in redact.last_counts


def test_non_luhn_pan_not_masked():
    text = "card 4111111111111112 invalid"
    out = redact(text)
    assert out == text
    assert "PAN" not in redact.last_counts


# SSN

def test_valid_ssn_is_masked():
    out = redact("SSN 078-05-1120 on record")
    assert "078-05-1120" not in out
    assert "[REDACTED-SSN]" in out
    assert redact.last_counts.get("SSN") == 1


def test_invalid_ssn_area_not_masked():
    text = "ref 666-05-1120 ok"
    out = redact(text)
    assert out == text
    assert "SSN" not in redact.last_counts


# Cloud / SaaS credential patterns

@pytest.mark.parametrize(
    "label,secret",
    [
        ("AWS-KEY", "AKIAIOSFODNN7EXAMPLE"),
        ("AWS-KEY", "ASIA" + "A" * 16),
        ("GITHUB-TOKEN", "ghp_" + "a" * 36),
        ("SLACK-TOKEN", "xoxb-" + "1" * 20),
        ("STRIPE-KEY", "sk_live_" + "a" * 24),
        ("STRIPE-KEY", "rk_test_" + "B" * 30),
        ("GOOGLE-API-KEY", "AIza" + "a" * 35),
        ("TWILIO-KEY", "SK" + "0" * 32),
    ],
)
def test_cloud_credential_masked(label, secret):
    out = redact(f"key = {secret} end")
    assert secret not in out
    assert f"[REDACTED-{label}]" in out
    assert redact.last_counts.get(label) == 1


def test_azure_sas_signature_masked():
    out = redact("blob?sig=ABCDabcd1234efgh5678XYZ%2Fpq end")
    assert "[REDACTED-AZURE-SAS]" in out
    assert redact.last_counts.get("AZURE-SAS") == 1


def test_short_aws_lookalike_not_masked():
    # Too few trailing chars to satisfy the AKIA + 16 pattern.
    text = "AKIASHORT end"
    out = redact(text)
    assert out == text
    assert "AWS-KEY" not in redact.last_counts


# JWT / Bearer / Basic / private key

def test_jwt_masked():
    jwt = "eyJ" + "abcdefghij" + "." + "klmnopqrst" + "." + "uvwxyz0123"
    out = redact(f"Authorization: {jwt}")
    assert jwt not in out
    assert "[REDACTED-JWT]" in out
    assert redact.last_counts.get("JWT") == 1


def test_private_key_block_masked():
    pk = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "ABCDEFGHIJKLMNOP\nQRSTUVWXYZ012345\n"
        "-----END RSA PRIVATE KEY-----"
    )
    out = redact(f"embedded:\n{pk}\ntail")
    assert "ABCDEFGHIJKLMNOP" not in out
    assert "[REDACTED-PRIVATE-KEY]" in out
    assert redact.last_counts.get("PRIVATE-KEY") == 1


# SECRET value-shape gate

@pytest.mark.parametrize(
    "text",
    [
        'password: "supersecret"',        # quoted
        "password: hunter2",              # carries a digit
        "secret: abcDEFghi",              # mixed case
        "api_key: aaa-bbb!cc",            # symbol
        "token: " + "a" * 30,             # long opaque token (>=20)
    ],
)
def test_secret_credential_shape_redacted(text):
    out = redact(text)
    assert "[REDACTED-SECRET]" in out
    assert redact.last_counts.get("SECRET") == 1


@pytest.mark.parametrize(
    "text",
    [
        "secret: rotate",        # prose-ambiguous keyword + short lowercase word
        "token: refresh",
        "credential: review",
    ],
)
def test_secret_weak_keyword_plain_word_not_redacted(text):
    out = redact(text)
    assert out == text
    assert "SECRET" not in redact.last_counts


@pytest.mark.parametrize(
    "text",
    [
        "password: correcthorse",       # strong keyword -> value always masked
        "pwd: hunterpw",
        "api_key: supersecret",
        "access_key: accesskeyval",
        "client_secret: clientsecretval",
        "auth_token: authtokenval",
    ],
)
def test_secret_strong_keyword_lowercase_value_redacted(text):
    # An unquoted all-lowercase value after a strong credential keyword is
    # almost always a real secret; the prose carve-out must NOT apply.
    out = redact(text)
    assert "[REDACTED-SECRET]" in out
    assert redact.last_counts.get("SECRET") == 1


@pytest.mark.parametrize(
    "text",
    [
        "password: changeme",
        "password: ${DB_PASS}",
        "secret: <your-secret>",
        "api_key: example",
    ],
)
def test_secret_placeholder_allowlist_not_redacted(text):
    out = redact(text)
    assert out == text
    assert "SECRET" not in redact.last_counts


def test_secret_keeps_keyword_and_quotes_around_mask():
    out = redact('password: "supersecret"')
    # The keyword and the surrounding quotes survive; only the value is masked.
    assert out.startswith("password: ")
    assert out.count('"') == 2
    assert "[REDACTED-SECRET]" in out


def test_secret_backtick_placeholder_not_redacted():
    text = "use `token: ${DB_PASS}` in env"
    out = redact(text)
    assert out == text
    assert "SECRET" not in redact.last_counts


def test_secret_backtick_value_masked_keeps_span_balanced():
    out = redact("password: `hunter2pw`")
    assert "[REDACTED-SECRET]" in out
    assert "hunter2pw" not in out
    assert out.count("`") == 2

@pytest.mark.parametrize(
    "text",
    [
        "superSecret: hunter2pw",
        "myApiKey: abc123def456",
        "dbPassword: s3cr3tvalue",
    ],
)
def test_secret_camelcase_strong_keyword_redacted(text):
    out = redact(text)
    assert "[REDACTED-SECRET]" in out
    assert redact.last_counts.get("SECRET") == 1

@pytest.mark.parametrize(
    "text",
    [
        "secret = (sasl_secret_t *)realloc(p, n);",   # C cast
        "token = parse(input)",                        # function call
        "this.secret = obj.field",                     # member access
    ],
)
def test_secret_code_expression_not_redacted(text):
    out = redact(text)
    assert out == text
    assert "SECRET" not in redact.last_counts


@pytest.mark.parametrize(
    "text",
    [
        "HTTP Basic Authentication is supported",
        "uses Bearer authentication for the API",
        "Basic Authorization header",
    ],
)
def test_bearer_prose_not_redacted(text):
    out = redact(text)
    assert out == text
    assert "BEARER" not in redact.last_counts


# NUL handling, counts, empty input

def test_nul_bytes_stripped_no_indexerror():
    # A literal "\x00<digits>\x00" must not collide with the reinsertion pass.
    out = redact("\x000\x00 hello \x0042\x00 world")
    assert "\x00" not in out
    assert out == "0 hello 42 world"


def test_empty_and_none_passthrough():
    assert redact("") == ""
    assert redact(None) is None


def test_last_counts_aggregates_multiple_hits():
    out = redact("4111111111111111 and 5555555555554444 here")
    assert out.count("[REDACTED-PAN]") == 2
    assert redact.last_counts.get("PAN") == 2


def test_last_counts_reset_between_calls():
    redact("4111111111111111")
    assert redact.last_counts.get("PAN") == 1
    redact("no secrets here at all")
    assert redact.last_counts == {}


def test_clean_text_unchanged():
    text = "This is an ordinary sentence with no secrets."
    out = redact(text)
    assert out == text
    assert redact.last_counts == {}


# redact_tree recursion

def test_redact_tree_recurses_strings_only():
    tree = {
        "card": "PAN 4111111111111111 here",
        "nested": {"list": ["clean", "ghp_" + "a" * 36]},
        "number": 42,
        "flag": True,
        "none": None,
    }
    out = redact_tree(tree)
    assert "4111111111111111" not in out["card"]
    assert "[REDACTED-PAN]" in out["card"]
    assert out["nested"]["list"][0] == "clean"
    assert "[REDACTED-GITHUB-TOKEN]" in out["nested"]["list"][1]
    # Non-string leaves are passed through untouched.
    assert out["number"] == 42
    assert out["flag"] is True
    assert out["none"] is None


def test_redact_tree_preserves_structure():
    out = redact_tree(["a", ["b", {"c": "d"}], 1])
    assert out == ["a", ["b", {"c": "d"}], 1]


def test_secret_does_not_swallow_trailing_period():
    out = redact("token=mysecretvalue9.")
    assert out == "token=[REDACTED-SECRET]."
    assert "mysecretvalue9" not in out


def test_secret_does_not_swallow_trailing_paren_or_sentence():
    out = redact("api_key=abcdef123456) in the call.")
    assert out == "api_key=[REDACTED-SECRET]) in the call."
    assert "abcdef123456" not in out


def test_secret_does_not_swallow_trailing_bracket():
    out = redact("auth_token=abcdefghij]")
    assert out == "auth_token=[REDACTED-SECRET]]"
    assert "abcdefghij" not in out


def test_secret_in_json_object_is_redacted():
    out = redact('config {"token": "abc123def456"}')
    assert "abc123def456" not in out
    assert out.endswith('}')
    assert "[REDACTED-SECRET]" in out


def test_quoted_secret_with_interior_paren_preserved():
    out = redact("password = 'p)ss)word12'")
    assert "p)ss)word12" not in out


def test_prose_carveout_after_weak_keyword_survives():
    assert redact("the secret: management approach") == \
        "the secret: management approach"


def test_strong_keyword_value_always_masked():
    out = redact("password: correcthorse")
    assert "correcthorse" not in out
    assert "[REDACTED-SECRET]" in out


# ── SECRET value bounding: prose stays intact, real secrets stay masked ───────
# The unquoted secret value is bounded at the first structural token so it can
# no longer swallow a placeholder / call argument and land the mask mid-token
# (the pipeline-wide prose corruption: `me(token: [REDACTED-SECRET]>)`).

def test_angle_payload_after_keyword_is_neither_masked_nor_mangled():
    # An angle-bracket payload placeholder after a keyword must be left verbatim
    # (the report escapes it at render), never turned into `[REDACTED-SECRET]>)`.
    raw = "me(token: <payload>) { password }"
    out = redact(raw)
    assert out == raw
    assert "[REDACTED-SECRET]" not in out
    assert "SECRET" not in redact.last_counts


def test_summary_prose_with_angle_tokens_untouched():
    raw = ("The handler reflects the token: <script>alert(1)</script> value "
           "straight into the page.")
    out = redact(raw)
    assert out == raw
    assert "<script>alert(1)</script>" in out


def test_fenced_snippet_placeholder_not_masked():
    # A documentation snippet using an angle-bracket placeholder for a header
    # value must survive redaction so the fenced block still reads correctly.
    raw = 'curl -H "Authorization: Bearer <token>" https://api.example.com/v1'
    out = redact(raw)
    assert "<token>" in out
    assert "[REDACTED-SECRET]" not in out


def test_remediation_prose_placeholder_not_corrupted():
    raw = ("Rotate the api_key: <your-key-here> and store it in a secret "
           "manager rather than in source.")
    out = redact(raw)
    assert out == raw
    assert "<your-key-here>" in out


def test_real_secret_adjacent_to_punctuation_is_still_masked():
    # The bounding must not weaken the control: a genuine credential butted up
    # against a paren, comma, or closing quote still masks (value out, the
    # surrounding punctuation preserved).
    paren = redact("(password=Sup3rSecretValue123)")
    assert "Sup3rSecretValue123" not in paren
    assert "[REDACTED-SECRET]" in paren
    assert paren.startswith("(") and paren.endswith(")")

    comma = redact("api_key=Sup3rSecretValue123, next=1")
    assert "Sup3rSecretValue123" not in comma
    assert "[REDACTED-SECRET]" in comma
    assert ", next=1" in comma

    quoted = redact('config {"token": "Sup3rSecretValue123"}')
    assert "Sup3rSecretValue123" not in quoted
    assert "[REDACTED-SECRET]" in quoted


# redact_counts: thread-safe variant used for OUTBOUND (prompt / tool) scrubbing

def test_redact_counts_returns_text_and_counts():
    text, counts = redact_counts("SSN 078-05-1120 and card 4111111111111111")
    assert "078-05-1120" not in text and "[REDACTED-SSN]" in text
    assert "4111111111111111" not in text and "[REDACTED-PAN]" in text
    assert counts.get("SSN") == 1
    assert counts.get("PAN") == 1


def test_redact_counts_output_matches_redact():
    s = "x 078-05-1120 y ghp_" + "a" * 36 + " z"
    assert redact_counts(s)[0] == redact(s)


def test_redact_counts_does_not_touch_global_last_counts():
    # Prime the shared side-channel, then ensure the thread-safe variant
    # leaves it untouched (so concurrent callers can't corrupt each other).
    redact("078-05-1120")
    before = dict(redact.last_counts)
    redact_counts("4111111111111111 and 5555555555554444")  # two PANs
    assert redact.last_counts == before


def test_redact_counts_empty_and_none():
    assert redact_counts("") == ("", {})
    assert redact_counts(None) == (None, {})


def test_redact_counts_clean_text_zero_counts():
    text, counts = redact_counts("ordinary code: return x + 1")
    assert text == "ordinary code: return x + 1"
    assert counts == {}

def test_redact_is_idempotent_no_double_bracket():
    # Re-redacting already-redacted text must be a no-op (a second pass used to
    # append a stray bracket: `token=[REDACTED-SECRET]]`).
    once = redact("token=supersecretvalue123")
    assert once == "token=[REDACTED-SECRET]"
    assert redact(once) == once
    assert "]]" not in redact(once)


def test_redact_is_idempotent_placeholder_followed_by_code_punctuation():
    # The whole-value guard misses a placeholder trailed by closing
    # punctuation (the fullmatch sees the punctuation), and the unquoted-value
    # rstrip then eats the placeholder's own bracket — so every extra pass
    # grew the text by one `]` (`[REDACTED-SECRET]})` → `[REDACTED-SECRET]]})`)
    # until the v_core placeholder guard. Findings.json is re-redacted by the
    # SARIF replay path, so masked text must be a true fixed point.
    for raw in ("json={'username':u, 'password':password})",
                "X-APIKEY: api_key})",
                "headers={'X-APIKEY': api_key})"):
        once = redact(raw)
        assert redact(once) == once, raw
        assert "]]" not in redact(once)


def test_redact_is_idempotent_secret_keyword_with_url_credential():
    # A secret-keyword RHS that is a credentialed URL masks in two pieces
    # (`kw=[REDACTED-SECRET][REDACTED-URL-CRED]@host/path`); a second pass
    # used to re-capture the whole concatenation and collapse it to
    # `kw=[REDACTED-SECRET]`, destroying the host/path remnant.
    for raw in ("password=https://u:p123456@h/path",
                "secret: https://user:hunter2pw@example.com/x"):
        once = redact(raw)
        assert "@" in once and "[REDACTED-URL-CRED]" in once
        assert redact(once) == once, raw


def test_placeholder_guard_does_not_unmask_placeholder_prefixed_secrets():
    # The idempotence guard must only skip values that BEGIN with a complete
    # `[REDACTED-*]` placeholder (closing bracket and all). A real credential
    # that merely starts with `[REDACTED-`/`[redacted-` and never closes the
    # bracket is not a placeholder and must still be masked.
    for raw in ("password=[REDACTED-hunter2",
                'password="[redacted-abc123"',
                "apikey: [ReDaCtEd-MyRealKey99"):
        out = redact(raw)
        assert "[REDACTED-SECRET]" in out, raw
        for secret_tail in ("hunter2", "abc123", "MyRealKey99"):
            assert secret_tail not in out


def test_value_carry_masks_unanchored_restatement_of_a_known_secret():
    # Every rule is keyword/shape-anchored, so once a value has been
    # masked ONCE this run at an anchored spot, a LATER call that restates the
    # same literal with NO anchor nearby (a model spelling out "the literal
    # string 'X'" in its own prose) must still be caught. Two SEPARATE calls,
    # deliberately: `redact_tree` masks one string leaf at a time, so the
    # anchored occurrence and the prose restatement are almost never in the
    # same call — the registry has to survive across calls to help at all.
    redact("password: correcthorsebattery1")
    out = redact("the verifier says the literal string is correcthorsebattery1")
    assert "correcthorsebattery1" not in out
    assert redact.last_counts.get("SECRET-RESTATED") == 1


def test_value_carry_does_not_remember_a_code_shaped_secret_residual():
    # A strong keyword's unquoted, code-shaped value
    # (member access like `request.POST[`, a bare call like `getpass(`) is
    # masked LOCALLY at its anchor -- an accepted residual, unchanged -- but
    # must NEVER be remembered by the value-carry registry, or that
    # identifier fragment gets re-masked wherever it recurs as a plain
    # substring in every later, unrelated file this run touches. Measured
    # pre-fix: `request.POST[` got registered from the first line below, then
    # wholesale-replaced the unrelated `request.POST["name"]` on the second.
    redact("self.password = request.POST['pw']")
    out = redact('name = request.POST["name"]')
    assert out == 'name = request.POST["name"]'


def test_generic_keyword_snake_case_identifier_is_prose_and_not_carried():
    # `token = access_token` names another variable. It is not masked, so
    # nothing is remembered, and a later path or prose mention stays intact.
    out, counts = redact_counts("token = access_token")
    assert out == "token = access_token" and not counts
    tree = {"uri": "src/oauth/access_token.py",
            "message": "see access_token handling"}
    assert redact_tree(tree) == tree


@pytest.mark.parametrize("text", [
    "secret: rotate",
    "token = manual_review",
])
def test_generic_keyword_prose_after_spaced_or_colon_separator_not_redacted(text):
    # Preserves the original prose/identifier intent that the exemption below
    # must not lose while it is narrowed: a genuine keyword-prose/identifier
    # shape -- `keyword: word` or a SPACED `keyword = identifier` -- is not a
    # credential-shaped assignment line and must stay unmasked.
    out = redact(text)
    assert out == text
    assert "SECRET" not in redact.last_counts


@pytest.mark.parametrize("text", [
    "TOKEN=lowercaseplainvalue",
    "SECRET=anotherplainvalue",
    "export CREDENTIAL=someunquotedvalue",
])
def test_generic_keyword_bare_env_style_assignment_is_redacted(text):
    # Regression fix: the generic-keyword prose/identifier exemption fired
    # for ANY unquoted, word-shaped value after a generic keyword, including
    # a bare `KEY=value`/`export KEY=value` line (the .env/shell-export
    # convention: no space on either side of `=`) -- a real credential
    # assignment, not prose. Narrowed to require a SPACED `=` (or any `:`)
    # for the exemption to apply; a tight `=` always masks.
    out, counts = redact_counts(text)
    assert "[REDACTED-SECRET]" in out and counts.get("SECRET") == 1


@pytest.mark.parametrize("text", [
    "secret: prod_signing_secret_value_x",
    "token=xoxb_abcdefghijk_lmnopqrstuv",
    "credential = hunter_two_hunter_two_x",
])
def test_generic_keyword_long_snake_case_value_is_still_masked(text):
    # The identifier exemption shares the plain_word length cap: a 20+
    # char lowercase snake_case run after a generic keyword is a secret.
    out, counts = redact_counts(text)
    assert "[REDACTED-SECRET]" in out and counts.get("SECRET") == 1


def test_strong_keyword_long_snake_case_passphrase_is_carried():
    # A long unquoted passphrase is not an identifier: masked AND remembered,
    # so a later restatement is masked too.
    assert "correct_horse_battery_staple" not in redact(
        "password = correct_horse_battery_staple")
    assert "correct_horse_battery_staple" not in redact(
        "restated correct_horse_battery_staple here")


def test_strong_keyword_identifier_masks_locally_but_is_not_carried():
    # A strong keyword still masks an unquoted identifier RHS at its anchor
    # (accepted residual), but the identifier is never remembered.
    assert "db_password" not in redact("password = db_password")
    assert redact("see db_password.py") == "see db_password.py"
    assert redact_tree({"path": "db_password.py"}) == {"path": "db_password.py"}


def test_mixed_case_identifier_masks_locally_but_is_not_carried():
    # A class-name shape after a credential keyword is masked at its anchor
    # only; the later source line that names the class stays readable.
    assert "SessionStore" not in redact("password = SessionStore")
    assert redact("class SessionStore: pass") == "class SessionStore: pass"


def test_value_carry_still_remembers_real_key_shapes():
    # Digit-bearing unquoted values and quoted values are still carried; the
    # identifier exemption only covers unquoted, digit-free snake_case and
    # mixed-case names.
    redact("API_KEY=sk_live_AbC123xyz")
    assert "sk_live_AbC123xyz" not in redact("the key sk_live_AbC123xyz leaked")
    redact('token = "ghp_abc_def_ghi"')
    assert "ghp_abc_def_ghi" not in redact("restated ghp_abc_def_ghi here")


def test_short_common_token_is_never_registered():
    # Regression: a short, common, mixed-case token (the shape of a class
    # name, e.g. `MyClass1`) used to clear `_rememberable`'s single-trait bar
    # at just 6+ chars, get registered from one planted/example line, and
    # then mangle every later, unrelated mention of that same identifier for
    # the rest of the run. The raised minimum length keeps it out regardless
    # of how many character classes it mixes.
    assert R._rememberable("MyClass1") is False
    redact("password: MyClass1")
    out = redact("see MyClass1 for the base implementation")
    assert out == "see MyClass1 for the base implementation"


def test_known_values_registry_is_bounded_with_oldest_eviction():
    # Regression: the value-carry registry grew without bound for the life
    # of a run. It must never exceed its cap, and eviction must be
    # oldest-first: the earliest-registered value is gone once the cap is
    # exceeded, while the most recently registered one survives.
    cap = R._KNOWN_VALUES_MAX
    total = cap + 50
    for i in range(total):
        with R._KNOWN_LOCK:
            R._remember_known_value(f"REGISTEREDVALUE{i:08d}")
    assert len(R._KNOWN_VALUES) == cap
    assert "REGISTEREDVALUE00000000" not in R._KNOWN_VALUES
    assert f"REGISTEREDVALUE{total - 1:08d}" in R._KNOWN_VALUES


def test_redact_tree_does_not_carry_into_path_and_id_subtrees():
    # A remembered literal must not be replaced inside a SARIF location or a
    # fingerprint dict, however deep, while ordinary text is still masked.
    redact("password: Zq9secretVal")
    doc = {"runs": [{"results": [{
        "message": {"text": "leaks Zq9secretVal"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "src/Zq9secretVal.py"}}}],
        "partialFingerprints": {"primaryLocationLineHash": "Zq9secretVal:1"},
    }]}]}
    out = redact_tree(doc)
    res = out["runs"][0]["results"][0]
    assert "Zq9secretVal" not in res["message"]["text"]
    assert (res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            == "src/Zq9secretVal.py")
    assert res["partialFingerprints"] == {"primaryLocationLineHash": "Zq9secretVal:1"}


def test_url_userinfo_password_masked_user_preserved():
    out = redact("clone https://x-access-token:ghp_SECRETVALUE123@example.com/o/r.git")
    assert "ghp_SECRETVALUE123" not in out
    assert "x-access-token" in out                 # username/scheme preserved
    assert "[REDACTED-URL-CRED]" in out
    # a host:port URL with no credentials must NOT match
    assert redact("see https://api.example.com:443/v1") \
        == "see https://api.example.com:443/v1"


def test_large_private_key_block_masked():
    # A key body larger than the old 16 KB cap must still be masked (the cap
    # used to fail open and leak the whole block).
    big = ("-----BEGIN RSA PRIVATE KEY-----\n"
           + "A" * 20000 + "\n-----END RSA PRIVATE KEY-----")
    out = redact("key: " + big)
    assert "[REDACTED-PRIVATE-KEY]" in out
    assert "A" * 100 not in out


def test_ssn_unicode_space_separators_masked():
    # NBSP / narrow-no-break separated SSN must mask; a value split across
    # newlines must NOT (avoids matching numbers across table rows).
    assert "[REDACTED-SSN]" in redact("id 078\u00a005\u00a01120 x")
    assert "[REDACTED-SSN]" in redact("id 078\u202f05\u202f1120 x")
    assert "[REDACTED-SSN]" not in redact("078\n05\n1120")


def test_redact_tree_traverses_tuples():
    """A secret inside a tuple must not survive redaction.

    Tuples used to fall through to the passthrough branch, so a string leaf in one was
    returned verbatim. That is reachable now that the contract models in vvaharness.models
    use tuples throughout: only ``model_dump(mode="json")`` -- which happens to convert them
    to lists -- stood between a tuple-carrying payload and a secret on disk.
    """
    from vvaharness.report.redact import redact_tree

    secret = 'password="hunter2seekrit"'
    assert "hunter2seekrit" not in redact_tree((secret,))[0]
    # Nested, and the container type is preserved rather than coerced to a list.
    out = redact_tree({"a": ({"b": [secret]},)})
    assert isinstance(out["a"], tuple)
    assert "hunter2seekrit" not in out["a"][0]["b"][0]


def test_upper_snake_env_var_names_are_recognised():
    """`api_key=` matched but `ANTHROPIC_API_KEY=` did not — the spelling logs actually contain.

    `_` is a word character, so there is no \\b before API, and the camelCase lookbehind only
    accepted a lowercase letter."""
    for line in ("ANTHROPIC_API_KEY=sk-ant-api03-REALKEY0000000000",
                 "MY_AUTH_TOKEN=hunter2trustme",
                 "DB_PASSWORD=hunter2trustme"):
        out = redact(line)
        assert "REALKEY" not in out and "hunter2trustme" not in out, out
        assert "REDACTED" in out


def test_anthropic_key_shape_is_masked_without_a_key_prefix():
    """The credential this product authenticates with had no pattern of its own.

    Stripe and Google key shapes were covered; a bare `sk-ant-…` with nothing to anchor the
    assignment pattern on survived verbatim."""
    assert "REALKEY" not in redact("sk-ant-api03-REALKEY0000000000")
    assert redact("sk-ant-api03-REALKEY0000000000") == "[REDACTED-ANTHROPIC-KEY]"


def test_ordinary_prose_about_api_design_is_untouched():
    """The anchor widening must not turn every mention of an api into a redaction."""
    text = "just a normal sentence about api design and token economics"
    assert redact(text) == text


def test_log_records_are_redacted_before_they_reach_a_handler():
    """Diagnostic logging must not become a new credential egress.

    31 modules log and nothing configured a handler, so enabling it is new egress: a log line
    quotes config values, file contents and exception text."""
    import io
    import logging

    from vvaharness.util.logs import configure

    logging.getLogger("vvaharness").handlers.clear()
    assert configure("info") is True
    buf = io.StringIO()
    logging.getLogger("vvaharness").handlers[0].stream = buf
    logging.getLogger("vvaharness.t").warning(
        "loaded ANTHROPIC_API_KEY=sk-ant-api03-REALKEY0000000000 for %s", "AKIAIOSFODNN7EXAMPLE")
    out = buf.getvalue()
    # Restore the import-time logger state BEFORE asserting: configure() sets
    # propagate=False (logs.py, deliberate in production), and leaking that
    # would silence caplog for every later test file in the session -- which is
    # exactly how tests/test_validate_collect.py's caplog assertions broke.
    # Mirrors _reset_channel() in tests/test_cli_logging.py.
    _pkg = logging.getLogger("vvaharness")
    _pkg.handlers.clear()
    _pkg.setLevel(logging.NOTSET)
    _pkg.propagate = True
    assert "REALKEY" not in out and "AKIAIOSFODNN7EXAMPLE" not in out, out
    assert "REDACTED" in out


def test_logging_is_off_unless_asked_for():
    """Default silence is the point: the curated stderr interleaves with an in-place spinner."""
    import logging
    import os

    from vvaharness.util.logs import configure

    for var in ("VVAHARNESS_LOG_LEVEL", "VVAHARNESS_LOG_FILE"):
        os.environ.pop(var, None)
    logging.getLogger("vvaharness").handlers.clear()
    assert configure() is False
    assert configure("shout") is False       # a bad level degrades, never raises


# ── the secret value runs wide, and only its LAST character is bounded ────────
# A bounded value class (stop at the first paren/angle) looked tidy and failed
# OPEN: `password=Pa$$(w0rd)9xk` has four characters before the `(`, so the
# 6-character minimum could not be met, the whole alternation failed, and the
# credential shipped in the clear — in the Markdown report, findings.json AND
# the SARIF, since redact() is the single write boundary for all three.

_SECRETS_WITH_STRUCTURAL_CHARACTERS = (
    "password=Pa$$(w0rd)9xk",
    "access_key=(hunter2hunter2)",
    "api_key=abc(def)ghijkl",
    "token=abc>def>ghi",
    "https://host/x?api_key=ab(cdef123456)&y=1",
    # An INTERIOR `<` must still mask: `"<" not in v` failed OPEN here and
    # shipped these in the clear — including into outbound LLM prompts. Only a
    # LEADING `<` marks a markup placeholder.
    "password=Pa$$w<rd123",
    'password="Pa$$w<rd456"',
    "token=abc123def456</script>",
    "DB_PASSWORD=S3cr3t<pass>word",
)


def test_a_secret_containing_punctuation_is_still_masked():
    for line in _SECRETS_WITH_STRUCTURAL_CHARACTERS:
        out = redact(line)
        assert "[REDACTED" in out, line
        # And the value itself must be gone, not merely bracketed alongside.
        assert "hunter2hunter2" not in out
        assert "w0rd" not in out, line
        assert "w<rd" not in out and "S3cr3t" not in out, line


def test_markup_next_to_a_secret_keyword_is_left_alone():
    """`<...>` is a placeholder or a payload, never a credential — masking it
    corrupted exploit payloads and docs snippets pipeline-wide."""
    for line in ("me(token: <payload>) fails",
                 "set `token=<your-token>` in the env",
                 "the token: <script>alert(1)</script> payload"):
        assert redact(line) == line, line


# private_key / passphrase keywords

def test_private_key_and_passphrase_keywords_mask_their_values():
    for line in ("private_key = 8f3a9bd2deadbeef01",
                 "private-key: 8f3a9bd2deadbeef01",
                 'passphrase="correcthorse9!"',
                 "PRIVATE_KEY=8f3a9bd2deadbeef01"):
        out = redact(line)
        assert "[REDACTED-SECRET]" in out, line
        assert "8f3a9bd2deadbeef01" not in out and "correcthorse9!" not in out


def test_strong_keywords_mask_an_all_lowercase_value():
    """The value shape must not decide it — only the keyword's strength.

    Every value above carries a digit or `!`, so these two keywords passed this
    file while being absent from the `strong` set and therefore falling through
    to the `plain_word` prose heuristic. An all-lowercase passphrase — the
    likeliest real one — shipped in the clear, including into outbound prompts.
    """
    for kw in ("passphrase", "private_key", "private-key",
               "password", "api_key", "client_secret"):
        out = redact(f"{kw}=correcthorsebattery")
        assert "[REDACTED-SECRET]" in out, kw
        assert "correcthorsebattery" not in out, kw


def test_generic_keywords_still_leave_prose_alone():
    """The counterpart: `secret`/`token`/`credential` stay OUT of `strong`.

    These occur in report prose, so a lowercase word after them is not a
    credential. Widening `strong` must never swallow these.
    """
    for line in ("secret: management", "token: the", "credential: rotation"):
        assert "[REDACTED" not in redact(line), line


def test_private_key_keyword_does_not_double_mask_a_pem_block():
    """The PRIVATE-KEY PEM rule runs first and owns an armored RHS; the new
    SECRET keyword must not re-capture its placeholder or bracket it twice."""
    text = ("private_key = -----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----")
    out, counts = redact_counts(text)
    # Two trailing newlines preserve the original 3-line span: the
    # matched block itself contained 2 newlines, so the placeholder now
    # carries 2 along with it rather than collapsing the block to one line.
    assert out == "private_key = [REDACTED-PRIVATE-KEY]\n\n"
    assert counts == {"PRIVATE-KEY": 1}
    # Idempotent both directions.
    assert redact(out) == out


# Up to two closing delimiters between keyword and separator

def test_subscripted_and_called_keywords_still_mask():
    for line, secret in (
            ("cfg['password'] = 'hunter2hunter2'", "hunter2hunter2"),
            ('conf["api_key"]: zx81secret99', "zx81secret99"),
            ("os.environ['AUTH_TOKEN']=tok3nv4lue9", "tok3nv4lue9")):
        out = redact(line)
        assert "[REDACTED-SECRET]" in out, line
        assert secret not in out, line


# Markdown bold/table delimiters excluded from an unquoted value

def test_markdown_bold_and_pipe_trail_outside_the_mask():
    out = redact("**password=sup3rs3cret**")
    assert "sup3rs3cret" not in out
    assert "[REDACTED-SECRET]**" in out
    # A table-cell delimiter hugging the value stays table structure.
    out = redact("|password=sup3rs3cret|")
    assert "sup3rs3cret" not in out
    assert "|password=[REDACTED-SECRET]|" == out


# ── SECRET separator widened past bare `:`/`=` ────────────────────────────────
# A comparison like `password == '<literal>'` kept its quoted literal
# verbatim while the separator was `\s*[:=]\s*`, because a comparison never
# matched it. Widened to `\s*[!=]?[:=]=?\s*`, which also accepts `==`, `!=`,
# `:=`, `===` — but ONLY masks through a comparison-shaped separator when
# the value is quoted (see below): an unquoted RHS there is another
# identifier being compared (`password == stored_password`), not a
# credential.

def test_secret_double_equals_comparison_is_masked():
    out = redact('password == "abcdef123"')
    assert "abcdef123" not in out
    assert out == 'password == "[REDACTED-SECRET]"'


def test_secret_not_equals_comparison_is_masked():
    # Pinned per the fix: `!=` reverses a documented prior gap, not a
    # hypothetical — a rejected-credential check leaked the value being
    # rejected just as readily as an accepted one.
    out = redact('if password != "abcdef123":')
    assert "abcdef123" not in out
    assert out == 'if password != "[REDACTED-SECRET]":'


def test_secret_walrus_style_assignment_is_masked():
    out = redact('password := "abcdef123"')
    assert "abcdef123" not in out
    assert out == 'password := "[REDACTED-SECRET]"'


def test_secret_widened_separator_is_additive_only():
    # Regression: the bare `:`/`=` shapes the widening extends must render
    # exactly as before it.
    out = redact("password = \"hunter2xyz\"")
    assert "hunter2xyz" not in out
    assert out == 'password = "[REDACTED-SECRET]"'

    out = redact("cfg['password'] = 'hunter2xyz'")
    assert "hunter2xyz" not in out
    assert out == "cfg['password'] = '[REDACTED-SECRET]'"


@pytest.mark.parametrize(
    "text",
    [
        "if password == stored_password:",
        "if password != confirm_password: raise ValueError",
        'if user.password == request.form["password"]:',
        'password := getenv("PW")',
        "if pwd != argv[1]:",
        "if password == 0x41414141:",
        "if (password !== undefined) {",
        "if token == expected_token:",
        "if credentials == expected_credentials:",
    ],
)
def test_comparison_against_an_unquoted_identifier_is_untouched(text):
    # A comparison-shaped separator (`==`/`!=`/`:=`/`!==`) requires a QUOTED
    # value to mask. Without this, widening the separator to catch
    # `password == "abcdef1"` also caught `password == stored_password` —
    # mangling the identifier being compared into `[REDACTED-SECRET]` (and,
    # for a subscript RHS like `request.form["password"]`, garbling the
    # trailing syntax too) even though nothing here is a credential.
    assert redact(text) == text
    assert "SECRET" not in redact.last_counts


def test_unrelated_not_equals_without_a_secret_keyword_is_untouched():
    # The widened separator alone must never turn an ordinary comparison into
    # a match — the SECRET keyword group still gates everything.
    text = 'if x != "abcdef":'
    assert redact(text) == text
    assert "SECRET" not in redact.last_counts


def test_leading_angle_carveout_still_applies_with_widened_separator():
    text = "token: <payload>"
    assert redact(text) == text
    assert "SECRET" not in redact.last_counts


@pytest.mark.parametrize(
    "text",
    [
        'password == "abcdef123"',
        'if password != "abcdef123":',
        "cfg['password'] = 'hunter2xyz'",
    ],
)
def test_widened_separator_forms_are_idempotent(text):
    once = redact(text)
    assert redact(once) == once, text


def test_placeholder_and_redacted_tag_regexes_are_reachable_and_match():
    # Pins that hoisting the placeholder alternation (and the `[REDACTED-…]`
    # tag fragment it shares with the mid-value idempotence guard) into
    # module-level constants did not change what either site recognizes.
    # Match behavior only — the exact regex source is an implementation detail.
    assert R._PLACEHOLDER_RX.fullmatch("changeme")
    assert R._PLACEHOLDER_RX.fullmatch("${DB_PASS}")
    assert R._PLACEHOLDER_RX.fullmatch("[REDACTED-SECRET]")
    assert not R._PLACEHOLDER_RX.fullmatch("hunter2xyz")

    assert R.REDACTED_TAG_RX.match("[REDACTED-SECRET]tail")
    assert R.REDACTED_TAG_RX.match("[redacted-secret]")
    assert not R.REDACTED_TAG_RX.match("hunter2xyz")


# ── SECRET separator must not cross a newline; code-shape guard now also
# applies to a STRONG keyword's dotted-member-call value ──────────────────

def test_secret_separator_does_not_cross_a_newline():
    # Measured: a keyword/separator at the end of one line used to reach
    # across the newline and swallow the START of an unrelated next line.
    text = "{'username', 'password'}:\n            params.get('x')"
    out = redact(text)
    assert out == text
    assert "SECRET" not in redact.last_counts


def test_secret_multiline_keyword_value_is_masked():
    # Regression fix: crossing a newline between keyword/separator and value
    # was blocked entirely to fix the dict-literal false positive just above,
    # but that also broke the legitimate YAML/Java/JS/.env-adjacent shape --
    # a bare `keyword:`/`keyword =` at the end of a line, with nothing else
    # there (no dict/set-literal closing bracket), whose value is indented on
    # the NEXT line. That multi-line assignment must still be masked.
    text = "password:\n    hunter2superSecretXYZ\nnext"
    out = redact(text)
    assert "hunter2superSecretXYZ" not in out
    assert "[REDACTED-SECRET]" in out
    assert redact.last_counts.get("SECRET") == 1
    # Line structure preserved, the same contract as the PEM-block case.
    assert out.count("\n") == text.count("\n")


@pytest.mark.parametrize(("text", "secret"), [
    ('SECRET_KEY = "django-insecure-k3xq9v2mzt7"', "django-insecure-k3xq9v2mzt7"),
    ("JWT_SECRET_KEY=s3cr3tSigningValue99", "s3cr3tSigningValue99"),
    ('AES_KEY = b"0123456789abcdef"', "0123456789abcdef"),
    ("ENCRYPTION_KEY: hunter2hunter2xx", "hunter2hunter2xx"),
    ("SIGNING_KEY=abcdef123456", "abcdef123456"),
    ('app.config["SECRET_KEY"] = "flaskSecretValue77"', "flaskSecretValue77"),
    ('token = jwt.encode(payload, "myJwtSigningSecret1", algorithm="HS256")',
     "myJwtSigningSecret1"),
    ("claims = jwt.decode(tok, b'decodeSecretVal9', ['HS256'])", "decodeSecretVal9"),
])
def test_key_suffixed_and_positional_secrets_are_masked(text, secret):
    out = redact(text, carry=False)
    assert secret not in out
    assert "[REDACTED-SECRET]" in out


@pytest.mark.parametrize("text", [
    "PRIMARY_KEY = id",
    'sort_key = "created_at_desc"',
    "key = cache.get(name)",
    "jwt.decode(token, settings.SECRET_KEY, algorithms=['HS256'])",
])
def test_non_secret_key_names_stay_clear(text):
    assert redact(text, carry=False) == text


def test_key_suffixed_secret_masked_in_tree():
    out = redact_tree({"description": 'SECRET_KEY = "django-insecure-k3xq9v2mzt7"'})
    assert "django-insecure-k3xq9v2mzt7" not in str(out)


def test_secret_multiline_value_still_excludes_dict_literal_shape():
    # The narrow fix above must not regress the false positive it must not
    # reopen: a keyword closed out of a dict/set literal (`}`) right before
    # the separator stays same-line-only, even across a different bracket
    # shape than the pinned regression test uses.
    text = "cfg = {'password'}:\n            params.get('x')"
    out = redact(text)
    assert out == text
    assert "SECRET" not in redact.last_counts


def test_strong_keyword_dotted_member_call_value_not_redacted():
    # The measured defect: `params.get(` (real code) was masked as if it were
    # the secret value because the code-shape guard only applied to generic
    # keywords; `password` is strong.
    text = "password = params.get('password')[0]"
    out = redact(text)
    assert out == text
    assert "SECRET" not in redact.last_counts


def test_strong_keyword_unquoted_raw_value_still_redacted():
    # The code-shape widening must not swallow a genuine unquoted strong-
    # keyword secret that merely happens to contain a `.`/`(`-free shape.
    text = "private_key=8f3aB2"
    out = redact(text)
    assert "8f3aB2" not in out
    assert "[REDACTED-SECRET]" in out


def test_generic_keyword_dotted_member_call_still_untouched():
    # Regression: the generic-keyword code-shape carve-out (member access
    # without a call, e.g. `obj.field`) must be unaffected by narrowing the
    # strong-keyword arm to dotted-calls only.
    text = "this.secret = obj.field"
    assert redact(text) == text


# ── Element-wrapped credentials (`<password>…</password>`) ────────────────

def test_xml_wrapped_password_element_is_masked():
    out = redact("<password>Synth3t1c$Pw#0rd</password>")
    assert "Synth3t1c$Pw#0rd" not in out
    assert out == "<password>[REDACTED-SECRET]</password>"
    assert redact.last_counts.get("SECRET") == 1


@pytest.mark.parametrize(
    "tag",
    ["password", "pwd", "passphrase", "secret", "api_key", "access_key",
     "client_secret", "auth_token", "token", "credential"],
)
def test_xml_wrapped_credential_elements_masked_for_every_keyword(tag):
    out = redact(f"<{tag}>s3cr3tvalue9</{tag}>")
    assert "s3cr3tvalue9" not in out
    assert out == f"<{tag}>[REDACTED-SECRET]</{tag}>"


def test_xml_wrapped_placeholder_value_not_redacted():
    out = redact("<password>${DB_PASS}</password>")
    assert out == "<password>${DB_PASS}</password>"
    assert "SECRET" not in redact.last_counts


def test_xml_wrapped_credential_mask_is_idempotent():
    once = redact("<password>Synth3t1c$Pw#0rd</password>")
    assert redact(once) == once


def test_xml_wrapped_credential_mismatched_tags_not_masked():
    # A mismatched open/close tag is not a well-formed element -- must not match.
    text = "<password>Synth3t1c$Pw#0rd</pwd>"
    assert redact(text) == text


# ── A multi-line match must not collapse line structure ────────────────────

def test_pem_block_redaction_preserves_line_count():
    pk = ("-----BEGIN RSA PRIVATE KEY-----\n"
          "ABCDEFGHIJKLMNOP\nQRSTUVWXYZ012345\n"
          "-----END RSA PRIVATE KEY-----")
    text = f"before\n{pk}\nafter"
    out = redact(text)
    # `_redact_source`'s documented contract: preserve line structure (no
    # newlines added/removed) so a finding's line number, anchored on text
    # AFTER this PEM block, stays accurate.
    assert out.count("\n") == text.count("\n")
    assert "ABCDEFGHIJKLMNOP" not in out
    assert out.splitlines()[0] == "before"
    assert out.splitlines()[-1] == "after"


def test_pem_block_redaction_is_idempotent_with_preserved_newlines():
    pk = ("-----BEGIN RSA PRIVATE KEY-----\n"
          "ABCDEFGHIJKLMNOP\n-----END RSA PRIVATE KEY-----")
    once = redact(pk)
    assert redact(once) == once


# ── Sentinel exclusion and partial-replace arms ─────────────────────────────

def test_secret_xml_value_class_excludes_nul_sentinel():
    # Once 10+ prior placeholders exist in one pass, an earlier pattern's
    # two-digit sentinel (`\x0010\x00`) is a 4-char run the SECRET-XML value
    # class must not re-capture as part of the XML element's own value --
    # without the `\x00` exclusion this orphaned the AWS-KEY placeholder
    # (relabelled the visible tag "SECRET" and overstated the count by 1).
    prefix = " ".join(f"cvv: {n}" for n in [str(100 + i) for i in range(10)])
    text = prefix + " <password>AKIAIOSFODNN7EXAMPLE</password>"
    out, counts = redact_counts(text)
    assert counts.get("CVV") == 10
    assert counts.get("AWS-KEY") == 1
    assert "SECRET" not in counts
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "[REDACTED-AWS-KEY]" in out
    assert "\x00" not in out


def test_cvv_multiline_separator_does_not_gain_a_newline():
    text = "cvv:\n123\nnext"
    out = redact(text)
    assert out.count("\n") == text.count("\n")


def test_ssn_ctx_multiline_separator_does_not_gain_a_newline():
    text = "ssn:\n123456789\nnext"
    out = redact(text)
    assert out.count("\n") == text.count("\n")


def test_xml_wrapped_credential_multiline_does_not_gain_a_newline():
    text = "<password>\n  hunter2abc\n</password>\nnext"
    out = redact(text)
    assert out.count("\n") == text.count("\n")
    assert "hunter2abc" not in out


# ── SECRET multi-line continuation: ReDoS + over-masking / registry poisoning ──
#
# The continuation that lets `password:\n    value` mask (pinned above) must
# require BOTH the newline and indentation. With the newline optional, two
# adjacent greedy whitespace classes backtracked O(k^2) over one run of spaces
# (measured: 20k spaces went 3.6ms -> 3969ms; `evidence/configs.py` feeds up to
# 500k chars of repo config through here), and an un-indented or key-shaped
# next line was taken as the keyword's VALUE -- masked, and registered for
# value-carry so the literal key line was then masked everywhere it recurred.

def test_secret_long_whitespace_run_after_separator_is_linear():
    # Regression (ReDoS): the pre-fix regex took ~4s at 20k spaces and would
    # take minutes at 200k; the fixed regex measures ~40ms at 200k. The bound
    # is deliberately loose (CI jitter) -- it only has to separate linear from
    # quadratic, and the quadratic case is three orders of magnitude slower.
    text = "password=" + " " * 200_000 + "abc"
    t0 = time.perf_counter()
    out = redact(text)
    assert time.perf_counter() - t0 < 5.0
    assert out == text  # `abc` is under the value-length floor: nothing to mask


@pytest.mark.parametrize("text, false_value", [
    # docker-compose top-level `secrets:` block: `db_password:` is a sibling
    # key, not the value of `secrets:`.
    ("secrets:\n  db_password:\n    file: ./db_password.txt\n", "db_password:"),
    # k8s secretKeyRef: `valueFrom:` is a child key under `password:`.
    (("spec:\n  password:\n    valueFrom:\n      secretKeyRef:\n"
      "        name: db-creds\n        key: password\n"), "valueFrom:"),
    # GitHub Actions `secrets:` block: `DB_PASSWORD:` is a child key whose own
    # value is a `${{ }}` placeholder.
    (("jobs:\n  deploy:\n    secrets:\n"
      "      DB_PASSWORD: ${{ secrets.DB_PASSWORD }}\n"), "DB_PASSWORD:"),
    # .env.example: an EMPTY `DB_PASSWORD=` followed by the next key line, at
    # zero indent and indented (a shell/heredoc block).
    ("DB_PASSWORD=\nDB_USER=admin\n", "DB_USER=admin"),
    ("  DB_PASSWORD=\n  DB_USER=admin\n", "DB_USER=admin"),
    # LLM report prose: a bare `Keyword:` heading whose "value" is the next
    # sentence, including one whose first token is an UPPER_SNAKE name that
    # the registry would otherwise carry and mask across the whole report.
    ("Password:\nHardcoded in config.py line 12", "Hardcoded"),
    ("Credentials:\nStored in plaintext at /etc/app/creds", "Stored"),
    ("Secret:\nAWS_SECRET_ACCESS_KEY committed to repo", "AWS_SECRET_ACCESS_KEY"),
])
def test_bare_keyword_at_end_of_line_does_not_take_the_next_key_line(text, false_value):
    out = redact(text)
    assert out == text
    assert "SECRET" not in redact.last_counts
    assert false_value in out
    # Registry poisoning: the false value must never be remembered, or every
    # later unanchored mention of that key/word in the run gets masked by the
    # value-carry pass. (A later mention may still trip a SAME-LINE anchored
    # match of its own -- `db_password: elsewhere` -- which is pre-existing,
    # correct behaviour and not what this pins; only the carry pass is.)
    assert false_value not in R._KNOWN_VALUES
    redact(f"mention of {false_value} elsewhere")
    assert "SECRET-RESTATED" not in redact.last_counts


def test_helm_child_key_with_an_inline_value_still_masks_that_value():
    # `existingSecret:` is a child key under an empty `password:` -- the
    # continuation must not take it as `password:`'s value (over-masking), but
    # `existingSecret: my-secret` is a real same-line assignment in its own
    # right and must still be masked by the ordinary same-line SECRET arm,
    # exactly as it would be if `password:` were not there at all.
    text = "auth:\n  password:\n    existingSecret: my-secret\n"
    out = redact(text)
    assert "existingSecret:" in out  # the key itself is never masked
    assert "my-secret" not in out
    assert "[REDACTED-SECRET]" in out
    assert "existingSecret:" not in R._KNOWN_VALUES


@pytest.mark.parametrize("text, secret", [
    # The consumption-leak regression: an empty `KEY=` whose continuation was
    # REJECTED as a key line must not swallow that line -- the child's own
    # `KEY=value` needs its own, independent match, or the value ships in the
    # clear. Indented (README/heredoc/shell-function shape) and zero-indent,
    # LF and CRLF, space- and tab-indented.
    ("    DB_PASSWORD=\n    API_KEY=sk_live_realsecret123\n", "sk_live_realsecret123"),
    ("DB_PASSWORD=\nAPI_KEY=sk_live_realsecret123\n", "sk_live_realsecret123"),
    ("  DB_PASSWORD=\r\n  API_KEY=sk_live_realsecret123\r\n", "sk_live_realsecret123"),
    ("secrets:\n\tAPI_KEY=sk_live_realsecret123\n", "sk_live_realsecret123"),
    # Same family, YAML-key shaped: a keyword-named parent whose FIRST child
    # is itself a keyword with an inline value.
    ("secrets:\n  db_password: hunter2superSecretXYZ\n", "hunter2superSecretXYZ"),
    ("credentials:\n  password: hunter2superSecretXYZ\n", "hunter2superSecretXYZ"),
    # Quoted continuation values that happen to end in `:` or look like
    # `KEY=` -- the quotes make them unambiguously real values, not key
    # lines, and the `_sub` guard must not reject them either.
    ('password =\n    "hunter2abc:";', "hunter2abc:"),
    ('password =\n    "AWS_SECRET=hunter2abc";', "AWS_SECRET=hunter2abc"),
    # Multi-char `=` padding (base32/TOTP-style, or a double-`=` base64 pad)
    # is not a plausible env line (`KEY==` doesn't occur) -- must still mask,
    # unlike the single-`=` accepted residual documented on _NEXT_LINE_ENV_KEY.
    ("secret:\n    MZXW6YTBOI======\n", "MZXW6YTBOI======"),
])
def test_a_rejected_continuation_does_not_swallow_the_childs_own_secret(text, secret):
    out = redact(text)
    assert secret not in out
    assert "[REDACTED-SECRET]" in out
    assert secret in R._KNOWN_VALUES


@pytest.mark.parametrize("text, secret", [
    # YAML block scalar: value indented on the next line.
    ("password:\n    hunter2superSecretXYZ\nnext", "hunter2superSecretXYZ"),
    # Java/JS split assignment: quoted value indented on the next line.
    ('String password =\n    "hunter2superSecretXYZ";', "hunter2superSecretXYZ"),
    # base64 with `=` padding: must NOT be mistaken for a `KEY=` line -- the
    # env-key guard is UPPER_SNAKE-only for exactly this reason.
    ("password:\n    dGVzdA==\n", "dGVzdA=="),
])
def test_indented_multiline_secret_value_is_still_masked(text, secret):
    # The over-masking fix above must not un-mask the legitimate multi-line
    # shapes the continuation exists for.
    out = redact(text)
    assert secret not in out
    assert "[REDACTED-SECRET]" in out
    assert redact.last_counts.get("SECRET") == 1
    assert out.count("\n") == text.count("\n")


# ── Value-carry registry evicts least-recently-USED, not first-inserted ──

def test_known_values_registry_is_lru_a_rehit_value_outlives_one_offs():
    # Regression: pure insertion-order FIFO meant a real secret registered
    # early and restated many times still sat at the front of the queue, so a
    # burst of ~cap DISTINCT one-off values (test fixtures, sample keys) each
    # seen once flushed it before its next restatement. Both refresh paths are
    # exercised: re-registration via `_remember_known_value`, and an
    # unanchored `SECRET-RESTATED` hit inside `redact()`.
    cap = R._KNOWN_VALUES_MAX
    real = "RealSecretValue9xQz"
    redact(f"password: {real}")
    assert real in R._KNOWN_VALUES
    # Fill to the cap with one-offs: `real` is now the OLDEST insertion.
    for i in range(cap - 1):
        with R._KNOWN_LOCK:
            R._remember_known_value(f"ONEOFFVALUE{i:08d}")
    assert len(R._KNOWN_VALUES) == cap
    assert next(iter(R._KNOWN_VALUES)) == real
    # (a) re-registration refreshes recency rather than being a no-op.
    with R._KNOWN_LOCK:
        R._remember_known_value(real)
    assert next(iter(R._KNOWN_VALUES)) == "ONEOFFVALUE00000000"
    assert next(reversed(R._KNOWN_VALUES)) == real
    # A further one-off now evicts the oldest ONE-OFF, not `real`.
    with R._KNOWN_LOCK:
        R._remember_known_value("ONEOFFVALUE_EXTRA_A")
    assert "ONEOFFVALUE00000000" not in R._KNOWN_VALUES
    assert real in R._KNOWN_VALUES
    # (b) an unanchored restatement hit is a USE and refreshes recency too:
    # evict every one-off ahead of `real` so it is the LRU again, restate it,
    # then push another burst -- under FIFO it would be the first thing evicted.
    for i in range(cap - 2):
        with R._KNOWN_LOCK:
            R._remember_known_value(f"SECONDBURST{i:08d}")
    assert real in R._KNOWN_VALUES  # survived only via the refresh in (a)
    assert next(iter(R._KNOWN_VALUES)) == real  # ...but is the LRU again
    out = redact(f"the literal string {real} appears in the title too")
    assert real not in out
    assert "[REDACTED-SECRET-RESTATED]" in out
    assert next(reversed(R._KNOWN_VALUES)) == real
    for i in range(cap - 1):
        with R._KNOWN_LOCK:
            R._remember_known_value(f"THIRDBURST{i:08d}")
    assert real in R._KNOWN_VALUES
    assert "SECONDBURST00000000" not in R._KNOWN_VALUES
    assert len(R._KNOWN_VALUES) == cap


# Public shapes the SECRET pattern must keep: .NET strong-name tokens and token counts.

@pytest.mark.parametrize("text", [
    "Culture=neutral, PublicKeyToken=null</TypeInfo>",
    "Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a",
    '<assemblyIdentity name="x" publicKeyToken="0123456789abcdef" culture="neutral" />',
    '<add assembly="X, Version=4.0.0.0, Culture=neutral, PublicKeyToken=31BF3856AD364E35"/>',
    'Type="Foo.Bar, Foo,PublicKeyToken=b77a5c561934e089"',
    ('<Reference Include="Foo, Version=2.0.0.0, Culture=neutral, '
     'PublicKeyToken=fedcba9876543210, processorArchitecture=MSIL">'),
])
def test_dotnet_public_key_token_is_not_a_secret(text):
    assert redact(text, carry=False) == text


@pytest.mark.parametrize("text", [
    '{"cache_read_input_tokens": 12288}',
    '{"input_tokens": 36, "output_tokens": 40960}',
    "max_tokens=128000",
    "max_tokens: 128000",
    "MAX_TOKENS=128000",
    "fn(max_tokens=128000)",
    "limit max_tokens=128000.",
    "val refresh_tokens = 123456789",
])
def test_token_counts_are_not_secrets(text):
    assert redact(text, carry=False) == text


_TAIL_SEPS = "-_=:.+/"


@pytest.mark.parametrize("text, secret", [
    ("MyPublicKeyToken=b77a5c561934e089", "b77a5c561934e089"),
    ('String publicKeyToken = "b77a5c561934e089";', "b77a5c561934e089"),
    ('"publicKeyToken": "b77a5c561934e089"', "b77a5c561934e089"),
    ("PublicKeyToken=b77a5c561934e089b77a5c561934e089", "b77a5c561934e089b77a5c561934e089"),
    ("PublicKeyToken=hunter2secret", "hunter2secret"),
    ("PublicKeyPassword=hunter2secret", "hunter2secret"),
    ("PublicKeyToken=0123456789abcdef:password=hunter2secret", "hunter2secret"),
    ("token=1234567", "1234567"),
    ("tokens=1234567", "1234567"),
    ("api_token=123456789", "123456789"),
    ("max_tokens=12345abc", "12345abc"),
    ('"output_tokens": "abcdef12"', "abcdef12"),
    ("max_tokens=128000:password=hunter2secret", "hunter2secret"),
    *[(f"PublicKeyToken=0123456789abcdef{sep}Sup3rS3cretVal", "Sup3rS3cretVal") for sep in _TAIL_SEPS],
    *[(f"session_tokens=123456{sep}Sup3rS3cretVal", "Sup3rS3cretVal") for sep in _TAIL_SEPS],
])
def test_exemption_lookalikes_stay_masked(text, secret):
    out = redact(text, carry=False)
    assert secret not in out
    assert "[REDACTED-SECRET]" in out
