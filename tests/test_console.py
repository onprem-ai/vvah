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

"""Every console line is redacted, so warn_once and status output cannot leak a secret."""
from __future__ import annotations

from vvaharness.util import console
from vvaharness.util.warn_once import warn_once

_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


def test_write_redacts_an_aws_key(capsys):
    console.write(f"key {_AWS_KEY}")
    err = capsys.readouterr().err
    assert "[REDACTED-AWS-KEY]" in err
    assert _AWS_KEY not in err


def test_warn_once_inherits_console_redaction(capsys):
    warn_once(set(), "k", f"WARN [t]: {_AWS_KEY}")
    err = capsys.readouterr().err
    assert "[REDACTED-AWS-KEY]" in err
    assert _AWS_KEY not in err


_EVIL = "ok\x1b]0;pwned\x1b\\\x1b[8mhidden\x1b[1A\x9b2J\x07\r\x7f\x00"


def _controls(text: str) -> list[str]:
    return [c for c in text if c not in "\n\t" and (ord(c) < 0x20 or 0x7f <= ord(c) <= 0x9f)]


def test_every_helper_neutralizes_terminal_controls(capsys):
    console.write(f"prompt body: {_EVIL}")
    console.counts("s1", f"files{_EVIL}", **{f"path{_EVIL}": _EVIL})
    console.mark("ok", _EVIL)
    table = console.status_table(title="t", columns=("a",))
    console.status_row(table, "ok", _EVIL)
    console.console().print(table)
    err = capsys.readouterr().err
    assert _controls(err) == []
    assert "pwned" in err and "hidden" in err


def test_write_keeps_multiline_and_tab_layout(capsys):
    console.write("first\n\tsecond")
    # rich expands the surviving tab to spaces
    assert capsys.readouterr().err == "first\n        second\n"


def test_redaction_still_applies_before_control_stripping(capsys):
    console.write(f"key {_AWS_KEY}\x1b[2J")
    err = capsys.readouterr().err
    assert "[REDACTED-AWS-KEY]" in err and _AWS_KEY not in err and "\x1b" not in err


def test_clean_strips_terminal_controls_and_keeps_text():
    out = console.clean(f"before {_EVIL} after\npassword=hunter2secret")
    assert not _controls(out)
    assert "before ok" in out
    assert out.endswith("after\npassword=hunter2secret")
