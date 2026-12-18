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

"""Resolution of AI auto-exclude (--auto-step1 flag OR step1.auto_exclude config).

Mirrors the OR-precedence --remediate uses with step_remediate.enabled: the
flag only turns it ON, config can default it on, and a profile sets
auto_exclude:false to opt out.
"""
import vvaharness.config as config_mod
from vvaharness.config import Config
from vvaharness.orchestrator.config_paths import _packaged_default
from vvaharness.orchestrator.entry import _auto_step1_unless_no_egress, _resolve_auto_step1


def _cfg(step1: dict | None) -> Config:
    return Config({} if step1 is None else {"step1": step1})


# _resolve_auto_step1 — flag vs config OR-precedence

def test_flag_set_wins_regardless_of_config():
    # Explicit flag turns it on; source is the flag even if config also true.
    assert _resolve_auto_step1(True, _cfg({"auto_exclude": True})) == (True, "--auto-step1")
    assert _resolve_auto_step1(True, _cfg({"auto_exclude": False})) == (True, "--auto-step1")


def test_config_true_enables_when_flag_absent():
    assert _resolve_auto_step1(False, _cfg({"auto_exclude": True})) == (True, "step1.auto_exclude")


def test_disable_wins_over_config_default():
    # --no-auto-step1 hard-disables irrespective of a config default-on.
    assert _resolve_auto_step1(False, _cfg({"auto_exclude": True}),
                               disable=True) == (False, "--no-auto-step1")


def test_disable_wins_over_flag():
    # Defensive: even if both somehow arrive, disable wins (argparse also makes
    # --auto-step1 / --no-auto-step1 mutually exclusive at parse time).
    assert _resolve_auto_step1(True, _cfg({"auto_exclude": True}),
                               disable=True) == (False, "--no-auto-step1")


def test_config_false_keeps_off_when_flag_absent():
    # A profile can opt a run out by setting auto_exclude:false.
    assert _resolve_auto_step1(False, _cfg({"auto_exclude": False})) == (False, None)


def test_key_absent_reads_the_registered_default_off():
    # Registered default is False (non-deterministic model call; opt in with --auto-step1 or config).
    assert _resolve_auto_step1(False, _cfg({"max_file_kb": 1024})) == (False, None)


def test_step1_block_absent_reads_the_registered_default_off():
    # Registered default is False.
    assert _resolve_auto_step1(False, _cfg(None)) == (False, None)


def test_non_bool_truthy_config_value_enables():
    # YAML could yield a non-bool truthy/falsey; bool() coercion governs.
    assert _resolve_auto_step1(False, _cfg({"auto_exclude": 1}))[0] is True
    assert _resolve_auto_step1(False, _cfg({"auto_exclude": 0}))[0] is False
    assert _resolve_auto_step1(False, _cfg({"auto_exclude": None}))[0] is False


# _auto_step1_unless_no_egress — the survey is a model call `egress: none` cannot make

def test_no_egress_skips_the_survey_and_says_so(monkeypatch, capsys):
    """The `egress: none` NOTE promises S1 runs without its survey, so it must not be
    attempted and then fail with a credential error."""
    from vvaharness.backends.sandbox.models import SANDBOX_EGRESS_ENV

    monkeypatch.setenv(SANDBOX_EGRESS_ENV, "none")
    assert _auto_step1_unless_no_egress(True, "--auto-step1") is False
    err = capsys.readouterr().err
    assert "--auto-step1 skipped" in err
    assert "sandbox.egress: none" in err
    # Already off stays off, silently
    assert _auto_step1_unless_no_egress(False, None) is False
    assert capsys.readouterr().err == ""


def test_any_other_egress_keeps_the_survey(monkeypatch, capsys):
    from vvaharness.backends.sandbox.models import SANDBOX_EGRESS_ENV

    for egress in ("mediated", "scoped", "open"):
        monkeypatch.setenv(SANDBOX_EGRESS_ENV, egress)
        assert _auto_step1_unless_no_egress(True, "step1.auto_exclude") is True
    monkeypatch.delenv(SANDBOX_EGRESS_ENV, raising=False)
    assert _auto_step1_unless_no_egress(True, "step1.auto_exclude") is True
    assert capsys.readouterr().err == ""


# What the shipped profiles actually ship

def test_packaged_default_profile_ships_auto_exclude_off():
    """The bundled default profile ships auto-exclude OFF.

    `default.yaml` sets `step1.auto_exclude: false` — off because it is non-deterministic
    (makes a model call). Use --auto-step1 or set `step1.auto_exclude: true` in a
    config.local.yaml to re-enable. The registered code default in `config/__init__` is
    also `False`.

    Cost note: enabling it adds one `models.autoexclude` call per target per fresh scan
    and the resulting overlay changes which files EVERY later stage sees — so flipping it
    is a coverage/reproducibility change, not just a spend change. Update
    docs/USER_GUIDE.md and docs/SKILLS.md alongside.
    """
    cfg = config_mod.load(_packaged_default())
    enabled, src = _resolve_auto_step1(False, cfg)
    assert enabled is False
    assert src is None


