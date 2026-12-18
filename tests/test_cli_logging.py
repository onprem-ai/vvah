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

"""Unit tests for the logging-initialisation region of vvaharness.cli.

Before this region existed, every ``log.info``/``log.debug`` call a pipeline
stage makes was silently dropped, and every ``log.warning``/``log.error`` call
fell through to Python's built-in last-resort handler. The region that fixes
that is ``cli._configure_logging(args)``, which parses and strips
``--log-level``/``--log-file`` out of argv (the three hand-rolled subcommand
parsers do not declare them) and delegates to ``util.logs.configure()``.

``configure()`` deliberately does **not** call ``logging.basicConfig`` and does
not touch the root logger. It attaches one redacting handler to the
``vvaharness`` logger and sets ``propagate = False``, so:

* a library consumer's own root handler cannot double every one of our lines;
* nothing we log can be reformatted or re-routed by whatever the embedding
  application configured on root;
* ``--log-level``/``VVAHARNESS_LOG_LEVEL`` raises the channel above its WARNING
  floor; it is not what switches the channel on.

The floor is WARNING, not off: a warning or an error a user needs to see must
not require a flag to appear, and an unredacted ``print(f"ERROR: {e}")`` was the
only alternative. INFO and DEBUG stay silent at the floor, so default-settings
stderr is byte-identical to the pre-logging package —
``test_default_settings_leave_stderr_bytes_unchanged`` pins that, and
``test_default_level_does_not_surface_the_info_log_line`` pins the INFO half.

Fully offline/deterministic: no network, no real LLM call (the shared
``stub_prompt`` fixture and network guard from conftest.py apply here too).

The ``vvaharness`` logger is process-wide state and ``configure()`` sets
``propagate = False`` on it, which would break ``caplog`` in sibling test files
if it leaked. Every test therefore runs with a private, reset ``vvaharness``
logger and gets the original restored on teardown.
"""
from __future__ import annotations

import json
import logging
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import NamedTuple

import pytest

from vvaharness import cli
from vvaharness.util import logs
from vvaharness.util.events import Event
from fixtures.ctx_builders import make_taint_multi_ctx

_PKG_LOGGER = "vvaharness"


@pytest.fixture(autouse=True)
def _restore_vvaharness_logger():
    """Save/restore the ``vvaharness`` logger (and root) so nothing this file
    does to global logging state leaks to other test files.

    Deliberately does NOT reset the logger here in the fixture body: pytest's
    own logging plugin attaches its per-test ``LogCaptureHandler`` between
    fixture setup and the test call, so resetting during setup would just be
    undone before the test function runs. Each test calls ``_reset_channel``
    itself, at the top of the test body, to get exactly the state a freshly
    started process would have."""
    log = logging.getLogger(_PKG_LOGGER)
    saved_handlers, saved_level, saved_propagate = log.handlers[:], log.level, log.propagate
    saved_root_handlers, saved_root_level = logging.root.handlers[:], logging.root.level
    yield
    _close_our_handlers()
    log.handlers = saved_handlers
    log.setLevel(saved_level)
    log.propagate = saved_propagate
    logging.root.handlers = saved_root_handlers
    logging.root.setLevel(saved_root_level)


def _close_our_handlers():
    """Close file handlers ``configure()`` opened, so --log-file tests leak no fds."""
    for handler in logging.getLogger(_PKG_LOGGER).handlers:
        if getattr(handler, "_vvaharness", False) and isinstance(handler, logging.FileHandler):
            handler.close()


def _reset_channel():
    """Put the ``vvaharness`` logger back to its import-time, never-configured state."""
    log = logging.getLogger(_PKG_LOGGER)
    _close_our_handlers()
    log.handlers = []
    log.setLevel(logging.NOTSET)
    log.propagate = True


def _our_handlers() -> list[logging.Handler]:
    """The handlers ``configure()`` installed — it marks them, so they are identifiable."""
    return [h for h in logging.getLogger(_PKG_LOGGER).handlers
            if getattr(h, "_vvaharness", False)]


def _channel_is_at_the_floor() -> bool:
    """One handler of ours, level WARNING, root insulated — what no --log-level gives you."""
    log = logging.getLogger(_PKG_LOGGER)
    return len(_our_handlers()) == 1 and log.level == logging.WARNING and not log.propagate


def _decompose_cfg():
    return SimpleNamespace(
        step3=SimpleNamespace(),
        models=SimpleNamespace(decompose="stub-model"),
    )


# ─────────────────────────────────────────────────────────────────────────────
# Level resolution (from VVAHARNESS_LOG_LEVEL, via the CLI region)
# ─────────────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("field", ["event", "detail"])
def test_renderer_flattens_newlines_and_terminal_controls(field):
    event = {"level": "warning", "logger": "vvaharness.test",
             field: "before\nforged\x1b[31m\r\x9bafter"}
    rendered = logs._ProductRenderer(colour=False)(None, "warning", event)
    assert "before\\nforged" in rendered
    assert not any(c in rendered for c in ("\n", "\r", "\x1b", "\x9b"))


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file permissions")
@pytest.mark.parametrize("existing", [False, True])
def test_log_file_creation_and_append_modes(tmp_path, existing):
    import os
    import stat

    _reset_channel()
    dest = tmp_path / "private.log"
    if existing:
        dest.write_text("existing\n", encoding="utf-8")
        dest.chmod(0o640)
    previous = os.umask(0)
    try:
        logs.configure(path=dest)
        logging.getLogger("vvaharness.test").warning("mode-test")
        _close_our_handlers()
    finally:
        os.umask(previous)
    assert stat.S_IMODE(dest.stat().st_mode) == (0o640 if existing else 0o600)
    assert "mode-test" in dest.read_text(encoding="utf-8")


def test_log_handler_opens_destination_once(tmp_path, monkeypatch):
    import os

    dest = tmp_path / "single-open.log"
    real_open = os.open
    calls = []

    def counted_open(path, flags, mode=0o777, **kwargs):
        if Path(path) == dest:
            calls.append((flags, mode))
        return real_open(path, flags, mode, **kwargs)

    monkeypatch.setattr(logs.os, "open", counted_open)
    handlers = logs._handlers(dest)
    try:
        file_handler = next(h for h in handlers if isinstance(h, logging.FileHandler))
        record = logging.LogRecord("vvaharness.test", logging.WARNING,
                                   __file__, 1, "single-open-marker", (), None)
        file_handler.emit(record)
        file_handler.flush()
        assert len(calls) == 1
        assert calls[0][1] == 0o600
        assert calls[0][0] & os.O_APPEND
        assert "single-open-marker" in dest.read_text(encoding="utf-8")
    finally:
        for handler in handlers:
            handler.close()


def test_no_level_configured_lands_on_the_warning_floor(monkeypatch, capsys):
    # A warning must not need a flag, so the floor is WARNING rather than off --
    # and the redacting formatter therefore covers every warning the package
    # emits, which a bare print could never do.
    monkeypatch.delenv("VVAHARNESS_LOG_LEVEL", raising=False)
    monkeypatch.delenv("VVAHARNESS_LOG_FILE", raising=False)
    _reset_channel()
    assert cli._configure_logging([]) == []
    assert _channel_is_at_the_floor()

    log = logging.getLogger("vvaharness.util.test")
    log.warning("floor-warning-visible")
    log.info("floor-info-silent")
    err = capsys.readouterr().err
    assert "floor-warning-visible" in err
    assert "floor-info-silent" not in err


def test_configure_reports_whether_a_level_was_asked_for(monkeypatch):
    # The return value is "did the user ask", not "is the channel on" -- the
    # channel is now always on, so the two stopped being the same question.
    monkeypatch.delenv("VVAHARNESS_LOG_LEVEL", raising=False)
    monkeypatch.delenv("VVAHARNESS_LOG_FILE", raising=False)
    _reset_channel()
    assert logs.configure() is False
    assert logs.configure("debug") is True


def test_level_comes_from_the_env_var(monkeypatch):
    monkeypatch.setenv("VVAHARNESS_LOG_LEVEL", "DEBUG")
    _reset_channel()
    cli._configure_logging([])
    assert logging.getLogger(_PKG_LOGGER).level == logging.DEBUG
    assert len(_our_handlers()) == 1


@pytest.mark.parametrize("value", ["info", "INFO", "Info", "  info  "])
def test_level_resolution_is_case_insensitive(monkeypatch, value):
    monkeypatch.setenv("VVAHARNESS_LOG_LEVEL", value)
    _reset_channel()
    cli._configure_logging([])
    assert logging.getLogger(_PKG_LOGGER).level == logging.INFO


def test_unrecognised_level_falls_back_to_the_floor_and_says_so(monkeypatch, capsys):
    # "NOT_A_REAL_LEVEL" resolves via getattr(logging, ...) to nothing. Ours
    # must not raise, must not half-configure, and must tell the user which
    # values it accepts -- then land on the floor, since a typo'd level is no
    # reason to stop showing warnings.
    monkeypatch.setenv("VVAHARNESS_LOG_LEVEL", "NOT_A_REAL_LEVEL")
    _reset_channel()
    cli._configure_logging([])
    err = capsys.readouterr().err
    assert _channel_is_at_the_floor()
    assert "unknown log level" in err
    for level in logs.LEVELS:
        assert level in err


def test_a_same_named_non_level_module_attribute_is_rejected(monkeypatch, capsys):
    # `logging.BASIC_FORMAT` exists on the module but is a str, not a level.
    # getattr(logging, "BASIC_FORMAT", ...) resolves to it, so the
    # isinstance(..., int) guard in configure() is what stops a string being
    # handed to setLevel().
    monkeypatch.setenv("VVAHARNESS_LOG_LEVEL", "BASIC_FORMAT")
    _reset_channel()
    cli._configure_logging([])
    assert _channel_is_at_the_floor()
    assert "unknown log level" in capsys.readouterr().err


# ─────────────────────────────────────────────────────────────────────────────
# Exactly one place in the whole package configures logging (the acceptance bar
# for "no logging framework, no config file, no per-module handlers").
# ─────────────────────────────────────────────────────────────────────────────
def test_util_logs_is_the_only_place_the_package_configures_logging():
    import vvaharness

    pkg_root = Path(vvaharness.__file__).parent
    sources = {p: p.read_text(encoding="utf-8", errors="ignore")
               for p in pkg_root.rglob("*.py")}

    # We configure a named logger, never the root one, so no basicConfig-style
    # call belongs anywhere in the package.
    for call in ("basicConfig", "dictConfig", "fileConfig"):
        assert [str(p) for p, src in sources.items() if call in src] == [], call

    # And only util/logs.py may attach a handler or set a level: a second site
    # is how a package starts double-logging or fighting itself over levels.
    # The graph engine's ArcadeDB backend sets JVM (java.util.logging) levels through
    # JPype, which never touches Python logging, so it is not a second site.
    jvm_logging = pkg_root / "context_graph_sdk" / "backends" / "arcadedb.py"
    for call in ("addHandler", "removeHandler", "setLevel"):
        hits = sorted(str(p) for p, src in sources.items() if call in src and p != jvm_logging)
        assert hits == [str(Path(logs.__file__))], (call, hits)


# ─────────────────────────────────────────────────────────────────────────────
# Default settings: stderr output on a real (stubbed) pipeline run is
# byte-identical whether or not the logging region has run.
# ─────────────────────────────────────────────────────────────────────────────
def test_default_settings_leave_stderr_bytes_unchanged(stub_prompt, capsys, monkeypatch):
    monkeypatch.delenv("VVAHARNESS_LOG_LEVEL", raising=False)
    monkeypatch.delenv("VVAHARNESS_LOG_FILE", raising=False)
    from vvaharness.pipeline.stages import s3_decompose

    # "Before the change": nothing has ever configured logging, matching the
    # state this package was in prior to the logging-init region existing.
    _reset_channel()
    s3_decompose.run(make_taint_multi_ctx(), _decompose_cfg())
    before = capsys.readouterr().err
    assert before  # sanity: the "[s3] ast frontier" print really fired

    # "After the change", default settings: the region runs over a realistic
    # argv, finds no log flags, and passes argv through untouched.
    _reset_channel()
    argv = ["scan", "--repo", "/tmp/x", "--stop-after", "s9"]
    assert cli._configure_logging(list(argv)) == argv
    s3_decompose.run(make_taint_multi_ctx(), _decompose_cfg())
    after = capsys.readouterr().err

    assert after == before


def test_enabling_the_channel_does_not_double_a_line_root_already_shows(capsys, monkeypatch):
    """The reason we scope to the ``vvaharness`` logger with propagate=False:
    an embedding application that configured root must not see our lines twice."""
    monkeypatch.delenv("VVAHARNESS_LOG_LEVEL", raising=False)
    monkeypatch.delenv("VVAHARNESS_LOG_FILE", raising=False)
    _reset_channel()
    # Stands in for the embedding application's own root handler; capsys has
    # already replaced sys.stderr, which StreamHandler() binds to by default.
    logging.root.handlers = [logging.StreamHandler()]
    logging.root.setLevel(logging.WARNING)

    assert logs.configure("warning") is True
    logging.getLogger("vvaharness.pipeline.stages.s3_decompose").warning("marker-not-doubled")

    err = capsys.readouterr().err
    assert err.count("marker-not-doubled") == 1


# ─────────────────────────────────────────────────────────────────────────────
# An INFO level makes a known structured log line visible.
# ─────────────────────────────────────────────────────────────────────────────
def test_info_level_surfaces_the_known_decompose_log_line(stub_prompt, capsys, monkeypatch):
    monkeypatch.setenv("VVAHARNESS_LOG_LEVEL", "INFO")
    monkeypatch.delenv("VVAHARNESS_LOG_FILE", raising=False)
    from vvaharness.pipeline.stages import s3_decompose

    _reset_channel()
    cli._configure_logging([])
    s3_decompose.run(make_taint_multi_ctx(), _decompose_cfg())
    err = capsys.readouterr().err

    assert "s3/decompose: starting task decomposition" in err


def test_default_level_does_not_surface_the_info_log_line(stub_prompt, capsys, monkeypatch):
    monkeypatch.delenv("VVAHARNESS_LOG_LEVEL", raising=False)
    monkeypatch.delenv("VVAHARNESS_LOG_FILE", raising=False)
    from vvaharness.pipeline.stages import s3_decompose

    _reset_channel()
    cli._configure_logging([])
    s3_decompose.run(make_taint_multi_ctx(), _decompose_cfg())
    err = capsys.readouterr().err

    assert "s3/decompose: starting task decomposition" not in err


# ─────────────────────────────────────────────────────────────────────────────
# --log-level / --log-file: parsed and stripped before any subcommand parser
# ─────────────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("flags", [
    ["--log-level", "debug"],
    ["--log-level=debug"],
])
def test_log_level_flag_is_stripped_from_argv_and_applied(monkeypatch, flags):
    monkeypatch.delenv("VVAHARNESS_LOG_LEVEL", raising=False)
    monkeypatch.delenv("VVAHARNESS_LOG_FILE", raising=False)
    _reset_channel()

    rest = cli._configure_logging(["scan", *flags, "--repo", "/tmp/x"])

    # The three hand-rolled subcommand parsers would reject an unknown flag.
    assert rest == ["scan", "--repo", "/tmp/x"]
    assert logging.getLogger(_PKG_LOGGER).level == logging.DEBUG


def test_log_file_flag_tees_warnings_to_stderr_but_keeps_info_in_the_file_only(
    tmp_path, capsys, monkeypatch
):
    # Rewritten on purpose: --log-file used to divert EVERY record away from
    # stderr, including warnings an operator needs to see without the flag. The file
    # still gets every record at the configured level; only stderr is capped at WARNING.
    monkeypatch.delenv("VVAHARNESS_LOG_LEVEL", raising=False)
    monkeypatch.delenv("VVAHARNESS_LOG_FILE", raising=False)
    _reset_channel()
    dest = tmp_path / "nested" / "run.log"

    rest = cli._configure_logging(
        ["scan", "--log-level", "info", "--log-file", str(dest), "--repo", "/tmp/x"])
    logging.getLogger("vvaharness.pipeline.stages.s3_decompose").info("marker-in-file")
    logging.getLogger("vvaharness.pipeline.stages.s3_decompose").warning("marker-in-both")
    _close_our_handlers()

    assert rest == ["scan", "--repo", "/tmp/x"]
    contents = dest.read_text(encoding="utf-8")   # parent dir created for us
    assert "marker-in-file" in contents
    assert "marker-in-both" in contents
    err = capsys.readouterr().err
    assert "marker-in-file" not in err
    assert "marker-in-both" in err


def test_flags_take_precedence_over_the_env_var(monkeypatch):
    monkeypatch.setenv("VVAHARNESS_LOG_LEVEL", "debug")
    monkeypatch.delenv("VVAHARNESS_LOG_FILE", raising=False)
    _reset_channel()

    cli._configure_logging(["--log-level", "error"])

    assert logging.getLogger(_PKG_LOGGER).level == logging.ERROR


def test_reconfiguring_replaces_our_handler_instead_of_stacking(monkeypatch):
    # configure() is documented as idempotent; a second call (e.g. an
    # in-process main() invoked twice) must not double every line.
    monkeypatch.delenv("VVAHARNESS_LOG_FILE", raising=False)
    _reset_channel()

    assert logs.configure("info") is True
    assert logs.configure("debug") is True

    assert len(_our_handlers()) == 1
    assert logging.getLogger(_PKG_LOGGER).level == logging.DEBUG


def test_reconfiguring_closes_the_replaced_file_handler(tmp_path, monkeypatch):
    # HEAD: configure() calls removeHandler() on the old handler but never close()s
    # it, so each reconfigure with a log file leaks one open file descriptor.
    _reset_channel()
    dest = tmp_path / "run.log"

    logs.configure(path=dest)
    old = next(h for h in _our_handlers() if isinstance(h, logging.FileHandler))
    old_stream = old.stream
    logs.configure(path=dest)

    assert old_stream.closed


def test_records_are_redacted_before_they_reach_the_handler(capsys, monkeypatch):
    # The channel is a diagnostic surface, so a credential that reaches a log
    # call must not reach the log sink; that is why configure() installs a
    # redacting formatter rather than a plain one.
    monkeypatch.delenv("VVAHARNESS_LOG_FILE", raising=False)
    _reset_channel()

    assert logs.configure("info") is True
    logging.getLogger("vvaharness.util.test").info("key=%s", "AKIAIOSFODNN7EXAMPLE")

    err = capsys.readouterr().err
    assert "AKIAIOSFODNN7EXAMPLE" not in err
    assert "key=" in err


def test_a_logger_used_before_configure_still_honours_the_new_level(capsys, monkeypatch):
    """--log-level must reach a module logger that already logged at the default floor.

    ``get_logger`` wraps the actual stdlib ``logging.Logger`` instance for its name, and
    every record defers its level check to that instance (``logging.Logger.warning``/
    ``.info`` call ``isEnabledFor`` at call time), so there is no separate, cached wrapper
    level to go stale. ``configure(level=...)`` does ``log.setLevel(numeric)`` on the
    shared ``vvaharness`` logger, which every module logger inherits from, so a later call
    reaches a module logger immediately, including one that already logged before it.
    """
    from vvaharness.util import logs

    monkeypatch.delenv("VVAHARNESS_LOG_FILE", raising=False)
    logs.configure("warning")
    log = logs.get_logger("vvaharness.cached_probe")
    log.warning("first use happens at the default floor")
    capsys.readouterr()

    logs.configure("info")
    log.info("raised to info after that first use")

    assert "raised to info after that first use" in capsys.readouterr().err


# ─────────────────────────────────────────────────────────────────────────────
# A logged exception renders its traceback, on stderr and in the log file.
# ─────────────────────────────────────────────────────────────────────────────
def test_an_exception_log_renders_its_traceback(capsys, monkeypatch):
    # HEAD: _SHARED has no exception formatter and _ProductRenderer only prints
    # exc_info when it is already a str, which it never is, so the traceback is
    # silently dropped and only the message reaches stderr.
    monkeypatch.delenv("VVAHARNESS_LOG_FILE", raising=False)
    _reset_channel()
    logs.configure()

    try:
        1 / 0
    except ZeroDivisionError:
        logs.get_logger("vvaharness.t").exception("boom")

    err = capsys.readouterr().err
    assert "Traceback" in err
    assert "ZeroDivisionError" in err


def test_an_exception_log_puts_the_traceback_in_the_json_file(tmp_path, capsys):
    _reset_channel()
    logs.configure(path=tmp_path / "x.log")

    try:
        1 / 0
    except ZeroDivisionError:
        logs.get_logger("vvaharness.t").exception("boom")
    _close_our_handlers()
    capsys.readouterr()

    line = json.loads((tmp_path / "x.log").read_text(encoding="utf-8").strip().splitlines()[-1])
    assert "exception" in line


# ─────────────────────────────────────────────────────────────────────────────
# Importing vvaharness configures nothing process-wide; the CLI configures at
# its entry, and an embedder that never calls configure() keeps its own setup.
# ─────────────────────────────────────────────────────────────────────────────
def test_importing_vvaharness_configures_no_process_wide_logging():
    # HEAD: vvaharness/__init__.py calls logs.configure() at import, which attaches
    # a handler to the "vvaharness" logger, sets propagate=False, and calls the
    # process-global structlog.configure(); an embedder's own setup is replaced.
    out = subprocess.run(
        [sys.executable, "-c",
         "import logging, structlog, vvaharness; "
         "print(logging.getLogger('vvaharness').handlers, "
         "logging.getLogger('vvaharness').propagate, "
         "structlog.is_configured())"],
        capture_output=True, text=True, check=True,
        cwd=str(Path(__file__).resolve().parents[1]),
    )
    assert out.stdout.strip() == "[] True False"


def test_a_bound_logger_reaches_an_embedders_own_root_handler_with_no_configure_call(monkeypatch):
    # HEAD: a root handler added after import sees nothing, because configure()
    # already attached its own handler to "vvaharness" with propagate=False.
    # The suite's own session fixture calls configure() once for every other test's
    # sake; this test simulates an embedder that never did, same as _reset_channel
    # simulates the never-configured logger state for the rest of this module.
    monkeypatch.setattr(logs, "_CLI_MODE", False)
    _reset_channel()
    records: list[logging.LogRecord] = []

    class _Collector(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    root.handlers = [_Collector()]
    root.setLevel(logging.WARNING)
    try:
        logs.get_logger("vvaharness.t").warning(Event.LEDGER_IMBALANCE, detail="x")
    finally:
        root.handlers = saved_handlers
        root.setLevel(saved_level)

    assert len(records) == 1
    assert records[0].getMessage() == Event.LEDGER_IMBALANCE.value
    assert records[0].detail == "x"


# ─────────────────────────────────────────────────────────────────────────────
# Redaction covers every field type, not only strings.
# ─────────────────────────────────────────────────────────────────────────────
def test_non_string_fields_are_redacted_too(capsys, monkeypatch):
    # HEAD: _redact_event masks str values only, so a Path, a list and an
    # exception object each carry the token to stderr in clear.
    monkeypatch.delenv("VVAHARNESS_LOG_FILE", raising=False)
    _reset_channel()
    logs.configure()

    token = "AKIAIOSFODNN7EXAMPLE"
    logs.get_logger("vvaharness.t").warning(
        Event.LEDGER_IMBALANCE,
        p=Path(token),
        items=[token],
        err=ValueError(token),
    )

    err = capsys.readouterr().err
    assert token not in err
    assert "[REDACTED-AWS-KEY]" in err


def test_a_namedtuple_field_without_defaults_is_redacted_and_keeps_its_type():
    # HEAD: _redact_value rebuilds every tuple subclass with type(v)(generator), but a
    # NamedTuple's own __new__ wants its fields positionally, not an iterable -- it
    # raises TypeError out of the log call for a NamedTuple with no field defaults.
    class _Pair(NamedTuple):
        a: str
        b: int

    token = "AKIAIOSFODNN7EXAMPLE"
    redacted = logs._redact_value(_Pair(token, 1))

    assert isinstance(redacted, _Pair)
    assert redacted.b == 1
    assert token not in redacted.a
    assert "[REDACTED-AWS-KEY]" in redacted.a


# ─────────────────────────────────────────────────────────────────────────────
# Library mode: an embedder's own formatter must not see a raw traceback.
# ─────────────────────────────────────────────────────────────────────────────
def test_library_mode_exception_reaches_an_embedders_formatter_redacted(monkeypatch):
    # HEAD: render_to_log_kwargs leaves exc_info unset, so the stdlib .exception() call
    # defaults exc_info=True itself; the embedder's own Formatter then renders the real,
    # unredacted traceback even though the structlog "exception" field was redacted.
    monkeypatch.setattr(logs, "_CLI_MODE", False)
    _reset_channel()
    records: list[logging.LogRecord] = []

    class _Collector(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    root.handlers = [_Collector()]
    root.setLevel(logging.WARNING)
    formatter = logging.Formatter("%(levelname)s %(message)s")
    token = "AKIAIOSFODNN7EXAMPLE"
    try:
        try:
            raise ValueError(f"token {token} rejected")
        except ValueError:
            logs.get_logger("vvaharness.t").exception(Event.LEDGER_IMBALANCE)
    finally:
        root.handlers = saved_handlers
        root.setLevel(saved_level)

    out = formatter.format(records[0])
    assert token not in out
    assert "[REDACTED-AWS-KEY]" in out
