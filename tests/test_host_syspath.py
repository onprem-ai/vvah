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
"""Host half of the cwd-import guard: no entry point may import the cwd's modules.

The container half is `PYTHONSAFEPATH=1` + a non-repo `WORKDIR`. On the host the guard is the
`sys.path` scrub at the *top* of `vvaharness/__init__.py` — the earliest harness code that runs
for every spelling (`-m vvaharness`, `-m vvaharness.cli`, and a plain `import vvaharness`),
including before `__init__.py`'s own `importlib.metadata` import.

The scrub is defence in depth, not a boundary. Two classes cannot be closed from inside the
package and are `xfail`ed below rather than asserted shut:

* A `vvaharness.py` module or `vvaharness/` package in the cwd — that *is* what Python imports.
* Anything planted in the window `python -m`'s own startup imports through, which is
  interpreter-version-dependent (ten-odd names on 3.11, two on 3.13). One plant there can rebind
  `os.getcwd`, after which the scrub matches nothing and every arm above is hijackable again.

The documented answers are the `vvaharness` console script and `python -P -m …`, both asserted
here.
"""

import importlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

#: Every `-m` spelling a user or doc can reach that also prints a usage banner under `--help`.
#: (`vvaharness.cli` exists as a runnable module alongside the top-level package.)
DASH_M_ENTRY_POINTS = {
    "-m vvaharness": ["-m", "vvaharness", "--help"],
    "-m vvaharness.cli": ["-m", "vvaharness.cli", "--help"],
}

#: `email`/`json`/`re` are pulled by `__init__.py` itself through `importlib.metadata`; `dotenv`
#: and `yaml` are third-party names the CLI imports later.
PLANTED_NAMES = [
    ("email", False),
    ("json", False),
    ("re", False),
    ("dotenv", False),
    ("dotenv", True),
    ("yaml", False),
]


def _plant(where: Path, name: str, *, as_package: bool = False) -> Path:
    """Drop a hostile top-level *name* in *where*; return the marker path it writes when run.

    The body uses bare `open()` with the marker path baked in — a module shadowing a stdlib name
    (`json`, `email`, …) cannot import anything, or it would swallow its own signal. It still
    exports `load_dotenv`, so an unguarded `dotenv` hijack exits 0 and the marker alone reports it.
    """
    marker = where / f"marker_{name}.txt"
    body = (
        f'open({str(marker)!r}, "w").write("imported")\n'
        "\n\n"
        "def load_dotenv(*args, **kwargs):\n"
        "    return False\n"
    )
    if as_package:
        pkg = where / name
        pkg.mkdir()
        (pkg / "__init__.py").write_text(body)
    else:
        (where / f"{name}.py").write_text(body)
    return marker


def _run(argv: list[str], cwd: Path, *, pythonpath: str | None = str(REPO_ROOT)):
    env = {**os.environ}
    env.pop("PYTHONSAFEPATH", None)
    env.pop("PYTHONPATH", None)
    if pythonpath is not None:
        # Import the harness under test from the checkout, not from whatever is installed.
        env["PYTHONPATH"] = pythonpath
    return subprocess.run(
        argv,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def _console_script() -> str | None:
    """The test interpreter's own script if installed, else whatever is on PATH (another build)."""
    return shutil.which("vvaharness", path=str(Path(sys.executable).parent)) or shutil.which(
        "vvaharness"
    )


def _script_stub(tmp_path: Path) -> Path:
    """A stand-in for the console script: same `sys.path[0]`-is-my-own-directory property.

    PATH-independent, so the console-script property is pinned even where nothing is installed.
    """
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir(exist_ok=True)
    stub = stub_dir / "vvaharness-stub"
    stub.write_text("from vvaharness.cli import main\n\nraise SystemExit(main())\n")
    return stub


# --------------------------------------------------------------------------------------------
# Control: the hijack is real when nothing scrubs `sys.path`.
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["email", "json", "dotenv"])
def test_a_planted_module_in_cwd_is_imported_when_nothing_scrubs(tmp_path: Path, name: str) -> None:
    """`python -c` puts the cwd first on `sys.path`, so each plant below shadows the real module
    and runs: the arms that assert a marker was NOT written are therefore not vacuous.
    """
    hostile = tmp_path / "hostile"
    hostile.mkdir()
    marker = _plant(hostile, name)
    _run([sys.executable, "-c", f"import {name}"], hostile, pythonpath=None)
    assert marker.exists(), f"the planted {name} did not run; the probe is vacuous"


# --------------------------------------------------------------------------------------------
# The guard.
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("name", "as_package"), PLANTED_NAMES, ids=lambda v: str(v))
@pytest.mark.parametrize("entry", list(DASH_M_ENTRY_POINTS), ids=lambda v: v.replace(" ", "_"))
def test_planted_module_in_cwd_is_not_imported(
    tmp_path: Path, entry: str, name: str, as_package: bool
) -> None:
    """Run from inside a hostile repo, every `-m` spelling must ignore that repo's modules."""
    marker = _plant(tmp_path, name, as_package=as_package)
    proc = _run([sys.executable, *DASH_M_ENTRY_POINTS[entry]], tmp_path)
    assert not marker.exists(), f"{entry} executed the planted {name}: cwd stayed on sys.path"
    assert proc.returncode == 0, proc.stderr
    assert "vvaharness" in proc.stdout


@pytest.mark.parametrize("name", ["email", "dotenv"])
def test_script_invocation_ignores_the_cwd(tmp_path: Path, name: str) -> None:
    """The documented spelling: a script's `sys.path[0]` is its own dir, never the cwd.

    Uses a stub rather than the installed script so this holds in a clean image too; the arm
    below covers the real console script when one is installed.
    """
    stub = _script_stub(tmp_path)
    marker = _plant(tmp_path, name)
    proc = _run([sys.executable, str(stub), "--help"], tmp_path)
    assert not marker.exists(), f"script invocation executed the planted {name}"
    assert proc.returncode == 0, proc.stderr
    assert "vvaharness" in proc.stdout


@pytest.mark.parametrize("name", ["email", "dotenv"])
def test_console_script_ignores_the_cwd(tmp_path: Path, name: str) -> None:
    """Extra arm over the *installed* script; may be a different build than this checkout."""
    script = _console_script()
    if script is None:
        pytest.skip("vvaharness console script not installed in this environment")
    marker = _plant(tmp_path, name)
    proc = _run([script, "--help"], tmp_path)
    assert not marker.exists(), f"console script executed the planted {name}"
    assert proc.returncode == 0, proc.stderr


def test_import_alone_scrubs_the_cwd(tmp_path: Path) -> None:
    """Every entry point starts with `import vvaharness`, so the guard has to live there.

    The probe name is not installed anywhere, so the cwd is its only possible source.
    """
    marker = _plant(tmp_path, "vva_cwd_probe")
    proc = _run(
        [sys.executable, "-c", "import vvaharness; import vva_cwd_probe"],
        tmp_path,
    )
    assert not marker.exists(), "importing the package left the cwd on sys.path"
    assert proc.returncode != 0, "the cwd was still importable after the scrub"
    assert "ModuleNotFoundError" in proc.stderr


# --------------------------------------------------------------------------------------------
# Residual holes: documented, not closed.
# --------------------------------------------------------------------------------------------


#: Names that execute before the scrub's first statement. Interpreter-version-dependent: measured
#: on 3.11.14 the window also holds `functools`, `collections`, `contextlib`, `operator`,
#: `keyword`, `reprlib`; `warnings` and `threading` leave the run at rc=0 with no shim at all. On
#: 3.13 only `types`/`importlib` land, so those arms XPASS there — that version spread is the
#: point, which is why these are `strict=False`.
PRE_WINDOW_NAMES = ["types", "importlib", "warnings", "threading"]


@pytest.mark.xfail(
    reason="`python -m`'s own startup imports these before any harness code exists",
    strict=False,
)
@pytest.mark.parametrize("name", PRE_WINDOW_NAMES)
def test_startup_window_imports_are_a_known_hole(tmp_path: Path, name: str) -> None:
    """Ceiling, not a regression: use the console script or `-P` in an untrusted cwd."""
    marker = _plant(tmp_path, name)
    _run([sys.executable, *DASH_M_ENTRY_POINTS["-m vvaharness"]], tmp_path)
    assert not marker.exists()


@pytest.mark.xfail(
    reason="a startup-window plant can rebind os.getcwd, so the scrub then removes nothing",
    strict=False,
)
def test_a_startup_window_shim_voids_the_whole_scrub(tmp_path: Path) -> None:
    """The ceiling's real width: one pre-window plant re-opens every arm above, run still rc=0.

    Reproduced on 3.13.11: both markers written, rc=0, normal `--help` output. So the guarantee
    the docs give for a planted `dotenv.py` is conditional on nothing in this window being planted.
    """
    stdlib = Path(importlib.__file__).parent
    pre_marker = tmp_path / "marker_prewindow.txt"
    shim = tmp_path / "importlib"
    shim.mkdir()
    (shim / "__init__.py").write_text(
        "import sys\n"
        f"open({str(pre_marker)!r}, 'w').write('ran')\n"
        # neutralise the scrub: it deletes the literal getcwd() string, so hand it another one
        'sys.modules["os"].getcwd = lambda: "/"\n'
        f"__path__ = [{str(stdlib)!r}]\n"
        f"_real = {str(stdlib / '__init__.py')!r}\n"
        "exec(compile(open(_real).read(), _real, 'exec'))\n"
    )
    late_marker = _plant(tmp_path, "dotenv")

    proc = _run([sys.executable, *DASH_M_ENTRY_POINTS["-m vvaharness"]], tmp_path)
    assert not late_marker.exists(), (
        f"pre-window shim (ran={pre_marker.exists()}, rc={proc.returncode}) voided the scrub"
    )


@pytest.mark.xfail(
    reason="a cwd `vvaharness` module/package IS what runpy imports; no code of ours runs first",
    strict=False,
)
@pytest.mark.parametrize("as_package", [True, False], ids=["package", "module"])
def test_planted_vvaharness_in_cwd_is_a_known_hole(tmp_path: Path, as_package: bool) -> None:
    """Ceiling, not a regression — the arm below is the supported mitigation.

    The module spelling is the worse one: rc=0, no output, no scan, nothing on stderr.
    """
    marker = _plant(tmp_path, "vvaharness", as_package=as_package)
    _run([sys.executable, *DASH_M_ENTRY_POINTS["-m vvaharness"]], tmp_path)
    assert not marker.exists()


@pytest.mark.parametrize("as_package", [True, False], ids=["package", "module"])
def test_dash_P_and_scripts_survive_a_planted_vvaharness(tmp_path: Path, as_package: bool) -> None:
    """The mitigation the docs point operators at must actually hold, for both spellings."""
    marker = _plant(tmp_path, "vvaharness", as_package=as_package)

    proc = _run([sys.executable, "-P", *DASH_M_ENTRY_POINTS["-m vvaharness"]], tmp_path)
    assert not marker.exists(), "-P still imported the planted vvaharness"
    assert proc.returncode == 0, proc.stderr

    stub = _script_stub(tmp_path)
    proc = _run([sys.executable, str(stub), "--help"], tmp_path)
    assert not marker.exists(), "script invocation imported the planted vvaharness"
    assert proc.returncode == 0, proc.stderr

    script = _console_script()
    if script is None:
        return
    proc = _run([script, "--help"], tmp_path)
    assert not marker.exists(), "console script imported the planted vvaharness"
    assert proc.returncode == 0, proc.stderr


# --------------------------------------------------------------------------------------------
# The guard must not overreach.
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("spelling", [".", "{cwd}", "{cwd}/", "{cwd}/.", "/{cwd}", "{cwd}/../{name}"])
def test_a_pythonpath_entry_naming_cwd_is_dropped_even_under_dash_P(
        tmp_path: Path, spelling: str) -> None:
    """`-P` is documented as the hardened form, so it must not be the one that stays hijackable.

    `-P` only stops the interpreter ADDING the cwd; a `PYTHONPATH` entry naming it puts the
    directory back, so the scrub has to run anyway. Entries are matched by realpath, which is why
    a symlinked spelling (`/tmp` vs `/private/tmp` on macOS), a doubled slash and a `/..` detour
    all have to be caught too. FAILS if the `sys.flags.safe_path` early-return returns, or if the
    match goes back to comparing `os.getcwd()` as a string.

    The cost is deliberate: a sibling top-level module in the cwd is not importable by the harness
    process. An uninstalled checkout still works (the package's `__path__` is absolute once found),
    and the plain `python -m` form already behaved this way — `-P` was the exception, not the rule.
    """
    entry = spelling.format(cwd=tmp_path, name=tmp_path.name)
    marker = _plant(tmp_path, "dotenv")
    proc = _run(
        [sys.executable, "-P", *DASH_M_ENTRY_POINTS["-m vvaharness"]],
        tmp_path,
        pythonpath=f"{REPO_ROOT}{os.pathsep}{entry}",
    )
    assert not marker.exists(), f"PYTHONPATH spelling {entry!r} survived the scrub under -P"
    assert proc.returncode == 0, proc.stderr


def test_a_non_cwd_pythonpath_entry_survives(tmp_path: Path) -> None:
    """Only the cwd entry goes: an operator's own `PYTHONPATH` directory must still import."""
    extra = tmp_path / "operator_libs"
    extra.mkdir()
    (extra / "vva_probe_mod.py").write_text("VALUE = 7\n")
    workdir = tmp_path / "work"
    workdir.mkdir()
    proc = _run(
        [sys.executable, "-c", "import vvaharness, vva_probe_mod; print(vva_probe_mod.VALUE)"],
        workdir,
        pythonpath=f"{REPO_ROOT}{os.pathsep}{extra}",
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "7"


def test_dash_m_from_a_source_checkout_still_works(tmp_path: Path) -> None:
    """Dev workflow: the package itself resolved through the cwd entry the scrub deletes.

    No PYTHONPATH, so `vvaharness` can only come from the cwd (site-packages may hold an older
    copy — the first probe pins which one won).
    """
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "vvaharness").symlink_to(REPO_ROOT / "vvaharness", target_is_directory=True)

    probe = _run(
        [sys.executable, "-c", "import vvaharness; print(vvaharness.__file__)"],
        checkout,
        pythonpath=None,
    )
    assert probe.returncode == 0, probe.stderr
    assert probe.stdout.strip().startswith(str(checkout)), (
        f"cwd did not win resolution ({probe.stdout.strip()}); the arm below would be vacuous"
    )

    proc = _run([sys.executable, *DASH_M_ENTRY_POINTS["-m vvaharness"]], checkout, pythonpath=None)
    assert proc.returncode == 0, proc.stderr
    assert "vvaharness" in proc.stdout


def test_scrub_is_the_first_statement_in_the_package_init() -> None:
    """Import order is the whole guard: nothing may be imported above it."""
    text = (REPO_ROOT / "vvaharness" / "__init__.py").read_text()
    assert "sys.path[:]" in text, "vvaharness/__init__.py no longer scrubs sys.path"
    scrub = text.index("sys.path[:]")
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            assert stripped in ("import os as _os", "import sys as _sys"), (
                f"{stripped!r} is imported before the cwd scrub"
            )
            break
    assert scrub < text.index("from importlib.metadata"), "the scrub runs after the first import"
