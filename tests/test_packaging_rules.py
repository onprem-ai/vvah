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

"""Packaging guard: only the generic rule corpus ships.

The distribution must never ship an org-specific ``*.kb.yaml`` corpus.
These tests assert on the packaging *allowlist* rather than the working tree so
they are deterministic regardless of any untracked local corpora a developer may
have sitting in ``vvaharness/rules/``.
"""
from __future__ import annotations

import importlib.metadata
import posixpath
import re
import subprocess
import sys
import tomllib
from fnmatch import fnmatch
from pathlib import Path
from typing import NamedTuple

import pytest

from vvaharness.util import environment

_REPO_ROOT = Path(__file__).resolve().parents[1]
_PYPROJECT = _REPO_ROOT / "pyproject.toml"
#: Already-dead package-data globs, tolerated so a NEW one still fails. Empty on purpose: a dead
#: glob belongs deleted from pyproject.toml, not listed here.
_KNOWN_DEAD_PACKAGE_DATA: frozenset[str] = frozenset()
_DOCKERFILE = _REPO_ROOT / "docker" / "sandbox" / "Dockerfile"
_CONSTRAINTS = _REPO_ROOT / "docker" / "sandbox" / "constraints.txt"


def _pyproject_dependencies() -> dict[str, str]:
    data = tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))
    deps: dict[str, str] = {}
    for d in data["project"]["dependencies"]:
        name = re.match(r"^([A-Za-z0-9_.\-]+)", d).group(1)
        deps[name.lower()] = d
    return deps


def _constraints_pins() -> dict[str, str]:
    pins: dict[str, str] = {}
    for line in _CONSTRAINTS.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or "==" not in line:
            continue
        name, _, version = line.partition("==")
        pins[name.strip().lower()] = version.strip()
    return pins

def _package_data_rules() -> list[str]:
    """Only the shared ``rules/`` dumping ground -- the no-glob guard below is scoped to it."""
    data = tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))
    entries = data["tool"]["setuptools"]["package-data"]["vvaharness"]
    return [e for e in entries if e.startswith("rules/")]


def _security_ruleset_package_data() -> list[str]:
    data = tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))
    entries = data["tool"]["setuptools"]["package-data"]["vvaharness"]
    return [e for e in entries if e.startswith("codegraph/security/rules/")]


def test_security_ruleset_is_packaged_as_one_glob():
    """codegraph/security/rules/ is dedicated to ruleset.py alone, unlike rules/ below --
    nothing else ever shares it, so one glob can't smuggle in an unrelated overlay."""
    entries = _security_ruleset_package_data()
    assert "codegraph/security/rules/**/*.yaml" in entries
    assert "codegraph/security/rules/README.md" in entries
def _data_file_entries() -> list[str]:
    """Every source path under ``[tool.setuptools.data-files]``, any destination."""
    data = tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))
    groups = data["tool"]["setuptools"]["data-files"].values()
    return [entry for entries in groups for entry in entries]


def _license_file_patterns() -> list[str]:
    """``[project] license-files`` globs, relative to the repo root."""
    data = tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))
    return data["project"]["license-files"]


def _norm(token: str) -> str:
    """One comparable spelling per path token: ``"./inputs/"`` and ``inputs/`` -> ``inputs``."""
    return posixpath.normpath(token.strip("\"'"))


def _abs_dir(base: str, arg: str) -> str:
    """*arg* resolved against cwd *base*. POSIX normpath keeps a leading ``//`` verbatim;
    Docker does not, and ``//workspace`` is the repo mount just as much as ``/workspace``."""
    return re.sub(r"^//+", "/", posixpath.normpath(posixpath.join(base, arg)))


#: Any whitespace separates a Dockerfile instruction from its arguments, not just a space.
_COPY_RE = re.compile(r"^\s*(?:COPY|ADD)\s+(.*)$", re.IGNORECASE)
#: Whole argument list, not one bare token: WORKDIR quotes, continues and normalizes like COPY.
_WORKDIR_RE = re.compile(r"^\s*WORKDIR\s+(.*)$", re.IGNORECASE)
_RUN_RE = re.compile(r"^\s*RUN\s+(.*)$", re.IGNORECASE)
_ENV_RE = re.compile(r"^\s*ENV\s+(.*)$", re.IGNORECASE)
#: Each FROM starts a new stage: an empty filesystem, and the WORKDIR of whatever it builds on.
_FROM_RE = re.compile(r"^\s*FROM\s+(.*)$", re.IGNORECASE)


def _continued(lines: list[str], start: int, body: str) -> str:
    """Fold ``\\``-continuation lines into one logical instruction body.

    A comment line inside a continuation is legal Docker and the daemon drops it, so folding
    it in as an argument would make every guard below report a destination nobody wrote.
    """
    j = start
    while body.rstrip().endswith("\\"):
        j += 1
        assert j < len(lines), (
            f"docker/sandbox/Dockerfile:{start + 1} ends in a line continuation with no "
            f"following line; the guards below cannot read the instruction"
        )
        if lines[j].lstrip().startswith("#"):
            continue
        body = body.rstrip().removesuffix("\\") + " " + lines[j]
    return body


class _Copy(NamedTuple):
    """One parsed COPY/ADD: its line, sources, destination, and its ``--from=`` stage if any."""

    lineno: int
    sources: tuple[str, ...]
    dest: str
    from_stage: str | None

    @property
    def from_context(self) -> bool:
        """Whether this COPY reads the build context at all. ``--from=`` reads another stage
        or an external image instead, so it cannot satisfy a build-context requirement."""
        return self.from_stage is None


def _dockerfile_copies(text: str) -> list[_Copy]:
    """Every COPY/ADD, parsed. Instruction names are case-insensitive, may be indented and
    may be separated from their arguments by any whitespace; ADD copies local paths too, and
    the JSON-array form is the same instruction -- all must parse or the guards below fail
    open on a legal Dockerfile. ``--chown=``/``--link`` are cosmetic here, but ``--from=``
    changes the source ROOT and is therefore kept, not dropped with them."""
    lines = text.splitlines()
    copies: list[_Copy] = []
    for i, line in enumerate(lines):
        match = _COPY_RE.match(line)
        if not match:
            continue
        body = _continued(lines, i, match.group(1))
        for ch in "[],":
            body = body.replace(ch, " ")
        flags = [w for w in body.split() if w.startswith("--")]
        words = [_norm(w) for w in body.split() if not w.startswith("--")]
        assert len(words) >= 2, (
            f"docker/sandbox/Dockerfile:{i + 1} has no destination argument: {line!r}"
        )
        stage = next((f.partition("=")[2].strip("\"'") for f in flags
                      if f.lower().startswith("--from=")), None)
        copies.append(_Copy(i + 1, tuple(words[:-1]), words[-1], stage or None))
    return copies


def _stage_at(text: str, lineno: int) -> int:
    """How many build stages have started at *lineno* (1-indexed); 0 before the first FROM."""
    return sum(1 for i, line in enumerate(text.splitlines(), start=1)
               if i <= lineno and _FROM_RE.match(line))


def _from_parts(body: str) -> tuple[str, str | None]:
    """A ``FROM <base> [AS <alias>]`` body's ``(base, own alias)``: ``--platform=`` and friends
    dropped, quotes stripped, both lowercased -- Docker folds stage-name case, so a later
    reference to an alias has to match it case-insensitively."""
    words = [w.strip("\"'").lower() for w in body.split() if not w.startswith("--")]
    alias = next((words[i + 1] for i, w in enumerate(words[:-1]) if w == "as"), None)
    return (words[0] if words else ""), alias


def _stage_ancestry(text: str, stage: int) -> set[int]:
    """*stage* plus every earlier stage it transitively derives from via ``FROM <alias>``.

    A ``FROM <earlier-stage>`` inherits that stage's whole filesystem, so a COPY there IS in
    place for a later install -- treating only the install's own stage as populated refuses a
    legal builder-pattern file, and names the wrong defect while doing it.
    """
    lines = text.splitlines()
    # One (base, alias) per stage, in file order: index + 1 is what _stage_at counts.
    froms = [_from_parts(_continued(lines, i - 1, m.group(1)))
             for i, line in enumerate(lines, start=1) if (m := _FROM_RE.match(line))]
    seen: set[int] = set()
    todo = [stage]
    while todo:
        current = todo.pop()
        if current in seen or not 1 <= current <= len(froms):
            continue
        seen.add(current)
        base = froms[current - 1][0]
        todo += [n for n, (_, alias) in enumerate(froms, start=1)
                 if alias == base and n < current]
    return seen


def _workdir_at(text: str, lineno: int) -> str:
    """The WORKDIR in force just before *lineno* (1-indexed); ``/`` before the first one.

    A FROM on an external image resets it to that image's cwd, taken as ``/``: a later stage
    does not inherit the previous stage's cwd, so tracking it linearly would read a multi-stage
    file as one stage and accept a COPY the install step cannot see. But ``FROM <earlier-stage>``
    DOES inherit that stage's WORKDIR, so resetting there instead would report ``/`` for a legal
    final stage and silently stop the destination and /workspace guards constraining anything.

    By NAME only: ``--from=0`` takes a stage index but ``FROM 0`` does not -- it pulls an image
    literally named ``0``, an external image, so a numeric FROM is a reset like any other.
    """
    lines = text.splitlines()
    workdir = "/"
    ended: list[str] = []            # each finished stage's last WORKDIR, in file order
    aliases: list[str | None] = []   # that stage's AS alias, same indexing
    alias = None
    in_stage = False
    for i, line in enumerate(lines, start=1):
        if i >= lineno:
            break
        from_match = _FROM_RE.match(line)
        if from_match:
            if in_stage:
                ended.append(workdir)
                aliases.append(alias)
            base, alias = _from_parts(_continued(lines, i - 1, from_match.group(1)))
            named = [j for j, a in enumerate(aliases) if a == base]
            workdir = ended[named[-1]] if named else "/"
            in_stage = True
            continue
        match = _WORKDIR_RE.match(line)
        if match:
            args = _continued(lines, i - 1, match.group(1)).split()
            assert args, f"docker/sandbox/Dockerfile:{i} has no WORKDIR argument: {line!r}"
            workdir = _abs_dir(workdir, _norm(args[0]))
            # An ARG/ENV reference is legal but unresolved here: comparing the literal would
            # silently pass a WORKDIR that expands to the repo mount.
            assert "$" not in workdir, (
                f"docker/sandbox/Dockerfile:{i} sets WORKDIR {args[0]!r}: these guards cannot "
                f"resolve a build-arg or env reference, so teach them the expansion or spell "
                f"the path literally -- a `${{VAR}}` WORKDIR could be /workspace itself"
            )
    return workdir


def _env_values(text: str, name: str) -> list[str]:
    """Every value assigned to ENV *name*, in file order. Parsed like WORKDIR is --
    case-insensitive, indentation-tolerant, continuation-folded -- because a later
    assignment wins and an anchored one-spelling search would miss it."""
    lines = text.splitlines()
    values: list[str] = []
    for i, line in enumerate(lines):
        match = _ENV_RE.match(line)
        if not match:
            continue
        body = _continued(lines, i, match.group(1))
        values += re.findall(rf"\b{re.escape(name)}=(\S+)", body)
    return values


#: pip flags whose VALUE is a path, so the word after one is not an install target.
_PIP_PATH_FLAGS = frozenset({
    "-c", "--constraint", "-r", "--requirement", "-f", "--find-links", "-t", "--target",
    "-b", "--build", "--src", "--prefix", "--root", "--cache-dir", "-i", "--index-url",
    "--extra-index-url", "--log", "--no-binary", "--only-binary", "--config-settings",
})


def _install_targets(body: str) -> set[str]:
    """The positional arguments a ``pip install`` body names, one comparable spelling each.

    ``.``, ``./``, ``"."``, ``.[sandbox]`` and ``-e .`` all install the project from the step's
    cwd, so a guard that pattern-matches a bare ``.`` misses four spellings of the same install.
    The value of a path-taking flag is skipped: ``-c constraints.txt`` names a file to read, and
    ``--find-links .`` a place to look, neither of which builds this project.
    """
    words = body.split()
    targets = set()
    for i, word in enumerate(words):
        if word.startswith("-") or (i and words[i - 1] in _PIP_PATH_FLAGS):
            continue
        targets.add(word.strip("\"'").split("[", 1)[0].rstrip("/"))
    return targets


def _install_linenos(text: str) -> list[int]:
    """Lines of EVERY ``RUN`` that pip-installs the project -- each one a step whose own cwd
    every data-files source is resolved against.

    All of them, never just the first: `docker build` runs them all, so a builder-pattern file
    whose earlier stage installs from a complete context would otherwise leave the real
    final-stage install -- the one that fails the build -- unchecked.
    """
    lines = text.splitlines()
    found: list[int] = []
    for i, line in enumerate(lines, start=1):
        match = _RUN_RE.match(line)
        if not match:
            continue
        body = _continued(lines, i - 1, match.group(1))
        if "pip install" in body and "." in _install_targets(body):
            found.append(i)
    if not found:
        raise AssertionError(
            "docker/sandbox/Dockerfile has no `RUN pip install .` step: the guards below "
            "cannot tell which build step reads the data files"
        )
    return found


#: ``-c``/``-r`` and its value. The leading-boundary lookbehind keeps `--no-cache-dir` and
#: friends from reading as a `-c`.
_REQ_FILE_RE = re.compile(r"(?<!\S)(?:-c|--constraint|-r|--requirement)[=\s]+(\S+)")


def _install_requirement_files(text: str, install: int) -> list[str]:
    """Every ``-c``/``-r`` file the pip install at *install* reads, as that line spells it.

    pip resolves them against the step's cwd and hard-errors on an absent one ("Could not open
    requirements file"), so each is as required in the build context as any data file -- and the
    Dockerfile is the only place one is declared, so nothing else here can derive it.
    """
    lines = text.splitlines()
    match = _RUN_RE.match(lines[install - 1])
    assert match, f"docker/sandbox/Dockerfile:{install} is not a RUN instruction"
    body = _continued(lines, install - 1, match.group(1))
    return [_norm(f) for f in _REQ_FILE_RE.findall(body)]


def _package_roots() -> list[str]:
    """The package directories ``[tool.setuptools.packages.find]`` discovers, repo-relative.

    Derived, never hardcoded: an ``include`` glob that finds nothing is not an error, it is
    a wheel with no modules in it.
    """
    data = tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))
    find = data["tool"]["setuptools"]["packages"]["find"]
    # An include is validated against EVERY `where` source dir, not just the repo root, so a
    # package under a second source dir is recognised as a real package. Every
    # one is a hard build-context requirement: the image runs `pip install .` on its own build
    # context, and setuptools does not error on an absent `where` dir -- it builds a wheel
    # without that package, and the image then fails at its first import.
    where = find.get("where", ["."])
    roots = []
    for pattern in find["include"]:
        pkg = pattern.split("*")[0].split(".")[0].rstrip("/")
        hit = next((w for w in where
                    if pkg and (_REPO_ROOT / w / pkg / "__init__.py").is_file()), None)
        assert hit is not None, (
            f"[tool.setuptools.packages.find] include pattern {pattern!r} names no package "
            f"directory under any `where` entry ({where}); setuptools would build a wheel "
            f"with no code"
        )
        roots.append(_norm(posixpath.join(hit, pkg)))
    assert roots, "[tool.setuptools.packages.find] include is empty: nothing would be packaged"
    return roots


def _required_context_paths() -> list[str]:
    """Repo-relative paths the image's pip install reads by their declared path: every
    data-files entry, every license file, the readme, and the package tree itself."""
    data = tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))
    licenses = [p.relative_to(_REPO_ROOT).as_posix()
                for pattern in _license_file_patterns()
                for p in sorted(_REPO_ROOT.glob(pattern))]
    readme = data["project"]["readme"]
    readme = readme if isinstance(readme, str) else readme["file"]
    return [_norm(e) for e in
            [*_data_file_entries(), *licenses, readme, *_package_roots()]]


def _copy_ships(source: str, entry: str) -> bool:
    """Does one normalized COPY source argument put ``entry`` in the build context?

    A catch-all (``COPY . ./``) ships everything, so it satisfies every entry here; it is
    ``_check_no_undeclared_data_file`` that refuses it, for baking an operator's real inputs
    into a layer. Answering "no" here instead would report the wrong defect.
    """
    return (source in (".", entry) or fnmatch(entry, source)
            or entry.startswith(source + "/"))


def _copy_lands_at(source: str, dest: str, entry: str, workdir: str = "/") -> str:
    """The absolute container path ``COPY <source> <dest>`` puts ``entry`` at.

    Absolute, not WORKDIR-relative: ``./inputs/`` and ``/opt/vvaharness/inputs/`` under
    ``WORKDIR /opt/vvaharness`` are the same destination, and refusing the second would
    refuse a legal Dockerfile. A file or glob source keeps only the basename; a directory
    source has its CONTENTS copied into *dest*, so the directory itself maps to *dest*.
    """
    if "*" in source:
        tail = posixpath.basename(entry)
    elif source == entry:
        tail = "." if (_REPO_ROOT / entry).is_dir() else posixpath.basename(entry)
    else:
        tail = posixpath.relpath(entry, source)
    return _abs_dir(workdir, posixpath.join(dest, tail))


def _placements(text: str, entry: str) -> list[tuple[_Copy, str]]:
    """Every ``(COPY, absolute container path)`` at which a build-context COPY puts *entry*."""
    return [(c, _copy_lands_at(src, c.dest, entry, _workdir_at(text, c.lineno)))
            for c in _dockerfile_copies(text) if c.from_context
            for src in c.sources if _copy_ships(src, entry)]


def _landings(text: str, copy_: _Copy) -> list[tuple[str, str]]:
    """``(source, absolute container path)`` for each of this COPY's own source arguments --
    the inverse of ``_placements``, for a requirement the Dockerfile names by container path."""
    workdir = _workdir_at(text, copy_.lineno)
    return [(src, _copy_lands_at(src, copy_.dest, src, workdir)) for src in copy_.sources]


def _delivers(source: str, landed: str, want: str) -> bool:
    """Whether a COPY source landing at *landed* puts a build-context file at exactly *want*.

    A glob lands as a glob and a directory as itself, so both are matched against *want* rather
    than compared to it; for a directory the repo is consulted, because `docker build` only
    finds the file if that directory really carries it.
    """
    if landed == want or fnmatch(want, landed):
        return True
    root = landed.rstrip("/")
    return (want.startswith(root + "/")
            and (_REPO_ROOT / source / posixpath.relpath(want, root)).is_file())


def _deliveries(text: str, want: str) -> list[_Copy]:
    """Every build-context COPY that puts a file at container path *want*."""
    return [c for c in _dockerfile_copies(text) if c.from_context
            for src, landed in _landings(text, c) if _delivers(src, landed, want)]


def _shipped_rules_data_files() -> list[str]:
    """Basenames of everything installed to share/vvaharness/rules — the dir
    remediation_agent.rule_paths.locate_rule falls back to on a non-editable install."""
    data = tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))
    entries = data["tool"]["setuptools"]["data-files"]["share/vvaharness/rules"]
    return [Path(e).name for e in entries]


def test_no_broad_rules_glob():
    """A broad ``rules/*.yaml`` glob would package any dropped-in corpus; forbid it."""
    rules = _package_data_rules()
    assert "rules/*.yaml" not in rules, (
        "Broad rules/*.yaml glob would package any dropped-in *.kb.yaml corpus. "
        "Use an explicit allowlist."
    )
    yaml_globs = [e for e in rules if e.endswith("*.yaml") or e.endswith("*.yml")]
    assert not yaml_globs, f"No wildcard yaml packaging allowed under rules/: {yaml_globs}"


def test_only_public_corpora_are_packaged():
    """No hand-written per-CWE corpus may be packaged under the shared rules/ directory --
    CweGuidance's guidance is MITRE data (vendored CSVs), never a hand-rolled *.kb.yaml."""
    packaged_yaml = {e for e in _package_data_rules() if e.endswith((".yaml", ".yml"))}
    assert not packaged_yaml, f"Unexpected rule corpora in packaging allowlist: {sorted(packaged_yaml)}"


def test_custom_kb_corpus_is_not_in_the_rules_tree():
    """No ``custom.kb.yaml`` corpus may sit in the rules tree; only the generic corpus ships."""
    assert not (_REPO_ROOT / "vvaharness" / "rules" / "custom.kb.yaml").exists(), (
        "vvaharness/rules/custom.kb.yaml must not exist in the repository; "
        "only the generic corpus ships."
    )


def test_every_locate_rule_consumed_file_is_a_shipped_data_file():
    """Every filename ``rule_paths.locate_rule`` is asked to resolve must ship in
    ``share/vvaharness/rules`` — otherwise a non-editable install only finds it
    via the source checkout, which does not exist post-install.
    """
    from vvaharness.remediation_agent.rule_paths import RULE_FILES
    from vvaharness.validation.constants.artifacts import VALIDATOR_HINTS_FILENAME

    consumed = set(RULE_FILES) | {VALIDATOR_HINTS_FILENAME}
    shipped = set(_shipped_rules_data_files())
    missing = consumed - shipped
    assert not missing, (
        f"locate_rule-consumed file(s) {sorted(missing)} missing from pyproject.toml's "
        f"[tool.setuptools.data-files] 'share/vvaharness/rules' entry"
    )


def test_site_overlay_not_tracked():
    """A site-specific rule overlay must not be added to the tree."""
    assert not (_REPO_ROOT / "vvaharness" / "rules" / "custom.kb.yaml").exists(), (
        "vvaharness/rules/custom.kb.yaml is a site-specific rule overlay and must not be "
        "committed to the repository."
    )


def _git(*args: str) -> int:
    """Exit status of a git command run against the repo root."""
    return subprocess.run(["git", "-C", str(_REPO_ROOT), *args],
                          capture_output=True, text=True, check=False).returncode


def test_uv_lock_is_not_tracked():
    """uv.lock pins a resolved local-index URL per package, so `git add -A` must never land it."""
    if not (_REPO_ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    assert _git("ls-files", "--error-unmatch", "uv.lock") != 0, (
        "uv.lock is tracked again; it pins local package-index URLs that break every "
        "other clone. Keep it ignored (.gitignore) and delete it from the index."
    )
    assert _git("check-ignore", "-q", "uv.lock") == 0, (
        "uv.lock is no longer covered by .gitignore, so the next `git add -A` after a "
        "`uv sync` will commit it."
    )


def _dependency(name: str) -> str:
    data = tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))
    dep = next((d for d in data["project"]["dependencies"]
                if re.match(rf"{re.escape(name)}\s*[\[<>=!~;]", d)), None)
    assert dep is not None, f"{name} is no longer a declared dependency"
    return dep


def test_anthropic_version_check_bars_the_declared_ceiling(monkeypatch):
    """``anthropic_version_check()`` must bar whatever major the pin's ceiling
    currently excludes, and allow the floor it declares.

    This used to assert that 1.x specifically was always barred: 1.0 removed
    ``temperature``/``top_p``/``top_k`` from the Messages methods' typed kwargs,
    so a ``via:sdk`` role configured with one raised ``TypeError`` before any
    request was sent. ``backends/llm/sdk.py`` now routes ``temperature`` through
    ``extra_body`` (the HTTP API still honours it there), which is what let the
    pin advance past 1.0 safely — so the check's job is to keep enforcing
    whatever ceiling is CURRENTLY declared, not to assume 1.0 is forever
    forbidden. Drive it generically off the declaration instead of a literal.

    Asserted through ``environment.anthropic_version_check()`` fed the REAL
    declaration from pyproject.toml, not by pattern-matching the string. A
    regex-on-the-string guard passes for pin shapes the check cannot actually
    evaluate (``<=``, ``~=``, an extra), which would leave the row reporting
    green on exactly the environment it exists to catch. Driving the check
    means the guard fails whenever the declaration and the comparison disagree.

    pyproject.toml rather than installed metadata so it holds in a source-tree
    run, where vvaharness has no .dist-info at all.
    """
    declared = _dependency("anthropic")
    real_version = importlib.metadata.version

    def fake(installed):
        monkeypatch.setattr(
            importlib.metadata, "version",
            lambda n: installed if n == "anthropic" else real_version(n))
        monkeypatch.setattr(importlib.metadata, "requires", lambda n: [declared])
        return environment.anthropic_version_check()

    # The ceiling itself is excluded (the range is a half-open `<`, never `<=`).
    ceiling = re.search(r"<\s*(\d[^,\s]*)", declared)
    assert ceiling, f"anthropic declaration has no ceiling to check: {declared!r}"
    blocked = fake(ceiling.group(1))
    assert blocked.status == environment.FAIL and blocked.required, (
        f"anthropic pin no longer bars its own declared ceiling: {declared!r} "
        f"-> {blocked!r}")
    # Read the floor from the declaration: a literal goes stale on the next bump.
    floor = re.search(r">=\s*(\d[^,\s]*)", declared)
    assert floor, f"anthropic declaration has no floor to check: {declared!r}"
    allowed = fake(floor.group(1))
    assert allowed.status == environment.OK and not allowed.required, (
        f"anthropic pin rejects the floor it declares: {declared!r} "
        f"-> {allowed!r}")


def test_sandbox_image_constraints_satisfy_pyproject_floors():
    """Every docker/sandbox/constraints.txt pin for a directly-declared dependency
    must be >= its pyproject.toml floor, or the image resolves a set the host
    install refuses, such as anthropic==0.122.0 against a declared >=0.125.0.
    """
    deps = _pyproject_dependencies()
    pins = _constraints_pins()
    assert pins, "constraints.txt has no == pins to check"
    checked = 0
    for name, pinned in pins.items():
        declared = deps.get(name)
        if declared is None:
            continue  # transitive pin (e.g. langchain-core): no pyproject floor to check
        floor_match = re.search(r">=\s*([0-9][^,;\s]*)", declared)
        assert floor_match, f"{name} has no floor in pyproject.toml: {declared!r}"
        floor = floor_match.group(1)
        assert environment._release(pinned) >= environment._release(floor), (
            f"constraints.txt pins {name}=={pinned}, below the pyproject floor "
            f"{floor} declared as {declared!r}"
        )
        checked += 1
    assert checked >= 7, f"expected >=7 floor-checked pins, only checked {checked}"


def _final_workdir(text: str) -> str:
    """The cwd the image actually starts with: the last stage's WORKDIR at end of file."""
    return _workdir_at(text, len(text.splitlines()) + 1)


def _named_image_stage(text: str, alias: str = "staged") -> str:
    """*text* with ``AS <alias>`` appended to its last FROM, so a variant can build on it.

    The last FROM starts the image's own stage; one before it is a throwaway stage (`ca`).
    """
    lines = text.splitlines()
    last = max(i for i, ln in enumerate(lines) if _FROM_RE.match(ln))
    return "\n".join([*lines[:last], f"{lines[last]} AS {alias}", *lines[last + 1:]])


def test_sandbox_dockerfile_sets_pythonsafepath():
    """PYTHONSAFEPATH=1 removes cwd from sys.path[0], so a target repo can't shadow an
    installed module even if a process's cwd is the repo mount. An image that sets no
    PYTHONSAFEPATH anywhere fails this test.

    Asserted on the LAST assignment, parsed the way WORKDIR is: a later `ENV
    PYTHONSAFEPATH=0` wins in the image, and matching the first occurrence of one
    anchored spelling leaves that green (and misses a lowercase `env` entirely).
    """
    text = _DOCKERFILE.read_text(encoding="utf-8")
    values = _env_values(text, "PYTHONSAFEPATH")
    assert values, "docker/sandbox/Dockerfile must set ENV PYTHONSAFEPATH=1"
    assert values[-1] == "1", (
        f"the effective PYTHONSAFEPATH in docker/sandbox/Dockerfile is {values[-1]!r} "
        f"(assignments, in order: {values}); the last one wins and it must be '1'"
    )
    for override in ("ENV PYTHONSAFEPATH=0", "env PYTHONSAFEPATH=0",
                     "  ENV FOO=bar \\\n    PYTHONSAFEPATH=0"):
        assert _env_values(f"{text}\n{override}\n", "PYTHONSAFEPATH")[-1] == "0", (
            f"appending {override!r} left this guard reading PYTHONSAFEPATH as "
            f"{_env_values(f'{text}{chr(10)}{override}', 'PYTHONSAFEPATH')[-1]!r}: an image "
            f"with cwd back on sys.path would pass"
        )


def test_sandbox_dockerfile_pins_the_git_keys_a_target_could_run_code_through():
    """Regression guard: with `/workspace` a safe.directory, git honoured the target's
    own `core.hooksPath` and `core.fsmonitor`, each a command run on checkout or status, and
    would use a bare layout planted at the root. Only environment-scope config outranks the
    repo's, so the image must pin all three there."""
    text = _DOCKERFILE.read_text(encoding="utf-8")
    assert _env_values(text, "GIT_CONFIG_COUNT"), "docker/sandbox/Dockerfile must set GIT_CONFIG_*"
    pinned = {
        _env_values(text, f"GIT_CONFIG_KEY_{i}")[-1]: _env_values(text, f"GIT_CONFIG_VALUE_{i}")[-1]
        for i in range(int(_env_values(text, "GIT_CONFIG_COUNT")[-1]))
    }
    assert pinned == {"core.hooksPath": "/dev/null", "core.fsmonitor": "false",
                      "safe.bareRepository": "explicit"}


def test_sandbox_dockerfile_disables_the_user_site():
    """Regression guard: HOME is a writable tmpfs, so without PYTHONNOUSERSITE a `.pth`
    planted under it ran inside every later interpreter in the same contained run."""
    values = _env_values(_DOCKERFILE.read_text(encoding="utf-8"), "PYTHONNOUSERSITE")
    assert values and values[-1] == "1", f"PYTHONNOUSERSITE assignments: {values}"


def test_sandbox_dockerfile_workdir_is_not_workspace():
    """The image's final WORKDIR must not be /workspace (REPO_TARGET in config.py,
    the repo-mount target) -- otherwise cwd is the scanned target before any bind
    mount decision even runs. A Dockerfile ending with `WORKDIR /workspace` right
    before ENTRYPOINT fails this test.

    Through `_workdir_at`, so the lowercase and indented spellings this file's own parser
    already understands cannot slip past a weaker anchored regex here.
    """
    text = _DOCKERFILE.read_text(encoding="utf-8")
    assert any(_WORKDIR_RE.match(line) for line in text.splitlines()), (
        "no WORKDIR directive found in docker/sandbox/Dockerfile"
    )
    assert _final_workdir(text) != "/workspace", (
        f"final WORKDIR is {_final_workdir(text)!r}; must not be the repo-mount "
        f"target /workspace"
    )
    for spelling in ("WORKDIR /workspace", "workdir /workspace", "  WORKDIR /workspace",
                     "WORKDIR\t/workspace", "WORKDIR /workspace/",
                     # Quoted, continued and double-slashed are the same directory to Docker.
                     'WORKDIR "/workspace"', "WORKDIR \\\n    /workspace",
                     "WORKDIR //workspace"):
        mutated = _final_workdir(f"{text}\n{spelling}\n")
        assert mutated == "/workspace", (
            f"appending {spelling!r} left the final WORKDIR reading as {mutated!r}: this "
            f"guard would pass on an image whose cwd IS the untrusted repo mount"
        )
    # An unexpanded ARG/ENV reference must fail closed: `${T}` may BE /workspace, and comparing
    # the literal would report a pass on exactly the image this guard exists to refuse.
    with pytest.raises(AssertionError, match="cannot resolve a build-arg"):
        _final_workdir(f"{text}\nARG T=/workspace\nWORKDIR ${{T}}\n")
    # A final stage built on an earlier one inherits its WORKDIR and writes none of its own.
    for spelling in ("FROM staged", "FROM STAGED", "from staged AS final",
                     "FROM --platform=linux/amd64 staged"):
        mutated = _final_workdir(f"{_named_image_stage(text)}\nWORKDIR /workspace\n{spelling}\n")
        assert mutated == "/workspace", (
            f"a final {spelling!r} inheriting an earlier stage's WORKDIR read as {mutated!r}: "
            f"this guard would pass on an image whose cwd IS the untrusted repo mount"
        )


def test_workdir_tracking_follows_a_named_base_stage():
    """``FROM <earlier-stage>`` inherits that stage's WORKDIR; only a FROM on an external
    image resets it. Resetting at every FROM reports ``/`` for a legal final stage, which
    stops both the /workspace guard and every destination comparison constraining anything.
    """
    text = _named_image_stage(_DOCKERFILE.read_text(encoding="utf-8"))
    inherited = _workdir_at(text, len(text.splitlines()) + 1)
    assert inherited != "/", "fixture precondition: the first stage must set a WORKDIR"
    for spelling in ("FROM staged", "FROM STAGED", "from staged AS final",
                     "FROM --platform=linux/amd64 staged"):
        assert _final_workdir(f"{text}\n{spelling}\n") == inherited, (
            f"{spelling!r} must carry stage `staged`'s WORKDIR {inherited!r} forward"
        )
    # An external image, an unknown name and a NUMBER are all a real reset: `--from=0` takes a
    # stage index but `FROM 0` does not -- it pulls an image named "0".
    for spelling in ("FROM ${BASE_IMAGE}", "FROM python:3.12-slim", "FROM notastage",
                     "FROM 0", "FROM 7"):
        assert _final_workdir(f"{text}\n{spelling}\n") == "/", (
            f"{spelling!r} names no earlier stage in this file, so the WORKDIR must reset"
        )
    # A later WORKDIR in the inheriting stage still wins over what it inherited.
    assert _final_workdir(f"{text}\nFROM staged\nWORKDIR /elsewhere\n") == "/elsewhere"


def test_sandbox_dockerfile_bakes_version_and_git_sha():
    """The image must expose its own version and build git-sha as a LABEL and an
    ENV var, so a stale image can be flagged without a network call. An image
    exposing neither fails this test.
    """
    text = _DOCKERFILE.read_text(encoding="utf-8")
    assert "VVAHARNESS_IMAGE_VERSION" in text
    assert "VVAHARNESS_IMAGE_GIT_SHA" in text
    assert re.search(r"^LABEL\s", text, re.MULTILINE), (
        "docker/sandbox/Dockerfile must LABEL the image version/git-sha"
    )


def test_sandbox_dockerfile_gives_pip_a_timeout_for_slow_mirrors():
    """pip's default 15-second read timeout fails a large wheel on a slow mirror, so the
    image's own stage declares PIP_TIMEOUT and PIP_RETRIES, with numeric defaults, before
    the pip install that reads them from the environment."""
    lines = _DOCKERFILE.read_text(encoding="utf-8").splitlines()
    last_from = max(i for i, ln in enumerate(lines) if _FROM_RE.match(ln))
    install = next(i for i, ln in enumerate(lines) if "pip install --index-url" in ln)
    for name in ("PIP_TIMEOUT", "PIP_RETRIES"):
        declared = [i for i, ln in enumerate(lines) if re.match(rf"ARG {name}=\d+$", ln)]
        assert declared, f"docker/sandbox/Dockerfile must declare ARG {name}=<number>"
        assert last_from < declared[-1] < install, (
            f"ARG {name} must be declared in the image's own stage, before the pip install"
        )


def _check_data_files_ship(text: str) -> None:
    """Raises naming the exact data file, Dockerfile line and destination to change.
    Takes the text, not the path, so the regression test can drive it with a variant."""
    copies = _dockerfile_copies(text)
    assert copies, "no COPY directive found in docker/sandbox/Dockerfile"
    for entry in (_norm(e) for e in _data_file_entries()):
        parent = posixpath.dirname(entry) or "."
        placed = _placements(text, entry)
        if not placed:
            lineno = next((c.lineno for c in copies if c.from_context and c.dest == parent),
                          None)
            where = (f"the COPY at docker/sandbox/Dockerfile:{lineno}" if lineno
                     else f"a new COPY of it into ./{parent}/ in docker/sandbox/Dockerfile")
            raise AssertionError(
                f"pyproject.toml declares data file {entry!r} but the sandbox image never "
                f"COPYs it from the build context: add {entry!r} to {where}, or "
                f"`docker build` fails in install_data"
            )
        # Judged against each COPY's own WORKDIR: the destination has to preserve the declared
        # relative path. Whether that WORKDIR is the install's is the order guard's business.
        if any(landed == posixpath.join(_workdir_at(text, c.lineno), entry)
               for c, landed in placed):
            continue
        copy_, landed = placed[0]
        want = posixpath.join(_workdir_at(text, copy_.lineno), entry)
        raise AssertionError(
            f"docker/sandbox/Dockerfile:{copy_.lineno} COPYs {entry!r} to {copy_.dest!r}, "
            f"landing it at {landed!r}: install_data resolves data-files relative to the "
            f"install step's WORKDIR, so it must land at {want!r} -- destination "
            f"'./{parent}/' or the absolute spelling of it"
        )


def _check_no_undeclared_data_file(text: str) -> None:
    """Raises naming the offending COPY line. Takes the text, not the path, so the
    regression test can drive it with a variant."""
    declared = {_norm(e) for e in _data_file_entries()}
    data_dirs = {posixpath.dirname(e) or "." for e in declared}
    # ``--from=`` copies are inspected too: this check is about what ends up baked into a
    # layer, and an earlier stage's over-broad COPY carries just as far.
    for lineno, sources, _, _ in _dockerfile_copies(text):
        for src in sources:
            if src in declared:
                continue
            # A glob ships whatever sits in its directory, so judge the directory.
            carrier = (posixpath.dirname(src) or ".") if "*" in src else src
            # Over-broad = the data dir itself or any ancestor of it; "." is an ancestor.
            for d in data_dirs:
                assert not (carrier in (".", d) or d.startswith(carrier + "/")), (
                    f"docker/sandbox/Dockerfile:{lineno} COPYs {src!r}, which carries all of "
                    f"{d}/ into an image layer: name each data file explicitly -- a directory, "
                    f"a glob or the whole build context also ships an operator's gitignored "
                    f"real inputs (cmdb.csv, design_controls.yaml, known_cves.json)"
                )
                assert not src.startswith(d + "/"), (
                    f"docker/sandbox/Dockerfile:{lineno} COPYs {src!r} out of data-files "
                    f"directory {d}/, but pyproject.toml does not declare it in "
                    f"[tool.setuptools.data-files]: drop it from the COPY, or declare it"
                )


def _check_sources_are_in_place_for_the_install(text: str) -> None:
    """Raises naming the file, the COPY line and the install line. Takes the text, not the
    path, so the regression test can drive it with a variant.

    Every pip-install step is checked, not just the first -- see ``_install_linenos``.
    """
    for install in _install_linenos(text):
        _check_sources_are_in_place_for_one_install(text, install)


def _check_sources_are_in_place_for_one_install(text: str, install: int) -> None:
    """One pip-install step at *install*, judged against the sources in place at ITS line.

    Stage-aware, and it has to be: a later ``FROM`` starts an empty filesystem, so a COPY in
    an earlier stage is as absent as no COPY at all -- with a lower line number and, if the
    stages share a WORKDIR spelling, an identical cwd.
    """
    install_workdir = _workdir_at(text, install)
    install_stage = _stage_at(text, install)
    ancestry = _stage_ancestry(text, install_stage)
    for entry in _required_context_paths():
        want = posixpath.join(install_workdir, entry)
        placed = _placements(text, entry)
        if any(landed == want and c.lineno < install
               and _stage_at(text, c.lineno) in ancestry for c, landed in placed):
            continue
        right_path = [c for c, landed in placed if landed == want]
        late = [c for c in right_path if c.lineno >= install]
        early_stage = [c for c in right_path if _stage_at(text, c.lineno) not in ancestry]
        elsewhere = [(c, landed) for c, landed in placed if landed != want]
        from_stage = [c for c in _dockerfile_copies(text) if not c.from_context
                      for src in c.sources if _copy_ships(src, entry)]
        if late:
            why = (f"docker/sandbox/Dockerfile:{late[0].lineno} COPYs it, but not until the "
                   f"install has already run")
        elif early_stage:
            why = (f"docker/sandbox/Dockerfile:{early_stage[0].lineno} COPYs it in build "
                   f"stage {_stage_at(text, early_stage[0].lineno)}, not the install's stage "
                   f"{install_stage} nor a stage it is built `FROM`; an unrelated later FROM "
                   f"starts from an empty filesystem")
        elif elsewhere:
            why = (f"docker/sandbox/Dockerfile:{elsewhere[0][0].lineno} COPYs it to "
                   f"{elsewhere[0][1]!r} instead")
        elif from_stage:
            why = (f"docker/sandbox/Dockerfile:{from_stage[0].lineno} COPYs it with "
                   f"--from={from_stage[0].from_stage}, which reads another stage or image, "
                   f"not the build context")
        else:
            why = "no COPY puts it there at all"
        raise AssertionError(
            f"{entry!r} must sit at {want} before the pip install at "
            f"docker/sandbox/Dockerfile:{install} -- {why}. setuptools resolves data-files, "
            f"license-files and the readme against that step's cwd and finds the package tree "
            f"under it, so a late, differently-rooted or earlier-stage COPY fails the build "
            f"exactly like a missing one"
        )
    for req in _install_requirement_files(text, install):
        want = _abs_dir(install_workdir, req)
        delivered = _deliveries(text, want)
        if any(c.lineno < install and _stage_at(text, c.lineno) in ancestry
               for c in delivered):
            continue
        why = (f"docker/sandbox/Dockerfile:{delivered[0].lineno} COPYs it, but not before that "
               f"step and in its stage" if delivered else "no COPY puts it there at all")
        raise AssertionError(
            f"the pip install at docker/sandbox/Dockerfile:{install} reads requirement file "
            f"{req!r}, so it must sit at {want} by then -- {why}. pip resolves -c/-r against "
            f"that step's cwd and hard-errors with `Could not open requirements file`, so the "
            f"`docker build` fails even though every packaging-declared path is in place"
        )


#: A build-context staging dir: a base image ships nothing under /tmp, so a COPY put it there.
_STAGED_RE = re.compile(r"(?<!\S)(/tmp/[\w.\-/]+)")


def _check_staged_context_is_in_place(text: str) -> None:
    """Every ``/tmp/`` path a RUN names must be staged there by an earlier COPY it can see.

    The CA step reads ``/tmp/ca-stage`` from the COPY above it; deleting that COPY leaves every
    destination guard here green and fails `docker build` on `find: No such file or directory`.
    A path the same RUN mkdirs is its own source, so it is skipped.
    """
    lines = text.splitlines()
    copies = _dockerfile_copies(text)
    for i, line in enumerate(lines, start=1):
        match = _RUN_RE.match(line)
        if not match:
            continue
        body = _continued(lines, i - 1, match.group(1))
        ancestry = _stage_ancestry(text, _stage_at(text, i))
        for path in sorted({posixpath.normpath(p) for p in _STAGED_RE.findall(body)}):
            if re.search(rf"mkdir[^&|;]*{re.escape(path)}", body):
                continue
            staged = [c for c in copies if c.from_context and c.lineno < i
                      and _stage_at(text, c.lineno) in ancestry
                      for _, landed in _landings(text, c)
                      if landed == path or landed.startswith(path + "/")]
            assert staged, (
                f"docker/sandbox/Dockerfile:{i} runs a command on {path}, but no COPY before it "
                f"stages anything there: the step fails the build on a missing path. If this RUN "
                f"creates {path} by some means other than `mkdir`, teach this guard that spelling"
            )


def test_staged_build_context_reaches_the_run_that_reads_it():
    """A COPY into a /tmp staging dir is required by the RUN below it, not by packaging, so no
    destination guard in this file sees its deletion -- and `docker build` fails on the RUN.
    """
    _check_staged_context_is_in_place(_DOCKERFILE.read_text(encoding="utf-8"))


def test_the_image_stage_takes_ca_files_only_from_the_sorting_stage():
    """Everything a COPY carries from the build context stays in that layer, even after a later
    RUN deletes it. `docker/sandbox/ca/` is where an operator keeps a private CA, often with its
    key beside it, so the image's own stage may hold only what the throwaway `ca` stage kept.
    """
    text = _DOCKERFILE.read_text(encoding="utf-8")
    image_stage = _stage_at(text, len(text.splitlines()))
    direct = [c.lineno for c in _dockerfile_copies(text) if c.from_context
              and _stage_at(text, c.lineno) == image_stage
              and any(posixpath.normpath(s).startswith("docker/sandbox/ca") for s in c.sources)]
    assert not direct, f"docker/sandbox/Dockerfile:{direct[0]} COPYs docker/sandbox/ca/ into the image"
    assert any(c.from_stage == "ca" and _stage_at(text, c.lineno) == image_stage
               for c in _dockerfile_copies(text)), "the image no longer takes the kept certificates"


def test_staged_context_guard_catches_a_dropped_staging_copy():
    """Dropping the CA COPY leaves the `find /tmp/ca-stage` RUN with nothing to read."""
    base = _DOCKERFILE.read_text(encoding="utf-8")
    entry = "docker/sandbox/ca"   # the CA staging copy: `COPY docker/sandbox/ca/ /tmp/ca-stage/`
    start, end = _copy_block(base, entry)
    lines = base.splitlines()
    without = "\n".join([*lines[:start], *lines[end + 1:]]) + "\n"

    # Only this guard sees it: packaging declares nothing that COPY carries.
    _check_data_files_ship(without)
    _check_no_undeclared_data_file(without)
    _check_sources_are_in_place_for_the_install(without)
    with pytest.raises(AssertionError, match="no COPY before it stages anything there"):
        _check_staged_context_is_in_place(without)


def test_every_data_file_ships_into_the_sandbox_image():
    """setuptools' ``install_data`` hard-errors on a ``[tool.setuptools.data-files]``
    entry missing from the build context, or present at a path other than the one
    declared (``can't copy '<path>': doesn't exist or not a regular file``), so either
    makes every `docker build` of the sandbox image fail -- the containment feature then
    cannot run at all. Declaring inputs/validator_hints.yaml while COPYing only the two
    remediation YAMLs fails this test.
    """
    _check_data_files_ship(_DOCKERFILE.read_text(encoding="utf-8"))


def test_sandbox_image_copies_no_undeclared_data_file():
    """The reverse direction fails too, deliberately: a path COPYed out of a data-files
    directory that packaging no longer declares is either dead weight in the image or --
    for a glob, a directory or the whole context -- an operator's real, gitignored inputs
    (cmdb.csv, design_controls.yaml, known_cves.json) baked into a shared image layer.
    """
    _check_no_undeclared_data_file(_DOCKERFILE.read_text(encoding="utf-8"))


def test_declared_license_files_ship_into_the_sandbox_image():
    """The image is a second pip install of the harness, and setuptools' license-files
    globs tolerate a no-match silently, so nothing but this test stops that copy from
    shipping without the LICENSE and NOTICE Apache-2.0 4(a)/4(d) require.
    """
    text = _DOCKERFILE.read_text(encoding="utf-8")
    for pattern in _license_file_patterns():
        matched = sorted(p.relative_to(_REPO_ROOT).as_posix()
                         for p in _REPO_ROOT.glob(pattern))
        assert matched, (
            f"pyproject.toml declares license-files pattern {pattern!r} but no repo file "
            f"matches it; setuptools skips a no-match without failing the build"
        )
        for rel in matched:
            assert any(landed == posixpath.join(_workdir_at(text, c.lineno), rel)
                       for c, landed in _placements(text, rel)), (
                f"{rel} is a declared license file but no COPY in docker/sandbox/Dockerfile "
                f"puts it at ./{rel} in the build context, so the harness copy installed "
                f"inside the image would carry no license text"
            )


def test_copy_guards_see_every_legal_dockerfile_spelling():
    """Instructions are case-insensitive, may be indented, may be ADD or the JSON-array
    form, and may spell a path ``./inputs/``. Each spelling below ships the whole inputs/
    directory or an undeclared file and must be caught; the legal respellings must not
    be flagged, and a destination that drops the declared relative path must be.

    The legal set includes the two spellings a stricter parser gets wrong rather than
    fails open on: an ABSOLUTE destination equal to ``<install WORKDIR>/inputs/``, and a
    comment line in the middle of a ``\\``-continuation.
    """
    base = _DOCKERFILE.read_text(encoding="utf-8")
    over_broad = (
        "COPY inputs/ ./inputs/", "COPY ./inputs/ ./inputs/", "copy inputs/ ./inputs/",
        "  COPY inputs/ ./inputs/", "ADD inputs/ ./inputs/", "COPY inputs/*.yaml ./inputs/",
        "COPY . ./", "COPY ./ ./", "COPY inputs/private/cmdb.csv ./inputs/private/",
        'COPY ["inputs/", "./inputs/"]', "COPY\tinputs/ ./inputs/",
        "COPY --chown=1000:1000 inputs/ ./inputs/", "COPY --link inputs/ ./inputs/",
    )
    for line in over_broad:
        with pytest.raises(AssertionError):
            _check_no_undeclared_data_file(f"{base}\n{line}\n")

    root_copy = next(ln for ln in base.splitlines() if ln.startswith("COPY pyproject.toml"))
    json_form = "COPY [" + ", ".join(f'"{w}"' for w in root_copy.split()[1:]) + "]"
    workdir = _workdir_at(base, _install_linenos(base)[0])
    first_inputs_copy = next(ln for ln in base.splitlines() if ln.startswith("COPY inputs/"))
    legal_spellings = (
        base.replace("COPY inputs/", "COPY ./inputs/"),
        base.replace(root_copy, json_form),
        # An absolute destination under the install WORKDIR is the same destination.
        base.replace("./inputs/\n", f"{workdir}/inputs/\n"),
        # Docker drops a comment line inside a continuation; so must the parser.
        base.replace(first_inputs_copy,
                     f"{first_inputs_copy}\n# a comment docker tolerates here"),
    )
    for legal in legal_spellings:
        _check_data_files_ship(legal)
        _check_no_undeclared_data_file(legal)
        _check_sources_are_in_place_for_the_install(legal)

    with pytest.raises(AssertionError,
                       match=rf"must land at '{re.escape(workdir)}/inputs/"):
        _check_data_files_ship(base.replace("./inputs/\n", "./cfg/\n"))


def test_every_required_source_precedes_the_image_pip_install():
    """A COPY on the right file, to the right place, still fails the build when it runs
    after the pip install or under a different WORKDIR: install_data reads data-files,
    license-files and the readme from that step's cwd.
    """
    _check_sources_are_in_place_for_the_install(_DOCKERFILE.read_text(encoding="utf-8"))


def test_the_install_constraint_file_must_reach_the_build_context():
    """``pip install -c constraints.txt .`` reads a file pyproject.toml never mentions, so no
    packaging-derived guard above covers it: dropping that name from the root COPY leaves the
    whole file green while `docker build` dies on `Could not open requirements file`. The pinned
    set is also what keeps the image's resolution off the host's, so a silent removal matters.
    """
    base = _DOCKERFILE.read_text(encoding="utf-8")
    install = _install_linenos(base)[0]
    reqs = _install_requirement_files(base, install)
    assert reqs, "fixture precondition: the image's pip install must read a -c/-r file"

    lines = base.splitlines()
    for req in reqs:
        want = _abs_dir(_workdir_at(base, install), req)
        copy_ = _deliveries(base, want)[0]
        source = next(src for src, landed in _landings(base, copy_)
                      if _delivers(src, landed, want))
        dropped = re.sub(rf"(?<!\S){re.escape(source)}\s+", "", lines[copy_.lineno - 1])
        assert dropped != lines[copy_.lineno - 1], (
            f"could not drop {source!r} from docker/sandbox/Dockerfile:{copy_.lineno}"
        )
        without = "\n".join([*lines[:copy_.lineno - 1], dropped, *lines[copy_.lineno:]]) + "\n"
        # Only this guard sees it: the file is not a data file, a license or the package tree.
        _check_data_files_ship(without)
        _check_no_undeclared_data_file(without)
        with pytest.raises(AssertionError, match="reads requirement file"):
            _check_sources_are_in_place_for_the_install(without)


def _copy_block(text: str, entry: str) -> tuple[int, int]:
    """``(start, end)`` 0-indexed line bounds of the first COPY instruction shipping *entry*,
    continuation lines included."""
    lines = text.splitlines()
    start = next(c.lineno for c in _dockerfile_copies(text)
                 if any(_copy_ships(src, entry) for src in c.sources)) - 1
    end = start
    while lines[end].rstrip().endswith("\\"):
        end += 1
    return start, end


def test_install_order_guard_catches_a_late_or_misrooted_copy():
    """Both respellings build a Dockerfile whose COPY set is complete and correctly
    destined, so every other guard here passes -- only the order/WORKDIR check sees them.
    """
    base = _DOCKERFILE.read_text(encoding="utf-8")
    lines = base.splitlines()
    entry = _required_context_paths()[0]
    start, end = _copy_block(base, entry)
    block, rest = lines[start:end + 1], lines[:start] + lines[end + 1:]

    late = "\n".join([*rest, *block]) + "\n"
    with pytest.raises(AssertionError, match="not until the install has already run"):
        _check_sources_are_in_place_for_the_install(late)

    restore = _workdir_at(base, _install_linenos(base)[0])
    misrooted = "\n".join(
        [*lines[:start], "WORKDIR /elsewhere", *block, f"WORKDIR {restore}",
         *lines[end + 1:]]) + "\n"
    with pytest.raises(AssertionError, match="COPYs it to '/elsewhere/inputs/"):
        _check_sources_are_in_place_for_the_install(misrooted)

    # The unmodified file must pass, or the two above prove nothing.
    _check_sources_are_in_place_for_the_install(base)


def test_install_order_guard_is_stage_aware():
    """A second ``FROM`` starts an empty filesystem, so leaving every COPY in an earlier
    stage fails `docker build` with the same ``can't copy`` error as omitting them -- while
    presenting a LOWER line number and, when the stages share a WORKDIR spelling, an
    identical cwd. A stage-blind reading of the file therefore passes every other guard here.
    """
    base = _DOCKERFILE.read_text(encoding="utf-8")
    install = _install_linenos(base)[0]
    lines = base.splitlines()
    from_line = next(i for i, ln in enumerate(lines) if _FROM_RE.match(ln))
    second_stage = ["FROM ${BASE_IMAGE}", f"WORKDIR {_workdir_at(base, install)}"]
    multi = "\n".join([
        *lines[:from_line], f"{lines[from_line]} AS builder", *lines[from_line + 1:install - 1],
        *second_stage, *lines[install - 1:]]) + "\n"

    # Every other guard is blind to this by design: they judge destinations, not stages.
    _check_data_files_ship(multi)
    _check_no_undeclared_data_file(multi)
    with pytest.raises(AssertionError, match="not the install's stage"):
        _check_sources_are_in_place_for_the_install(multi)


@pytest.mark.parametrize("target", [".", "./", '"."', "'.'", ".[sandbox]", ".[dev]", "-e ."])
def test_install_order_guard_checks_every_pip_install_not_just_the_first(target):
    """`docker build` runs every ``RUN pip install .`` in the file, so every one of them has to
    find its sources. The builder pattern below puts a complete context in front of the FIRST
    install and nothing at all in front of the real final-stage one: checking only the first
    install reports green on a Dockerfile that cannot build.

    Every spelling of "install the project from the cwd" is one such step. An extra, a trailing
    slash, quoting and ``-e`` all build this same directory, so a detector keyed on a bare ``.``
    reads the decisive install as some unrelated command and never checks it at all.
    """
    base = _DOCKERFILE.read_text(encoding="utf-8")
    lines = base.splitlines()
    install = _install_linenos(base)[0]
    end = install
    while lines[end - 1].rstrip().endswith("\\"):
        end += 1
    from_line = next(i for i, ln in enumerate(lines) if _FROM_RE.match(ln))
    builder_pattern = "\n".join([
        *lines[:from_line], f"{lines[from_line]} AS builder", *lines[from_line + 1:end],
        "FROM ${BASE_IMAGE}", f"WORKDIR {_workdir_at(base, install)}",
        "COPY --from=builder /opt/vvaharness /opt/vvaharness-previous",
        f"RUN pip install --no-cache-dir -c constraints.txt {target}",
        *lines[end:]]) + "\n"

    # Counted without _install_linenos: this test must go red when the CHECK stops looping,
    # not when the helper it shares with the fixture is the thing mutated. The Semgrep
    # virtualenv's install puts a pinned tool in /opt/semgrep, not the project, so it is not one.
    installs = [ln for ln in builder_pattern.splitlines()
                if "pip install" in ln and not ln.lstrip().startswith("#")
                and "/opt/semgrep/" not in ln]
    assert len(installs) == 2, (
        f"fixture must contain two pip-install steps for this to prove anything: {installs}"
    )
    # Complete context, right destinations, right stage -- so every other guard passes.
    _check_data_files_ship(builder_pattern)
    _check_no_undeclared_data_file(builder_pattern)
    with pytest.raises(AssertionError, match="not the install's stage"):
        _check_sources_are_in_place_for_the_install(builder_pattern)


def test_install_detector_fails_closed_and_reads_no_flag_value_as_a_target():
    """An unrecognisable file must fail closed rather than loop over nothing. The mirror risk is
    a detector so loose that a path-taking flag's VALUE reads as an install target: it would then
    check an arbitrary RUN as if it were the install and stop checking the real one.
    """
    base = _DOCKERFILE.read_text(encoding="utf-8")
    for replacement in ("-c constraints.txt /src",              # installs a different tree
                        "-c constraints.txt --find-links . x",  # `.` is a flag's value
                        "-c . x"):                              # so is a constraints file named .
        with pytest.raises(AssertionError, match="no `RUN pip install .` step"):
            _check_sources_are_in_place_for_the_install(
                base.replace("-c constraints.txt .", replacement))


def test_install_order_guard_accepts_a_builder_pattern_final_stage():
    """``FROM builder`` inherits builder's filesystem, so an install there DOES see the COPYs
    made in builder and `docker build` succeeds. Refusing it is fail-closed but reports a defect
    that is not there, sending a maintainer to re-COPY files the image already has.
    """
    base = _named_image_stage(_DOCKERFILE.read_text(encoding="utf-8"), "builder")
    lines = base.splitlines()
    install = _install_linenos(base)[0]
    end = install
    while lines[end - 1].rstrip().endswith("\\"):
        end += 1
    two_stage = "\n".join([*lines[:install - 1], "FROM builder",
                           *lines[install - 1:end], *lines[end:]]) + "\n"

    assert _stage_at(two_stage, _install_linenos(two_stage)[0]) == _stage_at(base, install) + 1, (
        "fixture precondition: the install must sit in the stage `FROM builder` starts"
    )
    _check_data_files_ship(two_stage)
    _check_no_undeclared_data_file(two_stage)
    _check_sources_are_in_place_for_the_install(two_stage)
    _check_staged_context_is_in_place(two_stage)


def test_copy_from_another_stage_does_not_satisfy_a_build_context_requirement():
    """``COPY --from=<stage|image>`` reads that stage's filesystem, not the build context, so
    it puts nothing from the repo in place. Dropping ``--from=`` with the cosmetic
    ``--chown=``/``--link`` flags makes it look like a context COPY and passes every guard.
    """
    base = _DOCKERFILE.read_text(encoding="utf-8")
    entry = _norm(_data_file_entries()[0])
    start, _ = _copy_block(base, entry)
    lines = base.splitlines()
    rewritten = lines[start].replace("COPY ", "COPY --from=builder ", 1)
    variant = "\n".join([*lines[:start], rewritten, *lines[start + 1:]]) + "\n"

    parsed = next(c for c in _dockerfile_copies(variant) if c.lineno == start + 1)
    assert parsed.from_stage == "builder" and not parsed.from_context
    with pytest.raises(AssertionError, match="--from=builder"):
        _check_sources_are_in_place_for_the_install(variant)
    with pytest.raises(AssertionError, match="never COPYs it from the build context"):
        _check_data_files_ship(variant)
    # Still inspected for over-broad sources: an earlier stage's layer ships just as far.
    with pytest.raises(AssertionError, match="into an image layer"):
        _check_no_undeclared_data_file(f"{base}\nCOPY --from=builder inputs/ ./inputs/\n")


def test_the_package_tree_itself_must_reach_the_build_context():
    """Dropping ``COPY vvaharness/ ./vvaharness/`` builds a GREEN wheel: `packages.find`
    simply discovers nothing, so `pip wheel` reports success on a distribution with zero
    .py files and a dist-info that still declares the console script. The image then
    installs a code-less vvaharness and the ENTRYPOINT `python3 -m vvaharness` cannot
    start. Driven for real against a mirrored build context: a ~25 KB wheel, ten entries,
    no `vvaharness/` prefix at all, `dist-info/entry_points.txt` present. The same holds for
    every other package root: dropping its COPY builds an image that fails at its first import.
    """
    base = _DOCKERFILE.read_text(encoding="utf-8")
    roots = _package_roots()
    assert "vvaharness" in roots, "expected the harness's own package root"
    for root in roots:
        start, end = _copy_block(base, root)
        lines = base.splitlines()
        without = "\n".join([*lines[:start], *lines[end + 1:]]) + "\n"

        _check_data_files_ship(without)
        _check_no_undeclared_data_file(without)
        with pytest.raises(AssertionError, match=rf"{re.escape(root)}' must sit at"):
            _check_sources_are_in_place_for_the_install(without)


def test_every_package_data_glob_matches_a_shipped_file():
    """A ``[tool.setuptools.package-data]`` pattern that matches nothing is skipped
    silently: the wheel just lacks those files. Renaming ``vvaharness/config/profiles/``
    builds a wheel with zero profiles in it, and the harness inside the sandbox image then
    has no shipped profile to load -- a runtime failure, in a container, with a green build.

    Globs only. A literal entry may name a file that is legitimately absent from a source
    checkout: ``rules/sources.generated.yaml`` and ``rules/sinks.generated.yaml`` are built
    by ``python -m vvaharness.rules.build_kb`` and are in no fresh checkout. Literals stay
    exempt so a locally generated corpus is picked up without the pattern going stale.
    """
    data = tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))
    package_root = _REPO_ROOT / "vvaharness"
    globs = [p for p in data["tool"]["setuptools"]["package-data"]["vvaharness"]
             if "*" in p or "?" in p]
    assert globs, "no package-data glob left to check; did the patterns move?"
    dead = [p for p in globs if not any(f.is_file() for f in package_root.glob(p))]
    assert set(dead) <= _KNOWN_DEAD_PACKAGE_DATA, (
        f"package-data glob(s) {sorted(set(dead) - _KNOWN_DEAD_PACKAGE_DATA)} match no file "
        f"under vvaharness/: either the files moved and the pattern must follow them, or the "
        f"pattern is dead and must be dropped from pyproject.toml -- setuptools ships neither "
        f"and says nothing"
    )


def test_data_files_destination_is_where_the_harness_looks_at_runtime():
    """``[tool.setuptools.data-files]`` keys are only useful if the code looks in exactly
    those directories: a wheel installs them under ``<sys.prefix>/<key>``, and
    ``rule_paths.candidate_inputs_dirs`` is what reads them back on a non-editable install.
    Renaming either side loses the fail-closed remediation rules with no build error.
    """
    from vvaharness.remediation_agent import rule_paths

    prefix = Path(sys.prefix)
    looked_up = {d.relative_to(prefix).as_posix()
                 for d in rule_paths.candidate_inputs_dirs(__file__)
                 if d.is_relative_to(prefix)}
    data = tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))
    for key in data["tool"]["setuptools"]["data-files"]:
        assert key in looked_up, (
            f"pyproject.toml installs data files to {key!r}, but the only prefix-relative "
            f"directories rule_paths searches are {sorted(looked_up)}: a non-editable install "
            f"(the sandbox image is one) would never find them"
        )


def test_console_script_and_image_entrypoint_reach_the_same_entry_point():
    """The image runs the harness as ``python3 -m <package>``, not through the console
    script, so ``__main__`` and ``[project.scripts]`` are two entry points that must stay
    pointed at one function. Either one going stale is invisible until a container runs.
    """
    import importlib

    data = tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))
    target = next(iter(data["project"]["scripts"].values()))
    module_name, _, attr = target.partition(":")
    assert callable(getattr(importlib.import_module(module_name), attr, None)), (
        f"[project.scripts] names {target!r} but that attribute is not callable: the "
        f"installed `vvaharness` command would fail on its first invocation"
    )

    entrypoint = re.search(r'^ENTRYPOINT\s+\[(.*)\]', _DOCKERFILE.read_text(encoding="utf-8"),
                           re.MULTILINE)
    assert entrypoint, "docker/sandbox/Dockerfile must declare an exec-form ENTRYPOINT"
    argv = [w.strip().strip('"') for w in entrypoint.group(1).split(",")]
    assert argv[1:] == ["-m", module_name.split(".")[0]], (
        f"the image ENTRYPOINT is {argv!r}; it must run the same package the console script "
        f"entry point {target!r} lives in, with no subcommand appended (docker appends the "
        f"container command to the entrypoint)"
    )
    main_module = _REPO_ROOT / module_name.split(".")[0] / "__main__.py"
    assert re.search(rf"^from {re.escape(module_name)} import {re.escape(attr)}$",
                     main_module.read_text(encoding="utf-8"), re.MULTILINE), (
        f"{main_module.relative_to(_REPO_ROOT)} must dispatch to {target!r}, the same entry "
        f"point [project.scripts] installs, or `python3 -m` and the console script diverge"
    )


def _dockerignore_patterns() -> list[str]:
    """The root ``.dockerignore``'s patterns, comments and blank lines dropped."""
    text = (_REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
    return [line.strip().rstrip("/") for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def _docker_ignored(rel: str, patterns: list[str]) -> bool:
    """Whether *rel* or a directory above it matches a pattern -- over-matching, never under.

    fnmatch's ``*`` also crosses ``/``, which Docker's does not, and ``**/x`` is tried against
    every suffix of the path, so a doubtful file reads as excluded and fails the guard below.
    """
    parts = rel.split("/")
    for pattern in patterns:
        assert not pattern.startswith("!"), "re-include patterns are not modelled here"
        bare = pattern.removeprefix("**/")
        for end in range(1, len(parts) + 1):
            if fnmatch("/".join(parts[:end]), pattern):
                return True
            if bare != pattern and any(fnmatch("/".join(parts[i:end]), bare)
                                       for i in range(end)):
                return True
    return False


def test_build_context_filter_keeps_every_file_the_image_copies():
    """Docker applies ``.dockerignore`` before any COPY runs, so an exclude pattern can remove a
    required file from the build context with every COPY above still correct. Every TRACKED
    file under a build-context COPY source must therefore survive the filter, while the local
    bytecode and machine-local overlay it exists to keep out must not.

    BuildKit PREFERS a Dockerfile-adjacent ``<Dockerfile>.dockerignore`` over the root file, so
    that spelling must stay absent: these guards read only the root one.
    """
    if not (_REPO_ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    adjacent = _DOCKERFILE.with_name(_DOCKERFILE.name + ".dockerignore")
    assert not adjacent.exists(), (
        f"{adjacent.relative_to(_REPO_ROOT)} exists and BuildKit prefers it over ./.dockerignore; "
        f"merge it into the root file, which is the one these guards check."
    )
    patterns = _dockerignore_patterns()
    sources = sorted({s for c in _dockerfile_copies(_DOCKERFILE.read_text(encoding="utf-8"))
                      if c.from_context for s in c.sources})
    tracked = subprocess.run(["git", "-C", str(_REPO_ROOT), "ls-files", "--", *sources],
                             capture_output=True, text=True, check=True).stdout.split()
    assert tracked, f"no tracked file under the COPY sources {sources}"
    dropped = [rel for rel in tracked if _docker_ignored(rel, patterns)]
    assert dropped == [], f".dockerignore would drop files the image copies: {dropped}"
    for kept_out in ("vvaharness/__pycache__/cli.cpython-314.pyc",
                     "vvaharness/config/profiles/config.local.yaml",
                     "vvaharness.egg-info/PKG-INFO"):
        assert _docker_ignored(kept_out, patterns), kept_out
