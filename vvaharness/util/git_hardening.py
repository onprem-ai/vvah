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

"""Running host git on an untrusted repository without letting its own config run a command."""
from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Mapping
from typing import Final, NamedTuple

#: Disables the two settings a target's git config could use to run a command while git only reads
#: the repo; a command-line `-c` outranks every config file.
GIT_HOST_HARDENING: Final = ("-c", "core.fsmonitor=", "-c", "core.hooksPath=/dev/null")


def git_env_without_overrides() -> dict[str, str]:
    """This process's environment without ``GIT_*``, which could redirect git or undo the hardening."""
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


#: Config keys through which a target's own git config can name a program that git then runs on
#: the target's files: a filter (`git add`, `status`, `diff`), a textconv or external diff
#: (`diff`). Matched against the key as ``git config --list`` prints it, section and variable
#: lowercased and the subsection (the driver's name, which may hold dots) as written.
_DRIVER_KEY: Final = re.compile(
    r"(?:filter\.(?P<filter>.+)\.(?:clean|smudge|process|required)"
    r"|diff\.(?P<diff>.+)\.(?:textconv|command)|diff\.external)"
)


_NULL_HOOKS: Final = "/dev/null"  # as GIT_HOST_HARDENING spells it; git for Windows maps it too


class GitHardeningError(RuntimeError):
    """The target's git configuration could not be read, so git must not be run on it."""


class HostGit(NamedTuple):
    """How to run host git on an untrusted repository: the argv prefix and the environment."""

    argv: list[str]
    env: dict[str, str]


def _configured_pins(environ: Mapping[str, str]) -> list[tuple[str, str]]:
    """The ``GIT_CONFIG_COUNT``/``KEY_n``/``VALUE_n`` pairs in *environ*, in order."""
    # The sandbox image pins its git settings there (``docker/sandbox/Dockerfile``), and a run
    # inside it must keep them.
    try:
        count = int(environ.get("GIT_CONFIG_COUNT", "0"))
    except ValueError:
        return []
    pins: list[tuple[str, str]] = []
    for index in range(max(count, 0)):
        key = environ.get(f"GIT_CONFIG_KEY_{index}")
        value = environ.get(f"GIT_CONFIG_VALUE_{index}")
        if key is None or value is None:
            return []  # git itself refuses a half-set pair; run on none rather than guess
        pins.append((key, value))
    return pins


def _with_config(environ: Mapping[str, str], settings: list[tuple[str, str]]) -> dict[str, str]:
    """*environ* with ``GIT_*`` dropped but the config pins kept, then *settings* appended."""
    # Config given through the environment outranks the repository's own, and unlike ``-c`` it
    # carries a key and a value separately, so a driver whose name holds an ``=`` cannot be
    # misparsed into a different key. Child git processes (a submodule's) inherit it.
    pins = _configured_pins(environ) + settings
    env = {k: v for k, v in environ.items() if not k.startswith("GIT_")}
    env["GIT_CONFIG_COUNT"] = str(len(pins))
    for index, (key, value) in enumerate(pins):
        env[f"GIT_CONFIG_KEY_{index}"] = key
        env[f"GIT_CONFIG_VALUE_{index}"] = value
    return env


def _driver_overrides(listed: bytes) -> list[tuple[str, str]]:
    """Settings that turn every filter, textconv and external diff in *listed* into a no-op."""
    # An empty command is skipped by git. A filter marked ``required`` would instead fail the
    # command when it does nothing, so that flag is cleared too.
    overrides: list[tuple[str, str]] = [("diff.external", "")]
    seen: set[str] = set()
    for entry in listed.decode("utf-8", "replace").split("\0"):
        key = entry.split("\n", 1)[0]
        match = _DRIVER_KEY.fullmatch(key)
        if match is None or key in seen:
            continue
        seen.add(key)
        overrides.append((key, "false" if key.endswith(".required") else ""))
    return overrides


def host_git(repo: str | os.PathLike[str], environ: Mapping[str, str] | None = None) -> HostGit:
    """The argv prefix and environment to run host git on *repo*, a target that may be hostile."""
    # Git runs programs that a repository's own config names: ``core.fsmonitor`` and a hook on
    # nearly any command, a clean/smudge/process filter wherever it compares or writes a file
    # (`status`, `add`, `diff`, `checkout`) and a textconv on `diff`. This disables the first two
    # and every driver the config defines, whichever file it came from. A checkout carries no
    # config of its own unless its ``.git`` was supplied, which is when this matters. Anything
    # ``GIT_*`` is dropped from the environment too, apart from the config pins.
    #
    # A command still sets what it needs on top of ``env`` (``GIT_INDEX_FILE``, a scratch object
    # directory), and passes ``--no-textconv`` and ``--no-ext-diff`` to a ``diff``.
    #
    # Raises:
    #     GitHardeningError: If git cannot read *repo*'s configuration. Running git there anyway
    #         could run a driver this call failed to see.
    source = os.environ if environ is None else environ
    base = _with_config(source, [("core.fsmonitor", ""), ("core.hooksPath", _NULL_HOOKS)])
    argv = ["git", "-C", os.fspath(repo)]
    try:
        # `--list` parses the config files, includes and all, and runs nothing
        listed = subprocess.run(
            [*argv, "config", "--null", "--list"],
            capture_output=True, timeout=30, env=base, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise GitHardeningError(f"could not read the git configuration of {repo}: {exc}") from exc
    if listed.returncode != 0:
        raise GitHardeningError(f"could not read the git configuration of {repo}")
    overrides = [("core.fsmonitor", ""), ("core.hooksPath", _NULL_HOOKS),
                 *_driver_overrides(listed.stdout)]
    return HostGit(argv, _with_config(source, overrides))
