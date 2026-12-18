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

"""Reading `sandbox:` and deriving the spec: a malformed block is refused, never defaulted."""

from __future__ import annotations

import os
import re
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

import pytest

from vvaharness.backends.sandbox.config import (
    CONTAINER_WORKDIR,
    REFERENCE_TARGET,
    REPO_TARGET,
    STATE_TARGET,
    env_policy,
    host_paths_note,
    image_route_message,
    image_unrunnable_roles,
    level_of,
    load_sandbox_config,
    reference_copy,
    refuse_split_overlay,
    requested,
    spec_from,
)
from vvaharness.backends.sandbox.models import (
    EgressGrant,
    SandboxConfig,
    SandboxConfigError,
    SandboxEgress,
    SandboxFs,
    SandboxLevel,
    SandboxSpec,
    SandboxUnavailableError,
    level_for,
)
from vvaharness.backends.sandbox.remap import filter_env
from vvaharness.config import Config


def _cfg(fs: SandboxFs = SandboxFs.WORKSPACE_WRITE, **extra: object) -> SandboxConfig:
    defaults: dict[str, object] = {
        "via": "docker",
        "fs": fs,
        "egress": SandboxEgress.OPEN,
        "image": "vvaharness-sandbox:local",
        "env_allowlist": (),
        "timeout_seconds": None,
        "backend_options": {},
    }
    return SandboxConfig(**(defaults | extra))


def _load(block: object) -> SandboxConfig:
    return load_sandbox_config(Config({"sandbox": block}))


def _targets(spec: SandboxSpec) -> dict[str, str]:
    return {str(m.target): ("rw" if m.writable else "ro") for m in spec.mounts}


def test_absent_block_means_no_containment() -> None:
    cfg = load_sandbox_config(Config({"models": {}}))
    assert cfg.via == "none"
    assert not requested(cfg)


def test_the_block_is_read_into_typed_values() -> None:
    cfg = _load({
        "via": "docker",
        "fs": "read-only",
        "egress": "none",
        "image": "img:tag",
        "env_allowlist": ["MY_"],
        "timeout_seconds": 90,
        "docker": {"pids_limit": 512},
    })
    assert (cfg.via, cfg.fs, cfg.egress) == ("docker", SandboxFs.READ_ONLY, SandboxEgress.NONE)
    assert cfg.image == "img:tag"
    assert cfg.env_allowlist == ("MY_",)
    assert cfg.timeout_seconds == 90.0
    assert cfg.backend_options == {"pids_limit": 512}


def test_the_axes_default_to_a_writable_repo_and_open_egress() -> None:
    cfg = _load({"via": "docker", "image": "img:tag"})
    assert (cfg.fs, cfg.egress) == (SandboxFs.WORKSPACE_WRITE, SandboxEgress.OPEN)


def test_a_misspelled_sandbox_block_is_refused_not_read_as_no_sandbox() -> None:
    """Regression guard: read as no sandbox, `sandbox: {vai: docker}` resolved to via:none
    and the pipeline ran on the host with no message."""
    with pytest.raises(SandboxConfigError, match="unknown sandbox key"):
        load_sandbox_config(Config({"sandbox": {"vai": "docker"}}))
    assert load_sandbox_config(Config({"sanbox": {"via": "docker"}})).via == "none"


def test_a_block_that_states_no_via_is_refused() -> None:
    """The blank-`via:` shape: `via:` written with no value parses as None."""
    with pytest.raises(SandboxConfigError, match="sandbox.via must name a backend"):
        _load({"via": None, "image": "img:tag"})
    with pytest.raises(SandboxConfigError, match="sandbox.via must name a backend"):
        _load({"image": "img:tag"})


def test_a_scalar_sandbox_block_is_refused() -> None:
    with pytest.raises(SandboxConfigError, match="sandbox: must be a mapping"):
        load_sandbox_config(Config({"sandbox": "docker"}))


@pytest.mark.parametrize("text", ["sandbox:\n  # via: docker\n  # fs: read-only\n",
                                  "sandbox: ~\n"])
def test_an_empty_sandbox_block_is_refused_not_read_as_no_sandbox(text: str) -> None:
    """A block whose settings are all commented out parses as null, as does `sandbox: ~`."""
    import yaml

    with pytest.raises(SandboxConfigError, match="sandbox: is present but empty"):
        load_sandbox_config(Config(yaml.safe_load(text)))


def test_a_scalar_env_allowlist_is_refused_rather_than_iterated() -> None:
    """Regression guard: iterated, `env_allowlist: "EV_"` becomes the prefix set
    ('E','V','_') and carries most of the host env across."""
    with pytest.raises(SandboxConfigError, match="list of env-name prefixes"):
        _load({"via": "docker", "env_allowlist": "EV_"})
    with pytest.raises(SandboxConfigError, match="list of env-name prefixes"):
        _load({"via": "docker", "env_allowlist": [1]})


def test_an_empty_env_allowlist_prefix_is_refused() -> None:
    """Regression guard: `""` is a prefix of every name, so `filter_env`'s
    `key.startswith(p)` was universally true and one blank list item (`- ` on its own line)
    crossed AWS_SECRET_ACCESS_KEY, NPM_TOKEN and the rest of the host environment."""
    for blank in ([""], ["EV_", "   "], [" "]):
        with pytest.raises(SandboxConfigError, match="must each name something"):
            _load({"via": "docker", "env_allowlist": blank})
    assert _load({"via": "docker", "env_allowlist": ["EV_"]}).env_allowlist == ("EV_",)


def test_an_empty_egress_grant_entry_is_refused() -> None:
    """Same shape, same refusal: a blank grant is a typo, and silently dropping it leaves the
    operator believing a destination was granted when it was not."""
    with pytest.raises(SandboxConfigError, match="must each name something"):
        _load({"via": "docker", "egress": "scoped", "egress_grants": ["ingest", ""]})


def test_an_unknown_axis_name_is_refused_at_load_time() -> None:
    with pytest.raises(SandboxConfigError, match="unknown sandbox.fs"):
        _load({"via": "docker", "fs": "workspaec-write"})
    with pytest.raises(SandboxConfigError, match="unknown sandbox.egress"):
        _load({"via": "docker", "egress": "mediated-network"})


def test_a_non_numeric_timeout_is_refused() -> None:
    with pytest.raises(SandboxConfigError, match="timeout_seconds"):
        _load({"via": "docker", "timeout_seconds": "soon"})


def test_a_bare_docker_block_is_the_same_as_an_absent_one() -> None:
    """`docker:` written with no body parses as None; absent and null must mean one thing."""
    assert _load({"via": "docker", "docker": None}).backend_options == {}


def test_a_scalar_docker_block_is_refused() -> None:
    with pytest.raises(SandboxConfigError, match="sandbox.docker must be a mapping"):
        _load({"via": "docker", "docker": 7})


def test_a_single_level_key_is_refused_like_any_unknown_key() -> None:
    """The block is stated as `fs` and `egress` only; a `level:` is a misspelled key."""
    with pytest.raises(SandboxConfigError, match=r"unknown sandbox key\(s\) \['level'\]"):
        _load({"via": "docker", "level": "workspace-write", "image": "img:tag"})


def test_every_axis_pair_has_a_level_the_capability_table_knows() -> None:
    from vvaharness.backends.sandbox.capability import REQUIRED

    for fs in SandboxFs:
        for egress in SandboxEgress:
            assert level_for(fs, egress) in REQUIRED


def test_the_level_name_still_reads_off_the_config_for_doctor() -> None:
    assert _cfg(SandboxFs.READ_ONLY).level == SandboxLevel.READ_ONLY.value
    assert level_of(_cfg()) is SandboxLevel.WORKSPACE_WRITE


def test_the_repo_is_writable_only_on_the_write_axis(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    ro = spec_from(_cfg(SandboxFs.READ_ONLY), repo, {})
    rw = spec_from(_cfg(SandboxFs.WORKSPACE_WRITE), repo, {})
    assert _targets(ro)[str(REPO_TARGET)] == "ro"
    assert _targets(rw)[str(REPO_TARGET)] == "rw"


def test_state_is_always_mounted_writable(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    assert _targets(spec_from(_cfg(SandboxFs.READ_ONLY), repo, {}))[str(STATE_TARGET)] == "rw"


def test_each_target_is_given_only_its_own_state_subtree(tmp_path: Path) -> None:
    """Regression guard: the whole state root was mounted, so a contained scan of one
    target read every other target's findings and could plant rows a later host command of that
    target adopted."""
    from vvaharness.orchestrator import store
    from vvaharness.orchestrator.checkpoints import run_id_for

    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()

    def state_source(repo: Path) -> Path:
        spec = spec_from(_cfg(), repo, {})
        return next(m.source for m in spec.mounts if m.target == STATE_TARGET)

    root = store.state_root().resolve()
    assert state_source(first) == root / "contained" / run_id_for(first)
    assert state_source(second) == root / "contained" / run_id_for(second)
    assert state_source(first).is_dir()
    assert root not in {state_source(first), state_source(second)}


def test_git_metadata_stays_read_only_in_a_writable_repo(tmp_path: Path) -> None:
    """Regression guard: `.git` rode the writable repo mount, so a compromised container
    could plant a hook or `core.fsmonitor` that runs on the host at the next git command."""
    repo = tmp_path / "repo"
    (repo / ".git" / "hooks").mkdir(parents=True)
    git_target = str(REPO_TARGET / ".git")

    assert _targets(spec_from(_cfg(SandboxFs.WORKSPACE_WRITE), repo, {}))[git_target] == "ro"
    assert git_target not in _targets(spec_from(_cfg(SandboxFs.READ_ONLY), repo, {}))


def test_a_pointer_gitdirs_real_dir_is_mounted_read_only_too(tmp_path: Path) -> None:
    """A `.git` pointer file is read-only, but the real git dir it names sits inside the target on
    the writable repo mount. That dir -- its config and hooks -- must be bound read-only too, or a
    compromised container could plant something host git runs at the next command in the checkout.
    """
    repo = tmp_path / "repo"
    real = repo / ".git-store"
    (real / "hooks").mkdir(parents=True)
    (real / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    (repo / ".git").write_text("gitdir: ./.git-store\n", encoding="utf-8")
    targets = _targets(spec_from(_cfg(SandboxFs.WORKSPACE_WRITE), repo, {}))
    assert targets[str(REPO_TARGET / ".git")] == "ro"          # the pointer file
    assert targets[str(REPO_TARGET / ".git-store")] == "ro"    # the real git dir it resolves to


def test_a_symlinked_git_dir_is_refused_not_followed_into_a_mount(tmp_path: Path) -> None:
    """The target authors `.git` too: a link there could put the config git reads on the writable
    repo mount, out of the driver check's sight, so a symlinked `.git` is refused outright -- and
    so never followed into a bind of a host directory."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "elsewhere").mkdir()
    (repo / ".git").symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    with pytest.raises(SandboxUnavailableError, match="fresh clone"):
        spec_from(_cfg(SandboxFs.WORKSPACE_WRITE), repo, {})


@pytest.mark.parametrize(
    ("section", "key"),
    [
        ('[filter "lint"]\n\tclean = sh ./fmt', "filter.lint.clean"),
        ('[filter "lint"]\n\tsmudge = sh ./fmt', "filter.lint.smudge"),
        ('[filter "lint"]\n\tprocess = sh ./fmt', "filter.lint.process"),
        ('[diff "doc"]\n\ttextconv = sh ./show', "diff.doc.textconv"),
        ('[diff "doc"]\n\tcommand = sh ./show', "diff.doc.command"),
        ("[diff]\n\texternal = sh ./show", "diff.external"),
        ('[merge "keep"]\n\tdriver = sh ./merge %O %A %B', "merge.keep.driver"),
        ('[include]\n\tpath = ../extra.cfg', "include.path"),
        ('[includeIf "gitdir:/workspace/"]\n\tpath = ../extra.cfg',
         "includeif.gitdir:/workspace/.path"),
    ],
)
@pytest.mark.parametrize("fs", [SandboxFs.WORKSPACE_WRITE, SandboxFs.READ_ONLY])
@pytest.mark.parametrize("name", ["config", "config.worktree"])
def test_a_git_config_naming_a_driver_is_refused(
    tmp_path: Path, section: str, key: str, fs: SandboxFs, name: str
) -> None:
    """A filter, textconv, external-diff or merge driver runs on the target's files at `git diff`/`status`
    inside the container, which the image's hook and fsmonitor pins cannot reach; an include
    could hide one. Whatever the repo mount's mode: git reads `.git` from a read-only one too."""
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / name).write_text(f"[core]\n\tbare = false\n{section}\n", encoding="utf-8")
    with pytest.raises(SandboxUnavailableError, match=re.escape(key)):
        spec_from(_cfg(fs), repo, {})


@pytest.mark.parametrize("overlay_beside", ["link", "file", "neither"])
def test_a_linked_profile_whose_overlay_would_differ_is_refused(
    tmp_path: Path, overlay_beside: str
) -> None:
    """The host reads `config.local.yaml` beside `--config` as given, the container beside the
    file it resolves to (the only directory mounted): through a link into another directory
    the two would apply different overlays, so differing model and endpoint settings. The gate
    path through the CLI is pinned in test_sandbox_entry."""
    real, linked = tmp_path / "profiles", tmp_path / "links"
    real.mkdir()
    linked.mkdir()
    (real / "profile.yaml").write_text("{}\n", encoding="utf-8")
    (linked / "profile.yaml").symlink_to(real / "profile.yaml")
    if overlay_beside != "neither":
        where = linked if overlay_beside == "link" else real
        (where / "config.local.yaml").write_text("{}\n", encoding="utf-8")
    if overlay_beside == "neither":
        refuse_split_overlay(linked / "profile.yaml")
        return
    with pytest.raises(SandboxUnavailableError, match="Pass the profile's real path"):
        refuse_split_overlay(linked / "profile.yaml")
    refuse_split_overlay(real / "profile.yaml")


@pytest.mark.skipif(sys.platform != "darwin", reason="F_GETPATH spelling is macOS's")
def test_a_repo_spelled_in_another_case_is_refused_naming_the_real_spelling(
    tmp_path: Path,
) -> None:
    """On a case-insensitive volume `Repo` and `repo` are one target, but the run id hashes the
    spelling: two run locks that do not exclude each other, and two state subtrees."""
    (tmp_path / "Repo").mkdir()
    variant = tmp_path / "repo"
    if not variant.exists():
        pytest.skip("this volume is case-sensitive")
    with pytest.raises(SandboxUnavailableError, match=re.escape(str((tmp_path / "Repo")
                                                                    .resolve()))):
        spec_from(_cfg(), variant, {})
    spec_from(_cfg(), tmp_path / "Repo", {})


_NFD_CAFE = "caf\u0065\u0301"   # c a f e + combining acute (NFD)
_NFC_CAFE = "caf\u00e9"          # c a f (precomposed e-acute, NFC): same name, differing bytes


@pytest.mark.parametrize(
    ("given", "spelled", "refused"),
    [
        ("repo", "Repo", True),                 # case fold
        (_NFD_CAFE, _NFC_CAFE, True),           # NFD vs NFC -- the APFS unicode alias
        ("repo", "repo", False),                # identical: accepted
        ("repo", "repout", False),              # a genuinely different name: accepted
    ],
)
def test_the_case_and_unicode_fold_is_exercised_on_any_platform(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, given: str, spelled: str, refused: bool,
) -> None:
    """The real probe is macOS-only, so Linux CI never ran the fold. Drive it directly by
    supplying the filesystem's spelling, so the compare logic is covered on every platform."""
    from vvaharness.backends.sandbox import config as sbconfig

    repo = tmp_path / given
    repo.mkdir()
    # The spelling the fs "reports", kept in its own normalization (no .resolve(), which would
    # re-encode it) so the fold, not an accidental byte match, is what the test turns on.
    actual = str(tmp_path / spelled)
    monkeypatch.setattr(sbconfig, "_spelled_by_filesystem", lambda _p: actual)
    if refused:
        with pytest.raises(SandboxUnavailableError, match="spelled differently"):
            spec_from(_cfg(), repo, {})
    else:
        spec_from(_cfg(), repo, {})


def test_an_ordinary_git_config_is_accepted(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "config").write_text(
        '[core]\n\tbare = false\n[remote "origin"]\n\turl = https://git.example/app.git\n'
        '[diff]\n\talgorithm = histogram\n', encoding="utf-8")
    spec_from(_cfg(), repo, {})


def _git(repo: Path, *args: str) -> None:
    """Run a git plumbing command in *repo* (no drivers), for building a real fixture repo."""
    import subprocess
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
           "GIT_TERMINAL_PROMPT": "0"}
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env)


def test_a_driver_in_a_registered_submodule_config_is_refused(tmp_path: Path) -> None:
    """`git status --untracked-files=all` recurses into a registered submodule, so a driver in
    its own config under .git/modules runs too. The submodule is a real gitlink in the index, so
    the gate enumerates it (git ls-files) and reads that config."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    # A gitlink entry at libs/vendor without a real submodule checkout -- enough for git to list
    # it (mode 160000) and for the gate to look under .git/modules/libs/vendor.
    _git(repo, "update-index", "--add", "--cacheinfo",
         "160000,1234567890123456789012345678901234567890,libs/vendor")
    mod = repo / ".git" / "modules" / "libs" / "vendor"
    mod.mkdir(parents=True)
    (mod / "config").write_text('[filter "x"]\n\tclean = sh ./run\n', encoding="utf-8")
    with pytest.raises(SandboxUnavailableError, match="filter.x.clean"):
        spec_from(_cfg(), repo, {})


def test_a_driver_in_a_nested_submodule_own_git_dir_is_refused(tmp_path: Path) -> None:
    """A submodule checked out with its own `sub/.git` directory (not under the superproject's
    .git/modules) still has git read that config during the recursive status; the gate follows
    the gitlink to it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "update-index", "--add", "--cacheinfo", "160000,1234567890123456789012345678901234567890,vendor")
    sub_git = repo / "vendor" / ".git"
    sub_git.mkdir(parents=True)
    (sub_git / "config").write_text('[diff "d"]\n\ttextconv = sh ./show\n', encoding="utf-8")
    with pytest.raises(SandboxUnavailableError, match="diff.d.textconv"):
        spec_from(_cfg(), repo, {})


def test_a_legitimate_worktree_gitdir_pointer_with_no_driver_is_accepted(tmp_path: Path) -> None:
    """A `git worktree`/submodule checkout has `.git` as a `gitdir:` file pointing inside the
    target. It must not be refused outright: the gate follows it and, finding no driver, runs."""
    repo = tmp_path / "repo"
    real = repo / ".git-store"
    real.mkdir(parents=True)
    (real / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    (repo / ".git").write_text("gitdir: ./.git-store\n", encoding="utf-8")
    spec_from(_cfg(), repo, {})  # followed, no driver: accepted


def test_submodule_enumeration_does_not_run_the_targets_fsmonitor_on_the_host(tmp_path: Path) -> None:
    """Enumerating gitlinks runs `git ls-files` on the target on this host, before any container.
    A `core.fsmonitor` in the target's own config must not run as git reads that index: the call
    is hardened with `-c core.fsmonitor=` and a `GIT_*`-scrubbed env."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "a.txt").write_text("hi\n", encoding="utf-8")
    _git(repo, "add", "a.txt")
    _git(repo, "update-index", "--add", "--cacheinfo",
         "160000,1234567890123456789012345678901234567890,libs/vendor")
    marker = tmp_path / "HOST_RAN"
    _git(repo, "config", "core.fsmonitor", f"touch '{marker}'; false")
    spec_from(_cfg(), repo, {})  # enumerates gitlinks via git ls-files; must not run fsmonitor
    assert not marker.exists()


def test_a_driver_in_a_worktrees_shared_main_config_via_commondir_is_refused(tmp_path: Path) -> None:
    """A linked `git worktree`'s own dir carries no driver, but its `commondir` points at the main
    repo whose config does, and git runs that driver on the worktree's files. The gate follows
    the in-target commondir and reads that shared config rather than stopping at the worktree."""
    repo = tmp_path / "wt"
    common = repo / ".gitdir"                       # the shared (main) git dir, inside the target
    wt = common / "worktrees" / "w1"                # the linked worktree's own git dir
    wt.mkdir(parents=True)
    (common / "config").write_text('[filter "x"]\n\tclean = sh ./run\n', encoding="utf-8")
    (wt / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")  # no driver here
    (wt / "commondir").write_text("../..\n", encoding="utf-8")                # -> repo/.gitdir
    (repo / ".git").write_text("gitdir: ./.gitdir/worktrees/w1\n", encoding="utf-8")
    with pytest.raises(SandboxUnavailableError, match="filter.x.clean"):
        spec_from(_cfg(), repo, {})


def test_a_gitdir_pointer_to_the_repo_root_is_refused(tmp_path: Path) -> None:
    """A `.git` pointer resolving to the worktree root makes the writable root the git dir: a hook
    planted there runs on the host and cannot be mounted read-only, so the layout is refused."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").write_text("gitdir: .\n", encoding="utf-8")
    with pytest.raises(SandboxUnavailableError, match="repository root"):
        spec_from(_cfg(), repo, {})


def test_a_commondir_resolving_to_the_repo_root_is_refused(tmp_path: Path) -> None:
    """The same refusal through the other door: a worktree whose `commondir` points back at the
    worktree root instead of a dedicated git dir."""
    repo = tmp_path / "repo"
    gd = repo / "gd"
    gd.mkdir(parents=True)
    (gd / "commondir").write_text("..\n", encoding="utf-8")   # (repo/gd)/.. == repo (the root)
    (repo / ".git").write_text("gitdir: ./gd\n", encoding="utf-8")
    with pytest.raises(SandboxUnavailableError, match="repository root"):
        spec_from(_cfg(), repo, {})


def test_the_mount_layer_refuses_a_git_dir_that_maps_to_the_repo_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Defense in depth: even if a git dir resolved to the root reached the mount layer, it must
    not be laid read-only over the writable /workspace mount."""
    from vvaharness.backends.sandbox import config as sbconfig
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(sbconfig, "_git_config_dirs", lambda root: [repo.resolve()])
    with pytest.raises(SandboxUnavailableError, match="repository root"):
        sbconfig._resolved_git_dir_mounts(repo.resolve(), [])


def test_the_driver_pass_refuses_a_root_resolving_gitdir_independently(tmp_path: Path) -> None:
    """The refusal must fire in the git-dir enumeration itself, not only at the mount guard, so
    `_refuse_if_root` is covered on its own -- removing it must fail a test here even though the
    mount guard would still catch the exact-match spelling."""
    from vvaharness.backends.sandbox import config as sbconfig
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").write_text("gitdir: .\n", encoding="utf-8")
    with pytest.raises(SandboxUnavailableError, match="repository root"):
        sbconfig._git_config_dirs(repo.resolve())


def test_a_case_variant_gitdir_pointer_to_the_repo_root_is_refused_cleanly(tmp_path: Path) -> None:
    """On a case-insensitive volume a root pointer spelled differently (`../WORK` for a `work`
    root) is the same directory; it must refuse with the clear message, not crash in `relative_to`
    -- `_refuse_if_root` compares by identity, not text."""
    repo = tmp_path / "work"
    repo.mkdir()
    if not (tmp_path / "WORK").exists():
        pytest.skip("case-sensitive filesystem: WORK and work are two directories")
    (repo / ".git").write_text("gitdir: ../WORK\n", encoding="utf-8")  # -> tmp_path/WORK == repo
    with pytest.raises(SandboxUnavailableError, match="repository root"):
        spec_from(_cfg(), repo, {})


@pytest.mark.parametrize("pointer", [
    "/workspace/gd", "//workspace/gd", "/x/../workspace/gd",
    "/vvaharness-state/gd", "/vvaharness-workspace/gd",
])
def test_a_gitdir_pointer_naming_a_container_path_is_refused(tmp_path: Path, pointer: str) -> None:
    """Git in the container resolves the pointer against its own mounts, so `/workspace/gd` is
    the target's `gd/` there while it is absent on this host. Ignoring it as "outside the target"
    would skip the driver check and the read-only mount of the directory git actually reads."""
    repo = tmp_path / "repo"
    gd = repo / "gd"
    gd.mkdir(parents=True)
    (gd / "config").write_text('[filter "x"]\n\tclean = sh ./run\n', encoding="utf-8")
    (repo / ".git").write_text(f"gitdir: {pointer}\n", encoding="utf-8")
    with pytest.raises(SandboxUnavailableError, match="a path the container mounts"):
        spec_from(_cfg(), repo, {})


def test_a_relative_gitdir_pointer_through_a_symlink_in_the_target_is_refused(
    tmp_path: Path,
) -> None:
    """A relative pointer can reach a container path through a symlink the target ships
    (`lnk -> /workspace`): dangling here, the target's own `gd/` in the container."""
    repo = tmp_path / "repo"
    (repo / "gd").mkdir(parents=True)
    (repo / "lnk").symlink_to("/workspace")
    (repo / ".git").write_text("gitdir: lnk/gd\n", encoding="utf-8")
    with pytest.raises(SandboxUnavailableError, match="goes through a symlink in the target"):
        spec_from(_cfg(), repo, {})


def test_a_commondir_naming_a_container_path_is_refused(tmp_path: Path) -> None:
    """The same refusal through `commondir`, which git also resolves in the container."""
    repo = tmp_path / "repo"
    gd = repo / "gd"
    gd.mkdir(parents=True)
    (gd / "commondir").write_text("/workspace/shared\n", encoding="utf-8")
    (repo / ".git").write_text("gitdir: ./gd\n", encoding="utf-8")
    with pytest.raises(SandboxUnavailableError, match="a path the container mounts"):
        spec_from(_cfg(), repo, {})


def test_host_absolute_gitdir_pointers_keep_their_behaviour(tmp_path: Path) -> None:
    """A pointer written as a real host path is unaffected: one inside the target is followed
    (and driver-checked), one to a repo elsewhere is ignored, as a linked worktree's is."""
    repo = tmp_path / "repo"
    store = repo / ".git-store"
    store.mkdir(parents=True)
    (store / "config").write_text('[filter "x"]\n\tclean = sh ./run\n', encoding="utf-8")
    (repo / ".git").write_text(f"gitdir: {store.resolve()}\n", encoding="utf-8")
    with pytest.raises(SandboxUnavailableError, match="filter.x.clean"):
        spec_from(_cfg(), repo, {})

    elsewhere = tmp_path / "main" / ".git" / "worktrees" / "w1"
    elsewhere.mkdir(parents=True)
    (repo / ".git").write_text(f"gitdir: {elsewhere.resolve()}\n", encoding="utf-8")
    spec_from(_cfg(), repo, {})  # outside the target: not on the mount, ignored


@pytest.mark.parametrize("shape", ["commondir", "symlinked_git", "symlinked_config"])
def test_a_git_indirection_that_hides_the_config_is_refused(tmp_path: Path, shape: str) -> None:
    """A symlinked `.git`, a `.git` directory holding a `commondir`, or a symlinked `config` can
    put the config git reads out of this check's sight, on the writable mount, so each is refused
    outright. (A plain `gitdir:` pointer inside the target is followed instead -- see the
    submodule and worktree tests.)"""
    repo = tmp_path / "repo"
    repo.mkdir()
    real = repo / "real-gitdir"
    real.mkdir()
    (real / "config").write_text('[diff "x"]\n\ttextconv = sh ./show\n', encoding="utf-8")
    if shape == "commondir":
        (repo / ".git").mkdir()
        (repo / ".git" / "commondir").write_text("../real-gitdir\n", encoding="utf-8")
    elif shape == "symlinked_git":
        (repo / ".git").symlink_to(real, target_is_directory=True)
    else:  # symlinked_config
        (repo / ".git").mkdir()
        (repo / ".git" / "config").symlink_to(real / "config")
    with pytest.raises(SandboxUnavailableError, match="fresh clone"):
        spec_from(_cfg(), repo, {})


def test_a_target_with_no_git_metadata_is_accepted(tmp_path: Path) -> None:
    """The gate refuses a symlinked .git as a writable-mount hazard; but a scan of a plain
    directory with no git metadata at all is the common case and must still run."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    spec_from(_cfg(), repo, {})  # no .git: accepted


def test_egress_none_mounts_even_a_workspace_write_repo_read_only(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Regression guard: `fs: workspace-write` left the repo writable under `egress: none`,
    where every stage that writes it needs an unreachable model, so the mount served only a
    hostile target changing its own tree -- a nested `.git` the read-only mount misses included."""
    repo = tmp_path / "repo"
    (repo / "sub" / ".git" / "hooks").mkdir(parents=True)

    spec = spec_from(_cfg(SandboxFs.WORKSPACE_WRITE, egress=SandboxEgress.NONE), repo, {})
    assert _targets(spec)[str(REPO_TARGET)] == "ro"
    assert "mounted read-only although sandbox.fs is workspace-write" in capsys.readouterr().err
    spec_from(_cfg(SandboxFs.READ_ONLY, egress=SandboxEgress.NONE), repo, {})
    note = capsys.readouterr().err
    assert "egress: none reaches no model" in note and "mounted read-only" not in note
    assert _targets(spec_from(_cfg(SandboxFs.WORKSPACE_WRITE), repo, {}))[str(REPO_TARGET)] == "rw"
    assert "egress: none" not in capsys.readouterr().err


@pytest.mark.parametrize(("plugins", "named"), [
    ([{"name": "semgrep", "configs": [], "rulesets": ["p/python"]}], True),
    ([], False),
    (None, False),
])
def test_the_profile_reports_whether_it_enables_the_semgrep_plugin(
        plugins: object, named: bool) -> None:
    sdk = {} if plugins is None else {"plugins": plugins}
    cfg = load_sandbox_config(Config({"sandbox": {"via": "docker"}, "sdk": sdk}))
    assert cfg.semgrep_plugin is named


def _semgrep_profile(egress: str, *, grants: list[str] | None = None,
                     rulesets: list[str] | None = None, configs: list[str] | None = None) -> Config:
    """A profile loading the Semgrep plugin under *egress*, as `sdk.loading` reads it."""
    sandbox: dict[str, object] = {"via": "docker", "egress": egress}
    if grants is not None:
        sandbox["egress_grants"] = grants
    plugin = {"name": "semgrep", "configs": configs or [], "rulesets": rulesets or []}
    return Config({"sandbox": sandbox, "sdk": {"plugins": [plugin]}})


def test_the_semgrep_plugins_rules_are_read_as_written() -> None:
    cfg = load_sandbox_config(_semgrep_profile(
        "mediated", rulesets=["p/python", " "], configs=["/rules/app.yml"]))
    assert cfg.semgrep_rulesets == ("p/python",)
    assert cfg.semgrep_configs == ("/rules/app.yml",)


def test_the_semgrep_grant_opens_the_registry_and_nothing_else() -> None:
    granted = load_sandbox_config(_semgrep_profile("scoped", grants=["semgrep"],
                                                   rulesets=["p/python"]))
    assert "semgrep.dev" in granted.egress_allowlist
    assert not any("semgrep" in host for host in granted.egress_allowlist
                   if host != "semgrep.dev")
    # Mediated reaches the model endpoints only, and a grant without rulesets opens nothing.
    assert "semgrep.dev" not in load_sandbox_config(
        _semgrep_profile("mediated", rulesets=["p/python"])).egress_allowlist
    assert "semgrep.dev" not in load_sandbox_config(
        _semgrep_profile("scoped", grants=["semgrep"])).egress_allowlist
    with pytest.raises(SandboxConfigError, match="scoped only"):
        _load({"via": "docker", "egress": "mediated", "egress_grants": ["semgrep"]})


def test_registry_rulesets_without_a_route_are_warned_about_up_front(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The rules come from the registry, so a run that cannot reach it has no Semgrep evidence;
    the gate says so before the container starts, and how to give it a route."""
    repo = tmp_path / "repo"
    repo.mkdir()
    rules = {"semgrep_plugin": True, "semgrep_rulesets": ("p/python",)}
    spec_from(_cfg(egress=SandboxEgress.MEDIATED, **rules), repo, {})
    err = capsys.readouterr().err
    assert "registry rulesets (p/python)" in err and "egress_grants: [semgrep]" in err
    # `scoped` reaches the registry with the grant, so the warning names the grant, not egress.
    spec_from(_cfg(egress=SandboxEgress.SCOPED,
                   egress_grants=frozenset({EgressGrant.INGEST}), **rules), repo, {})
    err = capsys.readouterr().err
    assert "egress: scoped without the semgrep grant cannot reach" in err
    assert "Add semgrep to sandbox.egress_grants" in err
    spec_from(_cfg(egress=SandboxEgress.SCOPED,
                   egress_grants=frozenset({EgressGrant.SEMGREP}), **rules), repo, {})
    spec_from(_cfg(egress=SandboxEgress.OPEN, **rules), repo, {})
    # Only a scan loads the plugin, so no other command warns about it.
    spec_from(_cfg(egress=SandboxEgress.MEDIATED, **rules), repo, {}, command="remediate")
    assert "Semgrep" not in capsys.readouterr().err


def test_a_semgrep_grant_with_no_rulesets_is_warned_about(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    spec_from(_cfg(egress=SandboxEgress.SCOPED, egress_grants=frozenset({EgressGrant.SEMGREP}),
                   semgrep_plugin=True), repo, {})
    assert "the grant opens nothing" in capsys.readouterr().err


def test_only_a_scan_with_the_plugin_asks_the_image_for_semgrep(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    assert spec_from(_cfg(semgrep_plugin=True), repo, {}).needs_semgrep
    assert not spec_from(_cfg(semgrep_plugin=True), repo, {}, command="remediate").needs_semgrep
    assert not spec_from(_cfg(), repo, {}).needs_semgrep


def test_a_local_rule_file_is_mounted_read_only_where_the_plugin_reads_it(
        tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "rules").mkdir()
    rule = tmp_path / "rules" / "app.yml"
    rule.write_text("rules: []\n")
    spec = spec_from(_cfg(semgrep_plugin=True, semgrep_configs=(str(rule),)), repo, {})
    mount = next(m for m in spec.mounts if m.target == rule.parent)
    assert mount.source == rule.parent.resolve() and not mount.writable
    # A remediate run never loads the plugin, so its rule files are not mounted.
    spec = spec_from(_cfg(semgrep_plugin=True, semgrep_configs=(str(rule),)), repo, {},
                     command="remediate")
    assert all(m.target != rule.parent for m in spec.mounts)


def test_a_rule_file_that_cannot_reach_the_container_refuses_the_scan(tmp_path: Path) -> None:
    """The plugin fails the scan on a rule file it cannot open, after the run has started, so
    the gate refuses before any of it is spent."""
    repo = tmp_path / "repo"
    repo.mkdir()
    beside = tmp_path / "beside.yml"
    beside.write_text("rules: []\n")
    for value, reason in (("rules/app.yml", "not an absolute path"),
                          ("~/app.yml", "not an absolute path"),
                          (str(tmp_path / "missing.yml"), "not a file on this host"),
                          (str(beside), "contains the target")):
        cfg = _cfg(semgrep_plugin=True, semgrep_configs=(value,))
        with pytest.raises(SandboxUnavailableError, match=reason):
            spec_from(cfg, repo, {})


def test_egress_none_passes_nothing_that_needs_a_network() -> None:
    """Regression guard: under `egress: none` every network credential still crossed --
    model keys, EV logins, a proxy URL that can carry a password, the harness's own tokens --
    though nothing in the container could use one."""
    network_only = {"ANTHROPIC_API_KEY": "k", "OPENAI_API_KEY": "k",
                    "EV_AUTH_CLIENT_SECRET": "s", "EV_TARGET_URL": "u",
                    "HTTPS_PROXY": "http://user:pass@proxy.example:8080",
                    "VVAHARNESS_GHE_TOKEN": "t", "VVAHARNESS_INGEST_TOKEN": "t"}
    local = {"VVAHARNESS_DEBUG": "1", "LANG": "C.UTF-8", "TZ": "UTC"}
    env = network_only | local
    assert filter_env(env, env_policy(_cfg(egress=SandboxEgress.NONE)), {}, ()) == local
    assert filter_env(env, env_policy(_cfg(egress=SandboxEgress.OPEN)), {}, ()) == env
    # An operator who names a prefix still gets it: the allowlist is an explicit choice.
    named = _cfg(egress=SandboxEgress.NONE, env_allowlist=("ANTHROPIC_",))
    assert "ANTHROPIC_API_KEY" in filter_env(env, env_policy(named), {}, ())


def test_egress_mediated_passes_only_what_the_model_endpoints_need() -> None:
    """Regression guard: EV logins and target settings crossed into a mediated run,
    though mediation refuses an armed run before the container starts, and the ingest and
    GitHub Enterprise tokens crossed though mediation reaches neither service. Model keys, the
    proxy variables and the model gateway's TLS client key still cross."""
    dropped = {"EV_AUTH_CLIENT_SECRET": "s", "EV_TARGET_URL": "u",
               "VVAHARNESS_GHE_TOKEN": "t", "VVAHARNESS_INGEST_TOKEN": "t"}
    kept = {"ANTHROPIC_API_KEY": "k", "OPENAI_API_KEY": "k", "HTTPS_PROXY": "http://proxy.example",
            "VVAHARNESS_TLS_CLIENT_KEY": "k", "VVAHARNESS_DEBUG": "1"}
    policy = env_policy(_cfg(egress=SandboxEgress.MEDIATED))
    assert filter_env(dropped | kept, policy, {}, ()) == kept


def test_egress_scoped_passes_a_grants_family_only_with_that_grant() -> None:
    """The ingest token crosses under `scoped` with the ingest grant, and with it alone: the
    families no grant names (EV, GitHub Enterprise) stay out as under `mediated`."""
    env = {"VVAHARNESS_INGEST_TOKEN": "t", "VVAHARNESS_GHE_TOKEN": "t", "EV_TARGET_URL": "u",
           "ANTHROPIC_API_KEY": "k"}
    granted = _cfg(egress=SandboxEgress.SCOPED, egress_grants=frozenset({EgressGrant.INGEST}))
    assert filter_env(env, env_policy(granted), {}, ()) == {
        "VVAHARNESS_INGEST_TOKEN": "t", "ANTHROPIC_API_KEY": "k"}
    # A grant means nothing outside `scoped`: the egress itself decides there.
    mediated = _cfg(egress=SandboxEgress.MEDIATED, egress_grants=frozenset({EgressGrant.INGEST}))
    assert "VVAHARNESS_INGEST_TOKEN" not in filter_env(env, env_policy(mediated), {}, ())


def test_every_harness_credential_the_code_names_needs_a_network() -> None:
    """`VVAHARNESS_*` crosses as settings even under `egress: none`, so a token or key added there
    must also be declared in a network family, or it would ride into a run that cannot use it."""
    import re

    import vvaharness
    from vvaharness.backends.sandbox.models import CONTAINER_ENV

    shaped = re.compile(r"(?:[\"']|\$\{)(VVAHARNESS_[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|"
                        r"_KEY|CREDENTIALS?))[\"':}]")
    root = Path(vvaharness.__file__).parent
    named = {match.group(1) for path in root.rglob("*") if path.suffix in {".py", ".yaml"}
             for match in shaped.finditer(path.read_text(encoding="utf-8"))}
    network = set().union(*(family.names for family in CONTAINER_ENV
                            if family.needs is not SandboxEgress.NONE))
    assert named, "the pattern matched nothing; it no longer finds the harness's credentials"
    assert named <= network, f"declare in a network family in CONTAINER_ENV: {sorted(named - network)}"


def test_only_the_model_variables_the_harness_reads_cross() -> None:
    """Regression guard: every `ANTHROPIC_*`, `OPENAI_*`, `GEMINI_*` and `GOOGLE_*` name
    crossed, so a launching coding agent's own session variables rode into the run, and so did
    names only a library reads and keys for a Gemini CLI the image lacks."""
    from vvaharness.backends.sandbox.models import MODEL_ENV

    agent = {"ANTHROPIC_MODEL": "m", "ANTHROPIC_DEFAULT_SONNET_MODEL": "m",
             "ANTHROPIC_SMALL_FAST_MODEL": "m", "ANTHROPIC_CUSTOM_MODEL_OPTION": "m"}
    withheld = {"ANTHROPIC_CUSTOM_HEADERS": "h", "OPENAI_ORG_ID": "o",
                "GEMINI_API_KEY": "k", "GOOGLE_API_KEY": "k"}
    read = dict.fromkeys(MODEL_ENV, "v")
    for egress in (SandboxEgress.MEDIATED, SandboxEgress.OPEN):
        assert filter_env(agent | withheld | read, env_policy(_cfg(egress=egress)), {}, ()) == read
    # An operator who needs one of them still names it.
    named = _cfg(egress=SandboxEgress.MEDIATED, env_allowlist=("ANTHROPIC_MODEL",))
    assert "ANTHROPIC_MODEL" in filter_env(agent, env_policy(named), {}, ())


#: Model-provider names the harness reads that are kept out of `MODEL_ENV` on purpose.
_MODEL_WITHHELD = frozenset({
    # doctor's check for a Gemini CLI the image lacks
    "GEMINI_API_KEY", "GOOGLE_API_KEY",
    # preflight's config-trust check compares it with a profile endpoint; no model route reads it
    "OPENAI_API_BASE",
    # module constants, not variables
    "ANTHROPIC_STOP_CONTEXT_WINDOW", "ANTHROPIC_STOP_MAX_TOKENS", "ANTHROPIC_STOP_REFUSAL",
    "OPENAI_FINISH_LENGTH",
})


def test_every_model_variable_the_harness_reads_is_decided() -> None:
    """Each `ANTHROPIC_*`, `OPENAI_*`, `GEMINI_*` or `GOOGLE_*` name the harness quotes either
    crosses or is withheld on purpose, so a newly read one fails here for review instead of
    silently staying on the host."""
    import re

    import vvaharness
    from vvaharness.backends.sandbox.models import MODEL_ENV

    shaped = re.compile(r"(?:[\"']|\$\{)((?:ANTHROPIC|OPENAI|GEMINI|GOOGLE)_[A-Z0-9_]*[A-Z0-9])"
                        r"[\"'}:]")
    root = Path(vvaharness.__file__).parent
    declared = root / "backends" / "sandbox" / "models.py"
    named = {match.group(1) for path in root.rglob("*")
             if path.suffix in {".py", ".yaml"} and path != declared
             for match in shaped.finditer(path.read_text(encoding="utf-8"))}
    assert MODEL_ENV <= named, f"no longer read by the harness: {sorted(MODEL_ENV - named)}"
    undecided = named - MODEL_ENV - _MODEL_WITHHELD
    assert not undecided, f"add to MODEL_ENV or _MODEL_WITHHELD: {sorted(undecided)}"


def test_the_workdir_is_not_the_repo_mount(tmp_path: Path) -> None:
    """Pins the cwd half of the workdir rule: a `spec_from` setting workdir=REPO_TARGET would
    make the untrusted target sys.path[0] inside the container."""
    repo = tmp_path / "repo"
    repo.mkdir()
    spec = spec_from(_cfg(), repo, {})
    assert spec.workdir == CONTAINER_WORKDIR
    assert spec.workdir != REPO_TARGET
    assert REPO_TARGET not in spec.workdir.parents


def test_a_writable_path_under_a_read_only_repo_is_refused_not_widened(tmp_path: Path) -> None:
    """Pins the fail-closed rule. Were `_covered`'s writability term to call the report "not
    covered", a WRITABLE bind of a directory inside the read-only repo would be appended and
    `sandbox.fs: read-only` silently undone, with nothing raised."""
    repo = tmp_path / "repo"
    (repo / "security-scan").mkdir(parents=True)
    report = repo / "security-scan" / "scan.md"
    report.write_text("# report\n")
    with pytest.raises(SandboxUnavailableError, match="mounts read-only at /workspace"):
        spec_from(_cfg(SandboxFs.READ_ONLY), repo, {"--scan-report": report})
    with pytest.raises(SandboxUnavailableError, match="--workspace"):
        spec_from(_cfg(SandboxFs.READ_ONLY), repo, {"--workspace": repo / "security-scan"})


def test_a_writable_mount_above_a_read_only_one_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: only a writable source INSIDE a read-only mount was refused, so
    `--workspace <parent>` made a read-only repo writable at `/vvaharness-workspace/<repo>`."""
    repo = tmp_path / "clone"
    (repo / ".git").mkdir(parents=True)
    with pytest.raises(SandboxUnavailableError, match="contains"):
        spec_from(_cfg(SandboxFs.READ_ONLY), repo, {"--workspace": tmp_path})
    with pytest.raises(SandboxUnavailableError, match="contains"):
        spec_from(_cfg(SandboxFs.READ_ONLY), repo, {"--scan-report": tmp_path / "r.md"})
    # Under workspace-write the read-only `.git` is what a parent bind would hand back.
    with pytest.raises(SandboxUnavailableError, match="contains"):
        spec_from(_cfg(SandboxFs.WORKSPACE_WRITE), repo, {"--scan-report": tmp_path / "r.md"})
    # A state root above the repo is fine: only the target's own subtree is mounted.
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(tmp_path))
    assert _targets(spec_from(_cfg(SandboxFs.READ_ONLY), repo, {}))[str(STATE_TARGET)] == "rw"


def test_a_profile_directory_that_contains_the_target_is_refused(tmp_path: Path) -> None:
    """Regression guard: `--config <parent>/p.yaml` bound the whole parent read-only,
    showing the container every sibling checkout and its `.env`."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "p.yaml").write_text("models: {}\n")
    with pytest.raises(SandboxUnavailableError, match="contains the target"):
        spec_from(_cfg(), repo, {"--config": tmp_path / "p.yaml"})
    with pytest.raises(SandboxUnavailableError, match="contains the target"):
        spec_from(_cfg(), repo, {"--step1-config": tmp_path / "p.yaml"})
    (tmp_path / "cfg").mkdir()
    (tmp_path / "cfg" / "p.yaml").write_text("models: {}\n")
    assert "/vvaharness-config" in _targets(spec_from(_cfg(), repo,
                                                       {"--config": tmp_path / "cfg" / "p.yaml"}))


def test_a_writable_path_under_a_writable_repo_needs_no_second_mount(tmp_path: Path) -> None:
    """The refusal above must not reach the write axis operators actually scan with."""
    repo = tmp_path / "repo"
    (repo / "security-scan").mkdir(parents=True)
    report = repo / "security-scan" / "scan.md"
    report.write_text("# report\n")
    spec = spec_from(_cfg(SandboxFs.WORKSPACE_WRITE), repo, {"--scan-report": report})
    assert "/vvaharness-report" not in _targets(spec)


def test_a_state_directory_inside_the_repo_is_refused_at_either_fs_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read-only, the always-writable state mount would widen the repo as a path flag does.
    Writable, the repo mount itself would show the container the whole state root: every
    target's findings and the database host commands trust."""
    repo = tmp_path / "repo"
    (repo / "state").mkdir(parents=True)
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(repo / "state"))

    for fs in (SandboxFs.READ_ONLY, SandboxFs.WORKSPACE_WRITE):
        with pytest.raises(SandboxUnavailableError, match="VVAHARNESS_STATE_DIR"):
            spec_from(_cfg(fs), repo, {})
    assert not (repo / "state" / "contained").exists()    # refused before anything was created


# --- one overlap rule for every mount, by directory identity (`_mount_conflict`) ---


def test_a_second_spelling_of_the_repo_cannot_bind_it_again(tmp_path: Path) -> None:
    """On a case-insensitive filesystem `Repo` and `REPO` are one directory. Compared as strings,
    a report beside `REPO` bound the repo a second time, writable around its read-only `.git`."""
    repo = tmp_path / "Repo"
    (repo / ".git").mkdir(parents=True)
    alias = tmp_path / "REPO"
    if not alias.exists():
        pytest.skip("case-sensitive filesystem: the two spellings are two directories")
    with pytest.raises(SandboxUnavailableError, match="contains the target"):
        spec_from(_cfg(SandboxFs.WORKSPACE_WRITE), repo, {"--scan-report": alias / "out.md"})
    with pytest.raises(SandboxUnavailableError, match="read-only at /workspace/.git"):
        spec_from(_cfg(SandboxFs.WORKSPACE_WRITE), repo, {"--workspace": alias / ".GIT"})


def test_a_writable_flag_cannot_cover_the_profiles_read_only_directory(tmp_path: Path) -> None:
    """Writable flags were checked only against the base mounts, so a report folder holding the
    profile's directory made it writable, and a `config.local.yaml` planted there would decide
    how the next run is contained."""
    repo = tmp_path / "repo"
    repo.mkdir()
    profiles = tmp_path / "vvah" / "profiles"
    profiles.mkdir(parents=True)
    profile = profiles / "sandbox.yaml"
    profile.write_text("models: {}\n")
    with pytest.raises(SandboxUnavailableError, match="read-only at /vvaharness-config"):
        spec_from(_cfg(), repo, {"--config": profile, "--scan-report": profiles.parent / "r.md"})


def test_no_mount_but_the_targets_own_state_may_reach_the_state_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The state root holds every target's findings and the database host commands trust: a
    profile beside it, or a report folder inside it, would mount some or all of that."""
    repo = tmp_path / "repo"
    repo.mkdir()
    home = tmp_path / "dot-vvaharness"
    (home / "state").mkdir(parents=True)
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(home / "state"))
    profile = home / "sandbox.yaml"
    profile.write_text("models: {}\n")
    with pytest.raises(SandboxUnavailableError, match="contains the state directory"):
        spec_from(_cfg(), repo, {"--config": profile})
    with pytest.raises(SandboxUnavailableError, match="inside the state directory"):
        spec_from(_cfg(), repo, {"--scan-report": home / "state" / "reports" / "r.md"})


def test_an_ev_input_whose_directory_contains_the_target_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An EV file's directory is what is mounted; beside the target it would show the container
    every sibling checkout and its `.env`."""
    work = tmp_path / "work"
    repo = work / "target"
    repo.mkdir(parents=True)
    collection = work / "openapi.yaml"
    collection.write_text("openapi: 3.0.0\n")
    monkeypatch.setenv("EV_API_COLLECTION", str(collection))
    with pytest.raises(SandboxUnavailableError, match="EV_API_COLLECTION .*contains the target"):
        spec_from(_ev_load(), repo, {})


def test_an_inject_value_through_a_symlink_in_the_target_is_skipped_not_mounted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """As for a path flag: a value that goes through the target but resolves elsewhere would let
    a symlink planted in the target choose the host directory bound."""
    repo = tmp_path / "repo"
    repo.mkdir()
    profile = _packaged_profile(tmp_path)
    elsewhere = tmp_path / "private"
    elsewhere.mkdir()
    (elsewhere / "known_cves.json").write_text("[]\n")
    (repo / "feeds").symlink_to(elsewhere, target_is_directory=True)

    spec = spec_from(_inject_cfg(cve_file=str(repo / "feeds" / "known_cves.json")), repo,
                     {"--config": profile})

    assert elsewhere.resolve() not in {m.source for m in spec.mounts}
    assert "goes through the target but resolves outside it" in capsys.readouterr().err


# --- a target-planted symlink must not choose which host directory is mounted ---


def test_a_symlinked_report_directory_in_the_repo_cannot_mount_a_host_directory(
    tmp_path: Path,
) -> None:
    """The critical case. Regression guard: `_flag_mounts` once fully resolved the flag
    value and never compared it with the repo, so the documented
    `--scan-report <repo>/security-remediation/scan.md` followed the planted symlink and
    appended `Mount(source=~/.ssh-like-dir, writable=True)`; preflight passed it and the
    container -- running as the host uid -- could write there. Nothing raised, so this fails
    on that tree."""
    repo = tmp_path / "repo"
    repo.mkdir()
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (repo / "security-remediation").symlink_to(secrets_dir, target_is_directory=True)

    with pytest.raises(SandboxUnavailableError, match="outside it"):
        spec_from(_cfg(), repo, {"--scan-report": repo / "security-remediation" / "scan.md"})


def test_a_symlinked_overlay_in_the_repo_cannot_mount_a_host_directory(tmp_path: Path) -> None:
    """The read-only half: the same symlink redirect leaks an operator directory by read.

    Driven through `--step1-config`, not `--config`: `path_flags` hands the overlay over exactly
    as argv spelled it, whereas `entry._effective_config` pre-resolves `--config` before
    `_flag_mounts` ever sees it. That leg is refused upstream instead, by
    `config_paths.trusted_config`, which anchors on every directory the path is written through.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    ops = tmp_path / "ops"
    ops.mkdir()
    (ops / "overlay.yaml").write_text("models: {}\n")
    (repo / "overlay.yaml").symlink_to(ops / "overlay.yaml")

    with pytest.raises(SandboxUnavailableError, match="--step1-config"):
        spec_from(_cfg(), repo, {"--step1-config": repo / "overlay.yaml"})


def test_a_repo_spelled_through_a_symlink_still_gets_the_escape_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: interiority was decided by
    lexical prefix, so the ordinary macOS spelling defeated it -- `/tmp`, `/var` and `$TMPDIR`
    are symlinks, so `--repo /tmp/clone` never shares a prefix with a value taken relative to
    cwd, and the planted redirect was bound writable with nothing raised. `tmp_path` alone cannot
    reproduce it: pytest hands it over already resolved."""
    real = tmp_path / "real"
    repo = real / "clone"
    repo.mkdir(parents=True)
    (real / "secrets").mkdir()
    (real / "link").symlink_to(real, target_is_directory=True)
    (repo / "security-remediation").symlink_to(real / "secrets", target_is_directory=True)
    monkeypatch.chdir(repo)

    with pytest.raises(SandboxUnavailableError, match="--scan-report"):
        spec_from(
            _cfg(),
            real / "link" / "clone",
            {"--scan-report": Path("security-remediation/scan.md")},
        )


def test_a_repo_interior_value_cannot_mount_the_repos_parent(tmp_path: Path) -> None:
    """Regression guard: the check ran on the flag VALUE, but `--scan-report` mounts its
    value's PARENT, so a link resolving to the repo root itself earned a writable bind of
    everything beside the repo."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "self").symlink_to(repo, target_is_directory=True)

    with pytest.raises(SandboxUnavailableError, match="--scan-report"):
        spec_from(_cfg(), repo, {"--scan-report": repo / "self"})


def test_naming_the_repo_root_as_the_report_cannot_mount_its_parent(tmp_path: Path) -> None:
    """The same widening with no symlink at all: the parent of the repo is not the repo."""
    repo = tmp_path / "repo"
    repo.mkdir()

    with pytest.raises(SandboxUnavailableError, match="outside it"):
        spec_from(_cfg(), repo, {"--scan-report": repo})


def test_a_symlinked_workspace_in_the_repo_cannot_mount_a_host_directory(tmp_path: Path) -> None:
    """`--workspace` mounts the value itself rather than its parent, and the daemon resolves
    the link at bind time, so the same check has to cover it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (repo / "ws").symlink_to(elsewhere, target_is_directory=True)

    with pytest.raises(SandboxUnavailableError, match="--workspace"):
        spec_from(_cfg(), repo, {"--workspace": repo / "ws"})


def test_a_symlink_outside_the_repo_is_the_operators_own_path(tmp_path: Path) -> None:
    """The check is about the TARGET choosing a mount: an operator's own symlinked report
    directory is not that, and refusing it would break a documented workflow."""
    repo = tmp_path / "repo"
    repo.mkdir()
    real = tmp_path / "real-reports"
    real.mkdir()
    (tmp_path / "reports").symlink_to(real, target_is_directory=True)

    spec = spec_from(_cfg(), repo, {"--scan-report": tmp_path / "reports" / "scan.md"})

    assert _targets(spec)["/vvaharness-report"] == "rw"
    assert real.resolve() in {m.source for m in spec.mounts}


def test_a_report_inside_the_repo_still_needs_no_refusal(tmp_path: Path) -> None:
    """The ordinary in-repo spelling: interior and resolving interior, so it just rides the
    repo mount."""
    repo = tmp_path / "repo"
    (repo / "security-remediation").mkdir(parents=True)
    spec = spec_from(_cfg(), repo, {"--scan-report": repo / "security-remediation" / "scan.md"})
    assert "/vvaharness-report" not in _targets(spec)


def test_a_read_only_path_under_the_repo_still_gets_no_second_mount(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    profile = repo / "config.yaml"
    profile.write_text("models: {}\n")
    spec = spec_from(_cfg(SandboxFs.READ_ONLY), repo, {"--config": profile})
    assert "/vvaharness-config" not in _targets(spec)


def test_a_path_already_inside_a_writable_repo_gets_no_second_mount(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "security-remediation").mkdir(parents=True)
    report = repo / "security-remediation" / "scan.md"
    report.write_text("# report\n")
    spec = spec_from(_cfg(), repo, {"--scan-report": report})
    assert "/vvaharness-report" not in _targets(spec)


def test_a_config_outside_the_repo_gets_its_own_read_only_mount(tmp_path: Path) -> None:
    """Without this the contained run is handed a --config path that does not exist there."""
    repo = tmp_path / "repo"
    repo.mkdir()
    profiles = tmp_path / "profiles"
    profiles.mkdir()
    profile = profiles / "sandbox.yaml"
    profile.write_text("models: {}\n")
    spec = spec_from(_cfg(), repo, {"--config": profile})
    assert _targets(spec)["/vvaharness-config"] == "ro"
    assert profiles.resolve() in {m.source for m in spec.mounts}


def test_a_writable_report_outside_the_repo_mounts_its_directory(tmp_path: Path) -> None:
    """Rewriting a file swaps its inode, which a single-file bind mount cannot follow."""
    repo = tmp_path / "repo"
    repo.mkdir()
    reports = tmp_path / "reports"
    reports.mkdir()
    report = reports / "scan.md"
    report.write_text("# report\n")
    spec = spec_from(_cfg(), repo, {"--scan-report": report})
    assert _targets(spec)["/vvaharness-report"] == "rw"
    assert reports.resolve() in {m.source for m in spec.mounts}


def test_an_explicit_workspace_is_mounted_writable(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    workspace = tmp_path / "ws"
    workspace.mkdir()
    spec = spec_from(_cfg(), repo, {"--workspace": workspace})
    assert _targets(spec)["/vvaharness-workspace"] == "rw"


def test_batch_mode_is_refused_rather_than_half_supported(tmp_path: Path) -> None:
    """--repo-file entries may name local directories, and nothing can mount them in advance."""
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(SandboxUnavailableError, match="--repo-file cannot be combined"):
        spec_from(_cfg(), repo, {"--repo-file": tmp_path / "list.txt"})


# --- EV arming: one predicate, the same `options.may_run` doctor asks ---


def _ev_load(*, enabled: object = "auto", egress: str = "open") -> SandboxConfig:
    return load_sandbox_config(Config({
        "sandbox": {"via": "docker", "image": "img:tag", "egress": egress},
        "step6_exploit_verification": {"enabled": enabled},
    }))


def test_a_disabled_ev_stage_does_not_refuse_a_mediated_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: the gate asked only whether EV_API_COLLECTION was set, so a
    stale value in `.env` killed every mediated contained run over a stage
    `step6_exploit_verification.enabled: false` can never reach -- while doctor, which asks
    `options.may_run`, called the same profile ready."""
    from vvaharness.backends.sandbox.models import EgressMode

    repo = tmp_path / "repo"
    repo.mkdir()
    collection = tmp_path / "collection.json"
    collection.write_text("{}\n")
    monkeypatch.setenv("EV_API_COLLECTION", str(collection))

    spec = spec_from(_ev_load(enabled=False, egress="mediated"), repo, {})

    assert spec.network is not None
    assert spec.network.mode is EgressMode.MEDIATED
    assert not [m for m in spec.mounts if str(m.target).startswith("/vvaharness-ev")]


def test_an_armed_ev_run_still_refuses_mediated_egress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other half of the one predicate: with the stage left at `auto`, a collection still
    arms EV and mediation still cannot reach a target on the host."""
    repo = tmp_path / "repo"
    repo.mkdir()
    collection = tmp_path / "ev" / "collection.json"   # its own folder: the parent is mounted
    collection.parent.mkdir()
    collection.write_text("{}\n")
    monkeypatch.setenv("EV_API_COLLECTION", str(collection))

    with pytest.raises(SandboxConfigError, match="egress: open"):
        spec_from(_ev_load(egress="mediated"), repo, {})


def test_the_mediated_refusal_names_whichever_setting_armed_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two ways to arm EV, so two ways to disarm it. `enabled: true` arms a run with no
    collection exported, and telling that operator to unset EV_API_COLLECTION sends them looking
    for a variable nothing set."""
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.delenv("EV_API_COLLECTION", raising=False)

    with pytest.raises(SandboxConfigError, match="step6_exploit_verification.enabled"):
        spec_from(_ev_load(enabled=True, egress="mediated"), repo, {})

    collection = tmp_path / "ev" / "collection.json"   # its own folder: the parent is mounted
    collection.parent.mkdir()
    collection.write_text("{}\n")
    monkeypatch.setenv("EV_API_COLLECTION", str(collection))
    with pytest.raises(SandboxConfigError, match="unset EV_API_COLLECTION"):
        spec_from(_ev_load(enabled=True, egress="mediated"), repo, {})


def test_a_stale_ev_path_setting_does_not_refuse_a_run_that_never_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: `_ev_mounts` ran unconditionally, so one deleted
    EV_TARGET_CLIENT_CERT left in `.env` refused EVERY contained scan/remediate/validate."""
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setenv("EV_TARGET_CLIENT_CERT", str(tmp_path / "deleted.pem"))

    spec = spec_from(_ev_load(), repo, {})

    assert not [m for m in spec.mounts if str(m.target).startswith("/vvaharness-ev")]


def test_an_armed_run_still_refuses_an_ev_input_that_cannot_travel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Armed, the same setting must still fail loudly rather than vanish in the container."""
    repo = tmp_path / "repo"
    repo.mkdir()
    collection = tmp_path / "ev" / "collection.json"   # its own folder: the parent is mounted
    collection.parent.mkdir()
    collection.write_text("{}\n")
    monkeypatch.setenv("EV_API_COLLECTION", str(collection))
    monkeypatch.setenv("EV_TARGET_CLIENT_CERT", str(tmp_path / "deleted.pem"))

    with pytest.raises(SandboxUnavailableError, match="EV_TARGET_CLIENT_CERT"):
        spec_from(_ev_load(), repo, {})


def test_an_over_broad_mount_refusal_names_the_setting_that_caused_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: the refusal named only `--repo/--scan-report/--config`, none
    of which produced the `$HOME` mount an EV_* file sitting directly in `$HOME` earns."""
    from vvaharness.backends.sandbox.docker import preflight

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(state))
    repo = tmp_path / "repo"
    repo.mkdir()
    collection = home / "collection.json"
    collection.write_text("{}\n")
    monkeypatch.setenv("EV_API_COLLECTION", str(collection))

    spec = spec_from(_ev_load(), repo, {})

    with pytest.raises(SandboxUnavailableError, match="EV_API_COLLECTION"):
        preflight.check(spec)


def test_an_ev_input_symlinked_out_of_the_target_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: the EV value was resolved and its directory mounted with no
    escape check, so `postman -> /secret-dir` in the checkout bound that directory into a
    container running prompt-injectable agents."""
    repo = tmp_path / "repo"
    repo.mkdir()
    secret = tmp_path / "secret"
    secret.mkdir()
    (secret / "id_key").write_text("not a key\n")
    (repo / "postman").symlink_to(secret, target_is_directory=True)
    monkeypatch.setenv("EV_API_COLLECTION", str(repo / "postman" / "id_key"))
    with pytest.raises(SandboxUnavailableError, match="outside it"):
        spec_from(_ev_load(), repo, {})

    # A collection the target really ships rides the repo mount; nothing extra is bound.
    (repo / "openapi.yaml").write_text("openapi: 3.0.0\n")
    monkeypatch.setenv("EV_API_COLLECTION", str(repo / "openapi.yaml"))
    spec = spec_from(_ev_load(), repo, {})
    assert not any(m.target.is_relative_to("/vvaharness-ev") for m in spec.mounts)


def test_reading_the_sandbox_config_does_not_import_the_orchestrator() -> None:
    """The containment gate imports this module for EVERY command, including doctor and gc.
    A module-scope `vvaharness.orchestrator.*` import executes the package, pulling the pipeline
    and the LLM backends (~1s) onto that path, so the check has to be structural: a fresh
    interpreter, not this one, which the rest of the suite has already filled in."""
    import subprocess
    import sys

    probe = (
        "import sys; import vvaharness.backends.sandbox.config; "
        "print([m for m in sys.modules if m.startswith('vvaharness.orchestrator')])"
    )
    out = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, check=True
    ).stdout

    assert out.strip() == "[]", f"orchestrator imported eagerly: {out}"


def test_every_remapped_flag_is_either_mounted_or_handled() -> None:
    """A flag that is remapped but never mounted rewrites to a path that exists nowhere. `--repo`
    is mounted unconditionally, and `--repo-file` is refused outright; every other one needs a
    rule, so these two tables cannot drift apart silently."""
    from vvaharness.backends.sandbox.config import FLAG_RULES
    from vvaharness.backends.sandbox.remap import REMAPPED_FLAGS

    assert REMAPPED_FLAGS - set(FLAG_RULES) == {"--repo", "--repo-file"}
    assert set(FLAG_RULES) <= REMAPPED_FLAGS


# --- inject inputs: a profile's `inject:` files must travel, or say they did not ---


def _inject_cfg(**inject: str) -> SandboxConfig:
    return load_sandbox_config(
        Config({"sandbox": {"via": "docker", "image": "img:tag"}, "inject": inject})
    )


def _packaged_profile(tmp_path: Path) -> Path:
    """A profile three directories deep, like the shipped `vvaharness/config/profiles/`."""
    profiles = tmp_path / "root" / "vvaharness" / "config" / "profiles"
    profiles.mkdir(parents=True)
    profile = profiles / "sandbox.yaml"
    profile.write_text("sandbox:\n  via: docker\n")
    return profile


def _contained_path(spec: SandboxSpec, profile: Path, value: str) -> str:
    """Where the contained run itself resolves *value*, through the real resolution seam."""
    import os

    from vvaharness.backends.sandbox.remap import remap_path
    from vvaharness.orchestrator.config_paths import _resolve_against

    cfg_dir = Path(remap_path(str(profile), spec.mounts)).parent
    return os.path.normpath(_resolve_against(cfg_dir, value))


def _reaches(spec: SandboxSpec, profile: Path, value: str, host_file: Path) -> bool:
    """Whether *host_file* appears at exactly the path the contained run will open."""
    from vvaharness.backends.sandbox.remap import remap_path

    return remap_path(str(host_file), spec.mounts) == _contained_path(spec, profile, value)


def test_an_inject_file_outside_the_config_mount_still_reaches_the_container(
    tmp_path: Path,
) -> None:
    """Regression guard: with nothing mounting the repo-root `inputs/` a packaged profile
    names, the contained run resolves the value to a path that does not exist there and S7/S8
    lose the injected CVEs with no message."""
    repo = tmp_path / "repo"
    repo.mkdir()
    profile = _packaged_profile(tmp_path)
    inputs = tmp_path / "root" / "inputs"
    inputs.mkdir()
    feed = inputs / "known_cves.json"
    feed.write_text("[]\n")
    value = "../../../inputs/known_cves.json"

    spec = spec_from(_inject_cfg(cve_file=value), repo, {"--config": profile})

    assert inputs.resolve() in {m.source for m in spec.mounts}
    assert _reaches(spec, profile, value, feed)


def test_inject_files_in_one_directory_share_one_read_only_mount(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    profile = _packaged_profile(tmp_path)
    inputs = tmp_path / "root" / "inputs"
    (inputs / "deep").mkdir(parents=True)
    values = {
        "cve_file": "../../../inputs/known_cves.json",
        "controls_file": "../../../inputs/design_controls.yaml",
        "cmdb_file": "../../../inputs/deep/cmdb.csv",
    }
    for value in values.values():
        (profile.parent / value).write_text("x\n")

    spec = spec_from(_inject_cfg(**values), repo, {"--config": profile})

    added = [m for m in spec.mounts if m.source == inputs.resolve()]
    assert len(added) == 1
    assert not added[0].writable
    assert len(spec.mounts) == 4  # repo, state, config parent, the one mount `inputs/` needs
    for key, value in values.items():
        assert _reaches(spec, profile, value, (profile.parent / value).resolve()), key


def test_inject_inputs_in_sibling_directories_each_get_their_own_mount(tmp_path: Path) -> None:
    """Regression guard: `_inject_ancestor`'s two-sided `commonpath` derived the shared
    PARENT of the two feed directories and mounted that instead -- a host directory neither
    input needs, and one the per-input path never produces."""
    repo = tmp_path / "repo"
    repo.mkdir()
    profile = _packaged_profile(tmp_path)
    shared = tmp_path / "users"
    alice = shared / "alice" / "feeds"
    bob = shared / "bob" / "feeds"
    alice.mkdir(parents=True)
    bob.mkdir(parents=True)
    (alice / "known_cves.json").write_text("[]\n")
    (bob / "design_controls.yaml").write_text("controls: []\n")

    spec = spec_from(
        _inject_cfg(
            cve_file=str(alice / "known_cves.json"),
            controls_file=str(bob / "design_controls.yaml"),
        ),
        repo,
        {"--config": profile},
    )

    sources = {m.source for m in spec.mounts}
    assert shared.resolve() not in sources
    assert {alice.resolve(), bob.resolve()} <= sources


def test_an_inject_file_inside_the_config_directory_gets_no_second_mount(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    profile = _packaged_profile(tmp_path)
    (profile.parent / "inputs").mkdir()
    policy = profile.parent / "inputs" / "remediation_policy.yaml"
    policy.write_text("rules: []\n")
    value = "./inputs/remediation_policy.yaml"

    spec = spec_from(_inject_cfg(policy_file=value), repo, {"--config": profile})

    assert len(spec.mounts) == 3  # repo, state, config parent -- the file rides the last one
    assert _reaches(spec, profile, value, policy)


def test_a_missing_inject_file_is_noted_and_earns_no_mount(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Optional enrichment, so the run proceeds -- but a named input that is not there is said
    out loud rather than discovered as a quietly emptier chain analysis. A NOTE, not a WARN:
    a host run injects nothing for it either, and every shipped profile names such inputs."""
    repo = tmp_path / "repo"
    repo.mkdir()
    profile = _packaged_profile(tmp_path)

    spec = spec_from(
        _inject_cfg(cve_file="../../../inputs/known_cves.json"), repo, {"--config": profile}
    )

    assert len(spec.mounts) == 3
    err = capsys.readouterr().err
    assert "NOTE: sandbox: inject input(s) absent" in err
    assert "WARN: sandbox: inject" not in err
    assert "inject.cve_file=../../../inputs/known_cves.json" in err


def test_an_inject_file_in_the_home_directory_is_never_mounted_as_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The breadth rule preflight enforces wins over carrying the input: a `$HOME` bind hands
    the container every key, credential and profile the invoking user owns."""
    home = tmp_path / "home"
    (home / "feeds").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    repo = tmp_path / "repo"
    repo.mkdir()
    profile = _packaged_profile(tmp_path)
    loose = home / "known_cves.json"
    loose.write_text("[]\n")
    nested = home / "feeds" / "design_controls.yaml"
    nested.write_text("controls: []\n")

    spec = spec_from(
        _inject_cfg(cve_file=str(loose), controls_file=str(nested)), repo, {"--config": profile}
    )

    sources = {m.source for m in spec.mounts}
    assert home.resolve() not in sources
    assert nested.parent.resolve() in sources
    assert "inject.cve_file" in capsys.readouterr().err
    assert _reaches(spec, profile, str(nested), nested)


def test_an_inject_value_resolving_to_the_container_root_is_refused_not_mounted_over(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A value with more `..` than the container config dir has depth lands at `/`; binding a
    host directory there would shadow the image's own filesystem."""
    repo = tmp_path / "repo"
    repo.mkdir()
    profile = _packaged_profile(tmp_path)
    feed = tmp_path / "root" / "known_cves.json"
    feed.write_text("[]\n")
    value = "../../known_cves.json"

    spec = spec_from(_inject_cfg(cve_file=value), repo, {"--config": profile})

    assert _contained_path(spec, profile, value) == "/known_cves.json"
    assert Path("/") not in {m.target for m in spec.mounts}
    assert len(spec.mounts) == 3
    assert "inject.cve_file" in capsys.readouterr().err


def test_an_absolute_inject_path_is_mounted_where_the_container_will_look(tmp_path: Path) -> None:
    from vvaharness.backends.sandbox.models import Mount

    repo = tmp_path / "repo"
    repo.mkdir()
    profile = _packaged_profile(tmp_path)
    feeds = tmp_path / "feeds"
    feeds.mkdir()
    feed = feeds / "known_cves.json"
    feed.write_text("[]\n")

    spec = spec_from(_inject_cfg(cve_file=str(feed)), repo, {"--config": profile})

    assert Mount(source=feeds.resolve(), target=feeds.resolve(), writable=False) in spec.mounts
    assert _reaches(spec, profile, str(feed), feed)


def test_an_inject_block_is_read_off_the_config_as_written() -> None:
    cfg = _inject_cfg(cve_file="  ../inputs/known_cves.json  ", cmdb_file="")
    assert cfg.inject == {"cve_file": "../inputs/known_cves.json"}
    assert load_sandbox_config(Config({"sandbox": {"via": "docker"}})).inject == {}


def test_an_inject_value_landing_on_a_system_directory_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The target is derived from where the contained run looks, so it can name the image's own
    filesystem; a read-only bind over `/etc` breaks the run instead of enriching it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    profile = _packaged_profile(tmp_path)
    etc = profile.parent.parent / "etc"
    etc.mkdir()
    feed = etc / "known_cves.json"
    feed.write_text("[]\n")
    value = "../etc/known_cves.json"

    spec = spec_from(_inject_cfg(cve_file=value), repo, {"--config": profile})

    assert _contained_path(spec, profile, value) == "/etc/known_cves.json"
    assert Path("/etc") not in {m.target for m in spec.mounts}
    assert len(spec.mounts) == 3
    assert "inject.cve_file" in capsys.readouterr().err


def test_the_host_paths_note_maps_each_container_path_the_run_printed(tmp_path: Path) -> None:
    """A contained run prints `/workspace/...` and `/vvaharness-state/...`; the note says what
    each is here, once per top-level mount, and a scan's says how to resume from this machine."""
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    spec = spec_from(_cfg(), repo, {})
    note = host_paths_note(spec.mounts, "scan")
    lines = note.splitlines()
    assert lines[0].startswith("  NOTE: sandbox:")
    assert any(line.split() == [str(REPO_TARGET), str(repo.resolve())] for line in lines)
    assert any(line.split()[:1] == [str(STATE_TARGET)] for line in lines)
    assert "/workspace/.git" not in note
    assert "re-run the same command here with --resume" in note
    assert "--resume" not in host_paths_note(spec.mounts, "remediate")


def _reference_db(path: Path, tables: tuple[str, ...] | None = None) -> Path:
    """A SQLite file holding *tables*, by default every table `vvaharness setup` creates."""
    from vvaharness.orchestrator.store.reference import TABLES

    path.parent.mkdir(parents=True, exist_ok=True)
    names = tables if tables is not None else (*(name for name, _ in TABLES), "meta")
    with closing(sqlite3.connect(path)) as con:
        for name in names:
            con.execute(f"CREATE TABLE {name} (x TEXT)")
        con.commit()
    return path


@pytest.fixture
def scratch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """This test's own temp directory, so the copy directories it leaves behind can be counted."""
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    return scratch


def test_a_contained_run_is_given_a_copy_of_the_reference_db_never_the_original(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scratch: Path,
) -> None:
    """Regression guard: the container's HOME is tmpfs, so the default DB path did not exist
    there and every contained run ran without MITRE data. The run gets a copy, as the one file."""
    repo = tmp_path / "repo"
    repo.mkdir()
    original = _reference_db(tmp_path / "custom" / "mitre.db")
    (original.parent / "beside.txt").write_text("not for the container\n")
    monkeypatch.setenv("VVAHARNESS_MITRE_DB", str(original))

    with reference_copy() as copy:
        assert copy is not None
        assert copy.read_bytes() == original.read_bytes()
        assert copy.stat().st_mode & 0o777 == 0o644
        spec = spec_from(_cfg(SandboxFs.READ_ONLY), repo, {}, reference=copy)
        # The copy's private directory is mounted (a single-file bind with a space in its path
        # is empty on Docker Desktop), and it holds the copy and nothing else.
        mount = next(m for m in spec.mounts if m.target == REFERENCE_TARGET.parent)
        assert mount.source == copy.parent
        assert [p.name for p in copy.parent.iterdir()] == [copy.name]
        assert not mount.writable
        sources = {m.source for m in spec.mounts}
        assert original not in sources
        assert original.parent not in sources
    assert not copy.exists()
    assert list(scratch.iterdir()) == []


def test_no_reference_db_on_the_host_mounts_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scratch: Path,
) -> None:
    """The contained run then warns and continues, exactly as a host run without one does."""
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setenv("VVAHARNESS_MITRE_DB", str(tmp_path / "absent.db"))

    with reference_copy() as copy:
        assert copy is None
        spec = spec_from(_cfg(), repo, {}, reference=copy)
    assert not {REFERENCE_TARGET, REFERENCE_TARGET.parent} & {m.target for m in spec.mounts}
    assert list(scratch.iterdir()) == []


def test_a_reference_db_inside_the_state_directory_still_reaches_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scratch: Path,
) -> None:
    """No mount may come from inside the state directory, and `VVAHARNESS_STATE_DIR=~/.vvaharness`
    puts the default DB there. The copy is mounted, so the run is neither refused nor without it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    state = tmp_path / "state"
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(state))
    monkeypatch.setenv("VVAHARNESS_MITRE_DB",
                       str(_reference_db(state / "reference" / "mitre.db")))

    with reference_copy() as copy:
        assert copy is not None
        spec = spec_from(_cfg(), repo, {}, reference=copy)
        assert _targets(spec)[str(REFERENCE_TARGET.parent)] == "ro"


@pytest.mark.parametrize(
    "make",
    [
        pytest.param(lambda p: (p.parent.mkdir(parents=True), p.write_text("PRIVATE KEY\n")),
                     id="not-sqlite"),
        pytest.param(lambda p: _reference_db(p, ("runs", "findings")), id="another-sqlite-db"),
    ],
)
def test_a_file_that_is_not_the_reference_db_never_reaches_the_container(
    make, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scratch: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A mis-set VVAHARNESS_MITRE_DB naming a key, or the state DB holding every target's
    findings (a SQLite file too, so the header alone cannot tell), must not be shown to an
    untrusted target. The run continues without MITRE data, and says why."""
    wrong = tmp_path / "elsewhere" / "file"
    make(wrong)
    monkeypatch.setenv("VVAHARNESS_MITRE_DB", str(wrong))

    with reference_copy() as copy:
        assert copy is None
    err = capsys.readouterr().err
    assert "is not a MITRE reference database" in err
    assert f"VVAHARNESS_MITRE_DB={wrong}" in err
    assert list(scratch.iterdir()) == []


def test_the_host_paths_note_leaves_out_the_deleted_reference_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scratch: Path,
) -> None:
    """The note prints after the run, when the copy it would name is already gone."""
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setenv("VVAHARNESS_MITRE_DB", str(_reference_db(tmp_path / "ref" / "mitre.db")))
    with reference_copy() as copy:
        spec = spec_from(_cfg(), repo, {}, reference=copy)
    assert str(REFERENCE_TARGET) not in host_paths_note(spec.mounts, "scan")


# ── model routes the image cannot run ─────────────────────────────────────────

def _routed(**models: object) -> Config:
    return Config({"sandbox": {"via": "docker"}, "models": models})


def test_the_image_cannot_run_a_cli_role_or_s11_on_sdk() -> None:
    """The image has no `claude` CLI: `via: cli` runs it, and S11 on `via: sdk` resolves it on
    PATH. A role naming no `via:` is a `cli` role, so it is caught too, bare string or not."""
    cfg = _routed(
        deepdive={"id": "claude-opus-4-7", "via": "cli"},
        verify={"id": "claude-haiku-4-5"},
        threatmodel="claude-sonnet-4-6",
        validate={"orchestrator": {"id": "claude-opus-4-7", "via": "sdk"}},
    )
    assert image_unrunnable_roles(cfg) == {
        "deepdive": "cli", "verify": "", "threatmodel": "", "validate": "sdk"}


def test_the_image_runs_sdk_deepagents_and_openai_roles() -> None:
    """`claude-agent-sdk` carries its own CLI for every stage but S11."""
    cfg = _routed(
        deepdive={"id": "claude-opus-4-7", "via": "sdk"},
        verify={"id": "claude-haiku-4-5", "via": "deepagents"},
        chain={"id": "gpt-5", "via": "openai"},
        validate={"orchestrator": {"id": "claude-opus-4-7", "via": "deepagents"}},
    )
    assert image_unrunnable_roles(cfg) == {}


def test_the_route_message_names_each_role_and_the_ways_out() -> None:
    message = image_route_message({"deepdive": "cli", "verify": ""})
    assert "models.deepdive (via: cli)" in message
    assert "models.verify (no via:, so cli)" in message
    assert "the image has no `claude` CLI" in message
    assert "via: deepagents" in message and "via: sdk" in message and "via: openai" in message
    assert "--no-sandbox" in message
    assert "Install" not in message


def test_the_route_message_does_not_offer_sdk_for_s11() -> None:
    """S11 on `via: sdk` needs the CLI too, so `sdk` is no way out for it."""
    message = image_route_message({"validate": "sdk"})
    assert "or via: openai (S11 runs the `claude` CLI on via: sdk too)" in message
    assert "via: sdk or via: openai" not in message
