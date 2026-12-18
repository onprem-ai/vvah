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

"""The derived run plan, and the knob validation in front of it. No daemon needed."""

from __future__ import annotations

from pathlib import Path

import pytest

from vvaharness.backends.sandbox.docker import egress, policy, preflight
from vvaharness.backends.sandbox.models import (
    EgressMode,
    Mount,
    SandboxConfigError,
    SandboxLevel,
    SandboxNetwork,
    SandboxSpec,
    SandboxUnavailableError,
    is_over_broad,
)

_IMAGE = "vvaharness-sandbox:local"
_SOCKET_VOLUME = "vvaharness-egress-socket-test"


def _spec(tmp_path: Path, level: SandboxLevel = SandboxLevel.WORKSPACE_WRITE, **kw) -> SandboxSpec:
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    return SandboxSpec(
        level=level,
        mounts=(Mount(source=repo, target=Path("/workspace"), writable=True),),
        image=_IMAGE,
        workdir=Path("/workspace"),
        **kw,
    )


def _kwargs(tmp_path: Path, level: SandboxLevel = SandboxLevel.WORKSPACE_WRITE) -> dict:
    spec = _spec(tmp_path, level)
    return policy.derive(spec, preflight.check(spec)).container_kwargs()


def test_the_rootfs_is_read_only_at_every_level(tmp_path: Path) -> None:
    """Nothing in the pipeline writes to the rootfs; the level governs the repo mount instead."""
    for level in (SandboxLevel.READ_ONLY, SandboxLevel.WORKSPACE_WRITE, SandboxLevel.NO_NETWORK):
        assert _kwargs(tmp_path, level)["read_only"] is True


def test_scratch_is_tmpfs_and_sized_explicitly(tmp_path: Path) -> None:
    """A read-only rootfs breaks anything writing to /tmp or HOME, and Docker's own tmpfs
    default is 64 MB -- far too small for a scan's temporary files."""
    tmpfs = _kwargs(tmp_path)["tmpfs"]
    assert set(tmpfs) == {"/tmp", policy.CONTAINER_HOME}
    assert all(value == "size=1g,noexec,nosuid,nodev" for value in tmpfs.values())


def test_privileges_are_dropped_and_cannot_be_regained(tmp_path: Path) -> None:
    kwargs = _kwargs(tmp_path)
    assert kwargs["cap_drop"] == ["ALL"]
    assert kwargs["security_opt"] == ["no-new-privileges:true"]


def test_processes_are_bounded_and_pid_one_is_real(tmp_path: Path) -> None:
    kwargs = _kwargs(tmp_path)
    assert kwargs["pids_limit"] == 4096
    assert kwargs["init"] is True


def test_memory_and_cpu_are_unset_unless_asked_for(tmp_path: Path) -> None:
    """Guessing a machine's capacity OOM-kills legitimate scans; tmpfs_size already bounds
    in-memory writes, so these stay operator knobs."""
    kwargs = _kwargs(tmp_path)
    assert "mem_limit" not in kwargs
    assert "nano_cpus" not in kwargs


def test_only_no_network_removes_the_egress_path(tmp_path: Path) -> None:
    assert _kwargs(tmp_path, SandboxLevel.NO_NETWORK)["network_mode"] == "none"
    assert _kwargs(tmp_path, SandboxLevel.WORKSPACE_WRITE)["network_mode"] == "bridge"


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        (EgressMode.NONE, "none"),
        (EgressMode.MEDIATED, "none"),
        (EgressMode.OPEN, "bridge"),
        (EgressMode.EV_BRIDGE, "bridge"),
    ],
)
def test_the_network_mode_follows_the_egress_axis_alone(
    tmp_path: Path, mode: EgressMode, expected: str
) -> None:
    """Regression guard for `none`/`mediated`: the mode was ALSO derived from the
    sandbox level, and nothing made the two agree -- a spec whose network says `none` but whose
    level says `workspace-write` got the open bridge, i.e. the egress it asked to be without."""
    spec = _spec(tmp_path, SandboxLevel.WORKSPACE_WRITE, network=SandboxNetwork(mode=mode))
    assert policy.derive(spec, preflight.check(spec)).network_mode == expected


def test_the_host_network_is_never_a_derived_mode(tmp_path: Path) -> None:
    """Host networking would put the container on the host's own stack, undoing containment."""
    for mode in EgressMode:
        spec = _spec(tmp_path, network=SandboxNetwork(mode=mode))
        assert policy.derive(spec, preflight.check(spec)).network_mode in {"bridge", "none"}


def test_two_mounts_of_one_host_directory_are_refused(tmp_path: Path) -> None:
    """Regression guard: the bind table is keyed by host source, so the second mount
    silently replaced the first and the forwarded argv named a target nothing mounted."""
    repo = tmp_path / "repo"
    repo.mkdir()
    spec = SandboxSpec(
        level=SandboxLevel.WORKSPACE_WRITE,
        mounts=(
            Mount(source=repo, target=Path("/workspace"), writable=True),
            Mount(source=repo, target=Path("/vvaharness-state"), writable=True),
        ),
        image=_IMAGE,
        workdir=Path("/workspace"),
    )
    with pytest.raises(SandboxUnavailableError, match="only be bound at one place"):
        preflight.check(spec)


def test_the_same_mount_twice_is_not_a_collision(tmp_path: Path) -> None:
    """Only a second TARGET is unrepresentable; an exactly repeated mount is just a duplicate."""
    repo = tmp_path / "repo"
    repo.mkdir()
    mount = Mount(source=repo, target=Path("/workspace"), writable=True)
    spec = SandboxSpec(
        level=SandboxLevel.WORKSPACE_WRITE,
        mounts=(mount, mount),
        image=_IMAGE,
        workdir=Path("/workspace"),
    )
    preflight.check(spec)  # must not raise


def test_one_bind_declared_both_read_only_and_writable_is_refused(tmp_path: Path) -> None:
    """Regression guard: the pair collapsed to whichever mode came LAST, so a duplicate
    silently upgraded a read-only repo mount to rw (and downgraded it in the other order)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    spec = SandboxSpec(
        level=SandboxLevel.WORKSPACE_WRITE,
        mounts=(
            Mount(source=repo, target=Path("/workspace"), writable=False),
            Mount(source=repo, target=Path("/workspace"), writable=True),
        ),
        image=_IMAGE,
        workdir=Path("/workspace"),
    )
    with pytest.raises(SandboxUnavailableError, match="both read-only and writable"):
        preflight.check(spec)


def test_two_host_directories_claiming_one_target_are_refused(tmp_path: Path) -> None:
    """Regression guard: only the source side was checked, so this reached the daemon as
    an opaque 'Duplicate mount point' create failure instead of a typed refusal."""
    repo = tmp_path / "repo"
    repo.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    spec = SandboxSpec(
        level=SandboxLevel.WORKSPACE_WRITE,
        mounts=(
            Mount(source=repo, target=Path("/workspace"), writable=True),
            Mount(source=other, target=Path("/workspace"), writable=True),
        ),
        image=_IMAGE,
        workdir=Path("/workspace"),
    )
    with pytest.raises(SandboxUnavailableError, match="two different host directories"):
        preflight.check(spec)


def test_the_sidecar_plan_reuses_the_scan_containers_hardening(tmp_path: Path) -> None:
    """The proxy parses attacker-influenced CONNECT traffic, so it is created through the same
    `container_kwargs` rather than a hand-written, weaker set."""
    scan = _kwargs(tmp_path)
    sidecar = policy.derive_sidecar(
        conf_dir=str(tmp_path), socket_volume=_SOCKET_VOLUME, labels={"k": "v"}
    ).container_kwargs()
    for key in ("read_only", "cap_drop", "security_opt", "init", "detach"):
        assert sidecar[key] == scan[key], key
    assert sidecar["network_mode"] == "bridge"
    assert sidecar["command"] == list(egress.sidecar_command())
    assert sidecar["command"][1].endswith("squid -N -d 1 -f /vvaharness-egress/squid.conf")
    assert sidecar["volumes"][_SOCKET_VOLUME] == {"bind": egress.SOCKET_TARGET, "mode": "rw"}
    assert sidecar["pids_limit"] > 0
    assert "mem_limit" not in sidecar


def test_the_sidecars_process_limit_outlasts_a_connection_burst(tmp_path: Path) -> None:
    """Regression guard: with a process limit of 256, a burst of connections (two socat
    children per tunnel) made fork fail, the socat bridge exited, and every later model
    call in the run was reset."""
    sidecar = policy.derive_sidecar(
        conf_dir=str(tmp_path), socket_volume=_SOCKET_VOLUME, labels={}
    ).container_kwargs()
    assert sidecar["pids_limit"] >= 4096


@pytest.mark.parametrize(("uid", "gid"), [(0, 0), (501, 20)])
def test_the_sidecars_uid_is_fixed_and_never_the_invokers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, uid: int, gid: int
) -> None:
    """Regression guard for the [501-20] row only: the sidecar borrowed the host
    identity. The [0-0] row passed either way, because the old `os.getuid() or 65534` already
    answered 65534 for root -- what the fix removes is the COUPLING to the invoker's uid, not the
    root case. It writes no bind mount, so it has no uid to inherit for ownership."""
    monkeypatch.setattr(policy.os, "getuid", lambda: uid)
    monkeypatch.setattr(policy.os, "getgid", lambda: gid)
    sidecar = policy.derive_sidecar(
        conf_dir=str(tmp_path), socket_volume=_SOCKET_VOLUME, labels={}
    ).container_kwargs()
    assert sidecar["user"] == "65534:65534"
    # The scan container's uid is unchanged: it exists so bind-mounted output is owned right.
    assert policy.derive(_spec(tmp_path), preflight.check(_spec(tmp_path))).user == f"{uid}:{gid}"


def test_the_sidecars_scratch_is_writable_by_that_fixed_uid(tmp_path: Path) -> None:
    """squid writes its cache.log under /var/log/squid, and 65534 is a uid the proxy image never
    provisioned those directories for -- so the tmpfs mode is stated rather than defaulted."""
    sidecar = policy.derive_sidecar(
        conf_dir=str(tmp_path), socket_volume=_SOCKET_VOLUME, labels={}
    ).container_kwargs()
    assert set(sidecar["tmpfs"]) >= {"/var/log/squid", "/var/spool/squid", "/var/run"}
    for options in sidecar["tmpfs"].values():
        assert "mode=1777" in options
        assert "size=" in options


@pytest.mark.parametrize(
    ("mode", "copied"),
    [
        (EgressMode.NONE, False),
        (EgressMode.MEDIATED, False),
        (EgressMode.OPEN, True),
        (EgressMode.EV_BRIDGE, True),
    ],
)
def test_the_docker_client_proxies_reach_only_an_unrestricted_run(
    tmp_path: Path, mode: EgressMode, copied: bool
) -> None:
    """Regression guard: docker-py adds the Docker client config's proxies, credentials
    included, to every container unless told not to, so under `none` and `mediated` they reached
    the target past the env policy."""
    spec = _spec(tmp_path, network=SandboxNetwork(mode=mode))
    kwargs = policy.derive(spec, preflight.check(spec)).container_kwargs()
    assert kwargs["use_config_proxy"] is copied


def test_the_sidecar_never_gets_the_docker_client_proxies(tmp_path: Path) -> None:
    """Its own plan's mode is `open` (it sits on the default bridge), so the opt-out is stated on
    the plan rather than read off that mode; squid reads no env, so they would only sit there."""
    sidecar = policy.derive_sidecar(
        conf_dir=str(tmp_path), socket_volume=_SOCKET_VOLUME, labels={}
    ).container_kwargs()
    assert sidecar["use_config_proxy"] is False


def test_the_working_directory_and_home_describe_the_container(tmp_path: Path) -> None:
    """HOME must not be inherited from the host: the container has no /etc/passwd entry for the
    numeric uid, so an unset HOME resolves to '/' and every write there is refused."""
    kwargs = _kwargs(tmp_path)
    assert kwargs["working_dir"] == "/workspace"
    assert kwargs["environment"]["HOME"] == policy.CONTAINER_HOME


def test_the_command_is_empty_until_the_backend_supplies_argv(tmp_path: Path) -> None:
    """The image's ENTRYPOINT already carries `python3 -m vvaharness`."""
    assert _kwargs(tmp_path)["command"] == []


def test_mount_modes_follow_writability(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    spec = SandboxSpec(
        level=SandboxLevel.READ_ONLY,
        mounts=(
            Mount(source=repo, target=Path("/workspace"), writable=False),
            Mount(source=state, target=Path("/vvaharness-state"), writable=True),
        ),
        image=_IMAGE,
        workdir=Path("/workspace"),
    )
    volumes = policy.derive(spec, preflight.check(spec)).container_kwargs()["volumes"]
    assert volumes[str(repo)] == {"bind": "/workspace", "mode": "ro"}
    assert volumes[str(state)] == {"bind": "/vvaharness-state", "mode": "rw"}


def test_operator_limits_override_the_derived_defaults(tmp_path: Path) -> None:
    spec = _spec(tmp_path, backend_options={"pids_limit": 512, "mem_limit": "4g"})
    kwargs = policy.derive(spec, preflight.check(spec)).container_kwargs()
    assert kwargs["pids_limit"] == 512
    assert kwargs["mem_limit"] == "4g"
    # An override of one knob must not discard the rest of the derived plan.
    assert kwargs["read_only"] is True
    assert kwargs["cap_drop"] == ["ALL"]


def test_the_timeout_rides_on_the_plan(tmp_path: Path) -> None:
    spec = _spec(tmp_path, timeout=120.0)
    assert policy.derive(spec, preflight.check(spec)).timeout == 120.0


def test_a_misspelled_knob_is_refused_not_ignored() -> None:
    with pytest.raises(SandboxConfigError, match="unknown sandbox.docker option"):
        preflight.limits_from({"pids_limits": 10})


def test_a_bare_knob_is_treated_as_absent() -> None:
    assert preflight.limits_from({"pids_limit": None}).pids_limit == 4096


def test_a_non_numeric_count_is_refused() -> None:
    with pytest.raises(SandboxConfigError, match="whole number greater than zero"):
        preflight.limits_from({"pids_limit": "many"})


def test_a_zero_count_is_refused() -> None:
    with pytest.raises(SandboxConfigError, match="greater than zero"):
        preflight.limits_from({"nano_cpus": 0})


def test_a_size_without_a_unit_is_refused() -> None:
    with pytest.raises(SandboxConfigError, match="Docker size string"):
        preflight.limits_from({"mem_limit": "4096"})


def test_a_yaml_string_number_still_coerces() -> None:
    assert preflight.limits_from({"pids_limit": "512"}).pids_limit == 512


def test_preflight_refuses_a_missing_mount_source(tmp_path: Path) -> None:
    spec = SandboxSpec(
        level=SandboxLevel.READ_ONLY,
        mounts=(Mount(source=tmp_path / "gone", target=Path("/workspace"), writable=False),),
        image=_IMAGE,
        workdir=Path("/workspace"),
    )
    with pytest.raises(SandboxUnavailableError, match="does not exist on this host"):
        preflight.check(spec)


def test_preflight_refuses_an_unset_image(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    spec = SandboxSpec(
        level=SandboxLevel.READ_ONLY,
        mounts=(Mount(source=repo, target=Path("/workspace"), writable=False),),
        image="  ",
        workdir=Path("/workspace"),
    )
    with pytest.raises(SandboxUnavailableError, match="sandbox.image is not set"):
        preflight.check(spec)


def test_a_unicode_digit_count_is_refused() -> None:
    """Regression guard: str.isdigit() is True for Arabic-Indic digits, so
    '٥' silently coerced to 5 instead of being refused like Docker's own CLI would."""
    with pytest.raises(SandboxConfigError, match="whole number greater than zero"):
        preflight.limits_from({"nano_cpus": "٥"})


def test_a_unicode_digit_size_is_refused() -> None:
    """Regression guard: '٥5g' passed _as_size unchanged and would reach
    Docker's daemon as a size string it cannot parse."""
    with pytest.raises(SandboxConfigError, match="Docker size string"):
        preflight.limits_from({"mem_limit": "٥5g"})


def test_a_zero_size_is_refused() -> None:
    """Regression guard: '0g' passed _as_size unchanged; Docker treats a
    zero-sized tmpfs as unbounded, the opposite of the operator's evident intent."""
    with pytest.raises(SandboxConfigError, match="Docker size string"):
        preflight.limits_from({"tmpfs_size": "0g"})


def test_preflight_refuses_a_filesystem_root_mount_source() -> None:
    """Regression guard: --repo / mounts the whole host fs rw; preflight only
    checked absolute-ness, '..', and existence, all of which '/' satisfies."""
    spec = SandboxSpec(
        level=SandboxLevel.READ_ONLY,
        mounts=(Mount(source=Path("/"), target=Path("/workspace"), writable=False),),
        image=_IMAGE,
        workdir=Path("/workspace"),
    )
    with pytest.raises(SandboxUnavailableError, match="filesystem root"):
        preflight.check(spec)


def test_preflight_refuses_a_home_directory_mount_source(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Regression guard: --scan-report ~/x mounts all of $HOME rw; a mount
    source equal to $HOME (including a doubled trailing slash, which Path already
    normalizes) was accepted."""
    monkeypatch.setenv("HOME", str(tmp_path))
    spec = SandboxSpec(
        level=SandboxLevel.READ_ONLY,
        # .resolve() mirrors what config.spec_from does to every mount source before
        # preflight ever sees it -- comparing an unresolved source to a resolved
        # Path.home() would spuriously pass on a host where the temp dir sits behind a
        # symlink (e.g. macOS /var -> /private/var).
        mounts=(Mount(source=tmp_path.resolve(), target=Path("/vvaharness-report"), writable=True),),
        image=_IMAGE,
        workdir=Path("/workspace"),
    )
    with pytest.raises(SandboxUnavailableError, match="home directory"):
        preflight.check(spec)


def test_shared_and_top_level_directories_are_over_broad(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Regression guard: only `/` and `$HOME` were caught, so `--scan-report /tmp/r.md`
    bound all of `/tmp` read-write and `--config /etc/x.yaml` bound `/etc`."""
    home = tmp_path / "users" / "someone"
    home.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    for broad in (Path("/tmp").resolve(), Path("/etc").resolve(), home.parent):
        assert is_over_broad(broad) is True, broad
    assert is_over_broad(home / "reports") is False
    assert is_over_broad(tmp_path / "elsewhere") is False
    assert is_over_broad(Path("/app")) is False        # a CI checkout root is a normal repo


def test_the_memoised_home_still_follows_a_moved_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """`is_over_broad` memoises the resolved home (it runs once per mount), so the cache has to be
    keyed on $HOME: a stale entry would refuse one operator's mount and accept another's HOME."""
    first = tmp_path / "home-a"
    second = tmp_path / "home-b"
    for home in (first, second):
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        assert is_over_broad(home.resolve()) is True
        assert is_over_broad((home / "out").resolve()) is False
    monkeypatch.setenv("HOME", str(first))
    assert is_over_broad(second.resolve()) is False


def test_a_narrow_report_directory_under_home_still_works(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The breadth guard must not over-refuse: a subdirectory of $HOME is not $HOME itself."""
    monkeypatch.setenv("HOME", str(tmp_path))
    report_dir = tmp_path / "out"
    report_dir.mkdir()
    spec = SandboxSpec(
        level=SandboxLevel.READ_ONLY,
        mounts=(Mount(source=report_dir.resolve(), target=Path("/vvaharness-report"), writable=True),),
        image=_IMAGE,
        workdir=Path("/workspace"),
    )
    preflight.check(spec)  # must not raise
