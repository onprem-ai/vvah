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

"""Argv path-remapping and env-allowlisting: pure functions, no daemon needed."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from vvaharness.backends.sandbox import register_sandbox
from vvaharness.backends.sandbox.entry import maybe_contain
from vvaharness.backends.sandbox.models import (
    CONTAINED_FLAG,
    IN_SANDBOX_ENV,
    REPO_HOST_PATH_ENV,
    Capability,
    EnvPolicy,
    Mount,
    SandboxEgress,
    SandboxSpec,
)
from vvaharness.backends.sandbox.remap import (
    filter_env,
    forwarded_argv,
    path_flags,
    remap_argv,
    remap_path,
    scan_flags,
)
from vvaharness.config import Config

_VIA = "fake-remap"

#: A nonce of the shape the gate mints (`secrets.token_hex(16)`). `forwarded_argv` does not
#: validate, but a short sample invites a copy-paste that `record_provenance` would refuse.
_NONCE = "ca" * 16

#: A run with open egress and no `sandbox.env_allowlist`: what crosses by default.
_OPEN = EnvPolicy(egress=SandboxEgress.OPEN)


def _allowing(*prefixes: str) -> EnvPolicy:
    """`_OPEN` with *prefixes* in `sandbox.env_allowlist`."""
    return EnvPolicy(egress=SandboxEgress.OPEN, allowlist=frozenset(prefixes))


class _Recorder:
    """A `Sandbox` that records what it was asked to run instead of running it."""

    argv: list[str] = []
    env: dict[str, str] = {}

    @property
    def capabilities(self) -> Capability:
        return Capability.CONFINE_READS | Capability.CONFINE_WRITES

    def preflight(self, spec: SandboxSpec) -> None:
        """Nothing to verify."""

    def run(self, argv: Sequence[str], env: Mapping[str, str], timeout: float | None) -> int:
        _Recorder.argv = list(argv)
        _Recorder.env = dict(env)
        return 0

    def teardown(self) -> None:
        """Nothing to release."""


register_sandbox(_VIA, _Recorder)


def _mounts(tmp_path: Path) -> tuple[Mount, ...]:
    repo = tmp_path / "repo"
    repo.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    return (
        Mount(source=repo, target=Path("/workspace"), writable=True),
        Mount(source=state, target=Path("/vvaharness-state"), writable=True),
    )


def _config_mount(tmp_path: Path) -> tuple[tuple[Mount, ...], Path]:
    """`_mounts` plus the `--config` parent mount FLAG_RULES derives, and the profile in it."""
    cfg_dir = tmp_path / "profiles"
    cfg_dir.mkdir()
    cfg = cfg_dir / "sandbox.yaml"
    cfg.write_text("sandbox:\n  via: docker\n", encoding="utf-8")
    mounts = (*_mounts(tmp_path),
              Mount(source=cfg_dir, target=Path("/vvaharness-config"), writable=False))
    return mounts, cfg


def test_remap_path_rewrites_a_path_under_a_mount(tmp_path: Path) -> None:
    mounts = _mounts(tmp_path)
    nested = str(mounts[0].source / "sub" / "file.py")
    assert remap_path(nested, mounts) == "/workspace/sub/file.py"


def test_remap_path_leaves_an_unmounted_path_untouched(tmp_path: Path) -> None:
    mounts = _mounts(tmp_path)
    outside = str(tmp_path / "elsewhere")
    assert remap_path(outside, mounts) == outside


def test_remap_path_picks_the_longest_matching_mount(tmp_path: Path) -> None:
    outer = tmp_path / "outer"
    outer.mkdir()
    inner = outer / "inner"
    inner.mkdir()
    mounts = (
        Mount(source=outer, target=Path("/outer"), writable=True),
        Mount(source=inner, target=Path("/inner"), writable=True),
    )
    assert remap_path(str(inner / "f.py"), mounts) == "/inner/f.py"


def test_remap_argv_rewrites_split_and_joined_flag_forms(tmp_path: Path) -> None:
    mounts = _mounts(tmp_path)
    repo_path = str(mounts[0].source)
    argv = ["scan", "--repo", repo_path, f"--config={repo_path}/c.yaml", "--verbose"]
    out = remap_argv(argv, mounts)
    assert out == ["scan", "--repo", "/workspace", "--config=/workspace/c.yaml", "--verbose"]


def test_filter_env_no_longer_stamps_the_sandbox_marker_itself() -> None:
    """Regression guard: remap.py:107 hardcoded `IN_SANDBOX_ENV = "1"`, so a stale host
    `VVAHARNESS_IN_SANDBOX=1` was indistinguishable from our own re-exec. The marker may
    only arrive in `forced`, carrying the gate's nonce."""
    kept = filter_env({"ANTHROPIC_API_KEY": "x"}, _OPEN, {}, ())
    assert IN_SANDBOX_ENV not in kept
    stamped = filter_env({}, _OPEN, {IN_SANDBOX_ENV: _NONCE}, ())
    assert stamped[IN_SANDBOX_ENV] == _NONCE


def test_filter_env_forced_values_beat_an_allowlisted_host_value() -> None:
    """The state dir must describe the container, so no host value may win over it."""
    env = {"VVAHARNESS_STATE_DIR": "/srv/vvah-state"}
    kept = filter_env(env, _OPEN,
                      {"VVAHARNESS_STATE_DIR": "/vvaharness-state"}, ())
    assert kept["VVAHARNESS_STATE_DIR"] == "/vvaharness-state"


def test_default_allowlist_carries_harness_settings_but_drops_host_path_names() -> None:
    """A host CA path would override what the image baked in with a path not present there."""
    env = {
        "VVAHARNESS_DEBUG": "1",
        "ANTHROPIC_API_KEY": "x",
        "SSL_CERT_FILE": "/etc/host/ca.pem",
        "REQUESTS_CA_BUNDLE": "/etc/host/ca.pem",
        "NODE_EXTRA_CA_CERTS": "/etc/host/ca.pem",
        "PYTHONPATH": "/host/lib",
        "VIRTUAL_ENV": "/host/.venv",
    }
    kept = filter_env(env, _OPEN, {}, ())
    assert kept["VVAHARNESS_DEBUG"] == "1"
    assert kept["ANTHROPIC_API_KEY"] == "x"
    for dropped in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
                    "PYTHONPATH", "VIRTUAL_ENV"):
        assert dropped not in kept


def test_langsmith_and_langchain_do_not_cross_by_default() -> None:
    """Regression guard: both prefixes crossed by default, so a contained run
    shipped traces (native ingest + OTLP) out of the container with no operator request."""
    env = {
        "LANGSMITH_API_KEY": "tracing-key-placeholder",
        "LANGCHAIN_TRACING_V2": "true",
        "LANGCHAIN_ENDPOINT": "https://api.smith.langchain.com",
        "ANTHROPIC_API_KEY": "x",
    }
    assert filter_env(env, _OPEN, {}, ()) == {"ANTHROPIC_API_KEY": "x"}


def test_a_launching_agent_session_and_a_git_token_do_not_cross_by_default() -> None:
    """Regression guard: the `CLAUDE_` prefix carried the launching coding agent's
    session variables into the container, and `GITHUB_TOKEN` crossed though nothing there uses
    it."""
    env = {
        "CLAUDE_CODE_MESSAGING_TOKEN": "t",
        "CLAUDE_CODE_SSE_PORT": "1",
        "CLAUDE_EFFORT": "x",
        "GITHUB_TOKEN": "g",
        "ANTHROPIC_API_KEY": "x",
    }
    assert filter_env(env, _OPEN, {}, ()) == {"ANTHROPIC_API_KEY": "x"}
    allowed = filter_env(env, _allowing("GITHUB_TOKEN"), {}, ())
    assert allowed["GITHUB_TOKEN"] == "g"


def test_an_operator_can_allowlist_tracing_back_in() -> None:
    """Tracing is opt-in, not forbidden: `sandbox.env_allowlist` re-opens the namespace."""
    env = {"LANGSMITH_API_KEY": "tracing-key-placeholder", "LANGSMITH_TRACING": "true"}
    kept = filter_env(env, _allowing("LANGSMITH_"), {}, ())
    assert kept == env


def test_a_stray_v1_tracing_var_never_crosses() -> None:
    """`LANGCHAIN_TRACING`/`LANGCHAIN_HANDLER` without v2 tracing makes langchain-core raise at
    callback setup (callbacks/manager.py:2492-2506), killing the contained run after full spend."""
    allow = _allowing("LANGCHAIN_")
    assert filter_env({"LANGCHAIN_TRACING": "1", "LANGCHAIN_HANDLER": "langchain"},
                      allow, {}, ()) == {}
    working = {"LANGCHAIN_TRACING_V2": "true", "LANGCHAIN_TRACING": "1"}
    assert filter_env(working, allow, {}, ()) == working


def test_allow_cwd_config_cannot_cross_into_the_container() -> None:
    """Regression guard: it crosses on the VVAHARNESS_ prefix, carrying a host
    operator's trust in their own cwd into a run whose config must be the one the gate passed."""
    env = {"VVAHARNESS_ALLOW_CWD_CONFIG": "1", "VVAHARNESS_DEBUG": "1"}
    kept = filter_env(env, _OPEN, {}, ())
    assert "VVAHARNESS_ALLOW_CWD_CONFIG" not in kept
    assert kept["VVAHARNESS_DEBUG"] == "1"


def test_a_host_path_value_is_remapped_when_mounted_and_dropped_when_not(tmp_path: Path) -> None:
    """Regression guard: prefix allowlisting alone let a host-path value cross as a
    container path that does not exist, overriding what the image configured."""
    mounts = _mounts(tmp_path)
    inside = mounts[0].source / "notes.md"
    inside.write_text("x", encoding="utf-8")
    outside = tmp_path / "pricing.json"
    outside.write_text("{}", encoding="utf-8")
    env = {
        "VVAHARNESS_PRICING_FILE": str(outside),
        "VVAHARNESS_DEBUG_LOG": str(inside),
        "VVAHARNESS_INGEST_URL": "https://ingest.example/api",
        "VVAHARNESS_EXTRA_DIR": "/opt/vvaharness-absent-7f3a",
        "ANTHROPIC_API_KEY": "model-key-not-a-path",
    }
    kept = filter_env(env, _OPEN, {}, mounts)
    assert "VVAHARNESS_PRICING_FILE" not in kept
    assert kept["VVAHARNESS_DEBUG_LOG"] == "/workspace/notes.md"
    assert kept["VVAHARNESS_INGEST_URL"] == "https://ingest.example/api"
    assert kept["VVAHARNESS_EXTRA_DIR"] == "/opt/vvaharness-absent-7f3a"
    assert kept["ANTHROPIC_API_KEY"] == "model-key-not-a-path"


def test_forwarded_argv_states_the_profile_after_the_original_arguments(tmp_path: Path) -> None:
    """Regression guard: with no explicit --config the contained run resolves
    against cwd (never the gate's cwd) and executes the image's packaged default instead.

    Pinned order: subcommand, the nonce pair, the original arguments,
    then `--config <remapped>` and the log flags."""
    mounts, cfg = _config_mount(tmp_path)
    out = forwarded_argv(
        ["scan", "--repo", str(mounts[0].source)], mounts, config_path=cfg, nonce=_NONCE,
    )
    assert out == ["scan", CONTAINED_FLAG, _NONCE, "--repo", "/workspace",
                   "--config", "/vvaharness-config/sandbox.yaml"]


def test_forwarded_argv_does_not_restate_an_explicit_config(tmp_path: Path) -> None:
    mounts, cfg = _config_mount(tmp_path)
    out = forwarded_argv(
        ["scan", f"--config={cfg}", "--repo", str(mounts[0].source)], mounts,
        config_path=cfg, nonce=_NONCE,
    )
    assert out == ["scan", CONTAINED_FLAG, _NONCE,
                   "--config=/vvaharness-config/sandbox.yaml", "--repo", "/workspace"]


def test_forwarded_argv_forwards_the_log_level_and_only_a_mounted_log_file(
    tmp_path: Path,
) -> None:
    """The log flags are consumed host-side before the gate, so the contained run is silent
    unless they are re-stated; an unmounted log path would be written inside the container."""
    mounts, cfg = _config_mount(tmp_path)
    mounted = forwarded_argv(
        ["scan", "--repo", str(mounts[0].source)], mounts, config_path=cfg, nonce=_NONCE,
        log_flags=["--log-level", "debug", "--log-file", str(mounts[1].source / "run.log")],
    )
    assert mounted[-6:] == ["--config", "/vvaharness-config/sandbox.yaml",
                            "--log-level", "debug", "--log-file", "/vvaharness-state/run.log"]
    dangling = forwarded_argv(
        ["scan", "--repo", str(mounts[0].source)], mounts, config_path=cfg, nonce=_NONCE,
        log_flags=["--log-level", "info", "--log-file", str(tmp_path / "elsewhere" / "run.log")],
    )
    assert dangling[-4:] == ["--config", "/vvaharness-config/sandbox.yaml",
                             "--log-level", "info"]


def _gate_config() -> Config:
    return Config({"sandbox": {"via": _VIA, "fs": "workspace-write", "egress": "open",
                               "image": "img:tag"}})


def test_the_gate_forces_the_repo_host_path_and_forwards_the_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard (gate side): the contained run knew neither the host
    target path (every target hashed to sha256("/workspace")) nor which profile chose it."""
    monkeypatch.delenv(IN_SANDBOX_ENV, raising=False)
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(state))
    repo = tmp_path / "appA"
    repo.mkdir()
    cfg_dir = tmp_path / "profiles"
    cfg_dir.mkdir()
    cfg_file = cfg_dir / "p.yaml"
    cfg_file.write_text("sandbox:\n  via: fake-remap\n", encoding="utf-8")

    assert maybe_contain(
        ["scan", "--repo", str(repo), "--config", str(cfg_file)], _gate_config(), repo
    ) == 0
    assert _Recorder.env[REPO_HOST_PATH_ENV] == str(repo.resolve())
    assert _Recorder.env[IN_SANDBOX_ENV] != "1"
    assert len(_Recorder.env[IN_SANDBOX_ENV]) == 32
    assert _Recorder.argv[_Recorder.argv.index("--config") + 1] == "/vvaharness-config/p.yaml"
    assert _Recorder.argv[:2] == ["scan", CONTAINED_FLAG]


def test_the_gate_states_the_default_profile_the_argv_never_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression guard: an implicit profile did not travel at all, so the
    container re-resolved config and ran the image's packaged default.

    Also pins the end-order: `... --config <remapped>` then the captured log flags."""
    monkeypatch.delenv(IN_SANDBOX_ENV, raising=False)
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(state))
    repo = tmp_path / "appB"
    repo.mkdir()
    cfg_dir = tmp_path / "profiles"
    cfg_dir.mkdir()
    cfg_file = cfg_dir / "default.yaml"
    cfg_file.write_text("sandbox:\n  via: fake-remap\n", encoding="utf-8")
    monkeypatch.setattr("vvaharness.backends.sandbox.entry._default_config", lambda: cfg_file)

    assert maybe_contain(["scan", "--repo", str(repo)], _gate_config(), repo,
                         ["--log-level", "debug"]) == 0
    assert _Recorder.argv[3:] == ["--repo", "/workspace",
                                  "--config", "/vvaharness-config/default.yaml",
                                  "--log-level", "debug"]


def test_path_flags_reads_every_path_valued_flag_in_both_forms() -> None:
    argv = [
        "scan", "--repo", "/r", "--config=/c/p.yaml", "--workspace", "/w",
        "--scan-report=/s/report.md", "--verbose",
    ]
    assert path_flags(argv) == {
        "--repo": Path("/r"),
        "--config": Path("/c/p.yaml"),
        "--workspace": Path("/w"),
        "--scan-report": Path("/s/report.md"),
    }


def test_path_flags_ignores_a_flag_with_no_value() -> None:
    assert path_flags(["scan", "--repo"]) == {}


def test_scan_flags_reads_both_forms_and_lets_the_last_occurrence_win() -> None:
    """The one argv value-reader every other flag extraction is built on, so its rules
    (both spellings, last wins, the token after a split flag is consumed not re-examined, a
    valueless trailing flag contributes nothing) are pinned here rather than per caller."""
    argv = ["scan", "--config", "/a.yaml", "--repo=/r", "--config=/b.yaml", "--workspace"]
    assert scan_flags(argv, {"--config", "--repo"}) == {"--config": "/b.yaml", "--repo": "/r"}
    assert scan_flags(argv, {"--workspace"}) == {}
    assert scan_flags(argv, frozenset()) == {}
    # Consumed: re-examining would report /r, which is not what any mount or gate would see.
    assert scan_flags(["scan", "--repo", "--repo=/r"], {"--repo"}) == {"--repo": "--repo=/r"}


@pytest.mark.parametrize("argv", [["--repo", "/A", "--repo", "/B"], ["--repo=/A", "--repo=/B"]])
def test_every_repo_reader_agrees_on_a_repeated_repo(argv: list[str]) -> None:
    """Regression guard: `cli._paths._repo_from` was first-wins while the gate and
    argparse are last-wins, so `.env` and `--config` were judged against a target the run never
    scanned."""
    from vvaharness.cli import _paths
    from vvaharness.cli import _sandbox as cli_sandbox
    from vvaharness.orchestrator.entry import build_parser

    parsed = build_parser().parse_args(argv).repo
    assert _paths._repo_from(argv) == cli_sandbox._repo_from(argv) == str(parsed) == "/B"


def test_a_flag_value_is_consumed_even_when_it_looks_like_a_flag() -> None:
    """The mount layer must see one `--config` value per occurrence, whatever it looks like:
    treating the value as a second flag would mount a path argv never gave `--config`."""
    assert path_flags(["scan", "--config", "--repo", "/r"]) == {"--config": Path("--repo")}
    assert scan_flags(["scan", "--config", "--config=/b.yaml"], {"--config"}) == {
        "--config": "--config=/b.yaml"}


def test_ev_host_gateway_never_crosses_ambiently() -> None:
    """The EV gateway widens safety.check_allowed inside the container, so only the docker
    layer's per-run derivation (evnet.forced_env) may set it — never a host export."""
    kept = filter_env({"VVAHARNESS_EV_HOST_GATEWAY": "10.0.0.99", "VVAHARNESS_DEBUG": "1"},
                      _OPEN, {}, ())
    assert "VVAHARNESS_EV_HOST_GATEWAY" not in kept
    assert kept["VVAHARNESS_DEBUG"] == "1"


def test_image_identity_env_never_crosses_from_the_host() -> None:
    """The manifest's stale-image record reads VVAHARNESS_IMAGE_* from the image's baked ENV;
    a host value crossing as `-e` would override it and spoof the detector."""
    env = {"VVAHARNESS_IMAGE_VERSION": "9.9.9", "VVAHARNESS_IMAGE_GIT_SHA": "deadbee",
           "VVAHARNESS_DEBUG": "1"}
    kept = filter_env(env, _OPEN, {}, ())
    assert "VVAHARNESS_IMAGE_VERSION" not in kept
    assert "VVAHARNESS_IMAGE_GIT_SHA" not in kept
    assert kept["VVAHARNESS_DEBUG"] == "1"
