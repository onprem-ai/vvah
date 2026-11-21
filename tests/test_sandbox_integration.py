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

"""Docker-daemon-gated end-to-end layer for whole-invocation containment.

The rest of ``tests/test_sandbox_*.py`` is unit-level and monkeypatched; this file is the
anti-mock layer. Every test here drives a real seam — ``cli.main`` through the containment
gate, or ``DockerSandbox``/``docker.client``/``docker.evnet`` against a live daemon — and
asserts one containment property by observing the HOST side afterwards.

Gating, in order: the ``VVAHARNESS_LIVE_DOCKER_TESTS=1`` opt-in (the ``live_docker`` marker,
see ``conftest.py``), the ``docker`` distribution (an optional extra), a daemon that answers a
short-timeout ping, and the ``vvaharness-sandbox:local`` image present LOCALLY. Nothing here
ever builds or pulls an image — an absent one is a skip, exactly as ``require_image`` treats
it for a real run. The mediated tests need ``vvaharness-egress:local`` too and skip on their
own when it is absent. On a machine with none of this the whole module skips.

Model spend is zero by construction: every contained invocation runs a profile with
``step0.enabled: false`` / ``step1.auto_exclude: false`` and ``--stop-after s0
--skip-preflight --no-auto-step1``, so no stage reaches a backend. The network probes use the
image's ``python3`` with the entrypoint overridden, not the pipeline.

To run this for real:

    docker build -f docker/sandbox/Dockerfile -t vvaharness-sandbox:local .
    docker build -t vvaharness-egress:local - < docker/sandbox/egress.Dockerfile
    VVAHARNESS_LIVE_DOCKER_TESTS=1 python -m pytest tests/test_sandbox_integration.py -v

The tests start containers on the daemon this shell reaches, publish host-loopback ports, bind
one short-lived HTTP server on every interface, and the mediated test reaches example.com.
"""

from __future__ import annotations

import contextlib
import functools
import json
import socket
import sqlite3
import textwrap
import threading
import time
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

docker = pytest.importorskip("docker", reason="the sandbox extra (pip install '.[sandbox]')")

from docker.errors import DockerException, ImageNotFound  # noqa: E402
from requests.exceptions import ReadTimeout  # noqa: E402

import vvaharness.config  # noqa: E402
from vvaharness import cli  # noqa: E402
from vvaharness.backends.sandbox import config as sbconfig  # noqa: E402
from vvaharness.backends.sandbox.docker import client as daemon  # noqa: E402
from vvaharness.backends.sandbox.docker import egress, evnet  # noqa: E402
from vvaharness.backends.sandbox.docker.backend import DockerSandbox  # noqa: E402
from vvaharness.backends.sandbox.models import (  # noqa: E402
    EV_HOST_GATEWAY_ENV,
    EgressGrant,
    SandboxConfig,
    SandboxEgress,
    SandboxFs,
)
from vvaharness.orchestrator import store as _store  # noqa: E402
from vvaharness.orchestrator.checkpoints import run_id_for  # noqa: E402

pytestmark = pytest.mark.live_docker

#: The tag the shipped profile names and docs tell operators to build. Never built here.
SANDBOX_IMAGE = "vvaharness-sandbox:local"

#: Bounds on every daemon interaction, so a wedged daemon cannot hang CI.
_PING_TIMEOUT = 5.0
_CONTAINED_SCAN_TIMEOUT = 300.0
_PROBE_TIMEOUT = 120.0
#: How long the host waits for the container's published OOB listener to answer.
_OOB_DEADLINE = 60.0
_OOB_POLL = 0.5

#: An allowlisted host and one that is deliberately absent from every allowlist. `.invalid`
#: is reserved (RFC 2606), so the refusal cannot be confused with a real reachable host.
_ALLOWED_HOST = "example.com"
_BLOCKED_HOST = "blocked.invalid"

_SHIPPED_SANDBOX_PROFILE = (
    Path(vvaharness.config.__file__).parent / "profiles" / "sandbox.yaml"
)


# ─────────────────────────────────────────────────────────────────────────────
# Gating.
# ─────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _Env:
    """What this machine can actually run, decided once per session."""

    reason: str | None
    egress_image: bool


@functools.cache
def _probe_environment() -> _Env:
    """Ping the daemon and look for the images, never acquiring either."""
    try:
        client = docker.from_env(timeout=_PING_TIMEOUT)
    except DockerException as exc:
        return _Env(f"no docker daemon reachable: {exc}", egress_image=False)
    present: dict[str, bool] = {}
    try:
        client.ping()
        for tag in (SANDBOX_IMAGE, egress.PROXY_IMAGE):
            try:
                client.images.get(tag)
                present[tag] = True
            except ImageNotFound:
                present[tag] = False
    except Exception as exc:  # noqa: BLE001 — any failure here means "not runnable"
        return _Env(f"docker daemon did not answer: {exc}", egress_image=False)
    finally:
        daemon.close(client)
    if not present[SANDBOX_IMAGE]:
        return _Env(
            f"sandbox image {SANDBOX_IMAGE} is not present locally; build it with "
            f"`docker build -f docker/sandbox/Dockerfile -t {SANDBOX_IMAGE} .`",
            egress_image=False,
        )
    return _Env(None, egress_image=present[egress.PROXY_IMAGE])


@pytest.fixture(autouse=True)
def _require_docker() -> None:
    """Skip every test in this module unless a daemon and the sandbox image are here."""
    reason = _probe_environment().reason
    if reason:
        pytest.skip(reason)


def _require_egress_image() -> None:
    """Skip one test unless the mediated-network sidecar image is tagged locally."""
    if not _probe_environment().egress_image:
        pytest.skip(
            f"mediated-network sidecar image {egress.PROXY_IMAGE} is not present locally; "
            f"docker build -t {egress.PROXY_IMAGE} - < docker/sandbox/egress.Dockerfile"
        )


# ─────────────────────────────────────────────────────────────────────────────
# Fixture repo, profile, and state directory.
# ─────────────────────────────────────────────────────────────────────────────


def _fixture_repo(tmp_path: Path) -> Path:
    """A two-file target, small enough that S0 is instant and nothing needs a model."""
    repo = tmp_path / "tiny-target"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import os\n\n\ndef handle(cmd):\n    os.system(cmd)\n", encoding="utf-8")
    (repo / "util.py").write_text("SALT = 'static'\n", encoding="utf-8")
    return repo


def _tree(root: Path) -> dict[str, bytes]:
    """Every file under *root* by relative path, so a stray in-target write is visible."""
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _profile(tmp_path: Path, **sandbox: object) -> Path:
    """The shipped sandbox profile with the model-driven stages switched off.

    Derived from the packaged profile rather than hand-written, so every key the loader
    expects stays present and correct; only the four stage switches and the `sandbox:` axes
    move. `step0.enabled: false` is what makes `--stop-after s0` cost nothing — S0's
    `callgraph_detection: llm` otherwise calls a model before the stop takes effect.
    """
    data = yaml.safe_load(_SHIPPED_SANDBOX_PROFILE.read_text(encoding="utf-8"))
    data["step0"]["enabled"] = False
    data["step1"]["auto_exclude"] = False
    data["step_remediate"]["enabled"] = False
    data["step_validate"]["enabled"] = False
    data["sandbox"]["timeout_seconds"] = _CONTAINED_SCAN_TIMEOUT
    # Grants belong to `scoped` alone, and any other egress refuses them.
    if sandbox.get("egress", "scoped") != "scoped":
        data["sandbox"].pop("egress_grants", None)
    data["sandbox"].update(sandbox)
    cfg_dir = tmp_path / "profile"
    cfg_dir.mkdir()
    path = cfg_dir / "config.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


@pytest.fixture
def state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A per-test state root; the target's `contained/<run_id>` subtree is mounted rw into the
    container and read back here after."""
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("VVAHARNESS_STATE_DIR", str(state))
    return state


@pytest.fixture(autouse=True)
def _no_host_dotenv(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the developer's real `.env` out of an in-process `cli.main()`.

    `cli.main` loads it on every invocation, which would arm EV (or repoint a base_url)
    for a test written for neither — the same leak conftest's `_no_ambient_ev_config`
    closes for the rest of the suite.
    """
    monkeypatch.setattr(cli, "_load_dotenv", lambda *a, **kw: None)


def _sandbox_cfg(
    *,
    fs: SandboxFs = SandboxFs.READ_ONLY,
    egress_axis: SandboxEgress = SandboxEgress.NONE,
    egress_allowlist: tuple[str, ...] = (),
) -> SandboxConfig:
    """A typed `sandbox:` block for the tests that derive a spec instead of running the CLI."""
    return SandboxConfig(
        via="docker",
        fs=fs,
        egress=egress_axis,
        image=SANDBOX_IMAGE,
        env_allowlist=(),
        timeout_seconds=_PROBE_TIMEOUT,
        backend_options={},
        egress_allowlist=egress_allowlist,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Host-side readers for what the contained run left behind.
# ─────────────────────────────────────────────────────────────────────────────


def _subtree(state: Path, run_id: str) -> Path:
    """The target's own state root, the only part of *state* its container is given."""
    return state / "contained" / run_id


def _artifacts_root(state: Path, run_id: str, keyed: str | None = None) -> Path:
    """`artifacts/<keyed or run_id>` inside *run_id*'s subtree."""
    return _subtree(state, run_id) / "artifacts" / (keyed or run_id)


def _sole_instance_dir(state: Path, run_id: str) -> Path:
    """The single `artifacts/<run_id>/<instance_id>/` the run created in its subtree."""
    root = _artifacts_root(state, run_id)
    assert root.is_dir(), f"no artifacts dir for run_id {run_id} under {state}"
    instances = sorted(p for p in root.iterdir() if p.is_dir())
    assert len(instances) == 1, f"expected one instance dir, got {instances}"
    return instances[0]


def _manifest(instance_dir: Path) -> dict:
    found = sorted(instance_dir.glob("run_manifest_*.json"))
    assert found, f"no run manifest under {instance_dir}"
    return json.loads(found[-1].read_text(encoding="utf-8"))


def _query(state: Path, sql: str, params: tuple = ()) -> list[tuple]:
    """Read the state DB the contained run wrote, read-only so the test cannot alter it."""
    db = state / "vvaharness.db"
    assert db.is_file(), f"contained run wrote no state DB under {state}"
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        return con.execute(sql, params).fetchall()
    finally:
        con.close()


# ─────────────────────────────────────────────────────────────────────────────
# Container helpers. Every wait carries a deadline.
# ─────────────────────────────────────────────────────────────────────────────


def _run_probe(
    client: docker.DockerClient,
    image: str,
    kwargs: dict,
    *,
    timeout: float = _PROBE_TIMEOUT,
) -> tuple[int, str]:
    """Run one throwaway probe container to completion and return (exit code, output).

    `entrypoint=""` for the same reason `evnet._probed_gateway` uses it: the sandbox image's
    ENTRYPOINT is `python3 -m vvaharness`, so a bare interpreter needs it cleared.
    """
    container = client.containers.create(image, entrypoint="", **kwargs)
    try:
        container.start()
        try:
            status = container.wait(timeout=timeout)
        except ReadTimeout:
            logs = container.logs().decode("utf-8", "replace")
            pytest.fail(f"probe container exceeded {timeout}s; output so far:\n{logs}")
        return int(status["StatusCode"]), container.logs().decode("utf-8", "replace")
    finally:
        with contextlib.suppress(DockerException):
            container.remove(force=True)


class _PingHandler(BaseHTTPRequestHandler):
    """Answers any GET with `pong`, silently."""

    def do_GET(self) -> None:  # noqa: N802 — BaseHTTPRequestHandler's own spelling
        self.send_response(200)
        self.send_header("Content-Length", "4")
        self.end_headers()
        self.wfile.write(b"pong")

    def log_message(self, *_args: object) -> None:
        return


@contextlib.contextmanager
def _host_http_server():
    """A throwaway HTTP server the CONTAINER must be able to reach.

    Bound on every interface, not loopback: a container reaches the host through the bridge
    gateway, so a loopback-only target is unreachable from inside one. That is the
    documented "the target must bind a reachable interface" caveat, and a test that bound
    127.0.0.1 would be asserting the caveat rather than the mechanism. Short-lived and
    serving a constant.
    """
    server = ThreadingHTTPServer(("0.0.0.0", 0), _PingHandler)  # noqa: S104 — see docstring
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()


def _hit_published_port(port: int, deadline: float) -> str:
    """Drive one HTTP request at `127.0.0.1:port` until the container's listener answers.

    Retried rather than attempted once: Docker publishes the port when the container starts,
    which is before the in-container listener has bound, so the first connect can be accepted
    by the port forwarder and then reset.
    """
    end = time.monotonic() + deadline
    last = "never connected"
    while time.monotonic() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(b"GET /oob/callback HTTP/1.1\r\nHost: oob\r\n\r\n")
                sock.settimeout(10)
                reply = sock.recv(512)
            if reply:
                return reply.decode("utf-8", "replace")
            last = "empty reply"
        except OSError as exc:
            last = f"{type(exc).__name__}: {exc}"
        time.sleep(_OOB_POLL)
    pytest.fail(f"host never got a reply from the published OOB port {port} ({last})")


# ─────────────────────────────────────────────────────────────────────────────
# 1 + 2. Whole-invocation containment round-trip, and run identity.
# ─────────────────────────────────────────────────────────────────────────────


def test_contained_scan_writes_artifacts_to_state_and_never_into_a_read_only_target(
    tmp_path: Path, state_dir: Path
) -> None:
    """A contained scan under `fs: read-only` genuinely completes, with its S9 and manifest output.

    Pins four things at once, because one contained invocation is what establishes them:
    the gate really re-execed (manifest `sandbox.sandboxed: true` with containment
    provenance and the image's baked version), the forwarded profile is the one the gate
    decided from, every artifact landed under
    `<state>/contained/<run_id>/artifacts/<run_id>/<instance_id>/`,
    and the target tree is byte-for-byte what it was — which is only possible because scan
    output no longer goes to `<repo>/security-scan/`.
    """
    repo = _fixture_repo(tmp_path)
    before = _tree(repo)
    profile = _profile(tmp_path, fs="read-only", egress="none")

    rc = cli.main([
        "scan", "--repo", str(repo), "--config", str(profile),
        "--stop-after", "s0", "--skip-preflight", "--no-auto-step1",
    ])
    assert rc == 0

    run_id = run_id_for(repo)
    instance_dir = _sole_instance_dir(state_dir, run_id)
    manifest = _manifest(instance_dir)

    sandbox = manifest["sandbox"]
    assert sandbox["sandboxed"] is True
    assert sandbox["containment_provenance"] in ("env-nonce", "argv-nonce")
    assert sandbox["image_version"], "image carries no VVAHARNESS_IMAGE_VERSION"
    # The container resolved the profile the gate chose, seen at its in-container path.
    assert sandbox["config_forward_ok"] is True, sandbox["config_forward_detail"]
    assert sandbox["forwarded_config"].startswith(
        str(sbconfig.FLAG_RULES["--config"].target))

    # Nothing was written into the read-only target mount.
    assert _tree(repo) == before

    # The state mount really was writable from inside the container.
    assert _query(_subtree(state_dir, run_id),
                  "SELECT COUNT(*) FROM checkpoints WHERE run_id = ? AND instance_id = ? "
                  "AND step = 's0'",
                  (run_id, instance_dir.name))[0][0] == 1


def test_contained_run_is_keyed_by_the_host_repo_path_not_the_container_mount(
    tmp_path: Path, state_dir: Path
) -> None:
    """Identity travels. The run the container recorded is the HOST path's run.

    Without the forced `VVAHARNESS_REPO_HOST_PATH` every contained scan would collapse onto
    `/workspace`, so two targets would share one run_id and one `--resume` history. The
    display name would collapse too: artifact identity must be the real repo_name, not
    'workspace'.
    """
    repo = _fixture_repo(tmp_path)
    profile = _profile(tmp_path, fs="read-only", egress="none")

    rc = cli.main([
        "scan", "--repo", str(repo), "--config", str(profile),
        "--stop-after", "s0", "--skip-preflight", "--no-auto-step1",
    ])
    assert rc == 0

    run_id = run_id_for(repo)
    assert _artifacts_root(state_dir, run_id).is_dir()
    # Nothing keyed on the container's own view of the target.
    assert not _artifacts_root(state_dir, run_id, run_id_for(sbconfig.REPO_TARGET)).exists()

    # The display name is the real directory's, not the `/workspace` mount's — the S2 row.
    # (`runs.repo_root` deliberately not asserted: it is written from the container's own
    # view, so a contained run records the mount point. Audit-only field; nothing reads it.)
    assert _query(_subtree(state_dir, run_id), "SELECT repo_name FROM runs WHERE run_id = ?",
                  (run_id,)) == [(repo.name,)]

    instances = _query(_subtree(state_dir, run_id),
                       "SELECT instance_id FROM run_instances WHERE run_id = ?", (run_id,))
    assert len(instances) == 1
    assert instances[0][0] == _sole_instance_dir(state_dir, run_id).name


# ─────────────────────────────────────────────────────────────────────────────
# 2b. Git metadata is read-only inside the running container, not just in the spec.
# ─────────────────────────────────────────────────────────────────────────────

#: Appends to the git config and drops a hook, then writes /tmp and a worktree file, printing a
#: `<name>_rc=<status>` line for each. A read-only bind answers EROFS (non-zero), so a non-zero
#: git line with a zero /tmp line is the mount doing its job, not a broken probe. `extra` is the
#: resolved git dir for a split `.git`, empty for a plain one.
_GITDIR_WRITE_PROBE = (
    "set +e\n"
    'echo evil >> /workspace/.git/config 2>/dev/null; echo "dotgit_rc=$?"\n'
    "{extra}"
    'echo ok > /tmp/canwrite 2>/dev/null; echo "tmp_rc=$?"\n'
    'echo probe >> /workspace/util.py 2>/dev/null; echo "worktree_rc=$?"\n'
)


def _git_write_probe(repo: Path, *, extra: str | None) -> dict[str, int]:
    """Run a probe container over *repo*'s real spec, attempting writes, and return each `_rc`.

    `fs: workspace-write` with `egress: open` so the repo mount is writable (which is what makes
    `_git_metadata_mount` lay the read-only git mounts at all) without needing the sidecar. The
    backend's own `container_kwargs()` carries the spec's mounts, so this exercises the real
    host-source-to-bind translation, not a hand-built table.
    """
    cfg = _sandbox_cfg(fs=SandboxFs.WORKSPACE_WRITE, egress_axis=SandboxEgress.OPEN)
    spec = sbconfig.spec_from(cfg, repo, {})
    sandbox = DockerSandbox()
    sandbox.preflight(spec)
    client, plan = sandbox._client, sandbox._plan
    assert client is not None and plan is not None
    extra_line = "" if extra is None else f'echo evil >> {extra} 2>/dev/null; echo "extra_rc=$?"\n'
    try:
        kwargs = plan.container_kwargs()
        kwargs["command"] = ["sh", "-c", _GITDIR_WRITE_PROBE.format(extra=extra_line)]
        code, out = _run_probe(client, plan.image, kwargs)
    finally:
        sandbox.teardown()
    assert code == 0, out
    rcs: dict[str, int] = {}
    for item in out.splitlines():
        name, sep, value = item.partition("_rc=")
        if sep and value.strip().lstrip("-").isdigit():
            rcs[name] = int(value)
    return rcs


def test_the_git_directory_is_read_only_inside_the_running_container(tmp_path: Path) -> None:
    """The `.git` read-only mount, proven end to end: the spec marks it ro and here a real
    container shows the daemon enforces it -- a write into `.git` fails while /tmp and the
    worktree succeed, so the failure is the mount, not a container that cannot write at all."""
    repo = _fixture_repo(tmp_path)
    (repo / ".git" / "hooks").mkdir(parents=True)
    (repo / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")

    rcs = _git_write_probe(repo, extra=None)
    assert rcs.get("dotgit"), f"a write into .git succeeded (not read-only): {rcs}"
    assert rcs.get("tmp") == 0, f"the container could not write /tmp either: {rcs}"
    assert rcs.get("worktree") == 0, f"the worktree was not writable: {rcs}"
    assert (repo / ".git" / "config").read_text(encoding="utf-8") == "[core]\n\tbare = false\n"


def test_a_split_git_dirs_real_folder_is_read_only_inside_the_container(tmp_path: Path) -> None:
    """A `.git` pointer file's real folder sits inside the target on the writable
    mount, and it -- its config and hooks -- is bound read-only too, so a write into it fails."""
    repo = _fixture_repo(tmp_path)
    gd = repo / "gd"
    (gd / "hooks").mkdir(parents=True)
    (gd / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    (repo / ".git").write_text("gitdir: ./gd\n", encoding="utf-8")

    rcs = _git_write_probe(repo, extra="/workspace/gd/config")
    assert rcs.get("extra"), f"a write into the resolved git dir succeeded (not read-only): {rcs}"
    assert rcs.get("tmp") == 0, f"the container could not write /tmp either: {rcs}"
    assert (gd / "config").read_text(encoding="utf-8") == "[core]\n\tbare = false\n"


# ─────────────────────────────────────────────────────────────────────────────
# 3. Mediated egress: the allowlist is the only way out.
# ─────────────────────────────────────────────────────────────────────────────

#: Sends one request per argv item to the forced proxy and prints the status line it answered
#: with; `direct` first, to show the run has no route of its own. Each item is
#: `label=METHOD host:port`: `CONNECT` asks for a tunnel, any other method is sent in the
#: absolute form a cleartext proxy request uses, so one probe covers both routes.
_CONNECT_PROBE = textwrap.dedent(
    """
    import os, socket, sys

    from vvaharness.backends.sandbox import relay  # what the contained harness starts first

    relay.start()

    def line(result):
        print(result, flush=True)

    try:
        socket.create_connection(("example.com", 443), timeout=5).close()
        line("direct -> CONNECTED")
    except Exception as exc:
        line(f"direct -> EXC {type(exc).__name__}")

    proxy = os.environ["HTTPS_PROXY"].split("//", 1)[1]
    host, _, port = proxy.partition(":")
    for spec in sys.argv[1:]:
        label, _, request = spec.partition("=")
        method, _, target = request.partition(" ")
        if method == "CONNECT":
            wire = f"CONNECT {target} HTTP/1.1\\r\\nHost: {target}\\r\\n\\r\\n"
        else:
            wire = f"{method} http://{target}/ HTTP/1.1\\r\\nHost: {target}\\r\\n\\r\\n"
        try:
            sock = socket.create_connection((host, int(port)), timeout=15)
            sock.settimeout(15)
            sock.sendall(wire.encode())
            status = sock.recv(256).decode("utf-8", "replace").splitlines()[0]
            sock.close()
        except Exception as exc:
            status = f"EXC {type(exc).__name__}: {exc}"
        line(f"{label} -> {status}")
    """
)


def test_mediated_egress_refuses_a_host_that_is_not_on_the_allowlist(
    tmp_path: Path, state_dir: Path
) -> None:
    """The mediated-proxy case: a non-allowlisted host is refused, and an
    allowlisted one is a HOST, not a route — real squid must deny it on any port but 443
    and deny cleartext on 443, which is what `squid_conf`'s two pre-allow denies promise.

    Deliberately asserts REFUSAL SEMANTICS, not upstream reachability: the allowlisted host
    only has to escape the proxy's own `http_access deny all`, which a 5xx from a machine
    with no internet still satisfies. A 403 on it would be the regression. The `direct` line
    pins the other half — the run has no network at all, only the sidecar's socket, so the
    sidecar is not merely the configured path out but the only one.
    """
    _require_egress_image()
    repo = _fixture_repo(tmp_path)
    cfg = _sandbox_cfg(egress_axis=SandboxEgress.MEDIATED,
                       egress_allowlist=(_ALLOWED_HOST,))
    spec = sbconfig.spec_from(cfg, repo, {})

    # Reuses the backend's own sidecar bring-up and teardown rather than re-deriving them:
    # this file exists to exercise that code, and `teardown` is what releases the volume.
    sandbox = DockerSandbox()
    sandbox.preflight(spec)
    client, plan = sandbox._client, sandbox._plan
    assert client is not None and plan is not None
    network = egress.with_env_hosts(egress.bound(plan.network), {})
    assert _ALLOWED_HOST in network.allowlist
    assert _BLOCKED_HOST not in network.allowlist
    try:
        socket_volume = sandbox._start_egress(client, plan, network)
        assert socket_volume, "mediated run got no sidecar socket"
        kwargs = plan.container_kwargs()
        kwargs["volumes"][socket_volume] = {"bind": egress.SOCKET_TARGET, "mode": "rw"}
        kwargs["command"] = [
            "python3", "-c", _CONNECT_PROBE,
            f"allowed=CONNECT {_ALLOWED_HOST}:443",
            f"blocked=CONNECT {_BLOCKED_HOST}:443",
            f"allowed-port-22=CONNECT {_ALLOWED_HOST}:22",
            f"allowed-cleartext-443=GET {_ALLOWED_HOST}:443",
            f"allowed-connect-80=CONNECT {_ALLOWED_HOST}:80",
        ]
        kwargs["environment"] = {**plan.environment, **egress.proxy_env(network)}
        code, out = _run_probe(client, plan.image, kwargs)
    finally:
        sandbox.teardown()

    assert code == 0, out
    lines = {name: text for name, _, text in
             (line.partition(" -> ") for line in out.splitlines() if " -> " in line)}
    assert set(lines) >= {"direct", "allowed", "blocked", "allowed-port-22",
                          "allowed-cleartext-443", "allowed-connect-80"}, out
    assert lines["direct"].startswith("EXC"), f"the mediated container had a route out: {out}"
    assert "403" in lines["blocked"], out
    assert "403" not in lines["allowed"], out
    # Port 22 is refused by `deny !Safe_ports` (an ssh tunnel out), and cleartext on 443 matches
    # neither allow — only CONNECT/443 and cleartext/80 — so it falls through to `deny all`.
    assert "403" in lines["allowed-port-22"], out
    assert "403" in lines["allowed-cleartext-443"], out
    # The one probe that pins `deny CONNECT !SSL_ports`: 80 is a Safe_port and the host is
    # allowlisted, so `allow vvaharness_allowed HTTP_ports` would tunnel arbitrary bytes to it
    # were that deny absent. An opaque CONNECT on the cleartext port is what the deny exists for.
    assert "403" in lines["allowed-connect-80"], out


# ─────────────────────────────────────────────────────────────────────────────
# 4. Exploit verification: reach the host, and be reached back.
# ─────────────────────────────────────────────────────────────────────────────

#: Resolves the forced gateway, fetches the host server through it, then binds the OOB
#: listener exactly as `executor/oob.py` would from the same forced env and serves one hit.
_EV_PROBE = textwrap.dedent(
    """
    import os, socket, urllib.request

    gateway = socket.gethostbyname("host.docker.internal")
    print("GATEWAY " + gateway, flush=True)

    url = "http://host.docker.internal:%s/ping" % os.environ["HOST_SERVER_PORT"]
    print("HOSTREACH " + urllib.request.urlopen(url, timeout=20).read().decode(), flush=True)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((os.environ["EV_OOB_BIND"], int(os.environ["EV_OOB_PORT"])))
    srv.listen(1)
    srv.settimeout(90)
    print("OOBLISTEN " + os.environ["EV_OOB_URL"], flush=True)

    conn, _ = srv.accept()
    request = conn.recv(1024).decode("utf-8", "replace").splitlines()[0]
    conn.sendall(b"HTTP/1.1 200 OK\\r\\nContent-Length: 6\\r\\n\\r\\noobhit")
    conn.close()
    print("OOBHIT " + request, flush=True)
    """
)


def test_ev_bridge_reaches_the_host_and_the_published_oob_port_round_trips(
    tmp_path: Path, state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The S6-EV end-to-end check: host target reachable out, OOB callback reachable in.

    Exercises the real derivation end to end — an armed `EV_API_COLLECTION` flips the spec
    to `ev-bridge` (`config._ev_network`), `evnet.plan` queries the daemon for the gateway and
    reserves the host port, `policy.derive` turns those into `extra_hosts` + a loopback-only
    published port, and `evnet.forced_env` is what the in-container listener reads. Both
    directions are then proven with live traffic rather than by inspecting the plan.
    """
    repo = _fixture_repo(tmp_path)
    collection = tmp_path / "ev-inputs" / "collection.json"
    collection.parent.mkdir()
    collection.write_text(json.dumps({"item": []}), encoding="utf-8")
    monkeypatch.setenv("EV_API_COLLECTION", str(collection))
    assert sbconfig.ev_requested(_sandbox_cfg(egress_axis=SandboxEgress.OPEN))

    spec = sbconfig.spec_from(
        _sandbox_cfg(egress_axis=SandboxEgress.OPEN), repo, {})

    sandbox = DockerSandbox()
    sandbox.preflight(spec)
    client, plan = sandbox._client, sandbox._plan
    assert client is not None and plan is not None
    ev = plan.ev
    assert ev is not None, "an armed EV run got no ev-bridge plan"
    assert plan.extra_hosts == {evnet.HOST_GATEWAY_NAME: evnet.HOST_GATEWAY_ALIAS}
    assert plan.ports == {f"{ev.container_port}/tcp": (evnet.HOST_LOOPBACK, ev.host_port)}

    forced = evnet.forced_env(ev)
    assert forced[EV_HOST_GATEWAY_ENV] == ev.gateway
    assert forced["EV_OOB_BIND"] == evnet.OOB_BIND_ALL
    assert forced["EV_OOB_URL"] == f"http://{evnet.HOST_LOOPBACK}:{ev.host_port}"

    try:
        with _host_http_server() as host_port:
            kwargs = plan.container_kwargs()
            kwargs["command"] = ["python3", "-c", _EV_PROBE]
            kwargs["environment"] = {
                **plan.environment, **forced, "HOST_SERVER_PORT": str(host_port),
            }
            container = client.containers.create(plan.image, entrypoint="", **kwargs)
            try:
                container.start()
                reply = _hit_published_port(ev.host_port, _OOB_DEADLINE)
                try:
                    status = container.wait(timeout=_PROBE_TIMEOUT)
                except ReadTimeout:
                    pytest.fail("EV probe container did not exit; output:\n"
                                + container.logs().decode("utf-8", "replace"))
                out = container.logs().decode("utf-8", "replace")
            finally:
                with contextlib.suppress(DockerException):
                    container.remove(force=True)
    finally:
        sandbox.teardown()

    assert int(status["StatusCode"]) == 0, out
    assert "oobhit" in reply, reply
    # The address the container actually resolves is one of the addresses the gate forced,
    # which is exactly the envelope `safety.check_allowed` accepts as local.
    resolved = next(line.split(" ", 1)[1] for line in out.splitlines()
                    if line.startswith("GATEWAY "))
    assert resolved in ev.gateway.split(","), f"{resolved} not in {ev.gateway}"
    assert "HOSTREACH pong" in out, out
    assert f"OOBLISTEN http://{evnet.HOST_LOOPBACK}:{ev.host_port}" in out, out
    assert "OOBHIT GET /oob/callback" in out, out


#: Starts the relay as the contained harness does, fetches the target through the loopback port
#: the gate forwarded, then binds the OOB listener on the container's loopback and serves one hit.
_SCOPED_EV_PROBE = textwrap.dedent(
    """
    import os, socket, urllib.request

    from vvaharness.backends.sandbox import relay  # what the contained harness starts first

    relay.start()

    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = "http://127.0.0.1:%s/ping" % os.environ["TARGET_PORT"]
    print("TARGET " + direct.open(url, timeout=20).read().decode(), flush=True)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((os.environ["EV_OOB_BIND"], int(os.environ["EV_OOB_PORT"])))
    srv.listen(1)
    srv.settimeout(90)
    print("OOBLISTEN " + os.environ["EV_OOB_URL"], flush=True)

    conn, _ = srv.accept()
    request = conn.recv(1024).decode("utf-8", "replace").splitlines()[0]
    conn.sendall(b"HTTP/1.1 200 OK\\r\\nContent-Length: 6\\r\\n\\r\\noobhit")
    conn.close()
    print("OOBHIT " + request, flush=True)
    """
)


def test_scoped_ev_reaches_a_loopback_target_and_is_called_back_through_the_sidecar(
    tmp_path: Path, state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The shipped egress, end to end, which only the fakes cover elsewhere: `scoped` with the `ev`
    grant. The target's loopback port is relayed through the sidecar to this machine, and a
    callback to the port the sidecar publishes reaches the listener on the container's own
    loopback -- every leg of the path a blind finding's confirmation rides, where the gate's
    `check_callback` proves only the first and the in-container self-test only the last.
    """
    _require_egress_image()
    repo = _fixture_repo(tmp_path)
    cfg = replace(_sandbox_cfg(egress_axis=SandboxEgress.SCOPED),
                  egress_grants=frozenset({EgressGrant.EV}))
    with _host_http_server() as target_port:
        monkeypatch.setenv("EV_TARGET_URL", f"http://127.0.0.1:{target_port}/")
        spec = sbconfig.spec_from(cfg, repo, {}, command="ev-replay")
        assert spec.network is not None
        assert spec.network.forwards == (target_port,) and spec.network.callback

        sandbox = DockerSandbox()
        sandbox.preflight(spec)
        client, plan = sandbox._client, sandbox._plan
        assert client is not None and plan is not None
        network = egress.with_env_hosts(egress.bound(plan.network), {})
        try:
            socket_volume = sandbox._start_egress(client, plan, network)  # runs check_callback
            callback_port = sandbox._callback_port
            assert socket_volume and callback_port, "a scoped EV run got no sidecar callback"
            kwargs = plan.container_kwargs()
            kwargs["volumes"][socket_volume] = {"bind": egress.SOCKET_TARGET, "mode": "rw"}
            kwargs["command"] = ["python3", "-c", _SCOPED_EV_PROBE]
            kwargs["environment"] = {
                **plan.environment, **egress.proxy_env(network),
                **egress.callback_env(callback_port), "TARGET_PORT": str(target_port),
            }
            container = client.containers.create(plan.image, entrypoint="", **kwargs)
            try:
                container.start()
                reply = _hit_published_port(callback_port, _OOB_DEADLINE)
                try:
                    status = container.wait(timeout=_PROBE_TIMEOUT)
                except ReadTimeout:
                    pytest.fail("scoped EV probe did not exit; output:\n"
                                + container.logs().decode("utf-8", "replace"))
                out = container.logs().decode("utf-8", "replace")
            finally:
                with contextlib.suppress(DockerException):
                    container.remove(force=True)
        finally:
            sandbox.teardown()

    assert int(status["StatusCode"]) == 0, out
    assert "TARGET pong" in out, out
    assert f"OOBLISTEN http://{evnet.HOST_LOOPBACK}:{callback_port}" in out, out
    assert "oobhit" in reply, reply
    assert "OOBHIT GET /oob/callback" in out, out


# ─────────────────────────────────────────────────────────────────────────────
# 5. Concurrency across the containment boundary.
# ─────────────────────────────────────────────────────────────────────────────


def test_a_contained_scan_is_refused_while_the_same_target_is_locked(
    tmp_path: Path, state_dir: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """The per-run_id lock holds across the boundary, not just within one process.

    One contained run against a lock held on the HOST, rather than two racing contained runs:
    the property under test is that the lock is keyed by host identity, so a second invocation
    of the same target cannot interleave checkpoint writes with the first. The gate takes the
    lock on the host rather than the container on the mount, because Docker Desktop does not
    carry file locks across it. Two concurrent containers would race for which is second — a
    tiny target's S0 finishes in milliseconds, so the "already in progress" window is not
    reliably open. Holding the lock here makes the window the whole test.
    """
    repo = _fixture_repo(tmp_path)
    profile = _profile(tmp_path, fs="read-only", egress="none")
    run_id = run_id_for(repo)

    with _store.run_lock(run_id) as acquired:
        assert acquired, "the test could not take the lock it means to hold"
        rc = cli.main([
            "scan", "--repo", str(repo), "--config", str(profile),
            "--stop-after", "s0", "--skip-preflight", "--no-auto-step1",
        ])

    out = capfd.readouterr()
    combined = out.out + out.err
    assert rc == 2, (
        "a contained scan ran while the host held this target's run lock — the lock did not "
        f"cross the state mount:\n{combined}"
    )
    # The refusal must be the LOCK's, not a containment failure that also exits 2.
    assert "scan already in progress" in combined, combined
    # Refused before any instance was begun, so nothing is left for --resume to adopt.
    assert not _artifacts_root(state_dir, run_id).exists()
