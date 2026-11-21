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

"""THE fake Docker daemon for this suite: the sandbox backend, the EV probe, doctor's checks.

One fake rather than one per test file, because the four that existed drifted: two grew ad-hoc
image objects with no `.id`, which `client._pinned` now refuses, and `wait()` disagreed about
its exit code between files -- so the gated tests broke on a production change none of them was
about. Every attribute here is one PRODUCTION code reads off a real docker-py object; keep it
that way rather than adding conveniences.

`docker` is an optional extra, so its exceptions are imported inside the methods that raise
them: `test_shipped_sandbox_profile.py` imports this module with no `importorskip`.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from vvaharness.backends.sandbox.docker import egress

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

#: What the daemon resolves each tag to; `containers.create` accepts an id in place of a tag.
IMAGE_ID = "sha256:1f9a" + "0" * 60
PROXY_IMAGE_ID = "sha256:2b7c" + "0" * 60

#: What squid prints once it has accepted its config and opened the listener (`-d 1`, stderr).
SQUID_READY = (
    b'2026/01/01 00:00:00 socat[7] N listening on AF=1 "/vvaharness-egress-socket/proxy.sock"\n'
    b"2026/01/01 00:00:00| Accepting HTTP Socket connections at conn3 local=127.0.0.1:3128\n"
)


class FakeImage:
    """`labels` and `id` are all production reads: doctor the first, `_pinned` the second."""

    def __init__(self, image_id: str = IMAGE_ID, labels: Mapping[str, str] | None = None) -> None:
        self.id = image_id
        self.labels = {} if labels is None else dict(labels)


class FakeImages:
    """`client.images`: `get` resolves a tag to an id, `pull` records and satisfies the tag."""

    def __init__(
        self,
        *,
        labels: Mapping[str, str] | None = None,
        missing: Iterable[str] = (),
        unidentified: Iterable[str] = (),
        ids: Mapping[str, str] | None = None,
    ) -> None:
        self.labels = labels
        self.missing = set(missing)
        #: Tags the daemon answers for with no id at all -- creating from the tag would undo the
        #: image's digest pin, so `client._pinned` refuses them.
        self.unidentified = set(unidentified)
        self.ids = {egress.PROXY_IMAGE: PROXY_IMAGE_ID, **dict(ids or {})}
        self.pulled: list[str] = []

    def get(self, image: str) -> FakeImage:
        if image in self.missing:
            from docker.errors import ImageNotFound  # noqa: PLC0415 — lazy: optional extra

            raise ImageNotFound(image)
        if image in self.unidentified:
            return FakeImage("", self.labels)
        return FakeImage(self.ids.get(image, IMAGE_ID), self.labels)

    def pull(self, image: str) -> None:
        self.pulled.append(image)
        self.missing.discard(image)


class FakeContainer:
    """One created container: what it was asked for, and what it was waited on."""

    def __init__(self, *, status: str = "created", output: bytes = b"", exit_code: int = 0) -> None:
        self.status = status
        self.output = output
        self.exit_code = exit_code
        self.kwargs: dict[str, Any] = {}
        self.removed = False
        self.start_fails = False
        self.wait_times_out = False
        self.waited_with: float | None = None

    def start(self) -> None:
        if self.start_fails:
            from docker.errors import APIError  # noqa: PLC0415 — lazy: optional extra

            raise APIError("no such network")
        self.status = "running"

    def reload(self) -> None:
        return None

    def logs(self, **_kwargs: object) -> bytes:
        return self.output

    def attach(self, **_kwargs: object) -> list[tuple[bytes, None]]:
        return [(b"contained output\n", None)]

    def wait(self, **kwargs: object) -> dict[str, int]:
        timeout = kwargs.get("timeout")
        self.waited_with = timeout if isinstance(timeout, float) else None
        if self.wait_times_out:
            # requests', not docker-py's: how docker-py signals an expired wait.
            from requests.exceptions import ReadTimeout  # noqa: PLC0415 — lazy: see module docs

            raise ReadTimeout
        return {"StatusCode": self.exit_code}

    def remove(self, **_kwargs: object) -> None:
        self.removed = True


def _labelled(labels: Mapping[str, str], filters: Mapping[str, str] | None) -> bool:
    """Whether *labels* carry the `label: key=value` a docker-py `filters` argument names."""
    wanted = (filters or {}).get("label")
    if wanted is None:
        return True
    key, _, value = wanted.partition("=")
    return labels.get(key) == value


class FakeContainers:
    """`client.containers`: `create` for the run and its sidecar, `run` for the EV gateway probe."""

    def __init__(
        self,
        *,
        log: list[str] | None = None,
        exit_code: int = 0,
        probe_gateway: str = "",
        proxy_output: bytes = SQUID_READY,
    ) -> None:
        self.container = FakeContainer(exit_code=exit_code)
        self.proxy = FakeContainer(status="running", output=proxy_output)
        self.created: list[str] = []
        self.log: list[str] = [] if log is None else log
        self.image: str | None = None
        self.proxy_image: str | None = None
        self.kwargs: dict[str, Any] = {}
        #: Every `run()` call as asked for, so a test can pin the argv it was given.
        self.ran: list[tuple[str, object, dict[str, Any]]] = []
        #: Containers an earlier run left behind, as `list()` reports them.
        self.leftovers: list[Any] = []
        self._probe_gateway = probe_gateway

    def list(self, *, all: bool = False, filters: Mapping[str, str] | None = None) -> list[Any]:  # noqa: A002 — docker-py's keyword
        """`leftovers` carrying the filter's `key=value` label, as the daemon filters them."""
        return [c for c in self.leftovers if _labelled(c.labels, filters)]

    def create(self, image: str, **kwargs: object) -> FakeContainer:
        """By NAME, not by image: both containers are created from a resolved image id."""
        name = str(kwargs.get("name") or image)
        self.created.append(name)
        if name.startswith("vvaharness-egress-"):
            self.log.append("proxy-create")
            self.proxy_image = image
            self.proxy.kwargs = dict(kwargs)
            return self.proxy
        self.log.append("scan-create")
        self.image = image
        self.kwargs = dict(kwargs)
        return self.container

    def run(self, image: str, command: object = None, **kwargs: object) -> bytes:
        """The gateway probe's throwaway container; docker-py returns its OUTPUT, not a handle.

        Answered for the probe's own argv alone, so a changed `evnet._PROBE` breaks the probe
        tests instead of being satisfied by whatever this fake would have said anyway.
        """
        # Lazy like the exception imports above, so this module stays importable either way.
        from vvaharness.backends.sandbox.docker import evnet  # noqa: PLC0415

        self.ran.append((image, command, dict(kwargs)))
        probe = list(evnet._PROBE)  # noqa: SLF001 - the probe argv production sends is the point
        if not self._probe_gateway or command != probe:
            return b""
        return f"{self._probe_gateway}      host.docker.internal\n".encode()


class FakeNetwork:
    """`attrs` is the IPAM gateway `evnet` falls back to."""

    def __init__(self, name: str, *, ipam_gateway: str = "") -> None:
        self.name = name
        self.attrs = {"IPAM": {"Config": [{"Gateway": ipam_gateway}]}}


class FakeNetworks:
    """`get` for `evnet`'s bridge lookup; `created` stays empty unless something makes one."""

    def __init__(self, *, ipam_gateway: str = "") -> None:
        self.created: list[tuple[str, dict[str, object]]] = []
        self._ipam_gateway = ipam_gateway

    def create(self, name: str, **kwargs: object) -> FakeNetwork:
        self.created.append((name, dict(kwargs)))
        return FakeNetwork(name, ipam_gateway=self._ipam_gateway)

    def get(self, name: str) -> FakeNetwork:
        return FakeNetwork(name, ipam_gateway=self._ipam_gateway)


class FakeVolume:
    """One named volume: its creation arguments, its labels, and whether it was removed."""

    def __init__(self, name: str, **kwargs: object) -> None:
        self.name = name
        self.kwargs = dict(kwargs)
        labels = kwargs.get("labels")
        self.attrs = {"Labels": dict(labels) if isinstance(labels, dict) else {}}
        self.removed = False

    def remove(self, **_kwargs: object) -> None:
        self.removed = True


class FakeVolumes:
    """`client.volumes`: the mediated run's socket volume, and what an earlier run left."""

    def __init__(self) -> None:
        self.volume: FakeVolume | None = None
        self.create_times_out = False
        #: Volumes an earlier run left behind, as `list()` reports them.
        self.leftovers: list[FakeVolume] = []

    def create(self, name: str, **kwargs: object) -> FakeVolume:
        if self.create_times_out:
            from requests.exceptions import ReadTimeout  # noqa: PLC0415 — lazy: see module docs

            raise ReadTimeout
        self.volume = FakeVolume(name, **kwargs)
        return self.volume

    def list(self, *, filters: Mapping[str, str] | None = None) -> list[FakeVolume]:
        """`leftovers` carrying the filter's `key=value` label, as the daemon filters them."""
        return [v for v in self.leftovers if _labelled(v.attrs["Labels"], filters)]


class FakeDockerClient:
    """A `docker.DockerClient` stand-in, parameterised for each caller's one difference."""

    def __init__(
        self,
        *,
        exit_code: int = 0,
        labels: Mapping[str, str] | None = None,
        missing: Iterable[str] = (),
        unidentified: Iterable[str] = (),
        probe_gateway: str = "",
        ipam_gateway: str = "",
        base_url: str = "",
        server_version: str = "27.0.0",
    ) -> None:
        self.log: list[str] = []
        self.containers = FakeContainers(
            log=self.log, exit_code=exit_code, probe_gateway=probe_gateway
        )
        self.networks = FakeNetworks(ipam_gateway=ipam_gateway)
        self.volumes = FakeVolumes()
        self.images = FakeImages(labels=labels, missing=missing, unidentified=unidentified)
        #: `api.base_url` is how doctor tells a context-selected remote daemon from a socket.
        self.api = SimpleNamespace(base_url=base_url)
        self.closed = False
        self._server_version = server_version

    def ping(self) -> bool:
        return True

    def version(self) -> dict[str, str]:
        return {"Version": self._server_version}

    def close(self) -> None:
        self.closed = True


__all__ = [
    "IMAGE_ID",
    "PROXY_IMAGE_ID",
    "SQUID_READY",
    "FakeContainer",
    "FakeContainers",
    "FakeDockerClient",
    "FakeImage",
    "FakeImages",
    "FakeNetwork",
    "FakeNetworks",
]
