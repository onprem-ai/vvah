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

"""The scan container's egress relay: loopback TCP in, the sidecar's Unix socket out."""

from __future__ import annotations

import os
import shutil
import socket
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from vvaharness.backends.sandbox import relay
from vvaharness.backends.sandbox.models import (
    CALLBACK_SOCKET,
    EGRESS_CALLBACK_ENV,
    EGRESS_FORWARDS_ENV,
    EGRESS_SOCKET_ENV,
    SandboxUnavailableError,
    forward_socket_name,
)

pytestmark = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="needs Unix sockets")


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@pytest.fixture
def socket_path() -> Iterator[str]:
    """A Unix socket path short enough for every platform's limit, which a tmp_path is not."""
    directory = tempfile.mkdtemp(prefix="relay-", dir="/tmp")  # noqa: S108 — sun_path length
    try:
        yield str(Path(directory) / "s")
    finally:
        shutil.rmtree(directory, ignore_errors=True)


@pytest.fixture
def port(monkeypatch: pytest.MonkeyPatch) -> int:
    chosen = _free_port()
    monkeypatch.setattr(relay, "EGRESS_RELAY_PORT", chosen)
    return chosen


def _echo_upper(path: str) -> socket.socket:
    """A stand-in sidecar: answers each connection's bytes upper-cased, then closes."""
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen()

    def serve() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                data = b""
                while chunk := conn.recv(4096):
                    data += chunk
                conn.sendall(data.upper())

    threading.Thread(target=serve, daemon=True).start()
    return server


def test_the_relay_carries_bytes_both_ways(socket_path: str, port: int) -> None:
    """The client half-closes to say it is done, and the reply comes back over the same TCP
    connection: what a CONNECT tunnel and an HTTP exchange both depend on."""
    upstream = _echo_upper(socket_path)
    try:
        relay.start({EGRESS_SOCKET_ENV: socket_path})
        payload = b"connect api.example:443 " * 5000   # larger than one read
        with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
            client.sendall(payload)
            client.shutdown(socket.SHUT_WR)
            received = b""
            while chunk := client.recv(65536):
                received += chunk
        assert received == payload.upper()
    finally:
        upstream.close()


def test_a_forwarded_port_is_carried_by_its_own_socket(socket_path: str, port: int) -> None:
    """A scoped `ev` run reaches its target's loopback port through the socket named for that
    port, beside the proxy's, and not through the proxy."""
    forwarded = _free_port()
    target = _echo_upper(str(Path(socket_path).parent / forward_socket_name(forwarded)))
    try:
        relay.start({EGRESS_SOCKET_ENV: socket_path, EGRESS_FORWARDS_ENV: str(forwarded)})
        with socket.create_connection(("127.0.0.1", forwarded), timeout=10) as client:
            client.sendall(b"get /user")
            client.shutdown(socket.SHUT_WR)
            assert client.recv(64) == b"GET /USER"
    finally:
        target.close()


def test_a_callback_is_carried_from_its_socket_into_the_loopback_listener(
    socket_path: str, port: int
) -> None:
    """The other direction: the sidecar connects to the callback socket, and the relay hands the
    connection to the out-of-band listener on the container's loopback."""
    listener = socket.create_server(("127.0.0.1", 0))
    received: list[bytes] = []

    def answer() -> None:
        conn, _ = listener.accept()
        with conn:
            received.append(conn.recv(64))
            conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n")

    threading.Thread(target=answer, daemon=True).start()
    callback_port = int(listener.getsockname()[1])
    path = Path(socket_path).parent / CALLBACK_SOCKET
    try:
        relay.start({EGRESS_SOCKET_ENV: socket_path, EGRESS_CALLBACK_ENV: str(callback_port)})
        assert path.stat().st_mode & 0o777 == 0o666
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sidecar:
            sidecar.settimeout(10)
            sidecar.connect(str(path))
            sidecar.sendall(b"GET /nonce HTTP/1.0\r\n\r\n")
            assert sidecar.recv(64).startswith(b"HTTP/1.0 200")
        assert received == [b"GET /nonce HTTP/1.0\r\n\r\n"]
    finally:
        listener.close()


def test_an_unreachable_socket_closes_the_client_unanswered(socket_path: str, port: int) -> None:
    relay.start({EGRESS_SOCKET_ENV: socket_path})   # nothing listens at the path
    with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
        assert client.recv(1) == b""


def test_without_the_variable_nothing_listens(port: int) -> None:
    """A host run, or a contained run under open or none egress, is handed no socket path."""
    relay.start({})
    with pytest.raises(OSError), socket.create_connection(("127.0.0.1", port), timeout=2):
        pass


def test_a_taken_port_is_refused_naming_the_relay(socket_path: str, port: int) -> None:
    """A silent failure here would leave the run with no way to reach its model."""
    with socket.create_server(("127.0.0.1", port)):
        with pytest.raises(SandboxUnavailableError, match="mediated egress relay"):
            relay.start({EGRESS_SOCKET_ENV: socket_path})


def test_the_ambient_environment_is_the_default(
    monkeypatch: pytest.MonkeyPatch, socket_path: str, port: int
) -> None:
    upstream = _echo_upper(socket_path)
    try:
        monkeypatch.setitem(os.environ, EGRESS_SOCKET_ENV, socket_path)
        relay.start()
        with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
            client.sendall(b"ok")
            client.shutdown(socket.SHUT_WR)
            assert client.recv(16) == b"OK"
    finally:
        upstream.close()
