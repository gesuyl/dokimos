from __future__ import annotations

import json
import shutil
import socketserver
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from dokimos.env.vphone2.errors import GuestError, TransportError
from dokimos.env.vphone2.rpc import VphonedRPC


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data = b""
        while not data.endswith(b"\n"):
            chunk = self.request.recv(65536)
            if not chunk:
                break
            data += chunk
        server: Any = self.server
        server.requests.append(json.loads(data.decode()))
        self.request.sendall(json.dumps(server.reply).encode() + b"\n")


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path: Path) -> None:
        super().__init__(str(path), _Handler)
        self.requests: list[dict] = []
        self.reply: dict = {"ok": True}


class _Fixture:
    def __init__(self, path: Path) -> None:
        self.server = _Server(path)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> _Server:
        self.thread.start()
        return self.server

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def sock_path() -> Iterator[Path]:
    # AF_UNIX paths are capped near 104 bytes on macOS, so keep the socket short.
    base = Path("/tmp") if Path("/tmp").is_dir() else None
    directory = Path(tempfile.mkdtemp(prefix="v2-", dir=base))
    try:
        yield directory / "s.sock"
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_rpc_roundtrip(sock_path: Path) -> None:
    with _Fixture(sock_path) as server:
        server.reply = {"ok": True, "result": {"ios_version": "26.1.0"}}
        rpc = VphonedRPC(sock_path)
        assert rpc.rpc("device.info") == {"ios_version": "26.1.0"}
        assert server.requests[-1] == {"t": "rpc", "method": "device.info"}


def test_rpc_includes_params_and_screen(sock_path: Path) -> None:
    with _Fixture(sock_path) as server:
        server.reply = {"ok": True, "result": {}}
        rpc = VphonedRPC(sock_path)
        rpc.rpc("apps.launch", {"bundle_id": "com.x"}, screen=True)
        assert server.requests[-1] == {
            "t": "rpc",
            "method": "apps.launch",
            "params": {"bundle_id": "com.x"},
            "screen": True,
        }


def test_guest_error_object(sock_path: Path) -> None:
    with _Fixture(sock_path) as server:
        server.reply = {
            "ok": False,
            "guest_error": {"code": "not_found", "message": "Unknown method: nope", "hint": "x"},
        }
        rpc = VphonedRPC(sock_path)
        with pytest.raises(GuestError) as excinfo:
            rpc.rpc("nope")
        assert excinfo.value.code == "not_found"
        assert excinfo.value.plane == "target"
        assert excinfo.value.hint == "x"


def test_plain_error_string_is_an_environment_fault(sock_path: Path) -> None:
    # A reply with only `error` (no `guest_error`) is the automation server's own
    # failure — an environment fault, not the target's.
    with _Fixture(sock_path) as server:
        server.reply = {"ok": False, "error": "no active VM view"}
        rpc = VphonedRPC(sock_path)
        with pytest.raises(TransportError) as excinfo:
            rpc.rpc("screen.screenshot")
        assert excinfo.value.plane == "environment"


def test_missing_socket_is_transport_error(sock_path: Path) -> None:
    rpc = VphonedRPC(sock_path.parent / "absent.sock")
    with pytest.raises(TransportError):
        rpc.rpc("device.info")


def test_socket_verbs(sock_path: Path) -> None:
    with _Fixture(sock_path) as server:
        server.reply = {"ok": True}
        rpc = VphonedRPC(sock_path)
        rpc.tap(10, 20)
        assert server.requests[-1] == {"t": "tap", "x": 10, "y": 20, "screen": False}
        rpc.key("home")
        assert server.requests[-1]["name"] == "home"
        rpc.ping()
        assert server.requests[-1] == {"t": "ping"}
