import json
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from dokimos.env.socket import SocketError, VphoneSocket


@pytest.fixture
def sock_path() -> Iterator[Path]:
    # macOS caps AF_UNIX paths at 104 bytes (sun_path) and pytest's tmp_path
    # on macOS is longer than that, so serve from a short /tmp-based path.
    with tempfile.TemporaryDirectory(prefix="dokimos-test-", dir="/tmp") as d:
        yield Path(d) / "vphone.sock"


OK_LINE = json.dumps({"ok": True, "image": "x"}).encode() + b"\n"


def serve(socket_path: Path, responses: list[dict], reply: bytes | None = OK_LINE):
    import socket as sockmod

    server = sockmod.socket(sockmod.AF_UNIX, sockmod.SOCK_STREAM)
    server.bind(str(socket_path))
    server.listen(1)

    def accept_loop():
        conn, _ = server.accept()
        data = conn.recv(65536)
        responses.append({"_received": json.loads(data)})
        if reply is not None:
            conn.sendall(reply)
        conn.close()
        server.close()

    threading.Thread(target=accept_loop, daemon=True).start()
    return server


def test_tap_sends_expected_json_and_reads_response(sock_path):
    seen: list[dict] = []
    serve(sock_path, seen)
    result = VphoneSocket(sock_path).tap(120, 80)
    assert result["ok"] is True
    assert seen[0]["_received"] == {"t": "tap", "x": 120, "y": 80, "screen": False}


def test_type_sends_expected_json(sock_path):
    seen: list[dict] = []
    serve(sock_path, seen)
    VphoneSocket(sock_path).type("bet50")
    assert seen[0]["_received"] == {"t": "type", "text": "bet50", "screen": False}


def test_screenshot_with_path(sock_path):
    seen: list[dict] = []
    serve(sock_path, seen)
    VphoneSocket(sock_path).screenshot(path="/tmp/out.png")
    assert seen[0]["_received"] == {"t": "screenshot", "path": "/tmp/out.png"}


def test_missing_socket_raises_with_diagnosis(tmp_path):
    with pytest.raises(SocketError) as exc:
        VphoneSocket(tmp_path / "nope.sock").tap(1, 1)
    assert "vphone.sock" in exc.value.diagnosis or "VM" in exc.value.diagnosis


def test_malformed_response_raises_socket_error(sock_path):
    seen: list[dict] = []
    serve(sock_path, seen, reply=b"not-json\n")
    with pytest.raises(SocketError) as exc:
        VphoneSocket(sock_path).tap(1, 1)
    assert "malformed" in str(exc.value)
    assert "not-json" in exc.value.diagnosis  # the partial bytes are surfaced


def test_empty_response_raises_socket_error_with_actionable_diagnosis(sock_path):
    seen: list[dict] = []
    serve(sock_path, seen, reply=None)
    with pytest.raises(SocketError) as exc:
        VphoneSocket(sock_path).tap(1, 1)
    assert "daemon" in exc.value.diagnosis or "VM" in exc.value.diagnosis
