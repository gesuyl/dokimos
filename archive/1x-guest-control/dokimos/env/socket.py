"""Client for vphone-cli's host control socket (<vm-bundle>/vphone.sock).

Protocol (verified against vphone-cli sources): one JSON line in, one JSON
line out. Fields: t = screenshot|tap|swipe|key|type; screen=false skips the
inline base64 screenshot we don't need on every call.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path


class SocketError(Exception):
    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis


class VphoneSocket:
    def __init__(self, path: Path, timeout: float = 30.0) -> None:
        self._path = path
        self._timeout = timeout

    def call(self, payload: dict) -> dict:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self._timeout)
                sock.connect(str(self._path))
                sock.sendall(json.dumps(payload).encode() + b"\n")
                chunks = b""
                while not chunks.endswith(b"\n"):
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    chunks += chunk
        except (FileNotFoundError, ConnectionError, OSError) as exc:
            raise SocketError(
                f"vphone.sock call {payload.get('t')} failed",
                diagnosis=(
                    f"{self._path}: {exc}. The socket exists only while the VM app "
                    "is running — is the VM up (dokimos env clone / vm launch)?"
                ),
            ) from exc
        decoded = chunks.decode()
        if not decoded.strip():
            raise SocketError(
                f"vphone.sock {payload.get('t')} got an empty response",
                diagnosis=(
                    f"{self._path} closed the connection without sending a JSON "
                    "line — the vphone daemon may have crashed or the VM is shutting "
                    "down; check the VM window/serial log."
                ),
            )
        try:
            response = json.loads(decoded)
        except json.JSONDecodeError as exc:
            raise SocketError(
                "vphone.sock returned a malformed response",
                diagnosis=(
                    f"partial or non-JSON line from {self._path} "
                    f"(got {chunks[:80]!r}) — the vphone daemon may have died "
                    "mid-write; check the VM window/serial log."
                ),
            ) from exc
        if not response.get("ok"):
            error = str(response.get("error", response))
            raise SocketError(
                f"vphone.sock {payload.get('t')} returned error",
                diagnosis=(
                    f"{error}. If 'no active VM view': the VM window is not "
                    "visible on the host (minimized/occluded or still attaching) — "
                    "screenshot and taps are view-based and need a visible window."
                ),
            )
        return response

    def screenshot(self, path: str | None = None) -> dict:
        payload: dict = {"t": "screenshot"}
        if path is not None:
            payload["path"] = path
        return self.call(payload)

    def tap(self, x: float, y: float) -> dict:
        return self.call({"t": "tap", "x": x, "y": y, "screen": False})

    def swipe(self, x1: float, y1: float, x2: float, y2: float, ms: int = 300) -> dict:
        return self.call(
            {"t": "swipe", "x1": x1, "y1": y1, "x2": x2, "y2": y2, "ms": ms, "screen": False}
        )

    def key(self, name: str) -> dict:
        return self.call({"t": "key", "name": name, "screen": False})

    def type(self, text: str) -> dict:
        # The `type` verb sets the guest CLIPBOARD (vphone-cli
        # VPhoneHostControl.swift: ctl.clipboardSet) — callers paste after.
        return self.call({"t": "type", "text": text, "screen": False})
