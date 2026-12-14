"""Direct client of a machine's ``vphone.sock`` for the vphone 2.x vphoned API.

Every launch serves ``<library>/<name>/vphone.sock``: one JSON object per
connection, one JSON line back. The ``rpc`` request type calls any vphoned
method (``{"t":"rpc","method":...,"params":{...}}``), which on 2.x is the full
guest-control plane -- ``device.*``, ``apps.*``, ``ui.*``, ``input.*``,
``files.*``, ``keychain.*``, ``settings.*``, ``bootstrap.*`` and the rest.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from dokimos.env.vphone2.errors import GuestError, TransportError, Vphone2Error


@runtime_checkable
class Rpc(Protocol):
    """Anything that can call a vphoned method. See :class:`VphonedRPC`."""

    def rpc(self, method: str, params: dict | None = None, *, screen: bool = False) -> Any: ...

    def ping(self) -> None: ...


#: Default socket timeout. vphone budgets 180 s for a JSON RPC
#: (``VPhoneHTTPLimits.rpc``); ``apps.install``/``bootstrap.install``/
#: ``security.ca_install`` routinely exceed the old 30 s default.
DEFAULT_TIMEOUT = 180.0


class VphonedRPC:
    def __init__(self, socket_path: Path, timeout: float = DEFAULT_TIMEOUT) -> None:
        self._path = Path(socket_path)
        self._timeout = timeout

    @property
    def socket_path(self) -> Path:
        return self._path

    def send(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Send one raw request and return the decoded reply, or raise."""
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
            raise TransportError(
                f"vphone.sock {payload.get('t')} failed",
                diagnosis=(
                    f"{self._path}: {exc}. The socket exists only while the machine "
                    "runs (vm start <name> --wait)."
                ),
            ) from exc
        if not chunks.strip():
            raise TransportError(
                f"vphone.sock {payload.get('t')} got an empty response",
                diagnosis=(
                    f"{self._path} closed the connection without a JSON line — vphoned "
                    "may have crashed or the machine is shutting down."
                ),
            )
        try:
            response = json.loads(chunks.decode())
        except json.JSONDecodeError as exc:
            raise TransportError(
                "vphone.sock returned malformed JSON",
                diagnosis=f"partial or non-JSON line from {self._path} ({chunks[:80]!r})",
            ) from exc
        if not response.get("ok"):
            raise _error_from(response)
        return response

    def rpc(self, method: str, params: dict | None = None, *, screen: bool = False) -> Any:
        payload: dict[str, Any] = {"t": "rpc", "method": method}
        if params:
            payload["params"] = params
        if screen:
            payload["screen"] = True
        response = self.send(payload)
        return response.get("result", response)

    def ping(self) -> None:
        self.send({"t": "ping"})

    # -- socket verbs (no vphoned needed) --------------------------------

    def tap(self, x: float, y: float, *, screen: bool = False) -> dict[str, Any]:
        return self.send({"t": "tap", "x": x, "y": y, "screen": screen})

    def swipe(
        self, x1: float, y1: float, x2: float, y2: float, *, ms: int = 300, screen: bool = False
    ) -> dict[str, Any]:
        return self.send(
            {"t": "swipe", "x1": x1, "y1": y1, "x2": x2, "y2": y2, "ms": ms, "screen": screen}
        )

    def key(self, name: str, *, screen: bool = False) -> dict[str, Any]:
        return self.send({"t": "key", "name": name, "screen": screen})

    def type(self, text: str, *, screen: bool = False) -> dict[str, Any]:
        """Set the guest clipboard (the socket ``type`` verb does not type)."""
        return self.send({"t": "type", "text": text, "screen": screen})

    def screenshot(self, path: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"t": "screenshot"}
        if path is not None:
            payload["path"] = path
        return self.send(payload)

    def pause(self) -> dict[str, Any]:
        return self.send({"t": "pause"})

    def resume(self) -> dict[str, Any]:
        return self.send({"t": "resume"})


def _error_from(data: dict[str, Any]) -> Vphone2Error:
    """The failure from a failed reply.

    vphoned's refusals carry ``guest_error`` (a ``code``/``message``/``hint``) and
    map to the **target** plane. The automation server's own failures — no guest
    connected, an unknown verb, a stopped VM — carry only a plain ``error``
    string and are an **environment** fault; filing those as target faults
    mislabels infrastructure problems (a dead socket, a mistyped verb).
    """
    err = data.get("guest_error")
    if isinstance(err, dict):
        return GuestError.from_rpc(
            _opt_str(err.get("code")), str(err.get("message", err)), _opt_str(err.get("hint"))
        )
    return TransportError(
        str(data.get("error") or "vphone.sock refused the request"),
        diagnosis="the vphone automation server refused it (host-side), not vphoned",
    )


def _opt_str(value: object) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text or None
