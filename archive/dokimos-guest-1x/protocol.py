"""Wire protocol: length-prefixed JSON frames (spec §14).

Envelope ``type`` is one of ``request`` | ``response`` | ``event``. Requests carry
``id``, ``method`` and ``params``; responses carry ``id`` and either ``result`` or
a typed ``error`` (``class`` + ``message``); events carry the ground-truth event.
"""

from __future__ import annotations

import json
import struct
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from dokimos.guest.events import GuestEvent
from dokimos.guest.faults import Fault

HEADER = struct.Struct(">I")
MAX_FRAME = 8 * 1024 * 1024


class ProtocolError(ValueError):
    """A malformed frame or message."""


def encode_frame(message: Mapping[str, Any]) -> bytes:
    """Encode one message as ``<4-byte length><json>``."""
    payload = json.dumps(message, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_FRAME:
        raise ProtocolError(f"frame too large: {len(payload)} bytes")
    return HEADER.pack(len(payload)) + payload


@dataclass
class FrameDecoder:
    """Incremental decoder: feed bytes, yield whole messages (partial frames kept)."""

    _buffer: bytearray = field(default_factory=bytearray)

    def feed(self, data: bytes) -> Iterator[dict[str, Any]]:
        self._buffer.extend(data)
        while True:
            if len(self._buffer) < HEADER.size:
                return
            (length,) = HEADER.unpack_from(self._buffer, 0)
            if length > MAX_FRAME:
                raise ProtocolError(f"declared frame too large: {length}")
            end = HEADER.size + length
            if len(self._buffer) < end:
                return
            body = bytes(self._buffer[HEADER.size : end])
            del self._buffer[:end]
            try:
                message = json.loads(body)
            except json.JSONDecodeError as exc:
                raise ProtocolError(f"bad JSON frame: {exc}") from exc
            if not isinstance(message, dict):
                raise ProtocolError("frame is not a JSON object")
            yield message

    def pending(self) -> int:
        """Bytes buffered but not yet forming a whole frame."""
        return len(self._buffer)


def request(
    request_id: int, method: str, params: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    return {"type": "request", "id": request_id, "method": method, "params": dict(params or {})}


def response_ok(request_id: int, result: Any) -> dict[str, Any]:
    return {"type": "response", "id": request_id, "ok": True, "result": result}


def response_error(request_id: int, fault: Fault, message: str) -> dict[str, Any]:
    return {
        "type": "response",
        "id": request_id,
        "ok": False,
        "error": {"class": fault.value, "message": message},
    }


def event_message(event: GuestEvent) -> dict[str, Any]:
    return {
        "type": "event",
        "seq": event.seq,
        "event": event.kind,
        "t_guest": event.t_guest,
        "t_host": event.t_host,
        "data": dict(event.data),
    }


def parse_event(message: Mapping[str, Any]) -> GuestEvent:
    """Parse an ``event`` envelope into a :class:`GuestEvent`."""
    if message.get("type") != "event":
        raise ProtocolError(f"not an event message: {message.get('type')!r}")
    try:
        return GuestEvent(
            seq=int(message["seq"]),
            kind=str(message["event"]),
            t_guest=float(message["t_guest"]),
            t_host=float(message["t_host"]),
            data=dict(message.get("data") or {}),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ProtocolError(f"malformed event: {exc}") from exc


def parse_error(message: Mapping[str, Any]) -> tuple[Fault, str]:
    """Parse a failed ``response`` into ``(fault, message)``."""
    error = message.get("error")
    if not isinstance(error, Mapping):
        raise ProtocolError("response has no error object")
    try:
        fault = Fault(str(error["class"]))
    except (KeyError, ValueError) as exc:
        raise ProtocolError(f"unknown fault class: {error.get('class')!r}") from exc
    return fault, str(error.get("message", ""))
