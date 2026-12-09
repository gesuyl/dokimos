"""The host control client: the real :class:`GuestAgent` over the wire (spec §13).

One reader thread owns the duplex: it decodes frames, folds pushed events into
the host's :class:`Timeline`, fans them out to subscribers, and resolves pending
requests by ``id``. Public methods are the drive's single control surface; a
link failure is a classified :class:`EnvironmentFault` and marks the client
*wedged* (the drive degrades to poll — it never aborts).
"""

from __future__ import annotations

import contextlib
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any, Protocol, runtime_checkable

from dokimos.guest.action import Action, ActionResult
from dokimos.guest.codec import action_to_wire
from dokimos.guest.events import PROCESS_STARTED, GuestEvent
from dokimos.guest.faults import DokimosFault, EnvironmentFault, Fault, GuestError, TargetFault
from dokimos.guest.predicate import Predicate, parse
from dokimos.guest.protocol import (
    FrameDecoder,
    ProtocolError,
    encode_frame,
    parse_error,
    parse_event,
    request,
)
from dokimos.guest.state import Converged, NotConverged, Snapshot
from dokimos.guest.timeline import Timeline

PROTOCOL_VERSION = 1
_DEFAULT_TIMEOUT = 30.0

_FAULTS: dict[Fault, type[GuestError]] = {
    Fault.ENVIRONMENT: EnvironmentFault,
    Fault.TARGET: TargetFault,
    Fault.DOKIMOS: DokimosFault,
}


@runtime_checkable
class Duplex(Protocol):
    """A connected, byte-oriented, socket-like channel (a socket or an SSH channel)."""

    def sendall(self, data: bytes) -> None: ...
    def recv(self, bufsize: int) -> bytes: ...
    def close(self) -> None: ...


class _LinkClosed(Exception):
    """The duplex reached EOF."""


@dataclass
class _Pending:
    done: threading.Event = field(default_factory=threading.Event)
    result: Any = None
    error: GuestError | None = None


def _error_for(fault: Fault, message: str) -> GuestError:
    return _FAULTS.get(fault, DokimosFault)(message, diagnosis="reported by the guest supervisor")


class ControlClient:
    """The real ``GuestAgent``: a multiplexed control client over one duplex."""

    def __init__(
        self,
        duplex: Duplex,
        *,
        token: str,
        clock: Callable[[], float] = time.monotonic,
        replay_from_seq: int = 0,
    ) -> None:
        self._duplex = duplex
        self._token = token
        self._clock = clock
        self._replay_from_seq = replay_from_seq
        self._timeline = Timeline()
        self._subs: list[Callable[[GuestEvent], None]] = []
        self._errors: list[BaseException] = []
        self._decoder = FrameDecoder()
        self._cond = threading.Condition()
        self._send_lock = threading.Lock()
        self._pending: dict[int, _Pending] = {}
        self._next_id = 0
        self._reader: threading.Thread | None = None
        self._wedged = False
        self._started = False
        self._closed = False
        self._last_seq = replay_from_seq

    # --- lifecycle ----------------------------------------------------------

    def handshake(self, *, timeout: float = _DEFAULT_TIMEOUT) -> None:
        """Start the reader and authenticate with the supervisor's token."""
        if self._started:
            return
        self._reader = threading.Thread(
            target=self._read_loop, name="dokimos-guest-reader", daemon=True
        )
        self._reader.start()
        result = self._request(
            "hello",
            {
                "token": self._token,
                "protocol": PROTOCOL_VERSION,
                "replay_from_seq": self._replay_from_seq,
            },
            timeout=timeout,
        )
        version = result.get("protocol") if isinstance(result, dict) else None
        if version != PROTOCOL_VERSION:
            raise EnvironmentFault(
                f"protocol mismatch: guest speaks {version!r}, host {PROTOCOL_VERSION}",
                diagnosis="guest and host are different builds; reinstall the daemon",
            )
        self._started = True

    def close(self) -> None:
        """Close the duplex and stop the reader. Idempotent."""
        self._closed = True
        with contextlib.suppress(OSError):
            self._duplex.close()
        if self._reader is not None:
            self._reader.join(timeout=2.0)

    def __enter__(self) -> ControlClient:
        self.handshake()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # --- GuestAgent surface -------------------------------------------------

    @property
    def wedged(self) -> bool:
        """True once the link failed; the drive should degrade to poll."""
        return self._wedged

    @property
    def last_seq(self) -> int:
        return self._last_seq

    def start(self) -> None:
        self._ensure_started()
        self._request("start", {}, timeout=_DEFAULT_TIMEOUT)

    def launch(self, bundle_id: str, *, budget: float = _DEFAULT_TIMEOUT) -> Snapshot:
        """Instrumented spawn (agent in before ``main``); returns the settled state."""
        self._ensure_started()
        started_at = self._clock()
        self._request("launch", {"bundle_id": bundle_id}, timeout=budget)
        return self._wait_for(parse(f"event(kind='{PROCESS_STARTED}')"), budget, since=started_at)

    def snapshot(self) -> Snapshot:
        return self._timeline.snapshot()

    def subscribe(self, on_event: Callable[[GuestEvent], None]) -> None:
        with self._cond:
            self._subs.append(on_event)

    def events(self) -> list[GuestEvent]:
        with self._cond:
            return self._timeline.events()

    def wait_for(self, pred: Predicate, *, budget: float, poll: float = 0.05) -> Snapshot:
        self._ensure_started()
        return self._wait_for(pred, budget, poll=poll)

    def converge(self, *, budget: float, sustain: float = 0.15) -> Converged | NotConverged:
        self._ensure_started()
        result = self._request(
            "converge", {"budget": budget, "sustain": sustain}, timeout=budget + 5.0
        )
        if isinstance(result, dict) and result.get("settled"):
            return Converged(at=self._clock())
        reason = result.get("reason") if isinstance(result, dict) else None
        return NotConverged(str(reason or "not settled"))

    def act(self, action: Action) -> ActionResult:
        """Actuate once, then verify ``expect`` over the pushed events (spec §7)."""
        self._ensure_started()
        actuated_at = self._clock()
        result = self._request("act", action_to_wire(action), timeout=action.budget + 5.0)
        ok_actuation = bool(result.get("ok")) if isinstance(result, dict) else False
        if not ok_actuation:
            reason = result.get("reason") if isinstance(result, dict) else "no result"
            return ActionResult(
                ok=False,
                reason=str(reason or "actuation failed"),
                snapshot=self._timeline.snapshot(),
            )
        if action.expect is None or action.exploratory:
            return ActionResult(ok=True, snapshot=self._timeline.snapshot())
        try:
            snapshot = self._wait_for(action.expect, action.budget, since=actuated_at)
        except EnvironmentFault as exc:
            return ActionResult(ok=False, reason=str(exc), snapshot=self._timeline.snapshot())
        return ActionResult(ok=True, snapshot=snapshot)

    def read(self, query: Any, *, timeout: float = _DEFAULT_TIMEOUT) -> Any:
        self._ensure_started()
        return self._request("read", {"query": query}, timeout=timeout)

    def ping(self, *, timeout: float = 5.0) -> float:
        """Round-trip liveness; returns the measured RTT in seconds."""
        self._ensure_started()
        sent = self._clock()
        self._request("ping", {}, timeout=timeout)
        return self._clock() - sent

    # --- internals ----------------------------------------------------------

    def _ensure_started(self) -> None:
        if not self._started:
            self.handshake()

    def _wait_for(
        self,
        pred: Predicate,
        budget: float,
        *,
        since: float | None = None,
        poll: float = 0.05,
    ) -> Snapshot:
        deadline = self._clock() + budget
        with self._cond:
            while True:
                snapshot = self._timeline.snapshot()
                events = self._timeline.events()
                if pred.evaluate(snapshot, events, since=since):
                    return snapshot
                if self._wedged:
                    raise EnvironmentFault(
                        "control link is wedged while waiting",
                        diagnosis=(
                            "the guest supervisor closed the connection; "
                            "reconnect or fall back to poll"
                        ),
                    )
                remaining = deadline - self._clock()
                if remaining <= 0:
                    raise EnvironmentFault(
                        f"predicate did not hold within {budget:g}s: {pred.to_dsl()}",
                        diagnosis=f"the expected event never arrived: {pred.to_dsl()}",
                    )
                self._cond.wait(min(poll, remaining))

    def _request(self, method: str, params: dict[str, Any], *, timeout: float) -> Any:
        with self._cond:
            if self._wedged:
                raise EnvironmentFault(
                    "control link is wedged; the last request cannot be sent",
                    diagnosis="reconnect the guest link or fall back to poll",
                )
            request_id = self._next_id
            self._next_id += 1
            pending = _Pending()
            self._pending[request_id] = pending
        try:
            self._send(request(request_id, method, params))
        except EnvironmentFault:
            self._pending.pop(request_id, None)
            raise
        if not pending.done.wait(timeout):
            self._pending.pop(request_id, None)
            raise EnvironmentFault(
                f"{method} timed out after {timeout:g}s",
                diagnosis="the guest supervisor did not answer; is the daemon running?",
            )
        if pending.error is not None:
            raise pending.error
        return pending.result

    def _send(self, message: dict[str, Any]) -> None:
        data = encode_frame(message)
        try:
            with self._send_lock:
                self._duplex.sendall(data)
        except OSError as exc:
            self._wedge(exc)
            raise EnvironmentFault(
                f"control link send failed: {exc}",
                diagnosis="the guest supervisor is gone; the link is wedged",
            ) from exc

    def _read_loop(self) -> None:
        try:
            while True:
                chunk = self._duplex.recv(65536)
                if not chunk:
                    raise _LinkClosed()
                push: list[GuestEvent] = []
                with self._cond:
                    for message in self._decoder.feed(chunk):
                        if message.get("type") == "event":
                            push.append(self._ingest_event(message))
                        else:
                            self._resolve(message)
                    if push:
                        self._cond.notify_all()
                for event in push:
                    for callback in list(self._subs):
                        try:
                            callback(event)
                        except Exception as exc:  # a subscriber must not kill the link
                            self._errors.append(exc)
        except BaseException as exc:  # noqa: BLE001 - the reader converts everything to a wedge
            self._wedge(exc)

    def _ingest_event(self, message: dict[str, Any]) -> GuestEvent:
        """Parse, stamp ``t_host`` with the host clock, fold into the timeline."""
        parsed = parse_event(message)
        event = replace(parsed, t_host=self._clock())
        self._timeline.apply(event)
        self._last_seq = max(self._last_seq, event.seq)
        return event

    def _resolve(self, message: dict[str, Any]) -> None:
        request_id = message.get("id")
        pending = self._pending.pop(request_id, None) if isinstance(request_id, int) else None
        if pending is None:
            return
        if message.get("ok"):
            pending.result = message.get("result")
        else:
            try:
                fault, text = parse_error(message)
            except ProtocolError as exc:
                pending.error = DokimosFault(
                    f"malformed error response: {exc}", diagnosis="protocol bug in the daemon"
                )
            else:
                pending.error = _error_for(fault, text)
        pending.done.set()

    def _wedge(self, exc: BaseException) -> None:
        with self._cond:
            if self._wedged:
                return
            self._wedged = True
            error = EnvironmentFault(
                f"control link closed: {exc}",
                diagnosis="the guest supervisor closed the connection",
            )
            for pending in self._pending.values():
                pending.error = error
                pending.done.set()
            self._pending.clear()
            self._cond.notify_all()
