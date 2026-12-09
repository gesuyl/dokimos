"""The one control client the drive depends on (spec §13), plus a deterministic fake."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any, Protocol, runtime_checkable

from dokimos.guest.action import Action, ActionResult
from dokimos.guest.events import PROCESS_STARTED, GuestEvent
from dokimos.guest.faults import EnvironmentFault
from dokimos.guest.predicate import Predicate
from dokimos.guest.state import Converged, NotConverged, ProcessState, Snapshot


@runtime_checkable
class GuestAgent(Protocol):
    """The host's single control client. The drive depends only on this."""

    def start(self) -> None:
        """Ensure the supervisor + gated-launch capability are available."""

    def launch(self, bundle_id: str) -> Snapshot:
        """Instrument-and-spawn the app (agent in before ``main``) and return its state."""

    def close(self) -> None: ...

    def snapshot(self) -> Snapshot: ...

    def subscribe(self, on_event: Callable[[GuestEvent], None]) -> None: ...

    def wait_for(self, pred: Predicate, *, budget: float, poll: float = 0.05) -> Snapshot:
        """Block until ``pred`` holds (over snapshot + event window) or the budget ends."""

    def converge(self, *, budget: float, sustain: float = 0.15) -> Converged | NotConverged: ...

    def act(self, action: Action) -> ActionResult: ...

    def read(self, query: Any) -> Any: ...


@dataclass
class FakeGuestAgent:
    """Deterministic in-memory agent for the drive engine's tests (and replay).

    Holds a snapshot and an event list; ``emit`` pushes events to subscribers and
    appends to the timeline. ``act`` verifies ``expect`` against the current state.
    """

    _snapshot: Snapshot = field(
        default_factory=lambda: Snapshot(process=ProcessState(alive=True, pid=1))
    )
    _events: list[GuestEvent] = field(default_factory=list)
    _subs: list[Callable[[GuestEvent], None]] = field(default_factory=list)
    _seq: int = 0
    calls: list[tuple[str, Any]] = field(default_factory=list)
    reads: dict[str, Any] = field(default_factory=dict)
    clock: Callable[[], float] = time.monotonic
    start_called: bool = False
    closed: bool = False

    def start(self) -> None:
        self.start_called = True

    def launch(self, bundle_id: str) -> Snapshot:
        self.calls.append(("launch", bundle_id))
        self._snapshot = replace(self._snapshot, process=ProcessState(alive=True, pid=1))
        self.emit(PROCESS_STARTED, data={"bundle_id": bundle_id})
        return self._snapshot

    def close(self) -> None:
        self.closed = True

    def snapshot(self) -> Snapshot:
        return self._snapshot

    def set_snapshot(self, snapshot: Snapshot) -> None:
        self._snapshot = snapshot

    def subscribe(self, on_event: Callable[[GuestEvent], None]) -> None:
        self._subs.append(on_event)

    def emit(
        self, kind: str, *, data: dict[str, Any] | None = None, t_guest: float = 0.0
    ) -> GuestEvent:
        """Push one event; returns it. ``t_host`` comes from the clock seam."""
        self._seq += 1
        event = GuestEvent(
            seq=self._seq, kind=kind, t_guest=t_guest, t_host=self.clock(), data=dict(data or {})
        )
        self._events.append(event)
        for callback in list(self._subs):
            callback(event)
        return event

    def events(self) -> list[GuestEvent]:
        return list(self._events)

    def wait_for(self, pred: Predicate, *, budget: float, poll: float = 0.05) -> Snapshot:
        deadline = self.clock() + budget
        while True:
            if pred.evaluate(self._snapshot, self._events):
                return self._snapshot
            if self.clock() >= deadline:
                raise EnvironmentFault(
                    "wait_for budget exhausted", diagnosis="the predicate never held (fake)"
                )
            time.sleep(poll)

    def converge(self, *, budget: float, sustain: float = 0.15) -> Converged | NotConverged:
        if self._snapshot.settled:
            return Converged(at=self.clock())
        return NotConverged("not settled")

    def act(self, action: Action) -> ActionResult:
        self.calls.append(("act", action))
        if action.expect is None or action.expect.evaluate(self._snapshot, self._events):
            return ActionResult(ok=True, snapshot=self._snapshot)
        return ActionResult(
            ok=False, reason=f"expect not satisfied: {action.expect!r}", snapshot=self._snapshot
        )

    def read(self, query: Any) -> Any:
        self.calls.append(("read", query))
        return self.reads.get(str(query))
