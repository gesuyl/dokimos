"""Replay a recorded event stream as a GuestAgent — the deterministic harness (spec §11)."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from dokimos.guest.action import Action, ActionResult
from dokimos.guest.events import GuestEvent
from dokimos.guest.faults import EnvironmentFault
from dokimos.guest.predicate import Predicate
from dokimos.guest.state import Converged, NotConverged, Snapshot
from dokimos.guest.timeline import Timeline


@dataclass
class ReplayAgent:
    """A deterministic ``GuestAgent`` over a recorded timeline.

    ``wait_for`` / ``converge`` advance through the recorded events (so the drive
    engine is exercised headlessly and deterministically); ``act`` returns the
    recorded results in order, so replay never calls a model.
    """

    recorded: list[GuestEvent] = field(default_factory=list)
    results: list[ActionResult] = field(default_factory=list)
    timeline: Timeline = field(default_factory=Timeline)
    _cursor: int = 0
    calls: list[tuple[str, Any]] = field(default_factory=list)

    @classmethod
    def from_events(
        cls, events: Iterable[GuestEvent], *, results: list[ActionResult] | None = None
    ) -> ReplayAgent:
        return cls(recorded=list(events), results=list(results or []))

    def start(self) -> None:
        self.calls.append(("start", None))

    def close(self) -> None:
        self.calls.append(("close", None))

    def launch(self, bundle_id: str) -> Snapshot:
        self.calls.append(("launch", bundle_id))
        self._advance(lambda: self.timeline.snapshot().process.alive)
        return self.timeline.snapshot()

    def snapshot(self) -> Snapshot:
        return self.timeline.snapshot()

    def subscribe(self, on_event: Callable[[GuestEvent], None]) -> None:
        self.calls.append(("subscribe", None))

    def _advance(self, satisfied: Callable[[], bool]) -> bool:
        while not satisfied():
            if self._cursor >= len(self.recorded):
                return False
            self.timeline.apply(self.recorded[self._cursor])
            self._cursor += 1
        return True

    def wait_for(self, pred: Predicate, *, budget: float, poll: float = 0.05) -> Snapshot:
        held = self._advance(
            lambda: pred.evaluate(self.timeline.snapshot(), self.timeline.events())
        )
        if not held:
            raise EnvironmentFault(
                "replay exhausted",
                diagnosis="the recorded stream ended before the predicate held",
            )
        return self.timeline.snapshot()

    def converge(self, *, budget: float, sustain: float = 0.15) -> Converged | NotConverged:
        if self._advance(lambda: self.timeline.snapshot().settled):
            return Converged(at=self.timeline.snapshot().updated_at)
        return NotConverged("no converge event in the recording")

    def act(self, action: Action) -> ActionResult:
        self.calls.append(("act", action))
        if self.results:
            return self.results.pop(0)
        return ActionResult(ok=True, snapshot=self.timeline.snapshot())

    def read(self, query: Any) -> Any:
        self.calls.append(("read", query))
        return None
