"""Fold pushed events into a running Snapshot — the host-side mirror (spec §5, §8).

The agent is the authority; this mirror is the host's cache of it, rebuilt purely
from the event stream so a replay of the stream reproduces the exact state.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from typing import Any

from dokimos.guest.events import (
    CONVERGE,
    FOREGROUND,
    LOCK_STATE,
    PROCESS_EXITED,
    PROCESS_STARTED,
    RENDER_COMMIT,
    SCENE_STATE,
    TREE_CHANGED,
    GuestEvent,
)
from dokimos.guest.state import ProcessState, SceneState, Snapshot, TreeState


def _opt_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


class Timeline:
    """The host's incremental view of guest state, folded from pushed events."""

    def __init__(self) -> None:
        self._snapshot = Snapshot()
        self._events: list[GuestEvent] = []

    def apply(self, event: GuestEvent) -> Snapshot:
        """Fold one event in; returns the updated snapshot."""
        self._events.append(event)
        self._snapshot = _fold(self._snapshot, event)
        return self._snapshot

    def extend(self, events: Iterable[GuestEvent]) -> Snapshot:
        for event in events:
            self.apply(event)
        return self._snapshot

    def snapshot(self) -> Snapshot:
        return self._snapshot

    def events(self) -> list[GuestEvent]:
        return list(self._events)


def _fold(snapshot: Snapshot, event: GuestEvent) -> Snapshot:
    data = event.data
    base = replace(snapshot, seq=event.seq, updated_at=event.t_host)
    if event.kind == PROCESS_STARTED:
        return replace(
            base,
            process=ProcessState(pid=_opt_int(data.get("pid")), alive=True, since=event.t_host),
        )
    if event.kind == PROCESS_EXITED:
        return replace(
            base,
            process=replace(
                snapshot.process, alive=False, exit_reason=str(data.get("reason") or "")
            ),
        )
    if event.kind == SCENE_STATE:
        name = str(data.get("name") or "")
        scene = SceneState(
            name=name, active=bool(data.get("active")), foreground=snapshot.foreground == name
        )
        scenes = tuple(s for s in snapshot.scenes if s.name != name) + (scene,)
        return replace(base, scenes=scenes)
    if event.kind == FOREGROUND:
        return replace(base, foreground=data.get("bundle"))
    if event.kind == LOCK_STATE:
        return replace(base, lock=data.get("locked"))
    if event.kind == TREE_CHANGED:
        surface = str(data.get("surface") or "key")
        tree = TreeState(
            surface=surface, labels=int(data.get("labels") or 0), digest=data.get("digest")
        )
        trees = tuple(t for t in snapshot.trees if t.surface != surface) + (tree,)
        return replace(base, trees=trees)
    if event.kind == CONVERGE:
        return replace(base, settled=bool(data.get("settled", True)))
    if event.kind == RENDER_COMMIT:
        # Render activity means "not settled" until a converge event says otherwise.
        return replace(base, settled=False)
    return base
