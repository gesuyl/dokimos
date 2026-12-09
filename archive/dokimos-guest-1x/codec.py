"""Wire codecs for the value types that cross the host↔guest boundary (spec §14).

The guest is native; these functions are the single place that defines how a
:class:`Snapshot` and an :class:`Action` look on the wire, and they are tolerant
on the way in (a missing or mistyped field degrades to "unknown", never a
crash). Events already have their codec in :mod:`dokimos.guest.protocol`.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from dokimos.guest.action import Action
from dokimos.guest.state import ProcessState, SceneState, Snapshot, TreeState


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _as_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def process_to_wire(process: ProcessState) -> dict[str, Any]:
    return {
        "pid": process.pid,
        "alive": process.alive,
        "since": process.since,
        "exit_reason": process.exit_reason,
    }


def process_from_wire(data: Mapping[str, Any]) -> ProcessState:
    return ProcessState(
        pid=_as_int(data.get("pid")),
        alive=bool(data.get("alive")),
        since=_as_float(data.get("since")),
        exit_reason=_as_str(data.get("exit_reason")),
    )


def snapshot_to_wire(snapshot: Snapshot) -> dict[str, Any]:
    return {
        "process": process_to_wire(snapshot.process),
        "scenes": [
            {"name": scene.name, "active": scene.active, "foreground": scene.foreground}
            for scene in snapshot.scenes
        ],
        "foreground": snapshot.foreground,
        "lock": snapshot.lock,
        "trees": [
            {"surface": tree.surface, "labels": tree.labels, "digest": tree.digest}
            for tree in snapshot.trees
        ],
        "settled": snapshot.settled,
        "seq": snapshot.seq,
        "updated_at": snapshot.updated_at,
    }


def snapshot_from_wire(data: Mapping[str, Any]) -> Snapshot:
    raw_process = data.get("process")
    process = process_from_wire(raw_process) if isinstance(raw_process, Mapping) else ProcessState()
    scenes = tuple(
        SceneState(
            name=str(scene.get("name") or ""),
            active=bool(scene.get("active")),
            foreground=bool(scene.get("foreground")),
        )
        for scene in _mappings(data.get("scenes"))
    )
    trees = tuple(
        TreeState(
            surface=str(tree.get("surface") or ""),
            labels=_as_int(tree.get("labels")) or 0,
            digest=_as_str(tree.get("digest")),
        )
        for tree in _mappings(data.get("trees"))
    )
    lock = data.get("lock")
    return Snapshot(
        process=process,
        scenes=scenes,
        foreground=_as_str(data.get("foreground")),
        lock=lock if isinstance(lock, bool) else None,
        trees=trees,
        settled=bool(data.get("settled")),
        seq=_as_int(data.get("seq")) or 0,
        updated_at=_as_float(data.get("updated_at")) or 0.0,
    )


def _mappings(value: Any) -> list[Mapping[str, Any]]:
    if not isinstance(value, (list, tuple)):
        return []
    return [item for item in value if isinstance(item, Mapping)]


def _jsonable(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


def action_to_wire(action: Action) -> dict[str, Any]:
    """The *actuation* only — ``expect`` is verified host-side (spec §7, §14).

    The guest executes the verb and emits the resulting events; the host decides
    success by evaluating the predicate over the timeline. One DSL evaluator.
    """
    return {
        "kind": action.kind,
        "target": _jsonable(action.target),
        "budget": action.budget,
        "exploratory": action.exploratory,
    }
