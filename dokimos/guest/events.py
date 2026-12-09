"""Guest event vocabulary and the immutable event record (spec §5)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

PROCESS_STARTED = "process_started"
PROCESS_EXITED = "process_exited"
SCENE_STATE = "scene_state"
RENDER_COMMIT = "render_commit"
TREE_CHANGED = "tree_changed"
ALERT_PRESENTED = "alert_presented"
LOCK_STATE = "lock_state"
FOREGROUND = "foreground"
LOG = "log"
NET = "net"
CONVERGE = "converge"
DROPPED = "dropped"

KINDS = frozenset(
    {
        PROCESS_STARTED,
        PROCESS_EXITED,
        SCENE_STATE,
        RENDER_COMMIT,
        TREE_CHANGED,
        ALERT_PRESENTED,
        LOCK_STATE,
        FOREGROUND,
        LOG,
        NET,
        CONVERGE,
        DROPPED,
    }
)


@dataclass(frozen=True)
class GuestEvent:
    """One pushed ground-truth event.

    ``seq`` is a monotonic, non-decreasing ordering key; ``t_guest`` is the
    guest's own monotonic clock and ``t_host`` the host's receive time, so
    "was it ready before the tap?" is answerable (spec §5).
    """

    seq: int
    kind: str
    t_guest: float
    t_host: float
    data: Mapping[str, Any] = field(default_factory=dict)
