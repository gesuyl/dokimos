"""Action verbs and their verified results (spec §7)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from dokimos.guest.events import GuestEvent
from dokimos.guest.predicate import Predicate
from dokimos.guest.state import Snapshot

TAP = "tap"
SWIPE = "swipe"
TYPE = "type"
KEY = "key"
SEND_ACTION = "send-action"
CALL = "call"
SET_VALUE = "set-value"

ACTION_KINDS = frozenset({TAP, SWIPE, TYPE, KEY, SEND_ACTION, CALL, SET_VALUE})


@dataclass(frozen=True)
class Action:
    """One actuation.

    ``expect`` is the required post-condition: strict by default, so success needs
    the observed event. ``exploratory=True`` is the explicit opt-out for a step
    with no observable effect.
    """

    kind: str
    target: Any = None
    expect: Predicate | None = None
    budget: float = 10.0
    exploratory: bool = False


@dataclass(frozen=True)
class ActionResult:
    """Outcome of an action. ``ok`` requires the observed event unless exploratory."""

    ok: bool
    matched: GuestEvent | None = None
    snapshot: Snapshot | None = None
    reason: str = ""
