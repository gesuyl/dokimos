"""Ground-truth guest control — the re-founded interaction layer.

See `docs/foundations/target-architecture.md`. This package is the host-side spine:
events, state, the predicate DSL, the wire protocol, and the `GuestAgent` client.
"""

from dokimos.guest.action import ACTION_KINDS, Action, ActionResult
from dokimos.guest.agent import FakeGuestAgent, GuestAgent
from dokimos.guest.events import KINDS, GuestEvent
from dokimos.guest.faults import (
    DokimosFault,
    EnvironmentFault,
    Fault,
    GuestError,
    TargetFault,
)
from dokimos.guest.predicate import (
    AllOf,
    Always,
    AnyOf,
    EventMatch,
    Predicate,
    PredicateError,
    SnapshotCmp,
    Within,
    parse,
)
from dokimos.guest.protocol import (
    FrameDecoder,
    ProtocolError,
    encode_frame,
    event_message,
    parse_error,
    parse_event,
    request,
    response_error,
    response_ok,
)
from dokimos.guest.replay import ReplayAgent
from dokimos.guest.state import (
    Converged,
    NotConverged,
    ProcessState,
    SceneState,
    Snapshot,
    TreeState,
)
from dokimos.guest.timeline import Timeline

__all__ = [
    "ACTION_KINDS",
    "KINDS",
    "Action",
    "ActionResult",
    "AllOf",
    "Always",
    "AnyOf",
    "Converged",
    "DokimosFault",
    "EnvironmentFault",
    "EventMatch",
    "FakeGuestAgent",
    "Fault",
    "FrameDecoder",
    "GuestAgent",
    "GuestError",
    "GuestEvent",
    "NotConverged",
    "Predicate",
    "PredicateError",
    "ProcessState",
    "ProtocolError",
    "ReplayAgent",
    "SceneState",
    "Snapshot",
    "SnapshotCmp",
    "TargetFault",
    "Timeline",
    "TreeState",
    "Within",
    "encode_frame",
    "event_message",
    "parse",
    "parse_error",
    "parse_event",
    "request",
    "response_error",
    "response_ok",
]
