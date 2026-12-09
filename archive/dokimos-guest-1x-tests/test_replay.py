import pytest

from dokimos.guest.action import Action, ActionResult
from dokimos.guest.events import GuestEvent
from dokimos.guest.faults import EnvironmentFault
from dokimos.guest.predicate import parse
from dokimos.guest.replay import ReplayAgent
from dokimos.guest.state import Converged


def ev(seq: int, kind: str, t_host: float, data: dict | None = None) -> GuestEvent:
    return GuestEvent(seq=seq, kind=kind, t_guest=0.0, t_host=t_host, data=data or {})


def test_launch_advances_to_process_started():
    agent = ReplayAgent.from_events([ev(1, "process_started", 1.0, {"pid": 7}), ev(2, "log", 2.0)])
    snap = agent.launch("com.x")
    assert snap.process.alive is True and snap.process.pid == 7


def test_wait_for_advances_through_the_recording():
    agent = ReplayAgent.from_events(
        [ev(1, "render_commit", 1.0), ev(2, "tree_changed", 2.0, {"labels": 5})]
    )
    snap = agent.wait_for(parse("event(kind='tree_changed')"), budget=1.0)
    tree = snap.tree("key")
    assert tree is not None and tree.labels == 5


def test_wait_for_exhausts_and_raises():
    agent = ReplayAgent.from_events([ev(1, "log", 1.0)])
    with pytest.raises(EnvironmentFault):
        agent.wait_for(parse("event(kind='never')"), budget=1.0)


def test_converge_advances_to_a_converge_event():
    agent = ReplayAgent.from_events(
        [ev(1, "render_commit", 1.0), ev(2, "converge", 2.0, {"settled": True})]
    )
    assert isinstance(agent.converge(budget=1.0), Converged)


def test_act_returns_recorded_results_in_order():
    agent = ReplayAgent.from_events(
        [], results=[ActionResult(ok=True), ActionResult(ok=False, reason="no")]
    )
    assert agent.act(Action("tap")).ok is True
    assert agent.act(Action("tap")).ok is False
