import pytest

from dokimos.guest.action import Action
from dokimos.guest.agent import FakeGuestAgent, GuestAgent
from dokimos.guest.faults import EnvironmentFault
from dokimos.guest.predicate import parse
from dokimos.guest.state import Converged, NotConverged, Snapshot


def test_fake_satisfies_the_protocol():
    assert isinstance(FakeGuestAgent(), GuestAgent)


def test_subscribe_receives_events():
    agent = FakeGuestAgent()
    seen = []
    agent.subscribe(seen.append)
    agent.emit("tree_changed", data={"labels": 2})
    assert [event.kind for event in seen] == ["tree_changed"]


def test_launch_emits_process_started():
    agent = FakeGuestAgent()
    snap = agent.launch("com.x")
    assert snap.process.alive is True
    assert [event.kind for event in agent.events()] == ["process_started"]
    assert ("launch", "com.x") in agent.calls


def test_wait_for_returns_when_satisfied():
    agent = FakeGuestAgent()
    agent.emit("tree_changed", data={"labels": 5})
    snap = agent.wait_for(parse("event(kind='tree_changed')"), budget=1.0)
    assert snap.process.alive is True


def test_wait_for_times_out_classified():
    agent = FakeGuestAgent()
    with pytest.raises(EnvironmentFault):
        agent.wait_for(parse("event(kind='nope')"), budget=0.0)


def test_converge_reflects_settled():
    assert isinstance(FakeGuestAgent(Snapshot(settled=True)).converge(budget=1.0), Converged)
    assert isinstance(FakeGuestAgent(Snapshot(settled=False)).converge(budget=1.0), NotConverged)


def test_act_verifies_expect():
    agent = FakeGuestAgent()
    ok = agent.act(Action("tap", target="Login", expect=parse("snapshot(process.alive) == true")))
    assert ok.ok is True
    bad = agent.act(Action("tap", expect=parse("event(kind='never')")))
    assert bad.ok is False
    no_expect = agent.act(Action("swipe"))
    assert no_expect.ok is True
