from dokimos.guest.action import Action
from dokimos.guest.codec import action_to_wire, snapshot_from_wire, snapshot_to_wire
from dokimos.guest.state import ProcessState, SceneState, Snapshot, TreeState


def test_snapshot_round_trips():
    snapshot = Snapshot(
        process=ProcessState(pid=42, alive=True, since=1.5, exit_reason=None),
        scenes=(SceneState("Home", active=True, foreground=True),),
        foreground="com.x",
        lock=False,
        trees=(TreeState("key", 29, "abc"),),
        settled=True,
        seq=7,
        updated_at=9.0,
    )
    assert snapshot_from_wire(snapshot_to_wire(snapshot)) == snapshot


def test_snapshot_from_wire_tolerates_unknown():
    empty = snapshot_from_wire({})
    assert empty == Snapshot()
    partial = snapshot_from_wire({"lock": "yes", "seq": "x", "process": {"pid": "nope"}})
    assert partial.lock is None  # a non-bool is "unknown", never coerced
    assert partial.seq == 0
    assert partial.process.pid is None
    assert partial.process.alive is False


def test_action_serialises_actuation_not_expect():
    wire = action_to_wire(Action("tap", target=("a", "b"), budget=3.0))
    assert wire == {"kind": "tap", "target": ["a", "b"], "budget": 3.0, "exploratory": False}
    assert "expect" not in wire
