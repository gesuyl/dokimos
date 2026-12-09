from dokimos.guest.events import GuestEvent
from dokimos.guest.timeline import Timeline


def ev(seq: int, kind: str, t_host: float, data: dict | None = None) -> GuestEvent:
    return GuestEvent(seq=seq, kind=kind, t_guest=0.0, t_host=t_host, data=data or {})


def test_folds_lifecycle_and_state():
    timeline = Timeline()
    timeline.apply(ev(1, "process_started", 1.0, {"pid": 42}))
    assert timeline.snapshot().process.alive is True
    assert timeline.snapshot().process.pid == 42

    timeline.apply(ev(2, "foreground", 2.0, {"bundle": "com.x"}))
    assert timeline.snapshot().foreground == "com.x"

    timeline.apply(ev(3, "lock_state", 3.0, {"locked": True}))
    assert timeline.snapshot().lock is True


def test_process_exit_records_the_reason():
    timeline = Timeline()
    timeline.apply(ev(1, "process_started", 1.0, {"pid": 1}))
    timeline.apply(ev(2, "process_exited", 2.0, {"reason": "SIGSEGV"}))
    assert timeline.snapshot().process.alive is False
    assert timeline.snapshot().process.exit_reason == "SIGSEGV"


def test_tree_changed_updates_a_surface():
    timeline = Timeline()
    timeline.apply(ev(1, "tree_changed", 1.0, {"surface": "key", "labels": 29, "digest": "abc"}))
    tree = timeline.snapshot().tree("key")
    assert tree is not None
    assert tree.labels == 29 and tree.digest == "abc"


def test_render_clears_settled_and_converge_sets_it():
    timeline = Timeline()
    timeline.apply(ev(1, "converge", 1.0, {"settled": True}))
    assert timeline.snapshot().settled is True
    timeline.apply(ev(2, "render_commit", 2.0, {}))
    assert timeline.snapshot().settled is False
    timeline.apply(ev(3, "converge", 3.0, {"settled": True}))
    assert timeline.snapshot().settled is True


def test_seq_and_updated_at_track_the_stream():
    timeline = Timeline()
    timeline.extend([ev(1, "log", 5.0), ev(2, "log", 6.0)])
    assert timeline.snapshot().seq == 2
    assert timeline.snapshot().updated_at == 6.0
    assert [e.seq for e in timeline.events()] == [1, 2]
