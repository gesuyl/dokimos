import pytest

from dokimos.guest import predicate as P
from dokimos.guest.events import GuestEvent
from dokimos.guest.state import ProcessState, Snapshot


def ev(seq: int, kind: str, t_host: float, data: dict | None = None) -> GuestEvent:
    return GuestEvent(seq=seq, kind=kind, t_guest=0.0, t_host=t_host, data=data or {})


def test_event_kind_matches():
    pred = P.parse("event(kind='tree_changed')")
    assert pred.evaluate(Snapshot(), [ev(1, "tree_changed", 1.0)])
    assert not pred.evaluate(Snapshot(), [ev(1, "layout", 1.0)])
    assert not pred.evaluate(Snapshot(), [])


def test_event_data_constraint():
    pred = P.parse("event(kind='tree_changed', data.labels > 0)")
    assert pred.evaluate(Snapshot(), [ev(1, "tree_changed", 1.0, {"labels": 3})])
    assert not pred.evaluate(Snapshot(), [ev(1, "tree_changed", 1.0, {"labels": 0})])
    assert not pred.evaluate(Snapshot(), [ev(1, "tree_changed", 1.0, {})])  # missing path = false


def test_event_contains_operator():
    pred = P.parse("event(kind='log', data.line ~ 'Stored')")
    assert pred.evaluate(Snapshot(), [ev(1, "log", 1.0, {"line": "Stored credentials"})])
    assert not pred.evaluate(Snapshot(), [ev(1, "log", 1.0, {"line": "nothing"})])


def test_snapshot_cmp_and_nested_path():
    assert P.parse("snapshot(lock) == false").evaluate(Snapshot(lock=False))
    assert not P.parse("snapshot(lock) == false").evaluate(Snapshot(lock=True))
    assert P.parse("snapshot(lock) == null").evaluate(Snapshot(lock=None))
    assert P.parse("snapshot(process.alive) == true").evaluate(
        Snapshot(process=ProcessState(alive=True))
    )
    assert P.parse("snapshot(process.pid) > 0").evaluate(Snapshot(process=ProcessState(pid=42)))


def test_all_of_and_any_of():
    snap = Snapshot(lock=False)
    events = [ev(1, "tree_changed", 1.0, {"labels": 5})]
    assert P.parse("all_of(event(kind='tree_changed'), snapshot(lock) == false)").evaluate(
        snap, events
    )
    assert P.parse("any_of(event(kind='layout'), snapshot(lock) == false)").evaluate(snap, events)
    assert not P.parse("any_of(event(kind='layout'), snapshot(lock) == true)").evaluate(
        snap, events
    )


def test_window_filters_by_since():
    pred = P.parse("event(kind='log')")
    assert not pred.evaluate(Snapshot(), [ev(1, "log", 1.0)], since=2.0)
    assert pred.evaluate(Snapshot(), [ev(1, "log", 3.0)], since=2.0)


def test_within_bounds_the_window():
    pred = P.parse("within(1.0, event(kind='log', data.line ~ 'Stored'))")
    assert pred.evaluate(Snapshot(), [ev(1, "log", 5.5, {"line": "Stored"})], since=5.0)
    assert not pred.evaluate(Snapshot(), [ev(1, "log", 7.0, {"line": "Stored"})], since=5.0)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   ",
        "bogus(1)",
        "event(",
        "snapshot(lock) = true",
        "event(kind='x', nope)",
        "snapshot() == true",
        "all_of()",
        "within(x, event(kind='a'))",
    ],
)
def test_malformed_text_raises(text):
    with pytest.raises(P.PredicateError):
        P.parse(text)


def test_always_holds():
    assert P.Always().evaluate(Snapshot())


@pytest.mark.parametrize(
    "text",
    [
        "event()",
        "event(kind='tree_changed')",
        "event(kind='tree_changed', data.labels > 0)",
        "event(kind='log', data.line ~ 'Stored')",
        "snapshot(lock) == false",
        "snapshot(process.alive) == true",
        "snapshot(lock) == null",
        "all_of(event(kind='tree_changed'), snapshot(lock) == false)",
        "any_of(event(kind='layout'), snapshot(lock) == true)",
        "within(1.5, event(kind='log', data.line ~ 'Stored'))",
    ],
)
def test_unparse_round_trips(text):
    pred = P.parse(text)
    assert P.parse(pred.to_dsl()) == pred


def test_unparse_escapes_and_literals():
    assert P.unparse(P.parse(r"event(kind='a\'b')")) == r"event(kind='a\'b')"
    assert P.unparse(P.parse("snapshot(lock) == null")) == "snapshot(lock) == null"
    assert P.unparse(P.parse("snapshot(process.pid) >= 0")) == "snapshot(process.pid) >= 0"


def test_unparse_always_has_no_dsl_form():
    with pytest.raises(P.PredicateError):
        P.unparse(P.Always())
