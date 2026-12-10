"""Tests for the subscription-based guest state (poll + stream behind one seam)."""

from __future__ import annotations

import pytest

from dokimos.env.elements import Element
from dokimos.env.sense import (
    LOCK_JS,
    STREAM_JS,
    GuestEvent,
    PollingGuestState,
    SenseTimeout,
    StreamingGuestState,
    labelled_count,
)


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, secs: float) -> None:
        self.now += secs


class FakeSsh:
    """A stand-in for the SSH channel; the reads are monkeypatched at module
    scope, so this only needs to exist."""


class FakeBridge:
    def __init__(self, frontmost: str | None = "com.x", rows: list[Element] | None = None) -> None:
        self._frontmost = frontmost
        self._rows = rows if rows is not None else [_row("Login")]

    def frontmost_bundle_id(self) -> str | None:
        return self._frontmost

    def elements(self, *, process: str | None = None) -> list[Element]:
        return list(self._rows)


def _row(label: str | None) -> Element:
    return Element(label=label, cls="Button", frame=(0.0, 0.0, 10.0, 10.0), depth=1, hidden=False)


class FakeStreamHandle:
    def __init__(self) -> None:
        self.posts: list = []
        self.closed = False

    def post(self, payload: dict) -> None:
        self.posts.append(payload)

    def close(self) -> None:
        self.closed = True


class FakeStreamSession:
    def __init__(self, *, fail_stream: bool = False) -> None:
        self.on_event = None
        self.detached_handler = None
        self.handle = FakeStreamHandle()
        self.fail_stream = fail_stream
        self.closed = False

    def on_detached(self, handler) -> None:
        self.detached_handler = handler

    def stream(self, js: str, on_event) -> FakeStreamHandle:
        if self.fail_stream:
            raise RuntimeError("cannot stream")
        self.on_event = on_event
        return self.handle

    def close(self) -> None:
        self.closed = True


class FakeStreamHost:
    def __init__(self, *, fail_attach: bool = False, fail_stream: bool = False) -> None:
        self.fail_attach = fail_attach
        self.fail_stream = fail_stream
        self.sessions: dict[str, FakeStreamSession] = {}

    def attach(self, name: str) -> FakeStreamSession:
        if self.fail_attach:
            raise RuntimeError("no attach")
        session = FakeStreamSession(fail_stream=self.fail_stream)
        self.sessions[name] = session
        return session

    def emit(self, name: str, payload: dict) -> None:
        self.sessions[name].on_event(payload)

    def detach(self, name: str, reason: str) -> None:
        self.sessions[name].detached_handler(reason)


@pytest.fixture(autouse=True)
def _patch_reads(monkeypatch):
    from dokimos.env import sense as sense_mod

    monkeypatch.setattr(sense_mod, "_ps_hit", lambda ssh, marker: "  885 ?? Rs 0:00.07 /x/App")
    monkeypatch.setattr(sense_mod, "lock_state", lambda ssh: False)
    return sense_mod


def _streaming(host, *, event_sink=None, clock=None, freshness=2.0, bridge=None):
    return StreamingGuestState(
        host,
        FakeSsh(),
        "App",
        bundle_id="com.x",
        bridge=bridge if bridge is not None else FakeBridge(),
        event_sink=event_sink,
        freshness=freshness,
        clock=clock or FakeClock(),
    )


# --- the seam type is satisfiable by both providers -------------------------


def test_polling_and_streaming_satisfy_the_guest_state_protocol():
    # Runtime checkable Protocol isn't used, so assert the surface explicitly.
    for provider in (
        PollingGuestState(FakeStreamHost(), FakeSsh(), "App", bridge=FakeBridge()),
        _streaming(FakeStreamHost()),
    ):
        for name in ("snapshot", "wait_for", "events", "lock_probe", "close"):
            assert callable(getattr(provider, name))
        assert isinstance(provider.source, str)


# --- polling provider --------------------------------------------------------


def test_polling_snapshot_composes_every_channel():
    gs = PollingGuestState(
        FakeStreamHost(), FakeSsh(), "App", bundle_id="com.x", bridge=FakeBridge()
    )
    snap = gs.snapshot()
    assert snap.source == "poll"
    assert snap.alive is True and snap.pid == "885"
    assert snap.lock_state is False
    assert snap.active is True
    assert snap.tree_labels == 1 and snap.tree_ready is True
    assert gs.events() == []


def test_polling_not_ready_without_labels():
    gs = PollingGuestState(
        FakeStreamHost(), FakeSsh(), "App", bundle_id="com.x", bridge=FakeBridge(rows=[])
    )
    assert gs.snapshot().tree_ready is False


def test_polling_wait_for_reads_once_even_with_zero_budget():
    gs = PollingGuestState(
        FakeStreamHost(), FakeSsh(), "App", bundle_id="com.x", bridge=FakeBridge()
    )
    assert gs.wait_for(lambda s: s.alive, budget=0.0).alive is True


# --- streaming provider ------------------------------------------------------


def test_streaming_folds_pushed_events():
    host = FakeStreamHost()
    gs = _streaming(host)
    assert gs.source == "stream"

    host.emit("App", {"type": "tree_ready", "t": 1, "labels": 3, "ready": True})
    snap = gs.snapshot()
    assert snap.tree_ready is True and snap.active is True and snap.alive is True
    assert snap.tree_labels == 3
    assert snap.source == "stream"

    host.emit("App", {"type": "lock", "t": 2, "state": 1})
    assert gs.snapshot().lock_state is True
    host.emit("App", {"type": "lock", "t": 3, "state": 0})
    assert gs.snapshot().lock_state is False

    host.detach("App", "process-terminated")
    assert gs.snapshot().alive is False


def test_streaming_wait_for_returns_when_already_ready():
    host = FakeStreamHost()
    gs = _streaming(host)
    host.emit("App", {"type": "tree_ready", "t": 1, "labels": 2, "ready": True})
    snap = gs.wait_for(lambda s: s.tree_ready and s.alive, budget=5.0, poll=0.01)
    assert snap.tree_ready is True


def test_streaming_readiness_is_a_level_not_a_latch():
    """The stream re-arms readiness: a navigation that drops the tree back to
    hollow must flip the level to not-ready, or the per-step gate would tap a
    scaffolding read."""
    host = FakeStreamHost()
    gs = _streaming(host)
    host.emit("App", {"type": "tree_ready", "t": 1, "labels": 78, "ready": True})
    assert gs.snapshot().tree_ready is True
    host.emit("App", {"type": "tree_ready", "t": 2, "labels": 0, "ready": False})
    assert gs.snapshot().tree_ready is False
    host.emit("App", {"type": "tree_ready", "t": 3, "labels": 40, "ready": True})
    assert gs.snapshot().tree_ready is True


def test_streaming_wait_for_times_out():
    gs = _streaming(FakeStreamHost())
    with pytest.raises(SenseTimeout):
        gs.wait_for(lambda s: False, budget=0.0, poll=0.01)


def test_streaming_retries_attach_until_the_app_is_up(_patch_reads):
    """The drive builds the layer BEFORE launch, so a missing app process is a
    retry (reconciled via poll meanwhile), never a stream failure."""
    host = FakeStreamHost(fail_attach=True)
    gs = _streaming(host)
    assert gs.source == "stream", "a pre-launch attach must not trigger a fallback"
    snap = gs.snapshot()
    assert snap.source == "stream"
    assert snap.alive is True and snap.tree_ready is True  # reconcile via poll


def test_streaming_falls_back_when_stream_fails():
    host = FakeStreamHost(fail_stream=True)
    gs = _streaming(host)
    assert gs.source.startswith("poll (stream fell back")
    assert gs.snapshot().source.startswith("poll")


def test_streaming_reconciles_a_stale_mirror():
    clock = FakeClock(1000.0)
    host = FakeStreamHost()
    gs = _streaming(host, clock=clock, freshness=2.0)
    host.emit("App", {"type": "tree_ready", "t": 1, "labels": 2, "ready": True})
    assert gs.snapshot().updated_at == 1000.0

    clock.advance(5.0)  # the mirror is now stale
    snap = gs.snapshot()
    assert snap.updated_at == 1005.0, "a stale mirror reconciles before it is trusted"
    assert snap.source == "stream", "a reconcile does not change the source story"


def test_streaming_event_sink_receives_events():
    seen: list[GuestEvent] = []
    host = FakeStreamHost()
    gs = _streaming(host, event_sink=seen.append)
    host.emit("App", {"type": "tree_ready", "t": 1, "labels": 2, "ready": True})
    host.emit("App", {"type": "lock", "t": 2, "state": 1})
    assert [e.kind for e in seen] == ["tree_ready", "lock"]
    assert [e.kind for e in gs.events()] == ["tree_ready", "lock"]
    assert seen[0].t_host == 1000.0


def test_streaming_lock_probe_prefers_the_stream_then_falls_back():
    host = FakeStreamHost()
    gs = _streaming(host)
    # No lock event yet: the probe reconciles via notifyutil (False).
    assert gs.lock_probe()() is False
    host.emit("App", {"type": "lock", "t": 1, "state": 1})
    assert gs.lock_probe()() is True


def test_streaming_close_closes_both_sensors():
    host = FakeStreamHost()
    gs = _streaming(host)
    gs.close()
    assert host.sessions["App"].handle.closed is True
    assert host.sessions["SpringBoard"].handle.closed is True


# --- labelled_count ----------------------------------------------------------


def test_labelled_count_ignores_unlabelled_and_hidden():
    rows = [_row("Login"), _row(None), _row("Hidden")]
    rows[2] = Element(label="Hidden", cls="B", frame=(0, 0, 1, 1), depth=1, hidden=True)
    assert labelled_count(rows) == 1


# --- JS source guards --------------------------------------------------------


def test_stream_js_guards():
    assert "send(" in STREAM_JS
    assert "layoutSubviews" in STREAM_JS
    assert "layoutSublayers" in STREAM_JS
    assert "tree_ready" in STREAM_JS
    assert "setInterval" in STREAM_JS
    # existence-check discipline (the forwarding-stub rule) before Interceptor.attach
    assert "class_getInstanceMethod" in STREAM_JS
    assert "method_getImplementation" in STREAM_JS
    # read readiness through the ELEMENTS_JS container walk, not the chisel
    assert "accessibilityElements" in STREAM_JS
    assert "accessibilityElementCount" in STREAM_JS
    assert "_AXSSetAutomationEnabled" in STREAM_JS
    assert "_accessibilityElementsAndContainersDescendingFromViews" not in STREAM_JS
    # readiness is a re-armed LEVEL (emit on transition), not a one-shot latch
    assert "checkTreeState" in STREAM_JS
    assert "ready: ready" in STREAM_JS


def test_lock_js_guards():
    assert "notify_register_check" in LOCK_JS
    assert "notify_get_state" in LOCK_JS
    assert "com.apple.springboard.lockstate" in LOCK_JS
    assert "com.apple.springboard.hasBlankedScreen" in LOCK_JS
    assert "send(" in LOCK_JS
