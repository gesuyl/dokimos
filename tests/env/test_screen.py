"""Screen-state probe + convergence (no screenshot oracle)."""

import pytest

from dokimos.env.screen import (
    PANEL_FALLBACK,
    ScreenGuard,
    ScreenStateError,
    converge_home,
)


class SockStub:
    """Records the input convergence sends; convergence reads no frame."""

    def __init__(self):
        self.keys: list[str] = []
        self.swipes: list[tuple] = []

    def key(self, name):
        self.keys.append(name)
        return {"ok": True}

    def swipe(self, *a, ms=300):
        self.swipes.append(a)
        return {"ok": True}


def _probe(*states):
    """A probe yielding `states` in order, sticky on the last."""
    it = iter(states)
    last = states[-1]
    return lambda: next(it, last)


def test_converge_from_sleep(monkeypatch):
    monkeypatch.setattr("dokimos.env.screen.time.sleep", lambda s: None)
    sock = SockStub()
    out = converge_home(sock, probe=_probe(True, True, False), settle=0.0)
    assert out["converged"] is True
    assert out["presses"] >= 2
    assert sock.keys == ["home", "home"], "each locked (blanked) read wakes with HOME"
    assert len(sock.swipes) == 1, "the awake read is unlocked with a swipe"


def test_converge_awake_frame_unlocks_without_home(monkeypatch):
    monkeypatch.setattr("dokimos.env.screen.time.sleep", lambda s: None)
    sock = SockStub()
    out = converge_home(sock, probe=_probe(False), settle=0.0)
    assert out["converged"] is True
    assert sock.keys == [], "an awake frame is never woken with HOME"
    assert len(sock.swipes) == 1


def test_converge_never_wakes_raises(monkeypatch):
    monkeypatch.setattr("dokimos.env.screen.time.sleep", lambda s: None)
    sock = SockStub()
    with pytest.raises(ScreenStateError, match="did not converge"):
        converge_home(sock, probe=_probe(True), settle=0.0, max_presses=3)
    assert len(sock.keys) == 3, "bounded: one HOME per press, then the raise"


def test_converge_verify_gates_success(monkeypatch):
    monkeypatch.setattr("dokimos.env.screen.time.sleep", lambda s: None)
    sock = SockStub()
    calls = []

    def verify() -> bool:
        calls.append(1)
        return len(calls) > 1  # fails the first awake read, passes after

    out = converge_home(sock, probe=_probe(False), settle=0.0, verify=verify)
    assert out["converged"] is True and out["presses"] >= 2


def test_converge_unknown_wakes_then_unlocks_without_a_screenshot():
    # No probe ⇒ unknown; HOME (wake) then the unlock swipe, both inert at home.
    sock = SockStub()
    out = converge_home(sock, probe=None, settle=0.0)
    assert out["converged"] is True
    assert sock.keys == ["home"] and len(sock.swipes) == 1


def test_converge_dead_probe_is_unknown_then_converges():
    sock = SockStub()

    def dead() -> bool | None:
        raise RuntimeError("notifyutil unreachable")

    out = converge_home(sock, probe=dead, settle=0.0)
    assert out["converged"] is True
    assert sock.keys == ["home"] and len(sock.swipes) == 1


# ScreenGuard with a frontmost/state probe


class _Rig:
    """A ScreenGuard with the `screen` probe's scripted answers (the last one
    sticks; an Exception raises), a fake clock, and every convergence."""

    def __init__(self, screen):
        self.converges = []
        self.probes = 0
        self.now = 100.0
        answers = list(screen)

        def probe():
            self.probes += 1
            answer = answers[min(self.probes - 1, len(answers) - 1)]
            if isinstance(answer, Exception):
                raise answer
            return answer

        def converge(sock, **kw):
            self.converges.append(kw)
            return {"converged": True, "presses": 1}

        self.guard = ScreenGuard(object(), clock=lambda: self.now, converge=converge, screen=probe)

    def stale(self):
        self.now += 4.0  # past stale_after


def test_app_foreground_is_delivered_without_a_home_press():
    """An awake foreground app receives input without a HOME press."""
    rig = _Rig(["app:com.dokimos.fixturev2"])
    rig.guard.before_input()
    rig.guard.before_input()  # fresh — no probe, no converge
    assert rig.converges == []
    assert rig.probes == 1
    rig.stale()
    rig.guard.before_input()
    assert rig.converges == []
    assert rig.probes == 2


def test_blanked_screen_converges_even_for_a_known_app():
    # A blanked/locked display reports "locked" (never "app:"), so a foreground
    # app over an asleep screen still converges.
    rig = _Rig(["locked"])
    rig.guard.before_input()
    assert len(rig.converges) == 1


@pytest.mark.parametrize("state", ["home", "locked", "unconfirmed"])
def test_home_locked_and_unconfirmed_converge(state):
    rig = _Rig([state])
    rig.guard.before_input()
    assert len(rig.converges) == 1


def test_probe_failure_converges():
    # A degraded session still needs lock protection.
    rig = _Rig([RuntimeError("frida-server unreachable")])
    rig.guard.before_input()
    assert len(rig.converges) == 1


def test_fresh_input_never_probes():
    rig = _Rig(["app:com.dokimos.fixturev2"])
    rig.guard.before_input()
    rig.guard.before_input()
    rig.guard.before_input()
    assert rig.probes == 1, "the common path: no probe"


def test_failed_effect_with_an_app_up_does_not_home():
    # a failed effect on an awake, unlocked, rendering app is not a
    # screen-state problem
    rig = _Rig(["app:com.dokimos.fixturev2"])
    rig.guard.before_input()
    rig.guard.report_effect(False)
    rig.guard.before_input()  # dirty → re-probe → the app again → deliver
    assert rig.converges == []
    assert rig.probes == 2


def test_fast_path_and_staleness(monkeypatch):
    converges = []

    def fake_converge(sock, **kw):
        converges.append(kw)
        return {"converged": True, "presses": 1}

    now = [100.0]
    guard = ScreenGuard(object(), clock=lambda: now[0], converge=fake_converge)
    guard.before_input()
    guard.before_input()  # fresh — no re-converge
    assert len(converges) == 1
    now[0] += 4.0  # past stale_after (3.0s — under the ~5s lock re-sleep)
    guard.before_input()
    assert len(converges) == 2


def test_failed_effect_forces_reconverge():
    converges = []

    def fake_converge(sock, **kw):
        converges.append(1)
        return {"converged": True, "presses": 1}

    guard = ScreenGuard(object(), clock=lambda: 100.0, converge=fake_converge)
    guard.before_input()
    guard.report_effect(False)
    guard.before_input()  # clock never advanced — still re-converges
    assert len(converges) == 2


# KeepAwake


def test_keep_awake_swipes_periodically_and_stops():
    import time as time_mod

    from dokimos.env.screen import KeepAwake

    class SockStub:
        def __init__(self):
            self.swipes = []

        def swipe(self, *a, ms=300):
            self.swipes.append(a)

    sock = SockStub()
    ka = KeepAwake(sock, interval=0.05)
    ka.start()
    time_mod.sleep(0.25)
    ka.stop()
    n = len(sock.swipes)
    time_mod.sleep(0.2)
    assert n >= 2, "periodic inert swipes flowed"
    assert len(sock.swipes) == n, "stop() halts the thread"


def test_keep_awake_survives_a_dead_sock():
    import time as time_mod

    from dokimos.env.screen import KeepAwake

    class DeadSock:
        def swipe(self, *a, ms=300):
            raise RuntimeError("sock gone")

    ka = KeepAwake(DeadSock(), interval=0.05)
    ka.start()
    time_mod.sleep(0.15)
    ka.stop()  # must not raise despite the dead sock


def test_keep_awake_recovers_a_lock_when_not_foreground():
    import time as time_mod

    from dokimos.env.screen import KeepAwake

    class Sock:
        def __init__(self):
            self.swipes: list[tuple] = []
            self.keys: list[str] = []

        def swipe(self, *a, ms=300):
            self.swipes.append(a)

        def key(self, name):
            self.keys.append(name)

    sock = Sock()
    ka = KeepAwake(sock, interval=0.05, app_foreground=lambda: False)
    ka.start()
    time_mod.sleep(0.2)
    ka.stop()
    # No probe in the keep-awake thread ⇒ unknown ⇒ HOME then the full-height
    # unlock swipe, both sized from the panel constant.
    assert "home" in sock.keys, f"the unknown state wakes with HOME: {sock.keys}"
    assert any(abs(s[1] - 0.85 * PANEL_FALLBACK[1]) < 1 for s in sock.swipes), (
        f"converge's full-height unlock swipe flowed: {sock.swipes}"
    )


def test_keep_awake_uses_the_inert_swipe_when_foreground():
    import time as time_mod

    from dokimos.env.screen import KeepAwake

    class Sock:
        def __init__(self):
            self.swipes: list[tuple] = []

        def swipe(self, *a, ms=300):
            self.swipes.append(a)

    sock = Sock()
    ka = KeepAwake(sock, interval=0.05, app_foreground=lambda: True)
    ka.start()
    time_mod.sleep(0.2)
    ka.stop()
    assert sock.swipes and all(s[1] == 1500 for s in sock.swipes), sock.swipes
