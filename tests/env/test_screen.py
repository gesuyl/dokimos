"""Screen-state oracle + convergence."""

import io

import pytest
from PIL import Image

from dokimos.env.screen import (
    BLACK_MEAN_THRESHOLD,
    ScreenGuard,
    ScreenStateError,
    converge_home,
    screen_black,
)


class FrameSock:
    """Serves one PNG per screenshot call, written to the requested path."""

    def __init__(self, frames: list[bytes] | bytes):
        self._frames = [frames] if isinstance(frames, bytes) else list(frames)
        self.i = 0
        self.homes = 0
        self.swipes: list[tuple] = []

    def screenshot(self, path=None):
        from pathlib import Path

        frame = self._frames[min(self.i, len(self._frames) - 1)]
        self.i += 1
        Path(path).write_bytes(frame)
        return {"ok": True}

    def key(self, name):
        if name == "home":
            self.homes += 1
        return {"ok": True}

    def swipe(self, *a, ms=300):
        self.swipes.append(a)
        return {"ok": True}


def _solid(rgb: tuple[int, int, int]) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (1290, 2796), rgb).save(buf, format="PNG")
    return buf.getvalue()


BLACK = _solid((0, 0, 0))
DIM_CONTENT = _solid((28, 28, 32))


def test_black_frame_is_black():
    assert screen_black(FrameSock(BLACK)) is True


def test_dim_content_frame_is_not_black():
    # dim content is still far above a black frame's mean
    assert screen_black(FrameSock(DIM_CONTENT)) is False


def test_threshold_constant_in_band():
    assert 2.0 <= BLACK_MEAN_THRESHOLD <= 20.0


class MachineSock(FrameSock):
    """Serves BLACK for the first `wake_after` screenshots, then DIM_CONTENT.
    `homes` counts home presses (the machine's state driver)."""

    def __init__(self, wake_after: int):
        super().__init__([])
        self._wake_after = wake_after
        self._reads = 0

    def screenshot(self, path=None):
        from pathlib import Path

        self._reads += 1
        Path(path).write_bytes(BLACK if self._reads < self._wake_after else DIM_CONTENT)
        return {"ok": True}


def test_converge_from_sleep(monkeypatch):
    monkeypatch.setattr("dokimos.env.screen.time.sleep", lambda s: None)
    sock = MachineSock(wake_after=2)  # black for 2 reads, then awake
    out = converge_home(sock, settle=0.0)
    assert out["converged"] is True
    assert out["presses"] >= 2  # wake (HOME while black) + unlock (swipe when awake)
    assert len(sock.swipes) >= 1, "the awake frame is unlocked with a swipe"


def test_converge_never_wakes_raises(monkeypatch):
    from pytest import raises

    monkeypatch.setattr("dokimos.env.screen.time.sleep", lambda s: None)
    sock = MachineSock(wake_after=99)  # black forever
    with raises(ScreenStateError, match="did not converge"):
        converge_home(sock, settle=0.0)


def test_converge_verify_gates_success(monkeypatch):
    monkeypatch.setattr("dokimos.env.screen.time.sleep", lambda s: None)
    sock = MachineSock(wake_after=1)
    calls = []

    def verify() -> bool:
        calls.append(sock.homes)
        return len(calls) > 1  # fails the first non-black read, passes after

    out = converge_home(sock, settle=0.0, verify=verify)
    assert out["converged"] is True and out["presses"] >= 2


def test_fast_path_and_staleness(monkeypatch):
    converges = []

    def fake_converge(sock, **kw):
        converges.append(kw)
        return {"converged": True, "presses": 1}

    now = [100.0]
    guard = ScreenGuard(FrameSock(DIM_CONTENT), clock=lambda: now[0], converge=fake_converge)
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

    guard = ScreenGuard(FrameSock(DIM_CONTENT), clock=lambda: 100.0, converge=fake_converge)
    guard.before_input()
    guard.report_effect(False)
    guard.before_input()  # clock never advanced — still re-converges
    assert len(converges) == 2


# ScreenGuard with a frontmost probe


class _Rig:
    """A ScreenGuard with every seam injected and recorded: the `screen`
    probe's scripted answers (the last one sticks; an Exception raises), the
    `black` oracle's answer, a fake clock, and every convergence."""

    def __init__(self, screen, *, black=False):
        self.converges = []
        self.probes = 0
        self.black_reads = 0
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

        def is_black(sock):
            self.black_reads += 1
            return black

        self.guard = ScreenGuard(
            FrameSock(DIM_CONTENT),
            clock=lambda: self.now,
            converge=converge,
            screen=probe,
            black=is_black,
        )

    def stale(self):
        self.now += 4.0  # past stale_after


def test_app_foreground_and_awake_is_delivered_without_a_home_press():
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


def test_app_over_a_black_frame_converges():
    # frontmost is registrar state that outlives a display gone to sleep —
    # luminance is the guard's physical oracle
    rig = _Rig(["app:com.dokimos.fixturev2"], black=True)
    rig.guard.before_input()
    assert len(rig.converges) == 1
    assert rig.black_reads == 1


@pytest.mark.parametrize("state", ["home", "locked", "unconfirmed"])
def test_home_locked_and_unconfirmed_converge(state):
    rig = _Rig([state])
    rig.guard.before_input()
    assert len(rig.converges) == 1
    assert rig.black_reads == 0, "the black oracle is asked only for an app"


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
    assert rig.probes == 1, "the common path: no probe, no screenshot"


def test_failed_effect_with_an_app_up_does_not_home():
    # a failed effect on an awake, unlocked, rendering app is not a
    # screen-state problem
    rig = _Rig(["app:com.dokimos.fixturev2"])
    rig.guard.before_input()
    rig.guard.report_effect(False)
    rig.guard.before_input()  # dirty → re-probe → the app again → deliver
    assert rig.converges == []
    assert rig.probes == 2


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


class SockStub:
    """Minimal sock stub for screen tests (same shape as drive tests)."""

    def __init__(self, frames=None):
        self.keys = []
        self.swipes = []
        self._frames = frames or []

    def key(self, name):
        self.keys.append(name)

    def swipe(self, *a, ms=300):
        self.swipes.append(a)

    def screenshot(self, path=None):
        from pathlib import Path as _P

        if not self._frames:
            import io

            from PIL import Image

            buf = io.BytesIO()
            Image.new("RGB", (400, 800), (60, 60, 60)).save(buf, format="PNG")
            _P(path).write_bytes(buf.getvalue())
            return
        frame = self._frames.pop(0) if self._frames else self._frames[-1]
        if isinstance(frame, bytes):
            from pathlib import Path as _P

            _P(path).write_bytes(frame)
        else:
            from pathlib import Path as _P

            _P(path).write_bytes(frame)


def test_converge_home_unlocks_an_awake_frame_with_a_swipe(tmp_path):
    import io

    from PIL import Image

    def _solid(rgb):
        buf = io.BytesIO()
        Image.new("RGB", (400, 800), rgb).save(buf, format="PNG")
        return buf.getvalue()

    # black (asleep) → bright (lock screen, NOT home)
    sock = SockStub(
        frames=[
            _solid((0, 0, 0)),
            _solid((60, 60, 60)),
            _solid((60, 60, 60)),
            _solid((60, 60, 60)),
        ]
    )
    out = converge_home(sock, settle=0.0)
    assert out["converged"] is True
    # THE assertion: the black frame is woken with one HOME press, and the now
    # awake frame is dismissed from the LOCK screen with a swipe — a second
    # HOME press never dismisses a lock screen.
    assert sock.keys.count("home") == 1, (
        f"exactly one HOME (wake) press; got {sock.keys.count('home')}"
    )
    assert len(sock.swipes) == 1, "one unlock swipe dismisses the lock screen"


def test_keep_awake_recovers_a_lock_when_not_foreground():
    import time as time_mod

    from dokimos.env.screen import KeepAwake

    class Sock:
        def __init__(self):
            self.swipes: list[tuple] = []

        def swipe(self, *a, ms=300):
            self.swipes.append(a)

        def key(self, name):
            pass

        def screenshot(self, path=None):
            import io

            from PIL import Image

            buf = io.BytesIO()
            Image.new("RGB", (400, 800), (60, 60, 60)).save(buf, format="PNG")
            from pathlib import Path

            Path(path).write_bytes(buf.getvalue())

    sock = Sock()
    ka = KeepAwake(sock, interval=0.05, app_foreground=lambda: False)
    ka.start()
    time_mod.sleep(0.2)
    ka.stop()
    assert any(abs(s[1] - 0.85 * 800) < 1 for s in sock.swipes), (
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
