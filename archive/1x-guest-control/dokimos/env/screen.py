"""Classify guest screen state and guard input delivery.

Convergence decides from a state PROBE — the guest's notifyutil lock state —
never from a screenshot. The display's pixels are evidence, not an oracle.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

# The vphone golden VM's panel dimensions. Geometry only — it sizes unlock
# swipes and fractional taps when the guest reports no frame; the screen is
# never read to obtain it.
PANEL_FALLBACK = (1290, 2796)

# A lock-state probe: a zero-arg callable returning True (locked or blanked),
# False (awake and unlocked), or None (unknown — never guessed).
LockProbe = Callable[[], bool | None]


class ScreenStateError(Exception):
    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis


def locked_state(probe: LockProbe | None) -> bool | None:
    """Run the lock probe; a dead probe (or none) is None — unknown is never
    guessed."""
    if probe is None:
        return None
    try:
        return probe()
    except Exception:  # noqa: BLE001 — notifyutil/ssh down ⇒ unknown, not a guess
        return None


def unlock_swipe(sock: Any, *, frame_size: tuple[int, int] | None = None) -> None:
    """One full-height swipe up from near the bottom — the iOS unlock / home
    gesture. It dismisses the LOCK screen (a HOME press does not) and is inert
    from the home screen. Only ever send it when no app is foregrounded, or it
    would stand in for the app-switcher/home gesture."""
    width, height = frame_size or PANEL_FALLBACK
    sock.swipe(0.5 * width, 0.85 * height, 0.5 * width, 0.15 * height, ms=150)


def converge_home(
    sock: Any,
    *,
    probe: LockProbe | None = None,
    max_presses: int = 4,
    settle: float = 1.5,
    verify: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Wake and unlock the guest from the lock probe — no screenshot.

    A locked/blanked read (True) is woken with HOME. An awake read (False) and
    an unknown one (None) both get the unlock swipe: it dismisses a lock if one
    is up and is inert from the home screen, and its touch wakes a display the
    probe could not classify. Callers must not invoke this with an app
    foregrounded unless the probe says so; `ScreenGuard` gates on that (and the
    drive gates `ScreenGuard` on `frontmost`).
    """
    presses = 0
    while presses < max_presses:
        locked = locked_state(probe)
        if locked is True:
            sock.key("home")  # wake a blanked/asleep display
            presses += 1
            time.sleep(settle)
            continue
        if locked is None:
            # No lock probe: press HOME first (a touch that lands mid-wake may
            # not complete the unlock), then dismiss a lock with the swipe.
            sock.key("home")
            time.sleep(settle)
        unlock_swipe(sock)
        presses += 1
        time.sleep(settle)
        if verify is None or verify():
            return {"converged": True, "presses": presses, "locked": locked}
    raise ScreenStateError(
        f"display did not converge to verified home within {max_presses} presses",
        diagnosis=(
            "The lock probe never reported awake across "
            f"{max_presses} wake/unlock attempts. Sock input may be un-armed "
            "(click the VM window once) or vphoned's input channel is wedged — "
            "check the VM window, vphoned, and notifyutil on the guest."
        ),
    )


class ScreenGuard:
    """Reuse the last screen check during an input burst. Avoid Home when the app is already
    foregrounded.
    """

    def __init__(
        self,
        sock: Any,
        *,
        stale_after: float = 3.0,
        clock: Callable[[], float] = time.monotonic,
        converge: Callable[..., dict] = converge_home,
        screen: Callable[[], str] | None = None,
    ) -> None:
        self._sock = sock
        self._stale_after = stale_after
        self._clock = clock
        self._converge = converge
        self._screen = screen
        self._last_ok: float | None = None
        self._dirty = True

    def before_input(self) -> None:
        if (
            not self._dirty
            and self._last_ok is not None
            and self._clock() - self._last_ok <= self._stale_after
        ):
            return
        if not self._app_is_up():
            self._converge(self._sock)
        self._last_ok = self._clock()
        self._dirty = False

    def _app_is_up(self) -> bool:
        """A real app foreground on an awake display — the one state HOME would
        hurt. A blanked/locked display reports "locked" (never "app:"), so a
        foreground app over an asleep screen still converges. Unknown (or a
        dead probe) is never a reason to skip convergence."""
        if self._screen is None:
            return False
        try:
            state = self._screen()
        except Exception:  # noqa: BLE001 — frida/ssh down: converge, as before
            return False
        return state.startswith("app:")

    def report_effect(self, ok: bool) -> None:
        if not ok:
            self._dirty = True


class KeepAwake:
    """Send periodic input to keep the guest display awake.

    With `app_foreground` (a zero-arg callable returning the LAST-KNOWN app
    foreground state — a plain flag, never frida/ssh from this thread), a tick
    where the app is NOT foreground wakes and UNLOCKS the screen instead of the
    inert swipe: that recovers a mid-drive lock the old blind swipe could not,
    and `converge_home` is inert from the home screen. When it reports
    foreground (or no probe is given), the inert mid-screen swipe never
    backgrounds the app.
    """

    def __init__(
        self,
        sock: Any,
        *,
        interval: float = 8.0,
        app_foreground: Callable[[], bool] | None = None,
    ) -> None:
        self._sock = sock
        self._interval = interval
        self._app_foreground = app_foreground
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                if self._app_foreground is not None and not self._app_foreground():
                    converge_home(self._sock, settle=0.5, max_presses=2)
                else:
                    self._sock.swipe(645, 1500, 645, 1510, ms=50)
            except Exception:  # noqa: BLE001 — a dead sock ends with the run
                continue

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> KeepAwake:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()
