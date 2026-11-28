"""Classify guest screen state and guard input delivery."""

from __future__ import annotations

import tempfile
import threading
import time
from collections.abc import Callable
from typing import Any

# Mean luminance (0–255) below which a frame is BLACK/asleep. A solid black
# frame measures 0; the dimmest real content observed (lock screen) is an
# order of magnitude above this. Measurement only — never interpretation.
BLACK_MEAN_THRESHOLD = 8.0


class ScreenStateError(Exception):
    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis


def screen_black(sock: Any) -> bool:
    """True when the display's current frame is black (asleep oracle)."""
    with tempfile.NamedTemporaryFile(suffix=".png") as tmp:
        sock.screenshot(path=tmp.name)
        from PIL import Image

        with Image.open(tmp.name) as img:
            small = img.convert("L").resize((64, 128))
            mean = sum(small.tobytes()) / (64 * 128)
    return mean < BLACK_MEAN_THRESHOLD


def converge_home(
    sock: Any,
    *,
    max_presses: int = 4,
    settle: float = 1.5,
    verify: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Wake and unlock with bounded Home presses, checking the screen between attempts."""
    presses = 0
    while presses < max_presses:
        sock.key("home")
        presses += 1
        time.sleep(settle)
        if screen_black(sock):
            continue
        # First non-black frame: we're AWAKE but possibly on the LOCK
        # screen (luminance can't tell). One insurance press advances
        # lock→home; from home it's a harmless no-op.
        sock.key("home")
        presses += 1
        time.sleep(settle)
        if verify is None or verify():
            return {"converged": True, "presses": presses}
    raise ScreenStateError(
        f"display did not converge to verified home within {max_presses} presses",
        diagnosis=(
            "The screen stayed black or never passed verification after "
            f"{max_presses} home presses. Sock input may be un-armed (click the "
            "VM window once) or vphoned's input channel is wedged — check the "
            "VM window and vphoned on the guest."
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
        black: Callable[[Any], bool] = screen_black,
    ) -> None:
        self._sock = sock
        self._stale_after = stale_after
        self._clock = clock
        self._converge = converge
        self._screen = screen
        self._black = black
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
        """A real app frontmost on an awake display — the one state HOME
        would hurt. Unknown is never a reason to skip convergence."""
        if self._screen is None:
            return False
        try:
            state = self._screen()
        except Exception:  # noqa: BLE001 — frida/ssh down: converge, as before
            return False
        return state.startswith("app:") and not self._black(self._sock)

    def report_effect(self, ok: bool) -> None:
        if not ok:
            self._dirty = True


class KeepAwake:
    """Send periodic inert input to keep the guest display awake."""

    def __init__(self, sock: Any, *, interval: float = 8.0) -> None:
        self._sock = sock
        self._interval = interval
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
