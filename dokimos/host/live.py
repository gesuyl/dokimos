"""A BuildKit-style live console for long child processes.

``vphone-launchpad-cli vm create`` streams its progress to stderr and its result
to stdout. Instead of flooding scrollback, this keeps a fixed-height window — a
spinner status line plus the last few log lines — and redraws it in place with
ANSI. When the stream is not a terminal (or ``NO_COLOR`` is set) it degrades to
plain line passes, so logs and CI see exactly what they saw before.
"""

from __future__ import annotations

import os
import re
import shutil
import threading
import time
from collections import deque
from collections.abc import Callable
from typing import TextIO

_SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

#: Foreground of the rolling log lines — a muted grey so the status line stands
#: out. Tune this single escape to go lighter/darker or theme it.
_LOG_FG = "\x1b[38;5;245m"
_RESET = "\x1b[0m"

#: ``$ vphone-cli …`` command echoes and stage markers → a human stage label.
_STAGE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^\$ .*\bvm template find\b"), "finding template"),
    (re.compile(r"^\$ .*\bvm template trim\b"), "trimming template"),
    (re.compile(r"^\$ .*\bvm template setup\b"), "setting up template"),
    (re.compile(r"^\$ .*\bvm template adopt\b"), "adopting template"),
    (re.compile(r"^\$ .*\bvm create\b.*(?:--template|--from)\b"), "cloning template"),
    (re.compile(r"^\$ .*\bvm create\b"), "creating machine"),
    (re.compile(r"^\$ .*\bvm (?:launch|start)\b"), "booting machine"),
    (re.compile(r"^=== Clone from template\b"), "cloning template"),
    (re.compile(r"^\[cfw\]"), "installing CFW"),
    (re.compile(r"^\[setup\]"), "setting up template"),
    (re.compile(r"^● template \S+ saved"), "template saved"),
)


def stage_for(line: str) -> str | None:
    """The stage a line announces, or None if it is ordinary progress."""
    text = line.strip()
    for pattern, label in _STAGE_PATTERNS:
        if pattern.search(text):
            return label
    return None


def _is_tty(stream: TextIO) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):  # not a stream, or already closed
        return False


class LiveLog:
    """A fixed-height, in-place status + log tail.

    ``feed`` one raw stderr line at a time; the window redraws itself. Call
    ``finish`` once at the end to clear it and optionally emit a summary.
    """

    def __init__(
        self,
        stream: TextIO,
        *,
        tail: int = 6,
        enabled: bool = True,
        clock: Callable[[], float] = time.monotonic,
        tick: float = 0.5,
    ) -> None:
        self._stream = stream
        self._tail = max(0, tail)
        self._enabled = enabled and _is_tty(stream) and os.environ.get("NO_COLOR") is None
        self._clock = clock
        self._width = max(40, shutil.get_terminal_size((100, 24)).columns)
        self._lines: deque[str] = deque(maxlen=self._tail)
        self._status = "creating machine"
        self._started = clock()
        self._spin = 0
        self._height = 0
        self._drawn = False
        self._tick = tick
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._ticker: threading.Thread | None = None

    @property
    def enabled(self) -> bool:
        return self._enabled

    def start(self) -> None:
        """Start the keep-alive ticker.

        The child can go quiet for long stretches (a restore, a wait), so the
        spinner and elapsed time are advanced on a timer rather than only when a
        line arrives — otherwise the window looks hung while work continues.
        """
        if self._enabled and self._ticker is None:
            self._ticker = threading.Thread(target=self._tick_loop, daemon=True)
            self._ticker.start()

    def feed(self, line: str) -> None:
        line = line.rstrip("\r\n").split("\r")[-1]  # collapse progress-bar repaints
        if not self._enabled:
            self._stream.write(line + "\n")
            self._stream.flush()
            return
        self.start()
        stage = stage_for(line)
        with self._lock:
            if stage:
                self._status = stage
            if line and self._tail:
                self._lines.append(line)
            self._draw()

    def finish(self, summary: str | None = None) -> None:
        self._stop.set()
        if self._ticker is not None:
            self._ticker.join(timeout=1)
        with self._lock:
            if self._enabled and self._drawn:
                self._clear()
        if summary:
            self._stream.write(summary + "\n")
        self._stream.flush()

    def _tick_loop(self) -> None:
        while not self._stop.wait(self._tick):
            with self._lock:
                if self._drawn:
                    self._draw()

    def frame(self) -> list[str]:
        """The window as it would be drawn (status line + tail) — for tests."""
        return self._clip(self._block())

    # -- rendering -------------------------------------------------------

    def _status_line(self) -> str:
        elapsed = int(self._clock() - self._started)
        spin = _SPINNER[self._spin % len(_SPINNER)]
        self._spin += 1
        return f"  {spin} {self._status}  ({elapsed // 60}:{elapsed % 60:02d})"

    def _block(self) -> list[str]:
        lines = [self._status_line(), *self._lines]
        lines += [""] * (self._tail + 1 - len(lines))
        return lines

    def _clip(self, lines: list[str]) -> list[str]:
        return [
            line if len(line) <= self._width else line[: self._width - 1] + "…" for line in lines
        ]

    def _draw(self) -> None:
        if self._drawn and self._height:
            self._stream.write(f"\r\x1b[{self._height}A")
        block = self.frame()
        rows = []
        for i, line in enumerate(block):
            # Dim the log lines' foreground; the status line keeps the default.
            body = f"{_LOG_FG}{line}{_RESET}" if i else line
            rows.append(f"\r\x1b[K{body}")
        self._stream.write("\n".join(rows))
        self._stream.flush()
        self._height = len(block) - 1
        self._drawn = True

    def _clear(self) -> None:
        if self._height:
            self._stream.write(f"\r\x1b[{self._height}A")
        for i in range(self._height + 1):
            self._stream.write("\r\x1b[K")
            if i < self._height:
                self._stream.write("\n")
        self._stream.write("\r")
        self._drawn = False
        self._height = 0
