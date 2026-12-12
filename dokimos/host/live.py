"""BuildKit-style live stage output for ``dokimos vm create``.

The create pipeline prints a lot and goes quiet for long stretches (a restore, a
wait for the VM). Instead of flooding scrollback this keeps the whole pipeline as
a stage list — done / active / pending — over a fixed-height tail of the last few
log lines, and redraws it in place with ANSI. On a non-TTY (or ``NO_COLOR``) it
degrades to plain line passes, so logs and CI are unaffected.
"""

from __future__ import annotations

import os
import re
import shutil
import threading
import time
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TextIO

_SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
_DIM = "\x1b[2m"
_RESET = "\x1b[0m"
_GREEN = "\x1b[32m"
_CYAN = "\x1b[36m"
_YELLOW = "\x1b[33m"

#: A line that wants the operator's attention — a `sudo` command or its prompt —
#: rendered bright in the tail instead of the usual dim.
_PROMPT = re.compile(r"sudo|password", re.I)

#: The ``dokimos vm create`` pipeline, in order (the "full list" the stages are
#: ticked off against). Canonical here: ``CreateRunner`` feeds the matching
#: ``# stage <label>`` markers, so this is the one copy of the list.
CREATE_STAGES: tuple[str, ...] = (
    "find template",
    "create machine",
    "prepare firmware",
    "patch firmware",
    "restore",
    "install CFW",
    "trim template",
    "setup template",
    "adopt template",
    "clone machine",
    "first boot",
)

#: ``CreateRunner`` announces each stage with ``# stage <label>`` so the live
#: window advances without parsing the tool's own output.
_STAGE_LINE = re.compile(r"^#\s+stage\s+(.+)$", re.I)

#: Raw-output markers the tool itself emits, kept for the lines ``vm create``
#: passes through: `[CFW]` (caps) is the boot-chain patch talking, `[cfw]`
#: (lower) is the CFW install. They are one step apart, so the case matters.
_MARKERS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^\[CFW\]"), "patch firmware"),
    (re.compile(r"^\[cfw\]|CFW system install"), "install CFW"),
)


def stage_for(line: str) -> str | None:
    """The stage a line announces, or None if it is ordinary progress."""
    text = line.strip()
    announced = _STAGE_LINE.match(text)
    if announced:
        label = announced.group(1).strip()
        return label if label in CREATE_STAGES else None
    for pattern, name in _MARKERS:
        if pattern.search(text):
            return name
    return None


def _is_tty(stream: TextIO) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):  # not a stream, or already closed
        return False


@dataclass
class _Stage:
    name: str
    state: str = "pending"  # pending | active | done


class StageLog:
    """A fixed stage list over a fixed-height log tail, redrawn in place.

    ``feed`` one raw stderr line at a time; the stage is advanced from its
    markers and the line joins the tail. A ticker keeps the spinner and elapsed
    time moving even while the child is silent. Call ``finish`` once at the end.
    """

    def __init__(
        self,
        stream: TextIO,
        *,
        stages: Sequence[str] = CREATE_STAGES,
        tail: int = 6,
        enabled: bool = True,
        clock: Callable[[], float] = time.monotonic,
        tick: float = 0.5,
    ) -> None:
        self._stream = stream
        self._names = list(stages)
        self._tail = max(0, tail)
        self._enabled = enabled and _is_tty(stream) and os.environ.get("NO_COLOR") is None
        self._clock = clock
        self._lines = [_Stage(name) for name in self._names]
        self._current = -1
        self._logs: deque[str] = deque(maxlen=self._tail)
        self._stage_started = clock()
        self._durations: dict[int, float] = {}
        self._finished = False
        self._spin = 0
        self._height = 0
        self._drawn = False
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._ticker: threading.Thread | None = None
        self._tick = tick

    @property
    def enabled(self) -> bool:
        return self._enabled

    def start(self) -> None:
        """Start the keep-alive ticker (the pipeline can go quiet for minutes)."""
        if self._enabled and self._ticker is None:
            self._ticker = threading.Thread(target=self._tick_loop, daemon=True)
            self._ticker.start()

    def feed(self, line: str) -> None:
        line = line.rstrip("\r\n").split("\r")[-1]  # collapse progress-bar repaints
        stage = stage_for(line)
        # `# stage <label>` is an internal marker: it advances the list but is
        # not output, so it never joins the tail — the tail shows the tool's real
        # log lines (streamed from `vphone-cli`).
        is_marker = bool(_STAGE_LINE.match(line.strip()))
        if not self._enabled:
            if not is_marker:
                self._stream.write(line + "\n")
                self._stream.flush()
            return
        self.start()
        with self._lock:
            if stage:
                self._advance(stage)
            if line and self._tail and not is_marker:
                self._logs.append(line)
            self._draw()

    def finish(self, summary: str | None = None) -> None:
        self._stop.set()
        if self._ticker is not None:
            self._ticker.join(timeout=1)
        with self._lock:
            if self._current >= 0:
                self._durations.setdefault(self._current, self._clock() - self._stage_started)
            for stage in self._lines:
                stage.state = "done"
            self._logs.clear()
            self._finished = True  # hides the tail; the list stands alone
            if self._enabled and self._drawn:
                self._draw()
        if summary:
            prefix = "\n" if (self._enabled and self._drawn) else ""
            self._stream.write(prefix + summary + "\n")
        self._stream.flush()

    def frame(self) -> list[str]:
        """The window as it would be drawn (stage list + tail) — for tests."""
        return self._block()

    # -- stage tracking --------------------------------------------------

    def _advance(self, name: str) -> None:
        try:
            index = self._names.index(name)
        except ValueError:
            return
        if index <= self._current:
            return  # never go backwards
        if self._current >= 0:
            self._durations.setdefault(self._current, self._clock() - self._stage_started)
            self._lines[self._current].state = "done"
        for skipped in range(self._current + 1, index):
            self._lines[skipped].state = "done"
        self._current = index
        self._lines[index].state = "active"
        self._stage_started = self._clock()

    # -- rendering -------------------------------------------------------

    def _tick_loop(self) -> None:
        while not self._stop.wait(self._tick):
            with self._lock:
                if self._drawn:
                    self._draw()

    def _active_line(self, stage: _Stage, width: int) -> str:
        spin = _SPINNER[self._spin % len(_SPINNER)]
        self._spin += 1
        elapsed = int(self._clock() - self._stage_started)
        clock = f"{elapsed // 60}:{elapsed % 60:02d}"
        return f"  {_CYAN}{spin}{_RESET} {stage.name:<{width}}  {_DIM}({clock}){_RESET}"

    def _done_line(self, index: int, stage: _Stage, width: int) -> str:
        took = self._durations.get(index)
        if took is None:
            return f"  {_GREEN}✓{_RESET} {stage.name}"
        return (
            f"  {_GREEN}✓{_RESET} {stage.name:<{width}}"
            f"  {_DIM}[{int(took) // 60}:{int(took) % 60:02d}]{_RESET}"
        )

    def _log_line(self, log: str, columns: int) -> str:
        text = log[: max(0, columns - 5)]  # leave a column so a full line never wraps
        if _PROMPT.search(log):
            return f"  {_YELLOW}▶ {text}{_RESET}"
        return f"  {_DIM}{text}{_RESET}"

    @staticmethod
    def _size() -> tuple[int, int]:
        columns, lines = shutil.get_terminal_size((100, 24))
        return max(40, columns), max(10, lines)

    def _block(self) -> list[str]:
        # Read the size every draw: a terminal can be resized mid-run (a tab
        # switch does it), and a width frozen at construction would let the
        # tail's long lines wrap. A wrapped line makes the block taller than the
        # cursor-up below assumes, so each redraw strands a copy of the top row.
        columns, rows = self._size()
        width = max((len(stage.name) for stage in self._lines), default=0)
        lines: list[str] = []
        for index, stage in enumerate(self._lines):
            if stage.state == "done":
                lines.append(self._done_line(index, stage, width))
            elif stage.state == "active":
                lines.append(self._active_line(stage, width))
            else:
                lines.append(f"  {_DIM}○ {stage.name}{_RESET}")
        if self._tail and not self._finished:
            lines.append(f"  {_DIM}{'─' * max(0, columns - 4)}{_RESET}")
            for log in self._logs:
                lines.append(self._log_line(log, columns))
            lines.extend([""] * (self._tail - len(self._logs)))
        # Never let the block reach the last row: a terminal scroll would make the
        # next cursor-up redraw land off by the scrolled amount (duplicated rows).
        limit = max(1, rows - 2)
        return lines[-limit:] if len(lines) > limit else lines

    def _draw(self) -> None:
        if not self._enabled:
            return
        if self._drawn and self._height:
            self._stream.write(f"\r\x1b[{self._height}A")
        block = self._block()
        out = "".join(f"\r\x1b[K{line}\n" for line in block[:-1])
        out += f"\r\x1b[K{block[-1]}\x1b[J"  # clear any rows left below a shrunk block
        self._stream.write(out)
        self._stream.flush()
        self._height = len(block) - 1
        self._drawn = True
