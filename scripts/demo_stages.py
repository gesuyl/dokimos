#!/usr/bin/env python3
"""Preview stage-list designs for `dokimos vm create`'s live output.

Replays a synthetic 27.2 template build through a prototype renderer so you can
watch the in-place updates. Two variants:

    uv run python scripts/demo_stages.py full      # the whole pipeline, pending shown
    uv run python scripts/demo_stages.py dynamic   # grows as stages are entered
    uv run python scripts/demo_stages.py           # both, back to back

This is a mockup, not yet wired into production. Run it in a terminal.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass

SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
DIM = "\x1b[2m"
GREEN = "\x1b[32m"
CYAN = "\x1b[36m"
RESET = "\x1b[0m"

# launchpad `vm create` step -> the headline it leaves behind when it finishes.
PIPELINE: list[tuple[str, str]] = [
    ("find template", "building 27.2 (no cached match)"),
    ("create machine", ""),
    ("prepare firmware", ""),
    ("patch firmware", "223 patches applied"),
    ("restore", "booted to the guest"),
    ("install CFW", ""),
    ("trim template", "1.17 GB removed"),
    ("setup template", "first boot skipped"),
    ("adopt template", ""),
    ("clone machine", ""),
    ("first boot", ""),
]
DETAILS = dict(PIPELINE)

# (delay-before, action, arg): sleep, then enter/log/hint/done.
EVENTS: list[tuple[float, str, str]] = [
    (0.5, "enter", "find template"),
    (0.4, "log", "● no template yet (b3f8db4030e3); building one in template-89d6e582"),
    (0.5, "enter", "create machine"),
    (0.3, "log", "created /Users/nikita/.vphone/machines/template-89d6e582"),
    (0.4, "enter", "prepare firmware"),
    (0.4, "log", "[*] Extracting iPhone17,3 IPSW…"),
    (0.5, "enter", "patch firmware"),
    (0.4, "log", "[+] 28 kernelcache patches applied"),
    (0.6, "log", "[+] 13 LLB patches applied"),
    (0.6, "enter", "restore"),
    (0.2, "hint", "waiting for DFU…"),
    (0.6, "log", "[CFW]AMFIIsCDHashInTrustCache: always allow + store flag"),
    (0.6, "log", "0xDDC294: pacibsp → mov x0, #1  [AMFIIsCDHashInTrustCache]"),
    (2.5, "log", "0xDDC2A0: stp x29, x30, [sp, #0x20] → ret"),
    (0.6, "enter", "install CFW"),
    (0.5, "log", "[cfw] recorded variant jb, device iPhone99,11"),
    (0.7, "enter", "trim template"),
    (0.5, "log", "[trim] removed 1.17 GB from the System volume"),
    (0.7, "enter", "setup template"),
    (0.5, "log", "[setup] settled after 88 s"),
    (0.6, "enter", "adopt template"),
    (0.4, "log", "● template b3f8db4030e3 saved"),
    (0.5, "enter", "clone machine"),
    (0.4, "log", "=== Clone from template b3f8db4030e3 ==="),
    (0.6, "enter", "first boot"),
    (0.5, "log", "vphoned answered"),
    (0.6, "done", ""),
]


@dataclass
class Stage:
    name: str
    state: str = "pending"  # pending | active | done
    detail: str = ""


class StageUI:
    def __init__(self, mode: str, *, tail: int = 4, stream=None, tick: float = 0.4) -> None:
        self.mode = mode
        self.tail = tail
        self.stream = stream or sys.stderr
        self.enabled = self.stream.isatty() and os.environ.get("NO_COLOR") is None
        self.tick = tick
        self.width = max(40, shutil.get_terminal_size((100, 24)).columns)
        self.stages = [Stage(n) for n, _ in PIPELINE] if mode == "full" else []
        self.logs: deque[str] = deque(maxlen=tail)
        self._hint = ""
        self._stage_start = time.monotonic()
        self._spin = 0
        self._height = 0
        self._drawn = False
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._ticker: threading.Thread | None = None

    def header(self) -> None:
        self._write(
            "dokimos vm create   dokimos-golden\n"
            "\n"
            f"  {GREEN}✓{RESET} host                app · Host Setup · bundle 2.19.0 verified\n"
            "\n"
        )
        self._stage_start = time.monotonic()
        self._ticker = threading.Thread(target=self._tick, daemon=True)
        self._ticker.start()

    def enter(self, name: str) -> None:
        for stage in self.stages:
            if stage.state == "active":
                stage.state, stage.detail = "done", DETAILS.get(stage.name, "")
        if self.mode == "full":
            for stage in self.stages:
                if stage.name == name and stage.state == "pending":
                    stage.state = "active"
                    break
        else:
            self.stages.append(Stage(name, state="active"))
        self._hint = ""
        self._stage_start = time.monotonic()
        self._draw()

    def hint(self, text: str) -> None:
        self._hint = text
        self._draw()

    def log(self, line: str) -> None:
        self.logs.append(line)
        self._draw()

    def finish(self) -> None:
        self._stop.set()
        if self._ticker is not None:
            self._ticker.join(timeout=1)
        for stage in self.stages:
            if stage.state == "active":
                stage.state, stage.detail = "done", DETAILS.get(stage.name, "")
        self.logs.clear()
        with self._lock:
            block = self._block()
            self._write("".join(f"\r\x1b[K{line}\n" for line in block))
            self._write("\n  machine dokimos-golden is ready\n")
            self._write("  next: dokimos run --vm dokimos-golden app.ipa\n")

    # -- rendering -------------------------------------------------------

    def _tick(self) -> None:
        while not self._stop.wait(self.tick):
            self._draw()

    def _elapsed(self) -> str:
        secs = int(time.monotonic() - self._stage_start)
        return f"{secs // 60}:{secs % 60:02d}"

    def _active_line(self, stage: Stage, width: int) -> str:
        spin = f"{CYAN}{SPINNER[self._spin % len(SPINNER)]}{RESET}"
        self._spin += 1
        line = f"  {spin} {stage.name:<{width}}"
        if self._hint:
            line += f"  {self._hint}"
        return f"{line}  {DIM}({self._elapsed()}){RESET}"

    def _block(self) -> list[str]:
        width = max((len(s.name) for s in self.stages), default=0)
        lines: list[str] = []
        for stage in self.stages:
            if stage.state == "done":
                line = f"  {GREEN}✓{RESET} {stage.name:<{width}}"
                if stage.detail:
                    line += f"  {DIM}{stage.detail}{RESET}"
            elif stage.state == "active":
                line = self._active_line(stage, width)
            else:
                line = f"  {DIM}○ {stage.name}{RESET}"
            lines.append(line.rstrip())
        if self.logs:
            lines.append(f"  {DIM}{'─' * max(0, self.width - 5)}{RESET}")
            lines.extend(f"  {DIM}{log[: self.width - 5]}{RESET}" for log in self.logs)
        return lines

    def _draw(self) -> None:
        if not self.enabled:
            return
        with self._lock:
            if self._drawn and self._height:
                self._write(f"\r\x1b[{self._height}A")
            block = self._block()
            out = "".join(f"\r\x1b[K{line}\n" for line in block[:-1])
            out += f"\r\x1b[K{block[-1]}"
            self._write(out)
            self._height = len(block) - 1
            self._drawn = True

    def _write(self, text: str) -> None:
        self.stream.write(text)
        self.stream.flush()


def _apply(ui: StageUI, action: str, arg: str) -> None:
    if action == "enter":
        ui.enter(arg)
    elif action == "hint":
        ui.hint(arg)
    elif action == "log":
        ui.log(arg)


def run(mode: str) -> None:
    ui = StageUI(mode)
    ui.header()
    for delay, action, arg in EVENTS:
        time.sleep(delay)
        if action == "done":
            ui.finish()
        else:
            _apply(ui, action, arg)


def static_frame(mode: str, upto: int) -> str:
    """One representative frame (ANSI stripped), no animation — a screenshot."""
    ui = StageUI(mode, stream=io.StringIO())
    for _, action, arg in EVENTS[:upto]:
        _apply(ui, action, arg)
    text = "\n".join(ui._block())
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def _banner(title: str) -> None:
    print(f"\n{'═' * 72}\n{title}\n{'═' * 72}", file=sys.stderr)


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else "both"
    if mode == "frame":
        upto = int(sys.argv[2]) if len(sys.argv) > 2 else 14
        print(f"FULL LIST (after {upto} events):\n\n{static_frame('full', upto)}")
        print(f"\nDYNAMIC (after {upto} events):\n\n{static_frame('dynamic', upto)}")
        return
    if mode not in {"full", "dynamic", "both"}:
        print(f"usage: {sys.argv[0]} [full|dynamic|both|frame [n]]", file=sys.stderr)
        raise SystemExit(2)
    if mode in {"full", "both"}:
        _banner("FULL LIST — the whole pipeline, pending stages shown")
        run("full")
    if mode == "both":
        time.sleep(1.0)
    if mode in {"dynamic", "both"}:
        _banner("DYNAMIC — the list grows as stages are entered")
        run("dynamic")


if __name__ == "__main__":
    main()
