"""Terminal styling for preflight and provisioning output (stdlib ANSI only).

An interactive terminal gets glyphs and colour; anything piped — or with
``NO_COLOR`` set, or a ``dumb`` terminal — gets plain ASCII status words, so
logs, CI and the fixture scripts stay byte-stable.
"""

from __future__ import annotations

import os
import sys
from typing import Literal, TextIO

Status = Literal["pass", "fail", "warn", "unknown"]
Verdict = Literal["ok", "degraded", "blocked"]

_RESET = "\033[0m"

_GLYPH = {"pass": "✓", "fail": "✗", "warn": "!", "unknown": "?"}
_WORD = {"pass": "OK", "fail": "FAIL", "warn": "WARN", "unknown": "?"}
_COLOUR = {"pass": "32", "fail": "31", "warn": "33", "unknown": "2"}
_CELL = 4  # plain-mode status cell width, so rows stay aligned without colour

_VERDICT_STATUS: dict[str, Status] = {"ok": "pass", "degraded": "warn", "blocked": "fail"}


def status_for(verdict: Verdict) -> Status:
    """Map a report verdict onto the row status vocabulary."""
    return _VERDICT_STATUS[verdict]


def use_colour(stream: TextIO | None = None) -> bool:
    """True only on an interactive terminal that has not opted out."""
    if os.environ.get("NO_COLOR") is not None or os.environ.get("TERM") == "dumb":
        return False
    target = sys.stdout if stream is None else stream
    try:
        return bool(target.isatty())
    except (AttributeError, ValueError):  # not a stream, or already closed
        return False


class Styler:
    """Composes aligned, optionally coloured report rows."""

    def __init__(self, colour: bool = False) -> None:
        self.colour = colour

    def _wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}{_RESET}" if self.colour else text

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def status_cell(self, status: Status) -> str:
        if self.colour:
            return self._wrap(_COLOUR[status], _GLYPH[status])
        return f"{_WORD[status]:<{_CELL}}"

    def row(
        self, status: Status, label: str, detail: str = "", *, width: int = 0, indent: str = "  "
    ) -> str:
        padded = f"{label:<{width}}" if detail else label
        return f"{indent}{self.status_cell(status)} {self.dim(padded)} {detail}".rstrip()

    def fix(self, text: str, *, indent: str = "      ") -> str:
        return f"{indent}{self.dim('fix:')} {text}".rstrip()

    def verdict_line(self, verdict: Verdict, *, indent: str = "  ") -> str:
        cell = self.status_cell(_VERDICT_STATUS[verdict])
        return f"{indent}{cell} {self.bold(f'verdict  {verdict}')}"

    def heading(self, title: str, subtitle: str | None = None) -> str:
        return self.bold(title) + (f"  {self.dim(subtitle)}" if subtitle else "")
