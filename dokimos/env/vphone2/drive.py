"""The thin drive layer over a :class:`VphoneSession`.

After the 2.x repivot the drive engine is a small mapping from the product's
declarative :class:`~dokimos.config.DriveStep` onto session primitives, gated on
elements rather than sleeps. Actions that depended on the 1.x native agent
(``send-action``, ``call``, ``tap-prominent``) have no vphone 2.x mapping and are
rejected, never silently skipped.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from dokimos.config import DriveStep
from dokimos.env.vphone2.errors import Vphone2Error
from dokimos.env.vphone2.session import VphoneSession


@dataclass(frozen=True)
class StepResult:
    index: int
    action: str
    ok: bool
    detail: str = ""


@dataclass(frozen=True)
class DriveResult:
    steps: tuple[StepResult, ...]

    @property
    def ok(self) -> bool:
        return all(step.ok for step in self.steps)


class VphoneDrive:
    #: Actions with a vphone 2.x mapping. Everything else is a 1.x-agent action.
    SUPPORTED = frozenset(
        {"tap", "tap-element", "tap-prominent", "type", "wait", "screenshot", "discover"}
    )

    def __init__(
        self,
        session: VphoneSession,
        *,
        evidence_dir: Path | None = None,
        settle_ms: float = 1000,
        settle_poll_ms: float = 120,
        tap_timeout_ms: float = 8000,
    ) -> None:
        self._session = session
        self._evidence_dir = evidence_dir
        self._settle_ms = settle_ms
        self._settle_poll_ms = settle_poll_ms
        # An element can be transiently absent (navigation/relayout); wait for it
        # before failing a tap/type step rather than aborting the run.
        self._tap_timeout_ms = tap_timeout_ms

    def run(self, steps: Sequence[DriveStep]) -> DriveResult:
        results = [self._one(i, step) for i, step in enumerate(steps)]
        return DriveResult(tuple(results))

    def _one(self, index: int, step: DriveStep) -> StepResult:
        if step.action not in self.SUPPORTED:
            raise Vphone2Error(
                f"drive action {step.action!r} has no vphone 2.x mapping",
                diagnosis=(
                    "this action used the 1.x native agent (in-process actuation); "
                    "drop it from the plan or re-author it as tap-element/tap"
                ),
                plane="dokimos",
            )
        if step.action == "tap-element":
            return self._tap_element(index, step)
        if step.action == "type":
            return self._type(index, step)
        if step.action == "tap-prominent":
            return self._tap_prominent(index)
        if step.action == "tap":
            return self._tap(index, step)
        if step.action == "wait":
            # A wait is a pause (plus a best-effort settle); it never gates the drive.
            time.sleep(step.secs)
            settled = self._settle()
            return StepResult(index, step.action, True, "settled" if settled else "still changing")
        if step.action == "screenshot":
            return self._screenshot(index)
        return self._discover(index, step)

    def _settle(self) -> bool:
        return self._session.wait_stable(timeout_ms=self._settle_ms, poll_ms=self._settle_poll_ms)

    def _tap_prominent(self, index: int) -> StepResult:
        """2.x port of ``tap-prominent``: tap the first clickable labelled
        element (the app's primary control, best-effort)."""
        for element in self._session.tree(clickable_only=True, limit=30):
            if element.label and self._session.tap_element(text=element.label):
                self._settle()
                return StepResult(index, "tap-prominent", True, element.label)
        return StepResult(index, "tap-prominent", False, "no clickable labelled element")

    def _tap_element(self, index: int, step: DriveStep) -> StepResult:
        assert step.selector is not None  # config validates this
        if self._session.wait(text=step.selector, timeout_ms=self._tap_timeout_ms) is None:
            return StepResult(index, step.action, False, f"no element matching {step.selector!r}")
        tapped = self._session.tap_element(text=step.selector, index=step.index)
        if tapped:
            self._settle()
        return StepResult(index, step.action, tapped, step.selector)

    def _type(self, index: int, step: DriveStep) -> StepResult:
        """Focus the element named by ``selector`` and type ``text`` into it."""
        assert step.selector is not None  # config validates this
        assert step.text is not None  # config validates this
        if self._session.wait(text=step.selector, timeout_ms=self._tap_timeout_ms) is None:
            return StepResult(index, step.action, False, f"no element matching {step.selector!r}")
        focused = self._session.tap_element(text=step.selector, index=step.index)
        if not focused:
            return StepResult(index, step.action, False, f"no element matching {step.selector!r}")
        # Long or non-ASCII text goes by clipboard: `input.type` is keystroke by
        # keystroke (vphone: "use input.type for short ASCII and paste for long
        # or non-ASCII"), which is slow and can drop characters.
        if len(step.text) > 64 or not step.text.isascii():
            self._session.paste(step.text)
        else:
            self._session.type_text(step.text)
        self._settle()
        return StepResult(index, step.action, True, f"{step.selector!r} <- {step.text!r}")

    def _tap(self, index: int, step: DriveStep) -> StepResult:
        if step.x is None or step.y is None:
            raise Vphone2Error(
                "tap needs fractional x/y",
                diagnosis=f"step {index} has x={step.x!r} y={step.y!r}",
                plane="dokimos",
            )
        width, height = self._session.screen_size()
        self._session.tap(step.x * width, step.y * height)
        self._settle()
        return StepResult(index, step.action, True, f"{step.x:.3f},{step.y:.3f}")

    def _screenshot(self, index: int) -> StepResult:
        if self._evidence_dir is None:
            return StepResult(index, "screenshot", False, "no evidence dir configured")
        # `screen.screenshot` returns JPEG (VPhoneGuestControl asserts the
        # 0xFFD8 magic), so name the frame `.jpg` — a `.png` was a lie.
        path = self._evidence_dir / f"step-{index:02d}.jpg"
        self._session.screenshot(path)
        return StepResult(index, "screenshot", True, str(path))

    def _discover(self, index: int, step: DriveStep) -> StepResult:
        limit = step.index or 200
        elements = self._session.tree(limit=limit)
        return StepResult(index, step.action, bool(elements), f"{len(elements)} elements")
