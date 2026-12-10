"""The drive result/failure contract shared by the 2.x drive.

Extracted from the retired 1.x ``pipeline/drive.py`` so the 2.x drive
(``drive2.py``) and the orchestrator keep one result type and one failure
taxonomy without carrying the 1.x sense/SSH implementation.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from dokimos.config import DokimosConfig, DriveStep

DEFAULT_DRIVE_PLAN: tuple[DriveStep, ...] = (
    # Allow slow apps time to become interactive.
    DriveStep("tap-prominent", secs=480.0),
    DriveStep("wait", secs=3.0),
    DriveStep("screenshot"),
)


class DriveAborted(Exception):
    """`flows` carries the aborted capture window's flows — the drive sets it
    before re-raising, so the orchestrator's degradation keeps the evidence."""

    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis
        self.flows: list[dict] = []
        # True when the app's process was verified running before this abort.
        self.app_verified = False


class InputChannelDead(DriveAborted):
    """The VM rejected input after the app was confirmed responsive."""


class AmbiguousParse(DriveAborted):
    """The element reads sat in the distrust band — never tapped."""


@dataclass(frozen=True)
class DriveResult:
    """Outcome of a successful drive. `screenshots` holds one path per
    `screenshot` step — a `.ERROR.txt` marker path when that step's capture
    failed, so a failed step is never silently absent."""

    flows: list[dict]
    screenshots: tuple[Path, ...]
    foregrounded: bool = False


def load_drive_steps(config: DokimosConfig) -> tuple[DriveStep, ...]:
    return config.drive_steps or DEFAULT_DRIVE_PLAN
