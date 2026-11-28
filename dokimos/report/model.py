"""Shared finding model."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

Severity = Literal["info", "low", "medium", "high", "critical"]
FindingStatus = Literal["confirmed", "needs-manual-review"]
CheckStatus = Literal["ok", "skipped", "errored"]


@dataclass(frozen=True)
class Finding:
    id: str
    check: str
    title: str
    masvs_refs: tuple[str, ...]
    severity: Severity
    status: FindingStatus
    evidence: tuple[Path, ...]
    notes: str
    preview: str
    mastg_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class CheckOutcome:
    check: str
    description: str
    masvs_refs: tuple[str, ...]
    status: CheckStatus
    reason: str | None
    findings: tuple[Finding, ...]
    mastg_refs: tuple[str, ...] = ()
