"""Prune old unpinned run directories."""

from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path

from dokimos.evidence.store import RunStore

PINNED_MARKER = "PINNED"


@dataclass(frozen=True)
class RetentionPlan:
    to_delete: list[Path] = field(default_factory=list)
    kept: list[Path] = field(default_factory=list)
    pinned: list[Path] = field(default_factory=list)


def select_prunable(runs_base: Path, *, keep: int) -> RetentionPlan:
    if keep < 0:
        raise ValueError(f"keep must be >= 0, got {keep}")
    pinned: list[Path] = []
    unpinned: list[Path] = []
    for entry in RunStore(runs_base).directories():
        (pinned if (entry / PINNED_MARKER).exists() else unpinned).append(entry)
    # Retention keeps the most recently modified evidence directories.
    unpinned.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return RetentionPlan(
        to_delete=sorted(unpinned[keep:], key=lambda p: p.name),
        kept=unpinned[:keep],
        pinned=sorted(pinned, key=lambda p: p.name),
    )


def apply_plan(plan: RetentionPlan, *, dry_run: bool) -> list[Path]:
    if not dry_run:
        for path in plan.to_delete:
            shutil.rmtree(path)
    return list(plan.to_delete)
