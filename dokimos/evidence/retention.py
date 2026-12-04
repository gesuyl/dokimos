"""Prune old unpinned run directories."""

from __future__ import annotations

import shutil
from contextlib import ExitStack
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
    unpinned: list[tuple[Path, float]] = []
    for entry in RunStore(runs_base).directories():
        if (entry / PINNED_MARKER).exists():
            pinned.append(entry)
        else:
            try:
                unpinned.append((entry, entry.stat().st_mtime))
            except FileNotFoundError:
                continue
    # Retention keeps the most recently modified evidence directories.
    unpinned.sort(key=lambda run: run[1], reverse=True)
    return RetentionPlan(
        to_delete=sorted(path for path, _ in unpinned[keep:]),
        kept=[path for path, _ in unpinned[:keep]],
        pinned=sorted(pinned, key=lambda p: p.name),
    )


def apply_plan(plan: RetentionPlan, *, dry_run: bool) -> list[Path]:
    if dry_run:
        return list(plan.to_delete)
    with ExitStack() as locks:
        for base in sorted({path.parent for path in plan.to_delete}):
            locks.enter_context(RunStore(base).pruning())
        return _remove_prunable(plan)


def prune_runs(runs_base: Path, *, keep: int, dry_run: bool) -> tuple[RetentionPlan, list[Path]]:
    if dry_run:
        plan = select_prunable(runs_base, keep=keep)
        return plan, list(plan.to_delete)
    if keep < 0:
        raise ValueError(f"keep must be >= 0, got {keep}")
    if not runs_base.is_dir():
        return RetentionPlan(), []
    with RunStore(runs_base).pruning():
        plan = select_prunable(runs_base, keep=keep)
        return plan, _remove_prunable(plan)


def _remove_prunable(plan: RetentionPlan) -> list[Path]:
    removed = []
    for path in plan.to_delete:
        if not (path / PINNED_MARKER).exists() and path.is_dir():
            shutil.rmtree(path)
            removed.append(path)
    return removed
