"""Load TOML playbooks for agent-executed MASTG tests."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

from dokimos.mastg.catalog import load_catalog

PLAYBOOKS_DIR = Path(__file__).resolve().parents[2] / "playbooks"

_BUDGET_FIELDS = {"reads", "taps", "wall_secs"}


class PlaybookError(Exception):
    """An invalid playbook file — a loud authoring bug, never a silently
    skipped test."""


@dataclass(frozen=True)
class Budget:
    reads: int = 60
    taps: int = 30
    wall_secs: int = 900


@dataclass(frozen=True)
class Playbook:
    test_id: str
    title: str
    goal: str
    preconditions: tuple[str, ...]
    steps: tuple[str, ...]
    evidence: tuple[str, ...]
    budget: Budget = Budget()


def load_playbooks(root: Path | None = None) -> tuple[Playbook, ...]:
    directory = root if root is not None else PLAYBOOKS_DIR
    known = load_catalog().by_id()
    playbooks: list[Playbook] = []
    seen: set[str] = set()
    for path in sorted(directory.glob("*.toml")):
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        test_id = str(data.get("test_id", ""))
        if test_id not in known:
            raise PlaybookError(f"{path.name}: test_id {test_id!r} not in the catalog")
        if test_id in seen:
            raise PlaybookError(f"{path.name}: duplicate playbook for {test_id}")
        seen.add(test_id)
        raw_budget = data.get("budget") or {}
        unknown = set(raw_budget) - _BUDGET_FIELDS
        if unknown:
            raise PlaybookError(f"{path.name}: unknown budget keys {sorted(unknown)}")
        budget = Budget(**{k: int(v) for k, v in raw_budget.items()})
        if budget.reads <= 0 or budget.taps <= 0 or budget.wall_secs <= 0:
            raise PlaybookError(f"{path.name}: budget values must be positive")
        steps = tuple(str(s) for s in data.get("steps") or ())
        evidence = tuple(str(s) for s in data.get("evidence") or ())
        if not steps or not evidence:
            raise PlaybookError(f"{path.name}: steps and evidence must be non-empty")
        playbooks.append(
            Playbook(
                test_id=test_id,
                title=str(data.get("title", "")),
                goal=str(data.get("goal", "")),
                preconditions=tuple(str(s) for s in data.get("preconditions") or ()),
                steps=steps,
                evidence=evidence,
                budget=budget,
            )
        )
    return tuple(playbooks)
