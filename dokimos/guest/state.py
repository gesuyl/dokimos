"""Ground-truth guest state: the shape the host acts on (spec §8)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ProcessState:
    """The target process, from supervisor process events — never a `ps` poll."""

    pid: int | None = None
    alive: bool = False
    since: float | None = None
    exit_reason: str | None = None


@dataclass(frozen=True)
class SceneState:
    name: str
    active: bool
    foreground: bool = False


@dataclass(frozen=True)
class TreeState:
    """One surface's accessibility tree: labelled count + a digest for fingerprints."""

    surface: str
    labels: int
    digest: str | None = None


@dataclass(frozen=True)
class Snapshot:
    """The host's view of the guest. A field is ground-truth-backed or ``None`` (unknown)."""

    process: ProcessState = field(default_factory=ProcessState)
    scenes: tuple[SceneState, ...] = ()
    foreground: str | None = None
    lock: bool | None = None
    trees: tuple[TreeState, ...] = ()
    settled: bool = False
    seq: int = 0
    updated_at: float = 0.0

    def tree(self, surface: str) -> TreeState | None:
        """The tree for ``surface``, or ``None`` when that surface is unknown."""
        for tree in self.trees:
            if tree.surface == surface:
                return tree
        return None

    def visible_labels(self) -> int:
        """Total labelled elements across all known surfaces (0 when none known)."""
        return sum(tree.labels for tree in self.trees)


@dataclass(frozen=True)
class Converged:
    """The UI reached a settled state at ``at`` (host monotonic)."""

    at: float


@dataclass(frozen=True)
class NotConverged:
    """Convergence did not hold within the budget; ``reason`` says why."""

    reason: str
