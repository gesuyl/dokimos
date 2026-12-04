"""Source enumeration (vendor/test pruning) + git provenance for --source."""

from __future__ import annotations

import stat
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

MAX_FILE_BYTES = 1_000_000
DEFAULT_EXCLUDE_PARTS = frozenset({"Pods", "Carthage", ".build", "DerivedData", ".git"})
_SUFFIX_EXCLUDES = ("Tests", "UITests", ".xcodeproj", ".xcworkspace")


def _excluded(component: str, extra: Sequence[str]) -> bool:
    if component in DEFAULT_EXCLUDE_PARTS or component in extra:
        return True
    return component.endswith(_SUFFIX_EXCLUDES)


@dataclass(frozen=True)
class SourceInventory:
    files: tuple[Path, ...]
    oversize_skipped: int
    unreadable_skipped: int
    unreadable_dirs_skipped: int = 0


def enumerate_sources(root: Path, extra_excludes: Sequence[str] = ()) -> SourceInventory:
    files: list[Path] = []
    oversize = 0
    unreadable = 0
    unreadable_dirs = 0

    def count_directory_error(_error: OSError) -> None:
        nonlocal unreadable_dirs
        unreadable_dirs += 1

    for dirpath, dirnames, filenames in root.walk(on_error=count_directory_error):
        dirnames[:] = sorted(d for d in dirnames if not _excluded(d, extra_excludes))
        for name in sorted(filenames):
            # Spec: exclusions match ANY path component, files included.
            if not name.endswith(".swift") or _excluded(name, extra_excludes):
                continue
            path = Path(dirpath) / name
            try:
                details = path.lstat()
                if not stat.S_ISREG(details.st_mode):
                    unreadable += 1
                    continue
                if details.st_size > MAX_FILE_BYTES:
                    oversize += 1
                    continue
                with path.open("rb"):
                    pass  # stat can succeed where open fails (mode 000): probe read
            except OSError:
                unreadable += 1
                continue
            files.append(path)
    return SourceInventory(
        files=tuple(files),
        oversize_skipped=oversize,
        unreadable_skipped=unreadable,
        unreadable_dirs_skipped=unreadable_dirs,
    )


def record_source_commit(root: Path) -> str | None:
    """HEAD of the checkout, or None when not a git repo / git unavailable."""
    try:
        res = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return res.stdout.strip() if res.returncode == 0 else None
