"""Stage complete file contents before publishing within an evidence directory."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def staging_file(target: Path) -> Iterator[Path]:
    fd, filename = tempfile.mkstemp(prefix=".dokimos-", suffix=target.suffix, dir=target.parent)
    os.close(fd)
    path = Path(filename)
    try:
        yield path
    finally:
        path.unlink(missing_ok=True)


def atomic_write_text(path: Path, text: str) -> None:
    with staging_file(path) as staged:
        staged.write_text(text, encoding="utf-8")
        staged.replace(path)
