"""Subprocess boundary. Everything that shells out goes through CommandRunner."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class CommandResult:
    args: list[str]
    returncode: int
    stdout: str
    stderr: str


class CommandRunner(Protocol):
    def run(self, args: list[str], timeout: float | None = None) -> CommandResult: ...


class LocalCommandRunner:
    def run(self, args: list[str], timeout: float | None = None) -> CommandResult:
        try:
            proc = subprocess.run(
                args, capture_output=True, text=True, timeout=timeout, check=False
            )
        except subprocess.TimeoutExpired as exc:
            # subprocess.TimeoutExpired is not a builtin TimeoutError; callers of the
            # CommandRunner contract catch the builtin, so translate it at the boundary.
            raise TimeoutError(f"timed out after {exc.timeout}s: {args}") from exc
        return CommandResult(list(args), proc.returncode, proc.stdout, proc.stderr)
