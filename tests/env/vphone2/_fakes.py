"""Fakes for the vphone 2.x layer tests."""

from __future__ import annotations

from collections import deque
from typing import Any

from dokimos.host.runner import CommandResult


class FakeRunner:
    """Returns canned CommandResults in order; records the argv it was given."""

    def __init__(self, results: list[CommandResult | Exception]) -> None:
        self._results = deque(results)
        self.calls: list[list[str]] = []

    def run(self, args: list[str], timeout: float | None = None) -> CommandResult:
        self.calls.append(list(args))
        result = self._results.popleft()
        if isinstance(result, Exception):
            raise result
        return result


def ok(stdout: str, *, stderr: str = "", returncode: int = 0) -> CommandResult:
    return CommandResult([], returncode, stdout, stderr)


class FakeRpc:
    """A vphoned client stub: maps a method to a value or a deque of values.

    A list value is consumed one call at a time (the last entry repeats), so a
    sequence models a changing guest; a non-list value is returned every time.
    """

    def __init__(self, responses: dict[str, Any]) -> None:
        self._responses: dict[str, deque[Any]] = {
            method: deque(value) if isinstance(value, list) else deque([value])
            for method, value in responses.items()
        }
        self.calls: list[tuple[str, dict | None]] = []

    def rpc(self, method: str, params: dict | None = None, *, screen: bool = False) -> Any:
        self.calls.append((method, params))
        if method not in self._responses:
            raise AssertionError(f"unexpected rpc method {method!r}")
        queue = self._responses[method]
        value = queue.popleft() if len(queue) > 1 else queue[0]
        if isinstance(value, Exception):
            raise value
        return value

    def ping(self) -> None:
        self.calls.append(("ping", None))
        if "ping" not in self._responses:  # the liveness verb answers by default
            return
        queue = self._responses["ping"]
        value = queue.popleft() if len(queue) > 1 else queue[0]
        if isinstance(value, Exception):
            raise value

    def send(self, payload: dict) -> dict:
        self.calls.append((f"send:{payload.get('t')}", payload))
        return {"ok": True}
