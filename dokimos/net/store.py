"""Addon internals: flow ring buffer with capture windows + mock rulebook."""

from __future__ import annotations

import fnmatch
import itertools
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class MockRule:
    id: str
    pattern: str
    status: int
    body: str
    content_type: str
    once: bool


class _HTTPFlowLike(Protocol):
    """Duck type of ``mitmproxy.http.HTTPFlow`` — keeps this module mitmproxy-free."""

    request: Any
    response: Any


class FlowStore:
    def __init__(self, maxlen: int = 5000) -> None:
        self._lock = threading.Lock()
        self._flows: deque[dict] = deque(maxlen=maxlen)
        self._windows: dict[str, dict] = {}

    def add(self, summary: dict) -> None:
        with self._lock:
            self._flows.append(summary)
            for window in self._windows.values():
                window["flows"].append({**summary, "capture": window["label"]})

    def query(self, host: str | None = None, limit: int = 200) -> list[dict]:
        with self._lock:
            flows = list(self._flows)
        if host is not None:
            flows = [f for f in flows if host in f.get("host", "")]
        return flows[-limit:]

    def capture_start(self, label: str) -> str:
        token = uuid.uuid4().hex[:8]
        with self._lock:
            self._windows[token] = {"label": label, "flows": []}
        return token

    def capture_stop(self, token: str) -> list[dict]:
        with self._lock:
            window = self._windows.pop(token, None)
        return list(window["flows"]) if window else []


class RuleBook:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rules: dict[str, MockRule] = {}
        self._spent: set[str] = set()
        self._ids = itertools.count(1)

    def add_mock(
        self,
        pattern: str,
        status: int,
        body: str,
        content_type: str = "application/json",
        once: bool = False,
    ) -> MockRule:
        rule = MockRule(f"m{next(self._ids)}", pattern, status, body, content_type, once)
        with self._lock:
            self._rules[rule.id] = rule
        return rule

    def remove(self, rule_id: str) -> bool:
        with self._lock:
            self._spent.discard(rule_id)
            return self._rules.pop(rule_id, None) is not None

    def all(self) -> list[MockRule]:
        with self._lock:
            return list(self._rules.values())

    def match(self, url: str) -> MockRule | None:
        with self._lock:
            for rule in list(self._rules.values()):
                if rule.id in self._spent:
                    continue
                if fnmatch.fnmatch(url, rule.pattern):
                    if rule.once:
                        self._spent.add(rule.id)
                    return rule
        return None


def summarize(flow: _HTTPFlowLike) -> dict:
    request = flow.request
    response = flow.response
    return {
        "id": f"{id(flow):x}",
        "ts": time.time(),
        "host": request.host,
        "path": request.path,
        "method": request.method,
        # Network checks must split http from https (N2 cleartext inventory);
        # older mitmproxy request objects and some fakes predate the field.
        "scheme": getattr(request, "scheme", "http"),
        "status": response.status_code if response else None,
        "bytes": len(response.content) if response else 0,
    }
