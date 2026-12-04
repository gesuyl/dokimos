"""Addon internals: flow ring buffer with capture windows + mock rulebook."""

from __future__ import annotations

import fnmatch
import itertools
import re
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Any, Protocol

_LEGACY_FLOW_ID = re.compile(r"[0-9a-f]{8,16}")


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


def unique_flows(flows: list[dict]) -> list[dict]:
    """Keep the best observation of each identified flow in first-seen order."""
    unique: list[dict] = []
    positions: dict[tuple[str | None, ...], int] = {}
    for flow in flows:
        flow_id = flow.get("id")
        if not isinstance(flow_id, str) or not flow_id:
            unique.append(flow)
            continue

        # Older captures used a hex memory address, which can be reused after a flow ends.
        legacy = _LEGACY_FLOW_ID.fullmatch(flow_id) is not None
        key: tuple[str | None, ...] = (flow_id,)
        if legacy:
            key += (flow.get("scheme"), flow.get("host"), flow.get("method"), flow.get("path"))

        position = positions.get(key)
        has_response = flow.get("status") is not None
        if position is not None and has_response and unique[position].get("status") is None:
            unique[position] = flow
        elif position is None or legacy:
            # The old addon recorded one request and at most one response per flow.
            positions[key] = len(unique)
            unique.append(flow)

    return unique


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
        "id": getattr(flow, "id", None),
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
