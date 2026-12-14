"""Ground-truth guest session over the vphone 2.x vphoned API.

:class:`VphoneSession` is the thin control layer the product keeps after the 2.x
repivot. It wraps the vphoned methods that answer *what is on screen*, *what is
frontmost*, *did this element appear*, and actuates through the same elements --
so a drive step can be **element-gated** rather than sleep-gated.

It owns no transport policy: hand it anything with ``rpc(method, params)``, in
practice a direct :class:`~dokimos.env.vphone2.rpc.VphonedRPC` over
``vphone.sock``.

What 2.x does *not* give is a CoreAnimation-commit / run-loop-idle **converge**
primitive; :meth:`wait_stable` is the bounded substitute (two identical AX reads).
A true converge would need a run-loop-idle hook the 2.x API does not expose.
"""

from __future__ import annotations

import base64
import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dokimos.env.vphone2.errors import GuestError, Vphone2Error
from dokimos.env.vphone2.rpc import Rpc


def wait_for_guest(
    rpc: Rpc, *, timeout: float, sleep: Callable[[float], None] = time.sleep
) -> bool:
    """Poll the liveness verb (the socket `ping`) until vphoned answers.

    `ping` is vphone's readiness check (`VPhoneControlSocket.ping`) — far lighter
    than the `device.info` this used to gather every second.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            rpc.ping()
            return True
        except Exception:  # noqa: BLE001 — not up yet
            sleep(1.0)
    return False


@dataclass(frozen=True)
class Frame:
    x: float
    y: float
    width: float
    height: float

    @property
    def center(self) -> tuple[float, float]:
        return (self.x + self.width / 2.0, self.y + self.height / 2.0)


@dataclass(frozen=True)
class Element:
    label: str | None = None
    identifier: str | None = None
    role: str | None = None
    value: str | None = None
    frame: Frame | None = None
    clickable: bool = False
    enabled: bool = False
    visible: bool = True

    def matches(self, needle: str) -> bool:
        return (
            needle.lower() in (self.label or "").lower()
            or needle.lower() in (self.identifier or "").lower()
        )


@dataclass(frozen=True)
class Foreground:
    bundle_id: str
    name: str | None
    pid: int | None
    verified: bool
    source: str | None


@dataclass(frozen=True)
class LaunchResult:
    pid: int | None
    frontmost_verified: bool
    warning: str | None = None


def parse_element(data: dict[str, Any]) -> Element:
    frame = _frame(data.get("frame"))
    return Element(
        label=_opt_str(data.get("label")),
        identifier=_opt_str(data.get("identifier")),
        role=_opt_str(data.get("role")),
        value=_opt_str(data.get("value")),
        frame=frame,
        clickable=bool(data.get("clickable", False)),
        enabled=bool(data.get("enabled", False)),
        visible=bool(data.get("visible", True)),
    )


class VphoneSession:
    def __init__(self, rpc: Rpc, *, name: str | None = None) -> None:
        self._rpc = rpc
        self.name = name
        self._screen: tuple[float, float] | None = None

    def call(self, method: str, params: dict | None = None) -> Any:
        return self._rpc.rpc(method, params)

    def send(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Send a raw ``vphone.sock`` request (socket verbs like ``network``).

        Only a direct socket transport can do this; a CLI-backed one raises.
        """
        send = getattr(self._rpc, "send", None)
        if send is None:
            raise Vphone2Error(
                "this transport cannot send raw socket requests",
                diagnosis="a direct VphonedRPC (vphone.sock) is required",
                plane="environment",
            )
        result: dict[str, Any] = send(payload)
        return result

    def replug_network(self, *, settle: float = 2.0) -> None:
        """Cycle the guest NIC so configd re-applies settings (e.g. a proxy)."""
        from contextlib import suppress

        with suppress(Vphone2Error):
            self.send({"t": "network", "link": "down"})
        time.sleep(settle / 2.0)
        with suppress(Vphone2Error):
            self.send({"t": "network", "link": "up"})
        time.sleep(settle / 2.0)

    # -- device ----------------------------------------------------------

    def info(self) -> dict[str, Any]:
        return self.call("device.info")

    def snapshot(self) -> dict[str, Any]:
        return self.call("device.snapshot")

    def unlocked(self) -> bool | None:
        """Whether the guest is unlocked, or ``None`` when unknown."""
        # `screen_off`/`locked` are `device.screen` fields — `device.snapshot`
        # carries neither at its top level (the old read was dead code).
        screen = self.call("device.screen")
        if bool(screen.get("screen_off", False)):
            return False
        if "locked" in screen:
            return not bool(screen["locked"])
        return None

    def screen_size(self) -> tuple[float, float]:
        """Screen size in points (cached); falls back to a 1px screenshot header."""
        if self._screen is None:
            data = self.call("device.screen")
            width = data.get("width")
            height = data.get("height")
            if width is None or height is None:
                shot = self.call("screen.screenshot", {"max_dimension": 1})
                width, height = shot.get("point_width"), shot.get("point_height")
            if width is None or height is None:
                raise Vphone2Error(
                    "could not determine the screen size",
                    diagnosis="device.screen and screen.screenshot both lacked width/height",
                    plane="dokimos",
                )
            self._screen = (float(width), float(height))
        return self._screen

    # -- apps ------------------------------------------------------------

    def foreground(self) -> Foreground:
        data = self.call("apps.foreground")
        return Foreground(
            bundle_id=str(data.get("bundle_id", "")),
            name=_opt_str(data.get("name")),
            pid=_opt_int(data.get("pid")),
            verified=bool(data.get("verified", False)),
            source=_opt_str(data.get("source")),
        )

    def launch(self, bundle_id: str, *, url: str | None = None) -> LaunchResult:
        params: dict[str, Any] = {"bundle_id": bundle_id}
        if url:
            params["url"] = url
        data = self.call("apps.launch", params)
        return LaunchResult(
            pid=_opt_int(data.get("pid")),
            frontmost_verified=bool(data.get("frontmost_verified", False)),
            warning=_opt_str(data.get("warning")),
        )

    def apps(self, *, filter: str = "all", limit: int = 200) -> list[dict[str, Any]]:
        """Every app, following ``apps.list``'s paging (it truncates silently)."""
        apps: list[dict[str, Any]] = []
        cursor: str | None = None
        while True:
            params: dict[str, Any] = {"filter": filter, "limit": limit}
            if cursor:
                params["cursor"] = cursor
            data = self.call("apps.list", params)
            apps.extend(data.get("apps", []))
            cursor = data.get("next_cursor")
            if not data.get("truncated") or not cursor:
                break
        return apps

    # -- ui --------------------------------------------------------------

    def tree(
        self,
        *,
        max_elements: int = 500,
        visible_only: bool = True,
        clickable_only: bool = False,
        limit: int | None = None,
    ) -> list[Element]:
        params: dict[str, Any] = {
            "max_elements": max_elements,
            "visible_only": visible_only,
            "clickable_only": clickable_only,
        }
        if limit is not None:
            params["limit"] = limit
        data = self.call("ui.tree", params)
        return [parse_element(item) for item in data.get("elements", [])]

    def describe(self) -> dict[str, Any]:
        """The cheapest full read: frontmost, elements, OCR and a screenshot header."""
        return self.call("ui.describe")

    def wait(
        self,
        *,
        text: str | None = None,
        identifier: str | None = None,
        role: str | None = None,
        match: str = "contains",
        index: int = 0,
        timeout_ms: float = 10_000,
    ) -> Element | None:
        """Wait until a matching element appears; ``None`` on timeout."""
        params = _selector(text, identifier, role, match, index)
        params["timeout_ms"] = timeout_ms
        try:
            data = self.call("ui.wait", params)
        except GuestError:
            return None
        if not data.get("found"):
            return None
        return parse_element(data.get("element", {}))

    def wait_gone(
        self,
        *,
        text: str | None = None,
        identifier: str | None = None,
        role: str | None = None,
        index: int = 0,
        timeout_ms: float = 10_000,
    ) -> bool:
        params = _selector(text, identifier, role, "contains", index)
        params["timeout_ms"] = timeout_ms
        try:
            data = self.call("ui.wait_gone", params)
        except GuestError:
            return False
        return bool(data.get("disappeared", data.get("found", False)))

    def tap_element(
        self,
        *,
        text: str | None = None,
        identifier: str | None = None,
        role: str | None = None,
        match: str = "contains",
        index: int = 0,
    ) -> bool:
        data = self.call("ui.tap_element", _selector(text, identifier, role, match, index))
        return bool(data.get("tapped", False))

    def element_at(self, x: float, y: float) -> Element | None:
        data = self.call("ui.element_at", {"x": x, "y": y})
        element = data.get("element")
        return parse_element(element) if isinstance(element, dict) else None

    # -- actuation -------------------------------------------------------

    def tap(self, x: float, y: float, *, observe: bool = False) -> dict[str, Any]:
        """Tap a screen **point** (see ``screen_size``); ``observe`` adds a UI read."""
        return self.call("input.tap", {"x": x, "y": y, "observe": observe})

    def swipe(
        self,
        start: tuple[float, float],
        end: tuple[float, float],
        *,
        seconds: float = 0.3,
        observe: bool = False,
    ) -> dict[str, Any]:
        return self.call(
            "input.swipe",
            {"from": list(start), "to": list(end), "seconds": seconds, "observe": observe},
        )

    def key(self, name: str, *, observe: bool = False) -> dict[str, Any]:
        return self.call("input.key", {"name": name, "observe": observe})

    def type_text(self, text: str, *, delay_ms: float = 30) -> dict[str, Any]:
        return self.call("input.type", {"text": text, "delay_ms": delay_ms})

    def paste(self, text: str) -> dict[str, Any]:
        return self.call("input.paste", {"text": text})

    def unlock(self, *, timeout_ms: float = 10_000) -> dict[str, Any]:
        return self.call("screen.unlock", {"timeout_ms": timeout_ms})

    # -- capture & settle ------------------------------------------------

    def screenshot(
        self, path: str | Path | None = None, *, max_dimension: int | None = None
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if max_dimension is not None:
            params["max_dimension"] = max_dimension
        data = self.call("screen.screenshot", params)
        if path is not None:
            _write_screenshot(data, Path(path))
        return data

    def tree_digest(self, *, max_elements: int = 200) -> str:
        """A stable fingerprint of the visible tree (identifier + label + frame)."""
        parts = "|".join(
            f"{e.identifier or ''}:{e.label or ''}:{e.frame}"
            for e in self.tree(max_elements=max_elements)
        )
        return hashlib.sha256(parts.encode()).hexdigest()[:16]

    def wait_stable(
        self,
        *,
        timeout_ms: float = 3000,
        min_stable: int = 2,
        poll_ms: float = 120,
        max_elements: int = 200,
    ) -> bool:
        """The bounded convergence substitute: return once the visible tree stops
        changing for ``min_stable`` consecutive reads, or ``False`` on timeout.

        This is weaker than a CA-commit / run-loop-idle converge -- prefer
        :meth:`wait` on the *next* expected element when one is known.
        """
        deadline = time.monotonic() + timeout_ms / 1000.0
        last: str | None = None
        stable = 0
        while True:
            digest = self.tree_digest(max_elements=max_elements)
            if digest == last:
                stable += 1
                if stable >= min_stable:
                    return True
            else:
                stable = 0
                last = digest
            if time.monotonic() >= deadline:
                return stable >= min_stable
            time.sleep(poll_ms / 1000.0)

    def launch_and_wait(
        self,
        bundle_id: str,
        *,
        ready_identifier: str | None = None,
        ready_text: str | None = None,
        timeout_ms: float = 15_000,
    ) -> LaunchResult:
        """Launch, confirm it is frontmost, and optionally gate on a ready element."""
        result = self.launch(bundle_id)
        if result.frontmost_verified and (ready_identifier or ready_text):
            self.wait(
                identifier=ready_identifier,
                text=ready_text if ready_identifier is None else None,
                timeout_ms=timeout_ms,
            )
        return result


def _selector(
    text: str | None, identifier: str | None, role: str | None, match: str, index: int
) -> dict[str, Any]:
    if not text and not identifier:
        raise Vphone2Error(
            "an element selector needs text or identifier",
            diagnosis="ui.wait/tap_element require one of text or identifier",
            plane="dokimos",
        )
    params: dict[str, Any] = {"match": match, "index": index}
    if identifier:
        params["identifier"] = identifier
    else:
        params["text"] = text
    if role:
        params["role"] = role
    return params


def _write_screenshot(data: dict[str, Any], path: Path) -> None:
    raw = data.get("data")
    if not isinstance(raw, str):
        raise Vphone2Error(
            "screenshot returned no image data",
            diagnosis="check the guest's screen is awake (screen.screenshot sets data)",
            plane="environment",
        )
    if path.suffix == "":
        suffix = ".png" if data.get("mime_type") == "image/png" else ".jpg"
        path = path.with_suffix(suffix)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(base64.b64decode(raw))


def _frame(data: object) -> Frame | None:
    if not isinstance(data, dict):
        return None
    try:
        return Frame(
            x=float(data.get("x", 0)),
            y=float(data.get("y", 0)),
            width=float(data.get("width", 0)),
            height=float(data.get("height", 0)),
        )
    except (TypeError, ValueError):
        return None


def _opt_str(value: object) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text or None


def _opt_int(value: object) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, str)):
        try:
            return int(value)
        except ValueError:
            return None
    return None
