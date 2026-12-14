from __future__ import annotations

import pytest

from dokimos.env.vphone2.errors import GuestError, Vphone2Error
from dokimos.env.vphone2.session import VphoneSession
from tests.env.vphone2._fakes import FakeRpc


def _element(label: str = "General", identifier: str = "general") -> dict:
    return {
        "label": label,
        "identifier": identifier,
        "role": "button",
        "frame": {"x": 0, "y": 100, "width": 300, "height": 44},
        "clickable": True,
        "enabled": True,
        "visible": True,
    }


def test_foreground_and_launch() -> None:
    rpc = FakeRpc(
        {
            "apps.foreground": {
                "bundle_id": "com.apple.Preferences",
                "name": "Settings",
                "pid": 5,
                "verified": True,
                "source": "runningboard",
            },
            "apps.launch": {"pid": 5, "frontmost_verified": True},
        }
    )
    session = VphoneSession(rpc)
    fg = session.foreground()
    assert fg.bundle_id == "com.apple.Preferences" and fg.verified
    assert session.launch("com.apple.Preferences").frontmost_verified


def test_tree_parses_elements_and_frames() -> None:
    rpc = FakeRpc({"ui.tree": {"count": 1, "elements": [_element()]}})
    session = VphoneSession(rpc)
    elements = session.tree()
    assert elements[0].label == "General"
    assert elements[0].frame is not None
    assert elements[0].frame.center == (150.0, 122.0)
    assert rpc.calls[0][1] == {"max_elements": 500, "visible_only": True, "clickable_only": False}


def test_wait_returns_element_and_swallows_timeout() -> None:
    rpc = FakeRpc(
        {"ui.wait": [{"found": True, "element": _element()}, GuestError.from_rpc(None, "timeout")]}
    )
    session = VphoneSession(rpc)
    assert session.wait(text="General") is not None
    assert session.wait(text="Nope") is None


def test_wait_requires_a_selector() -> None:
    session = VphoneSession(FakeRpc({}))
    with pytest.raises(Vphone2Error):
        session.wait()


def test_tap_element_and_element_at() -> None:
    rpc = FakeRpc({"ui.tap_element": {"tapped": True}, "ui.element_at": {"element": _element()}})
    session = VphoneSession(rpc)
    assert session.tap_element(text="General")
    assert session.element_at(1, 2).label == "General"
    assert rpc.calls[0][1] == {"match": "contains", "index": 0, "text": "General"}


def test_screen_size_cached() -> None:
    rpc = FakeRpc({"device.screen": {"width": 1179, "height": 2556, "scale": 3}})
    session = VphoneSession(rpc)
    assert session.screen_size() == (1179.0, 2556.0)
    session.screen_size()
    assert len([c for c in rpc.calls if c[0] == "device.screen"]) == 1


def test_wait_stable_true_when_tree_stops_changing() -> None:
    a = {"elements": [_element("A", "a")]}
    b = {"elements": [_element("B", "b")]}
    rpc = FakeRpc({"ui.tree": [a, b, b, b]})
    session = VphoneSession(rpc)
    assert session.wait_stable(timeout_ms=200, poll_ms=1, min_stable=2)


def test_unlocked_reads_device_screen() -> None:
    # `screen_off`/`locked` are device.screen fields; device.snapshot has neither.
    rpc = FakeRpc({"device.screen": {"locked": False, "screen_off": False}})
    assert VphoneSession(rpc).unlocked() is True
    rpc2 = FakeRpc({"device.screen": {"locked": True, "screen_off": False}})
    assert VphoneSession(rpc2).unlocked() is False
    rpc3 = FakeRpc({"device.screen": {"screen_off": True}})
    assert VphoneSession(rpc3).unlocked() is False
