from __future__ import annotations

import pytest

from dokimos.config import DriveStep
from dokimos.env.vphone2.drive import VphoneDrive
from dokimos.env.vphone2.errors import Vphone2Error
from dokimos.env.vphone2.session import VphoneSession
from tests.env.vphone2._fakes import FakeRpc


def _tree() -> dict:
    element = {"label": "General", "identifier": "general", "role": "button"}
    return {"count": 1, "elements": [element]}


def _drive(rpc: FakeRpc) -> VphoneDrive:
    return VphoneDrive(VphoneSession(rpc), settle_ms=50, settle_poll_ms=1)


_WAIT = {"found": True, "element": {"label": "x", "identifier": "x", "role": "button"}}


def test_tap_element_then_settle() -> None:
    rpc = FakeRpc({"ui.wait": _WAIT, "ui.tap_element": {"tapped": True}, "ui.tree": _tree()})
    result = _drive(rpc).run([DriveStep(action="tap-element", selector="General")])
    assert result.ok
    assert result.steps[0].detail == "General"
    assert any(c[0] == "ui.tap_element" for c in rpc.calls)


def test_fractional_tap_uses_screen_size() -> None:
    rpc = FakeRpc(
        {
            "device.screen": {"width": 1000, "height": 2000},
            "input.tap": {},
            "ui.tree": _tree(),
        }
    )
    result = _drive(rpc).run([DriveStep(action="tap", x=0.5, y=0.25)])
    assert result.ok
    tap_call = next(c for c in rpc.calls if c[0] == "input.tap")
    assert tap_call[1] == {"x": 500.0, "y": 500.0, "observe": False}


def test_wait_and_discover() -> None:
    rpc = FakeRpc({"ui.tree": _tree()})
    result = _drive(rpc).run([DriveStep(action="wait", secs=0.0), DriveStep(action="discover")])
    assert result.ok
    assert result.steps[1].detail == "1 elements"


def test_tap_prominent_taps_first_clickable() -> None:
    rpc = FakeRpc({"ui.tree": _tree(), "ui.tap_element": {"tapped": True}})
    result = _drive(rpc).run([DriveStep(action="tap-prominent")])
    assert result.ok
    assert result.steps[0].detail == "General"


def test_unsupported_action_is_rejected() -> None:
    drive = VphoneDrive(VphoneSession(FakeRpc({})))
    with pytest.raises(Vphone2Error) as excinfo:
        drive.run([DriveStep(action="send-action", selector="doThing:")])
    assert excinfo.value.plane == "dokimos"


def test_type_focuses_then_types() -> None:
    rpc = FakeRpc(
        {
            "ui.wait": _WAIT,
            "ui.tap_element": {"tapped": True},
            "input.type": {"sent": 5},
            "ui.tree": _tree(),
        }
    )
    result = _drive(rpc).run([DriveStep(action="type", selector="Username", text="agent")])
    assert result.ok
    assert any(
        c[0] == "input.type" and c[1] == {"text": "agent", "delay_ms": 30} for c in rpc.calls
    )
