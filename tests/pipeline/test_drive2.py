from __future__ import annotations

import base64
from pathlib import Path

import pytest

from dokimos.config import DokimosConfig, DriveStep
from dokimos.env.vphone2.errors import TransportError
from dokimos.env.vphone2.session import VphoneSession
from dokimos.evidence.store import RunDir
from dokimos.pipeline.drive2 import run_drive_2x
from dokimos.pipeline.drive_contract import DriveAborted, InputChannelDead
from tests.env.vphone2._fakes import FakeRpc


class _Handle:
    def __init__(self, flows: list[dict]) -> None:
        self._flows = flows

    def __enter__(self) -> _Handle:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def flows(self) -> list[dict]:
        return list(self._flows)


class FakeMitm:
    def __init__(self, flows: list[dict]) -> None:
        self._flows = flows

    def capture(self, name: str) -> _Handle:
        return _Handle(self._flows)


def _session(**overrides: object) -> VphoneSession:
    responses: dict[str, object] = {
        "screen.unlock": {},
        "apps.launch": {"pid": 5, "frontmost_verified": True},
        "apps.foreground": {"bundle_id": "com.x", "verified": True},
        "ui.tree": {
            "count": 1,
            "elements": [{"label": "Login", "identifier": "login", "role": "button"}],
        },
        "ui.wait": {"found": True, "element": {"label": "Login", "role": "button"}},
        "ui.tap_element": {"tapped": True},
        "screen.screenshot": {
            "data": base64.b64encode(b"x").decode(),
            "mime_type": "image/png",
        },
    }
    responses.update(overrides)
    return VphoneSession(FakeRpc(responses))


def _run(tmp_path: Path) -> RunDir:
    return RunDir(tmp_path / "run")


def test_run_drive_2x_returns_a_drive_result(tmp_path: Path) -> None:
    result = run_drive_2x(
        "Papaya",
        FakeMitm([{"host": "fixture.dokimos.test"}]),
        "com.x",
        (DriveStep(action="screenshot"), DriveStep(action="tap-element", selector="Login")),
        _run(tmp_path),
        config=DokimosConfig(),
        session=_session(),
    )
    assert result.flows == [{"host": "fixture.dokimos.test"}]
    assert result.screenshots and result.screenshots[0].exists()
    assert result.foregrounded is True


def test_run_drive_2x_aborts_when_launch_never_verifies(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("dokimos.pipeline.drive2.time.sleep", lambda *_: None)
    session = _session(
        **{
            "apps.launch": {"pid": 5, "frontmost_verified": False},
            # The foreground never verifies either, so the poll gives up (instead
            # of relaunching, which would cold-restart the app).
            "apps.foreground": {"bundle_id": "com.x", "verified": False},
        }
    )
    with pytest.raises(DriveAborted) as excinfo:
        run_drive_2x(
            "Papaya",
            FakeMitm([{"host": "h"}]),
            "com.x",
            (DriveStep(action="wait", secs=0.0),),
            _run(tmp_path),
            config=DokimosConfig(),
            session=session,
        )
    assert excinfo.value.flows == [{"host": "h"}]
    assert not isinstance(excinfo.value, InputChannelDead)


def test_run_drive_2x_maps_transport_failure_to_input_channel_dead(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("dokimos.pipeline.drive2.time.sleep", lambda *_: None)
    session = _session(**{"apps.launch": TransportError("socket down", diagnosis="start the vm")})
    with pytest.raises(InputChannelDead):
        run_drive_2x(
            "Papaya",
            FakeMitm([]),
            "com.x",
            (DriveStep(action="wait", secs=0.0),),
            _run(tmp_path),
            config=DokimosConfig(),
            session=session,
        )


def test_run_drive_2x_rejects_an_unmappable_step(tmp_path: Path) -> None:
    with pytest.raises(DriveAborted):
        run_drive_2x(
            "Papaya",
            FakeMitm([]),
            "com.x",
            (DriveStep(action="send-action", selector="doThing:"),),
            _run(tmp_path),
            config=DokimosConfig(),
            session=_session(),
        )


def test_dismiss_trust_dialog_leaves_a_readable_screen_alone():
    # A readable tree means an app is foreground. The alert is undetectable (the
    # tree reports the app's own elements either way), so we never tap over a
    # readable screen.
    from dokimos.pipeline.drive2 import dismiss_trust_dialog

    rpc = FakeRpc({"ui.tree": {"elements": [{"label": "Login"}]}})
    assert dismiss_trust_dialog(VphoneSession(rpc), attempts=1, sleep=lambda _: None) is False
    assert not any(method == "input.tap" for method, _ in rpc.calls)


def test_wait_for_app_ui_waits_until_the_app_draws(monkeypatch):
    from dokimos.pipeline import drive2

    monkeypatch.setattr("dokimos.pipeline.drive2.time.sleep", lambda *_: None)
    rpc = FakeRpc({"ui.tree": [{"elements": []}, {"elements": [{"label": "Login"}]}]})
    assert drive2._wait_for_app_ui(VphoneSession(rpc)) is True  # empty first, then drawn


def test_wait_for_app_ui_gives_up_when_nothing_draws():
    from dokimos.pipeline.drive2 import _wait_for_app_ui

    rpc = FakeRpc({"ui.tree": {"elements": []}})
    assert _wait_for_app_ui(VphoneSession(rpc), timeout=0) is False


def test_dismiss_trust_dialog_taps_trust_by_position_when_the_tree_is_refused():
    # Over the home screen (where a fresh clone's alert sits) the tree refuses;
    # the alert can be neither read nor tapped as an element, so tap its Trust
    # button by position.
    from dokimos.env.vphone2.errors import GuestError
    from dokimos.pipeline.drive2 import _TRUST_BUTTON, dismiss_trust_dialog

    rpc = FakeRpc(
        {
            "ui.tree": GuestError("vphoned refused: Cannot verify the foreground application"),
            "device.screen": {"width": 400, "height": 800, "scale": 3},
            "input.tap": {"ok": True},
        }
    )
    assert dismiss_trust_dialog(VphoneSession(rpc), attempts=1, sleep=lambda _: None) is True
    assert (
        "input.tap",
        {"x": 400.0 * _TRUST_BUTTON[0], "y": 800.0 * _TRUST_BUTTON[1], "observe": False},
    ) in rpc.calls
