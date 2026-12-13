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
    session = _session(**{"apps.launch": {"pid": 5, "frontmost_verified": False}})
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


def test_dismiss_trust_dialog_taps_trust():
    from dokimos.pipeline.drive2 import dismiss_trust_dialog

    rpc = FakeRpc(
        {
            "ui.tree": {
                "elements": [
                    {"label": "Trust This Computer?"},
                    {"label": "Don't Trust", "frame": {"x": 0, "y": 0, "width": 10, "height": 10}},
                    {"label": "Trust", "frame": {"x": 20, "y": 0, "width": 10, "height": 10}},
                ]
            },
            "input.tap": {"ok": True},
        }
    )
    assert dismiss_trust_dialog(VphoneSession(rpc)) is True
    assert ("input.tap", {"x": 25.0, "y": 5.0, "observe": False}) in rpc.calls


def test_dismiss_trust_dialog_ignores_other_screens():
    from dokimos.pipeline.drive2 import dismiss_trust_dialog

    rpc = FakeRpc({"ui.tree": {"elements": [{"label": "Login"}]}})
    assert dismiss_trust_dialog(VphoneSession(rpc)) is False
