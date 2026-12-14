"""Drive the app over the vphone 2.x vphoned API.

The control plane behind ``control=2x``: it shares the result contract
(:class:`~dokimos.pipeline.drive_contract.DriveResult`) and failure taxonomy
(:class:`~dokimos.pipeline.drive_contract.DriveAborted` /
:class:`~dokimos.pipeline.drive_contract.InputChannelDead`) with the retired
1.x drive, but observation and actuation go through
:class:`~dokimos.env.vphone2.session.VphoneSession` -- element-gated
(`ui.wait` / `ui.tap_element`) instead of probe-and-poll.

Network flows still come from the proxy controller, so the evidence shape is
unchanged.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Any

from dokimos.config import DokimosConfig, DriveStep
from dokimos.env.vphone2 import (
    TransportError,
    Vphone2Error,
    VphoneDrive,
    VphonedRPC,
    VphoneSession,
    socket_path,
)
from dokimos.env.vphone2.bundle import library_root
from dokimos.evidence.store import RunDir
from dokimos.pipeline.drive_contract import DriveAborted, DriveResult, InputChannelDead

_LAUNCH_RETRIES = 3
_LAUNCH_SETTLE = 1.5


#: The **Trust** button's centre on iOS's "Trust This Computer?" alert, as a
#: fraction of the screen (this iOS floor's fixed layout). The alert can be
#: neither read nor tapped as an element (see the helper), and the guest's OCR is
#: unavailable, so a positional tap is the only handle. TEMPORARY — see the
#: helper for the durable fix.
_TRUST_BUTTON = (0.687, 0.586)


def dismiss_trust_dialog(
    session: VphoneSession,
    *,
    attempts: int = 3,
    interval: float = 0.5,
    sleep: Callable[[float], None] = time.sleep,
) -> bool:
    """Tap **Trust** on a pending "Trust This Computer?" pairing dialog.

    TEMPORARY dokimos-side workaround. The guest shows iOS's lockdown pairing
    trust dialog the first time a host pairs with it — a fresh clone's boot — and
    it sits over everything, so the drive's taps land on the dialog instead of
    the app.

    It cannot be baked into the template: a clone gets a new ECID/UDID, and the
    trust is keyed by UDID against a *host-side* record under
    ``/var/db/lockdown`` that only the pairing handshake writes (vphone's own
    docs say the setup boot never pairs a host). The durable fix is therefore a
    host-side step after the clone (``idevicepair pair``, or re-keying the
    lockdown record); until then, tap Trust once here. The guest persists its
    half, so this fires at most once per machine, not once per run.

    The alert cannot be detected: over SpringBoard the tree refuses whether or
    not it is up (a plain home screen looks the same), and once an app is in the
    foreground the tree reports the app's *own* elements with or without it. So
    tap Trust by position, and do it *before* the app launch — that is where a
    fresh clone's alert sits, over the home screen; a tap that misses just hits
    the home screen, and the launch follows.
    """
    # An app already foreground reads cleanly, so nothing blocks the drive
    # (attach mode) — leave it. A refusal is the home screen, where the alert
    # would be; the drive is about to launch anyway, so a positional tap is safe.
    try:
        session.tree(visible_only=True)
        return False
    except Vphone2Error:
        pass
    tapped = False
    for _ in range(max(1, attempts)):
        tapped = _tap_trust_by_position(session) or tapped
        sleep(interval)
    return tapped


def _foreground_verified(session: VphoneSession) -> bool:
    """Whether `apps.foreground` reports a verified foreground app right now."""
    try:
        return session.foreground().verified
    except Vphone2Error:
        return False


def _wait_for_app_ui(
    session: VphoneSession, *, timeout: float = 15.0, interval: float = 0.25
) -> bool:
    """Wait until the foreground app has drawn (its UI tree is non-empty).

    A just-launched app renders asynchronously; until it does, `ui.tree` is
    empty (or refuses). Best-effort: return False on timeout and let the steps
    report the real state rather than failing the drive here.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if session.tree(visible_only=True):
                return True
        except Vphone2Error:
            pass
        time.sleep(interval)
    return False


def _tap_trust_by_position(session: VphoneSession) -> bool:
    """Tap the Trust button at its fixed position (the alert can't be read)."""
    try:
        width, height = session.screen_size()
    except Vphone2Error:
        return False
    with suppress(Vphone2Error):
        session.tap(width * _TRUST_BUTTON[0], height * _TRUST_BUTTON[1])
        return True
    return False


class _Capture:
    """A mitm capture that can be read once -- on success *or* abort.

    ``MitmController.capture`` is a context manager whose flows only materialise
    when it exits; this opens it up front and stops it (once) on first read, so
    both the happy path and the abort path get the captured flows.
    """

    def __init__(self, controller: Any, label: str, run: RunDir | None = None) -> None:
        self._handle = controller.capture(label)
        self._handle.__enter__()
        self._done = False
        self._run = run

    def stop(self) -> list[dict]:
        if not self._done:
            self._done = True
            with suppress(Exception):
                self._handle.__exit__(None, None, None)
        try:
            return list(self._handle.flows())
        except Exception as exc:  # noqa: BLE001 — record it; never read as "no traffic"
            if self._run is not None:
                self._run.artifact("network/capture-error.txt").write_text(f"{exc}\n")
            return []


def session_for(vm_name: str, config: DokimosConfig) -> VphoneSession:
    """A live session for ``vm_name`` over its machine socket."""
    root = config.library_root or library_root(config.vphone_root)
    return VphoneSession(VphonedRPC(socket_path(root, vm_name)), name=vm_name)


def run_drive_2x(
    vm_name: str,
    mitm: Any,
    bundle_id: str,
    steps: Sequence[DriveStep],
    run: RunDir,
    *,
    config: DokimosConfig,
    event_sink: Callable[[Any], None] | None = None,
    session: VphoneSession | None = None,
    launch: bool = True,
) -> DriveResult:
    session = session or session_for(vm_name, config)
    capture = _Capture(mitm, "drive", run) if mitm is not None else None

    def flows() -> list[dict]:
        return capture.stop() if capture is not None else []

    def abort(
        message: str, diagnosis: str, *, app_verified: bool = False, channel: bool = False
    ) -> DriveAborted:
        exc = (InputChannelDead if channel else DriveAborted)(message, diagnosis=diagnosis)
        exc.flows = flows()
        exc.app_verified = app_verified
        return exc

    screenshots: list[Path] = []
    app_verified = False
    try:
        with suppress(Vphone2Error):
            session.unlock()  # an already-unlocked guest refuses the call; not fatal

        # Before the launch: a fresh clone's alert sits over the home screen here.
        dismiss_trust_dialog(session)  # TEMPORARY: see the helper

        if launch:
            launched = session.launch(bundle_id)
            if not launched.frontmost_verified:
                # vphone reports a *newly started* process as
                # `frontmost_verified=false` with a `warning`: it is up, just not
                # yet confirmed. Relaunching then cold-restarts the app and
                # discards the state it just initialised. Poll the foreground.
                for _ in range(_LAUNCH_RETRIES):
                    if _foreground_verified(session):
                        break
                    time.sleep(_LAUNCH_SETTLE)
                else:
                    run.artifact("screenshots/drive-launch.txt").write_text(
                        f"launch not verified: {launched}\n"
                    )
                    raise abort(
                        f"{bundle_id} launched but never came to the foreground",
                        "apps.launch reported frontmost_verified=false and the "
                        "foreground never verified; see screenshots/drive-launch.txt",
                    )
            run.artifact("screenshots/drive-launch.txt").write_text(
                f"launch verified pid={launched.pid}\n"
            )
            # A just-launched app draws asynchronously: for a moment its tree
            # reads empty, and a fixed-coordinate step that fires then lands on
            # nothing (the fixture's Login button took ~2.5 s on a busy guest,
            # but the step's settle is ~1.5 s). Wait for it to draw before the
            # steps rather than racing it.
            _wait_for_app_ui(session)
        app_verified = True

        drive = VphoneDrive(
            session,
            evidence_dir=run.evidence / "screenshots",
            settle_ms=1500,
            settle_poll_ms=150,
        )
        outcome = drive.run(steps)

        for step in outcome.steps:
            if step.action != "screenshot":
                if not step.ok:
                    raise abort(
                        f"drive step {step.index} ({step.action}) failed: {step.detail}",
                        "the step did not verify; see the run's step results",
                        app_verified=app_verified,
                    )
                continue
            if step.ok:
                screenshots.append(Path(step.detail))
            else:
                marker = run.artifact(f"screenshots/drive-frame-{len(screenshots) + 1}.ERROR.txt")
                marker.write_text(f"screenshot step {step.index} failed: {step.detail}\n")
                screenshots.append(marker)
    except TransportError as exc:
        raise abort(str(exc), exc.diagnosis, app_verified=app_verified, channel=True) from exc
    except Vphone2Error as exc:
        raise abort(str(exc), getattr(exc, "diagnosis", ""), app_verified=app_verified) from exc

    foregrounded = False
    try:
        foreground = session.foreground()
        foregrounded = foreground.verified and foreground.bundle_id == bundle_id
    except Vphone2Error:
        pass

    return DriveResult(flows=flows(), screenshots=tuple(screenshots), foregrounded=foregrounded)
