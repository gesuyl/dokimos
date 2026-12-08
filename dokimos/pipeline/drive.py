"""Launch and drive the app while collecting traffic and evidence."""

from __future__ import annotations

import json
import shlex
import tempfile
import time
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dokimos.config import DokimosConfig, DriveStep
from dokimos.env.elements import Element, lock_state
from dokimos.env.frida import FridaError
from dokimos.env.guest import GuestError, _ps_hit, launch_app, refocus_app
from dokimos.env.screen import PANEL_FALLBACK, ScreenGuard, converge_home
from dokimos.env.sense import (
    RenderSample,
    SenseError,
    SenseLayer,
    SenseTimeout,
    alert_rows_from_windows,
    wait_until,
)
from dokimos.evidence.store import RunDir
from dokimos.intake.install import TROLLSTORE_HELPER, registered_app_path

# Allow transient empty element reads while the app starts.
_AMBIGUOUS_RUN = 5
_AMBIGUOUS_MIN_SECS = 30.0

# Let lock state settle after each key press.
_UNLOCK_SETTLE = 2.5

# A process can be running before its UI is foregrounded.
_FOREGROUND_TIMEOUT = 90.0

# Check for sensor activity after input; a still screen can be fully rendered.
_REACTIVITY_WINDOW = 12.0
# Allow socket input to become ready after SSH connects.
_UNLOCK_BUDGET = 15.0
# Bounded wait for the app to foreground before the action-map discovery.
_DISCOVER_SETTLE = 15.0

# Button candidates are measured in guest pixels.
_BUTTON_HEIGHT_BAND = (90.0, 240.0)

# Steps that resolve an element and then tap its frame — and so must wait for
# the app to be foregrounded first. The element bridge attaches by process NAME
# and reads a backgrounded app's tree, so a resolved label is NOT proof the app
# is on screen: on a fresh clone the launch falls back to a frida spawn (uiopen
# is dropped while the device is locked), the app takes a moment to front, and
# an early tap lands on the lock/home screen. `tap-prominent` is deliberately
# excluded: it owns its own screen-waiting via its mid-poll relaunch recovery.
_FOREGROUND_GATED_TAPS = ("tap", "tap-element")

# A tap-element's label can be transiently absent right after a launch OR a
# navigation (the SwiftUI accessibility tree is scaffolding for a moment): the
# read is retried within this budget before the step gives up.
_TAP_ELEMENT_BUDGET = 12.0
_TAP_ELEMENT_POLL = 0.5

# Under the stream, each gated tap waits for the readiness EVENT (active + a
# non-empty labelled tree). The stream re-arms readiness on every transition, so
# a navigation that drops the tree back to hollow makes the gate WAIT rather than
# tap a scaffolding read. Bounded per step (was one module-wide wait before the
# first tap).
_STEP_READY_BUDGET = 30.0

_AMBIGUOUS_PREFIX = "UI parse ambiguous. Inspect the VM window and saved frames"

DEFAULT_DRIVE_PLAN: tuple[DriveStep, ...] = (
    # Allow slow apps time to become interactive.
    DriveStep("tap-prominent", secs=480.0),
    DriveStep("wait", secs=3.0),
    DriveStep("screenshot"),
)


class DriveAborted(Exception):
    """`flows` carries the aborted capture window's stop-collected flows —
    run_drive sets it before re-raising, so the orchestrator's degradation
    path keeps the evidence without any module-level channel."""

    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis
        self.flows: list[dict] = []
        # True when the app's process was verified running before this abort —
        # the orchestrator grants CAP_APP from it so app-dependent checks still
        # run (with the drive-abort caveat) instead of skipping.
        self.app_verified = False


class InputChannelDead(DriveAborted):
    """The VM rejected input after the app was confirmed responsive."""


class AmbiguousParse(DriveAborted):
    """The element reads sat in the distrust band — never tapped, the
    moments' screenshots preserved."""


@dataclass(frozen=True)
class DriveResult:
    """Outcome of a successful drive. `screenshots` holds one path per
    `screenshot` step — a `.ERROR.txt` marker path when that step's capture
    failed, so a failed step is never silently absent. (Every failure path
    raises `DriveAborted` — there is no unsuccessful DriveResult.)"""

    flows: list[dict]
    screenshots: tuple[Path, ...]
    # Whether the target app was actually FOREGROUND when the drive ended. The
    # launch is verified by process marker, so a drive can "complete" with the
    # app backgrounded; this makes that visible instead of implied.
    foregrounded: bool = False


def load_drive_steps(config: DokimosConfig) -> tuple[DriveStep, ...]:
    return config.drive_steps or DEFAULT_DRIVE_PLAN


def _lock_probe(ssh: Any) -> Callable[[], bool | None] | None:
    """A convergence lock probe (the guest's notifyutil state), or None when no
    ssh channel is available — unknown is never a screenshot."""
    if ssh is None:
        return None
    return lambda: lock_state(ssh)


def ensure_unlocked(
    sock: Any,
    run: RunDir,
    *,
    ssh: Any = None,
    settle: float | None = None,
    max_presses: int = 4,
    artifact: str = "screenshots/post-unlock.png",
    probe: Any = None,
) -> Path:
    """Wake and unlock the guest with bounded input, checking the lock probe."""
    wait = _UNLOCK_SETTLE if settle is None else settle
    path = run.artifact(artifact)
    base = path.with_suffix("")
    # A streamed lock probe arrives already built; otherwise probe the guest.
    probe = probe if probe is not None else _lock_probe(ssh)

    def _converged() -> bool:
        try:
            converge_home(sock, probe=probe, max_presses=max_presses, settle=wait)
        except Exception:  # noqa: BLE001 — recorded, never aborts
            return False
        return True

    try:
        wait_until(_converged, lambda ok: ok, budget=_UNLOCK_BUDGET, poll=1.0)
    except SenseTimeout:
        # convergence failure is RECORDED, never an abort — the best-effort
        # swipe fallback below still runs (the launch verification and
        # ambiguity gate are the backstops). The key channel being dead
        # (vphoned down) keeps the fallback: any input can wake the screen.
        # Sized from the panel constant, never a screenshot.
        width, height = PANEL_FALLBACK
        for _ in range(2):
            sock.swipe(0.5 * width, 0.85 * height, 0.5 * width, 0.15 * height, ms=150)
            time.sleep(wait)
        (base.parent / f"{base.name}.note.txt").write_text(
            f"screen did not converge within {_UNLOCK_BUDGET:g}s — best-effort "
            "swipe fallback sent; the process-verified launch and the "
            "ambiguity gate are the backstops"
        )
    try:
        sock.screenshot(path=str(path))
    except Exception as exc:  # noqa: BLE001 — recorded as evidence
        error = base.parent / f"{base.name}.ERROR.txt"
        error.write_text(
            f"{base.name} screenshot failed: {type(exc).__name__}: {exc}\n"
            f"diagnosis: {getattr(exc, 'diagnosis', '(none)')}\n"
        )
        path = error
    return path


def alert_action_rows(source: Any) -> tuple[list[Element] | None, list[Element]]:
    """Presented setup alert -> (its rows, action buttons). (None, []) = clean."""
    return alert_rows_from_windows(source.windows("SpringBoard"))


def _overlay_note(note_path: Path | None, text: str) -> None:
    if note_path is not None:
        note_path.parent.mkdir(parents=True, exist_ok=True)
        note_path.write_text(text + "\n")


def dismiss_setup_overlay(
    bridge: Any,
    sock: Any,
    *,
    attempts: int = 3,
    settle: float = 1.2,
    note_path: Path | None = None,
) -> dict:
    """Dismiss the recurring SpringBoard setup alert by its available actions."""
    rows, actions = alert_action_rows(bridge)
    if rows is None:
        _overlay_note(note_path, "overlay check: clean (no presented SBAlertItemWindow)")
        return {"dismissed": True, "presented": False}
    labels = [r.label for r in rows if r.label]
    for attempt in range(1, attempts + 1):
        preferred = [r for r in actions if r.label == "Not Now"] or actions
        if not preferred:
            break
        btn = preferred[0]
        x, y, w, h = btn.frame
        sock.tap(x + w / 2, y + h / 2)
        time.sleep(settle)
        rows, actions = alert_action_rows(bridge)
        if rows is None:
            _overlay_note(
                note_path,
                (
                    f"setup overlay PRESENTED (labels={labels}) — dismissed via "
                    f"{btn.label!r} tap on attempt {attempt} (semantic re-read: "
                    "SBAlertItemWindow root hidden=True)"
                ),
            )
            return {"dismissed": True, "presented": True}
    _overlay_note(
        note_path,
        (
            f"setup overlay STILL PRESENTED after {attempts} grounded attempts "
            f"(labels={labels}) — recorded; HID taps cannot land while it is up; "
            "the process-verified launch and ambiguity gate are the backstops"
        ),
    )
    return {"dismissed": False, "presented": True}


class _FrameLog:
    """Preserved evidence screenshots (evidence/screenshots/drive-frame-<n>.png).

    Written the moment an element read is judged bad (failed/empty) so a
    later crash cannot lose the evidence, and the saved paths feed the
    abort diagnoses.
    """

    def __init__(self, run: RunDir) -> None:
        self._run = run
        self.saved: list[Path] = []
        self._bytes: list[bytes] = []

    def preserve(self, png: bytes) -> Path:
        path = self._run.artifact(f"screenshots/drive-frame-{len(self.saved) + 1}.png")
        path.write_bytes(png)
        self.saved.append(path)
        self._bytes.append(png)
        return path

    def preserved_bytes(self) -> list[bytes]:
        return list(self._bytes)

    def note(self, name: str, text: str) -> Path:
        """A text marker beside the frames (e.g. the mid-poll relaunch record)."""
        path = self._run.artifact(f"screenshots/{name}")
        path.write_text(text)
        return path

    def listing(self) -> str:
        return "\n".join(f"  {p}" for p in self.saved) if self.saved else "  (none saved)"


def run_drive(
    ssh: Any,
    sock: Any,
    mitm: Any,
    bundle_id: str,
    steps: tuple[DriveStep, ...],
    run: RunDir,
    *,
    poll_interval: float = 2.0,
    relaunch_after: float = 20.0,
    ipa_path: Path | None = None,
    process_marker: str = "",
    frida: Any = None,
    sudo_password: str | None = None,
    app_state: dict | None = None,
    guest_state_mode: str = "poll",
    sense_state: dict | None = None,
    event_sink: Any = None,
) -> DriveResult:
    if not process_marker:
        raise ValueError(
            "run_drive requires process_marker (the app binary's file name) — "
            "launches are verified against the guest process table"
        )
    # One sensing layer per run: the persistent SB session (alerts +
    # event tail) and the app's mechanism channels, over the SAME frida host
    # the checks get — one forward, one lifecycle. `guest_state_mode` selects
    # poll (the default) or the push stream.
    sense = (
        SenseLayer(
            frida,
            ssh,
            mode=guest_state_mode,
            marker=process_marker,
            bundle_id=bundle_id,
            event_sink=event_sink,
        )
        if frida is not None
        else None
    )
    bridge = sense.bridge if sense is not None else None
    guest_state = sense.guest_state if sense is not None else None
    stream_on = guest_state is not None and guest_state.source.startswith("stream")
    # A streamed lock probe replaces the per-burst notifyutil read; poll keeps it.
    stream_lock_probe = guest_state.lock_probe() if guest_state is not None and stream_on else None
    if sense_state is not None:
        sense_state["guest_state"] = guest_state.source if guest_state is not None else "poll"
    if bridge is None and any(
        step.action in ("tap-prominent", "tap", "tap-element", "send-action", "call")
        for step in steps
    ):
        raise DriveAborted(
            "drive plan needs element reads but no frida handle was provided",
            diagnosis=(
                "tap-prominent / tap-element / send-action / call steps resolve through the "
                "element bridge over the run's frida handle (run.py passes the checks' handle). "
                "Without it — frida disabled in config or frida-server unhealthy on the "
                "guest — no element-guided step can run honestly. Check "
                "frida-server on the guest, or configure wait/screenshot steps only."
            ),
        )
    if sock is not None:
        # Wake and unlock the guest before launching the app.
        ensure_unlocked(sock, run, ssh=ssh, probe=stream_lock_probe)
        # Dismiss setup alerts that intercept input (best-effort: a dead sensing
        # session must not abort the drive — the ambiguity gate is the backstop).
        if sense is not None:
            try:
                dismiss_setup_overlay(
                    sense, sock, note_path=run.artifact("screenshots/setup-overlay.txt")
                )
            except (SenseError, FridaError) as exc:
                run.artifact("screenshots/setup-overlay.ERROR.txt").write_text(
                    f"overlay check failed (best-effort): {type(exc).__name__}: {exc}\n"
                )
        else:
            run.artifact("screenshots/setup-overlay.txt").write_text(
                "overlay check skipped (no frida handle — no element reads)\n"
            )

    def _ensure_registered() -> None:
        # If registration cannot be confirmed, reinstall before attempting launch.
        if ipa_path is None:
            return
        if registered_app_path(ssh, bundle_id, best_effort=False) is None:
            remote_ipa = "/tmp/dokimos-drive-reinstall.ipa"
            ssh.put_file(ipa_path, remote_ipa)
            ssh.run(f"{TROLLSTORE_HELPER} install {remote_ipa}", timeout=300)
            frames_note = run.artifact("screenshots/drive-reinstall.txt")
            frames_note.write_text(
                "App registration could not be confirmed before launch. Attempted reinstall.\n"
            )

    launch_lines: list[str] = []

    def _log_attempt(line: str) -> None:
        # Incremental evidence: each attempt line is written the moment it
        # is known, so a later abort keeps every earlier line.
        launch_lines.append(line)
        run.artifact("screenshots/drive-launch.txt").write_text("\n".join(launch_lines) + "\n")

    def _nudge_display() -> None:
        # Between launch attempts (verification found no running app): wake and
        # UNLOCK, so a screen that locked during the launch window is recovered
        # rather than wasting the remaining attempts (a locked launch never
        # presents the app).
        with suppress(Exception):  # nudge is best-effort
            ensure_unlocked(
                sock,
                run,
                ssh=ssh,
                probe=stream_lock_probe,
                artifact="screenshots/launch-nudge-unlock.png",
            )

    def _drive_launch(*, marker: str | None, fallback: Any = None) -> None:
        try:
            launch_app(
                ssh,
                bundle_id,
                fallback,
                marker=marker,
                poll_interval=poll_interval,
                before_launch=_ensure_registered,
                on_attempt=_log_attempt,
                between_attempts=_nudge_display,
            )
        except GuestError as exc:
            raise DriveAborted(str(exc), diagnosis=exc.diagnosis) from exc

    def _app_frontmost() -> bool:
        # A flake reads as not-foregrounded — the safe direction for the caller.
        if bridge is None:
            return False
        try:
            return bridge.frontmost_bundle_id() == bundle_id
        except Exception:  # noqa: BLE001
            return False

    def _relaunch() -> None:
        # A relaunch onto a locked/asleep screen cannot present the app: unlock
        # first — but only when no app is foregrounded, so we never swipe a live
        # screen out from under a merely-slow app.
        if sock is not None and not _app_frontmost():
            with suppress(Exception):  # the relaunch itself is the attempt
                ensure_unlocked(
                    sock,
                    run,
                    ssh=ssh,
                    probe=stream_lock_probe,
                    artifact="screenshots/relaunch-unlock.png",
                )
        # Bring the verified app forward without spawning another process.
        _drive_launch(marker=None)

    def _clear_late_alert() -> None:
        # Repeat the alert check before launching because an alert can appear after startup or
        # during activation. Best-effort: a dead sensing session is recorded, not fatal.
        if sense is None:
            return
        try:
            rows, _actions = alert_action_rows(sense)
            if rows is not None:
                dismiss_setup_overlay(
                    sense, sock, note_path=run.artifact("screenshots/drive-alert.txt")
                )
        except (SenseError, FridaError) as exc:
            run.artifact("screenshots/drive-alert.ERROR.txt").write_text(
                f"alert check failed (best-effort): {type(exc).__name__}: {exc}\n"
            )

    # Verify the process after launch and confirm foregrounding after SpringBoard’s transition.
    _clear_late_alert()
    # The setup/Trust dismissal can re-lock the device; the app must launch onto
    # an UNLOCKED screen (a locked launch shows nothing and trips the ambiguity
    # gate). Re-assert unlock, recorded apart from the start-of-drive shot.
    if sock is not None:
        ensure_unlocked(
            sock,
            run,
            ssh=ssh,
            probe=stream_lock_probe,
            artifact="screenshots/pre-launch-unlock.png",
        )
    _drive_launch(marker=process_marker, fallback=frida)
    if app_state is not None:
        app_state["foreground"] = _app_frontmost()

    # Wait for the target to be foregrounded before sending coordinate taps.
    # The launch falls back to a frida spawn on a fresh clone (uiopen is dropped
    # while the device is locked), and the spawned app takes a moment to front:
    # without this wait the first coordinate tap lands on the lock/home screen
    # and the reactivity check (correctly) aborts the drive. This is the same
    # gate the fractional `tap` already used; it covers the element-guided taps
    # (whose reads succeed on a backgrounded app) too. Under the push stream the
    # gate is RE-ARMED PER STEP (below), so it is not done once here.
    if (
        any(step.action in _FOREGROUND_GATED_TAPS for step in steps)
        and bridge is not None
        and not stream_on
    ):
        try:
            _await_foreground(
                sock, run, poll_interval=poll_interval, bridge=bridge, bundle_id=bundle_id
            )
        except DriveAborted as exc:
            exc.app_verified = True  # the process-marker launch above was verified
            raise

    # Keep the initial sample for diagnostics; require activity only after input.
    if sense is None:
        run.artifact("screenshots/drive-reactivity.txt").write_text(
            "reactivity check SKIPPED (no frida handle — sensing channels "
            "unavailable); inputs are sent unverified\n"
        )
    else:

        def _dump_reactivity(history: Sequence[RenderSample]) -> None:
            # Save channel diagnostics before aborting.
            last = history[-1]
            run.artifact("sensing/reactivity-timeout.json").write_text(
                json.dumps(
                    {
                        "polls": len(history),
                        "last": {
                            "pid": last.pid,
                            "layout_hits": last.layout_hits,
                            "commit_cycles": last.commit_cycles,
                            "ax_rows": last.ax_rows,
                            "walk_rows": last.walk_rows,
                            "walk_hollow": last.walk_hollow,
                            "frontmost": last.frontmost,
                            "handshake": list(last.handshake),
                        },
                    },
                    indent=2,
                )
            )
            run.artifact("sensing/sb-events.txt").write_text(
                "\n".join(repr(e) for e in sense.sb_events()) or "(none)"
            )
            run.artifact("sensing/handshake.txt").write_text(
                repr((sense.last_status() or {}).get("handshake", "(sensor never attached)"))
            )
            run.artifact("sensing/ps.txt").write_text(
                _ps_hit(ssh, process_marker) or "(marker absent)"
            )
            run.artifact("sensing/elements.txt").write_text(
                _describe_elements(_safe_elements(bridge)) if bridge else "(no bridge)"
            )
            if sudo_password is not None and last.pid.isdigit():
                # Bound optional spindump diagnostics so they cannot block drive cleanup.
                target = run.artifact("sensing/spindump.txt")
                try:
                    rc, out, err = ssh.run(
                        f"printf '%s\\n' {shlex.quote(sudo_password)} | sudo -S "
                        f"spindump {last.pid} 5 100 -file /tmp/dokimos-sd.txt "
                        ">/dev/null 2>&1; cat /tmp/dokimos-sd.txt",
                        timeout=60.0,
                    )
                    target.write_text(out if rc == 0 else f"spindump failed rc={rc}: {err[:300]}")
                except Exception as exc:  # noqa: BLE001 — the dump degrades
                    target.write_text(f"spindump failed: {type(exc).__name__}: {exc}\n")
            else:
                run.artifact("sensing/spindump.txt").write_text(
                    "spindump unavailable (no sudo password or no pid)\n"
                )
            if sock is not None:
                with tempfile.TemporaryDirectory(prefix="dokimos-reactivity-") as tmp:
                    png = _grab(sock, Path(tmp) / "frame.png")
                if png is not None:
                    run.artifact("screenshots/drive-reactivity-timeout.png").write_bytes(png)

        def _verify_reactivity(baseline: RenderSample) -> None:
            def _moved(sample: RenderSample) -> bool:
                return (sample.layout_hits or 0) > (baseline.layout_hits or 0) or (
                    sample.commit_cycles or 0
                ) > (baseline.commit_cycles or 0)

            try:
                sample = wait_until(
                    lambda: sense.render_sample(process_marker),
                    _moved,
                    budget=_REACTIVITY_WINDOW,
                    poll=1.0,
                    on_timeout=_dump_reactivity,
                )
                _log_attempt(
                    f"reactivity: app responded to input (layout_hits="
                    f"{sample.layout_hits}, commit_cycles={sample.commit_cycles})"
                )
            except SenseTimeout as exc:
                # Distinguish a wedged input channel from an unresponsive app before deciding
                # whether to retry the VM.
                if sock is not None and bridge is not None:
                    try:
                        before_front = bridge.frontmost_bundle_id()
                    except Exception:  # noqa: BLE001 — unreadable = unknown
                        before_front = None
                    sock.key("home")
                    time.sleep(2.5)
                    try:
                        after_front = bridge.frontmost_bundle_id()
                    except Exception:  # noqa: BLE001
                        after_front = None
                    if before_front == bundle_id and after_front == bundle_id:
                        _log_attempt(
                            "reactivity differential: home press left frontmost "
                            "unchanged — the sock input channel is wedged at boot"
                        )
                        raise InputChannelDead(
                            "the clone's vphone.sock input channel is wedged at boot",
                            diagnosis=(
                                "The tap produced no render response AND a home press "
                                "left the frontmost application unchanged — the input "
                                "channel never delivered either event. No input can land on this "
                                "boot. Retry on a FRESH CLONE. Dokimos retries once "
                                "automatically. If it repeats, inspect the golden "
                                "VM and boot logs."
                            ),
                        ) from exc
                    if before_front == bundle_id and after_front != bundle_id:
                        # The press landed: our own diagnostic backgrounded an
                        # app that was already unresponsive. Bring it back so the
                        # scene watchdog does not reap it — the app-dependent
                        # checks (keychain) still need the process alive. Best
                        # effort: a failed re-focus must not become the abort.
                        restored = refocus_app(ssh, bundle_id)
                        _log_attempt(
                            "reactivity differential: home press moved frontmost — "
                            f"re-focused the app (uiopen {'ok' if restored else 'failed'})"
                        )
                raise DriveAborted(
                    "input step sent but the app showed no render response",
                    diagnosis=(
                        f"{exc.diagnosis} The tap fired (HID event sent) yet the "
                        "sensing channels recorded no render movement within "
                        f"{_REACTIVITY_WINDOW:g}s — an unconfirmed screen is never "
                        "tapped again. Channels dumped under evidence/sensing/ "
                        "(reactivity-timeout.json, sb-events.txt, handshake.txt, "
                        "ps.txt, elements.txt, spindump.txt) plus the last screen "
                        "at evidence/screenshots/drive-reactivity-timeout.png and "
                        "the attempt log at evidence/screenshots/drive-launch.txt. "
                        "Inspect the VM window."
                    ),
                ) from exc
            except SenseError as exc:
                # A transport death mid-check degrades the drive (not the run).
                raise DriveAborted(
                    f"sensing layer transport failed: {exc}",
                    diagnosis=f"{exc.diagnosis} The drive's reactivity check lost "
                    "its channels; the run degrades to the non-app checks.",
                ) from exc

    screenshots: list[Path] = []
    frames = _FrameLog(run)
    reactivity_baseline: RenderSample | None = None

    # Convergence decides from the guest's lock state; no screenshot is read to
    # guard input. The caller gates this on `_app_frontmost()` (an awake
    # foreground app never converges), so no frida read is needed here. Under the
    # stream the lock state arrives pushed; poll keeps the notifyutil read.
    guard_probe = stream_lock_probe if stream_lock_probe is not None else _lock_probe(ssh)
    screen_guard = ScreenGuard(
        sock,
        converge=lambda s: converge_home(
            s, probe=guard_probe, settle=_UNLOCK_SETTLE, max_presses=4
        ),
    )

    # Gray-box steps resolve app-specific names; write the action map (controls'
    # target-action pairs, bar-button items, the view controllers' action-shaped
    # methods, and the app delegate's) so a plan can name one. Best-effort.
    if bridge is not None and any(s.action in ("discover", "send-action", "call") for s in steps):
        # A just-launched UI can still be loading — wait (bounded) for the app to
        # be foreground before mapping, else the map comes back empty.
        deadline = time.monotonic() + _DISCOVER_SETTLE
        while time.monotonic() < deadline and not _app_frontmost():
            time.sleep(1.0)
        try:
            run.artifact("drive/actions.json").write_text(
                json.dumps(bridge.discover(process=process_marker), indent=2, default=str)
            )
        except Exception as exc:  # noqa: BLE001 — discovery is best-effort
            run.artifact("drive/actions.ERROR.txt").write_text(
                f"action discovery failed: {type(exc).__name__}: {exc}\n"
            )

    handle = mitm.capture("drive")
    try:
        with handle as capture:
            for index, step in enumerate(steps, start=1):
                if step.action in ("tap-prominent", "tap", "tap-element"):
                    _clear_late_alert()
                    if sense is not None:
                        reactivity_baseline = sense.render_sample(process_marker)
                    # Skip Home presses when the target is foregrounded, since Home would
                    # background it.
                    app_foregrounded = _app_frontmost()
                    if app_state is not None:
                        app_state["foreground"] = app_foregrounded
                    if not app_foregrounded:
                        try:
                            screen_guard.before_input()
                        except Exception as exc:  # noqa: BLE001 — recorded, never
                            # aborts: the step's own verification (marker launch,
                            # reactivity probe) stays the abort authority
                            run.artifact("screenshots/screen-guard.txt").write_text(
                                f"guard convergence failed: {type(exc).__name__}: {exc}\n"
                                f"diagnosis: {getattr(exc, 'diagnosis', '(none)')}\n"
                                "the step's own verification is the backstop\n"
                            )
                # Under the stream, every element-guided tap waits for the tree to
                # be READY again — readiness is re-armed on each transition, so a
                # navigation that drops the tree back to hollow is waited out here
                # instead of tapping a scaffolding read.
                if stream_on and guest_state is not None and step.action in _FOREGROUND_GATED_TAPS:
                    try:
                        _await_ready(
                            sock,
                            run,
                            guest_state=guest_state,
                            poll=poll_interval,
                            budget=_STEP_READY_BUDGET,
                        )
                    except DriveAborted as exc:
                        exc.app_verified = True  # the process-marker launch was verified
                        raise
                if step.action == "tap-prominent":
                    center = _tap_prominent(
                        sock,
                        step,
                        bridge=bridge,
                        poll_interval=poll_interval,
                        frames=frames,
                        relaunch=_relaunch,
                        relaunch_after=relaunch_after,
                        process=process_marker,
                        guest_state=guest_state if stream_on else None,
                    )
                    sock.tap(*center)
                elif step.action == "tap":
                    sock.tap(*_resolve_tap(step))
                elif step.action == "tap-element":
                    resolve_tap_element(bridge, step.selector, sock, process=process_marker)
                elif step.action == "send-action":
                    # Fire a control's own target-action through Frida — no label,
                    # height band, or coordinates required.
                    if bridge is None:
                        raise DriveAborted(
                            "send-action requires the element bridge",
                            diagnosis="No frida handle was provided; this step drives "
                            "through the element bridge.",
                        )
                    ctrl = bridge.control(
                        step.selector or "", index=step.index, process=process_marker
                    )
                    if ctrl is None:
                        raise DriveAborted(
                            f"send-action: no control matches {step.selector!r}",
                            diagnosis=(
                                f"No control's target-action set contains {step.selector!r} "
                                "(nor an element labelled so). The action map is at "
                                "evidence/drive/actions.json — pick a selector from it; the "
                                "app's names may have changed since the plan was written."
                            ),
                        )
                    wanted = (step.selector or "").casefold()
                    action = next(
                        (
                            a
                            for a in ctrl.get("actions", [])
                            if str(a.get("selector", "")).casefold() == wanted
                        ),
                        None,
                    )
                    if ctrl.get("kind") == "bar-item":
                        # A UIBarButtonItem is not a UIControl: run its action on
                        # the (weak) target with the item as the sender.
                        if not action or not action.get("target_ptr") or not action.get("selector"):
                            raise DriveAborted(
                                f"send-action: bar item {ctrl.get('label')!r} has no target/action",
                                diagnosis=(
                                    "The UIBarButtonItem carries no usable target/action pair; "
                                    "target a UIControl subclass or the app/VC via `call` instead."
                                ),
                            )
                        bridge.invoke_action(
                            str(action["target_ptr"]),
                            str(action["selector"]),
                            str(ctrl["ptr"]),
                            process=process_marker,
                        )
                        recorded = f"invoked {action['selector']} on {action.get('target')}"
                    else:
                        events = _action_events(ctrl)
                        bridge.send_action(str(ctrl["ptr"]), events, process=process_marker)
                        recorded = f"fired {ctrl.get('cls')} events={events}"
                    run.artifact(f"screenshots/drive-{index}-send-action.txt").write_text(
                        f"send-action {step.selector!r}: {recorded} "
                        f"(cls={ctrl.get('cls')} label={ctrl.get('label')!r})\n"
                    )
                elif step.action == "call":
                    # Invoke a method by name on the app delegate (default) or the
                    # index-th instance of a class reachable in the view tree.
                    if bridge is None:
                        raise DriveAborted(
                            "call requires the element bridge",
                            diagnosis="No frida handle was provided; this step invokes "
                            "through the element bridge.",
                        )
                    target = step.target or "app"
                    recv = (
                        bridge.app_delegate(process=process_marker)
                        if target in ("app", "delegate")
                        else bridge.find_object(target, index=step.index, process=process_marker)
                    )
                    if recv is None:
                        raise DriveAborted(
                            f"call: no receiver for target {target!r}",
                            diagnosis=(
                                f"No {target!r} object is reachable in the view tree. Use "
                                'target="app" for the app delegate, or a class name present on '
                                "screen. The action map is at evidence/drive/actions.json."
                            ),
                        )
                    bridge.call_selector(
                        str(recv["ptr"]), step.selector or "", process=process_marker
                    )
                    run.artifact(f"screenshots/drive-{index}-call.txt").write_text(
                        f"call {step.selector!r} on {recv.get('cls')} (target={target!r})\n"
                    )
                elif step.action == "discover":
                    # The action map is written before the loop; this step just
                    # forces it (a plan can map the app without pressing anything).
                    run.artifact(f"screenshots/drive-{index}-discover.txt").write_text(
                        "action map written to evidence/drive/actions.json\n"
                    )
                elif step.action == "wait":
                    time.sleep(step.secs)
                elif step.action == "screenshot":
                    screenshots.append(_screenshot_step(sock, run, index))
                else:  # config validates actions; this is a programmatic caller
                    raise DriveAborted(
                        f"unknown drive action {step.action!r}",
                        diagnosis=(
                            "valid actions: tap-prominent, tap, tap-element, send-action, "
                            "call, discover, wait, screenshot"
                        ),
                    )
                if (
                    step.action in ("tap-prominent", "tap", "tap-element")
                    and sense is not None
                    and reactivity_baseline is not None
                ):
                    _verify_reactivity(reactivity_baseline)
                    reactivity_baseline = None
    except DriveAborted as exc:
        # The with-exit has already stop-collected the window into the handle;
        # the flows ride the exception so the orchestrator's degradation path
        # keeps the evidence without any module-level channel.
        exc.flows = list(handle.flows())
        # Every abort here happens after the verified process-marker launch.
        exc.app_verified = True
        raise
    except (SenseError, FridaError) as exc:
        # A sensing/frida transport death mid-drive (the app's frida session
        # dropped, frida-server flaked) degrades the drive — never aborts the
        # whole run. The app-dependent checks read the pre-abort state with the
        # drive-abort caveat, exactly as for any other abort.
        diagnosis = getattr(exc, "diagnosis", "") or str(exc)
        aborted = DriveAborted(
            f"sensing layer transport failed: {exc}",
            diagnosis=(
                f"{diagnosis} The drive's sensing layer lost its channel after "
                "the verified launch; the run degrades to the non-app checks."
            ),
        )
        aborted.flows = list(handle.flows())
        aborted.app_verified = True
        raise aborted from exc

    if sense is not None:
        sense.close()
    foregrounded = _app_frontmost()
    frontmost = bridge.frontmost_bundle_id() if bridge is not None else None
    run.artifact("screenshots/drive-foreground.txt").write_text(
        f"app foregrounded at drive end: {foregrounded} (frontmost={frontmost!r})\n"
    )
    return DriveResult(
        flows=list(capture.flows()), screenshots=tuple(screenshots), foregrounded=foregrounded
    )


def resolve_tap_element(
    bridge: Any,
    selector: str | None,
    sock: Any,
    *,
    process: str | None = None,
    budget: float = _TAP_ELEMENT_BUDGET,
    poll: float = _TAP_ELEMENT_POLL,
) -> None:
    """Resolve `selector` to a tappable element and tap its frame center.

    The read is RETRIED (bounded): a label can be transiently absent right after
    a launch OR a navigation, so a SINGLE read races the same way at every step —
    not only the first (which the readiness gate covers).
    """
    if not selector:
        raise DriveAborted(
            "tap-element step without a selector",
            diagnosis=(
                "drive.steps tap-element entries need a non-empty selector "
                "(the accessibility label of the element to tap)"
            ),
        )
    deadline = time.monotonic() + budget
    while True:
        try:
            hit = bridge.tappable(selector, process=process)
        except Exception:  # noqa: BLE001 — a failed read is distrust input, not a crash
            hit = None
        if hit is not None:
            x, y, w, h = hit.frame
            sock.tap(x + w / 2, y + h / 2)
            return
        if time.monotonic() >= deadline:
            read = _safe_elements(bridge, process=process)
            raise DriveAborted(
                f"no tappable element labelled {selector!r} within {budget:g}s",
                diagnosis=(
                    "A case-insensitive label match over repeated element reads found "
                    f"nothing (absent or hidden) within {budget:g}s. Elements read: "
                    f"{_describe_elements(read)}. No tap was sent — the VM window and a "
                    "screenshot show the live screen."
                ),
            )
        time.sleep(poll)


def _button_like(elements: list[Element]) -> Element | None:
    """The first labelled, visible element in the button-height band."""
    lo, hi = _BUTTON_HEIGHT_BAND
    for element in elements:
        if element.label and not element.hidden and lo <= element.frame[3] <= hi:
            return element
    return None


def _action_events(control: dict) -> int:
    """The union of a control's target-action events (default touchUpInside)."""
    events = 0
    for action in control.get("actions", []):
        try:
            events |= int(action.get("events") or 0)
        except (TypeError, ValueError):
            continue
    return events or (1 << 6)  # UIControlEventTouchUpInside


def _tap_prominent(
    sock: Any,
    step: DriveStep,
    *,
    bridge: Any,
    poll_interval: float,
    frames: _FrameLog,
    relaunch: Any = None,
    relaunch_after: float = 20.0,
    process: str | None = None,
    guest_state: Any = None,
) -> tuple[float, float]:
    """Find and tap a button from the element tree: a labelled, visible element
    whose height sits in the button band. (There is no screenshot matching — the
    walk is element-tree only.)"""
    started = time.monotonic()
    relaunched = False
    deadline = started + step.secs
    bad_run = 0
    badness_started: float | None = None
    last_read: list[Element] = []

    def _fire_relaunch() -> None:
        nonlocal relaunched, bad_run, badness_started
        relaunch()
        relaunched = True
        bad_run = 0
        badness_started = None
        frames.note(
            "drive-relaunch.txt",
            f"drive re-issued uiopen --bundleid at +{time.monotonic() - started:.1f}s "
            "(no button-like element: the first launch can be dropped when it "
            "races the unlock)\n",
        )

    final: bytes | None = None
    with tempfile.TemporaryDirectory(prefix="dokimos-drive-") as tmp:
        tmp_png = Path(tmp) / "frame.png"
        while time.monotonic() < deadline:
            if (
                relaunch is not None
                and not relaunched
                and (time.monotonic() - started) >= relaunch_after
            ):
                _fire_relaunch()
            # Under the stream, a pushed detach ends the wait the moment the
            # process dies instead of burning the rest of the deadline.
            if guest_state is not None and not _app_alive(guest_state):
                raise DriveAborted(
                    "the app process died while tap-prominent waited for a button",
                    diagnosis=(
                        "The guest-state stream reported the app's Frida session "
                        "detached (process death) before any button-like element "
                        "appeared. The app exited or crashed on launch; inspect the "
                        "event timeline at evidence/sensing/events.jsonl."
                    ),
                )
            try:
                elements = bridge.elements(process=process)
            except Exception:  # noqa: BLE001 — a failed read is distrust input, not a crash
                elements = None
            if elements:
                last_read = list(elements)
                hit = _button_like(last_read)
                if hit is not None:
                    x, y, w, h = hit.frame
                    return x + w / 2, y + h / 2
                bad_run = 0  # readable screen, no control yet
                badness_started = None
            else:
                # Failed or empty read: preserve the moment's screenshot
                # immediately (evidence only) and count it toward the
                # distrust run.
                png = _grab(sock, tmp_png)
                if png is not None:
                    frames.preserve(png)
                bad_run += 1
                if badness_started is None:
                    badness_started = time.monotonic()
                if (
                    bad_run >= _AMBIGUOUS_RUN
                    and badness_started is not None
                    and time.monotonic() - badness_started >= _AMBIGUOUS_MIN_SECS
                ):
                    if relaunch is not None and not relaunched:
                        _fire_relaunch()
                        continue
                    raise AmbiguousParse(
                        f"element reads failed or came back empty for {bad_run} consecutive "
                        f"polls over {_AMBIGUOUS_MIN_SECS:g}s — nothing was ever readable",
                        diagnosis=(
                            f"{_AMBIGUOUS_PREFIX} — no tap was sent. Frames:\n{frames.listing()}"
                        ),
                    )
            time.sleep(poll_interval)
        # Save the last frame for manual inspection.
        final = _grab(sock, tmp_png)
    if final is not None and final not in frames.preserved_bytes():
        frames.preserve(final)
    raise DriveAborted(
        f"no button-like element within {step.secs:g}s",
        diagnosis=(
            "tap-prominent never found a labelled, visible element in the "
            f"{_BUTTON_HEIGHT_BAND[0]:g}-{_BUTTON_HEIGHT_BAND[1]:g} px height band. Last "
            f"elements read: {_describe_elements(last_read)}. The app may still be "
            "launching, or its screen shows no tappable control. Preserved frames:\n"
            f"{frames.listing()}"
        ),
    )


def _app_alive(guest_state: Any) -> bool:
    """Liveness from the guest-state mirror; an unreadable read is NOT a death."""
    try:
        return bool(guest_state.snapshot().alive)
    except Exception:  # noqa: BLE001 — unknown liveness never aborts on its own
        return True


def _await_ready(sock: Any, run: RunDir, *, guest_state: Any, poll: float, budget: float) -> None:
    """Wait for the stream's readiness event (active + a non-empty labelled
    tree).

    Replaces `_await_foreground`'s frontmost streak under `stream`: the
    SwiftUI `.axbundle` first-read race is "not ready yet", which the event
    answers directly instead of sleeping and re-reading. Re-armed by the stream
    on every transition, so it also rides out a navigation that drops the tree
    back to hollow.
    """
    try:
        guest_state.wait_for(lambda s: s.tree_ready and s.alive, budget=budget, poll=poll)
    except SenseTimeout as exc:
        with tempfile.TemporaryDirectory(prefix="dokimos-ready-") as tmp:
            png = _grab(sock, Path(tmp) / "frame.png")
        if png is not None:
            run.artifact("screenshots/drive-foreground-timeout.png").write_bytes(png)
        raise DriveAborted(
            f"app process verified but its element tree never became ready within {budget:g}s",
            diagnosis=(
                f"{exc.diagnosis} The guest-state stream reported no non-empty labelled "
                "element tree (active AND tree_ready) for the whole budget, so the tap "
                "was not sent — the SwiftUI tree stayed hollow. Inspect the VM window and "
                "evidence/screenshots/drive-foreground-timeout.png; the event timeline is "
                "at evidence/sensing/events.jsonl."
            ),
        ) from exc


def _await_foreground(
    sock: Any, run: RunDir, *, poll_interval: float, bridge: Any, bundle_id: str
) -> None:
    """Wait for the app to be foregrounded before sending coordinate input."""
    last: bytes | None = None
    with tempfile.TemporaryDirectory(prefix="dokimos-fg-") as tmp:
        tmp_png = Path(tmp) / "frame.png"
        streak = [0]

        def _probe() -> str | None:
            nonlocal last
            png = _grab(sock, tmp_png)
            if png is not None:
                last = png
            try:
                frontmost = bridge.frontmost_bundle_id()
            except Exception:  # noqa: BLE001 — transport flake resets, never crashes
                frontmost = None
            streak[0] = streak[0] + 1 if frontmost == bundle_id else 0
            return frontmost

        try:
            wait_until(
                _probe,
                lambda _fm: streak[0] >= 2,
                budget=_FOREGROUND_TIMEOUT,
                poll=poll_interval,
            )
        except SenseTimeout as exc:
            if last is not None:
                run.artifact("screenshots/drive-foreground-timeout.png").write_bytes(last)
            raise DriveAborted(
                f"app process verified but the screen never showed it within "
                f"{_FOREGROUND_TIMEOUT:g}s",
                diagnosis=(
                    f"{exc.diagnosis} The frontmost application never matched "
                    f"{bundle_id} on two consecutive reads — foregrounding stalled, or "
                    "the app exits on launch. Inspect the VM window and "
                    "evidence/screenshots/drive-foreground-timeout.png. No tap was sent."
                ),
            ) from exc


def _grab(sock: Any, tmp_png: Path) -> bytes | None:
    """One screenshot into a temp file; None when the call or the read fails."""
    tmp_png.unlink(missing_ok=True)  # never re-read a stale frame as fresh
    try:
        sock.screenshot(path=str(tmp_png))
        return tmp_png.read_bytes()
    except Exception:  # noqa: BLE001 — encoder not settled is an expected transient
        return None


def _resolve_tap(step: DriveStep) -> tuple[int, int]:
    """Fractional (0.0-1.0) coords → guest pixels, sized from the panel
    constant — no screenshot step (and no frame read) is required."""
    if step.x is None or step.y is None:
        raise DriveAborted(
            f"tap step without fractional coords (x={step.x}, y={step.y})",
            diagnosis="drive.steps tap entries need both x and y in 0.0-1.0 fractional coords",
        )
    width, height = PANEL_FALLBACK
    return int(step.x * width), int(step.y * height)


def _screenshot_step(sock: Any, run: RunDir, index: int) -> Path:
    """Evidence screenshot; failures are recorded as .ERROR.txt, never silent."""
    path = run.artifact(f"screenshots/drive-{index}.png")
    try:
        sock.screenshot(path=str(path))
        return path
    except Exception as exc:  # noqa: BLE001 — recorded as evidence
        error = run.artifact(f"screenshots/drive-{index}.ERROR.txt")
        error.write_text(
            f"drive screenshot step {index} failed: {type(exc).__name__}: {exc}\n"
            f"diagnosis: {getattr(exc, 'diagnosis', '(none)')}\n"
        )
        return error


def _safe_elements(bridge: Any, *, process: str | None = None) -> list[Element]:
    """A best-effort element read for abort diagnoses; empty when it fails."""
    try:
        return list(bridge.elements(process=process))
    except Exception:  # noqa: BLE001 — the read failing is itself triage facts
        return []


def _describe_elements(elements: list[Element]) -> str:
    if not elements:
        return "(empty read)"
    rows = [f"{e.label!r} {e.cls} h={e.frame[3]:g}" for e in elements[:12]]
    return "; ".join(rows) + (" …" if len(elements) > 12 else "")
