# tests/pipeline/test_drive.py
import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from PIL import Image

from dokimos.config import DokimosConfig
from dokimos.evidence.store import RunStore
from dokimos.pipeline import drive
from dokimos.pipeline.drive import (
    DEFAULT_DRIVE_PLAN,
    AmbiguousParse,
    DriveAborted,
    DriveStep,
    load_drive_steps,
    run_drive,
)


@pytest.fixture(autouse=True)
def _fast_drive_delays(monkeypatch):
    import dokimos.env.guest as guest_mod

    monkeypatch.setattr(drive, "_UNLOCK_SETTLE", 0.0)
    monkeypatch.setattr(guest_mod, "_LAUNCH_VERIFY_TIMEOUT", 0.05)
    monkeypatch.setattr(guest_mod, "_LAUNCH_BACKOFFS", (0.0, 0.0, 0.0, 0.0))
    monkeypatch.setattr(drive, "_UNLOCK_BUDGET", 0.2)
    monkeypatch.setattr(drive, "_REACTIVITY_WINDOW", 0.3)
    monkeypatch.setattr(drive, "_TAP_ELEMENT_BUDGET", 0.05)
    monkeypatch.setattr(drive, "_TAP_ELEMENT_POLL", 0.01)
    monkeypatch.setattr(drive, "_STEP_READY_BUDGET", 0.05)


def _button_frame() -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (400, 800), (120, 120, 120))
    for y in range(360, 440):
        for x in range(100, 300):
            img.putpixel((x, y), (40, 90, 230))
    img.save(buf, format="PNG")
    return buf.getvalue()


def _blank() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (400, 800), (60, 60, 60)).save(buf, format="PNG")
    return buf.getvalue()


def _sliver() -> bytes:
    """The canonical ambiguous-band sample: a 4x4 blue sliver on gray
    (readable, blue above the noise floor, nothing button-shaped)."""
    buf = io.BytesIO()
    img = Image.new("RGB", (400, 800), (60, 60, 60))
    for y in range(0, 4):
        for x in range(0, 4):
            img.putpixel((x, y), (40, 90, 230))
    img.save(buf, format="PNG")
    return buf.getvalue()


class FakeSock:
    def __init__(self, frames: list[bytes | None]):
        self.frames = frames
        self.i = 0
        self.taps: list[tuple[int, int]] = []
        self.swipes: list[tuple[float, float, float, float, int]] = []
        self.keys: list[str] = []

    def screenshot(self, path=None):
        frame = self.frames[min(self.i, len(self.frames) - 1)]
        self.i += 1
        if frame is None:
            raise RuntimeError("encoder not settled")
        Path(path).write_bytes(frame)
        return {"ok": True}

    def swipe(self, x1, y1, x2, y2, ms=300):
        self.swipes.append((x1, y1, x2, y2, ms))
        return {"ok": True}

    def key(self, name):
        self.keys.append(name)
        return {"ok": True}

    def tap(self, x, y):
        self.taps.append((x, y))
        return {"ok": True}


class KeyDeadSock(FakeSock):
    """vphoned HID channel down ('guest not connected') — key errors."""

    def key(self, name):
        raise RuntimeError("guest not connected")


class FakeSsh:
    def run(self, cmd, timeout=None):
        if "ps ax" in cmd:
            return 0, "  885 ?? Rs 0:01.24 /…/VulnFixture.app/VulnFixture\n", ""
        return 0, "", ""


class WedgeSsh(FakeSsh):
    def __init__(self, healthy_after_kills=None):
        self.kills = 0
        self.healthy_after_kills = healthy_after_kills

    def run(self, cmd, timeout=None):
        if "kill -9" in cmd:
            self.kills += 1
            return 0, "", ""
        if "ps ax" in cmd:
            wedged = self.healthy_after_kills is None or self.kills < self.healthy_after_kills
            cpu = "0:00.07" if wedged else "0:01.24"
            return 0, f"  885 ?? Rs {cpu} /…/VulnFixture.app/VulnFixture\n", ""
        return super().run(cmd, timeout)


class ProbeSsh(FakeSsh):
    """Lock-state probe stub: notifyutil answers per the scripted states
    (1=locked, 0=unlocked); everything else behaves like FakeSsh."""

    def __init__(self, states: list[int]):
        self.states = states
        self.probes = 0

    def run(self, cmd, timeout=None):
        if "notifyutil" in cmd:
            state = self.states[min(self.probes, len(self.states) - 1)]
            self.probes += 1
            return 0, f"lockstate {state}\n", ""
        return super().run(cmd, timeout)


class FakeCapture:
    def __init__(self):
        self._flows = [{"host": "fixture.dokimos.test", "scheme": "https"}]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def flows(self):
        return self._flows


class FakeMitm:
    def capture(self, label):
        return FakeCapture()


def _button_row(label="Login", x=300.0, y=1080.0, w=600.0, h=132.0, hidden=False):
    """A raw element-bridge row (the shape ELEMENTS_JS reports). Heights are
    GUEST PIXELS — the bridge emits UIKit points x UIScreen.scale (=3), so a
    44pt button reports h=132."""
    return {
        "label": label,
        "cls": "Button",
        "frame": {"x": x, "y": y, "w": w, "h": h},
        "depth": 4,
        "hidden": hidden,
    }


class FakeElementsSession:
    """One attached process serving one element read.

    `status_fn` scripts the SENSE_JS status export (the render channels);
    by default the app answers RENDERED (layout+commit fired). `read_error`
    breaks only the ELEMENTS walk — a rendered app can suffer bridge flakes
    (the corroborator degrades; the mechanism channels do not)."""

    def __init__(
        self,
        rows,
        read_error,
        status_fn=None,
        *,
        controls=None,
        delegate_actions=None,
        invocations=None,
    ):
        self._rows = rows
        self._read_error = read_error
        self._layout_count = [0]
        self._controls = controls or []
        self._delegate_actions = delegate_actions or []
        self._invocations = invocations if invocations is not None else []

        def _reactive():
            # default: a live app — layout passes accumulate (the reactivity
            # check needs movement after taps; a constant would read dead)
            self._layout_count[0] += 2
            return {"layoutHits": self._layout_count[0], "commitCycles": 1, "handshake": []}

        self._status_fn = status_fn or _reactive

    def rpc(self, js_source):
        return self

    def call(self, name, *args):
        if name == "allwindows":
            return {"windows": []}
        if name == "status":
            return self._status_fn()
        if name == "ax":
            return {"rows": 4}
        if name == "events":
            return []
        if name == "controls":
            return {"window": "UIWindow", "controls": self._controls}
        if name == "appDelegateActions":
            return {"actions": self._delegate_actions}
        if name == "appDelegate":
            return {"found": True, "ptr": "0xappdelegate", "cls": "AppDelegate"}
        if name == "findObject":
            return {"found": True, "ptr": "0xfound", "cls": args[0], "count": 1}
        if name in ("sendAction", "callSelector", "invokeAction"):
            self._invocations.append((name, *args))
            return {"ok": True}
        assert name == "elements"
        if self._read_error:
            from dokimos.env.frida import FridaError

            raise FridaError("element read failed", diagnosis="fake transport down")
        return {"window": "UIWindow", "elements": self._rows}

    def close(self):
        pass


class FakeElementHost:
    """FridaHost-shaped fake for run_drive's `frida` seam: frontmost() plus
    attach() → one-shot element-read session. `read_error=True` fails every
    ELEMENTS walk (the distrust trigger — the sensing status/ax exports stay
    healthy, a rendered app can suffer bridge flakes); `frontmost_seq`
    scripts the foreground gate's reads; `status_fn` scripts the render
    channels."""

    def __init__(
        self,
        rows=None,
        bundle="com.dokimos.fixture",
        read_error=False,
        frontmost_seq=None,
        status_fn=None,
        controls=None,
        delegate_actions=None,
    ):
        self._rows = [_button_row()] if rows is None else rows
        self._bundle = bundle
        self._read_error = read_error
        self._frontmost_seq = frontmost_seq
        self._frontmost_reads = 0
        self._status_fn = status_fn
        self._controls = controls or []
        self._delegate_actions = delegate_actions or []
        self.invocations: list[tuple] = []

    def frontmost(self):
        if self._frontmost_seq is None:
            if self._bundle is None:
                return None
            return SimpleNamespace(identifier=self._bundle, name="Fixture")
        value = self._frontmost_seq[min(self._frontmost_reads, len(self._frontmost_seq) - 1)]
        self._frontmost_reads += 1
        return None if value is None else SimpleNamespace(identifier=value, name="Fixture")

    def attach(self, name):
        return FakeElementsSession(
            self._rows,
            self._read_error,
            self._status_fn,
            controls=self._controls,
            delegate_actions=self._delegate_actions,
            invocations=self.invocations,
        )


def _run(
    tmp_path,
    sock,
    steps=DEFAULT_DRIVE_PLAN,
    frida=None,
    ssh=None,
    guest_state_mode="poll",
    sense_state=None,
):
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    if frida is None:
        frida = FakeElementHost()  # the button host unless a test overrides
    result = run_drive(
        ssh if ssh is not None else FakeSsh(),
        sock,
        FakeMitm(),
        "com.dokimos.fixture",
        steps,
        run,
        process_marker="VulnFixture",
        poll_interval=0.0,
        frida=frida,
        guest_state_mode=guest_state_mode,
        sense_state=sense_state,
    )
    return result, run


def test_drive_taps_button_and_records_flow(tmp_path):
    sock = FakeSock([_button_frame()])
    result, _ = _run(tmp_path, sock)
    # The element-guided tap lands on the labelled button's exact frame
    # center (300+600/2, 1080+132/2) — GUEST PIXELS (the bridge's contract:
    # UIKit points x UIScreen.scale; a stronger pin than the old pixel
    # range over the button's bounding box).
    assert sock.taps == [(600.0, 1146.0)]
    assert any(f["host"] == "fixture.dokimos.test" for f in result.flows)


def test_button_like_band_is_guest_pixels():
    from dokimos.env.elements import Element
    from dokimos.pipeline.drive import _button_like

    def px(label, h):
        return Element(
            label=label, cls="Button", frame=(300.0, 1080.0, 600.0, h), depth=4, hidden=False
        )

    button_44pt = px("Login", 132.0)
    text_row = px("Header", 48.0)
    assert _button_like([text_row, button_44pt]) is button_44pt
    assert _button_like([text_row]) is None
    assert _button_like([button_44pt]) is button_44pt


def test_ambiguous_band_aborts_with_preserved_frames(tmp_path, monkeypatch):
    import dokimos.pipeline.drive as drive_mod

    monkeypatch.setattr(drive_mod, "_AMBIGUOUS_MIN_SECS", 0.0)
    sock = FakeSock([_sliver()] * 8)  # evidence content for the preserved frames
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(AmbiguousParse) as exc:
        run_drive(
            FakeSsh(),
            sock,
            FakeMitm(),
            "com.dokimos.fixture",
            DEFAULT_DRIVE_PLAN,
            run,
            process_marker="VulnFixture",
            poll_interval=0.0,
            frida=FakeElementHost(read_error=True),
        )
    assert "inspect the vm window" in exc.value.diagnosis.lower()
    frames = list((run.root / "evidence" / "screenshots").glob("drive-frame-*.png"))
    assert frames, "preserve ambiguous frames for inspection"


def test_encoder_never_settling_aborts_plain(tmp_path):
    sock = FakeSock([None])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(DriveAborted) as exc:
        run_drive(
            FakeSsh(),
            sock,
            FakeMitm(),
            "com.dokimos.fixture",
            (DriveStep("tap-prominent", secs=0.2),),
            run,
            process_marker="VulnFixture",
            poll_interval=0.0,
            frida=FakeElementHost(read_error=True),
        )
    assert not isinstance(exc.value, AmbiguousParse)


def test_config_overrides_drive_steps(tmp_path):
    (tmp_path / "dokimos.toml").write_text(
        "[drive]\n"
        '[[drive.steps]]\naction = "wait"\nsecs = 2\n'
        '[[drive.steps]]\naction = "screenshot"\n'
    )
    from dokimos.config import load_config

    cfg = load_config(tmp_path / "dokimos.toml")
    assert cfg.drive_steps == (DriveStep("wait", secs=2.0), DriveStep("screenshot"))
    assert load_drive_steps(cfg)[0].action == "wait"
    assert load_drive_steps(DokimosConfig()) == DEFAULT_DRIVE_PLAN


def test_aborted_drive_flows_ride_the_exception(tmp_path, monkeypatch):
    """A drive abort must not lose the capture window's flows — run_drive
    stop-collects them and attaches them to the exception before re-raising,
    so the orchestrator's degradation path still has evidence. (Wall-time
    gate zeroed: the sustained-ambiguity TIMING is pinned by
    test_ambiguous_abort_requires_sustained_window.)"""
    import dokimos.pipeline.drive as drive_mod

    monkeypatch.setattr(drive_mod, "_AMBIGUOUS_MIN_SECS", 0.0)

    class LateStopCapture:
        """Real-handle semantics: flows exist only once the window stops."""

        def __init__(self):
            self.stopped = False

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.stopped = True
            return False

        def flows(self):
            if not self.stopped:
                return []
            return [{"host": "mid-window.dokimos.test", "scheme": "https"}]

    class MidWindowMitm:
        def capture(self, label):
            return LateStopCapture()

    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(AmbiguousParse) as exc:
        run_drive(
            FakeSsh(),
            FakeSock([_sliver()] * 12),
            MidWindowMitm(),
            "com.dokimos.fixture",
            DEFAULT_DRIVE_PLAN,
            run,
            process_marker="VulnFixture",
            poll_interval=0.0,
            frida=FakeElementHost(read_error=True),
        )
    assert any(f["host"] == "mid-window.dokimos.test" for f in exc.value.flows), (
        "the aborted window's partial flows must ride the exception"
    )


def test_ensure_unlocked_presses_until_awake(tmp_path, monkeypatch):
    import dokimos.pipeline.drive as drive_mod
    from dokimos.pipeline.drive import ensure_unlocked

    sleeps: list[float] = []
    monkeypatch.setattr(drive_mod.time, "sleep", lambda s: sleeps.append(s))
    sock = FakeSock([_blank()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    path = ensure_unlocked(sock, run, ssh=ProbeSsh([1, 1, 0]), settle=1.5)
    assert sock.keys.count("home") == 2, "each locked read is woken with a HOME press"
    assert sleeps and sleeps[0] == 1.5, "the settle is slept between press and swipe"
    assert len(sock.swipes) == 1, "the awake read gets the unlock swipe (HOME cannot unlock)"
    assert path.name == "post-unlock.png" and path.is_file()
    assert not (path.parent / "post-unlock.note.txt").exists(), (
        "no failure note when the probe proved awake"
    )


def test_ensure_unlocked_bounded_when_the_screen_never_wakes(tmp_path, monkeypatch):
    """A screen whose lock probe never clears must not spin forever — bounded
    press BLOCKS (4 per convergence attempt, whole blocks only — the state
    machine is monotonic, so retrying the block only helps a transient sock),
    the failure RECORDED (never an abort), and the drive proceeds: the
    process-verified launch is the backstop."""
    from dokimos.pipeline.drive import ensure_unlocked

    monkeypatch.setattr(drive, "_UNLOCK_BUDGET", 0.0)
    sock = FakeSock([_blank()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    path = ensure_unlocked(sock, run, ssh=ProbeSsh([1]), settle=0.0)
    assert sock.keys and set(sock.keys) == {"home"}
    assert len(sock.keys) % 4 == 0, "presses come in whole convergence blocks"
    assert path.name == "post-unlock.png" and path.is_file()
    note = path.parent / "post-unlock.note.txt"
    assert note.exists() and "did not converge" in note.read_text(), (
        "convergence failure is recorded with its diagnosis"
    )


def test_converge_home_wakes_when_locked_then_swipes_when_awake(tmp_path):
    """A locked/blanked read (True) is woken with HOME; an awake read (False)
    may be the LOCK screen, which only a swipe dismisses (HOME would not)."""
    from dokimos.env.screen import converge_home

    sock = FakeSock([_blank()])
    states = iter([True, False])
    out = converge_home(sock, probe=lambda: next(states, False), settle=0.0)
    assert out["converged"] is True
    assert sock.keys.count("home") == 1, "the locked read is woken with a HOME press"
    assert len(sock.swipes) == 1, "the awake read is unlocked with a swipe"


def test_ensure_unlocked_writes_the_named_artifact(tmp_path):
    from dokimos.pipeline.drive import ensure_unlocked

    sock = FakeSock([_blank()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    path = ensure_unlocked(sock, run, settle=0.0, artifact="screenshots/pre-launch-unlock.png")
    assert path.name == "pre-launch-unlock.png" and path.is_file()


def test_ensure_unlocked_swipe_fallback_sized_from_panel(tmp_path):
    """When the input channel is dead (keys raise) convergence fails and the
    best-effort fallback swipes up, sized from the panel constant — no frame."""
    from dokimos.env.screen import PANEL_FALLBACK
    from dokimos.pipeline.drive import ensure_unlocked

    sock = KeyDeadSock([_blank()])  # key channel dead
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    path = ensure_unlocked(sock, run, settle=0.0)
    assert sock.keys == [], "the dead key never lands a HOME press"
    assert len(sock.swipes) == 2
    assert sock.swipes[0] == sock.swipes[1]
    x1, y1, x2, y2, ms = sock.swipes[0]
    assert (x1, y1) == (0.5 * PANEL_FALLBACK[0], 0.85 * PANEL_FALLBACK[1])  # swipe up, mid-screen
    assert (x2, y2) == (0.5 * PANEL_FALLBACK[0], 0.15 * PANEL_FALLBACK[1])
    assert ms == 150
    assert path.name == "post-unlock.png" and path.is_file()


def test_ensure_unlocked_fallback_survives_dead_encoder(tmp_path):
    from dokimos.env.screen import PANEL_FALLBACK
    from dokimos.pipeline.drive import ensure_unlocked

    sock = KeyDeadSock([None])  # encoder not settled: no readable frame
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    path = ensure_unlocked(sock, run, settle=0.0)
    assert len(sock.swipes) == 2, "swipes still sent — any input wakes the screen"
    x1, y1, _, _, _ = sock.swipes[0]
    assert (x1, y1) == (0.5 * PANEL_FALLBACK[0], 0.85 * PANEL_FALLBACK[1])
    assert path.name == "post-unlock.ERROR.txt" and path.is_file()


def test_run_drive_unlocks_before_launching(tmp_path):
    order: list[str] = []

    class OrderedSock(FakeSock):
        def key(self, name):
            order.append(f"key:{name}")
            return super().key(name)

        def screenshot(self, path=None):
            order.append("screenshot")
            return super().screenshot(path=path)

        def swipe(self, x1, y1, x2, y2, ms=300):
            order.append("swipe")
            return super().swipe(x1, y1, x2, y2, ms)

    class OrderedSsh(FakeSsh):
        def run(self, cmd, timeout=None):
            order.append(f"run:{cmd}")
            return super().run(cmd, timeout)

    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        OrderedSsh(),
        OrderedSock([_button_frame()]),
        FakeMitm(),
        "com.dokimos.fixture",
        DEFAULT_DRIVE_PLAN,
        run,
        process_marker="VulnFixture",
        poll_interval=0.0,
        frida=FakeElementHost(),
    )
    first_launch = next(i for i, entry in enumerate(order) if "uiopen" in entry)
    before_launch = order[:first_launch]
    assert before_launch.count("swipe") >= 1, "the unlock swipe precedes launch"
    assert before_launch.count("screenshot") >= 2, (
        "the post-unlock and pre-launch evidence shots precede launch"
    )
    assert order.index("swipe") < first_launch
    assert run.artifact("screenshots/pre-launch-unlock.png").is_file(), (
        "the pre-launch re-unlock is recorded separately"
    )


def test_launch_uses_bundleid_flag_never_bare_positional(tmp_path):
    cmds: list[str] = []

    class RecordingSsh(FakeSsh):
        def run(self, cmd, timeout=None):
            cmds.append(cmd)
            return super().run(cmd, timeout)

    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        RecordingSsh(),
        FakeSock([_button_frame()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("screenshot"),),
        run,
        process_marker="VulnFixture",
        poll_interval=0.0,
    )
    launches = [c for c in cmds if "uiopen" in c]
    assert launches, "a drive must issue exactly one uiopen launch command"
    launch = launches[0]
    assert "--bundleid" in launch, "bare positional uiopen is a silent no-op — never allow it"
    assert "uiopen 'com.dokimos.fixture'" not in launch, (
        "the runs-1-6 bare positional form must never come back"
    )
    assert launch.index("--bundleid") < launch.index("com.dokimos.fixture"), (
        "the bundle id is the --bundleid value, not a positional"
    )
    assert launch.startswith("PATH=/var/jb"), "the /var/jb guest PATH prefix is kept"


def test_ambiguous_abort_requires_sustained_window(tmp_path, monkeypatch):
    import dokimos.pipeline.drive as drive_mod
    from dokimos.evidence.store import RunStore
    from dokimos.pipeline.drive import DriveAborted, DriveStep, run_drive

    monkeypatch.setattr(drive_mod, "_AMBIGUOUS_MIN_SECS", 999.0)
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(DriveAborted) as exc:  # deadline, NOT AmbiguousParse
        run_drive(
            FakeSsh(),
            FakeSock([_sliver()] * 99),
            FakeMitm(),
            "com.dokimos.fixture",
            (DriveStep("tap-prominent", secs=0.6),),
            run,
            process_marker="VulnFixture",
            poll_interval=0.0,
            # h=48px = a ~16pt text row: inside the OLD points band, OUTSIDE
            # the pixel band — the poll must keep waiting (and hit the deadline).
            frida=FakeElementHost(rows=[_button_row(label="Header", h=48.0)]),
        )
    assert not isinstance(exc.value, drive_mod.AmbiguousParse)
    assert exc.value.app_verified is True  # the process-marker launch was verified first


def test_tap_prominent_relaunches_once_mid_poll(tmp_path):
    from dokimos.evidence.store import RunStore
    from dokimos.pipeline.drive import DriveAborted, DriveStep, run_drive

    launches = []

    class CountingSsh(FakeSsh):
        def run(self, cmd, timeout=None):
            if "--bundleid" in cmd:
                launches.append(cmd)
            return super().run(cmd, timeout=timeout)

    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(DriveAborted) as exc:
        run_drive(
            CountingSsh(),
            FakeSock([_blank()] * 99),
            FakeMitm(),
            "com.dokimos.fixture",
            (DriveStep("tap-prominent", secs=1.0),),
            run,
            process_marker="VulnFixture",
            poll_interval=0.0,
            relaunch_after=0.2,
            frida=FakeElementHost(rows=[_button_row(label="Header", h=48.0)]),
        )
    assert len(launches) == 2  # verified attempt 1 + exactly one mid-poll retry
    assert exc.value.app_verified is True
    assert (run.root / "evidence" / "screenshots" / "drive-relaunch.txt").is_file()


@pytest.mark.parametrize(
    "registered_id", [None, "com.dokimos.fixture", "com.dokimos.fixture.preview"]
)
def test_launch_checks_exact_registration_before_reinstall(tmp_path, registered_id):
    from dokimos.evidence.store import RunStore
    from dokimos.pipeline.drive import run_drive

    class EvictingSsh(FakeSsh):
        def __init__(self):
            super().__init__()
            self.put: list[str] = []
            self.ran: list[str] = []

        def run(self, cmd, timeout=None):
            self.ran.append(cmd)
            if "grep -c" in cmd:
                return 0, "1\n" if registered_id else "0\n", ""
            if "uicache -l" in cmd:
                listing = f"{registered_id} : /fixture/VulnFixture.app\n" if registered_id else ""
                return 0, listing, ""
            return super().run(cmd, timeout=timeout)

        def put_file(self, local, remote):
            self.put.append(remote)

    ipa = tmp_path / "app.ipa"
    ipa.write_bytes(b"PK")
    ssh = EvictingSsh()
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        ssh,
        FakeSock([_blank()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("wait", secs=0.1), DriveStep("screenshot")),
        run,
        process_marker="VulnFixture",
        poll_interval=0.0,
        ipa_path=ipa,
    )
    needs_reinstall = registered_id != "com.dokimos.fixture"
    assert any("trollstorehelper install" in c for c in ssh.ran) is needs_reinstall
    assert ssh.put == (["/tmp/dokimos-drive-reinstall.ipa"] if needs_reinstall else [])
    note = run.root / "evidence" / "screenshots" / "drive-reinstall.txt"
    assert note.is_file() is needs_reinstall


class ProcessSsh(FakeSsh):
    """uiopen succeeds; ps ax shows the app only after the Nth launch."""

    def __init__(self, spawn_after_launchs: int = 1):
        self.launches = 0
        self.spawn_after_launchs = spawn_after_launchs
        self.ps_calls = 0

    def run(self, cmd, timeout=None):
        if "uiopen --bundleid" in cmd:
            self.launches += 1
            return 0, "", ""
        if "ps ax" in cmd:
            self.ps_calls += 1
            if self.launches >= self.spawn_after_launchs:
                return 0, "  885 ?? Rs 0:01.24 /…/VulnFixture.app/VulnFixture\n", ""
            return 0, "", ""
        return super().run(cmd, timeout=timeout)


def test_launch_verified_retries_until_process_alive(tmp_path):
    ssh = ProcessSsh(spawn_after_launchs=2)
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        ssh,
        FakeSock([_button_frame()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("screenshot"),),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
    )
    assert ssh.launches == 2, "the dropped first launch is retried"
    note = run.root / "evidence" / "screenshots" / "drive-launch.txt"
    log = note.read_text()
    assert "attempt 1: uiopen rc=0 but no process" in log
    assert "attempt 2: process alive" in log


def test_launch_verified_aborts_honestly_after_max_attempts(tmp_path):
    ssh = ProcessSsh(spawn_after_launchs=999)
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(DriveAborted) as exc:
        run_drive(
            ssh,
            FakeSock([_blank()]),
            FakeMitm(),
            "com.dokimos.fixture",
            (DriveStep("screenshot"),),
            run,
            poll_interval=0.0,
            process_marker="VulnFixture",
        )
    assert "never appeared" in str(exc.value)
    assert "process table" in exc.value.diagnosis
    assert ssh.launches == 4, "bounded retries, not an infinite loop"
    log = (run.root / "evidence" / "screenshots" / "drive-launch.txt").read_text()
    assert log.count("no process") == 4


def test_launch_verified_nudges_display_between_attempts(tmp_path):
    sock = FakeSock([_blank()])
    ssh = ProcessSsh(spawn_after_launchs=999)
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(DriveAborted):
        run_drive(
            ssh,
            sock,
            FakeMitm(),
            "com.dokimos.fixture",
            (DriveStep("screenshot"),),
            run,
            poll_interval=0.0,
            process_marker="VulnFixture",
        )
    # The inter-attempt nudge is now a wake+UNLOCK (not a blind HOME nudge):
    # its swipe fired and its evidence landed.
    assert sock.swipes, "the inter-attempt nudge unlocked the screen"
    assert (run.root / "evidence" / "screenshots" / "launch-nudge-unlock.png").is_file()


class KillCountingSsh(FakeSsh):
    """Counts kill -9 commands; ps answers a live app line; spindump fails
    (the dump's best-effort path)."""

    def __init__(self):
        self.kills = 0
        self.uiopens = 0

    def run(self, cmd, timeout=None):
        if "kill -9" in cmd:
            self.kills += 1
            return 0, "", ""
        if "uiopen" in cmd:
            self.uiopens += 1
            return 0, "", ""
        if "ps ax" in cmd:
            return 0, "  885 ?? Rs 0:00.07 /…/VulnFixture.app/VulnFixture\n", ""
        if "spindump" in cmd:
            return 1, "", "spindump unavailable"
        return 0, "", ""


def _static_status():
    return {"layoutHits": 0, "commitCycles": 0, "handshake": []}


def test_reactive_app_completes_steps_without_killing(tmp_path):
    ssh = KillCountingSsh()
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    result = run_drive(
        ssh,
        FakeSock([_button_frame()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("tap-prominent"), DriveStep("wait", secs=0.0), DriveStep("screenshot")),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=FakeElementHost(),  # default reactive status
    )
    assert result.flows, "the driven capture window completed"
    assert ssh.kills == 0, "a rendered app must never be killed"
    log = (run.root / "evidence" / "screenshots" / "drive-launch.txt").read_text()
    assert "killing" not in log


def test_unresponsive_tap_aborts_with_full_dump(tmp_path):
    ssh = KillCountingSsh()
    sock = FakeSock([_button_frame()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(DriveAborted) as exc:
        run_drive(
            ssh,
            sock,
            FakeMitm(),
            "com.dokimos.fixture",
            (DriveStep("tap-prominent"),),
            run,
            poll_interval=0.0,
            process_marker="VulnFixture",
            sudo_password="alpine",
            frida=ChannelTrueHost(sock),
        )
    assert "no render response" in str(exc.value)
    assert ssh.kills == 0, "no kill machinery exists anymore"
    for rel in (
        "sensing/reactivity-timeout.json",
        "sensing/sb-events.txt",
        "sensing/handshake.txt",
        "sensing/ps.txt",
        "sensing/elements.txt",
        "sensing/spindump.txt",
    ):
        assert (run.root / "evidence" / rel).is_file(), rel
    assert (run.root / "evidence" / "screenshots" / "drive-reactivity-timeout.png").is_file()


def test_reactivity_check_skipped_without_frida(tmp_path):
    """No frida handle: the reactivity check is SKIPPED with a recorded
    note — never pretended."""
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        FakeSsh(),
        FakeSock([_blank()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("screenshot"),),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
    )
    note = run.root / "evidence" / "screenshots" / "drive-reactivity.txt"
    assert note.is_file() and "SKIPPED" in note.read_text()


def test_launch_time_alert_cleared_even_without_input_steps(tmp_path):

    class AlertAfterStartupHost(FakeElementHost):
        def __init__(self, sock):
            super().__init__()
            self._sock = sock
            self.reads = 0

        def attach(self, name):
            host = self
            session = FakeElementsSession(self._rows, self._read_error)

            def call(export, *args):
                if export == "allwindows":
                    host.reads += 1
                    if host.reads == 1 or host._sock.taps:
                        return {"windows": []}
                    return {
                        "windows": [
                            {
                                "window": "SBAlertItemWindow",
                                "elements": [
                                    {
                                        "label": "Finish Setting Up iPhone",
                                        "cls": "UITextView",
                                        "frame": {"x": 40, "y": 500, "w": 600, "h": 60},
                                        "depth": 3,
                                        "hidden": False,
                                    },
                                    {
                                        "label": "Not Now",
                                        "cls": "_UIAlertControllerActionView",
                                        "frame": {"x": 60, "y": 900, "w": 250, "h": 120},
                                        "depth": 4,
                                        "hidden": False,
                                    },
                                ],
                            }
                        ]
                    }
                return FakeElementsSession.call(session, export, *args)

            session.call = call
            return session

    sock = FakeSock([_button_frame()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        FakeSsh(),
        sock,
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("screenshot"), DriveStep("wait", secs=0.0), DriveStep("screenshot")),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=AlertAfterStartupHost(sock),
    )
    note = run.root / "evidence" / "screenshots" / "drive-alert.txt"
    assert note.exists(), "the pre-launch clear records the dismissal"
    assert "PRESENTED" in note.read_text(), "it was a real dismissal, not a clean check"


def test_launch_falls_back_to_frida_spawn_when_uiopen_is_dead(tmp_path):
    """The rollback golden: uiopen
    exits 0 but no process ever spawns. With a frida handle in the run, the
    verified launch exhausts its uiopen retries and falls back to frida
    spawn+resume — the drive proceeds instead of aborting, and the route
    swap lands in the launch evidence log."""

    class SpawnHost(FakeElementHost):
        def __init__(self):
            super().__init__()
            self.spawned: list[list[str]] = []
            self.resumed: list[int] = []

        def spawn(self, programs):
            self.spawned.append(list(programs))
            return 4242

        def resume(self, pid):
            self.resumed.append(pid)

    host = SpawnHost()

    class SpawnedProcessSsh(ProcessSsh):
        """The frida-spawned process IS in the guest process table (the
        render gate's ps read must see it once the spawn landed)."""

        def run(self, cmd, timeout=None):
            if "ps ax" in cmd and host.spawned:
                return 0, "  4242 ?? Rs 0:01.24 /…/VulnFixture.app/VulnFixture\n", ""
            return super().run(cmd, timeout=timeout)

    ssh = SpawnedProcessSsh(spawn_after_launchs=999)
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    result = run_drive(
        ssh,
        FakeSock([_button_frame()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("screenshot"),),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=host,
    )
    assert ssh.launches == 4, "the uiopen retry loop runs to exhaustion first"
    assert host.spawned == [["com.dokimos.fixture"]]
    assert host.resumed == [4242]
    log = (run.root / "evidence" / "screenshots" / "drive-launch.txt").read_text()
    assert "frida spawn" in log, "the route swap is recorded as launch evidence"
    assert result.screenshots, "the drive proceeded past the fallback launch"


def test_fractional_tap_waits_for_foreground_signature(tmp_path):
    app_frame = _button_frame()  # real PNG so the screenshot step yields dims

    class SequencedSock(FakeSock):
        """The gate consumes evidence frames while frontmost still mismatches,
        then the real PNG sizes the fractional tap."""

        def __init__(self):
            super().__init__([b"H" * 150, b"H" * 150, b"A" * 50, b"A" * 50, app_frame])
            self.tap_after_frames: list[int] = []

        def tap(self, x, y):
            self.tap_after_frames.append(self.i)
            return super().tap(x, y)

    sock = SequencedSock()
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        ProcessSsh(spawn_after_launchs=1),
        sock,
        FakeMitm(),
        "com.dokimos.fixture",
        (
            DriveStep("screenshot"),
            DriveStep("tap", x=0.5, y=0.5),
            DriveStep("screenshot"),
        ),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=FakeElementHost(
            frontmost_seq=[
                "com.apple.springboard",
                "com.apple.springboard",
                "com.dokimos.fixture",
                "com.dokimos.fixture",
            ]
        ),
    )
    assert sock.taps == [(645, 1398)], "coords resolved from the panel constant"
    # The tap consumed the two mismatching reads (and their evidence frames)
    # BEFORE firing.
    assert all(n >= 4 for n in sock.tap_after_frames)


def test_fractional_tap_aborts_when_foreground_never_confirmed(tmp_path, monkeypatch):
    """The frontmost app never matches: abort honestly with the last
    screenshot preserved — never tap blind on an unconfirmed screen."""
    import dokimos.pipeline.drive as drive_mod

    monkeypatch.setattr(drive_mod, "_FOREGROUND_TIMEOUT", 0.1)
    sock = FakeSock([b"H" * 150])  # always springboard/home
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(DriveAborted) as exc:
        run_drive(
            ProcessSsh(spawn_after_launchs=1),
            sock,
            FakeMitm(),
            "com.dokimos.fixture",
            (DriveStep("screenshot"), DriveStep("tap", x=0.5, y=0.5)),
            run,
            poll_interval=0.01,
            process_marker="VulnFixture",
            frida=FakeElementHost(bundle="com.apple.springboard"),
        )
    assert "never showed it" in str(exc.value)
    assert sock.taps == [], "no tap is sent on an unconfirmed screen"
    saved = run.root / "evidence" / "screenshots" / "drive-foreground-timeout.png"
    assert saved.is_file() and saved.read_bytes() == b"H" * 150


def test_tap_prominent_plan_skips_the_foreground_gate(tmp_path, monkeypatch):
    """The element-guided plan owns its own screen-waiting (its reads only
    resolve once the app fronts anyway); the frontmost gate must not sit in
    front of it."""
    import dokimos.pipeline.drive as drive_mod

    calls: list[str] = []
    real = drive_mod._await_foreground
    monkeypatch.setattr(
        drive_mod, "_await_foreground", lambda *a, **k: calls.append("gate") or real(*a, **k)
    )
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        ProcessSsh(spawn_after_launchs=1),
        FakeSock([_button_frame()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("tap-prominent", secs=1.0),),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=FakeElementHost(),
    )
    assert calls == [], "no foreground gate on the element-guided plan"


def test_tap_element_waits_for_the_foreground_gate(tmp_path, monkeypatch):
    """Regression: a `tap-element` plan (no fractional `tap`) must still wait
    for the app to be foregrounded before the first tap. On a fresh clone the
    launch frida-spawns the app (uiopen is dropped while the device is locked);
    without the gate the first label tap lands on the lock/home screen and the
    reactivity check aborts the drive."""
    import dokimos.pipeline.drive as drive_mod

    monkeypatch.setattr(drive_mod, "_FOREGROUND_TIMEOUT", 0.1)
    sock = FakeSock([_button_frame()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(DriveAborted) as exc:
        run_drive(
            FakeSsh(),
            sock,
            FakeMitm(),
            "com.dokimos.fixture",
            (DriveStep("tap-element", selector="Login"),),
            run,
            poll_interval=0.01,
            process_marker="VulnFixture",
            frida=FakeElementHost(frontmost_seq=["com.apple.springboard"]),
        )
    assert "never showed it" in str(exc.value)
    assert sock.taps == [], "no tap is sent on an unconfirmed screen"


def test_tap_element_taps_once_the_app_is_foreground(tmp_path):
    sock = FakeSock([_button_frame()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        FakeSsh(),
        sock,
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("tap-element", selector="Login"),),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=FakeElementHost(
            frontmost_seq=[
                "com.apple.springboard",
                "com.apple.springboard",
                "com.dokimos.fixture",
                "com.dokimos.fixture",
            ]
        ),
    )
    assert sock.taps == [(600.0, 1146.0)], "the label tap fires once the app fronts"


def test_launch_path_execs_carry_timeouts(tmp_path):
    seen: list[tuple[str, float | None]] = []

    class TimingSsh(ProcessSsh):
        def run(self, cmd, timeout=None):
            seen.append((cmd, timeout))
            return super().run(cmd, timeout)

    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        TimingSsh(),
        FakeSock([_button_frame()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("screenshot"),),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
    )
    for cmd, timeout in seen:
        if "uiopen" in cmd or "ps ax" in cmd or "uicache -l" in cmd:
            assert timeout is not None and timeout > 0, f"unbounded exec: {cmd}"


def _nag_rows():
    return [
        {
            "label": "Finish Setting Up iPhone",
            "cls": "_UIAlertControllerTitleView",
            "frame": {"x": 195, "y": 1344, "w": 900, "h": 60},
            "hidden": False,
        },
        {
            "label": "Not Now",
            "cls": "_UIAlertControllerActionView",
            "frame": {"x": 213, "y": 1502, "w": 420, "h": 144},
            "hidden": False,
        },
        {
            "label": "OK",
            "cls": "_UIAlertControllerActionView",
            "frame": {"x": 657, "y": 1502, "w": 420, "h": 144},
            "hidden": False,
        },
    ]


class LateNagSession(FakeElementsSession):
    """allwindows scripted per read: clean at the startup check, the nag
    materializes afterwards (tonight's race — before the first input step),
    clear again once 'Not Now' is tapped (sticky-clean from read 4)."""

    def __init__(self, rows, script):
        super().__init__(rows, False)
        self._script = script
        self._reads = 0

    def call(self, name, *args):
        if name == "allwindows":
            windows = self._script[min(self._reads, len(self._script) - 1)]
            self._reads += 1
            return {"windows": windows}
        return super().call(name, *args)


def test_drive_rechecks_setup_nag_before_input_steps(tmp_path):
    clean = []
    nag = [{"window": "SBAlertItemWindow", "elements": _nag_rows()}]
    session = LateNagSession([_button_row()], [clean, nag, nag, clean])
    host = FakeElementHost()
    host.attach = lambda name: session
    sock = FakeSock([_button_frame()])
    steps = (
        DriveStep(action="screenshot"),
        DriveStep(action="tap", x=0.4984, y=0.5547),
        DriveStep(action="wait", secs=0.0),
        DriveStep(action="screenshot"),
    )
    _, run = _run(tmp_path, sock, steps=steps, frida=host)
    # 'Not Now' frame center (213+420/2, 1502+144/2) tapped BEFORE the plan tap
    assert sock.taps[0] == (423.0, 1574.0)
    assert len(sock.taps) == 2  # the dismissal + the plan tap — nothing else
    assert run.artifact("screenshots/drive-alert.txt").exists()


def test_input_steps_converge_screen_state_first(tmp_path):
    sock = FakeSock([_blank()])
    result, _ = _run(
        tmp_path,
        sock,
        steps=(DriveStep(action="screenshot"), DriveStep(action="tap", x=0.5, y=0.5)),
        ssh=ProbeSsh([0]),  # the lock probe reports awake (unlocked)
        frida=FakeElementHost(
            # reads: streak(2x fixture) → baseline(fixture) → guard-check
            # sees springboard (app not frontmost → converge) → later
            # reactivity reads see the app again
            frontmost_seq=[
                "com.dokimos.fixture",
                "com.dokimos.fixture",
                "com.dokimos.fixture",
                # render_sample consumes TWO reads (frontmost + the walk's attach)
                "com.dokimos.fixture",
                # the guard-check must see the app NOT frontmost
                "com.apple.springboard",
                "com.dokimos.fixture",
            ]
        ),
    )
    assert result.flows, "the drive completed"
    assert sock.keys.count("home") == 0, "an awake (unlocked) read converges by swipe, never HOME"
    assert sock.swipes, "the guard's converge (unlock swipe) ran"
    assert len(sock.taps) == 1, "exactly the plan tap"


def test_reactivity_dump_survives_spindump_hang(tmp_path, monkeypatch):
    monkeypatch.setattr(drive, "_REACTIVITY_WINDOW", 0.3)

    class SpindumpHangSsh(KillCountingSsh):
        def run(self, cmd, timeout=None):
            if "spindump" in cmd:
                raise TimeoutError("guest command did not finish within 90s")
            return super().run(cmd, timeout)

    ssh = SpindumpHangSsh()
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(DriveAborted) as exc:
        sock = FakeSock([_blank()])
        run_drive(
            ssh,
            sock,
            FakeMitm(),
            "com.dokimos.fixture",
            (DriveStep("screenshot"), DriveStep("tap", x=0.5, y=0.5)),
            run,
            poll_interval=0.0,
            process_marker="VulnFixture",
            sudo_password="alpine",
            frida=ChannelTrueHost(sock),
        )
    assert "no render response" in str(exc.value)
    sd = run.root / "evidence" / "sensing" / "spindump.txt"
    assert sd.is_file() and "spindump failed" in sd.read_text()


def test_guard_never_backgrounds_a_foregrounded_app(tmp_path):
    order: list[str] = []

    class OrderedSock(FakeSock):
        def swipe(self, x1, y1, x2, y2, ms=300):
            order.append("swipe")
            return super().swipe(x1, y1, x2, y2, ms)

        def key(self, name):
            order.append(f"key:{name}")
            return super().key(name)

        def tap(self, x, y):
            order.append("tap")
            return super().tap(x, y)

    class OrderedSsh(ProbeSsh):
        def __init__(self):
            super().__init__([0])  # awake/unlocked: converge by swipe, never HOME

        def run(self, cmd, timeout=None):
            order.append("uiopen" if "uiopen" in cmd else "run")
            return super().run(cmd, timeout)

    sock = OrderedSock([_blank()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        OrderedSsh(),
        sock,
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("screenshot"), DriveStep("tap", x=0.5, y=0.5)),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=FakeElementHost(),  # frontmost == com.dokimos.fixture
    )
    # Startup / pre-launch unlock may converge (no app yet). After the launch the
    # app is foreground, so NEITHER a HOME press NOR a converge swipe may run —
    # either would background it right before the tap (the old bug).
    assert sock.taps, "the plan tap fired"
    launch = next(i for i, entry in enumerate(order) if entry == "uiopen")
    assert "swipe" not in order[launch:], "no converge swipe after a foregrounded launch"
    assert "key:home" not in order, "no HOME press (it would background the app)"


def test_sensing_transport_death_degrades_the_drive_not_the_run(tmp_path):
    """A frida/sensing session that dies mid-drive must degrade the drive (the
    orchestrator keeps the pre-abort evidence) — never abort the whole run."""
    from dokimos.env.frida import FridaError

    class DeadFrontmostHost(FakeElementHost):
        def frontmost(self):
            raise FridaError("session is gone", diagnosis="the frida session dropped")

    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(DriveAborted) as exc:
        run_drive(
            FakeSsh(),
            FakeSock([_button_frame()]),
            FakeMitm(),
            "com.dokimos.fixture",
            DEFAULT_DRIVE_PLAN,
            run,
            process_marker="VulnFixture",
            poll_interval=0.0,
            frida=DeadFrontmostHost(),
        )
    assert "sensing layer transport failed" in str(exc.value)
    assert getattr(exc.value, "app_verified", False) is True, "the launch preceded the loss"


class ChannelTrueHost(FakeElementHost):
    """Static render channels (a silent app) but a HEALTHY input channel:
    frontmost leaves the app right after any new home press, then returns
    (one SpringBoard read per press)."""

    def __init__(self, sock):
        super().__init__(status_fn=_static_status)
        self._sock = sock
        self._last_homes = 0

    def frontmost(self):
        homes = self._sock.keys.count("home")
        if homes > self._last_homes:
            self._last_homes = homes
            return SimpleNamespace(identifier="com.apple.springboard", name="SB")
        return SimpleNamespace(identifier="com.dokimos.fixture", name="Fixture")


def test_silent_tap_on_a_wedged_channel_raises_input_channel_dead(tmp_path):
    """Tap silence + a home press that leaves frontmost UNCHANGED = the sock
    input channel is wedged at boot — InputChannelDead for run.py's
    fresh-clone retry; the plan's remaining taps never fire."""
    ssh = KillCountingSsh()
    host = FakeElementHost(status_fn=_static_status)  # frontmost never moves
    sock = FakeSock([_button_frame()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(drive.InputChannelDead) as exc:
        run_drive(
            ssh,
            sock,
            FakeMitm(),
            "com.dokimos.fixture",
            (DriveStep("screenshot"), DriveStep("tap", x=0.5, y=0.5)),
            run,
            poll_interval=0.0,
            process_marker="VulnFixture",
            frida=host,
        )
    assert "fresh clone" in exc.value.diagnosis.lower()
    assert "home" in sock.keys, "the differential pressed home"
    from dokimos.env.screen import PANEL_FALLBACK

    assert sock.taps == [(0.5 * PANEL_FALLBACK[0], 0.5 * PANEL_FALLBACK[1])], (
        "only the plan tap fired, sized from the panel constant"
    )


def test_silent_tap_on_a_live_channel_keeps_the_app_side_abort(tmp_path):
    """Tap silence but the home press MOVES frontmost = the channel delivers;
    the app is the story — the ORIGINAL reactivity abort (not InputChannelDead)."""
    sock = FakeSock([_button_frame()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(DriveAborted) as exc:
        run_drive(
            KillCountingSsh(),
            sock,
            FakeMitm(),
            "com.dokimos.fixture",
            (DriveStep("screenshot"), DriveStep("tap", x=0.5, y=0.5)),
            run,
            poll_interval=0.0,
            process_marker="VulnFixture",
            sudo_password="alpine",
            frida=ChannelTrueHost(sock),
        )
    assert not isinstance(exc.value, drive.InputChannelDead)
    assert "no render response" in str(exc.value)


def test_reactivity_differential_refocuses_the_app_when_the_press_lands(tmp_path):
    """Tap silence but home MOVES frontmost = the channel is alive; our own
    diagnostic backgrounded the app, so it is re-focused before the abort
    propagates (the app-dependent checks still need the process)."""
    ssh = KillCountingSsh()
    sock = FakeSock([_button_frame()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(DriveAborted) as exc:
        run_drive(
            ssh,
            sock,
            FakeMitm(),
            "com.dokimos.fixture",
            (DriveStep("screenshot"), DriveStep("tap", x=0.5, y=0.5)),
            run,
            poll_interval=0.0,
            process_marker="VulnFixture",
            sudo_password="alpine",
            frida=ChannelTrueHost(sock),
        )
    assert not isinstance(exc.value, drive.InputChannelDead)
    # one uiopen for the initial launch, one for the re-focus
    assert ssh.uiopens == 2
    log = run.root / "evidence" / "screenshots" / "drive-launch.txt"
    assert "re-focused the app" in log.read_text()


def test_reactivity_differential_does_not_refocus_on_a_wedged_channel(tmp_path):
    """The home press left frontmost UNCHANGED: the app was never backgrounded,
    so the re-focus must not fire (only the initial launch uiopen)."""
    ssh = KillCountingSsh()
    sock = FakeSock([_button_frame()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(drive.InputChannelDead):
        run_drive(
            ssh,
            sock,
            FakeMitm(),
            "com.dokimos.fixture",
            (DriveStep("screenshot"), DriveStep("tap", x=0.5, y=0.5)),
            run,
            poll_interval=0.0,
            process_marker="VulnFixture",
            frida=FakeElementHost(status_fn=_static_status),
        )
    assert ssh.uiopens == 1
    log = run.root / "evidence" / "screenshots" / "drive-launch.txt"
    assert "re-focused the app" not in log.read_text()


# --- gray-box drive steps (send-action / call) --------------------------------


def _menu_control() -> dict:
    return {
        "ptr": "0xc0ffee",
        "cls": "UIButton",
        "label": None,
        "frame": {"x": 0.0, "y": 0.0, "w": 132.0, "h": 132.0},
        "hidden": False,
        "actions": [{"target": "ViewController", "selector": "menuTapped:", "events": 64}],
    }


def test_send_action_fires_the_controls_own_action(tmp_path):
    host = FakeElementHost(controls=[_menu_control()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        FakeSsh(),
        FakeSock([_button_frame()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("send-action", selector="menuTapped:"),),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=host,
    )
    assert ("sendAction", "0xc0ffee", 64) in host.invocations
    actions_map = json.loads((run.root / "evidence" / "drive" / "actions.json").read_text())
    assert actions_map["controls"][0]["actions"][0]["selector"] == "menuTapped:"


def _bar_item() -> dict:
    return {
        "ptr": "0xbar",
        "cls": "UIBarButtonItem",
        "kind": "bar-item",
        "label": "Menu",
        "frame": None,
        "hidden": False,
        "actions": [
            {
                "target": "ViewController",
                "target_ptr": "0xvc",
                "selector": "menuTapped:",
                "events": 0,
            }
        ],
    }


def test_send_action_invokes_a_bar_item_target_action(tmp_path):
    """A UIBarButtonItem is not a UIControl: its target's action runs with the
    item as sender (the DVIA hamburger case)."""
    host = FakeElementHost(controls=[_bar_item()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        FakeSsh(),
        FakeSock([_button_frame()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("send-action", selector="menuTapped:"),),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=host,
    )
    assert ("invokeAction", "0xvc", "menuTapped:", "0xbar") in host.invocations


def test_send_action_with_no_match_aborts(tmp_path):
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(DriveAborted) as exc:
        run_drive(
            FakeSsh(),
            FakeSock([_button_frame()]),
            FakeMitm(),
            "com.dokimos.fixture",
            (DriveStep("send-action", selector="nope:"),),
            run,
            poll_interval=0.0,
            process_marker="VulnFixture",
            frida=FakeElementHost(controls=[_menu_control()]),
        )
    assert "no control matches" in str(exc.value)


def test_call_invokes_a_method_on_the_app_delegate(tmp_path):
    host = FakeElementHost()
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        FakeSsh(),
        FakeSock([_button_frame()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("call", selector="refreshAll", target="app"),),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=host,
    )
    assert ("callSelector", "0xappdelegate", "refreshAll") in host.invocations


def test_call_resolves_a_class_instance(tmp_path):
    host = FakeElementHost()
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        FakeSsh(),
        FakeSock([_button_frame()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("call", selector="reload", target="MenuViewController"),),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=host,
    )
    assert ("callSelector", "0xfound", "reload") in host.invocations


def test_drive_records_the_foreground_state(tmp_path):
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    result = run_drive(
        FakeSsh(),
        FakeSock([_button_frame()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("screenshot"),),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=FakeElementHost(),  # frontmost == com.dokimos.fixture
    )
    assert result.foregrounded is True
    note = (run.root / "evidence" / "screenshots" / "drive-foreground.txt").read_text()
    assert "foregrounded at drive end: True" in note


def test_discover_step_writes_the_action_map(tmp_path):
    host = FakeElementHost(
        controls=[_menu_control()], delegate_actions=["applicationDidBecomeActive:"]
    )
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        FakeSsh(),
        FakeSock([_button_frame()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("discover"),),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=host,
    )
    actions = json.loads((run.root / "evidence" / "drive" / "actions.json").read_text())
    assert actions["app_delegate_actions"] == ["applicationDidBecomeActive:"]
    assert actions["controls"][0]["actions"][0]["selector"] == "menuTapped:"


def test_action_discovery_is_skipped_for_black_box_plans(tmp_path):
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        FakeSsh(),
        FakeSock([_button_frame()]),
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("screenshot"),),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=FakeElementHost(),
    )
    assert not (run.root / "evidence" / "drive" / "actions.json").exists()


# --- subscription-based guest state (the push stream) ----------------------


class _StreamHandle:
    def post(self, payload):
        pass

    def close(self):
        pass


class StreamingSession(FakeElementsSession):
    """An element session that also serves the guest-state push stream: it
    pushes a `tree_ready` event the moment the stream loads (the guest already
    has a ready tree), which is what the drive's readiness gate waits on."""

    def __init__(self, *args, push_ready=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.on_event = lambda _p: None
        self.push_ready = push_ready
        self.detached_handler = None

    def on_detached(self, handler):
        self.detached_handler = handler

    def stream(self, js, on_event):
        self.on_event = on_event
        if self.push_ready:
            on_event({"type": "tree_ready", "t": 1, "labels": 5, "ready": True})
        return _StreamHandle()


class StreamingElementHost(FakeElementHost):
    """FakeElementHost + the push stream: attach() serves a StreamingSession, so
    SenseLayer(mode='stream') starts a real StreamingGuestState instead of
    falling back to polling."""

    def __init__(self, *, push_ready=True, **kwargs):
        super().__init__(**kwargs)
        self.push_ready = push_ready

    def attach(self, name):
        return StreamingSession(
            self._rows,
            self._read_error,
            self._status_fn,
            controls=self._controls,
            delegate_actions=self._delegate_actions,
            invocations=self.invocations,
            push_ready=self.push_ready and name == "VulnFixture",
        )


class FakeGuestState:
    """A minimal GuestState for the readiness-gate unit tests."""

    def __init__(self, *, ready=True, source="stream"):
        self.source = source
        self._ready = ready

    def snapshot(self):
        return SimpleNamespace(tree_ready=self._ready, alive=True, source=self.source)

    def wait_for(self, pred, *, budget, poll=0.25):
        from dokimos.env.sense import SenseTimeout

        if pred(self.snapshot()):
            return self.snapshot()
        raise SenseTimeout("not ready", diagnosis="fake", history=[])

    def events(self):
        return []

    def lock_probe(self):
        return lambda: False

    def close(self):
        pass


def test_stream_readiness_gate_replaces_the_foreground_gate(tmp_path, monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(drive, "_await_ready", lambda *a, **k: calls.append("ready"))
    monkeypatch.setattr(drive, "_await_foreground", lambda *a, **k: calls.append("fg"))
    steps = (DriveStep("tap-element", selector="Login"),)
    _, run = _run(
        tmp_path,
        FakeSock([_button_frame()]),
        steps=steps,
        frida=StreamingElementHost(),
        guest_state_mode="stream",
    )
    assert calls == ["ready"], "stream mode gates on readiness, not a frontmost streak"


def test_stream_gates_readiness_per_step(tmp_path, monkeypatch):
    """Readiness is re-checked before EVERY gated tap, not only the first — the
    navigation-hollow race recurs at each step."""
    calls: list[str] = []
    monkeypatch.setattr(drive, "_await_ready", lambda *a, **k: calls.append("ready"))
    steps = (
        DriveStep("tap-element", selector="Login"),
        DriveStep("tap-element", selector="Login"),
    )
    _, _run_dir = _run(
        tmp_path,
        FakeSock([_button_frame()]),
        steps=steps,
        frida=StreamingElementHost(),
        guest_state_mode="stream",
    )
    assert calls == ["ready", "ready"]


def test_stream_fallback_uses_the_poll_gate(tmp_path, monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(drive, "_await_ready", lambda *a, **k: calls.append("ready"))
    monkeypatch.setattr(drive, "_await_foreground", lambda *a, **k: calls.append("fg"))
    steps = (DriveStep("tap-element", selector="Login"),)
    # FakeElementHost cannot stream (no on_detached/stream) → fallback to poll.
    _, run = _run(
        tmp_path,
        FakeSock([_button_frame()]),
        steps=steps,
        frida=FakeElementHost(),
        guest_state_mode="stream",
    )
    assert calls == ["fg"], "a stream that cannot start falls back to the poll gate"


def test_run_drive_records_the_guest_state_source(tmp_path):
    sense_state: dict = {}
    _run(
        tmp_path,
        FakeSock([_button_frame()]),
        steps=(DriveStep("tap-element", selector="Login"),),
        frida=StreamingElementHost(),
        guest_state_mode="stream",
        sense_state=sense_state,
    )
    assert sense_state["guest_state"] == "stream"


def test_await_ready_returns_on_a_ready_tree(tmp_path):
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    drive._await_ready(
        FakeSock([_blank()]), run, guest_state=FakeGuestState(ready=True), poll=0.0, budget=0.05
    )


def test_await_ready_aborts_on_timeout(tmp_path):
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    with pytest.raises(DriveAborted) as exc:
        drive._await_ready(
            FakeSock([_blank()]),
            run,
            guest_state=FakeGuestState(ready=False),
            poll=0.0,
            budget=0.05,
        )
    assert "never became ready" in str(exc.value)
    assert (run.root / "evidence" / "screenshots" / "drive-foreground-timeout.png").is_file()


def test_tap_prominent_aborts_when_the_stream_reports_death(tmp_path, monkeypatch):
    class DeadState(FakeGuestState):
        def snapshot(self):
            return SimpleNamespace(tree_ready=False, alive=False, source="stream")

    class ElementsOnly:
        def elements(self, *, process=None):
            return []

    run = RunStore(base_dir=tmp_path / "runs").create("t")
    frames = drive._FrameLog(run)
    with pytest.raises(DriveAborted) as exc:
        drive._tap_prominent(
            FakeSock([_blank()]),
            DriveStep("tap-prominent", secs=5.0),
            bridge=ElementsOnly(),
            poll_interval=0.0,
            frames=frames,
            guest_state=DeadState(),
        )
    assert "died" in str(exc.value)


class LateAttachHost(StreamingElementHost):
    """The app is not visible to Frida for the first N attaches — the
    pre-launch / just-spawned window the lazy retry exists for."""

    def __init__(self, *, fail_attaches=2, **kwargs):
        super().__init__(**kwargs)
        self._remaining = fail_attaches

    def attach(self, name):
        if name == "VulnFixture" and self._remaining > 0:
            self._remaining -= 1
            raise RuntimeError("app not up yet")
        return super().attach(name)


def test_stream_readiness_gate_passes_on_a_pushed_ready_event(tmp_path):
    # Real `_await_ready` + real StreamingGuestState: the stream pushes
    # tree_ready at start, so the gate passes without a sleep.
    steps = (DriveStep("tap-element", selector="Login"),)
    result, _run_dir = _run(
        tmp_path,
        FakeSock([_button_frame()]),
        steps=steps,
        frida=StreamingElementHost(),
        guest_state_mode="stream",
    )
    assert result.foregrounded is True


def test_stream_app_attach_retries_until_launch(tmp_path):
    # The layer is built before the app process exists; the attach must be
    # retried on later reads rather than falling back to poll.
    steps = (DriveStep("tap-element", selector="Login"),)
    result, _run_dir = _run(
        tmp_path,
        FakeSock([_button_frame()]),
        steps=steps,
        frida=LateAttachHost(fail_attaches=2),
        guest_state_mode="stream",
    )
    assert result.foregrounded is True


# --- tap-element read retry (the transient-scaffolding race) -----------------


def _scaffold_rows():
    """The UIKit-only first-read shape: no accessibility labels."""
    return [
        {
            "label": None,
            "cls": cls,
            "frame": {"x": 0.0, "y": 0.0, "w": 1290.0, "h": 2796.0},
            "depth": 0,
            "hidden": False,
        }
        for cls in (
            "UIWindow",
            "UITransitionView",
            "UIDropShadowView",
            "_TtGC7SwiftUI14_UIHostingView",
        )
    ]


class FlapSession(FakeElementsSession):
    """Serves scaffolding for its first `elements` read(s), then the real rows —
    the transient post-navigation race a single read loses."""

    def __init__(self, *args, blank_first=1, **kwargs):
        super().__init__(*args, **kwargs)
        self._blank = blank_first

    def call(self, name, *args):
        if name == "elements" and self._blank > 0:
            self._blank -= 1
            return {"window": "UIWindow", "elements": _scaffold_rows()}
        return super().call(name, *args)


class FlappingHost(FakeElementHost):
    def __init__(self, *, blank_first=1, **kwargs):
        super().__init__(**kwargs)
        self._blank_first = blank_first

    def attach(self, name):
        return FlapSession(
            self._rows,
            self._read_error,
            self._status_fn,
            controls=self._controls,
            delegate_actions=self._delegate_actions,
            invocations=self.invocations,
            blank_first=self._blank_first,
        )


def test_tap_element_retries_through_a_scaffolding_read(tmp_path):
    sock = FakeSock([_button_frame()])
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    run_drive(
        FakeSsh(),
        sock,
        FakeMitm(),
        "com.dokimos.fixture",
        (DriveStep("tap-element", selector="Login"),),
        run,
        poll_interval=0.0,
        process_marker="VulnFixture",
        frida=FlappingHost(blank_first=2),
    )
    assert sock.taps == [(600.0, 1146.0)], "the retry taps once the label appears"


def test_resolve_tap_element_aborts_when_the_label_never_appears(tmp_path):
    from dokimos.env.elements import ElementBridge

    sock = FakeSock([_blank()])
    with pytest.raises(DriveAborted) as exc:
        drive.resolve_tap_element(
            ElementBridge(FlappingHost(blank_first=99)), selector="Login", sock=sock
        )
    assert "within" in str(exc.value)
    assert sock.taps == [], "no tap when the label never resolves"
