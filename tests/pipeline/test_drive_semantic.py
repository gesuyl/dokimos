import pytest

from dokimos.env.elements import Element
from dokimos.pipeline import drive

APP_BUNDLE = "com.dokimos.fixturev2"


class SockStub:
    def __init__(self, frames: list[bytes] | None = None):
        self.keys: list[str] = []
        self.taps: list[tuple[float, float]] = []
        self.swipes: list = []
        self._frames = frames
        self._reads = 0

    def key(self, name):
        self.keys.append(name)
        return {"ok": True}

    def tap(self, x, y):
        self.taps.append((x, y))
        return {"ok": True}

    def swipe(self, *a, ms=300):
        self.swipes.append(a)
        return {"ok": True}

    def screenshot(self, path=None):
        # Default: a real gray frame (awake); frames=[b"dead"] raises like a
        # not-yet-settled encoder. Black/gray PNGs gate the luminance oracle.
        from pathlib import Path as _P

        if self._frames is None:
            import io

            from PIL import Image

            buf = io.BytesIO()
            Image.new("RGB", (400, 800), (60, 60, 60)).save(buf, format="PNG")
            _P(path).write_bytes(buf.getvalue())
            return {"ok": True}
        self._reads += 1
        frame = self._frames[min(self._reads - 1, len(self._frames) - 1)]
        if frame == b"dead":
            raise RuntimeError("encoder not settled")
        _P(path).write_bytes(frame)
        return {"ok": True}


class SshStub:
    def __init__(self, out="com.apple.springboard.hasBlankedScreen 0\n", rc=0):
        self.out, self.rc = out, rc
        self.cmds: list[str] = []

    def run(self, cmd, timeout=None):
        self.cmds.append(cmd)
        return self.rc, self.out, ""


class BridgeStub:
    def __init__(self, bundle: str | None):
        self.bundle = bundle

    def frontmost_bundle_id(self):
        return self.bundle

    def elements(self, *, process=None):
        if self.bundle != APP_BUNDLE:
            return []
        return [_login_button()]

    def tappable(self, label, *, process=None):
        if self.bundle == APP_BUNDLE and label == "Login":
            return _login_button()
        return None


def _login_button() -> Element:
    return Element(
        label="Login", cls="Button", frame=(20.0, 200.0, 340.0, 44.0), depth=4, hidden=False
    )


def test_band_constants_are_gone():
    assert not hasattr(drive, "_HOME_BAND_BYTES")


def test_ensure_unlocked_converges_on_luminance(tmp_path, monkeypatch):
    import io

    from PIL import Image

    from dokimos.evidence.store import RunStore

    def _solid(rgb):
        buf = io.BytesIO()
        Image.new("RGB", (400, 800), rgb).save(buf, format="PNG")
        return buf.getvalue()

    run = RunStore(base_dir=tmp_path / "runs").create("t")
    sock = SockStub([_solid((60, 60, 60))])  # awake immediately
    path = drive.ensure_unlocked(sock, run, settle=0.0)
    assert path.is_file() and len(sock.swipes) >= 1  # an awake frame unlocks by swipe
    assert sock.keys.count("home") == 0, "no HOME press on an awake (possibly locked) frame"
    monkeypatch.setattr(drive, "_UNLOCK_BUDGET", 0.0)
    monkeypatch.setattr(drive, "_REACTIVITY_WINDOW", 0.2)
    sock2 = SockStub([_solid((0, 0, 0))])  # black forever
    drive.ensure_unlocked(sock2, run, settle=0.0, max_presses=2)
    assert len(sock2.keys) >= 2  # bounded wake blocks (all HOME, screen never awake)


def test_ensure_unlocked_dead_encoder_records_and_proceeds(tmp_path):
    # The retired "unknown probe" note's successor: a transport that cannot
    # even serve frames is RECORDED (never an abort) with the fallback sent.
    from dokimos.evidence.store import RunStore

    run = RunStore(base_dir=tmp_path / "runs").create("t")
    sock = SockStub([b"dead"])
    path = drive.ensure_unlocked(sock, run, settle=0.0)
    note = path.parent / "post-unlock.note.txt"
    assert note.is_file() and "did not converge" in note.read_text()
    assert len(sock.swipes) == 2, "best-effort wake swipes still sent"
    assert path.name == "post-unlock.ERROR.txt"


def test_await_foreground_polls_frontmost_and_aborts_honestly(tmp_path, monkeypatch):
    from dokimos.evidence.store import RunStore

    run = RunStore(base_dir=tmp_path / "runs").create("t")
    bridge = BridgeStub("com.apple.springboard")  # never our app
    monkeypatch.setattr(drive, "_FOREGROUND_TIMEOUT", 0.2)
    with pytest.raises(drive.DriveAborted) as exc:
        drive._await_foreground(
            SockStub(), run, poll_interval=0.05, bridge=bridge, bundle_id=APP_BUNDLE
        )
    assert (run.root / "evidence/screenshots/drive-foreground-timeout.png").is_file()
    assert exc.value.diagnosis


def test_await_foreground_returns_on_two_consecutive_matches(tmp_path):
    from dokimos.evidence.store import RunStore

    run = RunStore(base_dir=tmp_path / "runs").create("t")
    drive._await_foreground(
        SockStub(),
        run,
        poll_interval=0.05,
        bridge=BridgeStub(APP_BUNDLE),
        bundle_id=APP_BUNDLE,
    )


def test_tap_element_step_taps_frame_center(tmp_path):
    # executor-level: a "tap-element" DriveStep resolves selector -> center.
    sock = SockStub()
    bridge = BridgeStub(APP_BUNDLE)
    drive.resolve_tap_element(bridge, "Login", sock)
    assert sock.taps == [(190.0, 222.0)]  # x + w/2, y + h/2


def test_tap_element_aborts_with_elements_read_when_label_absent(tmp_path):
    # The pinned unresolved branch: never a guess-tap — DriveAborted carrying
    # the elements read (here: the empty read from a non-app frontmost).
    sock = SockStub()
    bridge = BridgeStub("com.apple.springboard")
    with pytest.raises(drive.DriveAborted) as exc:
        drive.resolve_tap_element(bridge, "Login", sock)
    assert sock.taps == []
    assert "Login" in str(exc.value)
    assert exc.value.diagnosis


class OverlayBridge:
    """windows('SpringBoard') fakes: presenting once then clean, or stuck."""

    def __init__(self, stuck: bool = False, rows: list[Element] | None = None) -> None:
        self.stuck = stuck
        self.reads = 0
        self.rows = (
            rows
            if rows is not None
            else [
                Element(
                    label="Finish Setting Up iPhone",
                    cls="SBAlertItem",
                    frame=(0.0, 0.0, 1290.0, 200.0),
                    depth=0,
                    hidden=False,
                ),
                Element(
                    label="Not Now",
                    cls="_UIAlertControllerActionView",
                    frame=(100.0, 1500.0, 400.0, 90.0),
                    depth=1,
                    hidden=False,
                ),
            ]
        )

    def windows(self, process="SpringBoard"):
        self.reads += 1
        if self.stuck or self.reads == 1:
            return [("SBAlertItemWindow", self.rows)]
        return []


def test_dismiss_setup_overlay_taps_not_now_and_verifies(tmp_path):
    sock = SockStub()
    result = drive.dismiss_setup_overlay(
        OverlayBridge(), sock, settle=0.0, note_path=tmp_path / "note.txt"
    )
    assert result == {"dismissed": True, "presented": True}
    assert sock.taps == [(300.0, 1545.0)]  # Not Now frame center
    assert "dismissed" in (tmp_path / "note.txt").read_text()


class _CleanBridge:
    def windows(self, process="SpringBoard"):
        return []


def test_dismiss_setup_overlay_clean_is_noop(tmp_path):
    result = drive.dismiss_setup_overlay(
        _CleanBridge(), SockStub(), settle=0.0, note_path=tmp_path / "note.txt"
    )
    assert result == {"dismissed": True, "presented": False}
    assert "clean" in (tmp_path / "note.txt").read_text()


def test_dismiss_setup_overlay_stuck_records_and_returns(tmp_path):
    sock = SockStub()
    result = drive.dismiss_setup_overlay(
        OverlayBridge(stuck=True),
        sock,
        attempts=2,
        settle=0.0,
        note_path=tmp_path / "note.txt",
    )
    assert result == {"dismissed": False, "presented": True}
    assert len(sock.taps) == 2  # bounded attempts, then honestly not-dismissed
    assert "STILL PRESENTED" in (tmp_path / "note.txt").read_text()


def _dormant_shell_rows():
    return [
        Element(
            label=None,
            cls="SBAlertItemWindow",
            frame=(0.0, 0.0, 1290.0, 2796.0),
            depth=0,
            hidden=True,
        ),
        Element(
            label=None,
            cls="SBBarSwipeAffordanceView",
            frame=(0.0, 0.0, 1290.0, 2796.0),
            depth=1,
            hidden=True,
        ),
        Element(
            label=None,
            cls="SBHomeGrabberView",
            frame=(0.0, 0.0, 1290.0, 2796.0),
            depth=1,
            hidden=True,
        ),
        Element(
            label=None,
            cls="UIView",
            frame=(384.0, 2727.0, 522.0, 69.0),
            depth=2,
            hidden=True,
        ),
        Element(
            label=None,
            cls="UIView",
            frame=(645.0, 2763.0, 3.0, 3.0),
            depth=3,
            hidden=True,
        ),
    ]


def _flag_lying_nag_rows():
    return [
        Element(
            label=None,
            cls="SBAlertItemWindow",
            frame=(0.0, 0.0, 1290.0, 2796.0),
            depth=0,
            hidden=True,
        ),
        Element(
            label=None,
            cls="_UIAlertControllerTitleView",
            frame=(195.0, 1344.0, 900.0, 60.0),
            depth=1,
            hidden=False,
        ),
        Element(
            label=None,
            cls="_UIAlertControllerActionView",
            frame=(213.0, 1502.0, 420.0, 144.0),
            depth=1,
            hidden=False,
        ),
        Element(
            label=None,
            cls="_UIAlertControllerActionView",
            frame=(657.0, 1502.0, 420.0, 144.0),
            depth=1,
            hidden=False,
        ),
    ]


class _FixedWindowsBridge:
    def __init__(self, windows):
        self._windows = windows

    def windows(self, process="SpringBoard"):
        return self._windows


def test_alert_action_rows_dormant_shell_is_clean():
    bridge = _FixedWindowsBridge([("SBAlertItemWindow", _dormant_shell_rows())])
    assert drive.alert_action_rows(bridge) == (None, [])


def test_alert_action_rows_detects_flag_lying_presented_alert():
    bridge = _FixedWindowsBridge([("SBAlertItemWindow", _flag_lying_nag_rows())])
    rows, actions = drive.alert_action_rows(bridge)
    assert rows is not None
    assert [r.cls for r in actions] == ["_UIAlertControllerActionView"] * 2


def test_dismiss_setup_overlay_taps_first_action_when_labels_missing(tmp_path):
    """Labels unmaterialized (gap-4 family): the dismissal targets the first
    action view's frame center (Not Now precedes OK in tree order) and records
    the label-less state honestly in the note."""
    sock = SockStub()
    result = drive.dismiss_setup_overlay(
        OverlayBridge(rows=_flag_lying_nag_rows()),
        sock,
        settle=0.0,
        note_path=tmp_path / "note.txt",
    )
    assert result == {"dismissed": True, "presented": True}
    assert sock.taps == [(423.0, 1574.0)]  # first action view frame center
    note = (tmp_path / "note.txt").read_text()
    assert "labels=[]" in note


# --- config: DriveStep.selector + the tap-element action ---


def test_drive_steps_parse_tap_element_selector(tmp_path):
    from dokimos.config import DriveStep, load_config

    (tmp_path / "dokimos.toml").write_text(
        '[drive]\n[[drive.steps]]\naction = "tap-element"\nselector = "Login"\n'
    )
    cfg = load_config(tmp_path / "dokimos.toml")
    assert cfg.drive_steps == (DriveStep("tap-element", selector="Login"),)


@pytest.mark.parametrize("selector_line", ["", 'selector = ""\n'])
def test_drive_steps_reject_tap_element_without_selector(tmp_path, selector_line):
    from dokimos.config import load_config

    (tmp_path / "dokimos.toml").write_text(
        '[drive]\n[[drive.steps]]\naction = "tap-element"\n' + selector_line
    )
    with pytest.raises(ValueError) as exc:
        load_config(tmp_path / "dokimos.toml")
    assert "selector" in str(exc.value)
