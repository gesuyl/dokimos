"""Headless tests for the sensing layer."""

from __future__ import annotations

import pytest

from dokimos.env.elements import Element
from dokimos.env.sense import (
    DEAD,
    RENDERED,
    WEDGED,
    RenderSample,
    SenseTimeout,
    hollow_shell,
    render_verdict,
    wait_until,
)


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, secs: float) -> None:
        self.now += secs


@pytest.fixture()
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture()
def paced(clock):
    """sleep() advances the fake clock so budget loops terminate."""
    sleeps: list[float] = []

    def _sleep(secs: float) -> None:
        sleeps.append(secs)
        clock.advance(secs)

    return _sleep, sleeps


def test_satisfied_on_first_poll_reads_once_and_returns(clock, paced):
    sleep, sleeps = paced
    result = wait_until(
        lambda: "ok", lambda s: s == "ok", budget=30.0, poll=5.0, clock=clock, sleep=sleep
    )
    assert result == "ok"
    assert sleeps == []


def test_polls_until_satisfied(clock, paced):
    sleep, _ = paced
    reads = iter(range(3))

    def probe():
        return next(reads)

    result = wait_until(probe, lambda n: n >= 2, budget=60.0, poll=5.0, clock=clock, sleep=sleep)
    assert result == 2


def test_timeout_raises_with_history_and_dumps_first(clock, paced):
    sleep, _ = paced
    dumped: list[list[int]] = []
    with pytest.raises(SenseTimeout) as exc:
        wait_until(
            lambda: 0,
            lambda n: n > 0,
            budget=10.0,
            poll=5.0,
            on_timeout=dumped.append,
            clock=clock,
            sleep=sleep,
        )
    # reads at t=1000, 1005, 1010 (deadline inclusive) — three samples
    assert exc.value.history == [0, 0, 0]
    assert dumped == [[0, 0, 0]]
    assert "condition not met" in str(exc.value)
    assert exc.value.diagnosis


def test_zero_budget_still_reads_once(clock, paced):
    sleep, _ = paced
    result = wait_until(lambda: "ok", lambda s: s == "ok", budget=0.0, clock=clock, sleep=sleep)
    assert result == "ok"


def test_probe_environment_error_propagates(clock, paced):
    sleep, _ = paced

    def probe():
        raise OSError("frida-server unreachable")

    with pytest.raises(OSError, match="frida-server unreachable"):
        wait_until(probe, lambda s: False, budget=10.0, poll=5.0, clock=clock, sleep=sleep)


def test_recovery_counts_and_is_bounded(clock, paced):
    sleep, _ = paced
    recoveries: list[int] = []

    def recover(sample: int) -> bool:
        recoveries.append(sample)
        return True  # always "acts"

    reads = iter([0, 1, 2, 3, 4, 5])

    def probe():
        return next(reads, 99)

    with pytest.raises(SenseTimeout):
        wait_until(
            probe,
            lambda n: False,
            budget=100.0,
            poll=5.0,
            recover=recover,
            max_recoveries=2,
            clock=clock,
            sleep=sleep,
        )
    assert len(recoveries) == 2  # bounded: later polls never recover


def test_recovery_never_extends_budget(clock, paced):
    sleep, _ = paced
    start = clock.now

    def recover(sample: int) -> bool:
        return True

    with pytest.raises(SenseTimeout):
        wait_until(
            lambda: 0,
            lambda n: False,
            budget=10.0,
            poll=5.0,
            recover=recover,
            clock=clock,
            sleep=sleep,
        )
    assert clock.now - start == 10.0  # two 5s polls, no budget extension


def _sample(**overrides):
    base = dict(
        pid="885",
        layout_hits=3,
        commit_cycles=2,
        ax_rows=12,
        walk_rows=40,
        walk_hollow=False,
        frontmost="com.example.app",
        handshake=("UIApplication workspace:didCreateScene:…",),
    )
    base.update(overrides)
    return RenderSample(**base)


def test_verdict_rendered_on_mechanism_channels():
    assert render_verdict(_sample()) == RENDERED


def test_verdict_rendered_even_when_content_reads_are_dead():
    assert render_verdict(_sample(ax_rows=None, walk_rows=0, walk_hollow=True)) == RENDERED


def test_verdict_wedged_when_mechanism_silent():
    assert render_verdict(_sample(layout_hits=0, commit_cycles=0)) == WEDGED


def test_verdict_wedged_when_channel_unavailable():
    assert render_verdict(_sample(layout_hits=None, commit_cycles=None)) == WEDGED


def test_verdict_layout_alone_is_not_rendered():
    assert render_verdict(_sample(commit_cycles=0)) == WEDGED


def test_verdict_dead_when_pid_absent():
    assert render_verdict(_sample(pid="")) == DEAD


def _row(cls: str, label: str | None = None) -> Element:
    return Element(label=label, cls=cls, frame=(0.0, 0.0, 100.0, 100.0), depth=0, hidden=False)


def test_hollow_shell_matches_the_autopsy_signature():
    rows = [
        _row("UIWindow"),
        _row("UITransitionView"),
        _row("UIDropShadowView"),
        _row("_UIHostingView"),
    ]
    assert hollow_shell(rows) is True


def test_hollow_shell_rejects_content_rows_and_other_trees():
    assert hollow_shell([]) is False
    assert hollow_shell([_row("UIWindow")]) is False
    with_content = [
        _row("UIWindow"),
        _row("UITransitionView"),
        _row("UIDropShadowView"),
        _row("_UIHostingView"),
        _row("SwiftUI.ListCollectionViewCell", label="Login"),
    ]
    assert hollow_shell(with_content) is False
    other = [_row("UIWindow"), _row("UIView")]
    assert hollow_shell(other) is False


# --- SENSE_JS source guards (existence-check discipline is a hard rule) -----

from dokimos.env.sense import SB_EVENTS_JS, SENSE_JS  # noqa: E402


def test_sense_js_hooks_are_existence_checked():
    # hookMethod() resolves the class AND checks class_getInstanceMethod
    # before Interceptor.attach — the forwarding-stub rule (AGENTS.md).
    assert "class_getInstanceMethod" in SENSE_JS
    assert "method_getImplementation" in SENSE_JS
    assert "objc_getClass" in SENSE_JS


def test_sense_js_carries_the_research_hook_matrix():
    for sel_frag in (
        "workspace:didCreateScene:withTransitionContext:completion:",
        "updater:didUpdateSettings:withDiff:transitionContext:completion:",
        "scene:didUpdateWithDiff:transitionContext:completion:",
        "_reportMainSceneUpdateFinished:",
        "completeApplicationLaunchWithFBSScene:transitionContext:",
    ):
        assert sel_frag in SENSE_JS, sel_frag
    # Both FBScene forms probed (iOS 18 vs ≤16 implementer split).
    assert "FBSSceneImpl" in SENSE_JS and "'FBSScene'" in SENSE_JS


def test_sense_js_render_channel_is_the_ca_layer_hook():
    assert "layoutSublayers" in SENSE_JS
    assert "renderInstalled" in SENSE_JS and "renderError" in SENSE_JS
    assert "CFRunLoopObserverCreate" not in SENSE_JS  # the uninstallable design


def test_sense_js_channels_and_exports():
    assert "cls.indexOf('UIHostingView')" in SENSE_JS
    assert "clsOf('UIView')" in SENSE_JS and "armHostingLayout()" in SENSE_JS
    assert "_accessibilityElementsAndContainersDescendingFromViews" in SENSE_JS
    assert "_accessibilityStartServer" in SENSE_JS
    assert "rpc.exports" in SENSE_JS and "status" in SENSE_JS and "ax" in SENSE_JS


def test_sb_events_js_carries_verified_sb_selectors():
    assert "process:stateDidChangeFromState:toState:" in SB_EVENTS_JS
    assert "_noteProcess:didChangeToState:" in SB_EVENTS_JS
    assert "rpc.exports" in SB_EVENTS_JS


# --- AppSensor / SbSession / SenseLayer over fake hosts ---------------------


class FakeRpc:
    def __init__(self, payload: dict):
        self.payload = payload

    def call(self, name: str, *args):
        return self.payload[name]


class FakeSession:
    def __init__(self, payloads: dict):
        self.payloads = payloads
        self.closed = False

    def rpc(self, src):
        return FakeRpc(self.payloads)

    def close(self):
        self.closed = True


class FakeSenseHost:
    """attach(name) serves scripted rpc payloads; frontmost is scriptable."""

    def __init__(self, payloads: dict, frontmost_id: str | None = None):
        self.payloads = payloads
        self._frontmost = frontmost_id
        self.attached: list[str] = []

    def frontmost(self):
        if self._frontmost is None:
            return None
        return type("App", (), {"identifier": self._frontmost})()

    def attach(self, name):
        self.attached.append(name)
        return FakeSession(self.payloads)


class PsSsh:
    def __init__(self, line: str = "  885 ?? Rs 0:00.07 /…/VulnFixture.app/VulnFixture"):
        self.line = line

    def run(self, cmd, timeout=None):
        if "ps ax" in cmd:
            return 0, self.line + "\n", ""
        return 0, "", ""


def test_app_sensor_sample_composes_every_channel(monkeypatch):
    from dokimos.env import sense as sense_mod

    payloads = {
        "status": {
            "layoutHits": 2,
            "commitCycles": 1,
            "handshake": [{"selector": "UIScene scene:didUpdateWithDiff:…"}],
        },
        "ax": {"rows": 9},
    }
    host = FakeSenseHost(payloads, frontmost_id="com.dokimos.fixture")
    rows = [
        Element(
            label="Login",
            cls="SwiftUI.ListCollectionViewCell",
            frame=(0, 0, 10, 10),
            depth=1,
            hidden=False,
        )
    ]
    monkeypatch.setattr(sense_mod, "_safe_rows", lambda bridge: rows)
    sensor = sense_mod.AppSensor(host, PsSsh(), "VulnFixture", bridge=object())
    sample = sensor.sample(frontmost="com.dokimos.fixture")
    assert sample.pid == "885"
    assert sample.layout_hits == 2 and sample.commit_cycles == 1
    assert sample.ax_rows == 9
    assert sample.walk_rows == 1 and sample.walk_hollow is False
    assert sample.handshake == ("UIScene scene:didUpdateWithDiff:…",)
    assert render_verdict(sample) == RENDERED
    assert sensor.last_status()["layoutHits"] == 2


def test_app_sensor_records_unavailable_channels_not_errors(monkeypatch):
    from dokimos.env import sense as sense_mod

    class NeverAttaches:
        def attach(self, name):
            raise RuntimeError("attach race — retryable transient (intent)")

    monkeypatch.setattr(sense_mod, "_safe_rows", lambda bridge: [])
    sensor = sense_mod.AppSensor(NeverAttaches(), PsSsh(), "VulnFixture", bridge=object())
    sample = sensor.sample(frontmost=None)
    assert sample.layout_hits is None and sample.commit_cycles is None
    assert sample.ax_rows is None
    assert render_verdict(sample) == WEDGED


def test_sb_session_alert_rows_clean_vs_presented():
    from dokimos.env.sense import SbSession

    clean = {"allwindows": {"windows": [{"window": "SBHomeScreenWindow", "elements": []}]}}
    rows, actions = SbSession(FakeSenseHost(clean)).alert_rows()
    assert rows is None and actions == []

    action = {
        "cls": "_UIAlertControllerActionView",
        "label": "Not Now",
        "frame": {"x": 0, "y": 0, "w": 100, "h": 60},
        "depth": 2,
        "hidden": False,
    }
    presented = {"allwindows": {"windows": [{"window": "SBAlertItemWindow", "elements": [action]}]}}
    rows, actions = SbSession(FakeSenseHost(presented)).alert_rows()
    assert rows is not None and len(actions) == 1
    assert actions[0].label == "Not Now"


def test_sense_layer_render_sample_reuses_one_app_sensor(monkeypatch):
    from dokimos.env import sense as sense_mod

    payloads = {
        "status": {"layoutHits": 1, "commitCycles": 1, "handshake": []},
        "ax": {"rows": 3},
    }
    host = FakeSenseHost(payloads, frontmost_id="com.dokimos.fixture")
    monkeypatch.setattr(sense_mod, "_safe_rows", lambda bridge: [])
    layer = sense_mod.SenseLayer(host, PsSsh(), bridge=object())
    s1 = layer.render_sample("VulnFixture")
    s2 = layer.render_sample("VulnFixture")
    assert host.attached.count("VulnFixture") == 1  # one session, reused
    assert render_verdict(s1) == RENDERED and render_verdict(s2) == RENDERED


def test_sense_layer_frontmost_transport_failure_aborts(monkeypatch):
    from dokimos.env import sense as sense_mod
    from dokimos.env.frida import FridaError

    class DeadServer:
        def frontmost(self):
            raise FridaError("unreachable", diagnosis="frida-server down")

    monkeypatch.setattr(sense_mod, "_safe_rows", lambda bridge: [])
    layer = sense_mod.SenseLayer(DeadServer(), PsSsh(), bridge=object())
    with pytest.raises(sense_mod.SenseError, match="unreachable"):
        layer.render_sample("VulnFixture")


def test_alert_rows_from_windows_structural_rule():
    from dokimos.env.sense import alert_rows_from_windows

    def shell_row(cls, label=None, hidden=False):
        return Element(label=label, cls=cls, frame=(0.0, 0.0, 10.0, 10.0), depth=0, hidden=hidden)

    # dormant shell (all hidden chrome, no action views) = clean
    dormant = [
        (
            "SBAlertItemWindow",
            [
                shell_row("SBAlertItemWindow", hidden=True),
                shell_row("SBHomeGrabberView", hidden=True),
            ],
        ),
    ]
    assert alert_rows_from_windows(dormant) == (None, [])
    # flag-lying presented alert: action rows ARE the alert
    lying = [
        ("SBHomeScreenWindow", []),
        (
            "SBAlertItemWindow",
            [
                shell_row("SBAlertItemWindow", hidden=True),
                shell_row("_UIAlertControllerActionView", "Not Now"),
            ],
        ),
    ]
    rows, actions = alert_rows_from_windows(lying)
    assert rows is not None and [a.label for a in actions] == ["Not Now"]


def test_sb_session_windows_and_sense_layer_delegate():
    from dokimos.env.sense import SbSession, SenseLayer

    payload = {"allwindows": {"windows": [{"window": "SBAlertItemWindow", "elements": []}]}}
    session_windows = SbSession(FakeSenseHost(payload)).windows()
    assert [w for w, _r in session_windows] == ["SBAlertItemWindow"]

    layer = SenseLayer(FakeSenseHost(payload), PsSsh(), bridge=object())
    assert [w for w, _r in layer.windows()] == ["SBAlertItemWindow"]


def test_hollow_shell_matches_the_mangled_swiftui_hosting_class():
    mangled = "_TtGC7SwiftUI14_UIHostingViewGVS_15ModifiedContentVS_7AnyViewVS_12_RootModifier__"
    rows = [
        _row("UIWindow"),
        _row("UITransitionView"),
        _row("UIDropShadowView"),
        _row(mangled),
    ]
    assert hollow_shell(rows) is True


def test_sense_js_layout_channel_resolves_the_live_hosting_class():
    assert "armHostingLayout" in SENSE_JS
    assert "hostingInstance" in SENSE_JS
    assert "hostingArmed" in SENSE_JS
    assert "uiviewImp" in SENSE_JS  # the double-hook guard


def test_sense_js_channel_installs_self_report():
    assert "renderInstalled" in SENSE_JS and "renderError" in SENSE_JS
    assert "hostingArmed" in SENSE_JS


def test_sb_session_reattaches_once_on_a_dead_session():
    from dokimos.env.sense import SbSession

    class FlakyRpc:
        def __init__(self, payloads, fail):
            self.payloads = payloads
            self.fail = fail

        def call(self, name, *args):
            if self.fail:
                raise RuntimeError("session is gone")
            return self.payloads[name]

    class FlakySession:
        def __init__(self, payloads, fail):
            self.payloads = payloads
            self.fail = fail
            self.closed = False

        def rpc(self, src):
            return FlakyRpc(self.payloads, self.fail)

        def close(self):
            self.closed = True

    class FlakyHost:
        def __init__(self, payloads):
            self.payloads = payloads
            self.attached: list[str] = []
            self.sessions: list[FlakySession] = []

        def attach(self, name):
            self.attached.append(name)
            session = FlakySession(self.payloads, fail=len(self.attached) == 1)
            self.sessions.append(session)
            return session

    host = FlakyHost({"allwindows": {"scale": 3, "windows": []}})
    assert SbSession(host).windows() == []
    assert host.attached == ["SpringBoard", "SpringBoard"], "re-attached exactly once"
    assert host.sessions[0].closed is True, "the dead session was dropped"
