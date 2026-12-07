import os
from pathlib import Path
from unittest.mock import Mock

import pytest

from dokimos.env.socket import SocketError
from dokimos.env.ssh import SshError
from dokimos.evidence.store import RunStore, RunStoreBusy
from dokimos.mcp.session import VmSession


class FakeSock:
    def __init__(self):
        self.taps = []
        self.typed = []
        self.keys = []
        self.swipes: list = []

    def tap(self, x, y):
        self.taps.append((x, y))
        return {"ok": True}

    def type(self, text):
        self.typed.append(text)
        return {"ok": True}

    def key(self, name):
        self.keys.append(name)
        return {"ok": True}

    def swipe(self, *a, ms=300):
        self.swipes.append(a)
        return {"ok": True}

    def screenshot(self, path=None):
        if path is not None:  # honor the sink: the run-evidence test reads it back
            Path(path).write_bytes(b"fake png")
        return {"ok": True, "path": path}


class FakeBridge:
    def __init__(self):
        from dokimos.env.elements import Element

        self.typed = []
        self.fail_read_back = False
        self.frontmost = "com.dokimos.fixturev2"
        self.closed = 0
        self.rows = [
            Element(
                label="Login",
                cls="Button",
                frame=(20.0, 200.0, 340.0, 44.0),
                depth=4,
                hidden=False,
                ptr="0x1",
            ),
            Element(
                label="Username",
                cls="TextField",
                frame=(20.0, 100.0, 340.0, 44.0),
                depth=4,
                hidden=False,
                ptr="0x1",
            ),
        ]

        self._controls = [
            {
                "ptr": "0xc0",
                "cls": "UIButton",
                "label": None,
                "actions": [{"target": "VC", "selector": "menuTapped:", "events": 64}],
            }
        ]
        self.delegate_actions = ["applicationDidBecomeActive:"]
        self.sent_actions: list[tuple] = []
        self.called: list[tuple] = []

    def elements(self, *, process=None):
        return list(self.rows)

    def controls(self, *, process=None):
        return list(self._controls)

    def discover(self, *, process=None):
        return {
            "controls": self.controls(),
            "view_controllers": [],
            "app_delegate_actions": self.app_delegate_actions(),
        }

    def app_delegate_actions(self, *, process=None):
        return list(self.delegate_actions)

    def control(self, selector, *, index=0, process=None):
        wanted = selector.casefold()
        for control in self._controls:
            by_action = any(
                a.get("selector", "").casefold() == wanted for a in control.get("actions", [])
            )
            if by_action or (control.get("label") or "").casefold() == wanted:
                return control
        return None

    def app_delegate(self, *, process=None):
        return {"found": True, "ptr": "0xdelegate", "cls": "AppDelegate"}

    def find_object(self, class_name, *, index=0, process=None):
        return {"found": True, "ptr": "0xvc", "cls": class_name}

    def send_action(self, ptr, events, *, process=None):
        self.sent_actions.append((ptr, events))
        return {"ok": True}

    def call_selector(self, ptr, selector, *, process=None):
        self.called.append((ptr, selector))
        return {"ok": True}

    def focus_insert(self, ptr, text):
        self.typed.append((ptr, text))
        fail_text = "" if self.fail_read_back else text
        return {"wasFirst": False, "first": True, "text": fail_text}

    def frontmost_bundle_id(self):
        return self.frontmost

    def close(self):
        self.closed += 1


class FakeSshStub:
    def __init__(self):
        self.commands: list[str] = []

    def run(self, cmd, timeout=None):
        self.commands.append(cmd)
        if cmd.startswith("notifyutil"):
            # the lock probe still needs its integer payload
            return 0, "com.apple.springboard.hasBlankedScreen 0\n", ""
        return 0, "prefs bytes", ""


def _session(tmp_path):
    sock, bridge = FakeSock(), FakeBridge()
    return VmSession(
        sock_factory=lambda: sock,
        bridge_factory=lambda: bridge,
        ssh_factory=lambda: FakeSshStub(),
        scratch=tmp_path,
        screen_guard_factory=lambda: NullGuard(),
    ), sock


def test_tap_element_taps_frame_center(tmp_path):
    session, sock = _session(tmp_path)
    result = session.tap_element("Login")
    assert result["ok"] and sock.taps == [(190.0, 222.0)]


def test_fractional_tap_requires_elements_read_first(tmp_path):
    session, sock = _session(tmp_path)
    refused = session.tap(0.5, 0.5)
    assert "error" in refused and sock.taps == []
    session.elements()
    ok = session.tap(0.5, 0.5)
    assert ok["ok"] and len(sock.taps) == 1


def test_swipe_refused_without_elements_read(tmp_path):
    session, sock = _session(tmp_path)
    refused = session.swipe(0.5, 0.8, 0.5, 0.2)
    assert "error" in refused and "refused" in refused["error"]


def test_swipe_grounded_after_elements_read(tmp_path):
    session, sock = _session(tmp_path)
    # Expected pixels derive from the fake tree's actual bounds — the same
    # fractional->pixel mapping the implementation applies, not magic numbers.
    x, y, w, h = session.elements()["elements"][0]["frame"]
    width, height = x + w, y + h
    result = session.swipe(0.5, 0.9, 0.5, 0.1, ms=150)
    expected = (0.5 * width, 0.9 * height, 0.5 * width, 0.1 * height)
    assert result["ok"]
    assert result["swiped"] == list(expected)
    assert sock.swipes == [expected]
    assert result["ms"] == 150


def test_elements_reports_screen_class_and_rows(tmp_path):
    session, _ = _session(tmp_path)
    result = session.elements()
    assert result["screen"]["screen"] == "app:com.dokimos.fixturev2"
    assert result["elements"][0]["label"] == "Login"


def test_webview_text_tool_passthrough(tmp_path, monkeypatch):
    session, _ = _session(tmp_path)
    monkeypatch.setattr(
        type(session.bridge()),
        "webview_text",
        lambda self: {"url": "data:text/html,hi", "text": "hello"},
        raising=False,
    )
    assert session.webview_text() == {"url": "data:text/html,hi", "text": "hello"}


def test_type_text_uses_frida_insert_with_read_back(tmp_path):
    session, sock = _session(tmp_path)
    result = session.type_text("bet50", "Username")
    assert result["ok"] and result["read_back"] == "bet50"
    bridge = session.bridge()
    assert bridge.typed == [("0x1", "bet50")]
    assert sock.typed == []  # the sock clipboard is no longer the typing path


def test_type_text_unknown_label_is_error_with_elements_attached(tmp_path):
    session, _ = _session(tmp_path)
    result = session.type_text("x", "NoSuchField")
    assert "error" in result and result.get("elements") is not None


def test_type_text_read_back_mismatch_is_error(tmp_path):
    session, _ = _session(tmp_path)
    session.bridge().fail_read_back = True  # insert ran, field did not retain
    result = session.type_text("bet50", "Username")
    assert "typing not verified" in result["error"]


def test_key_still_passes_through(tmp_path):
    session, sock = _session(tmp_path)
    assert session.key("home")["ok"] and sock.keys == ["home"]


def test_tool_boundary_returns_error_dict_with_diagnosis(tmp_path):
    from dokimos.env.frida import FridaError

    class ExplodingBridge(FakeBridge):
        def elements(self):
            raise FridaError("boom", diagnosis="the guest may be mid-boot")

    session = VmSession(
        sock_factory=lambda: FakeSock(),
        bridge_factory=lambda: ExplodingBridge(),
        ssh_factory=lambda: FakeSshStub(),
        screen_guard_factory=lambda: NullGuard(),
        scratch=tmp_path,
    )
    result = session.elements()  # must not raise through the tool boundary
    assert "boom" in result["error"] and "mid-boot" in result["diagnosis"]


def test_launch_dismisses_overlay_first(tmp_path, monkeypatch):
    import dokimos.mcp.session as session_mod

    session, sock = _session(tmp_path)
    session.bridge().frontmost = "com.example.app"  # phase 2 verify: happy path
    monkeypatch.setattr(
        session_mod,
        "dismiss_setup_overlay",
        lambda bridge, s, **kw: {"dismissed": True, "presented": False},
    )
    launched = {}
    monkeypatch.setattr(
        session_mod,
        "launch_app",
        lambda ssh, bundle_id, frida_host=None, **kw: (
            launched.update(bundle=bundle_id) or {"route": "uiopen"}
        ),
    )
    result = session.launch("com.example.app")
    assert result["ok"] and result["overlay"] == {"dismissed": True, "presented": False}
    assert launched["bundle"] == "com.example.app"


def test_launch_clears_grounding_for_fractional_taps(tmp_path):
    session, sock = _session(tmp_path)
    session.elements()
    assert session.tap(0.5, 0.5)["ok"]  # grounded by the elements() read
    session.bridge().frontmost = "com.dokimos.other"  # phase 2 verify: happy path
    assert session.launch("com.dokimos.other")["ok"]
    refused = session.tap(0.5, 0.5)
    assert "error" in refused and "refused" in refused["error"]
    assert len(sock.taps) == 1  # only the pre-launch tap landed


def test_launch_falls_back_to_frida_spawn(tmp_path, monkeypatch):
    """The rollback golden's uiopen is dead (rc 0, no process ever spawns): the session threads the
    bridge's frida host into launch_app so the spawn fallback can fire, and
    the tool response reports the route that actually launched the app."""
    import dokimos.env.guest as guest_mod
    import dokimos.mcp.session as session_mod

    class JumpClock:
        # every monotonic read jumps past any verify deadline; sleep is a
        # no-op — the fallback poll resolves instantly, no wall time burned
        def __init__(self):
            self.now = 0.0

        def monotonic(self):
            self.now += 100.0
            return self.now

        def sleep(self, _secs):
            pass

    monkeypatch.setattr(guest_mod, "time", JumpClock())
    monkeypatch.setattr(
        session_mod,
        "dismiss_setup_overlay",
        lambda bridge, s, **kw: {"dismissed": True, "presented": False},
    )

    class SpawnHost:
        def __init__(self):
            self.spawned: list[list[str]] = []
            self.resumed: list[int] = []

        def spawn(self, programs):
            self.spawned.append(list(programs))
            return 99

        def resume(self, pid):
            self.resumed.append(pid)

    class PsEmptySsh(FakeSshStub):
        def run(self, cmd, timeout=None):
            self.commands.append(cmd)
            if "ps ax" in cmd:
                return 0, "", ""  # uiopen rc 0 but nothing ever spawns
            return 0, "", ""

    class BridgeWithHost(FakeBridge):
        def __init__(self, host):
            super().__init__()
            self.host = host
            self.frontmost = "com.example.app"  # phase 2 verify: no recovery re-spawn

    device = SpawnHost()
    session = VmSession(
        sock_factory=lambda: FakeSock(),
        bridge_factory=lambda: BridgeWithHost(device),
        ssh_factory=lambda: PsEmptySsh(),
        scratch=tmp_path,
        screen_guard_factory=lambda: NullGuard(),
    )
    result = session.launch("com.example.app")
    assert result["ok"] and result["route"] == "frida-spawn"
    assert device.spawned == [["com.example.app"]]
    assert device.resumed == [99]


class ConvergingBridge(FakeBridge):
    """Frontmost reports SpringBoard for the first `misses` classify reads,
    then the target bundle — recovery must press + relaunch to get there."""

    def __init__(self, bundle, misses=1):
        super().__init__()
        self._bundle, self._misses = bundle, misses

    def frontmost_bundle_id(self):
        if self._misses > 0:
            self._misses -= 1
            return "com.apple.springboard"
        return self._bundle


class ParkedSock:
    def key(self, name):
        raise SocketError("vphone.sock call key failed", diagnosis="parked queue")

    def tap(self, *a):
        raise AssertionError("launch must not tap")

    def swipe(self, *a, ms=300):
        raise AssertionError("launch must not swipe")

    def type(self, text):
        raise AssertionError("launch must not type")

    def screenshot(self, path=None):
        raise AssertionError("launch must not screenshot")


class PsHitSsh(FakeSshStub):
    """The degraded path's liveness probe: `ps ax | grep` finds the app."""

    def run(self, cmd, timeout=None):
        self.commands.append(cmd)
        if "ps ax" in cmd:
            return 0, "12345 ??  /var/containers/Bundle/Application/UUID/App.app/app", ""
        if cmd.startswith("notifyutil"):
            return 0, "com.apple.springboard.hasBlankedScreen 0\n", ""
        return 0, "", ""


class UiopenDeadSsh(FakeSshStub):
    """uiopen exits nonzero AND no frida host — both routes dead."""

    def run(self, cmd, timeout=None):
        self.commands.append(cmd)
        if "uiopen" in cmd:
            return 1, "", "FrontBoard went away"
        if cmd.startswith("notifyutil"):
            return 0, "com.apple.springboard.hasBlankedScreen 0\n", ""
        return 0, "", ""


def _launch_session(tmp_path, bridge, sock=None, ssh=None):
    sock = sock if sock is not None else FakeSock()
    session = VmSession(
        sock_factory=lambda: sock,
        bridge_factory=lambda: bridge,
        ssh_factory=lambda: ssh if ssh is not None else FakeSshStub(),
        scratch=tmp_path,
        screen_guard_factory=lambda: NullGuard(),
    )
    return session, sock


def test_launch_healthy_path_never_touches_sock(tmp_path, monkeypatch):
    import dokimos.mcp.session as session_mod

    monkeypatch.setattr(
        session_mod,
        "dismiss_setup_overlay",
        lambda bridge, s, **kw: {"dismissed": True, "presented": False},
    )
    monkeypatch.setattr(session_mod, "_RECOVERY_SETTLE", 0.0)
    session, sock = _session(tmp_path)  # FakeBridge frontmost: fixturev2
    result = session.launch("com.dokimos.fixturev2")
    assert result["ok"] and "degraded" not in result
    assert result["screen"]["frontmost"] == "com.dokimos.fixturev2"
    assert sock.keys == []  # phase 2 verified — convergence never ran


def test_launch_recovers_with_blind_presses_when_not_frontmost(tmp_path, monkeypatch):
    import dokimos.mcp.session as session_mod

    monkeypatch.setattr(
        session_mod,
        "dismiss_setup_overlay",
        lambda bridge, s, **kw: {"dismissed": True, "presented": False},
    )
    monkeypatch.setattr(session_mod, "_RECOVERY_SETTLE", 0.0)
    session, sock = _launch_session(tmp_path, ConvergingBridge("com.example.app", misses=1))
    result = session.launch("com.example.app")
    assert result["ok"] and "degraded" not in result
    assert sock.keys == ["home", "home"]  # blind bounded presses, actuation only
    assert result["screen"]["frontmost"] == "com.example.app"


def test_launch_degrades_honestly_when_sock_parked(tmp_path, monkeypatch):
    import dokimos.mcp.session as session_mod

    monkeypatch.setattr(
        session_mod,
        "dismiss_setup_overlay",
        lambda bridge, s, **kw: {"dismissed": False, "presented": None},
    )
    monkeypatch.setattr(session_mod, "_RECOVERY_SETTLE", 0.0)
    bridge = ConvergingBridge("com.example.app", misses=99)  # frontmost never matches
    session, _ = _launch_session(tmp_path, bridge, sock=ParkedSock(), ssh=PsHitSsh())
    result = session.launch("com.example.app")
    assert result["ok"] is True  # ps proves the process exists — phase 1 launched it
    assert result["degraded"] == "screen/input unavailable — not drivable"
    assert result["route"] == "uiopen"


def test_launch_both_routes_dead_still_errors(tmp_path, monkeypatch):
    import dokimos.mcp.session as session_mod

    monkeypatch.setattr(
        session_mod,
        "dismiss_setup_overlay",
        lambda bridge, s, **kw: {"dismissed": True, "presented": False},
    )
    session, _ = _launch_session(tmp_path, FakeBridge(), ssh=UiopenDeadSsh())
    result = session.launch("com.example.app")
    assert "error" in result and "uiopen" in result["error"]


def test_tap_element_miss_carries_last_rows_and_taps_nothing(tmp_path):
    session, sock = _session(tmp_path)
    session.elements()  # seed the last-read rows the miss path carries for triage
    result = session.tap_element("Nope")
    assert "error" in result and "diagnosis" in result
    assert result["elements"][0]["label"] == "Login"
    assert sock.taps == []


def test_usage_counters_and_ceiling(tmp_path):
    from dokimos.config import DokimosConfig

    cfg = DokimosConfig(agent_run_max_reads=2)  # everything else default
    sock, bridge = FakeSock(), FakeBridge()
    session = VmSession(
        sock_factory=lambda: sock,
        bridge_factory=lambda: bridge,
        ssh_factory=lambda: FakeSshStub(),
        screen_guard_factory=lambda: NullGuard(),
        scratch=tmp_path,
        config=cfg,
    )
    session.elements()
    session.elements()
    assert session.usage()["reads"] == 2
    refused = session.elements()  # third read: spent 2 >= ceiling 2 — refused, no work done
    assert "budget exhausted" in refused["error"] and "reads 2/2" in refused["error"]


@pytest.mark.parametrize(
    ("collector", "command", "rc", "stdout", "stderr"),
    [
        ("os_arch", "uname -sm", 0, "Darwin arm64", ""),
        ("disk_capacity", "df -k /", 1, "", "synthetic guest disk query failure"),
    ],
)
def test_capture_writes_run_evidence_and_returns_no_output(
    tmp_path, collector, command, rc, stdout, stderr
):
    ssh = Mock()
    ssh.run.return_value = (rc, stdout, stderr)
    session = VmSession(ssh_factory=lambda: ssh)
    session._run_dir = tmp_path

    result = session.capture(collector, "../probe;synthetic")

    ssh.run.assert_called_once_with(command, timeout=20.0)
    assert result == {
        "ok": rc == 0,
        "rc": rc,
        "evidence": "evidence/agent/capture-.._probe_synthetic.txt",
    }
    blob = (tmp_path / result["evidence"]).read_text()
    assert blob == (f"$ {command}\n[rc={rc}]\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}\n")


def test_capture_rejects_unknown_collector_before_ssh(tmp_path):
    ssh_factory = Mock()
    session = VmSession(ssh_factory=ssh_factory)
    session._run_dir = tmp_path

    result = session.capture("os_arch; echo synthetic", "probe")

    assert "error" in result and "diagnosis" in result
    ssh_factory.assert_not_called()
    assert not (tmp_path / "evidence").exists()


def test_capture_preserves_ssh_diagnosis_without_publishing_evidence(tmp_path):
    ssh = Mock()
    ssh.run.side_effect = SshError("SSH failed", diagnosis="synthetic transport failure")
    session = VmSession(ssh_factory=lambda: ssh)
    session._run_dir = tmp_path

    result = session.capture("os_arch", "probe")

    assert result == {"error": "SSH failed", "diagnosis": "synthetic transport failure"}
    assert not (tmp_path / "evidence").exists()


def test_capture_can_repeat_a_name_at_the_filesystem_limit(tmp_path):
    session, _ = _session(tmp_path)
    run_dir = tmp_path / "assess-run"
    run_dir.mkdir()
    session._run_dir = run_dir
    name_limit = os.pathconf(run_dir, "PC_NAME_MAX")
    name = "x" * (name_limit - len("capture-.txt"))
    session.ssh().run = Mock(side_effect=[(0, label, "") for label in ("first", "second", "third")])

    first = session.capture("os_arch", name)
    second = session.capture("os_arch", name)
    third = session.capture("os_arch", name)

    assert first["evidence"] == f"evidence/agent/capture-{name}.txt"
    assert len({result["evidence"] for result in (first, second, third)}) == 3
    for result, label in ((first, "first"), (second, "second"), (third, "third")):
        assert f"--- stdout ---\n{label}\n" in (run_dir / result["evidence"]).read_text()


def test_screenshot_lands_in_run_evidence_when_active(tmp_path):
    session, _ = _session(tmp_path)
    session._run_dir = tmp_path / "assess-run"
    session._run_dir.mkdir()
    result = session.screenshot()
    assert result["evidence"].startswith("evidence/agent/screenshot-")
    assert (session._run_dir / result["evidence"]).exists()


def _budgeted_session(tmp_path, **limits):
    from dokimos.config import DokimosConfig

    sock, bridge = FakeSock(), FakeBridge()
    session = VmSession(
        sock_factory=lambda: sock,
        bridge_factory=lambda: bridge,
        ssh_factory=lambda: FakeSshStub(),
        screen_guard_factory=lambda: NullGuard(),
        scratch=tmp_path,
        config=DokimosConfig(**limits),
    )
    return session, sock, bridge


def test_mutating_verbs_refused_once_budget_exhausted(tmp_path):
    # Ceiling 0 on reads: any spent >= 0 -> refused before ANY work, so a
    # looping agent cannot sidestep the budget via swipe/type_text/key.
    session, sock, bridge = _budgeted_session(tmp_path, agent_run_max_reads=0)
    for refused in (
        session.swipe(0.5, 0.8, 0.5, 0.2),
        session.type_text("bet50", "Username"),
        session.key("home"),
    ):
        assert "budget exhausted" in refused["error"]
    assert not (sock.swipes or sock.keys or sock.taps or sock.typed)
    assert bridge.typed == []  # type_text never reached focus_insert


def test_mutating_verbs_pass_through_with_default_ceilings(tmp_path):
    session, sock, bridge = _budgeted_session(tmp_path)  # 400/200/3600
    session.elements()  # ground the fractional swipe
    assert session.swipe(0.5, 0.9, 0.5, 0.1)["ok"]
    assert session.type_text("bet50", "Username")["ok"]
    assert session.key("home")["ok"]
    assert sock.swipes and bridge.typed == [("0x1", "bet50")] and sock.keys == ["home"]


def test_ensure_readopt_does_not_launder_run_usage(tmp_path):
    # Usage is keyed to the RUN, not the VM: vm_ensure adopts a new VM
    # without starting a run, so an agent that hit a ceiling must not get
    # fresh counters against the still-open run.
    session, _, _ = _budgeted_session(tmp_path)
    session._adopt("vm-a", "1.2.3.4")
    session._run_dir = tmp_path / "assess-run"  # test seam: install sets this
    session._run_dir.mkdir()
    session.elements()
    session.elements()
    assert session.usage()["reads"] == 2
    session._adopt("vm-b", "5.6.7.8")  # what ensure() does — no new run
    assert session.usage()["reads"] == 2


def test_adopt_closes_the_cached_bridge_before_clearing(tmp_path):
    sock = FakeSock()
    made = iter([FakeBridge(), FakeBridge()])
    session = VmSession(
        sock_factory=lambda: sock,
        bridge_factory=lambda: next(made),
        ssh_factory=lambda: FakeSshStub(),
        scratch=tmp_path,
        screen_guard_factory=lambda: NullGuard(),
    )
    old_bridge = session.bridge()
    session._adopt("vm-b", "5.6.7.8")
    assert old_bridge.closed == 1, "the old VM's sessions were detached"
    new_bridge = session.bridge()
    assert new_bridge is not old_bridge and new_bridge.closed == 0


def test_adopt_without_a_built_bridge_still_works(tmp_path):
    session, _ = _session(tmp_path)
    session._adopt("vm-a", "1.2.3.4")  # bridge never built — must be a no-op
    assert session.bridge().closed == 0


def test_default_bridge_wiring_passes_the_session_ssh(tmp_path, monkeypatch):
    import dokimos.mcp.session as session_mod

    recorded = {}

    def recording_bridge(ip, cfg, *, ssh=None):
        recorded["ip"], recorded["ssh"] = ip, ssh
        return FakeBridge()

    monkeypatch.setattr(session_mod, "_real_bridge", recording_bridge)
    the_ssh = FakeSshStub()
    session = VmSession(
        ssh_factory=lambda: the_ssh,
        screen_guard_factory=lambda: NullGuard(),
        scratch=tmp_path,
    )
    session._adopt("vm-a", "1.2.3.4")
    session.bridge()
    assert recorded["ip"] == "1.2.3.4"
    assert recorded["ssh"] is the_ssh
    assert session.ssh() is the_ssh, "one ssh handle, shared — not a second one"


def test_real_bridge_builds_over_forward_and_ssh_seam(monkeypatch):
    import dokimos.env.frida as frida_mod
    import dokimos.mcp.session as session_mod
    from dokimos.config import DokimosConfig

    fake_host = object()
    monkeypatch.setattr(frida_mod, "ForwardedFrida", lambda ip, cfg: fake_host)
    built = {}
    monkeypatch.setattr(
        session_mod,
        "ElementBridge",
        lambda host, *, ssh=None: built.update(host=host, ssh=ssh),
    )
    session_mod._real_bridge("1.2.3.4", DokimosConfig(), ssh="ssh-obj")
    assert built == {"host": fake_host, "ssh": "ssh-obj"}


def test_install_starts_a_fresh_budget_for_the_new_run(tmp_path, monkeypatch):
    from types import SimpleNamespace

    import dokimos.pipeline.install as install_mod

    session, _, _ = _budgeted_session(tmp_path)
    session._adopt("vm-a", "1.2.3.4")
    session.elements()
    session.elements()
    assert session.usage()["reads"] == 2

    outcome = SimpleNamespace(
        vm_name="vm-b",
        guest_ip="5.6.7.8",
        run_dir=tmp_path / "assess-run-2",
        manifest_path=tmp_path / "assess-run-2" / "manifest.json",
        traffic_verified=True,
    )
    monkeypatch.setattr(install_mod, "run_install", lambda ipa, cfg, vm_name=None: outcome)
    assert session.install(Path("app.ipa"))["status"] == "installing"
    session._install_thread.join(timeout=10)
    status = session.vm_status()
    assert status["status"] == "ready" and status["vm"] == "vm-b"
    assert session.usage()["reads"] == 0  # a new run legitimately restarts it


def test_install_is_one_flight_while_busy(tmp_path, monkeypatch):
    import threading as threading_mod
    from types import SimpleNamespace

    import dokimos.pipeline.install as install_mod
    from dokimos.mcp.session import VmSession

    release = threading_mod.Event()

    def slow_install(ipa, cfg, vm_name=None):
        release.wait(timeout=10)
        return SimpleNamespace(
            vm_name="vm-b",
            guest_ip="5.6.7.8",
            run_dir=tmp_path / "assess-run-2",
            manifest_path=tmp_path / "assess-run-2" / "manifest.json",
            traffic_verified=True,
        )

    monkeypatch.setattr(install_mod, "run_install", slow_install)
    session = VmSession(scratch=tmp_path)
    assert session.install(Path("app.ipa"))["status"] == "installing"
    assert session.vm_status() == {"status": "installing"}
    assert session.install(Path("app.ipa"))["status"] == "busy"
    release.set()
    session._install_thread.join(timeout=10)
    assert session.vm_status()["status"] == "ready"


def test_install_failure_surfaces_diagnosis_via_vm_status(tmp_path, monkeypatch):
    import dokimos.pipeline.install as install_mod
    from dokimos.mcp.session import VmSession

    class Boom(Exception):
        diagnosis = "the fix"

    def failing(ipa, cfg, vm_name=None):
        raise Boom("install exploded")

    monkeypatch.setattr(install_mod, "run_install", failing)
    session = VmSession(scratch=tmp_path)
    assert session.install(Path("app.ipa"))["status"] == "installing"
    session._install_thread.join(timeout=10)
    status = session.vm_status()
    assert status["status"] == "failed"
    assert "Boom" in status["error"]
    assert status["diagnosis"] == "the fix"


def test_install_failure_payload_lists_running_vms(tmp_path, monkeypatch):
    # Final review M1: _install's except arm mirrors _provision's — a guard
    # refusal (ProvisioningError with running_vms) surfaces the structured
    # list, not just names inside the error string.
    import dokimos.pipeline.install as install_mod
    from dokimos.env.provisioning import ProvisioningError
    from dokimos.mcp.session import VmSession

    def blocked(ipa, cfg, vm_name=None):
        raise ProvisioningError(
            "refusing to install while other VMs are running: assess-stale-1",
            diagnosis="run `dokimos env clean`",
            running_vms=["assess-stale-1"],
        )

    monkeypatch.setattr(install_mod, "run_install", blocked)
    session = VmSession(scratch=tmp_path)
    assert session.install(Path("app.ipa"))["status"] == "installing"
    session._install_thread.join(timeout=10)
    status = session.vm_status()
    assert status["status"] == "failed"
    assert status["running_vms"] == ["assess-stale-1"]


def test_ensure_refuses_while_install_thread_is_live(tmp_path, monkeypatch):
    import threading as threading_mod
    from types import SimpleNamespace

    import dokimos.pipeline.install as install_mod
    from dokimos.mcp.session import VmSession

    release = threading_mod.Event()

    def slow_install(ipa, cfg, vm_name=None):
        release.wait(timeout=10)
        return SimpleNamespace(
            vm_name="vm-b",
            guest_ip="5.6.7.8",
            run_dir=tmp_path / "assess-run-2",
            manifest_path=tmp_path / "assess-run-2" / "manifest.json",
            traffic_verified=True,
        )

    monkeypatch.setattr(install_mod, "run_install", slow_install)
    session = VmSession(scratch=tmp_path)
    assert session.install(Path("app.ipa"))["status"] == "installing"
    refused = session.ensure()  # concurrent ensure must not start a provision
    assert refused["status"] == "busy" and "install" in refused["hint"]
    assert session._vm_provision_thread is None
    release.set()
    session._install_thread.join(timeout=10)
    assert session.vm_status()["status"] == "ready"


def test_ensure_clears_a_stale_install_failure_from_vm_status(tmp_path, monkeypatch):
    import dokimos.env.lifecycle as lifecycle_mod
    import dokimos.env.screen as screen_mod
    import dokimos.mcp.session as session_mod
    from dokimos.mcp.session import VmSession

    monkeypatch.setattr(
        lifecycle_mod,
        "clone_for_assessment",
        lambda vphone, cfg, label, run_logs=None: ("vm-c", "9.9.9.9"),
    )
    monkeypatch.setattr(screen_mod, "converge_home", lambda sock, settle=2.0: None)
    monkeypatch.setattr(
        session_mod,
        "dismiss_setup_overlay",
        lambda bridge, sock: {"dismissed": False, "presented": None},
    )
    session = VmSession(
        sock_factory=lambda: FakeSock(),
        bridge_factory=lambda: FakeBridge(),
        ssh_factory=lambda: FakeSshStub(),
        screen_guard_factory=lambda: NullGuard(),
        scratch=tmp_path,
    )
    session._install_result = {  # a failed install from a previous flight
        "status": "failed",
        "error": "Boom: old run",
        "diagnosis": "stale",
    }
    assert session.ensure()["status"] == "provisioning"
    session._vm_provision_thread.join(timeout=10)
    status = session.vm_status()  # the fresh provision, not the stale failure
    assert status["status"] == "ready" and status["vm"] == "vm-c"


def test_type_text_empty_text_is_refused(tmp_path):
    # "" verifies trivially ("" in read_back is always True) — refuse up front.
    session, _, _ = _budgeted_session(tmp_path)
    result = session.type_text("", "Username")
    assert "error" in result and "empty" in result["error"]
    assert "diagnosis" in result
    assert session.bridge().typed == []  # nothing was inserted


def test_type_text_miss_attaches_the_fresh_rows_not_stale(tmp_path):
    from dokimos.env.elements import Element

    session, _, _ = _budgeted_session(tmp_path)
    session.elements()  # seed stale rows (Login / Username)
    session.bridge().rows = [
        Element(
            label="Fresh",
            cls="Button",
            frame=(10.0, 10.0, 50.0, 30.0),
            depth=3,
            hidden=False,
            ptr="0x2",
        )
    ]  # the screen changed between the read and the type
    result = session.type_text("x", "NoSuchField")
    assert "error" in result
    assert [row["label"] for row in result["elements"]] == ["Fresh"]


class NullGuard:
    """Existing session tests: screen-state convergence is not under test —
    inject a no-op so the real ScreenGuard never runs (its luminance read
    needs decodable frames the fakes do not carry)."""

    def before_input(self):
        return None

    def report_effect(self, ok):
        return None


class RecordingGuard:
    def __init__(self):
        self.before = 0
        self.effects: list[bool] = []

    def before_input(self):
        self.before += 1

    def report_effect(self, ok):
        self.effects.append(ok)


def test_screen_guard_fires_on_every_input_tool(tmp_path):
    # Every input tool converges the screen state first.
    from dokimos.env.screen import ScreenGuard  # noqa: F401 — the default wiring

    guard = RecordingGuard()
    sock, bridge = FakeSock(), FakeBridge()
    session = VmSession(
        sock_factory=lambda: sock,
        bridge_factory=lambda: bridge,
        ssh_factory=lambda: FakeSshStub(),
        scratch=tmp_path,
        screen_guard_factory=lambda: guard,
    )
    session._adopt("vm-g", "1.2.3.4")  # noqa: SLF001 — same seam the tests above use
    session.elements()  # ground the fractional taps
    session.tap(0.5, 0.5)
    session.swipe(0.2, 0.5, 0.8, 0.5)
    session.type_text("probe", "Login")
    session.tap_element("Login")
    session.bridge().frontmost = "com.example.app"  # healthy launch: reports effect True
    session.launch("com.example.app")
    assert guard.before == 4  # the input tools converge first; launch-first launch
    assert guard.effects and guard.effects[-1] is True


def test_ensure_failure_payload_lists_running_vms(tmp_path, monkeypatch):
    import dokimos.env.lifecycle as lifecycle_mod
    from dokimos.env.provisioning import ProvisioningError
    from dokimos.mcp.session import VmSession

    def blocked(vphone, cfg, label, run_logs=None):
        raise ProvisioningError(
            "refusing to clone while other VMs are running: assess-stale-1",
            diagnosis="run `dokimos env clean`",
            running_vms=["assess-stale-1"],
        )

    monkeypatch.setattr(lifecycle_mod, "clone_for_assessment", blocked)
    session = VmSession(scratch=tmp_path)
    assert session.ensure()["status"] == "provisioning"
    session._vm_provision_thread.join(timeout=10)
    status = session.vm_status()
    assert status["status"] == "failed"
    assert status["running_vms"] == ["assess-stale-1"]


class _RebindSsh:
    def run(self, command: str, timeout: float | None = None):
        return 0, "out", ""


class _RebindLocator:
    def __init__(self, vphone, vm_root):
        pass

    def resolve(self, name: str, log_path, timeout: float = 180) -> str:
        return "192.168.64.7"


def _rebind_session(tmp_path, monkeypatch, held: list[str]) -> "VmSession":
    import dokimos.mcp.session as session_mod
    from dokimos.config import DokimosConfig

    (tmp_path / "VMs" / "assess-x").mkdir(parents=True, exist_ok=True)
    (tmp_path / "VMs" / "assess-x" / "Disk.img").write_bytes(b"")
    monkeypatch.setattr(
        session_mod, "foreign_running_vms", lambda root, golden, runner=None: list(held)
    )
    monkeypatch.setattr(session_mod, "vm_image_held", lambda vm_dir, runner=None: True)
    monkeypatch.setattr("dokimos.env.guest.GuestLocator", _RebindLocator)
    runs = tmp_path / "runs"
    (runs / "assess-app-0").mkdir(parents=True, exist_ok=True)
    (runs / "assess-app-0" / "meta.json").write_text('{"vm_name": "other-vm"}')
    (runs / "assess-app-1").mkdir(exist_ok=True)
    (runs / "assess-app-1" / "meta.json").write_text('{"vm_name": "assess-x"}')
    monkeypatch.setattr(session_mod, "_runs_root", lambda: runs)
    # Brief deviation 1: pin vphone_root to tmp_path — load_config() defaults it
    # to ~/.vphone (or VPHONE_ROOT env), where no assess-x bundle exists and the
    # running-VM check would refuse.
    return VmSession(
        scratch=tmp_path,
        ssh_factory=_RebindSsh,
        config=DokimosConfig(vphone_root=tmp_path),
    )


def test_rebind_adopts_single_running_vm_and_recovers_run_dir(tmp_path, monkeypatch):
    session = _rebind_session(tmp_path, monkeypatch, held=["assess-x"])
    result = session.rebind()
    assert result["ok"] is True
    assert result["vm"] == "assess-x" and result["ip"] == "192.168.64.7"
    assert result["run_dir_recovered"] is True
    assert result["run_dir"].endswith("assess-app-1")
    # Evidence continues landing in the recovered run, not scratch:
    cap = session.capture("os_arch", "probe")
    assert cap["ok"] is True
    # Brief deviation 2: capture() returns a run-SCOPED ref (pinned by
    # test_capture_writes_run_evidence_and_returns_no_output), never a path
    # containing the run name — assert the ref plus the on-disk artifact.
    assert cap["evidence"] == "evidence/agent/capture-probe.txt"
    artifact = tmp_path / "runs" / "assess-app-1" / "evidence" / "agent" / "capture-probe.txt"
    assert artifact.is_file()


def test_rebind_keeps_previous_artifacts_and_returns_the_new_paths(tmp_path, monkeypatch):
    first = _rebind_session(tmp_path, monkeypatch, held=["assess-x"])
    second = _rebind_session(tmp_path, monkeypatch, held=["assess-x"])
    assert first.rebind()["ok"] and second.rebind()["ok"]
    run_dir = tmp_path / "runs" / "assess-app-1"

    first.ssh().run = Mock(side_effect=[(0, "first", ""), (0, "repeated", "")])
    second.ssh().run = Mock(return_value=(0, "rebound", ""))
    captured = first.capture("os_arch", "probe")
    repeated = first.capture("os_arch", "probe")
    rebound = second.capture("os_arch", "probe")

    assert captured["evidence"] == "evidence/agent/capture-probe.txt"
    assert len({result["evidence"] for result in (captured, repeated, rebound)}) == 3
    for result, label in ((captured, "first"), (repeated, "repeated"), (rebound, "rebound")):
        assert f"--- stdout ---\n{label}\n" in (run_dir / result["evidence"]).read_text()


def test_screenshot_and_read_paths_are_unique_across_sessions(tmp_path, monkeypatch):
    run_dir = tmp_path / "assess-run"
    run_dir.mkdir()
    first, first_sock = _session(tmp_path)
    second, second_sock = _session(tmp_path)
    first._run_dir = second._run_dir = run_dir
    monkeypatch.setattr(first_sock, "screenshot", lambda path: Path(path).write_bytes(b"first"))
    monkeypatch.setattr(second_sock, "screenshot", lambda path: Path(path).write_bytes(b"second"))
    first.bridge().webview_text = lambda: {"url": "data:,first", "text": "first"}
    second.bridge().webview_text = lambda: {"url": "data:,second", "text": "second"}

    first_results = first.screenshot(), first.elements(), first.webview_text()
    second_results = second.screenshot(), second.elements(), second.webview_text()

    assert len({result["evidence"] for result in (*first_results, *second_results)}) == 6
    for results, label in ((first_results, "first"), (second_results, "second")):
        shot, elements, webview = results
        assert Path(shot["path"]) == run_dir / shot["evidence"]
        assert Path(shot["path"]).read_bytes() == label.encode()
        assert '"label": "Login"' in (run_dir / elements["evidence"]).read_text()
        assert f'"text": "{label}"' in (run_dir / webview["evidence"]).read_text()


def test_pruning_defers_during_guest_evidence_reads(tmp_path, monkeypatch):
    store = RunStore(tmp_path / "runs")
    session, _ = _session(tmp_path)
    session._run_dir = store.create("fixture").root
    bridge = session.bridge()
    rows = bridge.elements()

    def observe(result):
        with pytest.raises(RunStoreBusy), store.pruning():
            pass
        return result

    monkeypatch.setattr(bridge, "elements", lambda: observe(rows))
    monkeypatch.setattr(
        bridge, "webview_text", lambda: observe({"text": "synthetic"}), raising=False
    )
    monkeypatch.setattr(session.ssh(), "run", lambda *a, **k: observe((0, "synthetic", "")))

    for result in (
        session.capture("os_arch", "probe"),
        session.elements(),
        session.webview_text(),
    ):
        assert (session._run_dir / result["evidence"]).is_file()


def test_failed_screenshot_does_not_publish_partial_evidence(tmp_path, monkeypatch):
    session, sock = _session(tmp_path)
    session._run_dir = tmp_path / "assess-run"
    session._run_dir.mkdir()

    def fail_after_partial_write(path):
        Path(path).write_bytes(b"partial png")
        raise SocketError("synthetic screenshot failure")

    monkeypatch.setattr(sock, "screenshot", fail_after_partial_write)

    result = session.screenshot()

    assert "error" in result and "evidence" not in result
    assert not list((session._run_dir / "evidence" / "agent").iterdir())


def test_evidence_writer_does_not_recreate_a_pruned_run(tmp_path):
    session, _ = _session(tmp_path)
    session._run_dir = tmp_path / "assess-pruned"

    result = session.screenshot()

    assert "error" in result and not session._run_dir.exists()


def test_rebind_is_idempotent(tmp_path, monkeypatch):
    session = _rebind_session(tmp_path, monkeypatch, held=["assess-x"])
    assert session.rebind()["ok"] is True
    assert session.rebind()["ok"] is True


def test_rebind_ambiguous_lists_candidates(tmp_path, monkeypatch):
    session = _rebind_session(tmp_path, monkeypatch, held=["assess-x", "assess-y"])
    result = session.rebind()
    assert result.get("ok") is not True
    assert result["running_vms"] == ["assess-x", "assess-y"]


def test_rebind_nothing_running_errors_with_hint(tmp_path, monkeypatch):
    session = _rebind_session(tmp_path, monkeypatch, held=[])
    result = session.rebind()
    assert result.get("ok") is not True
    assert "vm_ensure" in result["diagnosis"]


def test_rebind_explicit_name_must_be_running(tmp_path, monkeypatch):
    import dokimos.mcp.session as session_mod

    session = _rebind_session(tmp_path, monkeypatch, held=["assess-x"])
    monkeypatch.setattr(session_mod, "vm_image_held", lambda vm_dir, runner=None: False)
    result = session.rebind("assess-x")
    assert result.get("ok") is not True
    assert "not a running" in result["error"]


def test_rebind_refused_while_provisioning(tmp_path, monkeypatch):
    session = _rebind_session(tmp_path, monkeypatch, held=["assess-x"])
    monkeypatch.setattr(type(session), "_provisioning_busy", lambda self: True, raising=True)
    result = session.rebind()
    assert result.get("ok") is not True
    assert "refused" in result["error"]


def test_rebind_same_vm_keeps_usage_counters(tmp_path, monkeypatch):
    # Review F1: usage is keyed to the RUN (the _adopt invariant) — a LIVE
    # session mid-run must not rebind the VM it already holds for fresh budget.
    session = _rebind_session(tmp_path, monkeypatch, held=["assess-x"])
    assert session.rebind()["ok"] is True
    session._usage["reads"] = 2  # test seam: reads spent mid-run
    result = session.rebind()  # same VM re-adopted
    assert result["ok"] is True
    assert "kept" in result["budget"]
    assert session.usage()["reads"] == 2


def test_rebind_new_vm_restarts_usage(tmp_path, monkeypatch):
    session = _rebind_session(tmp_path, monkeypatch, held=["assess-x"])
    assert session.rebind()["ok"] is True
    session._usage["reads"] = 2  # test seam: reads spent mid-run
    (tmp_path / "VMs" / "assess-y").mkdir(parents=True, exist_ok=True)
    (tmp_path / "VMs" / "assess-y" / "Disk.img").write_bytes(b"")
    result = session.rebind("assess-y")  # a different VM — lost-session story
    assert result["ok"] is True
    assert "restarted" in result["budget"]
    assert session.usage()["reads"] == 0


def test_recover_run_dir_prefers_newest_stamp_over_label(tmp_path, monkeypatch):
    # Review F2: run dirs are assess-<label>-<stamp>; the label sorts BEFORE
    # the stamp, so name-order would let a later-lexing older label win.
    import dokimos.mcp.session as session_mod
    from dokimos.mcp.session import _recover_run_dir

    runs = tmp_path / "runs"
    older = runs / "assess-zeta-20260915-010000"  # later-lexing label, older stamp
    newer = runs / "assess-alpha-20260916-230000"  # earlier-lexing label, newer stamp
    stampless = runs / "assess-zeta-backup"  # no stamp — sorts oldest
    for d in (older, newer, stampless):
        d.mkdir(parents=True)
        (d / "meta.json").write_text('{"vm_name": "assess-x"}')
    monkeypatch.setattr(session_mod, "_runs_root", lambda: runs)
    assert _recover_run_dir("assess-x") == newer


def test_recover_run_dir_skips_corrupt_meta(tmp_path, monkeypatch):
    # Review F3: non-dict JSON (or an unreadable meta) must skip the dir, not
    # blow up — the valid older run is still recovered.
    import dokimos.mcp.session as session_mod
    from dokimos.mcp.session import _recover_run_dir

    runs = tmp_path / "runs"
    corrupt = runs / "assess-app-20260916-230000"  # newer, but not a dict
    valid = runs / "assess-app-20260915-010000"
    corrupt.mkdir(parents=True)
    (corrupt / "meta.json").write_text('"just a string"')
    valid.mkdir()
    (valid / "meta.json").write_text('{"vm_name": "assess-x"}')
    monkeypatch.setattr(session_mod, "_runs_root", lambda: runs)
    assert _recover_run_dir("assess-x") == valid


def test_rebind_refuses_the_golden_vm(tmp_path, monkeypatch):
    # Review F4: the auto path excludes the golden (foreign_running_vms) — an
    # explicit name must not smuggle a running golden back in. The bundle is
    # made to LOOK running (dir + the always-True held stub) so only the
    # golden-name guard can refuse it.
    session = _rebind_session(tmp_path, monkeypatch, held=["assess-x"])
    golden_dir = tmp_path / "VMs" / "dokimos-golden"  # DokimosConfig default
    golden_dir.mkdir(parents=True, exist_ok=True)
    (golden_dir / "Disk.img").write_bytes(b"")
    result = session.rebind("dokimos-golden")
    assert result.get("ok") is not True
    assert "golden" in result["error"]
    assert "diagnosis" in result
    assert session._vm != "dokimos-golden"  # nothing was adopted


def test_rebind_clears_stale_async_results_from_vm_status(tmp_path, monkeypatch):
    # Final review F1: vm_status() checks the async result slots BEFORE the
    # session state, so a rebind that adopts without clearing them leaves the
    # dead flight's payload shadowing the rebound session forever.
    session = _rebind_session(tmp_path, monkeypatch, held=["assess-x"])
    session._install_result = {  # a failed install flight from before the rebind
        "status": "failed",
        "error": "Boom: install exploded",
        "diagnosis": "stale",
    }
    session._vm_provision_result = {
        "status": "failed",
        "error": "Boom: provision exploded",
        "diagnosis": "stale",
    }
    assert session.rebind()["ok"] is True
    status = session.vm_status()  # the rebound session, not the dead flight
    assert status == {"status": "ready", "vm": "assess-x", "ip": "192.168.64.7"}


# Integration tests for the default input guard


class FrameSock(FakeSock):
    """FakeSock whose screenshots decode — the real default guard's asleep
    oracle reads them. A solid non-black frame, or black when `black`."""

    def __init__(self, *, black=False):
        super().__init__()
        self._black = black

    def screenshot(self, path=None):
        if path is not None:
            import io

            from PIL import Image

            buf = io.BytesIO()
            Image.new("RGB", (64, 128), (0, 0, 0) if self._black else (60, 60, 60)).save(
                buf, format="PNG"
            )
            Path(path).write_bytes(buf.getvalue())
        return {"ok": True, "path": path}


def _default_guard_session(tmp_path, sock, bridge):
    """A session with fake handles and NO `screen_guard_factory`: the input
    tools run the real ScreenGuard, exactly as the MCP server builds it."""
    return VmSession(
        sock_factory=lambda: sock,
        bridge_factory=lambda: bridge,
        ssh_factory=lambda: FakeSshStub(),
        scratch=tmp_path,
    )


def test_input_tools_never_home_a_foregrounded_app(tmp_path):
    """Each MCP input tool delivers input without backgrounding the active app."""
    sock, bridge = FrameSock(), FakeBridge()
    session = _default_guard_session(tmp_path, sock, bridge)
    session.elements()  # grounds the fractional tools
    assert session.tap(0.5, 0.5)["ok"] is True
    assert session.swipe(0.1, 0.1, 0.2, 0.2)["ok"] is True
    assert session.type_text("alice", "Username")["ok"] is True
    assert session.tap_element("Login")["ok"] is True
    assert "home" not in sock.keys, f"the guard homed a foregrounded app: {sock.keys}"
    assert len(sock.taps) == 2 and len(sock.swipes) == 1
    assert bridge.typed == [("0x1", "alice")]


def test_input_tools_still_converge_on_springboard(tmp_path, monkeypatch):
    # SpringBoard frontmost (home): the guard converges — an awake frame is
    # unlocked with a swipe (the settle is patched out).
    monkeypatch.setattr("dokimos.env.screen.time.sleep", lambda s: None)
    sock, bridge = FrameSock(), FakeBridge()
    bridge.frontmost = "com.apple.springboard"
    session = _default_guard_session(tmp_path, sock, bridge)
    assert session.tap_element("Login")["ok"] is True
    assert sock.swipes, "the guard's converge unlocked with a swipe"
    assert sock.keys.count("home") == 0, "an awake screen is never woken with HOME"
    assert len(sock.taps) == 1


def test_discover_grounds_send_action_and_call():
    bridge = FakeBridge()
    session = VmSession(bridge_factory=lambda: bridge)
    assert session.send_action("menuTapped:")["error"].startswith("send-action refused")

    found = session.discover()
    assert found["controls"][0]["actions"][0]["selector"] == "menuTapped:"
    assert found["app_delegate_actions"] == ["applicationDidBecomeActive:"]

    assert session.send_action("menuTapped:")["ok"] is True
    assert bridge.sent_actions == [("0xc0", 64)]
    assert session.call("refreshAll")["ok"] is True
    assert bridge.called == [("0xdelegate", "refreshAll")]


def test_send_action_with_no_match_is_an_error_not_a_tap():
    bridge = FakeBridge()
    session = VmSession(bridge_factory=lambda: bridge)
    session.discover()
    result = session.send_action("nope:")
    assert "no control matches" in result["error"]
    assert bridge.sent_actions == []
