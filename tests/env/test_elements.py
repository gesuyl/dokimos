import pytest

from dokimos.env.elements import ELEMENTS_JS, Element, ElementBridge
from dokimos.env.frida import FridaError

DEFAULT_PAYLOAD = {
    "window": "UIWindow",
    "elements": [
        {
            "label": "Login",
            "cls": "SwiftUI.Button",
            "hidden": False,
            "depth": 4,
            "frame": {"x": 20, "y": 200, "w": 340, "h": 44},
        },
        {
            "label": None,
            "cls": "SwiftUI.Text",
            "hidden": False,
            "depth": 5,
            "frame": {"x": 20, "y": 100, "w": 340, "h": 20},
        },
    ],
}


class FakeApp:
    identifier = "com.dokimos.fixturev2"
    name = "VulnFixtureV2"


class FakeRpc:
    def __init__(self, payload):
        self.payload = payload

    def call(self, export, *args):
        assert export == "elements"
        return self.payload


class FakeSession:
    payload = DEFAULT_PAYLOAD

    def __init__(self):
        self.closed = False

    def rpc(self, js):
        assert "rpc.exports" in js and "elements" in js
        assert js == ELEMENTS_JS, "elements() must inject ELEMENTS_JS verbatim"
        return FakeRpc(self.payload)

    def close(self):
        self.closed = True


class FakeFrontmostHost:
    def __init__(self):
        self.sessions: list[FakeSession] = []

    def frontmost(self):
        return FakeApp()

    def attach(self, name):
        assert name == "VulnFixtureV2"
        session = FakeSession()
        self.sessions.append(session)
        return session


class NoneFrontmostHost:
    """Lock-screen stand-in: the device reports no foreground APPLICATION."""

    def frontmost(self):
        return None

    def attach(self, name):
        raise AssertionError(f"attach must not be reached (got {name!r})")


class FallbackApp:
    identifier = "com.dokimos.fixturev2"
    name = "VulnFixture V2"  # display name — not a process name


class FallbackHost:
    """frontmost name misses; the identifier's last path component attaches."""

    def __init__(self):
        self.tried: list[str] = []

    def frontmost(self):
        return FallbackApp()

    def attach(self, name):
        self.tried.append(name)
        if name != "fixturev2":
            raise FridaError(f"no running process matches {name!r}", diagnosis="miss")
        return FakeSession()


def test_frontmost_bundle_id():
    assert ElementBridge(FakeFrontmostHost()).frontmost_bundle_id() == "com.dokimos.fixturev2"


def test_bridge_exposes_wrapped_host():
    host = FakeFrontmostHost()
    assert ElementBridge(host).host is host


def test_frontmost_none_is_none():
    bridge = ElementBridge(NoneFrontmostHost())
    assert bridge.frontmost_bundle_id() is None
    with pytest.raises(FridaError) as exc:
        bridge.attach_frontmost()
    assert "unlock" in exc.value.diagnosis.lower()


def test_attach_frontmost_falls_back_to_identifier_last_component():
    host = FallbackHost()
    assert isinstance(ElementBridge(host).attach_frontmost(), FakeSession)
    assert host.tried == ["VulnFixture V2", "fixturev2"]


def test_elements_maps_rows_to_element_dataclass():
    host = FakeFrontmostHost()
    bridge = ElementBridge(host)
    elements = bridge.elements()
    assert elements[0] == Element(
        label="Login",
        cls="SwiftUI.Button",
        frame=(20.0, 200.0, 340.0, 44.0),
        depth=4,
        hidden=False,
    )
    assert not host.sessions[0].closed, "the session persists across reads"
    bridge.close()
    assert host.sessions[0].closed, "close() detaches the cached session"


def test_webview_text_passes_url_and_text(monkeypatch):
    # a host whose frontmost app's tree contains a WKWebView row, and whose
    # rpc answers the webviewText export — the bridge maps the payload through
    bridge = ElementBridge(FakeFrontmostHost())
    monkeypatch.setattr(
        ElementBridge,
        "elements",
        lambda self: [
            Element(
                label=None,
                cls="WKWebView",
                frame=(0, 40, 1290, 700),
                depth=6,
                hidden=False,
                ptr="0x1a",
            )
        ],
    )
    monkeypatch.setattr(
        ElementBridge,
        "_call",
        lambda self, export, *args: {"url": "data:text/html,hi", "text": "hello page"},
    )
    assert bridge.webview_text() == {"url": "data:text/html,hi", "text": "hello page"}


def test_webview_text_no_webview_is_error_not_raise(monkeypatch):
    bridge = ElementBridge(FakeFrontmostHost())
    monkeypatch.setattr(ElementBridge, "elements", lambda self: [])
    result = bridge.webview_text()
    assert "error" in result and "no WKWebView" in result["error"]


def test_tappable_finds_case_insensitive_label():
    bridge = ElementBridge(FakeFrontmostHost())
    found = bridge.tappable("login")
    assert found is not None and found.label == "Login"


def test_no_window_yields_empty_elements():
    FakeSession.payload = {"window": None, "elements": []}
    try:
        assert ElementBridge(FakeFrontmostHost()).elements() == []
    finally:
        FakeSession.payload = DEFAULT_PAYLOAD


class AnyExportSession:
    """Serves every export (windows() needs allwindows, not just elements)."""

    def __init__(self):
        self.closed = False

    def rpc(self, js):
        assert js == ELEMENTS_JS, "the bridge must inject ELEMENTS_JS verbatim"
        return self

    def call(self, export, *args):
        if export == "allwindows":
            return {"windows": [{"window": "UIWindow", "elements": []}]}
        return DEFAULT_PAYLOAD

    def close(self):
        self.closed = True


class DeadThenAliveSession:
    """Its rpc call fails for the first `fail_calls` calls, then answers —
    the dead-cached-session shape the self-heal must recover from."""

    payload = DEFAULT_PAYLOAD

    def __init__(self, fail_calls=1):
        self.fail_calls = fail_calls
        self.closed = False

    def rpc(self, js):
        assert js == ELEMENTS_JS
        return self

    def call(self, export, *args):
        if self.fail_calls > 0:
            self.fail_calls -= 1
            raise FridaError(
                f"rpc export {export!r} raised: transport closed", diagnosis="dead session"
            )
        return self.payload

    def close(self):
        self.closed = True


class AlwaysDeadSession:
    """Every rpc call fails — the retry-must-raise shape."""

    def __init__(self):
        self.closed = False

    def rpc(self, js):
        assert js == ELEMENTS_JS
        return self

    def call(self, export, *args):
        raise FridaError(f"rpc export {export!r} raised: transport closed", diagnosis="dead")

    def close(self):
        self.closed = True


class MultiProcessHost:
    """Attaches any requested process name, recording every attach IN ORDER
    (a self-heal legitimately re-attaches a name after dropping its dead
    session — the dict-by-name shape would hide that). `processes()` is the
    D1 pid source sigcont resolves against (name -> pid map below)."""

    # sigcont's resolution table: the pids the fake host reports per name.
    PID_TABLE = {"VulnFixtureV2": 4242, "SpringBoard": 14, "OtherApp": 4243}

    def __init__(self, session_factory=AnyExportSession):
        self._session_factory = session_factory
        self.attached: list[tuple[str, AnyExportSession]] = []

    def frontmost(self):
        return FakeApp()

    def processes(self):
        from dokimos.env.frida import FridaProcess

        return [FridaProcess(pid=pid, name=name) for name, pid in self.PID_TABLE.items()]

    def attach(self, name):
        session = self._session_factory()
        self.attached.append((name, session))
        return session


class OtherApp:
    identifier = "com.other.app"
    name = "OtherApp"


class SwitchingFrontmostHost(MultiProcessHost):
    """Frontmost moves to another app mid-test — the RESOLVED frontmost name
    must key the session cache (a new app ⇒ a new key, a new attach)."""

    def __init__(self):
        super().__init__()
        self._apps = [FakeApp(), OtherApp()]

    def frontmost(self):
        return self._apps[0]

    def switch(self):
        self._apps.pop(0)


def test_repeated_reads_ride_one_persistent_session():
    host = MultiProcessHost()
    bridge = ElementBridge(host)
    for _ in range(5):
        assert bridge.elements(), "every read still answers"
    assert [name for name, _ in host.attached] == ["VulnFixtureV2"]
    assert not host.attached[0][1].closed, "the cached session stays attached"


def test_windows_read_rides_the_process_cached_session():
    host = MultiProcessHost()
    bridge = ElementBridge(host)
    for _ in range(3):
        assert bridge.windows() == [("UIWindow", [])]
    assert [name for name, _ in host.attached] == ["SpringBoard"]


def test_frontmost_change_keys_a_new_cached_session():
    host = SwitchingFrontmostHost()
    bridge = ElementBridge(host)
    bridge.elements()
    bridge.elements()  # same frontmost — must NOT attach again
    host.switch()
    bridge.elements()
    assert [name for name, _ in host.attached] == ["VulnFixtureV2", "OtherApp"]


def test_rpc_failure_closes_sigconts_and_retries_once():
    made = {"n": 0}

    def first_attach_is_dead():
        made["n"] += 1
        return DeadThenAliveSession(fail_calls=1 if made["n"] == 1 else 0)

    host = MultiProcessHost(session_factory=first_attach_is_dead)
    ssh = FakeSsh()
    bridge = ElementBridge(host, ssh=ssh)
    elements = bridge.elements()
    assert elements[0].label == "Login", "the caller got the retried result"
    assert len(host.attached) == 2, "dead cached session + one fresh retry attach"
    dead, fresh = (session for _, session in host.attached)
    assert dead.closed, "the dead session was closed before the retry"
    assert not fresh.closed, "the healthy retry session stays cached"
    assert [cmd for cmd, _timeout in ssh.cmds] == ["kill -CONT 4242"]


def test_rpc_failure_retry_also_failing_raises():
    host = MultiProcessHost(session_factory=AlwaysDeadSession)
    bridge = ElementBridge(host, ssh=FakeSsh())
    with pytest.raises(FridaError):
        bridge.elements()
    assert len(host.attached) == 2, "initial attach + the single retry, no more"
    assert all(session.closed for _, session in host.attached)


def test_self_heal_runs_without_ssh_seam():
    made = {"n": 0}

    def first_attach_is_dead():
        made["n"] += 1
        return DeadThenAliveSession(fail_calls=1 if made["n"] == 1 else 0)

    host = MultiProcessHost(session_factory=first_attach_is_dead)
    bridge = ElementBridge(host)  # no ssh — nothing to touch
    assert bridge.elements()[0].label == "Login"
    assert len(host.attached) == 2 and host.attached[0][1].closed


def test_close_detaches_every_cached_session():
    host = SwitchingFrontmostHost()
    bridge = ElementBridge(host)
    bridge.elements()
    host.switch()
    bridge.elements()
    bridge.windows()  # the SpringBoard key
    assert not any(s.closed for _, s in host.attached)
    bridge.close()
    assert len(host.attached) == 3, "two frontmost apps + SpringBoard"
    assert all(session.closed for _, session in host.attached)


def test_close_is_best_effort_per_session():

    class CloseBlowsUp(AnyExportSession):
        def close(self):
            self.closed = True
            raise FridaError("detaching frida session failed", diagnosis="server gone")

    host = MultiProcessHost(session_factory=CloseBlowsUp)
    bridge = ElementBridge(host)
    bridge.elements()
    bridge.windows()
    bridge.close()  # must not raise
    assert all(session.closed for _, session in host.attached)


class FakeProcHost:
    """The D1 pid source: a FridaHost-shaped processes() table."""

    def __init__(self, procs):
        self._procs = procs

    def processes(self):
        return list(self._procs)


def test_sigcont_resolves_pid_from_host_and_runs_kill_cont():
    from dokimos.env.elements import sigcont
    from dokimos.env.frida import FridaProcess

    host = FakeProcHost([FridaProcess(1, "SpringBoard"), FridaProcess(4242, "VulnFixtureV2")])
    ssh = FakeSsh(rc=0)
    assert sigcont(ssh, host, "VulnFixtureV2") is True
    assert [cmd for cmd, _timeout in ssh.cmds] == ["kill -CONT 4242"]

    # case-insensitive resolution, same as attach()
    ssh2 = FakeSsh(rc=0)
    assert sigcont(ssh2, host, "vulnfixturev2") is True
    assert [cmd for cmd, _timeout in ssh2.cmds] == ["kill -CONT 4242"]


def test_sigcont_conts_every_exact_name_match():
    """D1: multiple exact-name processes all get the CONT (pkill -CONT -x
    semantics) — one kill command carrying every resolved pid."""
    from dokimos.env.elements import sigcont
    from dokimos.env.frida import FridaProcess

    host = FakeProcHost([FridaProcess(4242, "VulnFixtureV2"), FridaProcess(4243, "VulnFixtureV2")])
    ssh = FakeSsh(rc=0)
    assert sigcont(ssh, host, "VulnFixtureV2") is True
    assert [cmd for cmd, _timeout in ssh.cmds] == ["kill -CONT 4242 4243"]


def test_sigcont_suppresses_every_failure_and_never_raises():
    from dokimos.env.elements import sigcont
    from dokimos.env.frida import FridaProcess

    host = FakeProcHost([FridaProcess(4242, "VulnFixtureV2")])
    empty_host = FakeProcHost([FridaProcess(1, "SpringBoard")])

    class DeadHost:
        def processes(self):
            raise OSError("frida-server gone")

    assert sigcont(FakeSsh(rc=1), host, "VulnFixtureV2") is False
    assert sigcont(FakeSsh(raise_exc=OSError("ssh down")), host, "VulnFixtureV2") is False
    assert sigcont(None, host, "VulnFixtureV2") is False, "no seam — no command, no raise"
    assert sigcont(FakeSsh(rc=0), empty_host, "VulnFixtureV2") is False, (
        "no pid match — no command, no raise"
    )
    assert sigcont(FakeSsh(rc=0), DeadHost(), "VulnFixtureV2") is False


def test_pid_stat_reads_the_stat_column_for_the_pid():
    """The
    spawn rider's oracle is the guest ps STAT for the SPAWNED PID — read over
    ssh via `ps ax -o pid,stat` + a word-boundary grep (pkill/pgrep are absent
    from this guest, D1). Spawn callers know the pid — no name resolution."""
    from dokimos.env.elements import pid_stat

    ssh = FakeSsh(out=" 4242 Ts\n")
    assert pid_stat(ssh, 4242) == "Ts"
    assert [cmd for cmd, _timeout in ssh.cmds] == ["ps ax -o pid,stat | grep -w 4242 | head -1"]

    assert pid_stat(FakeSsh(out="4242 Ss\n"), 4242) == "Ss"


def test_pid_stat_absent_or_unreadable_is_none_never_raised():
    """The sigcont house rules: nonzero rc, empty output (pid absent from the
    table), a line with no STAT column, a dead ssh, or no ssh seam at all —
    every failure suppresses to None. The rider treats None as unverifiable,
    never as a verdict."""
    from dokimos.env.elements import pid_stat

    assert pid_stat(FakeSsh(rc=1), 4242) is None
    assert pid_stat(FakeSsh(out=""), 4242) is None
    assert pid_stat(FakeSsh(out="4242\n"), 4242) is None, "no STAT column to read"
    assert pid_stat(FakeSsh(raise_exc=OSError("ssh down")), 4242) is None
    assert pid_stat(None, 4242) is None, "no seam — no command, no raise"


def test_cont_pid_runs_kill_cont_and_reports_rc():
    from dokimos.env.elements import cont_pid

    ssh = FakeSsh(rc=0)
    assert cont_pid(ssh, 4242) is True
    assert [cmd for cmd, _timeout in ssh.cmds] == ["kill -CONT 4242"]


def test_cont_pid_suppresses_every_failure_and_never_raises():
    from dokimos.env.elements import cont_pid

    assert cont_pid(FakeSsh(rc=1), 4242) is False
    assert cont_pid(FakeSsh(raise_exc=OSError("ssh down")), 4242) is False
    assert cont_pid(None, 4242) is False, "no seam — no command, no raise"


# --- D2 end-to-end: a hang (TimeoutError) heals like any rpc failure ----------


class _BlockingExports:
    def __getattr__(self, name):
        import threading

        def _block(*args):
            threading.Event().wait()  # forever

        return _block


class _BlockingScript:
    exports = _BlockingExports()

    def load(self):
        pass


class RealRpcSession:
    """rpc() hands the bridge a REAL RpcHandle over this session's scripts —
    create_script() serves the queued scripts in order, so the bridge test
    exercises the genuine hang → TimeoutError → heal path with only the
    deadline pinned small (production default: RPC_CALL_TIMEOUT)."""

    def __init__(self, scripts, timeout=0.2):
        self._scripts = list(scripts)
        self._timeout = timeout
        self.closed = False

    def create_script(self, source):
        assert source == ELEMENTS_JS, "the bridge must inject ELEMENTS_JS verbatim"
        return self._scripts.pop(0)

    def rpc(self, js):
        from dokimos.env.frida import RpcHandle, _create_script

        return RpcHandle(self, _create_script, js, timeout=self._timeout)

    def close(self):
        self.closed = True


class _AnsweringScript:
    """Serves the elements export with the default payload."""

    class _exports:  # mirrors script.exports
        def __getattr__(self, name):
            def _serve(*args):
                return DEFAULT_PAYLOAD

            return _serve

    exports = _exports()

    def load(self):
        pass


def test_rpc_timeout_triggers_the_heal_end_to_end():
    import time

    made = {"n": 0}

    def factory():
        made["n"] += 1
        if made["n"] == 1:
            return RealRpcSession([_BlockingScript()])
        return RealRpcSession([_AnsweringScript()])

    host = MultiProcessHost(session_factory=factory)
    ssh = FakeSsh()
    bridge = ElementBridge(host, ssh=ssh)

    start = time.monotonic()
    elements = bridge.elements()
    elapsed = time.monotonic() - start

    assert elements[0].label == "Login", "the caller got the retried result"
    assert elapsed < 5.0, "the pinned deadline must surface the hang quickly"
    assert len(host.attached) == 2, "hung cached session + one fresh retry attach"
    hung, fresh = (session for _, session in host.attached)
    assert hung.closed, "the hung session was closed before the retry"
    assert not fresh.closed, "the healthy retry session stays cached"
    assert [cmd for cmd, _timeout in ssh.cmds] == ["kill -CONT 4242"]


def test_rpc_timeout_retry_also_hanging_raises_timeout():
    host = MultiProcessHost(session_factory=lambda: RealRpcSession([_BlockingScript()]))
    bridge = ElementBridge(host, ssh=FakeSsh())
    with pytest.raises(TimeoutError):
        bridge.elements()
    assert len(host.attached) == 2, "initial attach + the single retry, no more"
    assert all(session.closed for _, session in host.attached)


class FakeSsh:
    def __init__(self, rc=0, out="", err="", raise_exc=None):
        self.rc, self.out, self.err = rc, out, err
        self.raise_exc = raise_exc
        self.cmds = []

    def run(self, cmd, timeout=None):
        self.cmds.append((cmd, timeout))
        if self.raise_exc:
            raise self.raise_exc
        return self.rc, self.out, self.err


def test_lock_state_gets_current_value_from_g():
    from dokimos.env.elements import lock_state

    ssh = FakeSsh(out="com.apple.springboard.hasBlankedScreen 1\n")
    assert lock_state(ssh) is True
    ssh = FakeSsh(out="com.apple.springboard.hasBlankedScreen 0\n")
    assert lock_state(ssh) is False


def test_lock_state_falls_back_to_lockstate_key():
    from dokimos.env.elements import lock_state

    class SecondKeySsh:
        # primary key errors; the fallback answers
        def run(self, cmd, timeout=None):
            if "lockstate" in cmd:
                return 0, "com.apple.springboard.lockstate 1\n", ""
            return 1, "", ""

    assert lock_state(SecondKeySsh()) is True


def test_lock_state_unknown_never_guessed():
    from dokimos.env.elements import lock_state

    assert lock_state(FakeSsh(rc=127)) is None  # no notifyutil (guest-gap #1 legacy)
    assert lock_state(FakeSsh(out="garbage")) is None
    assert lock_state(FakeSsh(raise_exc=OSError("down"))) is None
    assert lock_state(FakeSsh(out="com.apple.springboard.hasBlankedScreen 2\n")) is None


def test_classify_screen_locked_app_and_unconfirmed():
    from dokimos.env.elements import classify_screen

    class Bridge:
        def __init__(self, front):
            self.front = front

        def frontmost_bundle_id(self):
            return self.front

    locked = classify_screen(
        Bridge("com.dokimos.fixturev2"), FakeSsh(out="com.apple.springboard.hasBlankedScreen 1\n")
    )
    assert locked["screen"] == "locked"
    app = classify_screen(
        Bridge("com.dokimos.fixturev2"), FakeSsh(out="com.apple.springboard.hasBlankedScreen 0\n")
    )
    assert app["screen"] == "app:com.dokimos.fixturev2"
    home = classify_screen(
        Bridge("com.apple.springboard"), FakeSsh(out="com.apple.springboard.hasBlankedScreen 0\n")
    )
    assert home["screen"] == "home"
    unknown = classify_screen(Bridge("com.dokimos.fixturev2"), FakeSsh(rc=1))
    assert unknown["screen"] == "unconfirmed"
    assert unknown["lock_state"] is None


def test_elements_js_carries_the_swiftui_accessibility_walk():
    """Regression guard for the SwiftUI fix: the rendered tree only exists behind
    the accessibility automation flag and is reached via the container protocol,
    never `subviews` — losing either half silently returns UIKit-only elements."""
    from dokimos.env.elements import ELEMENTS_JS

    # the process-wide switch XCUITest flips (without it accessibilityElements is [])
    assert "_AXSSetAutomationEnabled" in ELEMENTS_JS
    assert "enableAppAccessibility" in ELEMENTS_JS
    # the UIAccessibilityContainer walk, not just the UIView subview walk
    assert "accessibilityElements" in ELEMENTS_JS
    assert "accessibilityElementAtIndex:" in ELEMENTS_JS
    # a11y leaves are not views — their frame comes from accessibilityFrame
    assert "accessibilityFrame" in ELEMENTS_JS
    # the lazy-tree retry must NOT be gated on the first read: the same race
    # recurs after every navigation (live: a tab switch returned scaffolding,
    # and a single-read `tap-element` never recovered)
    assert "looksHollow" in ELEMENTS_JS
    assert "unmet" in ELEMENTS_JS
