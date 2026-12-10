"""FridaHost tests — the real `frida` package is never imported (CI has no guest).

The fakes mirror the exact frida 16 remote surface this wrapper is allowed to
touch: `device_manager.add_remote_device(address)` → `device.enumerate_processes()`
/ `device.attach(pid)` → `session.create_script(src)` → `script.load()` /
`script.unload()` / `script.exports.<name>(*args)` (sync exports).
"""

import sys
import time

import pytest

from dokimos.env.frida import FridaError, FridaHost, FridaProcess, FridaSession

ADDRESS = "192.168.64.5:27042"  # bare host:port — Spike A: http:// is rejected
JS = "rpc.exports = { enum: function () { return []; } }"


class FakeProcess:
    def __init__(self, pid: int, name: str):
        self.pid = pid
        self.name = name


class FakeExports:
    """`script.exports` stand-in: export name → return value, or exception to raise."""

    def __init__(self, results: dict | None = None):
        self._results = results or {}
        self.calls: list[tuple[str, tuple]] = []

    def __getattr__(self, name: str):
        try:
            result = self._results[name]
        except KeyError:
            raise AttributeError(f"rpc export {name!r} does not exist") from None

        def _invoke(*args):
            self.calls.append((name, args))
            if isinstance(result, Exception):
                raise result
            return result

        return _invoke


class FakeScript:
    def __init__(self, exports: FakeExports):
        self.exports = exports
        self.source = ""
        self.load_count = 0
        self.unload_count = 0
        self.handlers: dict = {}
        self.posts: list = []

    def load(self):
        self.load_count += 1

    def unload(self):
        self.unload_count += 1

    def on(self, name: str, handler):
        self.handlers[name] = handler

    def post(self, payload):
        self.posts.append(payload)

    def emit(self, payload):
        """Simulate a guest send(): deliver it to the message handler."""
        self.handlers["message"]({"type": "send", "payload": payload}, None)


class FakeSession:
    def __init__(self, exports_results: dict | None = None):
        self.exports_results = exports_results or {}
        self.scripts: list[FakeScript] = []
        self.detached = False
        self.fail_create: Exception | None = None
        self.handlers: dict = {}

    def create_script(self, source: str) -> FakeScript:
        if self.fail_create is not None:
            raise self.fail_create
        script = FakeScript(FakeExports(self.exports_results))
        script.source = source
        self.scripts.append(script)
        return script

    def on(self, name: str, handler):
        self.handlers[name] = handler

    def detach_with(self, reason):
        self.handlers["detached"](reason, None)

    def detach(self):
        self.detached = True


class FakeDevice:
    def __init__(self, procs: list[FakeProcess] | None = None, session: FakeSession | None = None):
        self.procs = procs or []
        self.session = session if session is not None else FakeSession()
        self.attached_pids: list[int] = []
        self.enumerate_count = 0
        self.fail_enumerate_times = 0
        self.fail_attach: Exception | None = None

    def enumerate_processes(self):
        self.enumerate_count += 1
        if self.enumerate_count <= self.fail_enumerate_times:
            raise OSError("connection refused")
        return list(self.procs)

    def attach(self, pid: int) -> FakeSession:
        if self.fail_attach is not None:
            raise self.fail_attach
        self.attached_pids.append(pid)
        return self.session


def make_host(device: FakeDevice) -> tuple[FridaHost, list[str]]:
    factory_calls: list[str] = []

    def factory(address: str) -> FakeDevice:
        factory_calls.append(address)
        return device

    return FridaHost(ADDRESS, device_factory=factory), factory_calls


# --- healthy(): capability probe, never an abort ---


def test_healthy_true_when_frida_server_answers():
    device = FakeDevice([FakeProcess(1, "springboard")])
    host, factory_calls = make_host(device)
    assert host.healthy(timeout=0.5) is True
    assert factory_calls == [ADDRESS]


def test_healthy_retries_until_frida_server_answers():
    """frida-server comes up while the guest finishes booting; a single
    immediate probe would flunk the capability while the server is mid-start."""
    device = FakeDevice([FakeProcess(1, "springboard")])
    device.fail_enumerate_times = 2
    host, _ = make_host(device)
    assert host.healthy(timeout=10.0) is True
    assert device.enumerate_count == 3


def test_healthy_false_when_enumeration_always_fails():
    device = FakeDevice([FakeProcess(1, "springboard")])
    device.fail_enumerate_times = 99
    host, _ = make_host(device)
    assert host.healthy(timeout=0.0) is False


def test_healthy_false_when_add_remote_device_fails():
    def refusing_factory(address: str):
        raise OSError("could not connect to remote frida-server")

    host = FridaHost(ADDRESS, device_factory=refusing_factory)
    assert host.healthy(timeout=0.0) is False


# --- processes() ---


def test_processes_map_to_fridaprocess():
    device = FakeDevice([FakeProcess(501, "VulnFixture"), FakeProcess(1, "springboard")])
    host, _ = make_host(device)
    assert host.processes() == [
        FridaProcess(pid=501, name="VulnFixture"),
        FridaProcess(pid=1, name="springboard"),
    ]


def test_processes_failure_is_frida_error_with_diagnosis():
    device = FakeDevice()
    device.fail_enumerate_times = 99
    host, _ = make_host(device)
    with pytest.raises(FridaError) as exc:
        host.processes()
    assert ADDRESS in exc.value.diagnosis
    assert "connection refused" in exc.value.diagnosis


# --- attach(): case-insensitive exact match, then normalized fallback ---


def test_attach_matches_process_name_case_insensitively():
    device = FakeDevice(
        [
            FakeProcess(1, "springboard"),
            FakeProcess(501, "VulnFixture"),
            FakeProcess(502, "VulnFixtureHelper"),
        ]
    )
    host, _ = make_host(device)
    session = host.attach("vulnfixture")
    assert isinstance(session, FridaSession)
    assert device.attached_pids == [501]  # exact (case-folded) match, never substring


def test_attach_falls_back_to_normalized_name_match():
    """Frida reports an iOS app's name from the bundle DISPLAY name, which can
    differ from the Mach-O executable by separators — executable
    `sportsbookdev` vs Frida's `sportsbook-dev` (the live sportsbook miss)."""
    device = FakeDevice([FakeProcess(1, "springboard"), FakeProcess(1046, "sportsbook-dev")])
    host, _ = make_host(device)
    session = host.attach("sportsbookdev")
    assert isinstance(session, FridaSession)
    assert device.attached_pids == [1046]


def test_attach_prefers_exact_over_normalized():
    device = FakeDevice(
        [
            FakeProcess(1, "springboard"),
            FakeProcess(501, "vuln-fixture"),
            FakeProcess(502, "vulnfixture"),
        ]
    )
    host, _ = make_host(device)
    host.attach("vulnfixture")
    assert device.attached_pids == [502]  # the exact name, not the separator variant


def test_attach_ambiguous_normalized_match_is_a_hard_error():
    device = FakeDevice([FakeProcess(501, "vuln-fixture"), FakeProcess(502, "vuln fixture")])
    host, _ = make_host(device)
    with pytest.raises(FridaError) as exc:
        host.attach("vulnfixture")
    assert "ambiguous" in str(exc.value)
    assert "multiple running processes" in exc.value.diagnosis
    assert device.attached_pids == []


def test_attach_no_match_diagnosis_names_wanted_and_hints():
    device = FakeDevice([FakeProcess(1, "springboard")])
    host, _ = make_host(device)
    with pytest.raises(FridaError) as exc:
        host.attach("NoSuchApp")
    assert "NoSuchApp" in exc.value.diagnosis
    assert "running" in exc.value.diagnosis


def test_attach_failure_is_wrapped():
    device = FakeDevice([FakeProcess(501, "VulnFixture")])
    device.fail_attach = RuntimeError("process crashed")
    host, _ = make_host(device)
    with pytest.raises(FridaError) as exc:
        host.attach("vulnfixture")
    assert "process crashed" in exc.value.diagnosis


# --- rpc(): lazy script, sync exports ---


def test_rpc_call_round_trip_loads_script_once():
    session = FakeSession(exports_results={"enum": {"items": ["a"]}})
    device = FakeDevice([FakeProcess(501, "VulnFixture")], session)
    host, _ = make_host(device)
    handle = host.attach("VulnFixture").rpc(JS)

    assert handle.call("enum") == {"items": ["a"]}
    assert handle.call("enum", "arg") == {"items": ["a"]}

    assert len(session.scripts) == 1, "repeated calls reuse the loaded script"
    assert session.scripts[0].source == JS
    assert session.scripts[0].load_count == 1
    assert session.scripts[0].unload_count == 0
    assert session.scripts[0].exports.calls == [("enum", ()), ("enum", ("arg",))]


def test_rpc_export_error_surfaces_as_frida_error():
    session = FakeSession(exports_results={"enum": RuntimeError("status -25300")})
    device = FakeDevice([FakeProcess(501, "VulnFixture")], session)
    host, _ = make_host(device)
    handle = host.attach("vulnfixture").rpc(JS)
    with pytest.raises(FridaError) as exc:
        handle.call("enum")
    assert "status -25300" in exc.value.diagnosis


def test_rpc_unknown_export_is_frida_error():
    session = FakeSession(exports_results={})
    device = FakeDevice([FakeProcess(501, "VulnFixture")], session)
    host, _ = make_host(device)
    handle = host.attach("vulnfixture").rpc(JS)
    with pytest.raises(FridaError) as exc:
        handle.call("nope")
    assert "nope" in exc.value.diagnosis


def test_rpc_script_creation_failure_is_frida_error():
    session = FakeSession()
    session.fail_create = RuntimeError("SyntaxError: unexpected token")
    device = FakeDevice([FakeProcess(501, "VulnFixture")], session)
    host, _ = make_host(device)
    handle = host.attach("vulnfixture").rpc(JS)
    with pytest.raises(FridaError) as exc:
        handle.call("enum")
    assert "SyntaxError" in exc.value.diagnosis


class BlockingExports:
    """`script.exports` stand-in whose every export blocks forever — the
    SIGSTOP shape (a stopped process never replies)."""

    def __getattr__(self, name):
        def _block(*args):
            import threading

            threading.Event().wait()  # forever

        return _block


class BlockingScript:
    exports = BlockingExports()

    def load(self):
        pass


class HangingSession:
    """create_script answers (load succeeds); only the export call hangs —
    the persistent-bridge shape the live SIGSTOP probe observed."""

    def create_script(self, source: str) -> BlockingScript:
        return BlockingScript()

    def detach(self):
        pass


class SlowSession(HangingSession):
    """The export answers, but slower than a tick — within the deadline."""

    class _SlowScript:
        def __init__(self):
            self.exports = self

        def __getattr__(self, name):
            import time

            def _slow(*args):
                time.sleep(0.05)
                return {"slow": True}

            return _slow

        def load(self):
            pass

    def create_script(self, source: str) -> _SlowScript:
        return SlowSession._SlowScript()


def test_rpc_call_timeout_raises_builtin_timeout_error_with_diagnosis():
    """D2: a never-answering export raises the BUILTIN TimeoutError (not
    FridaError) within the pinned deadline, naming the likely cause — a
    stopped/wedged process hangs where failures raise."""
    from dokimos.env.frida import RPC_CALL_TIMEOUT, RpcHandle, _create_script

    handle = RpcHandle(HangingSession(), _create_script, JS, timeout=0.2)
    start = time.monotonic()
    with pytest.raises(TimeoutError) as exc:
        handle.call("enum")
    elapsed = time.monotonic() - start
    assert elapsed < 2.0, "the TimeoutError must surface at the deadline, not hang"
    message = str(exc.value).lower()
    assert "sigstop" in message and "hangs" in message, (
        f"the message must name the likely cause (stopped/wedged), got: {exc.value}"
    )
    assert "0.2" in str(exc.value), "the message carries the deadline that fired"
    assert RPC_CALL_TIMEOUT == 20.0, "the production default stays 20 s"


def test_rpc_call_within_deadline_still_answers():
    """D2 guard: the deadline only converts HANGS — a slow-but-answering
    export returns its value untouched."""
    from dokimos.env.frida import RpcHandle, _create_script

    handle = RpcHandle(SlowSession(), _create_script, JS, timeout=5.0)
    assert handle.call("enum") == {"slow": True}


def test_rpc_call_timeout_preserves_the_raise_path():
    """D2 guard: an export that RAISES (the pre-D2 surface) still surfaces as
    FridaError with its diagnosis — the deadline never masks real failures."""
    from dokimos.env.frida import RpcHandle, _create_script

    session = FakeSession(exports_results={"enum": RuntimeError("status -25300")})
    handle = RpcHandle(session, _create_script, JS, timeout=5.0)
    with pytest.raises(FridaError) as exc:
        handle.call("enum")
    assert "status -25300" in exc.value.diagnosis


def test_unload_unloads_and_next_call_reloads():
    session = FakeSession(exports_results={"enum": 1})
    device = FakeDevice([FakeProcess(501, "VulnFixture")], session)
    host, _ = make_host(device)
    handle = host.attach("vulnfixture").rpc(JS)

    handle.call("enum")
    handle.unload()
    assert session.scripts[0].unload_count == 1

    handle.call("enum")
    assert len(session.scripts) == 2, "a call after unload creates a fresh script"


def test_unload_before_first_call_is_a_noop():
    session = FakeSession(exports_results={"enum": 1})
    device = FakeDevice([FakeProcess(501, "VulnFixture")], session)
    host, _ = make_host(device)
    host.attach("vulnfixture").rpc(JS).unload()
    assert session.scripts == []


def test_session_close_detaches_the_frida_session():
    session = FakeSession()
    FridaSession(session).close()
    assert session.detached is True


# --- create_script(): caller-owned scripts (load-time hooks, no rpc) ---


def test_session_create_script_is_a_passthrough_the_caller_owns():
    """Load-time hook scripts (the SecTrust bypass) carry no rpc.exports, so
    they need the raw session's create_script — via the wrapper now, not the
    private `session._session` attribute."""
    session = FakeSession()
    wrapped = FridaSession(session)
    script = wrapped.create_script(JS)
    assert script is session.scripts[0]
    assert script.source == JS
    assert script.load_count == 0, "passthrough returns an UNLOADED script; the caller loads"
    assert script.unload_count == 0
    assert session.detached is False, "creating a script must not detach anything"


# --- stream(): the push half — guest send() → on_event, post() → guest ---


def test_session_stream_routes_send_messages_to_the_consumer():
    session = FakeSession()
    events: list = []
    FridaSession(session).stream(JS, events.append)
    script = session.scripts[0]
    assert script.source == JS and script.load_count == 1

    script.emit({"type": "tree_ready", "labels": 3})
    assert events == [{"type": "tree_ready", "labels": 3}]

    # A non-send message (error/log) is not a state event.
    script.handlers["message"]({"type": "error", "description": "boom"}, None)
    assert events == [{"type": "tree_ready", "labels": 3}]


def test_stream_consumer_exception_never_kills_the_frida_callback():
    session = FakeSession()
    FridaSession(session).stream(JS, lambda _p: (_ for _ in ()).throw(RuntimeError("bad")))
    # Must not raise out of the message handler.
    session.scripts[0].emit({"type": "layout"})


def test_stream_post_sends_host_to_guest():
    session = FakeSession()
    handle = FridaSession(session).stream(JS, lambda _p: None)
    handle.post({"type": "reconcile"})
    assert session.scripts[0].posts == [{"type": "reconcile"}]


def test_stream_unload_unloads_the_script():
    session = FakeSession()
    handle = FridaSession(session).stream(JS, lambda _p: None)
    handle.unload()
    assert session.scripts[0].unload_count == 1
    handle.unload()  # idempotent — no second unload on a dropped script


def test_stream_creation_failure_is_frida_error():
    session = FakeSession()
    session.fail_create = RuntimeError("SyntaxError: nope")
    with pytest.raises(FridaError) as exc:
        FridaSession(session).stream(JS, lambda _p: None)
    assert "SyntaxError" in exc.value.diagnosis


def test_session_on_detached_delegates_the_reason():
    session = FakeSession()
    reasons: list[str] = []
    FridaSession(session).on_detached(reasons.append)
    session.detach_with("process-terminated")
    assert reasons == ["process-terminated"]


# --- dependency hygiene: the heavy native wheel stays out of unrelated imports ---


def test_building_a_host_never_imports_real_frida():
    assert "frida" not in sys.modules
    FridaHost(ADDRESS)  # default device_factory must import lazily, not now
    assert "frida" not in sys.modules


class FakeCfg:
    port = 22222
    user = "root"
    password = "alpine"
    connect_timeout = 5.0


def test_forwarded_frida_bridges_forwards_and_closes():
    import socket

    from dokimos.env.frida import ForwardedFrida

    closed = set()

    class FakeTransport:
        def open_channel(self, kind, target, peer):
            assert kind == "direct-tcpip", f"wrong channel type: {kind}"
            assert target == ("127.0.0.1", 27042), f"wrong target: {target}"
            return channel_end

    class FakeSshClient:
        def set_missing_host_key_policy(self, policy):
            pass

        def connect(self, ip, **kw):
            assert ip == "192.168.64.9" and kw["username"] == "root"

        def get_transport(self):
            return FakeTransport()

        def close(self):
            closed.add("client")
            channel_end.shutdown(socket.SHUT_RDWR)

    class FakeListener:
        """First accept() hands the bridge the socketpair end; afterwards
        accept raises so the acceptor thread exits instead of blocking."""

        def __init__(self):
            self._done = False

        def getsockname(self):
            return ("127.0.0.1", 49153)

        def accept(self):
            if self._done:
                raise OSError("listener closed")
            self._done = True
            return bridge_end, ("127.0.0.1", 51595)

        def close(self):
            closed.add("listener")

    inner = FridaHost("127.0.0.1:1", device_factory=lambda addr: FakeDevice([FakeProcess(1, "sb")]))
    addresses = []

    def host_factory(addr):
        addresses.append(addr)
        return inner

    bridge_end, client_end = socket.socketpair()
    channel_end, guest_end = socket.socketpair()
    with bridge_end, client_end, channel_end, guest_end:
        client_end.settimeout(3)
        guest_end.settimeout(3)
        fwd = ForwardedFrida(
            "192.168.64.9",
            FakeCfg(),
            host_factory=host_factory,
            listener_factory=FakeListener,
            ssh_client_factory=FakeSshClient,
        )
        try:
            assert fwd.healthy(timeout=0.5) is True
            assert [p.name for p in fwd.processes()] == ["sb"]
            assert addresses == ["127.0.0.1:49153"]

            request = b"frida-proto-hello"
            client_end.sendall(request)
            with guest_end.makefile("rb") as reader:
                assert reader.read(len(request)) == request

            response = b"hello-from-guest"
            guest_end.sendall(response)
            with client_end.makefile("rb") as reader:
                assert reader.read(len(response)) == response
        finally:
            fwd.close()
        assert closed == {"client", "listener"}


def test_forwarded_frida_delegates_frontmost():
    from dokimos.env.frida import ForwardedFrida

    class FakeInner:
        def frontmost(self):
            return "com.example.frontmost"

    class ClosedListener:
        def getsockname(self):
            return ("127.0.0.1", 49153)

        def accept(self):
            raise OSError("listener closed")  # acceptor thread exits at once

        def close(self):
            pass

    class FakeSshClient:
        def set_missing_host_key_policy(self, policy):
            pass

        def connect(self, ip, **kw):
            pass

        def get_transport(self):
            class FakeTransport:
                def open_channel(self, *args):
                    return None

            return FakeTransport()

        def close(self):
            pass

    fwd = ForwardedFrida(
        "192.168.64.9",
        FakeCfg(),
        host_factory=lambda addr: FakeInner(),
        listener_factory=ClosedListener,
        ssh_client_factory=FakeSshClient,
    )
    assert fwd.frontmost() == "com.example.frontmost"
    fwd.close()
