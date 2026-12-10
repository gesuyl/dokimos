from collections.abc import Callable

import pytest

from dokimos.env.elements import ELEMENTS_JS
from dokimos.env.frida import FridaError
from dokimos.env.trust_bypass import BYPASS_JS, TrustBypassDriver

PROCESS = "VulnFixture"
BUNDLE = "com.example.vulnfixture"

# The spawn rider's element-read payload — the read only needs to ANSWER (the
# STAT gate is the stop oracle; the read proves the scene readable).
RIDER_ELEMENTS = {
    "window": "UIWindow",
    "elements": [
        {
            "label": "Login",
            "cls": "SwiftUI.Button",
            "hidden": False,
            "depth": 4,
            "frame": {"x": 20, "y": 200, "w": 340, "h": 44},
        }
    ],
}

STAT_CMD = "ps ax -o pid,stat | grep -w 4242 | head -1"
CONT_CMD = "kill -CONT 4242"


def _no_settle(monkeypatch):
    import dokimos.env.trust_bypass as trust_bypass

    monkeypatch.setattr(trust_bypass, "SPAWN_STOP_SETTLE", 0.0)


class FakeBypassScript:
    def __init__(self, source: str, calls: list[tuple]):
        self.source = source
        self.handlers: dict[str, Callable] = {}
        self.load_count = 0
        self.unload_count = 0
        self.fail_unload: Exception | None = None
        self._calls = calls

    def on(self, event: str, handler: Callable) -> None:
        self.handlers[event] = handler

    def load(self) -> None:
        self.load_count += 1
        self._calls.append(("load",))

    def unload(self) -> None:
        self.unload_count += 1
        if self.fail_unload is not None:
            raise self.fail_unload


class FakeRawSession:
    def __init__(self, calls: list[tuple], *, fail_elements: Exception | None = None):
        self.scripts: list[FakeBypassScript] = []
        self.detached = False
        self._calls = calls
        self.fail_elements = fail_elements

    def create_script(self, source: str) -> FakeBypassScript:
        script = FakeBypassScript(source, self._calls)
        self.scripts.append(script)
        self._calls.append(("create_script",))
        return script

    def rpc(self, js: str):
        assert js == ELEMENTS_JS, "the rider's read must inject ELEMENTS_JS verbatim"
        return self

    def call(self, export: str, *args):
        assert export == "elements", "the rider performs exactly the elements read"
        if self.fail_elements is not None:
            raise self.fail_elements
        return RIDER_ELEMENTS

    def detach(self) -> None:
        self.detached = True

    def close(self) -> None:
        self.detached = True


class FakeFrontmostApp:
    identifier = BUNDLE
    name = PROCESS


class FakeHost:
    def __init__(self, raw: FakeRawSession, calls: list[tuple], *, fail_attach_times: int = 0):
        self._raw = raw
        self._calls = calls
        self.fail_attach_times = fail_attach_times

    def frontmost(self) -> FakeFrontmostApp:
        return FakeFrontmostApp()

    def attach(self, name: str) -> FakeRawSession:
        self._calls.append(("attach", name))
        if self.fail_attach_times > 0:
            self.fail_attach_times -= 1
            raise FridaError(f"no running process matches {name!r}", diagnosis="not running")
        return self._raw

    def spawn(self, programs: list[str]) -> int:
        self._calls.append(("spawn", tuple(programs)))
        return 4242

    def resume(self, pid: int) -> None:
        self._calls.append(("resume", pid))


class SpawnStatSsh:
    """The spawn rider's ssh seam: `ps ax -o pid,stat` reads answer from a
    scripted STAT sequence (one per read, consumed in order; None = that read
    is unreadable), kill -CONT commands are recorded."""

    def __init__(self, stats: list[str | None]):
        self._stats = list(stats)
        self.cmds: list[str] = []

    def run(self, cmd, timeout=None):
        self.cmds.append(cmd)
        if "ps ax -o pid,stat" in cmd:
            stat = self._stats.pop(0) if self._stats else "Ss"
            out = "" if stat is None else f" 4242 {stat}\n"
            return 0, out, ""
        if "kill -CONT" in cmd:
            return 0, "", ""
        return 0, "", ""


def make_host(
    fail_attach_times: int = 0,
    *,
    fail_elements: Exception | None = None,
) -> tuple[FakeHost, FakeRawSession, list[tuple]]:
    calls: list[tuple] = []
    raw = FakeRawSession(calls, fail_elements=fail_elements)
    return FakeHost(raw, calls, fail_attach_times=fail_attach_times), raw, calls


# --- start(): attach path (the app is already running) ---


def test_start_attaches_to_the_running_process_and_loads_the_bypass():
    host, raw, calls = make_host()
    drv = TrustBypassDriver(host, PROCESS)
    assert drv.start() == {"mode": "attach", "pid": None, "ok": True}
    assert calls == [("attach", PROCESS), ("create_script",), ("load",)]
    assert raw.scripts[0].source == BYPASS_JS, "the live-proven hook set, verbatim"
    assert raw.scripts[0].load_count == 1
    assert "message" in raw.scripts[0].handlers, "messages must be wired at start"
    assert raw.detached is False


# --- start(): spawn fallback (attach failed, bundle_id known) ---


def test_start_falls_back_to_spawn_suspended_and_resumes_after_load(monkeypatch):
    _no_settle(monkeypatch)
    host, raw, calls = make_host(fail_attach_times=1)
    ssh = SpawnStatSsh(["Ts", "Ss"])
    drv = TrustBypassDriver(host, PROCESS, BUNDLE, ssh=ssh)
    assert drv.start() == {
        "mode": "spawn",
        "pid": 4242,
        "ok": True,
        "started_stopped": False,
    }
    assert calls == [
        ("attach", PROCESS),  # fails — app not running
        ("spawn", (BUNDLE,)),  # suspended
        ("attach", PROCESS),  # name-attach to the spawned process
        ("create_script",),
        ("load",),
        ("resume", 4242),  # AFTER the script loads — the proven order
        ("attach", PROCESS),  # the rider's ElementBridge read follows the resume
    ]
    assert raw.scripts[0].load_count == 1


def test_spawn_rider_conts_the_post_launch_stop_and_verifies_drivability(monkeypatch):
    _no_settle(monkeypatch)
    host, raw, _ = make_host(fail_attach_times=1)
    ssh = SpawnStatSsh(["Ts", "Ss"])
    drv = TrustBypassDriver(host, PROCESS, BUNDLE, ssh=ssh)
    result = drv.start()
    assert result == {
        "mode": "spawn",
        "pid": 4242,
        "ok": True,
        "started_stopped": False,
    }
    assert ssh.cmds == [STAT_CMD, CONT_CMD, STAT_CMD]
    assert drv.healthy() is True, "a verified launch keeps the bypass session held"


def test_spawn_rider_clean_stat_needs_no_cont(monkeypatch):
    """First STAT read already S* (the stop never landed): no CONT command,
    the element read still proves the scene, ok True."""
    _no_settle(monkeypatch)
    host, _, _ = make_host(fail_attach_times=1)
    ssh = SpawnStatSsh(["Ss"])
    drv = TrustBypassDriver(host, PROCESS, BUNDLE, ssh=ssh)
    result = drv.start()
    assert result == {"mode": "spawn", "pid": 4242, "ok": True, "started_stopped": False}
    assert ssh.cmds == [STAT_CMD], "S* on the first read — nothing to CONT"
    assert drv.healthy() is True


def test_spawn_rider_still_stopped_after_cont_stops_the_session(monkeypatch):
    """Ts surviving the ONE kill -CONT is a wedged launch: ok False,
    started_stopped True, a diagnosis naming the stop, and the session is
    STOPPED — never a success over a wedged launch. The element read never
    runs (the STAT gate failed first)."""
    _no_settle(monkeypatch)
    host, raw, calls = make_host(fail_attach_times=1)
    ssh = SpawnStatSsh(["Ts", "Ts"])
    drv = TrustBypassDriver(host, PROCESS, BUNDLE, ssh=ssh)
    result = drv.start()
    assert result["mode"] == "spawn" and result["pid"] == 4242
    assert result["ok"] is False
    assert result["started_stopped"] is True
    assert "STAT Ts" in result["diagnosis"]
    assert ssh.cmds == [STAT_CMD, CONT_CMD, STAT_CMD]
    assert calls[-1] == ("resume", 4242), "the element read never ran"
    assert drv.healthy() is False
    assert raw.scripts[0].unload_count == 1, "the bypass script was unloaded"
    assert raw.detached is True, "the session was closed"


def test_spawn_rider_element_read_failure_fails_honestly(monkeypatch):
    """STAT gate passed (Ts -> CONT -> Ss) but the drivability element read
    fails: ok False with a diagnosis — rpc can answer a stopped process, so
    the STAT gate is the stop oracle and this read is the scene proof; a
    failed read means the scene is not provably readable."""
    _no_settle(monkeypatch)
    host, raw, _ = make_host(
        fail_attach_times=1,
        fail_elements=FridaError(
            "rpc export 'elements' raised: transport closed", diagnosis="dead session"
        ),
    )
    ssh = SpawnStatSsh(["Ts", "Ss"])
    drv = TrustBypassDriver(host, PROCESS, BUNDLE, ssh=ssh)
    result = drv.start()
    assert result["ok"] is False
    assert result["started_stopped"] is False, "the app is running (S*) — the miss is the scene"
    assert "element read" in result["diagnosis"]
    assert drv.healthy() is False
    assert raw.scripts[0].unload_count == 1 and raw.detached is True


def test_spawn_rider_without_ssh_is_unverified_not_ok(monkeypatch):
    """No ssh seam => the STAT cannot be read => the launch is UNVERIFIED:
    ok False and the session stopped — on this guest every frida-spawned app
    is system-stopped within ~2 s, so an unreadable launch is never reported
    as a success."""
    _no_settle(monkeypatch)
    host, raw, _ = make_host(fail_attach_times=1)
    drv = TrustBypassDriver(host, PROCESS, BUNDLE)  # ssh=None
    result = drv.start()
    assert result["ok"] is False
    assert result["started_stopped"] is False
    assert "unverified" in result["diagnosis"].lower()
    assert drv.healthy() is False
    assert raw.detached is True


def test_attach_failure_without_bundle_id_propagates():
    """No bundle_id means no spawn fallback — the caller sees the attach
    failure instead of a silent half-start."""
    host, raw, calls = make_host(fail_attach_times=99)
    drv = TrustBypassDriver(host, PROCESS)
    with pytest.raises(FridaError):
        drv.start()
    assert calls == [("attach", PROCESS)]
    assert raw.scripts == []
    assert drv.healthy() is False


# --- message wiring: caller callback + internal bookkeeping ---


def test_messages_forward_the_payload_and_bookkeep_hooked_flags():
    host, raw, _ = make_host()
    seen: list[dict] = []
    drv = TrustBypassDriver(host, PROCESS, on_message=seen.append)
    drv.start()
    handler = raw.scripts[0].handlers["message"]

    handler({"type": "send", "payload": {"hooked": "SecTrustEvaluateWithError", "ok": True}}, b"")
    handler({"type": "send", "payload": {"hooked": "SecTrustEvaluate", "ok": True}}, b"")
    handler({"type": "send", "payload": {"count": "SecTrustEvaluateFastAsync", "n": 1}}, b"")
    handler({"type": "send", "payload": {"status": "tls-trust-bypass-v2-loaded"}}, b"")
    handler({"type": "error", "description": "script crashed"}, None)

    assert seen == [
        {"hooked": "SecTrustEvaluateWithError", "ok": True},
        {"hooked": "SecTrustEvaluate", "ok": True},
        {"count": "SecTrustEvaluateFastAsync", "n": 1},  # count events forward too
        {"status": "tls-trust-bypass-v2-loaded"},
        {"type": "error", "description": "script crashed"},  # no payload → whole message
    ]
    assert drv._hooked == {"SecTrustEvaluateWithError": True, "SecTrustEvaluate": True}


# --- healthy(): held-state transitions ---


def test_healthy_transitions_false_true_false():
    host, _, _ = make_host()
    drv = TrustBypassDriver(host, PROCESS)
    assert drv.healthy() is False
    drv.start()
    assert drv.healthy() is True
    drv.stop()
    assert drv.healthy() is False


# --- stop(): best-effort unload + close ---


def test_stop_unloads_and_closes():
    host, raw, _ = make_host()
    drv = TrustBypassDriver(host, PROCESS)
    drv.start()
    drv.stop()
    assert raw.scripts[0].unload_count == 1
    assert raw.detached is True


def test_stop_closes_even_when_unload_fails():
    host, raw, _ = make_host()
    drv = TrustBypassDriver(host, PROCESS)
    drv.start()
    raw.scripts[0].fail_unload = RuntimeError("already unloaded")
    drv.stop()  # best-effort unload must not mask the close
    assert raw.scripts[0].unload_count == 1
    assert raw.detached is True


def test_stop_clears_the_engagement_bookkeeping():
    """Engagement evidence is session-scoped — stop() wipes counts with the
    hooked flags, so a stale driver never reports a dead session's numbers."""
    host, _, _ = make_host()
    drv = TrustBypassDriver(host, PROCESS)
    drv._handle_message(
        {"payload": {"hooked": "SSL_set_custom_verify", "ok": True, "layer": "boringssl"}}, None
    )
    drv._handle_message({"payload": {"count": "SecTrustEvaluateFastAsync", "n": 2}}, None)
    drv.start()
    drv.stop()
    assert drv.engagement() == {"hooked": {}, "counts": {}}


def test_stop_before_start_is_a_noop():
    host, raw, calls = make_host()
    TrustBypassDriver(host, PROCESS).stop()
    assert calls == []
    assert raw.detached is False


# --- context manager ---


def test_context_manager_starts_on_enter_stops_on_exit():
    host, raw, _ = make_host()
    with TrustBypassDriver(host, PROCESS) as drv:
        assert isinstance(drv, TrustBypassDriver)
        assert drv.healthy() is True
    assert raw.detached is True
    assert drv.healthy() is False


def test_context_manager_raises_over_an_unverified_spawn(monkeypatch):
    _no_settle(monkeypatch)
    host, raw, _ = make_host(fail_attach_times=1)
    ssh = SpawnStatSsh(["Ts", "Ts"])
    drv = TrustBypassDriver(host, PROCESS, BUNDLE, ssh=ssh)
    with pytest.raises(RuntimeError) as exc, drv:
        pass
    assert "STAT Ts" in str(exc.value), "the diagnosis is carried"
    assert "started_stopped=True" in str(exc.value)
    assert drv.healthy() is False, "never hand out an unverified bypass"
    assert raw.scripts[0].unload_count == 1 and raw.detached is True


# --- BYPASS_JS: layered v2 (boringssl primary research-verbatim + fixed legacy)


def test_bypass_js_is_the_live_proven_hook_set():
    """Check Frida export lookup, SecTrust signatures, and loaded status."""
    assert "Module.getGlobalExportByName" in BYPASS_JS
    assert "Interceptor.replace" in BYPASS_JS
    assert "SecTrustEvaluateWithError', 'bool'" in BYPASS_JS
    assert "SecTrustEvaluate', 'int'" in BYPASS_JS
    assert "tls-trust-bypass-v2-loaded" in BYPASS_JS


def test_bypass_js_v2_carries_the_boringssl_primary_layer():
    assert "SSL_set_custom_verify" in BYPASS_JS
    assert "SSL_CTX_set_custom_verify" in BYPASS_JS
    assert "args[2] = okVerify" in BYPASS_JS
    assert "ssl_verify_ok" in BYPASS_JS


def test_bypass_js_v2_keeps_legacy_coverage_without_the_landmine():
    for name in (
        "SecTrustEvaluateWithError",
        "SecTrustEvaluate",
        "SecTrustEvaluateAsyncWithError",
        "SecTrustEvaluateAsync",
    ):
        assert name in BYPASS_JS
    # The landmine is the CALL — frida 17 removed Memory.writeU32 (the
    # source of a TypeError); the script's explanatory comment may still
    # name it, so ban the parenthesized call form.
    assert "Memory.writeU32(" not in BYPASS_JS
    assert "result.writeU32(1)" in BYPASS_JS


def test_bypass_js_v2_carries_the_engagement_counter():
    assert "SecTrustEvaluateFastAsync" in BYPASS_JS


def test_driver_bookkeeps_count_events_and_reports_engagement():
    host, _, _ = make_host()
    driver = TrustBypassDriver(host, PROCESS)
    driver._handle_message(
        {"payload": {"hooked": "SSL_set_custom_verify", "ok": True, "layer": "boringssl"}}, None
    )
    driver._handle_message({"payload": {"count": "SecTrustEvaluateFastAsync", "n": 1}}, None)
    engagement = driver.engagement()
    assert engagement["hooked"] == {"SSL_set_custom_verify": True}
    assert engagement["counts"] == {"SecTrustEvaluateFastAsync": 1}


def test_driver_takes_the_max_on_replayed_count_events():
    """Script messages can replay/interleave — the bookkeeping must never
    regress a counter (max, not +=)."""
    host, _, _ = make_host()
    driver = TrustBypassDriver(host, PROCESS)
    driver._handle_message({"payload": {"count": "SecTrustEvaluateFastAsync", "n": 2}}, None)
    driver._handle_message({"payload": {"count": "SecTrustEvaluateFastAsync", "n": 1}}, None)
    assert driver.engagement()["counts"] == {"SecTrustEvaluateFastAsync": 2}
