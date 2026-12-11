from __future__ import annotations

from pathlib import Path

from dokimos.env.vphone2.frida import (
    _guest_ipv4,
    capture_in_process,
    ensure_frida_server,
)
from dokimos.env.vphone2.session import VphoneSession
from tests.env.vphone2._fakes import FakeRpc


class _FakeCli:
    def __init__(self) -> None:
        self.pushes: list[tuple[str, str]] = []

    def guest_push(self, machine: str, local: Path, remote: str, **kw: object) -> None:
        self.pushes.append((str(local), remote))


class _FakeScript:
    def __init__(self) -> None:
        self._handler = None
        self.loaded = False
        self.unloaded = False

    def on(self, event: str, handler: object) -> None:
        self._handler = handler

    def load(self) -> None:
        self.loaded = True
        assert callable(self._handler)
        self._handler(
            {"type": "send", "payload": {"t": "request", "url": "https://x/api", "method": "POST"}},
            None,
        )
        self._handler({"type": "send", "payload": {"t": "keychain", "op": "SecItemAdd"}}, None)

    def unload(self) -> None:
        self.unloaded = True


class _FakeSession:
    def __init__(self) -> None:
        self.script = _FakeScript()
        self.detached = False

    def create_script(self, source: str) -> _FakeScript:
        self.source = source
        return self.script

    def detach(self) -> None:
        self.detached = True


class _FakeDevice:
    def __init__(self) -> None:
        self.session = _FakeSession()
        self.attached: object = None

    def attach(self, target: object) -> _FakeSession:
        self.attached = target
        return self.session


def test_ensure_frida_server_pushes_and_loads(tmp_path: Path) -> None:
    binary = tmp_path / "frida-server"
    binary.write_bytes(b"srv")
    (tmp_path / "frida-agent.dylib").write_bytes(b"agent")
    cli = _FakeCli()
    rpc = FakeRpc(
        {
            "files.chmod": {},
            "files.write": {},
            "services.load": {},
            "services.start": {},
        }
    )
    ensure_frida_server(cli, "Durian", VphoneSession(rpc), binary)  # type: ignore[arg-type]
    assert [remote for _, remote in cli.pushes] == [
        "/private/var/dokimos/frida-server",
        "/private/var/dokimos/frida-agent.dylib",
    ]
    methods = [c[0] for c in rpc.calls]
    assert "files.chmod" in methods and "services.load" in methods and "services.start" in methods


def test_capture_in_process_collects_and_drives() -> None:
    device = _FakeDevice()
    drove: list[bool] = []
    result = capture_in_process(device, 42, drive=lambda: drove.append(True), settle=0)  # type: ignore[arg-type]
    assert device.attached == 42
    assert drove == [True]
    assert [r["url"] for r in result.requests] == ["https://x/api"]
    assert result.keychain_ops == [{"t": "keychain", "op": "SecItemAdd"}]
    assert device.session.script.loaded and device.session.script.unloaded
    assert device.session.detached


def test_guest_ipv4_picks_en0() -> None:
    rpc = FakeRpc({"device.network": {"addresses": ["lo0 127.0.0.1", "en0 192.168.64.5"]}})
    assert _guest_ipv4(VphoneSession(rpc)) == "192.168.64.5"


class _ScanExports:
    def __init__(self, hits: dict[str, list[str]]) -> None:
        self._hits = hits

    def scan(self, pattern: str, budget_ms: int = 0) -> list[str]:
        return self._hits.get(pattern, [])


class _ScanScript:
    def __init__(self, hits: dict[str, list[str]]) -> None:
        self.exports_sync = _ScanExports(hits)

    def load(self) -> None:
        return None

    def unload(self) -> None:
        return None


class _ScanSession:
    def __init__(self, hits: dict[str, list[str]]) -> None:
        self._hits = hits

    def create_script(self, source: str) -> _ScanScript:
        return _ScanScript(self._hits)

    def detach(self) -> None:
        return None


class _ScanDevice:
    def __init__(self, hits: dict[str, list[str]]) -> None:
        self._hits = hits

    def attach(self, target: object) -> _ScanSession:
        return _ScanSession(self._hits)


def test_scan_memory_returns_only_hits() -> None:
    from dokimos.env.vphone2.frida import _MEMORY_PATTERNS, scan_memory

    device = _ScanDevice({_MEMORY_PATTERNS["tok_"]: ["0x1000"]})
    assert scan_memory(device, 7) == {"tok_": ["0x1000"]}


def test_run_bounded_returns_value_and_times_out() -> None:
    import threading

    import pytest

    from dokimos.env.vphone2.frida import FridaError, run_bounded

    assert run_bounded(lambda: 42, timeout=5, what="quick") == 42

    release = threading.Event()
    try:
        with pytest.raises(FridaError) as exc:
            run_bounded(release.wait, timeout=0.05, what="attach")
        assert "attach" in str(exc.value) and "exceeded" in str(exc.value)
    finally:
        release.set()


class _BlockingDevice:
    """A device whose attach wedges, like a dead frida-server."""

    def __init__(self) -> None:
        self.release = __import__("threading").Event()

    def attach(self, target: object) -> object:
        self.release.wait()
        return object()


def test_capture_in_process_abandons_a_wedged_attach() -> None:
    import pytest

    from dokimos.env.vphone2.frida import FridaError, capture_in_process

    device = _BlockingDevice()
    try:
        with pytest.raises(FridaError):
            capture_in_process(device, 1, drive=lambda: None, settle=0, timeout=0.05)
    finally:
        device.release.set()


def test_scan_memory_abandons_a_wedged_attach() -> None:
    import pytest

    from dokimos.env.vphone2.frida import FridaError, scan_memory

    device = _BlockingDevice()
    try:
        with pytest.raises(FridaError):
            scan_memory(device, 1, timeout=0.05)
    finally:
        device.release.set()
