# tests/env/test_transport.py

import pytest

from dokimos.config import DokimosConfig, SshConfig
from dokimos.env.transport import (
    DialTarget,
    GuestTransport,
    RelayTunnel,
    TunnelError,
    _openssh_supports_askpass,
    is_lnp_denial,
)


def test_is_lnp_denial_matches_only_ehostunreach():
    assert is_lnp_denial(OSError(65, "No route to host"))
    assert is_lnp_denial(OSError("No route to host"))
    assert not is_lnp_denial(OSError("Connection refused"))
    assert not is_lnp_denial(TimeoutError("timed out"))


def test_is_lnp_denial_walks_paramiko_error_dict():
    class NoValidConnectionsError(Exception):
        def __init__(self):
            super().__init__("[Errno None] Unable to connect to port 22222 on 192.168.64.163")
            self.errors = {("192.168.64.163", 22222): OSError(65, "No route to host")}

    assert is_lnp_denial(NoValidConnectionsError())
    assert not is_lnp_denial(OSError("Unable to connect to port 22222"))


def test_is_lnp_denial_walks_cause_chain():
    outer = OSError("Unable to connect to port 22222")
    outer.__cause__ = OSError(65, "No route to host")
    assert is_lnp_denial(outer)


def test_openssh_askpass_capability():
    assert _openssh_supports_askpass("OpenSSH_10.3p1, LibreSSL 3.3.6")
    assert _openssh_supports_askpass("OpenSSH_8.4p1")
    assert not _openssh_supports_askpass("OpenSSH_7.9p1")
    assert not _openssh_supports_askpass("")


class FakeTunnel:
    instances: list["FakeTunnel"] = []

    def __init__(self, guest_ip, ssh_cfg, *, log_path=None):
        self.guest_ip = guest_ip
        self.port = 55555
        self.started = False
        self.stopped = False
        FakeTunnel.instances.append(self)

    def start(self):
        self.started = True
        return self

    @property
    def target(self):
        return DialTarget("127.0.0.1", self.port)

    def healthy(self):
        return self.started and not self.stopped

    def stop(self):
        self.stopped = True


@pytest.fixture(autouse=True)
def _clear_fake_tunnels():
    FakeTunnel.instances = []
    yield
    FakeTunnel.instances = []


def test_direct_transport_never_relays():
    t = GuestTransport(DokimosConfig(transport="direct"), tunnel_factory=FakeTunnel)
    assert t.mode == "direct"
    assert not t.can_relay()
    assert t.endpoint("192.168.64.5", SshConfig()) == DialTarget("192.168.64.5", 22222)
    assert t.enable_relay("192.168.64.5", SshConfig()) is False
    assert t.mode == "direct" and FakeTunnel.instances == []


def test_auto_transport_relays_on_request():
    t = GuestTransport(DokimosConfig(transport="auto"), tunnel_factory=FakeTunnel)
    assert t.endpoint("192.168.64.5", SshConfig()) == DialTarget("192.168.64.5", 22222)
    assert t.can_relay() is True
    assert t.enable_relay("192.168.64.5", SshConfig()) is True
    assert t.mode == "relay" and t.relayed is True
    assert t.endpoint("192.168.64.5", SshConfig()) == DialTarget("127.0.0.1", 55555)
    assert FakeTunnel.instances[-1].started


def test_forced_relay_skips_direct():
    t = GuestTransport(DokimosConfig(transport="relay"), tunnel_factory=FakeTunnel)
    assert t.mode == "relay"
    assert t.endpoint("192.168.64.5", SshConfig()) == DialTarget("127.0.0.1", 55555)
    assert FakeTunnel.instances[-1].guest_ip == "192.168.64.5"


def test_ip_change_rebuilds_tunnel():
    t = GuestTransport(DokimosConfig(transport="relay"), tunnel_factory=FakeTunnel)
    t.endpoint("192.168.64.5", SshConfig())
    first = FakeTunnel.instances[-1]
    t.endpoint("192.168.64.6", SshConfig())
    assert first.stopped is True
    assert FakeTunnel.instances[-1].guest_ip == "192.168.64.6"
    assert len(FakeTunnel.instances) == 2


def test_close_stops_tunnel():
    t = GuestTransport(DokimosConfig(transport="relay"), tunnel_factory=FakeTunnel)
    t.endpoint("192.168.64.5", SshConfig())
    tunnel = FakeTunnel.instances[-1]
    t.close()
    assert tunnel.stopped is True


class FakeProc:
    def __init__(self, argv, env):
        self.argv = argv
        self.env = env
        self.returncode = None

    def poll(self):
        return self.returncode

    def terminate(self):
        self.returncode = 0

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.returncode = -9


def _tunnel(tmp_path, monkeypatch, *, version, sshpass, helper_exists):
    helper = tmp_path / "askpass.sh"
    if helper_exists:
        helper.write_text("#!/bin/sh\n")
    captured: dict = {}

    def popen(argv, **kwargs):
        proc = FakeProc(argv, kwargs.get("env", {}))
        captured["proc"] = proc
        return proc

    t = RelayTunnel(
        "192.168.64.5",
        SshConfig(),
        sshpass=sshpass,
        askpass_helper=helper,
        popen=popen,
        ready=lambda *a, **k: True,
    )
    monkeypatch.setattr(t, "_version_text", lambda: version)
    t.port = 45678
    return t, captured


def test_tunnel_uses_askpass_when_supported(tmp_path, monkeypatch):
    t, _ = _tunnel(tmp_path, monkeypatch, version="OpenSSH_10.3p1", sshpass="", helper_exists=True)
    argv, env = t._plan()
    assert argv[0] == "/usr/bin/ssh"
    assert env["SSH_ASKPASS_REQUIRE"] == "force"
    assert env["DOKIMOS_SSH_PW"] == "alpine"
    assert "127.0.0.1:45678:127.0.0.1:22222" in argv


def test_tunnel_falls_back_to_sshpass(tmp_path, monkeypatch):
    t, _ = _tunnel(
        tmp_path, monkeypatch, version="OpenSSH_7.9p1", sshpass="/x/sshpass", helper_exists=False
    )
    argv, env = t._plan()
    assert argv[:3] == ["/x/sshpass", "-e", "/usr/bin/ssh"]
    assert env["SSHPASS"] == "alpine"


def test_tunnel_without_auth_method_raises(tmp_path, monkeypatch):
    t, _ = _tunnel(tmp_path, monkeypatch, version="OpenSSH_7.9p1", sshpass="", helper_exists=False)
    with pytest.raises(TunnelError) as exc:
        t._plan()
    assert "sshpass" in exc.value.diagnosis


def test_tunnel_start_and_stop(tmp_path, monkeypatch):
    t, captured = _tunnel(
        tmp_path, monkeypatch, version="OpenSSH_10.3p1", sshpass="", helper_exists=True
    )
    t.start()
    assert t.healthy() is True
    assert captured["proc"].poll() is None
    t.stop()
    assert captured["proc"].returncode == 0
