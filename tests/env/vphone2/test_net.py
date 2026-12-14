from __future__ import annotations

import base64
import plistlib
from pathlib import Path

from dokimos.env.vphone2 import net
from dokimos.env.vphone2.net import configure_guest_proxy, prepare_guest_network
from dokimos.env.vphone2.session import VphoneSession
from tests.env.vphone2._fakes import FakeRpc

_TARGET = {
    "HTTPEnable": 1,
    "HTTPProxy": "192.168.64.1",
    "HTTPPort": 8080,
    "HTTPSEnable": 1,
    "HTTPSProxy": "192.168.64.1",
    "HTTPSPort": 8080,
    "ProxyAutoConfigEnable": 0,
}


def _written_plist(rpc: FakeRpc) -> dict:
    call = next(c for c in rpc.calls if c[0] == "files.write")
    assert call[1] is not None
    return plistlib.loads(base64.b64decode(call[1]["content"]))


def test_configure_guest_proxy_writes_every_service() -> None:
    prefs = {"NetworkServices": {"A": {"Proxies": {}}, "B": {}}}
    rpc = FakeRpc(
        {"files.plist": {"plist": prefs}, "files.write": {}, "processes.list": {"processes": []}}
    )
    assert configure_guest_proxy(VphoneSession(rpc), "192.168.64.1", 8080, settle=0) is True
    written = _written_plist(rpc)
    for service in written["NetworkServices"].values():
        assert service["Proxies"] == _TARGET
    links = [c[1]["link"] for c in rpc.calls if c[0] == "send:network"]
    assert links == ["down", "up"]  # the NIC replug that makes the proxy take effect


def test_configure_guest_proxy_is_a_noop_when_current() -> None:
    prefs = {"NetworkServices": {"A": {"Proxies": _TARGET}}}
    rpc = FakeRpc({"files.plist": {"plist": prefs}})
    assert configure_guest_proxy(VphoneSession(rpc), "192.168.64.1", 8080, settle=0) is False
    assert not any(call[0] == "files.write" for call in rpc.calls)


def test_prepare_guest_network_installs_ca(tmp_path: Path, monkeypatch) -> None:
    confdir = tmp_path / "mitm"
    confdir.mkdir()
    (confdir / "mitmproxy-ca-cert.pem").write_text("-----BEGIN CERTIFICATE-----\nMIIB\n")
    monkeypatch.setattr(net, "ensure_confdir", lambda _c: None)
    monkeypatch.setattr(net, "ca_fingerprint", lambda _p: "sha256:test")
    monkeypatch.setattr(net.VphoneSession, "replug_network", lambda self, **k: None)
    rpc = FakeRpc(
        {
            "files.plist": {"plist": {"NetworkServices": {"A": {}}}},
            "files.write": {},
            "processes.list": {"processes": []},
            "security.ca_install": {"sha256": "x", "subject": "y", "domain": "user"},
        }
    )
    outcome = prepare_guest_network(
        VphoneSession(rpc), None, proxy_host="192.168.64.1", proxy_port=8080, confdir=confdir
    )
    assert outcome.errors is None
    assert outcome.ca_fingerprint == "sha256:test"
    assert any(call[0] == "security.ca_install" for call in rpc.calls)


def test_prepare_guest_network_records_errors(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(net, "ensure_confdir", lambda _c: None)
    monkeypatch.setattr(net, "ca_fingerprint", lambda _p: None)
    rpc = FakeRpc({"files.plist": {"plist": {}}})  # no mitmproxy-ca-cert.pem on disk
    outcome = prepare_guest_network(
        VphoneSession(rpc), None, proxy_host="h", proxy_port=1, confdir=tmp_path / "missing"
    )
    assert outcome.errors is not None
    assert "trust" in outcome.errors


def test_capture_traffic_caps_the_window_and_defaults_to_en0():
    from dokimos.env.vphone2.net import capture_traffic

    rpc = FakeRpc({"network.capture": {"path": "/private/var/tmp/cap.pcap", "packets": 5}})
    out = capture_traffic(VphoneSession(rpc), seconds=120)  # the verb caps at 60
    assert out["packets"] == 5
    assert rpc.calls[0] == ("network.capture", {"seconds": 60.0, "interface": "en0"})
