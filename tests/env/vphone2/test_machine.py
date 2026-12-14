from __future__ import annotations

from pathlib import Path

from dokimos.env.vphone2.machine import (
    machine_dir,
    machines_root,
    parse_machine,
    socket_is_live,
    socket_path,
)


def test_machines_root_prefers_an_explicit_path_then_defaults(tmp_path: Path) -> None:
    assert machines_root(tmp_path / "explicit") == tmp_path / "explicit"
    assert machines_root() == Path.home() / ".vphone" / "machines"


def test_paths() -> None:
    assert machine_dir(Path("/lib"), "Papaya") == Path("/lib/Papaya")
    assert socket_path(Path("/lib"), "Papaya") == Path("/lib/Papaya/vphone.sock")


def test_parse_machine_tolerates_missing_keys() -> None:
    machine = parse_machine({"name": "M"})
    assert machine.name == "M"
    assert not machine.running  # no root -> liveness is not probed
    assert machine.control_socket is None


def test_parse_machine_reads_the_vm_list_report_shape() -> None:
    # The report is a VPhoneBundleReport: versions live under restoreInfo and
    # there is no `state`; `state`/`running` come from the control socket.
    machine = parse_machine(
        {
            "name": "Papaya",
            "udid": "0000FE01-ABC",
            "restoreInfo": {
                "ios": {"version": "27.2", "build": "24B119"},
                "cloudOS": {"version": "27.2", "build": "24B115"},
                "device": "iPhone99,11",
            },
            "cpuCount": 5,
            "memoryMB": 8192,
            "network": {"mode": "nat", "macAddress": "aa:bb"},
            "template": "bd23ee9d1197",
        }
    )
    assert machine.state == "stopped"
    assert not machine.running
    assert machine.ios == "27.2"
    assert machine.cloud_os == "27.2"
    assert machine.device == "iPhone99,11"
    assert machine.cpu_count == 5
    assert machine.memory_mb == 8192
    assert machine.network == "nat"
    assert machine.template == "bd23ee9d1197"


def test_parse_machine_state_follows_the_control_socket(tmp_path: Path, monkeypatch) -> None:
    from dokimos.env.vphone2 import machine as mod

    # The probe itself is `socket_is_live`, tested below; here we only need the
    # state to follow it (the socket path is root/<name>/vphone.sock).
    monkeypatch.setattr(mod, "socket_is_live", lambda path: True)
    assert parse_machine({"name": "M"}, root=tmp_path).state == "running"
    monkeypatch.setattr(mod, "socket_is_live", lambda path: False)
    assert parse_machine({"name": "M"}, root=tmp_path).state == "stopped"


def test_socket_is_live_matches_vphone_rules() -> None:
    import os
    import shutil
    import socket as _socket
    import tempfile

    # A unix-socket path must be short (< ~104 bytes), so use the temp dir root.
    root = Path(tempfile.gettempdir()) / f"dok-sock-{os.getpid()}"
    root.mkdir(parents=True, exist_ok=True)
    try:
        assert socket_is_live(root / "missing.sock") is False  # missing -> not live
        plain = root / "na"
        plain.write_text("x")
        assert socket_is_live(plain) is False  # not a socket -> not live

        stale = root / "stale.sock"
        server = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        server.bind(str(stale))
        server.listen(1)
        server.close()  # the file remains but now refuses -> stale
        assert socket_is_live(stale) is False

        live = root / "live.sock"
        server = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        server.bind(str(live))
        server.listen(1)
        try:
            assert socket_is_live(live) is True  # listening -> live
        finally:
            server.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)
