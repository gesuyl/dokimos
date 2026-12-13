from __future__ import annotations

from pathlib import Path

from dokimos.env.vphone2.machine import machine_dir, machines_root, parse_machine, socket_path


def test_machines_root_prefers_an_explicit_path_then_defaults(tmp_path: Path) -> None:
    assert machines_root(tmp_path / "explicit") == tmp_path / "explicit"
    assert machines_root() == Path.home() / ".vphone" / "machines"


def test_paths() -> None:
    assert machine_dir(Path("/lib"), "Papaya") == Path("/lib/Papaya")
    assert socket_path(Path("/lib"), "Papaya") == Path("/lib/Papaya/vphone.sock")


def test_parse_machine_tolerates_missing_keys() -> None:
    machine = parse_machine({"name": "M", "state": "running"})
    assert machine.name == "M"
    assert machine.running
    assert not machine.panicked
    assert machine.control_socket is None


def test_parse_machine_reads_vm_list_fields() -> None:
    machine = parse_machine(
        {
            "name": "Papaya",
            "state": "busy: create",
            "ios": "27.2 (24B119)",
            "cloudOS": "26.4 (23E5207q)",
            "controlSocket": "/a/vphone.sock",
            "cpuCount": 5,
            "memoryMB": 8192,
            "panicked": True,
        }
    )
    assert machine.busy
    assert machine.ios == "27.2 (24B119)"
    assert machine.cloud_os == "26.4 (23E5207q)"
    assert machine.control_socket == Path("/a/vphone.sock")
    assert machine.cpu_count == 5
    assert machine.panicked
