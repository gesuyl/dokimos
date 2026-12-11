from __future__ import annotations

import json
from pathlib import Path

import pytest

from dokimos.env.vphone2.cli import CliRpc, LaunchpadCLI, find_launchpad_cli
from dokimos.env.vphone2.errors import GuestError, Vphone2Error
from tests.env.vphone2._fakes import FakeRunner, ok


def test_status(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {
        "hostReady": True,
        "helper": "ready (22)",
        "defaultBundle": "2.19.0",
        "activeBundle": "2.19.0",
        "bundleReady": True,
        "canInstallBundles": True,
        "machines": 1,
        "running": 0,
        "libraries": ["/Users/x/.vphone/machines"],
    }
    cli = LaunchpadCLI(FakeRunner([ok(json.dumps(payload))]), binary="vp")
    status = cli.status()
    assert status.ready
    assert status.helper_ready
    assert status.machines == 1
    assert status.libraries == ("/Users/x/.vphone/machines",)


def test_status_not_ready() -> None:
    cli = LaunchpadCLI(
        FakeRunner([ok(json.dumps({"hostReady": True, "helper": "missing"}))]), binary="vp"
    )
    assert not cli.status().ready


def test_vm_list_and_machine() -> None:
    machines = [
        {"name": "Papaya", "state": "stopped", "ios": "27.2 (24B119)"},
        {"name": "Kumquat", "state": "running", "ios": "26.1 (23B85)"},
    ]
    cli = LaunchpadCLI(FakeRunner([ok(json.dumps(machines))]), binary="vp")
    listed = cli.vm_list()
    assert [m.name for m in listed] == ["Papaya", "Kumquat"]
    assert listed[1].running


def test_guest_rpc_ok_omits_empty_params() -> None:
    runner = FakeRunner([ok(json.dumps({"ok": True, "result": {"hello": 1}}))])
    cli = LaunchpadCLI(runner, binary="vp")
    assert cli.guest_rpc("Papaya", "device.info") == {"hello": 1}
    assert runner.calls[0] == ["vp", "guest", "rpc", "Papaya", "device.info"]


def test_guest_rpc_passes_params_and_screen() -> None:
    runner = FakeRunner([ok(json.dumps({"ok": True, "result": {}}))])
    cli = LaunchpadCLI(runner, binary="vp")
    cli.guest_rpc("Papaya", "apps.launch", {"bundle_id": "com.x"}, screen=True)
    assert runner.calls[0] == [
        "vp",
        "guest",
        "rpc",
        "Papaya",
        "apps.launch",
        '{"bundle_id": "com.x"}',
        "--screen",
    ]


def test_guest_rpc_error_from_stderr_json() -> None:
    stderr = 'progress\n{"code":"not_found","message":"Unknown method: nope"}\n'
    runner = FakeRunner([ok("", stderr=stderr, returncode=1)])
    cli = LaunchpadCLI(runner, binary="vp")
    with pytest.raises(GuestError) as excinfo:
        cli.guest_rpc("Papaya", "nope")
    assert excinfo.value.code == "not_found"
    assert excinfo.value.plane == "target"


def test_guest_rpc_not_connected_is_environment() -> None:
    runner = FakeRunner([ok("", stderr="error: guest not connected\n", returncode=1)])
    cli = LaunchpadCLI(runner, binary="vp")
    with pytest.raises(GuestError) as excinfo:
        cli.guest_rpc("Papaya", "device.info")
    assert excinfo.value.plane == "environment"


def test_guest_rpc_ok_false_on_stdout() -> None:
    runner = FakeRunner(
        [ok(json.dumps({"ok": False, "error": {"code": "invalid_param", "message": "x"}}))]
    )
    cli = LaunchpadCLI(runner, binary="vp")
    with pytest.raises(GuestError) as excinfo:
        cli.guest_rpc("Papaya", "ui.tree", {"bogus": 1})
    assert excinfo.value.code == "invalid_param"
    assert excinfo.value.plane == "dokimos"


def test_vm_start_parses_machine() -> None:
    runner = FakeRunner([ok(json.dumps({"name": "Papaya", "state": "running"}))])
    cli = LaunchpadCLI(runner, binary="vp")
    machine = cli.vm_start("Papaya", wait=True)
    assert machine is not None and machine.running
    assert runner.calls[0][:4] == ["vp", "vm", "start", "Papaya"]
    assert "--wait" in runner.calls[0]


def test_vm_create_builds_its_argv_and_runs_foreground(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    class _Proc:
        returncode = 0

    monkeypatch.setattr(
        "dokimos.env.vphone2.cli._run_foreground",
        lambda args, **kw: calls.append(list(args)) or _Proc(),
    )
    LaunchpadCLI(binary="vp").vm_create(
        "Durian",
        iphone_source="ipsw",
        cloudos_source="cloud",
        device="iPhone17,3",
        preset="minimal",
    )
    assert calls[0] == [
        "vp",
        "vm",
        "create",
        "Durian",
        "--iphone-source",
        "ipsw",
        "--cloudos-source",
        "cloud",
        "--device",
        "iPhone17,3",
        "--preset",
        "minimal",
    ]


def test_vm_create_failure_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Proc:
        returncode = 2

    monkeypatch.setattr("dokimos.env.vphone2.cli._run_foreground", lambda args, **kw: _Proc())
    with pytest.raises(Vphone2Error) as excinfo:
        LaunchpadCLI(binary="vp").vm_create("Durian")
    assert "vm create Durian" in str(excinfo.value)


class _FakeProc:
    def __init__(self, returncode: int, stdout: list[str], stderr: list[str]) -> None:
        self.returncode = returncode
        self.stdout = iter(stdout)
        self.stderr = iter(stderr)

    def wait(self, timeout: float | None = None) -> int:
        return self.returncode


class _Live:
    def __init__(self) -> None:
        self.events: list[str] = []
        self.started = False

    def start(self) -> None:
        self.started = True

    def feed(self, line: str) -> None:
        self.events.append(line)

    def finish(self) -> None:
        self.events.append("<finish>")


def test_vm_create_streams_stderr_and_returns_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    proc = _FakeProc(0, ['{"template": "b3f8"}\n'], ["$ vphone-cli vm create Durian\n", "hi\n"])
    monkeypatch.setattr("dokimos.env.vphone2.cli._popen", lambda *a, **k: proc)
    live = _Live()
    out = LaunchpadCLI(binary="vp").vm_create("Durian", live=live)
    assert out == '{"template": "b3f8"}\n'
    assert live.events == ["$ vphone-cli vm create Durian", "hi", "<finish>"]


def test_vm_create_stream_finishes_and_raises_on_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    proc = _FakeProc(1, [], ["boom\n"])
    monkeypatch.setattr("dokimos.env.vphone2.cli._popen", lambda *a, **k: proc)
    live = _Live()
    with pytest.raises(Vphone2Error):
        LaunchpadCLI(binary="vp").vm_create("Durian", live=live)
    assert live.events == ["boom", "<finish>"]  # the window is cleared even on failure
    assert live.started  # the keep-alive ticker was started


class _InterruptProc(_FakeProc):
    def __init__(self) -> None:
        super().__init__(1, [], [])
        self.stderr = self._interrupting()
        self.terminated = False

    @staticmethod
    def _interrupting():
        yield "working\n"
        raise KeyboardInterrupt

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:  # pragma: no cover - only if terminate is ignored
        pass


def test_vm_create_takes_the_child_down_on_ctrl_c(monkeypatch: pytest.MonkeyPatch) -> None:
    proc = _InterruptProc()
    monkeypatch.setattr("dokimos.env.vphone2.cli._popen", lambda *a, **k: proc)
    live = _Live()
    with pytest.raises(KeyboardInterrupt):
        LaunchpadCLI(binary="vp").vm_create("Durian", live=live)
    assert proc.terminated  # the child is not orphaned
    assert live.events == ["working", "<finish>"]


def test_non_json_is_our_bug() -> None:
    cli = LaunchpadCLI(FakeRunner([ok("not json")]), binary="vp")
    with pytest.raises(Vphone2Error) as excinfo:
        cli.status()
    assert excinfo.value.plane == "dokimos"


def test_cli_rpc_delegates() -> None:
    runner = FakeRunner([ok(json.dumps({"ok": True, "result": {"a": 1}}))])
    cli = LaunchpadCLI(runner, binary="vp")
    assert CliRpc(cli, "P").rpc("device.info") == {"a": 1}


def test_find_launchpad_cli_env_override(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake = tmp_path / "cli"
    fake.write_text("#!/bin/sh\n")
    monkeypatch.setenv("VPHONE_LAUNCHPAD_CLI", str(fake))
    assert find_launchpad_cli() == str(fake)
