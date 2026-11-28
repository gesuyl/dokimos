import json
from pathlib import Path

import pytest

from dokimos.env.vphone_cli import VphoneCLI, VphoneError
from dokimos.host.runner import CommandResult


class FakeRunner:
    def __init__(self, outputs: dict[tuple[str, ...], CommandResult] | None = None):
        self.outputs = outputs or {}
        self.calls: list[list[str]] = []

    def run(self, args, timeout=None):
        key = tuple(args[:3])
        self.calls.append(list(args))
        if key in self.outputs:
            return self.outputs[key]
        return CommandResult(list(args), 0, "", "")


def _vm_list_json() -> str:
    return json.dumps(
        [
            {
                "name": "dokimos-golden",
                "cpuCount": 8,
                "memoryMB": 8192,
                "diskSizeBytes": 64 * 1024**3,
                "restoreInfo": {
                    "ios": {"version": "26.1", "build": "23B74"},
                    "variant": "jb",
                },
            },
            {"name": "other-vm"},  # restoreInfo missing — must parse defensively
        ]
    )


def test_vm_list_parses_json_defensively():
    cli = VphoneCLI(
        FakeRunner({("vphone-cli", "vm", "list"): CommandResult([], 0, _vm_list_json(), "")})
    )
    vms = cli.vm_list()
    assert [v.name for v in vms] == ["dokimos-golden", "other-vm"]
    assert vms[0].ios_version == "26.1" and vms[0].variant == "jb"
    assert vms[1].ios_version is None


def test_vm_info_parses_single_object():
    payload = json.dumps({"name": "dokimos-golden", "udid": "UDID-1", "restoreInfo": {}})
    cli = VphoneCLI(FakeRunner({("vphone-cli", "vm", "info"): CommandResult([], 0, payload, "")}))
    vm = cli.vm_info("dokimos-golden")
    assert vm.name == "dokimos-golden" and vm.udid == "UDID-1"
    assert vm.ios_version is None and vm.variant is None


def test_vm_exists_true_and_false():
    cli = VphoneCLI(
        FakeRunner({("vphone-cli", "vm", "list"): CommandResult([], 0, _vm_list_json(), "")})
    )
    assert cli.vm_exists("dokimos-golden") is True
    assert cli.vm_exists("nope") is False


def test_vm_list_failure_raises_with_diagnosis():
    cli = VphoneCLI(
        FakeRunner(
            {("vphone-cli", "vm", "list"): CommandResult([], 2, "", "disk images unavailable")}
        )
    )
    with pytest.raises(VphoneError) as exc:
        cli.vm_list()
    assert "disk images unavailable" in exc.value.diagnosis


def test_vm_list_invalid_json_raises_with_diagnosis():
    cli = VphoneCLI(
        FakeRunner({("vphone-cli", "vm", "list"): CommandResult([], 0, "not json", "")})
    )
    with pytest.raises(VphoneError) as exc:
        cli.vm_list()
    assert exc.value.diagnosis


def test_version_pin_mismatch_raises_with_diagnosis():
    runner = FakeRunner(
        {
            ("vphone-cli", "--help"): CommandResult([], 0, "usage: vphone-cli\n", ""),
            ("brew", "list", "--cask"): CommandResult([], 0, "vphone-cli 0.9.0\n", ""),
        }
    )
    cli = VphoneCLI(runner, version_pin="1.0.0")
    with pytest.raises(VphoneError) as exc:
        cli.version()
    assert "1.0.0" in exc.value.diagnosis


def test_version_success_comes_from_brew():
    runner = FakeRunner(
        {
            ("vphone-cli", "--help"): CommandResult([], 0, "usage: vphone-cli\n", ""),
            ("brew", "list", "--cask"): CommandResult([], 0, "vphone-cli 1.0.0\n", ""),
        }
    )
    assert VphoneCLI(runner, version_pin="1.0.0").version() == "1.0.0"


def test_version_unknown_without_brew_skips_pin_comparison():
    runner = FakeRunner({("vphone-cli", "--help"): CommandResult([], 0, "usage: vphone-cli\n", "")})
    # brew not canned → default rc 0 / empty stdout → "unknown"; pin must not raise
    assert VphoneCLI(runner, version_pin="1.0.0").version() == "unknown"


def test_version_binary_unlaunchable_raises_with_diagnosis():
    runner = FakeRunner({("vphone-cli", "--help"): CommandResult([], 134, "", "killed: SIGKILL")})
    with pytest.raises(VphoneError) as exc:
        VphoneCLI(runner).version()
    assert "preflight" in exc.value.diagnosis


def test_vm_create_uses_variant_and_frida_flags(monkeypatch):
    """vm_create runs foreground+interactive, bypassing the capturing runner.

    The command shape is asserted at the foreground-executor seam
    (`_run_foreground`): -V <variant>, and --frida only when requested.
    """
    import dokimos.env.vphone_cli as vc

    calls: list[list[str]] = []

    class FakeCompleted:
        returncode = 0

    def fake_foreground(args, check):
        calls.append(list(args))
        return FakeCompleted()

    monkeypatch.setattr(vc, "_run_foreground", fake_foreground)
    runner = FakeRunner()
    VphoneCLI(runner).vm_create("dokimos-golden", variant="jb", frida=True)
    create = next(c for c in calls if c[:3] == ["vphone-cli", "vm", "create"])
    assert "-V" in create and "jb" in create and "--frida" in create
    VphoneCLI(runner).vm_create("plain", variant="std", frida=False)
    plain = [c for c in calls if c[3] == "plain"][-1]
    assert "--frida" not in plain
    # The capturing CommandRunner must never see the interactive create.
    assert not any(c[:3] == ["vphone-cli", "vm", "create"] for c in runner.calls)


def test_vm_create_failure_raises_with_diagnosis(monkeypatch):
    import dokimos.env.vphone_cli as vc

    class FakeCompleted:
        returncode = 30

    monkeypatch.setattr(vc, "_run_foreground", lambda args, check: FakeCompleted())
    with pytest.raises(VphoneError) as exc:
        VphoneCLI(FakeRunner()).vm_create("dokimos-golden", variant="jb", frida=True)
    assert "pipeline" in exc.value.diagnosis


def test_vm_clone_and_export_commands():
    runner = FakeRunner()
    cli = VphoneCLI(runner)
    cli.vm_clone("dokimos-golden", "assess-demo-20260830")
    cli.vm_export("dokimos-golden", Path("/tmp/g.tzst"))
    assert ["vphone-cli", "vm", "clone", "dokimos-golden", "assess-demo-20260830"] in runner.calls
    export = next(c for c in runner.calls if c[:3] == ["vphone-cli", "vm", "export"])
    assert export[3:] == ["dokimos-golden", "--out", "/tmp/g.tzst"]


def test_vm_stop_failure_raises_with_diagnosis():
    cli = VphoneCLI(
        FakeRunner({("vphone-cli", "vm", "stop"): CommandResult([], 1, "", "no such vm")})
    )
    with pytest.raises(VphoneError) as exc:
        cli.vm_stop("ghost")
    assert "no such vm" in exc.value.diagnosis


def test_vm_delete_uses_force_flag():
    runner = FakeRunner()
    VphoneCLI(runner).vm_delete("assess-demo-1")
    assert ["vphone-cli", "vm", "delete", "--force", "assess-demo-1"] in runner.calls


def test_vm_launch_detached(tmp_path):
    """vm_launch must not wait on the process — it Popens with output to log_path.
    stdin must be DEVNULL: an inherited stdin lets the launcher's serial-console
    bash eat the MCP server's JSON-RPC lines."""
    import subprocess

    import dokimos.env.vphone_cli as vc

    launched: dict = {}

    class FakePopen:
        def __init__(self, args, stdin, stdout, stderr):
            launched["args"] = args
            launched["stdin"] = stdin
            launched["log"] = stdout.name
            self.pid = 4242

    monkey_popen = FakePopen
    original = vc._Popen
    vc._Popen = monkey_popen  # injection seam; implementation detail tested below
    try:
        cli = VphoneCLI(FakeRunner())
        pid = cli.vm_launch("assess-demo", headless=True, log_path=tmp_path / "vm.log")
    finally:
        vc._Popen = original

    assert pid == 4242
    assert "--headless" in launched["args"]
    assert launched["args"][:3] == ["vphone-cli", "vm", "launch", "assess-demo"][:3]
    assert launched["args"][3] == "assess-demo"
    assert launched["log"] == str(tmp_path / "vm.log")
    assert launched["stdin"] == subprocess.DEVNULL


def test_vm_launch_without_headless_omits_flag(tmp_path):
    import dokimos.env.vphone_cli as vc

    launched: dict = {}

    class FakePopen:
        def __init__(self, args, stdin, stdout, stderr):
            launched["args"] = args
            self.pid = 1

    original = vc._Popen
    vc._Popen = FakePopen
    try:
        VphoneCLI(FakeRunner()).vm_launch("vm", headless=False, log_path=tmp_path / "vm.log")
    finally:
        vc._Popen = original
    assert "--headless" not in launched["args"]


def test_vm_import_command():
    runner = FakeRunner()
    VphoneCLI(runner).vm_import(Path("/tmp/g.tzst"), "assess-demo-1")
    assert ["vphone-cli", "vm", "import", "/tmp/g.tzst", "--name", "assess-demo-1"] in runner.calls
