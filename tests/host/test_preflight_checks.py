from pathlib import Path

from dokimos.env.vphone2.bundle import bundle_path
from dokimos.host.preflight import _probe_boot_args, _probe_bundle, _probe_escalator
from dokimos.host.runner import CommandResult


class _Runner:
    def __init__(self, stdout: str) -> None:
        self.stdout = stdout
        self.calls: list[list[str]] = []

    def run(self, args, timeout=None):
        self.calls.append(list(args))
        return CommandResult(list(args), 0, self.stdout, "")


def _installed_bundle(root: Path, version: str) -> Path:
    macos = bundle_path(version, root=root) / "Contents" / "MacOS"
    macos.mkdir(parents=True)
    for name in ("vphone-cli", "vphone-escalator"):
        (macos / name).write_text("x")
    return bundle_path(version, root=root)


def test_bundle_probe_passes_when_installed(tmp_path: Path) -> None:
    _installed_bundle(tmp_path, "2.19.0")
    out = _probe_bundle("2.19.0", root=tmp_path)
    assert out.status == "pass" and "2.19.0" in out.detail


def test_bundle_probe_fails_when_missing(tmp_path: Path) -> None:
    out = _probe_bundle("2.19.0", root=tmp_path)
    assert out.status == "fail"
    assert "vm setup" in (out.remediation or "")


def test_bundle_probe_unknown_without_a_pin(tmp_path: Path) -> None:
    out = _probe_bundle(None, root=tmp_path)
    assert out.status == "unknown"


def test_escalator_probe_reports_status(tmp_path: Path) -> None:
    _installed_bundle(tmp_path, "2.19.0")
    runner = _Runner("host\n  vm.cs_system_enforcement 1  (code patching is fatal here)\n")
    out = _probe_escalator(runner, "2.19.0", root=tmp_path)
    assert out.status == "pass"
    assert runner.calls[0][0].endswith("vphone-escalator") and runner.calls[0][1] == "status"


def test_escalator_probe_fails_when_missing(tmp_path: Path) -> None:
    out = _probe_escalator(_Runner(""), "2.19.0", root=tmp_path)
    assert out.status == "fail"


def test_boot_args_empty_reads_as_none():
    out = _probe_boot_args(_Runner(""))
    assert out.status == "pass" and out.detail == "(none)"


def test_boot_args_reports_and_warns_on_the_amfi_boot_arg():
    out = _probe_boot_args(_Runner("amfi_get_out_of_my_way=1 -v"))
    assert out.status == "warn"
    assert "amfi_get_out_of_my_way" in out.detail
