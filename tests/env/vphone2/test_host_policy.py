from __future__ import annotations

from pathlib import Path

from dokimos.env.vphone2 import host_policy
from dokimos.env.vphone2.bundle import bundle_executable
from tests.env.vphone2._fakes import FakeRunner, ok


class _Cli:
    """host_preflight() returns canned results, one per call."""

    def __init__(self, results: list[str]) -> None:
        self._results = list(results)
        self.calls = 0

    def host_preflight(self, *, quiet: bool = False):
        self.calls += 1
        text = self._results.pop(0) if len(self._results) > 1 else self._results[0]
        return ok(text, returncode=1 if host_policy.is_amfi_blocked(text) else 0)


def _bundle(tmp: Path) -> Path:
    b = tmp / "VPhone.bundle" / "Contents" / "MacOS"
    b.mkdir(parents=True)
    for name in ("vphone-cli", "vphone-vm", "vphone-escalator"):
        (b / name).write_text("x")
    return b.parent.parent


def test_strip_quarantine_runs_xattr(tmp_path):
    target = tmp_path / "VPhone.bundle"
    target.mkdir()
    runner = FakeRunner([ok("")])
    host_policy.strip_quarantine(target, runner=runner)
    assert runner.calls[0] == ["xattr", "-dr", "com.apple.quarantine", str(target)]


def test_escalator_allow_invokes_bundle_escalator(tmp_path):
    bundle = _bundle(tmp_path)
    runner = FakeRunner([ok("")])
    host_policy.escalator_allow(bundle, runner=runner)
    assert runner.calls[0] == [
        "sudo",
        str(bundle_executable(bundle, "vphone-escalator")),
        "allow",
        str(bundle_executable(bundle, "vphone-vm")),
    ]


def test_is_amfi_blocked_matches_the_launcher_string():
    assert host_policy.is_amfi_blocked(
        "dfu  error: AMFI blocked vphone-vm, so the VM could not start."
    )
    assert not host_policy.is_amfi_blocked("preflight passed")


def test_arm_amfi_only_allows_when_blocked(tmp_path):
    bundle = _bundle(tmp_path)
    runner = FakeRunner([ok("")])  # the sudo escalator allow
    cli = _Cli(["AMFI blocked vphone-vm", "clean preflight"])
    verdict = host_policy.arm_amfi(bundle, cli, runner=runner)
    assert verdict == "clean preflight"
    assert cli.calls == 2  # preflight (blocked), allow, preflight (clean)
    assert runner.calls[0][1].endswith("vphone-escalator")
