from __future__ import annotations

from pathlib import Path

import pytest

from dokimos.env.vphone2 import host_policy
from dokimos.env.vphone2.bundle import bundle_executable
from dokimos.env.vphone2.errors import Vphone2Error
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


def test_blocked_preflight_triggers_the_escalator(tmp_path):
    # M3: the tier-2 trigger must not be a silent no-op — a `host preflight`
    # carrying the real "AMFI blocked vphone-vm" text drives arm_amfi to run the
    # bundle's own `vphone-escalator allow`.
    bundle = _bundle(tmp_path)
    runner = FakeRunner([ok("")])
    cli = _Cli(["AMFI blocked vphone-vm", "clean preflight"])
    host_policy.arm_amfi(bundle, cli, runner=runner)
    assert runner.calls == [
        [
            "sudo",
            str(bundle_executable(bundle, "vphone-escalator")),
            "allow",
            str(bundle_executable(bundle, "vphone-vm")),
        ]
    ]


def test_escalator_allow_raises_on_a_refused_sudo(tmp_path):
    bundle = _bundle(tmp_path)
    runner = FakeRunner([ok("", stderr="sudo: a password is required", returncode=1)])
    with pytest.raises(Vphone2Error) as excinfo:
        host_policy.escalator_allow(bundle, runner=runner)
    assert "escalator allow failed" in str(excinfo.value)
    assert "password" in excinfo.value.diagnosis


def test_arm_amfi_raises_when_still_blocked_after_allowing(tmp_path):
    # M2: a cancelled sudo / still-blocked amfid must be a diagnosis, not a
    # passing "ready". The blocking text stays in the diagnosis so `_boot` can
    # still recognise it.
    bundle = _bundle(tmp_path)
    runner = FakeRunner([ok("")])  # the allow "succeeds"...
    cli = _Cli(["AMFI blocked vphone-vm"])  # ...but the preflight stays blocked
    with pytest.raises(Vphone2Error) as excinfo:
        host_policy.arm_amfi(bundle, cli, runner=runner)
    assert "still blocks" in str(excinfo.value)
    assert host_policy.is_amfi_blocked(excinfo.value.diagnosis)
    assert len(runner.calls) == 1  # tried the arm once before giving up


def test_arm_amfi_propagates_a_failed_escalator(tmp_path):
    bundle = _bundle(tmp_path)
    runner = FakeRunner([ok("", stderr="sudo: no tty present", returncode=1)])
    cli = _Cli(["AMFI blocked vphone-vm"])
    with pytest.raises(Vphone2Error, match="escalator allow failed"):
        host_policy.arm_amfi(bundle, cli, runner=runner)
