"""The AMFI grant ``vphone-cli`` needs to launch ``vphone-vm``, without launchpad.

AMFI admission lives in amfid's heap (one byte), so ``arm_amfi`` runs before *every* boot.
No execution-policy exception and no Developer-Tools access are required (Task 0): the
bundle is unquarantined, so Gatekeeper does not gate exec here — AMFI does.
"""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from dokimos.env.vphone2.bundle import bundle_executable
from dokimos.host.runner import CommandResult, CommandRunner, LocalCommandRunner

_AMFI_BLOCK = "AMFI blocked vphone-vm"


class _PreflightCli(Protocol):
    """The slice of ``VphoneCLI`` this module drives: a host preflight probe."""

    def host_preflight(self, *, quiet: bool = False) -> CommandResult: ...


def _run(runner: CommandRunner, args: list[str]) -> CommandResult:
    return runner.run(args)


def strip_quarantine(path: Path, *, runner: CommandRunner | None = None) -> None:
    """Drop any quarantine xattr so Gatekeeper cannot block the ad-hoc bundle."""
    _run(runner or LocalCommandRunner(), ["xattr", "-dr", "com.apple.quarantine", str(path)])


def escalator_allow(bundle: Path, *, runner: CommandRunner | None = None) -> None:
    _run(
        runner or LocalCommandRunner(),
        [
            "sudo",
            str(bundle_executable(bundle, "vphone-escalator")),
            "allow",
            str(bundle_executable(bundle, "vphone-vm")),
        ],
    )


def is_amfi_blocked(text: str) -> bool:
    return _AMFI_BLOCK in text


def _preflight_text(cli: _PreflightCli, *, quiet: bool) -> str:
    res = cli.host_preflight(quiet=quiet)
    return res.stdout + res.stderr


def arm_amfi(bundle: Path, cli: _PreflightCli, *, runner: CommandRunner | None = None) -> str:
    """Ensure ``vphone-vm`` is admitted right now; re-apply the byte if AMFI refuses."""
    text = _preflight_text(cli, quiet=True)
    if is_amfi_blocked(text):
        escalator_allow(bundle, runner=runner)
        text = _preflight_text(cli, quiet=True)
    return text
