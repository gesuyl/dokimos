"""The AMFI grant ``vphone-cli`` needs to launch ``vphone-vm``, without launchpad.

AMFI admission lives in amfid's heap (one byte), so ``arm_amfi`` runs before *every* boot.
No execution-policy exception and no Developer-Tools access are required (Task 0): the
bundle is unquarantined, so Gatekeeper does not gate exec here — AMFI does.
"""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from dokimos.env.vphone2.bundle import bundle_executable
from dokimos.env.vphone2.errors import Vphone2Error
from dokimos.host.runner import CommandResult, CommandRunner, LocalCommandRunner

_AMFI_BLOCK = "AMFI blocked vphone-vm"


class _PreflightCli(Protocol):
    """The slice of ``VphoneCLI`` this module drives: a host preflight probe."""

    def host_preflight(self, *, quiet: bool = False) -> CommandResult: ...


def _run(runner: CommandRunner, args: list[str]) -> CommandResult:
    return runner.run(args)


def strip_quarantine(path: Path, *, runner: CommandRunner | None = None) -> None:
    """Drop any quarantine xattr so Gatekeeper cannot block the ad-hoc bundle.

    ``xattr`` is macOS-only and a path with no attribute is not an error, so a
    missing binary (non-macOS CI) or a non-zero exit must not fail acquisition.
    """
    try:
        _run(runner or LocalCommandRunner(), ["xattr", "-dr", "com.apple.quarantine", str(path)])
    except OSError:
        return


def escalator_allow(bundle: Path, *, runner: CommandRunner | None = None) -> None:
    """Grant ``vphone-vm`` its AMFI admission; a refused/cancelled ``sudo`` is fatal.

    ``sudo`` cancelling (or a non-zero exit) used to be discarded, which made a
    still-blocked amfid look "armed". Raise so the caller reports a diagnosis.
    """
    res = _run(
        runner or LocalCommandRunner(),
        [
            "sudo",
            str(bundle_executable(bundle, "vphone-escalator")),
            "allow",
            str(bundle_executable(bundle, "vphone-vm")),
        ],
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()[:300] or f"exit {res.returncode}"
        raise Vphone2Error("vphone-escalator allow failed", diagnosis=detail)


def is_amfi_blocked(text: str) -> bool:
    return _AMFI_BLOCK in text


def _preflight_text(cli: _PreflightCli, *, quiet: bool) -> str:
    res = cli.host_preflight(quiet=quiet)
    return res.stdout + res.stderr


def arm_amfi(bundle: Path, cli: _PreflightCli, *, runner: CommandRunner | None = None) -> str:
    """Ensure ``vphone-vm`` is admitted right now; re-apply the byte if AMFI refuses.

    A still-blocked preflight after the arm is a diagnosis, not a silent pass: the
    ``# stage`` boot path and the ``host verify`` row must both report the block.
    """
    text = _preflight_text(cli, quiet=True)
    if is_amfi_blocked(text):
        escalator_allow(bundle, runner=runner)
        text = _preflight_text(cli, quiet=True)
        if is_amfi_blocked(text):
            raise Vphone2Error(
                "AMFI still blocks vphone-vm after arming", diagnosis=text.strip()[:300]
            )
    return text
