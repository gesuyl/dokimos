"""Wrap pinned vphone-cli commands and translate failures into diagnoses."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dokimos.host.runner import CommandResult, CommandRunner, LocalCommandRunner

# Seam for tests: vm_launch must detach (vm launch streams the guest serial
# console in the foreground), so it Popens with output redirected to a log file.
# Typed as a broad callable so tests can substitute a fake Popen.
_Popen: Callable[..., Any] = subprocess.Popen

# Seam for tests: vm_create must stay foreground and interactive (sudo prompt),
# so it deliberately bypasses the capturing CommandRunner and runs the child
# attached to the user's terminal.
_run_foreground: Callable[..., Any] = subprocess.run


class VphoneError(Exception):
    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis


@dataclass(frozen=True)
class VmReport:
    name: str
    ios_version: str | None = None
    ios_build: str | None = None
    variant: str | None = None
    udid: str | None = None


def _report_from_json(data: dict) -> VmReport:
    restore = data.get("restoreInfo") or {}
    ios = restore.get("ios") or {}
    return VmReport(
        name=data.get("name", ""),
        ios_version=ios.get("version"),
        ios_build=ios.get("build"),
        variant=restore.get("variant"),
        udid=data.get("udid"),
    )


class VphoneCLI:
    def __init__(
        self,
        runner: CommandRunner | None = None,
        *,
        binary: str = "vphone-cli",
        version_pin: str | None = None,
    ) -> None:
        self._runner = runner if runner is not None else LocalCommandRunner()
        self._binary = binary
        self._pin = version_pin

    def version(self) -> str:
        # vphone-cli has no --version flag; launchability is proven by --help
        # (the same probe its own preflight script uses), and the installed
        # version comes from brew — which is also where the pin is enforced.
        res = self._run([self._binary, "--help"], timeout=15)
        if res.returncode in (-9, 137):
            raise VphoneError(
                f"vphone-cli killed on launch (rc {res.returncode})",
                diagnosis=(
                    "AMFI blocked the signed binary. Run `dokimos preflight` — fix: "
                    "the amfidont daemon (brew installs: `vphone-amfidont`)."
                ),
            )
        if res.returncode != 0:
            raise VphoneError(
                f"vphone-cli --help exited {res.returncode}",
                diagnosis=(
                    "vphone-cli is not launchable. Run `dokimos preflight` for the "
                    "per-check verdict and remediation."
                ),
            )
        version = self._brew_version()
        if self._pin is not None and version != "unknown" and version != self._pin:
            raise VphoneError(
                f"vphone-cli version {version} != pin {self._pin}",
                diagnosis=(f"Install vphone-cli {self._pin} as listed in the VM requirements."),
            )
        return version

    def _brew_version(self) -> str:
        res = self._run(["brew", "list", "--cask", "--versions", "vphone-cli"])
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip().split()[-1]
        return "unknown"

    def vm_list(self) -> list[VmReport]:
        res = self._run([self._binary, "vm", "list", "--json"])
        if res.returncode != 0:
            raise VphoneError(
                "vphone-cli vm list --json failed",
                diagnosis=res.stderr.strip()[:500] or f"exit {res.returncode}",
            )
        return [_report_from_json(item) for item in self._json(res.stdout)]

    def vm_info(self, name: str) -> VmReport:
        res = self._run([self._binary, "vm", "info", name, "--json"])
        if res.returncode != 0:
            raise VphoneError(
                f"vm info {name} failed",
                diagnosis=res.stderr.strip()[:500] or f"exit {res.returncode}",
            )
        return _report_from_json(self._json(res.stdout))

    def vm_exists(self, name: str) -> bool:
        return any(vm.name == name for vm in self.vm_list())

    def vm_create(self, name: str, *, variant: str, frida: bool) -> None:
        args = [self._binary, "vm", "create", name, "-V", variant]
        if frida:
            args.append("--frida")
        # Foreground + interactive on purpose: the sudo password prompt must
        # reach the user's terminal, so this bypasses the capturing runner.
        proc = _run_foreground(args, check=False)
        if proc.returncode != 0:
            raise VphoneError(
                f"vm create {name} exited {proc.returncode}",
                diagnosis=(
                    "The create pipeline (download → patch → DFU restore → CFW install → "
                    "first boot) failed. Re-run with the vphone-cli output visible; "
                    "preflight failures and sudo denial are the usual causes."
                ),
            )

    def vm_clone(self, source: str, new_name: str) -> None:
        res = self._run([self._binary, "vm", "clone", source, new_name])
        if res.returncode != 0:
            raise VphoneError(
                f"vm clone {source} → {new_name} failed",
                diagnosis=res.stderr.strip()[:500] or f"exit {res.returncode}",
            )

    def vm_import(self, archive: Path, name: str) -> None:
        """Import a VM bundle from a vphone-cli archive."""
        res = self._run([self._binary, "vm", "import", str(archive), "--name", name], timeout=1800)
        if res.returncode != 0:
            raise VphoneError(
                f"vm import {archive} → {name} failed",
                diagnosis=res.stderr.strip()[:500] or f"exit {res.returncode}",
            )

    def vm_launch(self, name: str, *, headless: bool, log_path: Path) -> int:
        """Detach `vm launch` (it runs in the foreground and streams the serial console).

        stdout+stderr of the child go to log_path; the returned pid lets callers
        manage the process lifecycle without blocking on the console stream.
        """
        log_path.parent.mkdir(parents=True, exist_ok=True)
        args = [self._binary, "vm", "launch", name]
        if headless:
            args.append("--headless")
        with log_path.open("wb") as log:
            # Keep the VM console from consuming the MCP server’s stdin.
            proc = _Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        return proc.pid

    def vm_stop(self, name: str) -> None:
        res = self._run([self._binary, "vm", "stop", name])
        if res.returncode != 0:
            raise VphoneError(
                f"vm stop {name} failed",
                diagnosis=res.stderr.strip()[:500] or f"exit {res.returncode}",
            )

    def vm_delete(self, name: str) -> None:
        # --force skips the interactive confirmation prompt (headless clean runs).
        res = self._run([self._binary, "vm", "delete", "--force", name])
        if res.returncode != 0:
            raise VphoneError(
                f"vm delete {name} failed",
                diagnosis=res.stderr.strip()[:500] or f"exit {res.returncode}",
            )

    def vm_rename(self, name: str, new_name: str) -> None:
        res = self._run([self._binary, "vm", "rename", name, new_name])
        if res.returncode != 0:
            raise VphoneError(
                f"vm rename {name} → {new_name} failed",
                diagnosis=res.stderr.strip()[:500] or f"exit {res.returncode}",
            )

    def vm_export(self, name: str, out: Path) -> None:
        res = self._run([self._binary, "vm", "export", name, "--out", str(out)], timeout=3600)
        if res.returncode != 0:
            raise VphoneError(
                f"vm export {name} failed",
                diagnosis=res.stderr.strip()[:500] or f"exit {res.returncode}",
            )

    def _run(self, args: list[str], timeout: float | None = None) -> CommandResult:
        return self._runner.run(args, timeout=timeout)

    def _json(self, stdout: str) -> Any:
        try:
            return json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise VphoneError(
                f"vphone-cli emitted non-JSON output: {exc.msg}",
                diagnosis=(
                    "The pinned vphone-cli did not return the JSON this wrapper expects. "
                    "Check the output of `vphone-cli vm list --json` and the installed version."
                ),
            ) from exc
