"""Thin client of ``vphone-launchpad-cli`` (the vphone 2.x control surface).

The Launchpad app owns the privileged work and the Core Bundle; the CLI is a
stateless client of the running app. Progress goes to stderr, the result is one
JSON document on stdout, and exit 1 (including ``ok:false`` from a guest call)
is failure. This wraps that contract, finds the binary, and translates failures
into the plane taxonomy.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dokimos.env.vphone2.errors import GuestError, TransportError, Vphone2Error
from dokimos.env.vphone2.machine import Machine, parse_machine
from dokimos.host.runner import CommandResult, CommandRunner, LocalCommandRunner

# Seam for tests: vm create runs foreground (it may prompt for admin and belongs
# to the app's window), so it bypasses the capturing CommandRunner.
_run_foreground: Callable[..., Any] = subprocess.run

_APP_CLI = "Contents/MacOS/vphone-launchpad-cli"


def find_launchpad_cli() -> str | None:
    """Locate ``vphone-launchpad-cli``: an override, the usual app locations, PATH."""
    override = os.environ.get("VPHONE_LAUNCHPAD_CLI")
    if override and Path(override).is_file():
        return override
    candidates = (
        Path("/Applications/vphone-launchpad.app") / _APP_CLI,
        Path.home() / "Applications/vphone-launchpad.app" / _APP_CLI,
        Path.home() / "Downloads/vphone-launchpad.app" / _APP_CLI,
    )
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return shutil.which("vphone-launchpad-cli")


@dataclass(frozen=True)
class LaunchpadStatus:
    """``vphone-launchpad-cli status``: host posture, helper and bundle readiness."""

    host_ready: bool
    helper: str | None
    default_bundle: str | None
    active_bundle: str | None
    bundle_ready: bool
    can_install_bundles: bool
    machines: int
    running: int
    libraries: tuple[str, ...]

    @property
    def helper_ready(self) -> bool:
        return self.helper is not None and self.helper.startswith("ready")

    @property
    def ready(self) -> bool:
        return self.host_ready and self.bundle_ready and self.helper_ready


class LaunchpadCLI:
    def __init__(
        self,
        runner: CommandRunner | None = None,
        *,
        binary: str | None = None,
        timeout: float = 60.0,
    ) -> None:
        self._runner = runner if runner is not None else LocalCommandRunner()
        self._binary = binary or find_launchpad_cli() or "vphone-launchpad-cli"
        self._timeout = timeout

    @property
    def binary(self) -> str:
        return self._binary

    # -- host / library --------------------------------------------------

    def status(self) -> LaunchpadStatus:
        data = self._json(self._run(["status"]))
        return LaunchpadStatus(
            host_ready=bool(data.get("hostReady", False)),
            helper=_opt(data.get("helper")),
            default_bundle=_opt(data.get("defaultBundle")),
            active_bundle=_opt(data.get("activeBundle")),
            bundle_ready=bool(data.get("bundleReady", False)),
            can_install_bundles=bool(data.get("canInstallBundles", False)),
            machines=int(data.get("machines", 0)),
            running=int(data.get("running", 0)),
            libraries=tuple(str(x) for x in data.get("libraries", [])),
        )

    def vm_list(self) -> list[Machine]:
        data = self._json(self._run(["vm", "list"]))
        if not isinstance(data, list):
            raise Vphone2Error(
                "vm list did not return a JSON array",
                diagnosis="the installed vphone-launchpad-cli does not match this wrapper",
                plane="dokimos",
            )
        return [parse_machine(item) for item in data]

    def machine(self, name: str) -> Machine | None:
        for machine in self.vm_list():
            if machine.name == name:
                return machine
        return None

    # -- lifecycle -------------------------------------------------------

    def vm_start(
        self, name: str, *, wait: bool = False, headless: bool = False, timeout: float | None = None
    ) -> Machine | None:
        args = ["vm", "start", name]
        if headless:
            args.append("--headless")
        if wait:
            args.append("--wait")
        if timeout is not None:
            args += ["--timeout", str(int(timeout))]
        res = self._run(args, timeout=self._timeout + (timeout or 0))
        return parse_machine(self._json(res)) if res.stdout.strip() else None

    def vm_stop(self, name: str) -> None:
        self._run(["vm", "stop", name], timeout=self._timeout)

    def vm_delete(self, name: str) -> None:
        """Delete a stopped machine (via ``exec vm delete`` on the bundle CLI)."""
        res = self._run(["exec", "vm", "delete", name, "--force"], timeout=self._timeout * 4)
        if res.returncode != 0:
            raise Vphone2Error(
                f"vm delete {name} failed",
                diagnosis=res.stderr.strip()[:300] or f"exit {res.returncode}",
            )

    def vm_create(
        self,
        name: str,
        *,
        iphone_source: str | None = None,
        cloudos_source: str | None = None,
        device: str | None = None,
        preset: str | None = None,
        no_template: bool = False,
        no_wait: bool = False,
    ) -> None:
        """Create a machine in the foreground (the app owns the pipeline)."""
        args = [self._binary, "vm", "create", name]
        if iphone_source:
            args += ["--iphone-source", iphone_source]
        if cloudos_source:
            args += ["--cloudos-source", cloudos_source]
        if device:
            args += ["--device", device]
        if preset:
            args += ["--preset", preset]
        if no_template:
            args.append("--no-template")
        if no_wait:
            args.append("--no-wait")
        proc = _run_foreground(args, check=False)
        if getattr(proc, "returncode", 0) != 0:
            raise Vphone2Error(
                f"vm create {name} exited {proc.returncode}",
                diagnosis=(
                    "The create pipeline (prepare, patch, restore, CFW, first boot) "
                    "failed. Read `vm log <name> --kind create|dfu|patch`."
                ),
            )

    def vm_launch_args(self, name: str, *, headless: bool = False) -> list[str]:
        """``vm launch`` argv for a caller that detaches it itself (e.g. to add
        ``--api-listen``; ``vm start`` has no such option)."""
        args = [self._binary, "vm", "launch", name]
        if headless:
            args.append("--headless")
        return args

    # -- guest RPC -------------------------------------------------------

    def guest_rpc(
        self, name: str, method: str, params: dict | None = None, *, screen: bool = False
    ) -> Any:
        args = ["guest", "rpc", name, method]
        if params:
            args.append(json.dumps(params))
        if screen:
            args.append("--screen")
        res = self._run(args, timeout=self._timeout)
        if res.returncode != 0:
            raise _guest_error(res.stdout, res.stderr)
        data = self._json(res)
        if not data.get("ok", True):
            raise _error_from(data)
        return data.get("result", data)

    def guest_send(self, name: str, payload: dict) -> dict[str, Any]:
        res = self._run(["guest", "send", name, json.dumps(payload)], timeout=self._timeout)
        if res.returncode != 0:
            raise _guest_error(res.stdout, res.stderr)
        return self._json(res)

    def guest_unlock(self, name: str, *, passcode: str | None = None) -> dict[str, Any]:
        args = ["guest", "unlock", name]
        if passcode:
            args += ["--passcode", passcode]
        res = self._run(args, timeout=self._timeout)
        if res.returncode != 0:
            raise _guest_error(res.stdout, res.stderr)
        return self._json(res)

    def guest_push(self, name: str, local: Path, remote: str, *, mode: str | None = None) -> None:
        args = ["guest", "push", name, str(local), remote]
        if mode:
            args += ["--mode", mode]
        self._run(args, timeout=self._timeout * 10)

    def guest_pull(self, name: str, remote: str, local: Path) -> None:
        self._run(["guest", "pull", name, remote, str(local)], timeout=self._timeout * 10)

    def exec_(self, args: Sequence[str], *, timeout: float | None = None) -> CommandResult:
        """Run ``vphone-cli`` with these arguments through the default bundle."""
        return self._run(["exec", *args], timeout=timeout)

    # -- plumbing --------------------------------------------------------

    def _run(self, args: Sequence[str], timeout: float | None = None) -> CommandResult:
        return self._runner.run([self._binary, *args], timeout=timeout or self._timeout)

    def _json(self, res: CommandResult) -> Any:
        if res.returncode != 0:
            raise Vphone2Error(
                f"vphone-launchpad-cli exited {res.returncode}",
                diagnosis=res.stderr.strip()[:500] or f"exit {res.returncode}",
            )
        try:
            return json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            raise Vphone2Error(
                "vphone-launchpad-cli emitted non-JSON output",
                diagnosis=(
                    f"partial or non-JSON stdout ({res.stdout[:120]!r}) — the installed "
                    "CLI does not match this wrapper"
                ),
                plane="dokimos",
            ) from exc


class CliRpc:
    """A :class:`~dokimos.env.vphone2.rpc.Rpc` over ``guest rpc`` for one machine.

    The fallback when a direct ``vphone.sock`` connection is unavailable; it
    spawns the CLI per call, so the socket client is preferred when possible.
    """

    def __init__(self, cli: LaunchpadCLI, name: str) -> None:
        self._cli = cli
        self._name = name

    def rpc(self, method: str, params: dict | None = None, *, screen: bool = False) -> Any:
        return self._cli.guest_rpc(self._name, method, params, screen=screen)


def _error_from(data: dict[str, Any]) -> GuestError:
    err = data.get("guest_error") or data.get("error")
    if isinstance(err, dict):
        return GuestError.from_rpc(
            _opt(err.get("code")), str(err.get("message", err)), _opt(err.get("hint"))
        )
    return GuestError.from_rpc(None, str(err))


def _guest_error(stdout: str, stderr: str) -> GuestError:
    """Recover vphoned's error object from a failed ``guest rpc`` (stderr, JSON last line)."""
    for line in reversed(stderr.strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                return GuestError.from_rpc(
                    _opt(obj.get("code")), str(obj.get("message", obj)), _opt(obj.get("hint"))
                )
    if stdout.strip():
        try:
            obj = json.loads(stdout)
            if isinstance(obj, dict) and not obj.get("ok", True):
                return _error_from(obj)
        except json.JSONDecodeError:
            pass
    message = stderr.strip().splitlines()[-1] if stderr.strip() else "guest rpc failed"
    if "guest not connected" in message.lower():
        return GuestError.from_rpc(
            "unavailable", message, hint="start the machine first: vm start <name> --wait"
        )
    return GuestError.from_rpc(None, message)


def _opt(value: object) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text or None


__all__ = [
    "CliRpc",
    "LaunchpadCLI",
    "LaunchpadStatus",
    "TransportError",
    "find_launchpad_cli",
]
