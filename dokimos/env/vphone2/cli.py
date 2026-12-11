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
import threading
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
# Seam for tests: the streaming create path drives a Popen whose stderr is the
# progress feed and whose stdout is the JSON result.
_popen: Callable[..., Any] = subprocess.Popen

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
    developer_tools: bool = False

    @property
    def helper_ready(self) -> bool:
        return self.helper is not None and self.helper.startswith("ready")

    @property
    def ready(self) -> bool:
        return self.host_ready and self.bundle_ready and self.helper_ready

    @property
    def host_gap(self) -> str | None:
        """The exact unmet Host Setup item, or None when the host is ready.

        Host Setup is two things (per the app's own strings): Developer Tools
        access, and the privileged helper. Naming which one is missing turns a
        generic "not ready" into a one-line fix.
        """
        if not self.developer_tools:
            return "Developer Tools access"
        if not self.helper_ready:
            return f"the privileged helper (helper={self.helper or 'missing'})"
        if not self.host_ready:
            return "Host Setup"
        return None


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
            developer_tools=bool(data.get("developerTools", False)),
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
        live: Any = None,
    ) -> str:
        """Create a machine in the foreground (the app owns the pipeline).

        With ``live`` (a :class:`~dokimos.host.live.LiveLog`) the pipeline's
        stderr is fed to it line by line and the JSON result is captured and
        returned; without it the output streams straight through and ``""`` is
        returned.
        """
        args = ["vm", "create", name]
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
        what = f"vm create {name}"
        diagnosis = (
            "The create pipeline (prepare, patch, restore, CFW, first boot) "
            "failed. Read `vm log <name> --kind create|dfu|patch`."
        )
        if live is None:
            self._foreground(args, what=what, diagnosis=diagnosis)
            return ""
        return self._stream(args, what=what, diagnosis=diagnosis, live=live)

    def _stream(self, args: Sequence[str], *, what: str, diagnosis: str, live: Any) -> str:
        """Run argv, feeding stderr to ``live`` and returning stdout (the JSON)."""
        proc = _popen(
            [self._binary, *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        captured: list[str] = []

        def drain() -> None:
            if proc.stdout is not None:
                captured.extend(proc.stdout)

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        start = getattr(live, "start", None)  # keep the window alive while the child is quiet
        if start is not None:
            start()
        try:
            if proc.stderr is not None:
                for line in proc.stderr:
                    live.feed(line.rstrip("\n"))
            proc.wait()
        except KeyboardInterrupt:
            # Ctrl-C must take the child with it; otherwise the launchpad keeps
            # building in the background with nothing to report to.
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:  # noqa: BLE001 — escalate to a hard kill
                proc.kill()
            raise
        finally:
            reader.join(timeout=10)
            live.finish()
        if proc.returncode != 0:
            raise Vphone2Error(f"{what} exited {proc.returncode}", diagnosis=diagnosis)
        return "".join(captured)

    # -- bundles ---------------------------------------------------------

    def bundle_versions(self) -> set[str]:
        """Installed Core Bundle versions, tolerating the shapes ``bundle list``
        may use (a list of objects with a version field, or of bare strings)."""
        data = self._json(self._run(["bundle", "list"], timeout=self._timeout * 4))
        if isinstance(data, dict):
            data = data.get("bundles", [])
        versions: set[str] = set()
        for item in data if isinstance(data, list) else []:
            if isinstance(item, str):
                versions.add(item)
            elif isinstance(item, dict):
                for key in ("version", "name", "id"):
                    value = item.get(key)
                    if isinstance(value, str) and value:
                        versions.add(value)
                        break
        return versions

    def bundle_install_release(self, version: str) -> None:
        """Download and install a Core Bundle release (may prompt via the helper)."""
        self._foreground(
            ["bundle", "install-release", version],
            what=f"bundle install-release {version}",
            diagnosis="the download or the privileged install failed; see the output above",
        )

    def bundle_verify(self, version: str) -> dict[str, Any]:
        """Add the execution-policy exception, re-arm the VM allowlist, and run
        the host preflight. Returns the result (``preflight``, ``cdhashes``…).

        This is the operation that patches ``amfid`` to consult the ``vphone-vm``
        allowlist, so it is what makes a VM actually launch; it is cheap and
        idempotent, so callers run it rather than cache "the bundle is default".
        """
        try:
            result: dict[str, Any] = self._json(self._run(["bundle", "verify", version]))
        except Vphone2Error as exc:
            raise Vphone2Error(f"bundle verify {version} failed", diagnosis=exc.diagnosis) from exc
        return result

    def bundle_set_default(self, version: str) -> None:
        """Make an installed Core Bundle the default (the pin), and check it.

        Captured like :meth:`bundle_verify`: it re-runs the host check and prints
        the same JSON, which would otherwise leak into the provisioning output.
        """
        res = self._run(["bundle", "set-default", version])
        if res.returncode != 0:
            raise Vphone2Error(
                f"bundle set-default {version} failed",
                diagnosis=res.stderr.strip()[:300]
                or "the bundle is not installed, or its checks failed",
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

    def _foreground(self, args: Sequence[str], *, what: str, diagnosis: str) -> None:
        """Run a command that belongs to the app's window (it may prompt for
        admin or stream a long download), so its output is not captured."""
        proc = _run_foreground([self._binary, *args], check=False)
        if getattr(proc, "returncode", 0) != 0:
            raise Vphone2Error(f"{what} exited {proc.returncode}", diagnosis=diagnosis)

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
