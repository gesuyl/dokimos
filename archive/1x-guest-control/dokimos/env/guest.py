"""Discover the guest IP, read guest metadata, and launch apps by bundle ID."""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from dokimos.env.elements import SPAWN_STOP_SETTLE, cont_pid, pid_stat
from dokimos.env.ssh import SshClient
from dokimos.host.runner import CommandResult, CommandRunner, LocalCommandRunner

_IPV4 = re.compile(r"\b(192\.168\.\d{1,3}\.\d{1,3})\b")


class VmMetadataCollector(StrEnum):
    OS_ARCH = "os_arch"
    DISK_CAPACITY = "disk_capacity"


_METADATA_COMMANDS = {
    VmMetadataCollector.OS_ARCH: "uname -sm",
    VmMetadataCollector.DISK_CAPACITY: "df -k /",
}


def collect_vm_metadata(
    ssh: SshClient, collector: VmMetadataCollector
) -> tuple[str, int, str, str]:
    """Return the fixed command, exit code, stdout, and stderr for a metadata read."""
    command = _METADATA_COMMANDS[collector]
    rc, out, err = ssh.run(command, timeout=20.0)
    return command, rc, out, err


class TcpProber(Protocol):
    def open(self, ip: str, port: int, timeout: float) -> bool: ...


class SocketProber:
    def open(self, ip: str, port: int, timeout: float) -> bool:
        import socket

        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except OSError:
            return False


class AppleProber:
    """TCP probe through Apple-signed ``/usr/bin/nc`` — exempt from Local Network
    Privacy, so it can reach a guest the Python socket probe cannot."""

    def __init__(self, runner: CommandRunner | None = None) -> None:
        self._runner = runner or LocalCommandRunner()

    def open(self, ip: str, port: int, timeout: float) -> bool:
        try:
            res = self._runner.run(
                ["/usr/bin/nc", "-z", "-G", str(max(1, int(timeout))), ip, str(port)],
                timeout=timeout + 3.0,
            )
        except Exception:  # noqa: BLE001 — a failed probe means not reachable
            return False
        return res.returncode == 0


class GuestError(Exception):
    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis


class GuestLocator:
    def __init__(
        self,
        vphone: object,
        vm_root: Path,
        *,
        prober: TcpProber | None = None,
        runner: CommandRunner | None = None,
        poll_interval: float = 2.0,
        apple_prober: TcpProber | None = None,
    ) -> None:
        self._vphone = vphone
        self._vm_root = vm_root
        self._prober = prober or SocketProber()
        self._runner = runner or LocalCommandRunner()
        self._poll = poll_interval
        # Fallback prober for hosts where Local Network Privacy blocks the
        # Python socket path. Auto-enabled only in the real environment (both
        # prober and runner default); any injected prober/runner disables it so
        # tests and fakes never shell out to /usr/bin/nc.
        if apple_prober is not None:
            self._apple_prober: TcpProber | None = apple_prober
        elif prober is None and runner is None:
            self._apple_prober = AppleProber(self._runner)
        else:
            self._apple_prober = None

    def resolve(self, vm_name: str, log_path: Path, timeout: float = 120.0) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            ip = self._from_log(log_path)
            if ip and self._probe(ip, timeout=2.0):
                return ip
            ip = self._from_arp()
            if ip:
                return ip
            ip = self._scan_subnet()
            if ip:
                return ip
            ip = self._scan_subnet_apple()
            if ip:
                return ip
            time.sleep(self._poll)
        raise GuestError(
            f"could not locate guest SSH for {vm_name}",
            diagnosis=(
                "No reachable SSH on port 22222 anywhere on 192.168.64.0/24. Check "
                f"the serial log ({log_path}): the VM may still be booting, sshd may "
                "be dead, or the host's Internet Sharing bridge (bridge100) may have "
                "restarted, since the DHCP subnet can change. If the guest is up but "
                "this process is not root and not launched from Terminal/SSH, macOS "
                "Local Network Privacy may be blocking it (EHOSTUNREACH) — see the "
                "host Local Network Privacy policy."
            ),
        )

    def _from_log(self, log_path: Path) -> str | None:
        try:
            text = log_path.read_text(errors="replace")
        except FileNotFoundError:
            return None
        # Use the latest serial address because DHCP may renew late in boot.
        candidates = [c for c in _IPV4.findall(text) if not c.endswith((".0", ".1", ".255"))]
        return candidates[-1] if candidates else None

    def _from_arp(self) -> str | None:
        res: CommandResult = self._runner.run(["/usr/sbin/arp", "-a"])
        for candidate in _IPV4.findall(res.stdout):
            if self._probe(candidate, timeout=1.0):
                return candidate
        return None

    def _scan_subnet(self) -> str | None:
        """Active probe of the whole NAT /24."""
        from concurrent.futures import ThreadPoolExecutor

        hosts = [f"192.168.64.{i}" for i in range(2, 255)]

        def probe(host: str) -> str | None:
            return host if self._prober.open(host, 22222, timeout=0.5) else None

        with ThreadPoolExecutor(max_workers=32) as pool:
            for hit in pool.map(probe, hosts):
                if hit:
                    return hit
        return None

    def _probe(self, ip: str, timeout: float = 1.0) -> bool:
        """Python probe first (fast when reachable); Apple-signed prober second
        (exempt from Local Network Privacy)."""
        if self._prober.open(ip, 22222, timeout=timeout):
            return True
        if self._apple_prober is None:
            return False
        return self._apple_prober.open(ip, 22222, timeout=timeout)

    def _scan_subnet_apple(self) -> str | None:
        """Last-resort /24 scan through Apple-signed nc (LNP-exempt)."""
        apple = self._apple_prober
        if apple is None:
            return None
        from concurrent.futures import ThreadPoolExecutor

        hosts = [f"192.168.64.{i}" for i in range(2, 255)]

        def probe(host: str) -> str | None:
            return host if apple.open(host, 22222, timeout=1.0) else None

        with ThreadPoolExecutor(max_workers=32) as pool:
            for hit in pool.map(probe, hosts):
                if hit:
                    return hit
        return None


def host_nat_addr(guest_ip: str, runner: CommandRunner) -> str:
    """The host's own address on the NAT interface the guest reaches us on."""
    route = runner.run(["/sbin/route", "get", guest_ip])
    match = re.search(r"interface:\s*(\S+)", route.stdout)
    if not match:
        raise GuestError(
            f"no interface route to {guest_ip}",
            diagnosis=f"`route get {guest_ip}` returned: {route.stdout[:200]!r}",
        )
    ifconfig = runner.run(["/sbin/ifconfig", match.group(1)])
    inet = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", ifconfig.stdout)
    if not inet:
        raise GuestError(
            f"no inet on interface {match.group(1)}",
            diagnosis=f"`ifconfig {match.group(1)}` returned: {ifconfig.stdout[:200]!r}",
        )
    return inet.group(1)


# Use uiopen --bundleid and verify launch separately from its exit status.
_UIOPEN_PREFIX = "PATH=/var/jb/usr/bin:/var/jb/bin:$PATH"
_LAUNCH_VERIFY_TIMEOUT = 20.0
_LAUNCH_MAX_ATTEMPTS = 4
_LAUNCH_BACKOFFS = (0.0, 10.0, 20.0, 30.0)  # wait AFTER failed attempt n


def _ps_hit(ssh: Any, target: str) -> str:
    """One process-table read: the first matching line, '' when absent."""
    safe = target.replace("'", "")  # never a regex, never a shell breakout
    _, out, _ = ssh.run(f"ps ax | grep -iF -- '{safe}' | grep -v grep", timeout=15.0)
    return out.strip().splitlines()[0] if out.strip() else ""


def _tail_marker(bundle_id: str) -> str:
    """The bundle id's last component, lowercased — the ps-table substring
    for marker-less verification. iOS ps carries executable PATHS, never
    bundle ids; the tail matches the app
    bundle's path ("fixturev2" matches ".../VulnFixtureV2.app/
    VulnFixtureV2"). A heuristic named for our fixtures and most apps —
    frontmost is the authoritative signal; this carries host-less callers."""
    return bundle_id.rsplit(".", 1)[-1].lower()


def _frontmost_matches(frida_host: Any, bundle_id: str) -> bool:
    """The authoritative verify signal: the frida host's frontmost
    identifier. A transport flake counts as a miss, never a crash."""
    try:
        front = frida_host.frontmost()
    except Exception:  # noqa: BLE001 — flake = miss, the ps tail follows
        return False
    return getattr(front, "identifier", None) == bundle_id


def _spawn_via_frida(frida_host: Any, bundle_id: str, *, ssh: Any = None) -> dict[str, str]:
    """Spawn and resume the app through Frida, then verify its process state."""
    try:
        pid = frida_host.spawn([bundle_id])
        frida_host.resume(pid)
    except Exception as exc:  # noqa: BLE001 — the both-routes diagnosis wraps it
        raise GuestError(
            f"both launch routes failed for {bundle_id}",
            diagnosis=(
                "uiopen route: rc=0 but no process ever appeared in the guest process "
                f"table. frida-spawn route: {type(exc).__name__}: {exc}. The rollback "
                "golden's uiopen/Frontboard launches nothing — check the bundle id, the VM window, "
                "and frida-server health."
            ),
        ) from exc
    if ssh is not None:
        time.sleep(SPAWN_STOP_SETTLE)  # let the post-launch stop land before reading
    stat = pid_stat(ssh, pid)
    if stat is not None and stat.startswith("T"):
        cont_pid(ssh, pid)
        stat = pid_stat(ssh, pid)
    if stat is not None and stat.startswith("T"):
        raise GuestError(
            f"frida-spawned {bundle_id} (pid {pid}) still stopped after CONT",
            diagnosis=(
                f"The guest process table shows STAT {stat} for pid {pid} after one "
                "kill -CONT. Every frida-spawned app on this guest is system-stopped "
                "1-2 s after launch and one CONT clears it durably — a stop that survives "
                "the CONT is a wedged launch, not a slow one. Check the VM window and "
                "frida-server health."
            ),
        )
    return {"route": "frida-spawn"}


def launch_app(
    ssh: Any,
    bundle_id: str,
    frida_host: Any = None,
    *,
    marker: str | None = None,
    verify_secs: float = 8.0,
    poll_interval: float = 2.0,
    before_launch: Callable[[], None] | None = None,
    on_attempt: Callable[[str], None] | None = None,
    between_attempts: Callable[[], None] | None = None,
) -> dict[str, str]:
    """Launch by bundle ID and return the route used. Verify with a process marker or a Frida
    handle; the Frida route can recover a failed launch.
    """

    def _uiopen() -> None:
        if before_launch is not None:
            before_launch()
        rc, _, stderr = ssh.run(f"{_UIOPEN_PREFIX} uiopen --bundleid '{bundle_id}'", timeout=15.0)
        if rc != 0:
            raise GuestError(
                f"uiopen {bundle_id} exited {rc}",
                diagnosis=(
                    f"uiopen rc={rc} stderr={stderr.strip()[:300] or '(empty)'}. Either the app "
                    "is not installed under this bundle id, or the launch failed — check the "
                    "VM window and the install manifest's install_route."
                ),
            )

    _uiopen()
    if marker is None:
        if frida_host is None:
            return {"route": "uiopen"}
        deadline = time.monotonic() + verify_secs
        while True:
            # Marker-less verify: frontmost is
            # authoritative; the bundle-TAIL ps grep is the host-less/flaky
            # heuristic. The old bundle-id grep never matched iOS ps output.
            if _frontmost_matches(frida_host, bundle_id):
                return {"route": "uiopen", "verified_by": "frontmost"}
            if _ps_hit(ssh, _tail_marker(bundle_id)):
                return {"route": "uiopen", "verified_by": "ps-tail"}
            if time.monotonic() >= deadline:
                return _spawn_via_frida(frida_host, bundle_id, ssh=ssh)
            time.sleep(poll_interval)
    for attempt in range(1, _LAUNCH_MAX_ATTEMPTS + 1):
        deadline = time.monotonic() + _LAUNCH_VERIFY_TIMEOUT
        hit = ""
        while time.monotonic() < deadline and not hit:
            hit = _ps_hit(ssh, marker)
            if not hit:
                time.sleep(poll_interval)
        if hit:
            if on_attempt is not None:
                on_attempt(f"attempt {attempt}: process alive after uiopen: {hit.strip()[:200]}")
            return {"route": "uiopen"}
        if on_attempt is not None:
            on_attempt(
                f"attempt {attempt}: uiopen rc=0 but no process within "
                f"{_LAUNCH_VERIFY_TIMEOUT:g}s (ps ax | grep -iF '{marker}')"
            )
        if attempt < _LAUNCH_MAX_ATTEMPTS:
            if between_attempts is not None:
                between_attempts()
            time.sleep(_LAUNCH_BACKOFFS[attempt])
            _uiopen()
    if frida_host is not None:
        if on_attempt is not None:
            on_attempt(
                f"uiopen route dead: no process after {_LAUNCH_MAX_ATTEMPTS} attempts — "
                f"falling back to frida spawn for {bundle_id}"
            )
        return _spawn_via_frida(frida_host, bundle_id, ssh=ssh)
    raise GuestError(
        f"app process '{marker}' never appeared after {_LAUNCH_MAX_ATTEMPTS} launches",
        diagnosis=(
            "uiopen exits 0 even when SpringBoard drops the launch, so every attempt "
            "was verified against the guest process table and none yielded a live "
            "process. Check the VM window (unlocked and on home?), the guest crash "
            "logs (the process may exit instantly), and uicache registration."
        ),
    )


def refocus_app(ssh: Any, bundle_id: str) -> bool:
    """One best-effort `uiopen --bundleid` to bring the app forward.

    Deliberately unverified: this is cleanup for a diagnostic that backgrounded
    the app (the reactivity home press), not a launch guarantee — liveness is
    proven separately by the pipeline's `recover_app`. Never raises: a failed
    re-focus must not become the story when the caller is already aborting.
    """
    try:
        rc, _, _ = ssh.run(f"{_UIOPEN_PREFIX} uiopen --bundleid '{bundle_id}'", timeout=15.0)
    except Exception:  # noqa: BLE001 — best-effort; the caller owns the real decision
        return False
    return rc == 0
