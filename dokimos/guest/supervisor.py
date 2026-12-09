"""Install, start, and reach the guest supervisor daemon (spec §2, §4, §14).

Host half of milestone 2: push ``dokimos-guestd`` + ``dokimos-agent.dylib`` and
the LaunchDaemon plist into the guest over SSH, provision the token, start the
daemon, and hand back a connected :class:`~dokimos.guest.client.ControlClient`.
"""

from __future__ import annotations

import secrets
import shlex
import time
from dataclasses import dataclass
from pathlib import Path

from dokimos.config import SshConfig
from dokimos.env.ssh import SshClient
from dokimos.guest.client import ControlClient
from dokimos.guest.faults import EnvironmentFault, GuestError
from dokimos.guest.link import SUPERVISOR_PORT, dial

DAEMON_REMOTE = "/var/jb/usr/libexec/dokimos-guestd"
AGENT_REMOTE = "/var/jb/usr/lib/dokimos-agent.dylib"
PLIST_REMOTE = "/var/jb/Library/LaunchDaemons/re.dokimos.guestd.plist"
TOKEN_REMOTE = "/var/jb/var/dokimos/token"
LOG_REMOTE = "/var/jb/var/dokimos/guestd.log"
PID_REMOTE = "/var/jb/var/dokimos/guestd.pid"
LABEL = "re.dokimos.guestd"

_PLIST_SOURCE = (
    Path(__file__).resolve().parents[2] / "guest" / "launchd" / "re.dokimos.guestd.plist"
)


@dataclass(frozen=True)
class GuestPaths:
    """Where each guest artifact lives."""

    daemon: str = DAEMON_REMOTE
    agent: str = AGENT_REMOTE
    plist: str = PLIST_REMOTE
    token_file: str = TOKEN_REMOTE
    log_file: str = LOG_REMOTE
    pid_file: str = PID_REMOTE
    label: str = LABEL


DEFAULT_PATHS = GuestPaths()


def new_token() -> str:
    """A fresh control-socket token (provisioned into the guest + host config)."""
    return secrets.token_hex(16)


def ensure_token(ssh: SshClient, *, paths: GuestPaths = DEFAULT_PATHS) -> str:
    """Reuse the guest's provisioned token when present, else mint and write one.

    Reusing it makes repeated installs idempotent: an already-running daemon and
    the host client stay in agreement across a re-deploy.
    """
    rc, out, _ = ssh.run(f"cat {paths.token_file} 2>/dev/null || true")
    existing = out.strip()
    if existing:
        return out.strip().splitlines()[-1]
    token = new_token()
    ssh.run(f"printf %s {shlex.quote(token)} > {paths.token_file}")
    ssh.run(f"chmod 600 {paths.token_file}")
    return token


def install(
    ssh: SshClient,
    build_dir: str | Path,
    token: str,
    *,
    paths: GuestPaths = DEFAULT_PATHS,
) -> GuestPaths:
    """Push the daemon, agent, plist, and token into the guest."""
    build_dir = Path(build_dir)
    for artifact in ("dokimos-guestd", "dokimos-agent.dylib"):
        if not (build_dir / artifact).is_file():
            raise FileNotFoundError(f"{build_dir / artifact} is missing; run guest/build.sh")
    if not _PLIST_SOURCE.is_file():
        raise FileNotFoundError(f"{_PLIST_SOURCE} is missing")

    ssh.run(
        "mkdir -p /var/jb/usr/libexec /var/jb/usr/lib "
        "/var/jb/Library/LaunchDaemons /var/jb/var/dokimos"
    )
    ssh.put_file(build_dir / "dokimos-guestd", paths.daemon)
    ssh.put_file(build_dir / "dokimos-agent.dylib", paths.agent)
    ssh.put_file(_PLIST_SOURCE, paths.plist)
    # launchd refuses a group/world-writable plist ("bad ownership/permissions"),
    # and the exec/dylib should not be world-writable either.
    ssh.run(f"chmod 755 {paths.daemon} {paths.agent}")
    ssh.run(f"chmod 644 {paths.plist}")
    ssh.run(f"printf %s {shlex.quote(token)} > {paths.token_file}")
    ssh.run(f"chmod 600 {paths.token_file}")
    return paths


def start(
    ssh: SshClient,
    *,
    port: int = SUPERVISOR_PORT,
    paths: GuestPaths = DEFAULT_PATHS,
    force: bool = False,
) -> str:
    """Start the daemon for the current session; returns the mode used.

    A golden VM that has the supervisor `.deb` baked in boots with the daemon
    already running (the jailbreak bootstrap loads the LaunchDaemons dir at
    boot), so we leave it alone and return ``"already"``. Otherwise we launch it
    detached, as root and resident: iOS launchd refuses to add a system service
    from an SSH session — both ``launchctl bootstrap system`` and ``launchctl
    load -w`` fail with *"Service cannot load in requested session"* (verified).
    """
    if not force and _is_listening(ssh, port):
        return "already"
    stop(ssh, port=port, paths=paths)
    ssh.run(f"DOKIMOS_PORT={port} nohup {paths.daemon} >>{paths.log_file} 2>&1 &")
    if not _wait_listening(ssh, port):
        raise EnvironmentFault(
            f"dokimos-guestd did not listen on port {port}",
            diagnosis=f"check {paths.log_file} on the guest",
        )
    return "detached"


def _is_listening(ssh: SshClient, port: int) -> bool:
    _, out, _ = ssh.run(f"netstat -an | grep {port} | grep LISTEN || true")
    return "LISTEN" in out


def stop(ssh: SshClient, *, port: int = SUPERVISOR_PORT, paths: GuestPaths = DEFAULT_PATHS) -> None:
    ssh.run(f"launchctl bootout system {paths.plist} >/dev/null 2>&1 || true")
    _, out, _ = ssh.run(f"cat {paths.pid_file} 2>/dev/null || true")
    pid = out.strip().splitlines()[-1] if out.strip() else ""
    if pid.isdigit():
        ssh.run(f"kill -9 {pid} >/dev/null 2>&1 || true")
    ssh.run("killall dokimos-guestd >/dev/null 2>&1 || true")
    ssh.run("killall -9 dokimos-guestd >/dev/null 2>&1 || true")
    ssh.run(f"rm -f {paths.pid_file}")
    _wait_not_listening(ssh, port)


def _wait_not_listening(ssh: SshClient, port: int, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _is_listening(ssh, port):
            return
        time.sleep(0.2)


def _wait_listening(ssh: SshClient, port: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _is_listening(ssh, port):
            return True
        time.sleep(0.2)
    return False


def connect(
    guest_ip: str,
    token: str,
    *,
    port: int = SUPERVISOR_PORT,
    ssh_cfg: SshConfig | None = None,
    mode: str = "auto",
    attempts: int = 8,
) -> ControlClient:
    """Dial the daemon and complete the token handshake, retrying briefly while
    the just-started daemon is still binding its socket."""
    last: Exception | None = None
    for _ in range(attempts):
        try:
            channel = dial(guest_ip, port, ssh_cfg, mode=mode)
        except OSError as exc:
            last = exc
            time.sleep(0.25)
            continue
        client = ControlClient(channel, token=token)
        try:
            client.handshake()
        except GuestError as exc:
            client.close()
            # A token/protocol fault will not fix itself by retrying.
            if "bad token" in str(exc) or "protocol mismatch" in str(exc):
                raise
            last = exc
            time.sleep(0.25)
            continue
        return client
    raise EnvironmentFault(
        f"could not reach the guest supervisor at {guest_ip}:{port}",
        diagnosis=f"{last}; is dokimos-guestd running (dokimos.guest.supervisor.install/start)?",
    )
