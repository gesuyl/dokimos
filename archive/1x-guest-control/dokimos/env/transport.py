"""Guest transport: dial the guest directly, or relay over an Apple ``ssh -L``
tunnel when macOS Local Network Privacy blocks the direct path.

macOS returns ``EHOSTUNREACH`` (errno 65) to a non-exempt process dialing the
guest's bridge address, while Apple-signed ``/usr/bin/ssh``/``nc`` are exempt.
The transport keeps the guest's *identity* (the real IP used for the manifest,
``host_nat_addr`` and the guest's proxy config) separate from the *dial address*
- direct ``(guest_ip, port)`` or relay ``(127.0.0.1, <ephemeral>)`` - so only
the wire changes.
"""

from __future__ import annotations

import errno
import os
import shutil
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from dokimos.config import DokimosConfig, SshConfig, load_config

_LNP_ERRNO = errno.EHOSTUNREACH  # 65 on macOS

# Shipped helper: prints $DOKIMOS_SSH_PW for ssh's askpass mechanism.
_ASKPASS_HELPER = Path(__file__).resolve().parents[2] / "scripts" / "askpass.sh"

DEFAULT_SSH = "/usr/bin/ssh"


def _is_lnp_one(exc: object) -> bool:
    return getattr(exc, "errno", None) == _LNP_ERRNO or "No route to host" in str(exc)


def is_lnp_denial(exc: object) -> bool:
    """True for the distinctive Local Network Privacy refusal - the ONLY trigger
    that lets the transport relay instead of treating the guest as unreachable.

    paramiko hides the socket error: ``NoValidConnectionsError`` carries the
    per-address OSErrors in its ``.errors`` dict, and other wrappers chain via
    ``__cause__``/``__context__``. Walk all of them."""
    seen: set[int] = set()
    stack: list[object] = [exc]
    while stack:
        cur = stack.pop()
        if cur is None or id(cur) in seen:
            continue
        seen.add(id(cur))
        if _is_lnp_one(cur):
            return True
        errors = getattr(cur, "errors", None)
        if isinstance(errors, dict):
            stack.extend(errors.values())
        for attr in ("__cause__", "__context__"):
            inner = getattr(cur, attr, None)
            if inner is not None:
                stack.append(inner)
    return False


@dataclass(frozen=True)
class DialTarget:
    host: str
    port: int


class TunnelError(Exception):
    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis


def _openssh_supports_askpass(version_text: str) -> bool:
    # SSH_ASKPASS_REQUIRE landed in OpenSSH 8.4.
    for token in version_text.replace(",", " ").split():
        if token.startswith("OpenSSH_"):
            raw = token.removeprefix("OpenSSH_").split("p")[0]
            try:
                major, minor = (int(x) for x in raw.split(".")[:2])
            except ValueError:
                return False
            return (major, minor) >= (8, 4)
    return False


class _Ready(Protocol):
    def __call__(self, host: str, port: int, timeout: float) -> bool: ...


def _default_ready(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


class RelayTunnel:
    """One Apple ``ssh -N -L`` loopback tunnel to a guest's sshd."""

    def __init__(
        self,
        guest_ip: str,
        ssh_cfg: SshConfig,
        *,
        user: str = "root",
        ssh_binary: str = DEFAULT_SSH,
        sshpass: str | None = None,
        askpass_helper: Path = _ASKPASS_HELPER,
        popen: Callable[..., Any] = subprocess.Popen,
        ready: _Ready = _default_ready,
        ready_timeout: float = 15.0,
        log_path: Path | None = None,
        forward_port: int | None = None,
    ) -> None:
        self._guest_ip = guest_ip
        self._ssh_cfg = ssh_cfg
        self._user = user
        self._ssh_binary = ssh_binary
        self._sshpass = sshpass if sshpass is not None else shutil.which("sshpass")
        self._askpass_helper = askpass_helper
        self._popen = popen
        self._ready = ready
        self._ready_timeout = ready_timeout
        self._log_path = log_path
        # The forward target: the sshd port by default, or another guest port
        # (e.g. the Dokimos supervisor socket) dialed over the same tunnel.
        self._forward_port = forward_port
        self._proc: Any = None
        self.port: int | None = None
        self._log_file: Any = None

    @property
    def target(self) -> DialTarget:
        if self.port is None:
            raise TunnelError("tunnel not started", diagnosis="start() the tunnel first")
        return DialTarget("127.0.0.1", self.port)

    def _free_port(self) -> int:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    def _plan(self) -> tuple[list[str], dict[str, str]]:
        helper_ok = self._askpass_helper.is_file()
        supports = helper_ok and _openssh_supports_askpass(self._version_text())
        guest_port = self._ssh_cfg.port if self._forward_port is None else self._forward_port
        forward = f"127.0.0.1:{self.port}:127.0.0.1:{guest_port}"
        base = [
            "-N",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "BatchMode=no",
            "-L",
            forward,
            "-p",
            str(guest_port),
            f"{self._user}@{self._guest_ip}",
        ]
        if supports:
            env = {
                **os.environ,
                "SSH_ASKPASS": str(self._askpass_helper),
                "SSH_ASKPASS_REQUIRE": "force",
                "DISPLAY": os.environ.get("DISPLAY", ":0"),
                "DOKIMOS_SSH_PW": self._ssh_cfg.password,
            }
            return [self._ssh_binary, *base], env
        if self._sshpass:
            env = {**os.environ, "SSHPASS": self._ssh_cfg.password}
            return [self._sshpass, "-e", self._ssh_binary, *base], env
        raise TunnelError(
            "no way to feed the guest SSH password to ssh",
            diagnosis=(
                "The relay needs either OpenSSH >= 8.4 (for SSH_ASKPASS) with "
                f"{self._askpass_helper}, or `sshpass` on PATH. Found neither. Install sshpass, or "
                "make the relay unnecessary by exempting the VM subnet (see the "
                "host Local Network Privacy policy)."
            ),
        )

    def _version_text(self) -> str:
        try:
            res = subprocess.run(
                [self._ssh_binary, "-V"], capture_output=True, text=True, timeout=10
            )
        except (OSError, subprocess.SubprocessError):
            return ""
        return (res.stderr or "") + (res.stdout or "")

    def start(self) -> RelayTunnel:
        self.port = self._free_port()
        argv, env = self._plan()
        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            self._log_file = self._log_path.open("wb")
        self._proc = self._popen(
            argv,
            stdout=self._log_file or subprocess.DEVNULL,
            stderr=subprocess.STDOUT if self._log_file else subprocess.DEVNULL,
            env=env,
        )
        deadline = time.monotonic() + self._ready_timeout
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                self.stop()
                raise TunnelError(
                    f"relay ssh exited {self._proc.returncode}",
                    diagnosis=(
                        f"the Apple ssh tunnel to {self._guest_ip} died on startup; stderr is in "
                        f"{self._log_path or 'the tunnel log'}."
                    ),
                )
            if self._ready("127.0.0.1", self.port, timeout=1.0):
                return self
            time.sleep(0.2)
        self.stop()
        raise TunnelError(
            f"relay tunnel to {self._guest_ip} never became ready",
            diagnosis=(
                f"127.0.0.1:{self.port} did not accept within {self._ready_timeout:g}s — ssh "
                f"started but the forward is not up; see {self._log_path or 'the tunnel log'}."
            ),
        )

    def healthy(self) -> bool:
        return (
            self._proc is not None
            and self._proc.poll() is None
            and self.port is not None
            and self._ready("127.0.0.1", self.port, timeout=1.0)
        )

    def stop(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None
        if self._log_file is not None:
            self._log_file.close()
            self._log_file = None


class GuestTransport:
    """Decides direct vs relay and owns the relay tunnel for the active guest."""

    def __init__(
        self,
        config: DokimosConfig,
        *,
        tunnel_factory: Callable[..., RelayTunnel] | None = None,
        log_path: Path | None = None,
    ) -> None:
        mode = config.transport
        self._config = config
        self._allow_relay = mode in ("auto", "relay")
        self._mode = "relay" if mode == "relay" else "direct"
        self._tunnel_factory = tunnel_factory or RelayTunnel
        self._log_path = log_path
        self._tunnel: RelayTunnel | None = None
        self._tunnel_ip: str | None = None
        self._lock = threading.Lock()
        self.relayed = self._mode == "relay"

    @property
    def mode(self) -> str:
        return self._mode

    def can_relay(self) -> bool:
        return self._allow_relay and self._mode != "relay"

    def endpoint(self, guest_ip: str, ssh_cfg: SshConfig) -> DialTarget:
        if self._mode == "relay":
            return self._ensure_tunnel(guest_ip, ssh_cfg).target
        return DialTarget(guest_ip, ssh_cfg.port)

    def enable_relay(self, guest_ip: str, ssh_cfg: SshConfig) -> bool:
        """Switch to relay (idempotent). Returns False when relay is disabled."""
        if not self._allow_relay:
            return False
        with self._lock:
            self._mode = "relay"
            self.relayed = True
        self._ensure_tunnel(guest_ip, ssh_cfg)
        return True

    def _ensure_tunnel(self, guest_ip: str, ssh_cfg: SshConfig) -> RelayTunnel:
        with self._lock:
            if self._tunnel is not None and self._tunnel_ip == guest_ip and self._tunnel.healthy():
                return self._tunnel
            if self._tunnel is not None:
                self._tunnel.stop()
            tunnel = self._tunnel_factory(guest_ip, ssh_cfg, log_path=self._log_path)
            tunnel.start()
            self._tunnel, self._tunnel_ip = tunnel, guest_ip
            return tunnel

    def close(self) -> None:
        with self._lock:
            if self._tunnel is not None:
                self._tunnel.stop()
                self._tunnel = None
                self._tunnel_ip = None


_ACTIVE: GuestTransport | None = None
_ACTIVE_LOCK = threading.Lock()


def active_transport(config: DokimosConfig | None = None) -> GuestTransport:
    global _ACTIVE
    with _ACTIVE_LOCK:
        if _ACTIVE is None:
            _ACTIVE = GuestTransport(config or load_config())
        return _ACTIVE


def set_active_transport(transport: GuestTransport | None) -> None:
    global _ACTIVE
    with _ACTIVE_LOCK:
        _ACTIVE = transport


def reset_active_transport() -> None:
    global _ACTIVE
    with _ACTIVE_LOCK:
        if _ACTIVE is not None:
            _ACTIVE.close()
        _ACTIVE = None


@contextmanager
def use_transport(transport: GuestTransport | None) -> Iterator[GuestTransport | None]:
    """Temporarily install a transport (tests, or a run with a custom one)."""
    previous = _ACTIVE
    set_active_transport(transport)
    try:
        yield transport
    finally:
        set_active_transport(previous)
