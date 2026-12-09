"""Dial the guest supervisor socket, directly or relayed over Apple ``ssh -L``.

The daemon binds ``*:<port>`` in the guest; the host dials it directly, and when
macOS Local Network Privacy refuses the route (the same ``EHOSTUNREACH`` the rest
of the environment layer already handles) we fall back to an ``ssh -L`` tunnel
to that port. Either way the caller gets one :class:`dokimos.guest.client.Duplex`.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass

from dokimos.config import SshConfig, load_config
from dokimos.env.transport import RelayTunnel, is_lnp_denial

SUPERVISOR_PORT = 29100


@dataclass
class _TunneledSocket:
    """A dialed socket whose lifetime is tied to the relay tunnel behind it."""

    sock: socket.socket
    tunnel: RelayTunnel

    def sendall(self, data: bytes) -> None:
        self.sock.sendall(data)

    def recv(self, bufsize: int) -> bytes:
        return self.sock.recv(bufsize)

    def close(self) -> None:
        try:
            self.sock.close()
        finally:
            self.tunnel.stop()


def dial(
    guest_ip: str,
    port: int = SUPERVISOR_PORT,
    ssh_cfg: SshConfig | None = None,
    *,
    timeout: float = 10.0,
    mode: str = "auto",
) -> socket.socket | _TunneledSocket:
    """Open a byte channel to the supervisor. ``mode`` is ``auto | direct | relay``."""
    if mode in ("auto", "direct"):
        try:
            return _blocking(socket.create_connection((guest_ip, port), timeout=timeout))
        except OSError as exc:
            # Only the LNP refusal justifies the relay; a refused/reset port means
            # the daemon is not listening and a tunnel would not help.
            if mode == "direct" or not is_lnp_denial(exc):
                raise
    cfg = ssh_cfg or load_config().ssh
    tunnel = RelayTunnel(guest_ip, cfg, user="root", forward_port=port).start()
    target = tunnel.target
    try:
        sock = socket.create_connection((target.host, target.port), timeout=timeout)
    except OSError:
        tunnel.stop()
        raise
    return _TunneledSocket(sock=_blocking(sock), tunnel=tunnel)


def _blocking(sock: socket.socket) -> socket.socket:
    """Clear the connect timeout: the reader must block, not time out (wedge)."""
    sock.settimeout(None)
    return sock
