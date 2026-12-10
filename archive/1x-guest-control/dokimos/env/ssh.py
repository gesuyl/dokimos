"""SSH/SFTP to the guest. paramiko-backed, factory-injected for tests.

Host keys: disposable clones get a fresh key per clone, so we accept-and-store
per run. Credentials come from SshConfig (defaults: mobile/alpine on 22222).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

import paramiko

from dokimos.config import SshConfig


class SshError(Exception):
    def __init__(self, message: str, *, diagnosis: str):
        super().__init__(message)
        self.diagnosis = diagnosis


class SSHClientFactory(Protocol):
    def __call__(self) -> paramiko.SSHClient: ...


def _await_exit(channel: paramiko.Channel, timeout: float | None, what: str) -> None:
    """Wait for the remote exit status within the supplied timeout."""
    if timeout is None:
        return
    deadline = time.monotonic() + timeout
    while not channel.exit_status_ready():
        if time.monotonic() >= deadline:
            channel.close()
            raise TimeoutError(f"guest command did not finish within {timeout:g}s: {what[:200]}")
        time.sleep(0.1)


class SshClient:
    # Non-interactive SSH needs an explicit path for rootless jailbreak tools.
    PATH_PREFIX = "export PATH=/var/jb/usr/bin:/var/jb/usr/sbin:/usr/bin:/bin:/usr/sbin:/sbin; "

    def __init__(self, client: paramiko.SSHClient):
        self._client = client

    def run(self, cmd: str, timeout: float | None = None) -> tuple[int, str, str]:
        _, stdout, stderr = self._client.exec_command(self.PATH_PREFIX + cmd, timeout=timeout)
        _await_exit(stdout.channel, timeout, cmd)
        rc = stdout.channel.recv_exit_status()
        return rc, stdout.read().decode(errors="replace"), stderr.read().decode(errors="replace")

    # Use exec streams because the guest’s SFTP subsystem can fail during negotiation.
    def put_file(self, local: Path, remote: str) -> None:
        self._exec_stream(f"cat > {remote}", local.read_bytes())

    def get_file(self, remote: str, local: Path, timeout: float | None = None) -> None:
        # Read raw bytes and bound the whole transfer, including the exit status.
        _, stdout, _ = self._client.exec_command(self.PATH_PREFIX + f"cat {remote}")
        _await_exit(stdout.channel, timeout, f"cat {remote}")
        rc = stdout.channel.recv_exit_status()
        data = stdout.read()
        if rc != 0:
            raise FileNotFoundError(remote)
        local.write_bytes(data)

    def put_directory(self, local_dir: Path, remote_dir: str) -> None:
        import io
        import tarfile

        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            for path in sorted(local_dir.rglob("*")):
                tar.add(path, arcname=path.relative_to(local_dir).as_posix())
        self._exec_stream(f"mkdir -p {remote_dir} && tar -C {remote_dir} -xf -", buffer.getvalue())

    def _exec_stream(self, command: str, payload: bytes) -> None:
        stdin, stdout, _ = self._client.exec_command(self.PATH_PREFIX + command)
        stdin.write(payload)
        stdin.channel.shutdown_write()
        rc = stdout.channel.recv_exit_status()
        if rc != 0:
            raise OSError(f"remote transfer command failed (rc={rc}): {command[:200]}")

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> SshClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def connect(
    ip: str,
    cfg: SshConfig,
    client_factory: SSHClientFactory | None = None,
    transport: object | None = None,
) -> SshClient:
    from dokimos.env.transport import TunnelError, active_transport, is_lnp_denial

    t = transport or active_transport()
    factory = client_factory or paramiko.SSHClient
    try:
        target = t.endpoint(ip, cfg)  # type: ignore[attr-defined]
    except TunnelError as exc:
        raise SshError(f"guest transport for {ip} failed", diagnosis=exc.diagnosis) from exc
    last_error: Exception | None = None
    relayed = False
    for _ in range(5):
        client = factory()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                target.host,
                port=target.port,
                username=cfg.user,
                password=cfg.password,
                timeout=cfg.connect_timeout,
                allow_agent=False,
                look_for_keys=False,
            )
            return SshClient(client)
        except (OSError, paramiko.SSHException) as exc:
            last_error = exc
            client.close()
            # Relay ONLY on the distinctive Local Network Privacy refusal; a
            # timeout/refusal is a real failure and must not be masked.
            if is_lnp_denial(exc) and t.can_relay():  # type: ignore[attr-defined]
                try:
                    t.enable_relay(ip, cfg)  # type: ignore[attr-defined]
                except TunnelError as terr:
                    raise SshError(
                        f"guest SSH to {ip}:{cfg.port} blocked and the relay failed",
                        diagnosis=terr.diagnosis,
                    ) from terr
                target = t.endpoint(ip, cfg)  # type: ignore[attr-defined]
                relayed = True
                continue
            time.sleep(0.5)
    detail = str(last_error)
    if is_lnp_denial(last_error) or relayed:
        detail += (
            " — macOS Local Network Privacy blocks this process from reaching the guest "
            "(EHOSTUNREACH). Dokimos relays over an Apple ssh tunnel when it can; if you see this, "
            "install `sshpass` or update OpenSSH, or exempt the VM subnet (see "
            "the host Local Network Privacy policy): sudo defaults write "
            "com.apple.network.local-network AllowedEthernetLocalNetworkAddresses -array "
            '"192.168.64.0/24".'
        )
    raise SshError(
        f"SSH connect to {cfg.user}@{ip}:{cfg.port} failed",
        diagnosis=(
            f"{detail}. If credentials fail on jb variants, root/alpine is the fallback user."
        ),
    )


def wait_ssh_ready(
    ip: str, cfg: SshConfig, timeout: float = 180.0, transport: object | None = None
) -> SshClient:
    deadline = time.monotonic() + timeout
    last: Exception | None = None
    while time.monotonic() < deadline:
        try:
            client = (
                connect(ip, cfg) if transport is None else connect(ip, cfg, transport=transport)
            )
            rc, out, _ = client.run("id", timeout=10)
            if rc == 0:
                return client
            last = SshError("id failed", diagnosis=f"rc={rc} out={out[:200]}")
            client.close()
        except (SshError, OSError, paramiko.SSHException) as exc:
            last = exc
        time.sleep(3.0)
    assert last is not None
    raise SshError(f"guest at {ip}:{cfg.port} never became SSH-ready", diagnosis=str(last))


class ReconnectingSsh:
    """Reconnect and retry once after an SSH transport failure."""

    def __init__(self, client: SshClient, reconnect: Callable[[], SshClient]) -> None:
        self._client = client
        self._reconnect = reconnect

    def _retry(self, method: str, *args: object, **kwargs: object) -> object:
        try:
            return getattr(self._client, method)(*args, **kwargs)
        except (paramiko.SSHException, OSError, EOFError):
            self._client.close()
            self._client = self._reconnect()
            return getattr(self._client, method)(*args, **kwargs)

    def run(self, cmd: str, timeout: float | None = None) -> tuple[int, str, str]:
        return self._retry("run", cmd, timeout)  # type: ignore[return-value]

    def run_once(self, cmd: str, timeout: float) -> tuple[int, str, str]:
        """Run an optional probe on the current session without reconnecting."""
        return self._client.run(cmd, timeout)

    def put_file(self, local: Path, remote: str) -> None:
        self._retry("put_file", local, remote)

    def get_file(self, remote: str, local: Path, timeout: float | None = None) -> None:
        self._retry("get_file", remote, local, timeout)

    def put_directory(self, local_dir: Path, remote_dir: str) -> None:
        self._retry("put_directory", local_dir, remote_dir)

    @property
    def closed(self) -> bool:
        return bool(getattr(self._client, "closed", False))

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> ReconnectingSsh:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
