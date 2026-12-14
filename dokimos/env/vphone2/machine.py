"""Machine model and library paths for vphone 2.x.

2.x keeps machines in ``~/.vphone/machines/<name>/`` (the 1.x ``VMs/`` layout is
gone). Each machine folder carries ``config.plist`` (``schemaVersion=2``),
``launchpad.json`` (its Core Bundle), and a ``vphone.sock`` while it runs.
This module is the only place that knows those paths.
"""

from __future__ import annotations

import errno
import socket
import stat
from dataclasses import dataclass
from pathlib import Path

DEFAULT_LIBRARY = Path.home() / ".vphone" / "machines"


def machines_root(root: Path | None = None) -> Path:
    """The machine library root, for a caller that passes no explicit root.

    Dokimos resolves the root once, in the CLI, as
    ``cfg.library_root or bundle.library_root(cfg.vphone_root)``; that helper
    honors ``$VPHONE_LIBRARY_ROOT`` (vphone's override) and ``$VPHONE_ROOT``, so
    callers see the same directory vphone creates in. This only fills in the
    hard default, ``~/.vphone/machines``.
    """
    return root if root is not None else DEFAULT_LIBRARY


def machine_dir(root: Path | None, name: str) -> Path:
    return machines_root(root) / name


def socket_path(root: Path | None, name: str) -> Path:
    return machine_dir(root, name) / "vphone.sock"


def socket_is_live(path: Path) -> bool:
    """True when the machine's control socket is live — vphone's own rule.

    ``VPhoneBundleActivity``: the socket counts as running unless it is missing,
    not a socket, or *refuses* the connection as a stale one does; a root-owned
    socket this user may not connect to is running. So: connect; success or a
    permission refusal means live, a refused/missing/not-a-socket one does not.
    """
    try:
        if not stat.S_ISSOCK(path.stat().st_mode):
            return False
    except OSError:
        return False
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(0.5)
    try:
        probe.connect(str(path))
        return True
    except OSError as exc:
        return exc.errno == errno.EACCES  # a socket we may not connect to is running
    finally:
        probe.close()


@dataclass(frozen=True)
class Machine:
    """One machine as ``vphone-cli vm list --json`` reports it.

    The report is a ``VPhoneBundleReport``: it carries *no* liveness field, so
    ``state``/``running`` are derived from the machine's ``vphone.sock`` (see
    :func:`socket_is_live`) and the versions come from ``restoreInfo``.
    """

    name: str
    state: str
    udid: str | None = None
    ios: str | None = None
    cloud_os: str | None = None
    device: str | None = None
    cpu_count: int | None = None
    memory_mb: int | None = None
    network: str | None = None
    template: str | None = None
    control_socket: Path | None = None
    library_root: Path | None = None

    @property
    def running(self) -> bool:
        return self.state == "running"


def parse_machine(data: dict[str, object], *, root: Path | None = None) -> Machine:
    """Build a :class:`Machine` from one ``vm list`` object, tolerating missing keys.

    With ``root`` the control socket is ``root/<name>/vphone.sock`` and liveness
    is probed there; without it the report is read but ``state`` is ``stopped``.
    """
    name = str(data.get("name", ""))
    restore = _opt_dict(data.get("restoreInfo"))
    ios = _opt_dict(restore.get("ios"))
    cloud = _opt_dict(restore.get("cloudOS"))
    network = _opt_dict(data.get("network"))
    control = socket_path(root, name) if root is not None else None
    return Machine(
        name=name,
        state="running" if control is not None and socket_is_live(control) else "stopped",
        udid=_opt_str(data.get("udid")),
        ios=_opt_str(ios.get("version")),
        cloud_os=_opt_str(cloud.get("version")),
        device=_opt_str(restore.get("device")),
        cpu_count=_opt_int(data.get("cpuCount")),
        memory_mb=_opt_int(data.get("memoryMB")),
        network=_opt_str(network.get("mode")),
        template=_opt_str(data.get("template")),
        control_socket=control,
        library_root=root,
    )


def _opt_dict(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def _opt_str(value: object) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text or None


def _opt_int(value: object) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, str)):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def _opt_path(value: object) -> Path | None:
    if value is None:
        return None
    text = str(value)
    return Path(text) if text else None
